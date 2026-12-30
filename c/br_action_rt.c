#include "br_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ============================================================================
 * Real GitHub Actions Runtime (composite / node20 / node24 / docker)
 * + Lockfile-Keyed Instant `npm ci` Hardlink Cache (br_action_rt.c)
 * ============================================================================ */

#ifdef _WIN32
static INIT_ONCE g_fetch_mu_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_fetch_mu;
static BOOL CALLBACK init_fetch_mu(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_fetch_mu);
    return TRUE;
}
static void fetch_lock(void) { InitOnceExecuteOnce(&g_fetch_mu_once, init_fetch_mu, NULL, NULL); EnterCriticalSection(&g_fetch_mu); }
static void fetch_unlock(void) { LeaveCriticalSection(&g_fetch_mu); }
#else
static pthread_mutex_t g_fetch_mu = PTHREAD_MUTEX_INITIALIZER;
static void fetch_lock(void) { pthread_mutex_lock(&g_fetch_mu); }
static void fetch_unlock(void) { pthread_mutex_unlock(&g_fetch_mu); }
#endif

/* ---- Safe `uses:` ref validation ---- */
static bool is_safe_git_token(const char *s, size_t n) {
    if (!s || n == 0 || n > 200) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '-' || c == '_' || c == '.' || c == '/')) return false;
        if (i + 1 < n && c == '.' && s[i + 1] == '.') return false;
    }
    if (s[0] == '-' || s[0] == '/' || s[n - 1] == '/') return false;
    return true;
}

static bool is_safe_docker_image(const char *s) {
    if (!s || !*s || strlen(s) > 300) return false;
    if (s[0] == '-') return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '/' || *p == ':' || *p == '@')) return false;
    }
    return true;
}

/* Safe shell argument quoting:
 *  - POSIX `sh`: single-quote with `'\''` escaping (safe for arbitrary UTF-8/metachars).
 *  - Windows `cmd.exe`: reject `\r`, `\n`, `"`, `%`, `!` (fail closed), then wrap in `"..."`. */
static bool sb_append_shell_arg(br_strbuf *sb, const char *s) {
    if (!s) s = "";
#ifdef _WIN32
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\r' || *p == '\n' || *p == '"' || *p == '%' || *p == '!') return false;
    }
    br_sb_append_char(sb, '"');
    br_sb_append_str(sb, s);
    br_sb_append_char(sb, '"');
    return true;
#else
    br_sb_append_char(sb, '\'');
    for (const char *p = s; *p; p++) {
        if (*p == '\'') br_sb_append_str(sb, "'\\''");
        else br_sb_append_char(sb, *p);
    }
    br_sb_append_char(sb, '\'');
    return true;
#endif
}

/* Atomic publish of staged directory without destructive pre-delete race */
static bool publish_staged_dir(const char *stage, const char *dest, const char *ready_name, bool copy_fallback_hardlink) {
    char st_ready[4096], dst_ready[4096];
    br_path_join(st_ready, sizeof(st_ready), stage, ready_name);
    br_path_join(dst_ready, sizeof(dst_ready), dest, ready_name);
    if (!br_write_file(st_ready, "1", 1)) {
        br_rm_rf(stage);
        return false;
    }
#ifdef _WIN32
    if (MoveFileExA(stage, dest, 0)) return true;
#else
    if (rename(stage, dest) == 0) return true;
#endif
    /* Another process may have published the exact same content-addressed slot concurrently */
    if (br_file_exists(dst_ready)) {
        br_rm_rf(stage);
        return true;
    }
    /* Cross-device fallback: remove ready marker from stage, copy payload first, write ready marker LAST */
    br_rm_rf(st_ready);
    bool copied = br_copy_tree_fast(stage, dest, copy_fallback_hardlink, false);
    br_rm_rf(stage);
    if (!copied) return false;
    return br_write_file(dst_ready, "1", 1);
}

static bool run_quiet_cmd(const char *cmd, const char *workdir, int64_t timeout_ms) {
    br_exec_req req;
    memset(&req, 0, sizeof(req));
    req.command = cmd;
#ifdef _WIN32
    req.shell = "cmd";
#else
    req.shell = "sh";
#endif
    req.workdir = workdir;
    req.timeout_ms = timeout_ms;
    req.stream_live = false;
    br_exec_res res;
    char err[256];
    return br_exec_run(&req, &res, err, sizeof(err)) && res.exit_code == 0;
}

/* Fetch `owner/repo[/subdir]@ref` once into `<cache_dir>/actions/<sha256>/` */
static bool resolve_action_dir(const char *uses, const char *workspace, const char *cache_dir,
                               char *out_dir, size_t out_cap, char *err, size_t err_cap) {
    if (!uses || !*uses) return false;

    /* 1. Local action: `./path/to/action` or GitHub's `$/path/to/action` repo-root syntax */
    if ((uses[0] == '.' || uses[0] == '$') && (uses[1] == '/' || uses[1] == '\\')) {
        const char *rel = (uses[0] == '$') ? (uses + 2) : uses;
        if (!br_resolve_confined_path(workspace, rel, out_dir, out_cap)) {
            snprintf(err, err_cap, "local action path escapes workspace: '%s'", uses);
            return false;
        }
        if (!br_dir_exists(out_dir)) {
            snprintf(err, err_cap, "local action directory not found: '%s'", out_dir);
            return false;
        }
        return true;
    }

    /* 2. Remote GitHub action: `owner/repo[/subdir]@ref` */
    const char *at = strchr(uses, '@');
    if (!at || at == uses || !at[1]) {
        snprintf(err, err_cap, "invalid action reference '%s' (missing @ref)", uses);
        return false;
    }
    const char *ref = at + 1;
    size_t ref_len = strlen(ref);
    if (!is_safe_git_token(ref, ref_len)) {
        snprintf(err, err_cap, "unsafe action ref '%s'", ref);
        return false;
    }

    const char *s1 = memchr(uses, '/', (size_t)(at - uses));
    if (!s1 || s1 == uses) {
        snprintf(err, err_cap, "invalid action reference '%s'", uses);
        return false;
    }
    const char *after_owner = s1 + 1;
    const char *s2 = memchr(after_owner, '/', (size_t)(at - after_owner));
    size_t owner_len = (size_t)(s1 - uses);
    size_t repo_len = s2 ? (size_t)(s2 - after_owner) : (size_t)(at - after_owner);
    if (!is_safe_git_token(uses, owner_len) || !is_safe_git_token(after_owner, repo_len)) {
        snprintf(err, err_cap, "unsafe owner/repo in '%s'", uses);
        return false;
    }
    char owner[128], repo[128], subdir[512] = {0};
    if (owner_len >= sizeof(owner) || repo_len >= sizeof(repo)) return false;
    memcpy(owner, uses, owner_len); owner[owner_len] = '\0';
    memcpy(repo, after_owner, repo_len); repo[repo_len] = '\0';
    if (s2) {
        size_t sl = (size_t)(at - (s2 + 1));
        if (sl >= sizeof(subdir) || !is_safe_git_token(s2 + 1, sl)) {
            snprintf(err, err_cap, "unsafe action subdir in '%s'", uses);
            return false;
        }
        memcpy(subdir, s2 + 1, sl); subdir[sl] = '\0';
    }

    /* Key cache by owner/repo@ref so multiple subdirs in one repo share one clone */
    char cache_key_src[512], key_hex[65];
    snprintf(cache_key_src, sizeof(cache_key_src), "%s/%s@%s", owner, repo, ref);
    br_sha256_hex(cache_key_src, strlen(cache_key_src), key_hex);

    char actions_root[4096], repo_dir[4096], ready_marker[4096];
    br_path_join(actions_root, sizeof(actions_root), cache_dir, "actions");
    br_path_join(repo_dir, sizeof(repo_dir), actions_root, key_hex);
    br_path_join(ready_marker, sizeof(ready_marker), repo_dir, ".bloodrun-ready");

    if (!br_file_exists(ready_marker)) {
        fetch_lock();
        if (!br_file_exists(ready_marker)) {
            br_mkdir_p(actions_root);
            char rnd[9], stage[4096];
            br_random_hex(rnd, 4);
            snprintf(stage, sizeof(stage), "%s.%s.tmp", repo_dir, rnd);
            br_rm_rf(stage);
            br_mkdir_p(stage);

            char url[512];
            snprintf(url, sizeof(url), "https://github.com/%s/%s.git", owner, repo);

            /* Check if ref is a 40-char hex commit SHA (requires init+fetch, not clone --branch) */
            bool is_sha = (ref_len == 40);
            for (size_t i = 0; is_sha && i < 40; i++) {
                if (!isxdigit((unsigned char)ref[i])) is_sha = false;
            }

            char gcmd[4096];
            bool fetched = false;
            if (is_sha) {
                snprintf(gcmd, sizeof(gcmd),
                         "git -c core.symlinks=false init -q && git remote add origin %s && git -c core.symlinks=false fetch -q --depth 1 origin %s && git -c core.symlinks=false checkout -q FETCH_HEAD",
                         url, ref);
                fetched = run_quiet_cmd(gcmd, stage, 60000);
            } else {
                snprintf(gcmd, sizeof(gcmd),
                         "git -c core.symlinks=false clone -q --depth 1 --branch %s %s .",
                         ref, url);
                fetched = run_quiet_cmd(gcmd, stage, 60000);
                if (!fetched) {
                    /* Fallback for tags/commits that fail --branch */
                    br_rm_rf(stage);
                    br_mkdir_p(stage);
                    snprintf(gcmd, sizeof(gcmd),
                             "git -c core.symlinks=false init -q && git remote add origin %s && git -c core.symlinks=false fetch -q --depth 1 origin %s && git -c core.symlinks=false checkout -q FETCH_HEAD",
                             url, ref);
                    fetched = run_quiet_cmd(gcmd, stage, 60000);
                }
            }

            if (fetched) {
                if (!publish_staged_dir(stage, repo_dir, ".bloodrun-ready", false)) {
                    fetch_unlock();
                    snprintf(err, err_cap, "failed to publish cached GitHub action '%s'", uses);
                    return false;
                }
            } else {
                br_rm_rf(stage);
                fetch_unlock();
                snprintf(err, err_cap, "failed to fetch GitHub action '%s'", uses);
                return false;
            }
        }
        fetch_unlock();
    }

    if (subdir[0]) {
        if (!br_resolve_confined_path(repo_dir, subdir, out_dir, out_cap)) {
            snprintf(err, err_cap, "action subdir escaped cache: '%s'", subdir);
            return false;
        }
    } else {
        snprintf(out_dir, out_cap, "%s", repo_dir);
    }
    return br_dir_exists(out_dir);
}

static bool format_input_env_key(const char *name, char *out, size_t cap) {
    if (!name || !*name || cap < 8) return false;
    size_t o = 0;
    const char *pfx = "INPUT_";
    while (*pfx && o + 1 < cap) out[o++] = *pfx++;
    for (const char *p = name; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (o + 1 >= cap) return false;
        if (c == ' ') out[o++] = '_';
        else if (isalnum(c) || c == '_' || c == '-') out[o++] = (char)toupper(c);
        else return false;
    }
    out[o] = '\0';
    return o > 6;
}

/* Execute `docker://<image>` or `runs.using: docker` */
static bool run_docker_action(const char *image, const br_ynode *args_node, const char *entrypoint,
                              const br_kvmap *merged_inputs, const br_ext_action_req *req,
                              const br_expr_ctx *act_ctx, char *err, size_t err_cap) {
    if (!is_safe_docker_image(image)) {
        snprintf(err, err_cap, "unsafe docker image reference '%s'", image ? image : "");
        return false;
    }
    br_strbuf cmd; br_sb_init(&cmd);
    br_sb_append_str(&cmd, "docker run --rm -w /github/workspace -v ");
    char vol[4200];
    snprintf(vol, sizeof(vol), "%s:/github/workspace", req->workspace ? req->workspace : "");
    if (!sb_append_shell_arg(&cmd, vol)) {
        snprintf(err, err_cap, "unsafe workspace path for docker mount");
        br_sb_free(&cmd);
        return false;
    }
    br_sb_append_str(&cmd, " -e CI=true -e GITHUB_ACTIONS=true -e GITHUB_WORKSPACE=/github/workspace");

    if (merged_inputs) {
        for (size_t i = 0; i < merged_inputs->len; i++) {
            char ikey[256];
            if (!format_input_env_key(merged_inputs->items[i].key, ikey, sizeof(ikey))) {
                snprintf(err, err_cap, "unsafe action input name '%s'", merged_inputs->items[i].key);
                br_sb_free(&cmd);
                return false;
            }
            br_sb_append_fmt(&cmd, " -e %s", ikey);
        }
    }
    if (entrypoint && *entrypoint) {
        br_sb_append_str(&cmd, " --entrypoint ");
        if (!sb_append_shell_arg(&cmd, entrypoint)) {
            snprintf(err, err_cap, "unsafe docker entrypoint '%s'", entrypoint);
            br_sb_free(&cmd);
            return false;
        }
    }
    br_sb_append_char(&cmd, ' ');
    br_sb_append_str(&cmd, image);

    if (args_node && args_node->type == BR_Y_SEQ) {
        for (size_t i = 0; i < args_node->len; i++) {
            if (!args_node->vals[i] || args_node->vals[i]->type != BR_Y_SCALAR) continue;
            br_strbuf av; br_sb_init(&av);
            if (!br_expr_interpolate(args_node->vals[i]->scalar, act_ctx, &av, err, err_cap)) {
                br_sb_free(&av);
                br_sb_free(&cmd);
                return false;
            }
            br_sb_append_char(&cmd, ' ');
            if (!sb_append_shell_arg(&cmd, av.data ? av.data : "")) {
                snprintf(err, err_cap, "unsafe docker action argument");
                br_sb_free(&av);
                br_sb_free(&cmd);
                return false;
            }
            br_sb_free(&av);
        }
    }

    br_kvmap env; br_kv_init(&env);
    br_kv_copy(&env, req->env);
    if (merged_inputs) {
        for (size_t i = 0; i < merged_inputs->len; i++) {
            char ikey[256];
            if (!format_input_env_key(merged_inputs->items[i].key, ikey, sizeof(ikey))) {
                snprintf(err, err_cap, "unsafe action input name '%s'", merged_inputs->items[i].key);
                br_kv_free(&env);
                br_sb_free(&cmd);
                return false;
            }
            br_kv_set(&env, ikey, merged_inputs->items[i].val);
        }
    }

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = cmd.data ? cmd.data : "";
#ifdef _WIN32
    ereq.shell = "cmd";
#else
    ereq.shell = "sh";
#endif
    ereq.workdir = req->workspace;
    ereq.env = &env;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = req->timeout_ms;
    ereq.sandbox = false; /* docker container itself isolates */
    ereq.stream_live = req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.out_env = req->out_env;
    ereq.out_path = req->out_path;
    ereq.out_outputs = req->out_outputs;
    ereq.out_state = req->out_state;
    ereq.out_summary = req->out_summary;
    ereq.out_masks = req->out_masks;
    ereq.out_log = req->out_log;

    br_exec_res eres;
    bool ok = br_exec_run(&ereq, &eres, err, err_cap) && eres.exit_code == 0;
    if (!ok && !err[0]) snprintf(err, err_cap, "docker action '%s' exited with code %d", image, eres.exit_code);
    br_kv_free(&env);
    br_sb_free(&cmd);
    return ok;
}

/* Execute `using: node16 / node20 / node24` */
static bool run_node_action(const char *action_dir, const char *script_rel,
                            const br_kvmap *merged_inputs, const br_ext_action_req *req,
                            char *err, size_t err_cap) {
    char script_abs[4096];
    if (!br_resolve_confined_path(action_dir, script_rel, script_abs, sizeof(script_abs)) || !br_file_exists(script_abs)) {
        snprintf(err, err_cap, "node action entrypoint not found: '%s'", script_rel ? script_rel : "");
        return false;
    }

    br_kvmap env; br_kv_init(&env);
    br_kv_copy(&env, req->env);
    br_kv_set(&env, "GITHUB_ACTION_PATH", action_dir);
    if (merged_inputs) {
        for (size_t i = 0; i < merged_inputs->len; i++) {
            char ikey[256];
            if (!format_input_env_key(merged_inputs->items[i].key, ikey, sizeof(ikey))) {
                snprintf(err, err_cap, "unsafe action input name '%s'", merged_inputs->items[i].key);
                br_kv_free(&env);
                return false;
            }
            br_kv_set(&env, ikey, merged_inputs->items[i].val);
        }
    }

    for (const unsigned char *p = (const unsigned char *)script_abs; *p; p++) {
        if (*p == '\r' || *p == '\n' || *p == '"') {
            snprintf(err, err_cap, "unsafe node action script path");
            br_kv_free(&env);
            return false;
        }
    }

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = script_abs;
    ereq.shell = "node-direct";
    ereq.workdir = req->workspace;
    ereq.env = &env;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = req->timeout_ms;
    ereq.sandbox = req->sandbox;
    ereq.stream_live = req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.out_env = req->out_env;
    ereq.out_path = req->out_path;
    ereq.out_outputs = req->out_outputs;
    ereq.out_state = req->out_state;
    ereq.out_summary = req->out_summary;
    ereq.out_masks = req->out_masks;
    ereq.out_log = req->out_log;

    br_exec_res eres;
    bool ok = br_exec_run(&ereq, &eres, err, err_cap) && eres.exit_code == 0;
    if (!ok && !err[0]) snprintf(err, err_cap, "node action '%s' exited with code %d", req->uses, eres.exit_code);
    br_kv_free(&env);
    return ok;
}

/* Execute `using: composite` natively in-process! */
static bool run_composite_action(const char *action_dir, const br_ynode *steps_node,
                                 const br_ynode *outputs_node, const br_kvmap *merged_inputs,
                                 const br_ext_action_req *req, char *err, size_t err_cap) {
    if (!steps_node || steps_node->type != BR_Y_SEQ) return true;

    br_expr_ctx act_ctx;
    br_expr_ctx_init(&act_ctx);
    act_ctx.workspace = br_strdup(req->workspace);
    if (req->parent_ctx) {
        br_kv_copy(&act_ctx.github, &req->parent_ctx->github);
        br_kv_copy(&act_ctx.env, &req->parent_ctx->env);
        br_kv_copy(&act_ctx.vars, &req->parent_ctx->vars);
        br_kv_copy(&act_ctx.secrets, &req->parent_ctx->secrets);
        br_kv_copy(&act_ctx.runner, &req->parent_ctx->runner);
        br_kv_copy(&act_ctx.matrix, &req->parent_ctx->matrix);
    }
    br_kv_set(&act_ctx.github, "action_path", action_dir);
    br_kv_copy(&act_ctx.inputs, merged_inputs);
    br_kv_copy(&act_ctx.env, req->env);
    br_kv_set(&act_ctx.env, "GITHUB_ACTION_PATH", action_dir);

    br_strlist cur_path; br_sl_init(&cur_path);
    if (req->extra_path) {
        for (size_t i = 0; i < req->extra_path->len; i++) br_sl_push(&cur_path, req->extra_path->items[i]);
    }

    struct { char path[2048]; char key[512]; } post_caches[8];
    size_t post_caches_len = 0;

    bool all_ok = true;
    for (size_t i = 0; i < steps_node->len; i++) {
        const br_ynode *sn = steps_node->vals[i];
        if (!sn || sn->type != BR_Y_MAP) continue;
        const char *sid = br_yaml_str(sn, "id", NULL);
        const char *srun = br_yaml_str(sn, "run", NULL);
        const char *suses = br_yaml_str(sn, "uses", NULL);
        const char *sshell = br_yaml_str(sn, "shell", NULL);
        const char *sif = br_yaml_str(sn, "if", NULL);
        const char *swd = br_yaml_str(sn, "working-directory", NULL);

        bool should = true;
        if (!br_expr_eval_if(sif, &act_ctx, &should, err, err_cap)) { all_ok = false; act_ctx.job_failed = true; continue; }
        if (!should) {
            if (sid && *sid) {
                char k[256];
                snprintf(k, sizeof(k), "%s.outcome", sid); br_kv_set(&act_ctx.steps, k, "skipped");
                snprintf(k, sizeof(k), "%s.conclusion", sid); br_kv_set(&act_ctx.steps, k, "skipped");
            }
            continue;
        }

        br_kvmap senv; br_kv_init(&senv);
        br_kv_copy(&senv, &act_ctx.env);
        const br_ynode *env_n = br_yaml_get(sn, "env");
        if (env_n && env_n->type == BR_Y_MAP) {
            for (size_t k = 0; k < env_n->len; k++) {
                if (env_n->vals[k] && env_n->vals[k]->type == BR_Y_SCALAR) {
                    br_strbuf ev; br_sb_init(&ev);
                    br_expr_interpolate(env_n->vals[k]->scalar, &act_ctx, &ev, err, err_cap);
                    br_kv_set(&senv, env_n->keys[k], ev.data ? ev.data : "");
                    br_sb_free(&ev);
                }
            }
        }

        char workdir[4096];
        if (swd && *swd) {
            br_strbuf wdi; br_sb_init(&wdi);
            br_expr_interpolate(swd, &act_ctx, &wdi, err, err_cap);
            if (!br_resolve_confined_path(req->workspace, wdi.data ? wdi.data : "", workdir, sizeof(workdir))) {
                snprintf(err, err_cap, "composite step working-directory escapes workspace");
                br_sb_free(&wdi); br_kv_free(&senv); all_ok = false; break;
            }
            br_sb_free(&wdi);
        } else {
            snprintf(workdir, sizeof(workdir), "%s", req->workspace);
        }

        br_kvmap step_env_out, step_out, step_state;
        br_kv_init(&step_env_out); br_kv_init(&step_out); br_kv_init(&step_state);
        bool step_ok = true;

        if (suses && *suses) {
            br_kvmap swith; br_kv_init(&swith);
            const br_ynode *wn = br_yaml_get(sn, "with");
            if (wn && wn->type == BR_Y_MAP) {
                for (size_t k = 0; k < wn->len; k++) {
                    if (wn->vals[k] && wn->vals[k]->type == BR_Y_SCALAR) {
                        br_strbuf wv; br_sb_init(&wv);
                        br_expr_interpolate(wn->vals[k]->scalar, &act_ctx, &wv, err, err_cap);
                        br_kv_set(&swith, wn->keys[k], wv.data ? wv.data : "");
                        br_sb_free(&wv);
                    }
                }
            }
            br_action_req nreq;
            memset(&nreq, 0, sizeof(nreq));
            nreq.uses = suses; nreq.with = &swith; nreq.env = &senv;
            nreq.repo_root = req->repo_root; nreq.workspace = req->workspace;
            nreq.cache_dir = req->cache_dir; nreq.artifact_dir = req->artifact_dir;
            nreq.allow_native = true;
            nreq.out_env = &step_env_out; nreq.out_path = &cur_path;
            nreq.out_outputs = &step_out; nreq.out_log = req->out_log;
            double ams = 0;
            int handled = br_action_try_native(&nreq, &step_ok, &ams, err, err_cap);
            if (handled == 1 && step_ok && strncmp(suses, "actions/cache@", 14) == 0 && post_caches_len < 8) {
                const char *hit = br_kv_get_ci(&step_out, "cache-hit");
                const char *cp = br_kv_get_ci(&swith, "path");
                const char *ck = br_kv_get_ci(&swith, "key");
                if ((!hit || strcmp(hit, "true") != 0) && cp && *cp && ck && *ck) {
                    snprintf(post_caches[post_caches_len].path, sizeof(post_caches[0].path), "%s", cp);
                    snprintf(post_caches[post_caches_len].key, sizeof(post_caches[0].key), "%s", ck);
                    post_caches_len++;
                }
            }
            if (handled == 0) {
                br_ext_action_req sub = *req;
                sub.uses = suses; sub.with = &swith; sub.env = &senv;
                sub.parent_ctx = &act_ctx; sub.extra_path = &cur_path;
                sub.depth = req->depth + 1;
                sub.out_env = &step_env_out; sub.out_path = &cur_path;
                sub.out_outputs = &step_out; sub.out_state = &step_state;
                if (br_action_run_external(&sub, &step_ok, &ams, err, err_cap) == 0) {
                    step_ok = false;
                    if (!err[0]) snprintf(err, err_cap, "composite sub-action '%s' failed", suses);
                }
            }
            br_kv_free(&swith);
        } else if (srun && *srun) {
            br_strbuf cmd; br_sb_init(&cmd);
            if (!br_expr_interpolate(srun, &act_ctx, &cmd, err, err_cap)) {
                step_ok = false;
            } else {
                br_exec_req ereq;
                memset(&ereq, 0, sizeof(ereq));
                ereq.command = cmd.data ? cmd.data : "";
                ereq.shell = sshell;
                ereq.workdir = workdir;
                ereq.env = &senv;
                ereq.extra_path = &cur_path;
                ereq.masks = req->masks;
                ereq.timeout_ms = req->timeout_ms;
                ereq.sandbox = req->sandbox;
                ereq.stream_live = req->stream_live;
                ereq.log_prefix = req->log_prefix;
                ereq.out_env = &step_env_out;
                ereq.out_path = &cur_path;
                ereq.out_outputs = &step_out;
                ereq.out_state = &step_state;
                ereq.out_summary = req->out_summary;
                ereq.out_masks = req->out_masks;
                ereq.out_log = req->out_log;
                br_exec_res eres;
                if (!br_exec_run(&ereq, &eres, err, err_cap) || eres.exit_code != 0) {
                    step_ok = false;
                    if (!err[0]) snprintf(err, err_cap, "composite step exited with code %d", eres.exit_code);
                }
            }
            br_sb_free(&cmd);
        }

        br_kv_copy(&act_ctx.env, &step_env_out);
        if (req->out_env) br_kv_copy(req->out_env, &step_env_out);
        if (sid && *sid) {
            for (size_t o = 0; o < step_out.len; o++) {
                char k[512];
                snprintf(k, sizeof(k), "%s.outputs.%s", sid, step_out.items[o].key);
                br_kv_set(&act_ctx.steps, k, step_out.items[o].val);
            }
            char k[256];
            snprintf(k, sizeof(k), "%s.outcome", sid); br_kv_set(&act_ctx.steps, k, step_ok ? "success" : "failure");
            snprintf(k, sizeof(k), "%s.conclusion", sid); br_kv_set(&act_ctx.steps, k, step_ok ? "success" : "failure");
        }
        if (!step_ok) { all_ok = false; act_ctx.job_failed = true; }
        br_kv_free(&senv); br_kv_free(&step_env_out); br_kv_free(&step_out); br_kv_free(&step_state);
    }

    /* Post-save missed `actions/cache` slots created by subsequent steps in this composite action! */
    if (all_ok && post_caches_len > 0) {
        for (size_t ci = 0; ci < post_caches_len; ci++) {
            br_kvmap swith; br_kv_init(&swith);
            br_kv_set(&swith, "path", post_caches[ci].path);
            br_kv_set(&swith, "key", post_caches[ci].key);
            br_kvmap dummy_env, dummy_out; br_kv_init(&dummy_env); br_kv_init(&dummy_out);
            br_action_req sreq;
            memset(&sreq, 0, sizeof(sreq));
            sreq.uses = "actions/cache/save@v4"; sreq.with = &swith; sreq.env = &act_ctx.env;
            sreq.repo_root = req->repo_root; sreq.workspace = req->workspace;
            sreq.cache_dir = req->cache_dir; sreq.artifact_dir = req->artifact_dir;
            sreq.allow_native = true;
            sreq.out_env = &dummy_env; sreq.out_path = &cur_path;
            sreq.out_outputs = &dummy_out; sreq.out_log = req->out_log;
            bool sok = false; double sms = 0; char serr[256] = {0};
            (void)br_action_try_native(&sreq, &sok, &sms, serr, sizeof(serr));
            br_kv_free(&dummy_env); br_kv_free(&dummy_out); br_kv_free(&swith);
        }
    }

    /* Propagate newly added PATH entries to parent job */
    if (req->out_path) {
        size_t base_len = req->extra_path ? req->extra_path->len : 0;
        for (size_t i = base_len; i < cur_path.len; i++) br_sl_push(req->out_path, cur_path.items[i]);
    }

    /* Evaluate composite action `outputs:` definitions */
    if (all_ok && outputs_node && outputs_node->type == BR_Y_MAP && req->out_outputs) {
        for (size_t i = 0; i < outputs_node->len; i++) {
            const br_ynode *on = outputs_node->vals[i];
            const char *val_expr = (on && on->type == BR_Y_MAP) ? br_yaml_str(on, "value", NULL) : NULL;
            if (val_expr) {
                br_strbuf ov; br_sb_init(&ov);
                br_expr_interpolate(val_expr, &act_ctx, &ov, err, err_cap);
                br_kv_set(req->out_outputs, outputs_node->keys[i], ov.data ? ov.data : "");
                br_sb_free(&ov);
            }
        }
    }

    br_sl_free(&cur_path);
    br_expr_ctx_free(&act_ctx);
    return all_ok;
}

int br_action_run_external(const br_ext_action_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->uses || !*req->uses) return 0;
    if (req->depth >= 10) {
        snprintf(err, err_cap, "composite action recursion depth exceeded (max 10) at '%s'", req->uses);
        if (out_ok) *out_ok = false;
        if (out_ms) *out_ms = 0.0;
        return 1;
    }
    double t0 = br_now_ms();

    /* Direct `docker://image:tag` action */
    if (br_strncasecmp(req->uses, "docker://", 9) == 0) {
        br_expr_ctx dctx; br_expr_ctx_init(&dctx);
        if (req->parent_ctx) br_kv_copy(&dctx.github, &req->parent_ctx->github);
        bool ok = run_docker_action(req->uses + 9, NULL, NULL, req->with, req, &dctx, err, err_cap);
        br_expr_ctx_free(&dctx);
        if (out_ok) *out_ok = ok;
        if (out_ms) *out_ms = br_now_ms() - t0;
        return 1;
    }

    char action_dir[4096];
    if (!resolve_action_dir(req->uses, req->workspace, req->cache_dir, action_dir, sizeof(action_dir), err, err_cap)) {
        return 0;
    }

    char manifest[4096];
    br_path_join(manifest, sizeof(manifest), action_dir, "action.yml");
    if (!br_file_exists(manifest)) br_path_join(manifest, sizeof(manifest), action_dir, "action.yaml");
    if (!br_file_exists(manifest)) {
        snprintf(err, err_cap, "action manifest action.yml not found in '%s'", action_dir);
        return 0;
    }

    size_t mlen = 0;
    char *mraw = br_read_file(manifest, &mlen);
    if (!mraw) { snprintf(err, err_cap, "cannot read %s", manifest); return 0; }
    br_ynode *doc = br_yaml_parse(mraw, mlen, err, err_cap);
    free(mraw);
    if (!doc || doc->type != BR_Y_MAP) {
        br_yaml_free(doc);
        return 0;
    }

    /* Merge `inputs.<k>.default` with caller's `with:` */
    br_kvmap merged_inputs; br_kv_init(&merged_inputs);
    const br_ynode *inputs_n = br_yaml_get(doc, "inputs");
    if (inputs_n && inputs_n->type == BR_Y_MAP) {
        for (size_t i = 0; i < inputs_n->len; i++) {
            const br_ynode *def_m = inputs_n->vals[i];
            const char *def_v = (def_m && def_m->type == BR_Y_MAP) ? br_yaml_str(def_m, "default", NULL) : NULL;
            if (def_v) {
                br_strbuf dv; br_sb_init(&dv);
                if (req->parent_ctx) br_expr_interpolate(def_v, req->parent_ctx, &dv, err, err_cap);
                else br_sb_append_str(&dv, def_v);
                br_kv_set(&merged_inputs, inputs_n->keys[i], dv.data ? dv.data : "");
                br_sb_free(&dv);
            }
        }
    }
    if (req->with) {
        for (size_t i = 0; i < req->with->len; i++) {
            br_kv_set(&merged_inputs, req->with->items[i].key, req->with->items[i].val);
        }
    }

    const br_ynode *runs = br_yaml_get(doc, "runs");
    const char *using_rt = runs ? br_yaml_str(runs, "using", NULL) : NULL;
    bool ok = false;
    int handled = 1;

    if (!using_rt) {
        snprintf(err, err_cap, "action.yml missing 'runs.using'");
        handled = 0;
    } else if (br_strcasecmp(using_rt, "composite") == 0) {
        ok = run_composite_action(action_dir, br_yaml_get(runs, "steps"), br_yaml_get(doc, "outputs"),
                                  &merged_inputs, req, err, err_cap);
    } else if (br_strncasecmp(using_rt, "node", 4) == 0) {
        const char *pre_s = br_yaml_str(runs, "pre", NULL);
        const char *main_s = br_yaml_str(runs, "main", NULL);
        const char *post_s = br_yaml_str(runs, "post", NULL);
        ok = true;
        if (pre_s && *pre_s) ok = run_node_action(action_dir, pre_s, &merged_inputs, req, err, err_cap);
        if (ok && main_s && *main_s) ok = run_node_action(action_dir, main_s, &merged_inputs, req, err, err_cap);
        if (post_s && *post_s) {
            char perr[256] = {0};
            (void)run_node_action(action_dir, post_s, &merged_inputs, req, perr, sizeof(perr));
        }
    } else if (br_strcasecmp(using_rt, "docker") == 0) {
        const char *img = br_yaml_str(runs, "image", NULL);
        if (!img || !*img) {
            snprintf(err, err_cap, "docker action missing 'runs.image'");
            handled = 0;
        } else if (br_strncasecmp(img, "docker://", 9) == 0) {
            br_expr_ctx dctx; br_expr_ctx_init(&dctx);
            if (req->parent_ctx) br_kv_copy(&dctx.github, &req->parent_ctx->github);
            br_kv_copy(&dctx.inputs, &merged_inputs);
            ok = run_docker_action(img + 9, br_yaml_get(runs, "args"), br_yaml_str(runs, "entrypoint", NULL),
                                   &merged_inputs, req, &dctx, err, err_cap);
            br_expr_ctx_free(&dctx);
        } else {
            /* Local Dockerfile builds (e.g. `image: Dockerfile`) are not built on-the-fly yet */
            char df_path[4096];
            if (br_resolve_confined_path(action_dir, img, df_path, sizeof(df_path)) && br_file_exists(df_path)) {
                snprintf(err, err_cap, "docker action builds local '%s' (Dockerfile builds not yet supported)", img);
                handled = 0;
            } else {
                br_expr_ctx dctx; br_expr_ctx_init(&dctx);
                if (req->parent_ctx) br_kv_copy(&dctx.github, &req->parent_ctx->github);
                br_kv_copy(&dctx.inputs, &merged_inputs);
                ok = run_docker_action(img, br_yaml_get(runs, "args"), br_yaml_str(runs, "entrypoint", NULL),
                                       &merged_inputs, req, &dctx, err, err_cap);
                br_expr_ctx_free(&dctx);
            }
        }
    } else {
        snprintf(err, err_cap, "unsupported action runtime 'using: %s'", using_rt);
        handled = 0;
    }

    br_kv_free(&merged_inputs);
    br_yaml_free(doc);
    if (handled && out_ok) *out_ok = ok;
    if (handled && out_ms) *out_ms = br_now_ms() - t0;
    return handled;
}

/* ============================================================================
 * Instant Lockfile-Keyed `npm ci --ignore-scripts` Cache
 * Recognizes deterministic `npm ci --ignore-scripts [--prefix <dir>]` steps
 * and restores `node_modules` from `<cache_dir>/npm-ci/<sha256>` (safe copy
 * preserving POSIX relative symlinks — never mutating shared cache!)
 * ============================================================================ */

static bool parse_npm_ci_target(const char *cmd, const char *workdir,
                                char *out_pkg_rel, size_t rel_cap,
                                char *out_pkg_dir, size_t dir_cap) {
    if (!cmd) return false;
    while (*cmd == ' ' || *cmd == '\t') cmd++;
    /* Single-line pure `npm ci ...` only: reject all shell metacharacters & quotes */
    for (const char *p = cmd; *p; p++) {
        char c = *p;
        if (c == '\n' || c == '\r' || c == '&' || c == ';' || c == '|' || c == '>' || c == '<' ||
            c == '$' || c == '`' || c == '(' || c == ')' || c == '"' || c == '\'' || c == '%' || c == '~') {
            return false;
        }
    }
    if (strncmp(cmd, "npm ci", 6) != 0) return false;
    if (cmd[6] != '\0' && cmd[6] != ' ' && cmd[6] != '\t') return false;

    const char *prefix = NULL;
    size_t prefix_len = 0;
    bool has_ignore_scripts = false;
    const char *p = cmd + 6;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        size_t n = (size_t)(p - s);
        if (n == 16 && memcmp(s, "--ignore-scripts", 16) == 0) {
            has_ignore_scripts = true;
        } else if (n == 8 && memcmp(s, "--prefix", 8) == 0) {
            while (*p == ' ' || *p == '\t') p++;
            const char *ps = p;
            while (*p && *p != ' ' && *p != '\t') p++;
            prefix = ps;
            prefix_len = (size_t)(p - ps);
            if (prefix_len == 0) return false;
        } else if (n > 9 && memcmp(s, "--prefix=", 9) == 0) {
            prefix = s + 9;
            prefix_len = n - 9;
        } else if (s[0] != '-') {
            return false; /* unexpected positional arg */
        }
    }
    /* Soundness: only cache `--ignore-scripts` so postinstall side effects are never skipped */
    if (!has_ignore_scripts) return false;

    if (prefix && prefix_len > 0) {
        if (prefix_len >= rel_cap) return false;
        memcpy(out_pkg_rel, prefix, prefix_len);
        out_pkg_rel[prefix_len] = '\0';
        return br_resolve_confined_path(workdir, out_pkg_rel, out_pkg_dir, dir_cap);
    }
    snprintf(out_pkg_rel, rel_cap, ".");
    snprintf(out_pkg_dir, dir_cap, "%s", workdir);
    return true;
}

static int cmp_kv_key_rt(const void *a, const void *b) {
    return strcmp(((const br_kv *)a)->key, ((const br_kv *)b)->key);
}

bool br_npm_ci_compute_key(const char *cmd, const char *workdir, const br_kvmap *env,
                           const br_strlist *extra_path, char out_pkg_rel[4096], char out_key[65]) {
    out_key[0] = '\0';
    out_pkg_rel[0] = '\0';
    char pkg_dir[4096];
    if (!parse_npm_ci_target(cmd, workdir, out_pkg_rel, 4096, pkg_dir, sizeof(pkg_dir))) return false;

    char lock_path[4096];
    br_path_join(lock_path, sizeof(lock_path), pkg_dir, "package-lock.json");
    if (!br_file_exists(lock_path)) return false;

    char lock_hash[65];
    if (!br_sha256_file(lock_path, lock_hash)) return false;

    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    const char *tag =
#if defined(_WIN32)
#  if defined(_M_ARM64) || defined(__aarch64__)
        "npm-ci-v2-win-arm64\n";
#  else
        "npm-ci-v2-win-x64\n";
#  endif
#elif defined(__APPLE__)
#  if defined(__aarch64__)
        "npm-ci-v2-macos-arm64\n";
#  else
        "npm-ci-v2-macos-x64\n";
#  endif
#else
#  if defined(__aarch64__)
        "npm-ci-v2-linux-arm64\n";
#  else
        "npm-ci-v2-linux-x64\n";
#  endif
#endif
    br_sha256_update(&ctx, tag, strlen(tag));
    br_sha256_update(&ctx, lock_hash, 64);
    br_sha256_update(&ctx, cmd, strlen(cmd) + 1);

    /* Include extra_path (captures setup-node version/toolchain differences) */
    if (extra_path) {
        for (size_t i = 0; i < extra_path->len; i++) {
            br_sha256_update(&ctx, "P:", 2);
            br_sha256_update(&ctx, extra_path->items[i], strlen(extra_path->items[i]) + 1);
        }
    }

    /* Include NODE_ENV and NPM_CONFIG_* / npm_config_* env vars (sorted for determinism) */
    if (env && env->len > 0) {
        br_kv *sorted = (br_kv *)malloc(env->len * sizeof(br_kv));
        if (sorted) {
            memcpy(sorted, env->items, env->len * sizeof(br_kv));
            qsort(sorted, env->len, sizeof(br_kv), cmp_kv_key_rt);
            for (size_t i = 0; i < env->len; i++) {
                const char *k = sorted[i].key;
                if (br_strcasecmp(k, "NODE_ENV") == 0 || br_strncasecmp(k, "NPM_CONFIG_", 11) == 0) {
                    br_sha256_update(&ctx, "E:", 2);
                    br_sha256_update(&ctx, k, strlen(k) + 1);
                    br_sha256_update(&ctx, sorted[i].val, strlen(sorted[i].val) + 1);
                }
            }
            free(sorted);
        }
    }
    const char *proc_ne = getenv("NODE_ENV");
    if (proc_ne && (!env || !br_kv_get(env, "NODE_ENV"))) {
        br_sha256_update(&ctx, "PE:NODE_ENV=", 12);
        br_sha256_update(&ctx, proc_ne, strlen(proc_ne) + 1);
    }

    uint8_t digest[32];
    br_sha256_final(&ctx, digest);
    br_hex_encode(digest, 32, out_key);
    return true;
}

#ifndef _WIN32
/* Mark regular files read-only (preserving +x, keeping dirs 0755) so POSIX hardlink
 * restores cannot accidentally mutate the shared npm-ci-v2 cache slot.
 * Depth cap 128 matches br_copy_tree_depth; fails closed on any chmod/truncation/depth error. */
static bool chmod_tree_files_ro(const char *dir, int depth) {
    if (depth > 128) return false;
    DIR *d = opendir(dir);
    if (!d) return false;
    char *full = (char *)malloc(4096);
    if (!full) { closedir(d); return false; }
    bool ok = true;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        size_t dl = strlen(dir), nl = strlen(de->d_name);
        if (dl + 1 + nl + 1 > 4096) { ok = false; break; }
        br_path_join(full, 4096, dir, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) { ok = false; break; }
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (!chmod_tree_files_ro(full, depth + 1)) { ok = false; break; }
        } else if (S_ISREG(st.st_mode)) {
            mode_t ro = (st.st_mode & 0777) & ~(mode_t)0222;
            if (chmod(full, ro) != 0) { ok = false; break; }
        }
    }
    free(full);
    closedir(d);
    return ok;
}
#endif

/* ---- Singleflight coalescing for concurrent cold `npm ci` across parallel jobs ---- */
#define BR_NPM_SF_MAX 64
static char   g_npm_sf_keys[BR_NPM_SF_MAX][65];
static size_t g_npm_sf_len = 0;

#ifdef _WIN32
static INIT_ONCE g_npm_sf_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_npm_sf_mu;
static CONDITION_VARIABLE g_npm_sf_cv;
static BOOL CALLBACK init_npm_sf(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_npm_sf_mu);
    InitializeConditionVariable(&g_npm_sf_cv);
    return TRUE;
}
#else
static pthread_mutex_t g_npm_sf_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_npm_sf_cv = PTHREAD_COND_INITIALIZER;
#endif

static bool npm_sf_contains(const char key[65]) {
    for (size_t i = 0; i < g_npm_sf_len; i++) {
        if (strcmp(g_npm_sf_keys[i], key) == 0) return true;
    }
    return false;
}

bool br_npm_ci_has_slot(const char *cache_dir, const char key[65]) {
    if (!cache_dir || !key || !key[0]) return false;
    char store[4096], slot[4096], ready[4096], nm_src[4096];
    br_path_join(store, sizeof(store), cache_dir, "npm-ci-v2");
    br_path_join(slot, sizeof(slot), store, key);
    br_path_join(ready, sizeof(ready), slot, ".bloodrun-npm-ro-ready");
    br_path_join(nm_src, sizeof(nm_src), slot, "node_modules");
    return br_file_exists(ready) && br_dir_exists(nm_src);
}

/* Returns true if caller is the singleflight leader and must run `npm ci` + call br_npm_ci_end().
 * Returns false if another job populated the cache slot while waiting (caller should restore!). */
bool br_npm_ci_begin(const char *cache_dir, const char key[65]) {
    if (!cache_dir || !key || !key[0]) return true;
#ifdef _WIN32
    InitOnceExecuteOnce(&g_npm_sf_once, init_npm_sf, NULL, NULL);
    EnterCriticalSection(&g_npm_sf_mu);
    for (;;) {
        if (br_npm_ci_has_slot(cache_dir, key)) {
            LeaveCriticalSection(&g_npm_sf_mu);
            return false;
        }
        if (npm_sf_contains(key)) {
            SleepConditionVariableCS(&g_npm_sf_cv, &g_npm_sf_mu, INFINITE);
            continue;
        }
        if (g_npm_sf_len < BR_NPM_SF_MAX) {
            memcpy(g_npm_sf_keys[g_npm_sf_len++], key, 65);
        }
        LeaveCriticalSection(&g_npm_sf_mu);
        return true;
    }
#else
    pthread_mutex_lock(&g_npm_sf_mu);
    for (;;) {
        if (br_npm_ci_has_slot(cache_dir, key)) {
            pthread_mutex_unlock(&g_npm_sf_mu);
            return false;
        }
        if (npm_sf_contains(key)) {
            pthread_cond_wait(&g_npm_sf_cv, &g_npm_sf_mu);
            continue;
        }
        if (g_npm_sf_len < BR_NPM_SF_MAX) {
            memcpy(g_npm_sf_keys[g_npm_sf_len++], key, 65);
        }
        pthread_mutex_unlock(&g_npm_sf_mu);
        return true;
    }
#endif
}

void br_npm_ci_end(const char key[65]) {
    if (!key || !key[0]) return;
#ifdef _WIN32
    InitOnceExecuteOnce(&g_npm_sf_once, init_npm_sf, NULL, NULL);
    EnterCriticalSection(&g_npm_sf_mu);
    for (size_t i = 0; i < g_npm_sf_len; i++) {
        if (strcmp(g_npm_sf_keys[i], key) == 0) {
            g_npm_sf_keys[i][0] = '\0';
            if (i + 1 < g_npm_sf_len) memcpy(g_npm_sf_keys[i], g_npm_sf_keys[g_npm_sf_len - 1], 65);
            g_npm_sf_len--;
            break;
        }
    }
    WakeAllConditionVariable(&g_npm_sf_cv);
    LeaveCriticalSection(&g_npm_sf_mu);
#else
    pthread_mutex_lock(&g_npm_sf_mu);
    for (size_t i = 0; i < g_npm_sf_len; i++) {
        if (strcmp(g_npm_sf_keys[i], key) == 0) {
            if (i + 1 < g_npm_sf_len) memcpy(g_npm_sf_keys[i], g_npm_sf_keys[g_npm_sf_len - 1], 65);
            g_npm_sf_len--;
            break;
        }
    }
    pthread_cond_broadcast(&g_npm_sf_cv);
    pthread_mutex_unlock(&g_npm_sf_mu);
#endif
}

bool br_npm_ci_restore_slot(const char *cache_dir, const char key[65], const char *dst_pkg_dir, double *out_ms) {
    if (!br_npm_ci_has_slot(cache_dir, key)) return false;
    double t0 = br_now_ms();
    char store[4096], slot[4096], nm_src[4096], nm_dst[4096];
    br_path_join(store, sizeof(store), cache_dir, "npm-ci-v2");
    br_path_join(slot, sizeof(slot), store, key);
    br_path_join(nm_src, sizeof(nm_src), slot, "node_modules");
    br_path_join(nm_dst, sizeof(nm_dst), dst_pkg_dir, "node_modules");

    br_rm_rf(nm_dst);
    /* On POSIX, cached npm-ci-v2 regular files are 0444/0555 read-only, so same-FS hardlink
     * restore is both zero-copy (~15ms on ext4!) and mutation-proof against cache corruption. */
#ifdef _WIN32
    bool try_hl = false;
#else
    bool try_hl = true;
#endif
    if (!br_copy_tree_fast(nm_src, nm_dst, try_hl, false)) return false;
    if (out_ms) *out_ms = br_now_ms() - t0;
    return true;
}

void br_npm_ci_save(const char *cmd, const char *workdir, const char *cache_dir, const char key[65]) {
    if (!key || !key[0]) return;
    char pkg_rel[4096], pkg_dir[4096];
    if (!parse_npm_ci_target(cmd, workdir, pkg_rel, sizeof(pkg_rel), pkg_dir, sizeof(pkg_dir))) return;
    char nm_src[4096];
    br_path_join(nm_src, sizeof(nm_src), pkg_dir, "node_modules");
    if (!br_dir_exists(nm_src)) return;

    char store[4096], slot[4096], ready[4096];
    br_path_join(store, sizeof(store), cache_dir, "npm-ci-v2");
    br_path_join(slot, sizeof(slot), store, key);
    br_path_join(ready, sizeof(ready), slot, ".bloodrun-npm-ro-ready");
    if (br_file_exists(ready)) return;

    fetch_lock();
    if (!br_file_exists(ready)) {
        br_mkdir_p(store);
        char rnd[9], stage[4096], stage_nm[4096];
        br_random_hex(rnd, 4);
        snprintf(stage, sizeof(stage), "%s.%s.tmp", slot, rnd);
        br_rm_rf(stage);
        br_mkdir_p(stage);
        br_path_join(stage_nm, sizeof(stage_nm), stage, "node_modules");
#ifdef _WIN32
        bool save_hl = false;
#else
        /* On POSIX (same-FS ext4/xfs/btrfs), hardlinking freshly-installed node_modules into the
         * read-only npm-ci-v2 cache avoids copying ~100 MiB synchronously on the critical path! */
        bool save_hl = true;
#endif
        if (br_copy_tree_fast(nm_src, stage_nm, save_hl, false)) {
#ifndef _WIN32
            if (!chmod_tree_files_ro(stage_nm, 0)) {
                br_rm_rf(stage);
                fetch_unlock();
                return;
            }
#endif
            (void)publish_staged_dir(stage, slot, ".bloodrun-npm-ro-ready", false);
        } else {
            br_rm_rf(stage);
        }
    }
    fetch_unlock();
}
