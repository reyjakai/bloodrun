#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "br_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#ifdef __linux__
#include <sched.h>
#endif
#include <sys/stat.h>
#include <unistd.h>
extern char **environ;
#endif

/* ============================================================================
 * Tier 4: Incremental TypeScript (`tsc --incremental`) + Per-File Runtime-Traced
 * Node.js Test Caching & Parallel LPT Test Sharding (br_test_accel.c)
 * ============================================================================ */

static bool is_safe_accel_cmd(const char *cmd) {
    if (!cmd || !*cmd) return false;
    for (const unsigned char *p = (const unsigned char *)cmd; *p; p++) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7f) return false;
        if (c == '&' || c == ';' || c == '|' || c == '>' || c == '<' ||
            c == '`' || c == '$' || c == '(' || c == ')' || c == '"' || c == '\'' ||
            c == '#' || c == '%' || c == '!' || c == '^' || c == '\\' ||
            c == '{' || c == '}' || c == '~' || c == '?' || c == '[' || c == ']') {
            return false;
        }
    }
    return true;
}

static bool is_safe_test_token(const char *s) {
    if (!s || !*s || strlen(s) > 1024) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (!(isalnum(c) || c == '_' || c == '.' || c == '/' || c == ':' ||
              c == '@' || c == '+' || c == '=' || c == '-')) {
            return false;
        }
    }
    return true;
}

static bool split_ws_tokens(const char *s, br_strlist *out) {
    const char *p = s;
    while (*p) {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) break;
        const char *st = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        if (!br_sl_push_n(out, st, (size_t)(p - st))) return false;
    }
    return true;
}

static int cmp_str_accel(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int cmp_kv_accel(const void *a, const void *b) {
    return strcmp(((const br_kv *)a)->key, ((const br_kv *)b)->key);
}

static void append_percent_encoded_url_path(br_strbuf *sb, const char *path) {
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        unsigned char c = *p;
        if (isalnum(c) || c == '/' || c == '-' || c == '_' || c == '.' || c == '~' ||
            (c == ':' && p == (const unsigned char *)path + 1)) {
            br_sb_append_char(sb, (char)c);
        } else {
            char enc[4] = { '%', hex[(c >> 4) & 0xF], hex[c & 0xF], '\0' };
            br_sb_append_str(sb, enc);
        }
    }
}

static bool is_shell_compat(const char *shell) {
    if (!shell || !*shell) return true;
    return br_strcasecmp(shell, "bash") == 0 || br_strcasecmp(shell, "sh") == 0 ||
           br_strcasecmp(shell, "cmd") == 0 || br_strcasecmp(shell, "powershell") == 0 ||
           br_strcasecmp(shell, "pwsh") == 0;
}

#ifdef _WIN32
static INIT_ONCE g_nv_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_nv_cs;
static BOOL CALLBACK init_nv_cs(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_nv_cs);
    return TRUE;
}
#else
static pthread_mutex_t g_nv_mu = PTHREAD_MUTEX_INITIALIZER;
#endif

static void probe_node_version_cached(const br_kvmap *env, const br_strlist *extra_path,
                                      const char *workdir, bool sandbox, bool sandbox_strict, char out[64]) {
    static char g_node_ver[64] = {0};
    static char g_node_key[65] = {0};
    static bool g_has_ver = false;
    br_sha256_ctx kctx; br_sha256_init(&kctx);
    if (extra_path) {
        for (size_t i = 0; i < extra_path->len; i++) {
            br_sha256_update(&kctx, extra_path->items[i], strlen(extra_path->items[i]) + 1);
        }
    }
    if (env) {
#ifdef _WIN32
        const char *pv = br_kv_get_ci(env, "PATH");
#else
        const char *pv = br_kv_get(env, "PATH");
#endif
        if (pv) br_sha256_update(&kctx, pv, strlen(pv) + 1);
    }
    char sb_tag[4] = { sandbox ? '1' : '0', sandbox_strict ? '1' : '0', '\0', '\0' };
    br_sha256_update(&kctx, sb_tag, 2);
    char cur_key[65]; uint8_t kd[32];
    br_sha256_final(&kctx, kd);
    br_hex_encode(kd, 32, cur_key);

#ifdef _WIN32
    InitOnceExecuteOnce(&g_nv_once, init_nv_cs, NULL, NULL);
    EnterCriticalSection(&g_nv_cs);
#else
    pthread_mutex_lock(&g_nv_mu);
#endif
    if (g_has_ver && strcmp(g_node_key, cur_key) == 0) {
        snprintf(out, 64, "%s", g_node_ver);
#ifdef _WIN32
        LeaveCriticalSection(&g_nv_cs);
#else
        pthread_mutex_unlock(&g_nv_mu);
#endif
        return;
    }
#ifdef _WIN32
    LeaveCriticalSection(&g_nv_cs);
#else
    pthread_mutex_unlock(&g_nv_mu);
#endif

    char probed[64] = {0};
    br_exec_req q;
    memset(&q, 0, sizeof(q));
    br_strbuf lg; br_sb_init(&lg);
    q.command = "node -v";
    q.workdir = (workdir && *workdir) ? workdir : ".";
    q.env = env;
    q.extra_path = extra_path;
    q.sandbox = sandbox;
    q.sandbox_strict = sandbox_strict;
    q.timeout_ms = 5000;
    q.out_log = &lg;
    br_exec_res r;
    char e[64] = {0};
    if (br_exec_run(&q, &r, e, sizeof(e)) && r.exit_code == 0 && lg.data && lg.len > 0) {
        size_t n = 0;
        while (n < lg.len && n < sizeof(probed) - 1 && lg.data[n] != '\r' && lg.data[n] != '\n') n++;
        memcpy(probed, lg.data, n);
        probed[n] = '\0';
    }
    br_sb_free(&lg);

    if (probed[0]) {
#ifdef _WIN32
        EnterCriticalSection(&g_nv_cs);
#else
        pthread_mutex_lock(&g_nv_mu);
#endif
        snprintf(g_node_ver, sizeof(g_node_ver), "%s", probed);
        snprintf(g_node_key, sizeof(g_node_key), "%s", cur_key);
        g_has_ver = true;
#ifdef _WIN32
        LeaveCriticalSection(&g_nv_cs);
#else
        pthread_mutex_unlock(&g_nv_mu);
#endif
    }
    snprintf(out, 64, "%s", probed);
}

static bool canon_path_for_prefix(const char *p, char *out, size_t cap);

static bool path_is_same_or_inside(const char *child, const char *parent) {
    if (!child || !*child || !parent || !*parent) return false;
    size_t pl = strlen(parent);
    while (pl > 1 && (parent[pl - 1] == '/' || parent[pl - 1] == '\\') && !(pl == 3 && parent[1] == ':')) pl--;
#ifdef _WIN32
    if (br_strncasecmp(child, parent, pl) != 0) return false;
#else
    if (strncmp(child, parent, pl) != 0) return false;
#endif
    return child[pl] == '\0' || child[pl] == '/' || child[pl] == '\\' || (pl == 1 && (parent[0] == '/' || parent[0] == '\\'));
}

static bool path_equals_os(const char *a, const char *b) {
    if (!a || !b) return false;
#ifdef _WIN32
    return br_strcasecmp(a, b) == 0;
#else
    return strcmp(a, b) == 0;
#endif
}

static bool path_step_parent(char *p) {
    size_t len = strlen(p);
    while (len > 1 && (p[len - 1] == '/' || p[len - 1] == '\\') && !(len == 3 && p[1] == ':')) {
        p[--len] = '\0';
    }
    char *sl = NULL;
    for (char *q = p; *q; q++) {
        if (*q == '/' || *q == '\\') sl = q;
    }
    if (!sl) return false;
    if (sl == p) {
        if (p[1] == '\0') return false;
        p[1] = '\0';
        return true;
    }
#ifdef _WIN32
    if (sl == p + 2 && p[1] == ':') {
        if (p[3] == '\0') return false;
        p[3] = '\0';
        return true;
    }
#endif
    *sl = '\0';
    return true;
}

/* Hash OS/arch + node version + exact allowlisted host env + extra_path + step_env + monorepo lockfiles */
static void compute_accel_env_hash(const char *tag, const char *workspace, const char *workdir,
                                   const char *logical_wd, const char *extra_key,
                                   const br_kvmap *env, const br_strlist *extra_path,
                                   bool sandbox, bool sandbox_strict,
                                   br_strbuf *out_locked_nm_roots,
                                   char out_hex[65]) {
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    const char *plat =
#if defined(_WIN32)
#  if defined(_M_ARM64) || defined(__aarch64__)
        "win-arm64\n";
#  else
        "win-x64\n";
#  endif
#elif defined(__APPLE__)
#  if defined(__aarch64__)
        "macos-arm64\n";
#  else
        "macos-x64\n";
#  endif
#else
#  if defined(__aarch64__)
        "linux-arm64\n";
#  else
        "linux-x64\n";
#  endif
#endif
    br_sha256_update(&ctx, tag, strlen(tag) + 1);
    br_sha256_update(&ctx, plat, strlen(plat));
    char nv[64] = {0};
    probe_node_version_cached(env, extra_path, workdir, sandbox, sandbox_strict, nv);
    if (nv[0]) {
        br_sha256_update(&ctx, "NV:", 3);
        br_sha256_update(&ctx, nv, strlen(nv) + 1);
    }
    /* Hash the EXACT host env allowlist forwarded by br_exec.c:build_merged_env() in deterministic sorted order */
    {
        br_kvmap host_env; br_kv_init(&host_env);
#ifdef _WIN32
        LPCH block = GetEnvironmentStringsA();
        if (block) {
            for (const char *p = block; *p; p += strlen(p) + 1) {
                const char *eq = strchr(p, '=');
                if (eq && eq > p) {
                    char *k = br_strndup(p, (size_t)(eq - p));
                    if (k) {
                        if (br_is_allowed_host_env(k, eq + 1)) br_kv_set_ci(&host_env, k, eq + 1);
                        free(k);
                    }
                }
            }
            FreeEnvironmentStringsA(block);
        }
#else
        if (environ) {
            for (char **e = environ; *e; e++) {
                const char *eq = strchr(*e, '=');
                if (eq && eq > *e) {
                    char *k = br_strndup(*e, (size_t)(eq - *e));
                    if (k) {
                        if (br_is_allowed_host_env(k, eq + 1)) br_kv_set(&host_env, k, eq + 1);
                        free(k);
                    }
                }
            }
        }
#endif
        if (host_env.len > 1) qsort(host_env.items, host_env.len, sizeof(br_kv), cmp_kv_accel);
        for (size_t hi = 0; hi < host_env.len; hi++) {
            br_sha256_update(&ctx, "HE:", 3);
            br_sha256_update(&ctx, host_env.items[hi].key, strlen(host_env.items[hi].key) + 1);
            br_sha256_update(&ctx, host_env.items[hi].val, strlen(host_env.items[hi].val) + 1);
        }
        br_kv_free(&host_env);
    }
    if (logical_wd) br_sha256_update(&ctx, logical_wd, strlen(logical_wd) + 1);
    if (extra_key) br_sha256_update(&ctx, extra_key, strlen(extra_key) + 1);

    bool is_node_test_v4 = tag && strcmp(tag, "node-test-v4") == 0;
    /* Walk workdir up through ALL intermediate monorepo parent directories to workspace (inclusive) */
    static const char *lock_files[] = {
        "package-lock.json", "npm-shrinkwrap.json", "yarn.lock",
        "pnpm-lock.yaml", "bun.lock", "bun.lockb", "node_modules/.package-lock.json",
        NULL
    };
    char ws_c[4096] = {0}, cur[4096] = {0};
    if (workspace && *workspace) {
        if (!canon_path_for_prefix(workspace, ws_c, sizeof(ws_c))) snprintf(ws_c, sizeof(ws_c), "%s", workspace);
    }
    if (workdir && *workdir) {
        if (!canon_path_for_prefix(workdir, cur, sizeof(cur))) snprintf(cur, sizeof(cur), "%s", workdir);
    } else if (ws_c[0]) {
        snprintf(cur, sizeof(cur), "%s", ws_c);
    }
    bool visited_ws = false;
    for (int depth = 0; depth < 32 && cur[0]; depth++) {
        if (ws_c[0] && path_equals_os(cur, ws_c)) visited_ws = true;
        char depth_tag[32];
        snprintf(depth_tag, sizeof(depth_tag), "LD:%d:", depth);
        bool dir_has_lock = false;
        if (!is_node_test_v4) {
            for (int l = 0; lock_files[l]; l++) {
                char lp[4096], lh[65];
                br_path_join(lp, sizeof(lp), cur, lock_files[l]);
                if (br_sha256_file(lp, lh)) {
                    dir_has_lock = true;
                    br_sha256_update(&ctx, depth_tag, strlen(depth_tag));
                    br_sha256_update(&ctx, lock_files[l], strlen(lock_files[l]) + 1);
                    br_sha256_update(&ctx, lh, 64);
                }
            }
        }
        bool dir_has_patches = false;
        {
            char pp[4096], ph[65];
            br_path_join(pp, sizeof(pp), cur, "package.json");
            if (br_sha256_file(pp, ph)) {
                br_sha256_update(&ctx, depth_tag, strlen(depth_tag));
                br_sha256_update(&ctx, "package.json", 13);
                br_sha256_update(&ctx, ph, 64);
            }
            char patches_p[4096];
            br_path_join(patches_p, sizeof(patches_p), cur, "patches");
            if (br_dir_exists(patches_p)) dir_has_patches = true;
        }
        if (out_locked_nm_roots && dir_has_lock && !dir_has_patches) {
            char nm_p[4096];
            br_path_join(nm_p, sizeof(nm_p), cur, "node_modules");
            if (out_locked_nm_roots->len > 0) br_sb_append_char(out_locked_nm_roots, '\n');
            br_sb_append_str(out_locked_nm_roots, nm_p);
        }
        if (visited_ws) break;
        if (ws_c[0] && !path_is_same_or_inside(cur, ws_c)) break;
        if (!path_step_parent(cur)) break;
        if (ws_c[0] && !path_is_same_or_inside(cur, ws_c)) break;
    }
    if (!visited_ws && ws_c[0]) {
        bool ws_has_lock = false;
        if (!is_node_test_v4) {
            for (int l = 0; lock_files[l]; l++) {
                char lp[4096], lh[65];
                br_path_join(lp, sizeof(lp), ws_c, lock_files[l]);
                if (br_sha256_file(lp, lh)) {
                    ws_has_lock = true;
                    br_sha256_update(&ctx, "LD:ws:", 6);
                    br_sha256_update(&ctx, lock_files[l], strlen(lock_files[l]) + 1);
                    br_sha256_update(&ctx, lh, 64);
                }
            }
        }
        char pp[4096], ph[65];
        br_path_join(pp, sizeof(pp), ws_c, "package.json");
        if (br_sha256_file(pp, ph)) {
            br_sha256_update(&ctx, "LD:ws:", 6);
            br_sha256_update(&ctx, "package.json", 13);
            br_sha256_update(&ctx, ph, 64);
        }
        char patches_p[4096];
        br_path_join(patches_p, sizeof(patches_p), ws_c, "patches");
        bool ws_has_patches = br_dir_exists(patches_p);
        if (out_locked_nm_roots && ws_has_lock && !ws_has_patches) {
            char nm_p[4096];
            br_path_join(nm_p, sizeof(nm_p), ws_c, "node_modules");
            if (out_locked_nm_roots->len > 0) br_sb_append_char(out_locked_nm_roots, '\n');
            br_sb_append_str(out_locked_nm_roots, nm_p);
        }
    }

    if (extra_path) {
        for (size_t i = 0; i < extra_path->len; i++) {
            br_sha256_update(&ctx, "P:", 2);
            br_sha256_update(&ctx, extra_path->items[i], strlen(extra_path->items[i]) + 1);
        }
    }
    if (env && env->len > 0) {
        br_kv *sorted = (br_kv *)malloc(env->len * sizeof(br_kv));
        if (sorted) {
            memcpy(sorted, env->items, env->len * sizeof(br_kv));
            qsort(sorted, env->len, sizeof(br_kv), cmp_kv_accel);
            bool is_tsc = tag && strncmp(tag, "tsbuild-", 8) == 0;
            for (size_t i = 0; i < env->len; i++) {
                if (strcmp(sorted[i].key, "GITHUB_WORKSPACE") == 0) continue;
                if (strcmp(sorted[i].key, "RUNNER_TOOL_CACHE") == 0) continue;
                if (strcmp(sorted[i].key, "RUNNER_TEMP") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_SHA") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_RUN_ID") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_RUN_NUMBER") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_ACTOR") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_EVENT_PATH") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_SERVER_URL") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_API_URL") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_GRAPHQL_URL") == 0) continue;
                if (strcmp(sorted[i].key, "BLOODRUN_ARTIFACTS_DIR") == 0) continue;
                if (strcmp(sorted[i].key, "BLOODRUN_SELF") == 0) continue;
                if (strcmp(sorted[i].key, "BLOODRUN_REAL_GH") == 0) continue;
                if (is_tsc && strcmp(sorted[i].key, "GITHUB_REF") == 0) continue;
                if (is_tsc && strcmp(sorted[i].key, "GITHUB_REF_NAME") == 0) continue;
                br_sha256_update(&ctx, sorted[i].key, strlen(sorted[i].key) + 1);
                br_sha256_update(&ctx, sorted[i].val, strlen(sorted[i].val) + 1);
            }
            free(sorted);
        }
    }
    uint8_t dig[32];
    br_sha256_final(&ctx, dig);
    br_hex_encode(dig, 32, out_hex);
}

/* Read `scripts.<name>` from `<workdir>/package.json`; bail if `pre<name>` or `post<name>` hooks exist! */
static bool read_pkg_script(const char *workdir, const char *script_name, char *out, size_t cap) {
    char ppath[4096];
    br_path_join(ppath, sizeof(ppath), workdir, "package.json");
    if (!br_file_exists(ppath)) return false;
    size_t len = 0;
    char *raw = br_read_file_safe_regular(ppath, 2 * 1024 * 1024, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }
    const br_jval *scripts = br_json_get(jv, "scripts");
    bool ok = false;
    if (scripts && scripts->type == BR_J_OBJ && strlen(script_name) < 500) {
        char pre_k[512], post_k[512];
        snprintf(pre_k, sizeof(pre_k), "pre%s", script_name);
        snprintf(post_k, sizeof(post_k), "post%s", script_name);
        if (!br_json_get(scripts, pre_k) && !br_json_get(scripts, post_k)) {
            const br_jval *sv = br_json_get(scripts, script_name);
            if (sv && sv->type == BR_J_STR && sv->sval && sv->slen > 0 && sv->slen < cap &&
                memchr(sv->sval, 0, sv->slen) == NULL) {
                snprintf(out, cap, "%s", sv->sval);
                ok = true;
            }
        }
    }
    br_json_free(jv);
    return ok;
}

/* ============================================================================
 * Part 1: Incremental TypeScript Accelerator (`tsc --noEmit --incremental`)
 * Copies cached `.tsbuildinfo` INTO `<workdir>/.bloodrun.<rnd>.tsbuildinfo`
 * so relative paths stay 100% portable across isolated workspaces & concurrent jobs!
 * ============================================================================ */

static bool accel_is_symlink_or_reparse(const char *path);
static bool accel_has_symlink_component(const char *workspace, const char *rel);

static bool strip_jsonc_comments(const char *src, size_t len, br_strbuf *out) {
    br_strbuf p1; br_sb_init(&p1);
    bool in_str = false;
    for (size_t i = 0; i < len; ) {
        char c = src[i];
        if (in_str) {
            br_sb_append_char(&p1, c);
            if (c == '\\' && i + 1 < len) {
                br_sb_append_char(&p1, src[i + 1]);
                i += 2;
                continue;
            }
            if (c == '"') in_str = false;
            i++;
            continue;
        }
        if (c == '"') {
            in_str = true;
            br_sb_append_char(&p1, c);
            i++;
            continue;
        }
        if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') i++;
            continue;
        }
        if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            bool closed = false;
            while (i + 1 < len) {
                if (src[i] == '*' && src[i + 1] == '/') { i += 2; closed = true; break; }
                i++;
            }
            if (!closed) { br_sb_free(&p1); return false; }
            br_sb_append_char(&p1, ' ');
            continue;
        }
        br_sb_append_char(&p1, c);
        i++;
    }
    if (in_str) { br_sb_free(&p1); return false; }

    /* Pass 2: strip trailing commas before `}` or `]` outside strings */
    const char *d = p1.data ? p1.data : "";
    size_t n = p1.len;
    in_str = false;
    for (size_t i = 0; i < n; ) {
        char c = d[i];
        if (in_str) {
            br_sb_append_char(out, c);
            if (c == '\\' && i + 1 < n) {
                br_sb_append_char(out, d[i + 1]);
                i += 2;
                continue;
            }
            if (c == '"') in_str = false;
            i++;
            continue;
        }
        if (c == '"') {
            in_str = true;
            br_sb_append_char(out, c);
            i++;
            continue;
        }
        if (c == ',') {
            size_t j = i + 1;
            while (j < n && (d[j] == ' ' || d[j] == '\t' || d[j] == '\r' || d[j] == '\n')) j++;
            if (j < n && (d[j] == '}' || d[j] == ']')) {
                i++;
                continue;
            }
        }
        br_sb_append_char(out, c);
        i++;
    }
    br_sb_free(&p1);
    return true;
}

static bool tsconfig_inspect_noemit_chain(const char *workdir, const char *base_dir,
                                          const char *cfg_rel, int depth,
                                          bool *out_noemit, br_strbuf *out_chain_h) {
    if (!workdir || !base_dir || !cfg_rel || !*cfg_rel || depth > 4) return false;
    /* Require relative path (never follow absolute paths or drive letters outside workdir) */
    if (cfg_rel[0] == '/' || cfg_rel[0] == '\\' ||
        (isalpha((unsigned char)cfg_rel[0]) && cfg_rel[1] == ':')) {
        return false;
    }
    char cand[4096];
    br_path_join(cand, sizeof(cand), base_dir, cfg_rel);
    if (br_dir_exists(cand)) {
        char cand2[4096];
        br_path_join(cand2, sizeof(cand2), cand, "tsconfig.json");
        snprintf(cand, sizeof(cand), "%s", cand2);
    } else if (!br_file_exists(cand)) {
        size_t cl = strlen(cand);
        if (cl < 5 || br_strcasecmp(cand + cl - 5, ".json") != 0) {
            if (cl + 5 < sizeof(cand)) {
                snprintf(cand + cl, sizeof(cand) - cl, ".json");
            }
        }
    }
    if (!br_file_exists(cand) || accel_is_symlink_or_reparse(cand)) return false;

    char wd_c[4096] = {0}, cand_c[4096] = {0};
    if (!canon_path_for_prefix(workdir, wd_c, sizeof(wd_c))) return false;
    if (!canon_path_for_prefix(cand, cand_c, sizeof(cand_c))) return false;
    if (!path_is_same_or_inside(cand_c, wd_c)) return false;
    size_t wlen = strlen(wd_c);
    if (cand_c[wlen] != '/' || cand_c[wlen + 1] == '\0') return false;
    const char *rel_wd = cand_c + wlen + 1;
    if (accel_has_symlink_component(workdir, rel_wd)) return false;

    char h[65] = {0};
    if (!br_sha256_file(cand, h)) return false;
    if (out_chain_h) {
        br_sb_append_str(out_chain_h, rel_wd);
        br_sb_append_char(out_chain_h, '=');
        br_sb_append_str(out_chain_h, h);
        br_sb_append_char(out_chain_h, '\n');
    }

    size_t rlen = 0;
    char *raw = br_read_file_safe_regular(cand, 512 * 1024, &rlen);
    if (!raw) return false;
    br_strbuf clean; br_sb_init(&clean);
    bool sok = strip_jsonc_comments(raw, rlen, &clean);
    free(raw);
    if (!sok) { br_sb_free(&clean); return false; }
    br_jval *jv = br_json_parse(clean.data ? clean.data : "", clean.len);
    br_sb_free(&clean);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }

    /* Follow relative `./` or `../` extends chain first so child overrides parent */
    const br_jval *ext = br_json_get(jv, "extends");
    if (ext) {
        if (ext->type != BR_J_STR || !ext->sval ||
            !(strncmp(ext->sval, "./", 2) == 0 || strncmp(ext->sval, "../", 3) == 0)) {
            br_json_free(jv);
            return false;
        }
        char pdir[4096];
        snprintf(pdir, sizeof(pdir), "%s", cand);
        char *sl = strrchr(pdir, '/');
#ifdef _WIN32
        char *bsl = strrchr(pdir, '\\');
        if (bsl && (!sl || bsl > sl)) sl = bsl;
#endif
        if (!sl) { br_json_free(jv); return false; }
        *sl = '\0';
        if (!tsconfig_inspect_noemit_chain(workdir, pdir, ext->sval, depth + 1, out_noemit, out_chain_h)) {
            br_json_free(jv);
            return false;
        }
    }

    const br_jval *co = br_json_get(jv, "compilerOptions");
    if (co) {
        if (co->type != BR_J_OBJ) { br_json_free(jv); return false; }
        const br_jval *pl = br_json_get(co, "plugins");
        if (pl && pl->type != BR_J_NULL && !(pl->type == BR_J_ARR && pl->len == 0)) {
            br_json_free(jv);
            return false;
        }
        const br_jval *tbf = br_json_get(co, "tsBuildInfoFile");
        if (tbf && tbf->type != BR_J_NULL) { br_json_free(jv); return false; }
        static const char *forbid_true[] = { "incremental", "composite", "emitDeclarationOnly", "watch", NULL };
        for (int fi = 0; forbid_true[fi]; fi++) {
            const br_jval *fv = br_json_get(co, forbid_true[fi]);
            if (fv && fv->type == BR_J_BOOL && fv->bval) { br_json_free(jv); return false; }
        }
        const br_jval *ne = br_json_get(co, "noEmit");
        if (ne) {
            if (ne->type != BR_J_BOOL) { br_json_free(jv); return false; }
            if (out_noemit) *out_noemit = ne->bval;
        }
    }
    br_json_free(jv);
    return true;
}

static bool is_pnpm_builtin_subcmd_c(const char *s, size_t len) {
    static const char *builtins[] = {
        "install", "i", "add", "remove", "rm", "update", "up", "run", "exec", "dlx",
        "store", "env", "config", "publish", "pack", "init", "create", "link", "unlink",
        "list", "ls", "why", "outdated", "audit", "prune", "rebuild", "setup", "server",
        "start", "stop", "restart", "test", "help", "patch", "deploy", NULL
    };
    for (int i = 0; builtins[i]; i++) {
        if (strlen(builtins[i]) == len && br_strncasecmp(s, builtins[i], len) == 0) return true;
    }
    return false;
}

static bool extract_tsc_args(const char *cmd, const char *workdir, char *out_args, size_t cap,
                             br_strbuf *out_chain_h) {
    if (!is_safe_accel_cmd(cmd)) return false;
    char resolved[2048];
    const char *c = cmd;
    while (*c == ' ' || *c == '\t') c++;

    const char *sn = NULL;
    if (strncmp(c, "npm run ", 8) == 0) sn = c + 8;
    else if (strncmp(c, "pnpm run ", 9) == 0) sn = c + 9;
    else if (strncmp(c, "yarn run ", 9) == 0) sn = c + 9;
    else if (strncmp(c, "pnpm ", 5) == 0) {
        const char *cand = c + 5;
        while (*cand == ' ' || *cand == '\t') cand++;
        size_t clen = strlen(cand);
        while (clen > 0 && (cand[clen - 1] == ' ' || cand[clen - 1] == '\t')) clen--;
        bool single_tok = clen > 0 && clen < 200 && cand[0] != '-';
        for (size_t ci = 0; ci < clen && single_tok; ci++) {
            if (cand[ci] == ' ' || cand[ci] == '\t') single_tok = false;
        }
        if (single_tok && !is_pnpm_builtin_subcmd_c(cand, clen)) sn = cand;
    }
    if (sn) {
        while (*sn == ' ' || *sn == '\t') sn++;
        size_t slen = strlen(sn);
        while (slen > 0 && (sn[slen - 1] == ' ' || sn[slen - 1] == '\t')) slen--;
        if (slen == 0 || slen >= 200) return false;
        char ev[200];
        memcpy(ev, sn, slen);
        ev[slen] = '\0';
        for (size_t pi = 0; pi < slen; pi++) {
            if (ev[pi] == ' ' || ev[pi] == '\t') return false;
        }
        if (!read_pkg_script(workdir, ev, resolved, sizeof(resolved))) return false;
        if (!is_safe_accel_cmd(resolved)) return false;
        c = resolved;
        while (*c == ' ' || *c == '\t') c++;
    }

    const char *args = NULL;
    static const char *prefixes[] = {
        "npm exec -- tsc", "pnpm exec -- tsc", "pnpm exec tsc",
        "npx --no-install tsc", "npx tsc", "yarn tsc", "tsc", NULL
    };
    for (int pi = 0; prefixes[pi]; pi++) {
        size_t plen = strlen(prefixes[pi]);
        if (strncmp(c, prefixes[pi], plen) == 0 &&
            (c[plen] == '\0' || c[plen] == ' ' || c[plen] == '\t')) {
            args = c + plen;
            while (*args == ' ' || *args == '\t') args++;
            break;
        }
    }
    if (!args) return false;

    /* Tokenize and check `--noEmit` or tsconfig `"noEmit": true`, rejecting emitting/incompatible flags */
    br_strlist toks; br_sl_init(&toks);
    if (!split_ws_tokens(args, &toks)) { br_sl_free(&toks); return false; }
    bool has_no_emit = false;
    bool has_positional = false;
    bool safe = true;
    char proj_cfg[1024] = "tsconfig.json";
    for (size_t i = 0; i < toks.len; i++) {
        const char *t = toks.items[i];
        /* Reject TypeScript `@file` response files (can expand arbitrary forbidden flags at runtime!) */
        if (t[0] == '@') { safe = false; break; }
        /* TypeScript CLI accepts BOTH `-flag` and `--flag` case-insensitively! */
        const char *opt = NULL;
        if (t[0] == '-' && t[1] == '-') opt = t + 2;
        else if (t[0] == '-' && t[1] != '\0') opt = t + 1;
        if (!opt) {
            has_positional = true;
            continue;
        }
        if (br_strcasecmp(opt, "p") == 0 || br_strcasecmp(opt, "project") == 0) {
            if (i + 1 >= toks.len) { safe = false; break; }
            snprintf(proj_cfg, sizeof(proj_cfg), "%s", toks.items[++i]);
        } else if (br_strncasecmp(opt, "project=", 8) == 0) {
            snprintf(proj_cfg, sizeof(proj_cfg), "%s", opt + 8);
        } else if (br_strncasecmp(opt, "p=", 2) == 0) {
            snprintf(proj_cfg, sizeof(proj_cfg), "%s", opt + 2);
        } else if (br_strcasecmp(opt, "noEmit") == 0) {
            if (i + 1 < toks.len && br_strcasecmp(toks.items[i + 1], "false") == 0) {
                safe = false;
                break;
            }
            if (i + 1 < toks.len && br_strcasecmp(toks.items[i + 1], "true") == 0) i++;
            has_no_emit = true;
        } else if (br_strcasecmp(opt, "noEmit=true") == 0) {
            has_no_emit = true;
        } else if (br_strncasecmp(opt, "noEmit=", 7) == 0 ||
                   br_strcasecmp(opt, "i") == 0 || br_strcasecmp(opt, "incremental") == 0 ||
                   br_strncasecmp(opt, "incremental=", 12) == 0 ||
                   br_strcasecmp(opt, "tsBuildInfoFile") == 0 || br_strncasecmp(opt, "tsBuildInfoFile=", 16) == 0 ||
                   br_strcasecmp(opt, "w") == 0 || br_strcasecmp(opt, "watch") == 0 ||
                   br_strncasecmp(opt, "watch=", 6) == 0 ||
                   br_strcasecmp(opt, "b") == 0 || br_strcasecmp(opt, "build") == 0 ||
                   br_strcasecmp(opt, "composite") == 0 || br_strncasecmp(opt, "composite=", 10) == 0 ||
                   br_strcasecmp(opt, "init") == 0 ||
                   br_strcasecmp(opt, "showConfig") == 0 || br_strcasecmp(opt, "listFilesOnly") == 0 ||
                   br_strcasecmp(opt, "noEmitOnError") == 0 || br_strncasecmp(opt, "noEmitOnError=", 14) == 0 ||
                   br_strcasecmp(opt, "emitDeclarationOnly") == 0 || br_strncasecmp(opt, "emitDeclarationOnly=", 20) == 0 ||
                   br_strcasecmp(opt, "d") == 0 || br_strcasecmp(opt, "declaration") == 0 || br_strncasecmp(opt, "declaration=", 12) == 0 ||
                   br_strcasecmp(opt, "outDir") == 0 || br_strncasecmp(opt, "outDir=", 7) == 0 ||
                   br_strcasecmp(opt, "outFile") == 0 || br_strncasecmp(opt, "outFile=", 8) == 0) {
            safe = false;
            break;
        }
    }
    br_sl_free(&toks);
    if (!safe || strlen(args) >= cap) return false;

    if (!has_positional) {
        char check_p[4096];
        bool has_cfg_file = false;
        if (br_resolve_confined_path(workdir, proj_cfg, check_p, sizeof(check_p))) {
            if (br_file_exists(check_p)) has_cfg_file = true;
            else if (br_dir_exists(check_p)) {
                char cp2[4096];
                br_path_join(cp2, sizeof(cp2), check_p, "tsconfig.json");
                if (br_file_exists(cp2)) has_cfg_file = true;
            }
        }
        if (!has_no_emit) {
            bool cfg_noemit = false;
            if (!has_cfg_file || !tsconfig_inspect_noemit_chain(workdir, workdir, proj_cfg, 0, &cfg_noemit, out_chain_h) || !cfg_noemit) {
                return false;
            }
        } else if (has_cfg_file) {
            bool cfg_noemit = false;
            if (!tsconfig_inspect_noemit_chain(workdir, workdir, proj_cfg, 0, &cfg_noemit, out_chain_h)) {
                return false;
            }
        }
    } else if (!has_no_emit) {
        return false;
    }

    snprintf(out_args, cap, "%s", args);
    return true;
}

bool br_accel_is_tsc_cmd(const char *cmd, const char *workdir) {
    if (!cmd || !workdir) return false;
    char tsc_args[2048];
    if (!extract_tsc_args(cmd, workdir, tsc_args, sizeof(tsc_args), NULL)) return false;
    char tsc_bin[4096];
#ifdef _WIN32
    br_path_join(tsc_bin, sizeof(tsc_bin), workdir, "node_modules\\.bin\\tsc.cmd");
#else
    br_path_join(tsc_bin, sizeof(tsc_bin), workdir, "node_modules/.bin/tsc");
#endif
    return br_file_exists(tsc_bin);
}

int br_accel_tsc_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->use_cache || !req->cmd || !req->workdir || !req->cache_dir || !req->cache_dir[0]) return 0;
    if (req->sandbox_strict) return 0; /* never share .tsbuildinfo cache on untrusted fork PRs */
    if (!is_shell_compat(req->shell)) return 0;
    if (err && err_cap > 0) err[0] = '\0';
    char tsc_args[2048];
    br_strbuf chain_h; br_sb_init(&chain_h);
    if (!extract_tsc_args(req->cmd, req->workdir, tsc_args, sizeof(tsc_args), &chain_h)) {
        br_sb_free(&chain_h);
        return 0;
    }

    char tsc_bin[4096];
#ifdef _WIN32
    bool posix_sh = req->shell && (br_strcasecmp(req->shell, "bash") == 0 || br_strcasecmp(req->shell, "sh") == 0);
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, posix_sh ? "node_modules/.bin/tsc" : "node_modules\\.bin\\tsc.cmd");
#else
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, "node_modules/.bin/tsc");
#endif
    if (!br_file_exists(tsc_bin)) { br_sb_free(&chain_h); return 0; }

    char ts_key[65];
    char ts_pkg[4096], ts_ver_h[65] = {0}, tsconfig_p[4096], tsconfig_h[65] = {0}, base_ts_p[4096], base_ts_h[65] = {0}, custom_ts_h[65] = {0};
    br_path_join(ts_pkg, sizeof(ts_pkg), req->workdir, "node_modules/typescript/package.json");
    (void)br_sha256_file(ts_pkg, ts_ver_h);
    br_path_join(tsconfig_p, sizeof(tsconfig_p), req->workdir, "tsconfig.json");
    (void)br_sha256_file(tsconfig_p, tsconfig_h);
    if (req->workspace && req->workspace[0]) {
        br_path_join(base_ts_p, sizeof(base_ts_p), req->workspace, "tsconfig.base.json");
        (void)br_sha256_file(base_ts_p, base_ts_h);
    }
    /* Hash custom -p/--project tsconfig file if specified */
    {
        br_strlist atoks; br_sl_init(&atoks);
        if (split_ws_tokens(tsc_args, &atoks)) {
            for (size_t ti = 0; ti < atoks.len; ti++) {
                const char *at = atoks.items[ti];
                const char *aopt = NULL;
                if (at[0] == '-' && at[1] == '-') aopt = at + 2;
                else if (at[0] == '-' && at[1] != '\0') aopt = at + 1;
                const char *proj = NULL;
                if (aopt && (br_strcasecmp(aopt, "p") == 0 || br_strcasecmp(aopt, "project") == 0) && ti + 1 < atoks.len) {
                    proj = atoks.items[++ti];
                } else if (aopt && br_strncasecmp(aopt, "project=", 8) == 0) {
                    proj = aopt + 8;
                } else if (aopt && br_strncasecmp(aopt, "p=", 2) == 0) {
                    proj = aopt + 2;
                }
                if (proj && *proj) {
                    char cp[4096];
                    if (br_resolve_confined_path(req->workdir, proj, cp, sizeof(cp))) {
                        if (br_dir_exists(cp)) {
                            char cp2[4096];
                            br_path_join(cp2, sizeof(cp2), cp, "tsconfig.json");
                            (void)br_sha256_file(cp2, custom_ts_h);
                        } else {
                            (void)br_sha256_file(cp, custom_ts_h);
                        }
                    }
                }
            }
        }
        br_sl_free(&atoks);
    }
    br_strbuf key_extra; br_sb_init(&key_extra);
    br_sb_append_fmt(&key_extra, "%s::%s::%s::%s::%s::%s::%s",
                     req->job_id ? req->job_id : "",
                     ts_ver_h, tsconfig_h, base_ts_h, custom_ts_h,
                     chain_h.data ? chain_h.data : "", tsc_args);
    br_sb_free(&chain_h);
    compute_accel_env_hash("tsbuild-v4", req->workspace, req->workdir, req->logical_wd,
                           key_extra.data ? key_extra.data : "", req->env, req->extra_path,
                           req->sandbox, req->sandbox_strict, NULL, ts_key);
    br_sb_free(&key_extra);

    char ts_dir[4096], cached_info[4096], local_info[4096], local_name[64], rnd_id[9];
    br_random_hex(rnd_id, 4);
    snprintf(local_name, sizeof(local_name), ".bloodrun.%s.tsbuildinfo", rnd_id);
    br_path_join(ts_dir, sizeof(ts_dir), req->cache_dir, "tsbuild");
    char fname[96];
    snprintf(fname, sizeof(fname), "%s.tsbuildinfo", ts_key);
    br_path_join(cached_info, sizeof(cached_info), ts_dir, fname);
    br_path_join(local_info, sizeof(local_info), req->workdir, local_name);

    br_rm_rf(local_info);
    if (br_file_exists(cached_info)) {
        (void)br_copy_file_fast(cached_info, local_info, false);
    }

    br_strbuf full_cmd; br_sb_init(&full_cmd);
#ifdef _WIN32
    bool win_bash = req->shell && (br_strcasecmp(req->shell, "bash") == 0 || br_strcasecmp(req->shell, "sh") == 0);
    if (win_bash) br_sb_append_fmt(&full_cmd, "./node_modules/.bin/tsc --incremental --tsBuildInfoFile %s", local_name);
    else br_sb_append_fmt(&full_cmd, "node_modules\\.bin\\tsc.cmd --incremental --tsBuildInfoFile %s", local_name);
#else
    br_sb_append_fmt(&full_cmd, "./node_modules/.bin/tsc --incremental --tsBuildInfoFile %s", local_name);
#endif
    if (tsc_args[0]) {
        br_sb_append_char(&full_cmd, ' ');
        br_sb_append_str(&full_cmd, tsc_args);
    }

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = full_cmd.data;
    ereq.shell = req->shell;
    ereq.workdir = req->workdir;
    ereq.workspace = req->workspace;
    ereq.env = req->env;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = req->timeout_ms;
    ereq.sandbox = req->sandbox;
    ereq.sandbox_strict = req->sandbox_strict;
    ereq.stream_live = req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.cancel_file = req->cancel_file;
    ereq.event_path = req->event_path;
    ereq.out_env = req->out_env;
    ereq.out_path = req->out_path;
    ereq.out_outputs = req->out_outputs;
    ereq.out_state = req->out_state;
    ereq.out_summary = req->out_summary;
    ereq.out_masks = req->out_masks;
    ereq.out_log = req->out_log;

    br_exec_res eres;
    bool ran = br_exec_run(&ereq, &eres, err, err_cap);
    br_sb_free(&full_cmd);

    bool ok = ran && eres.exit_code == 0;
    if (ok && br_file_exists(local_info) && br_mkdir_p(ts_dir)) {
        char rnd[9], tmp[4128];
        br_random_hex(rnd, 4);
        snprintf(tmp, sizeof(tmp), "%s.%s.tmp", cached_info, rnd);
        if (br_copy_file_fast(local_info, tmp, false)) {
#ifdef _WIN32
            if (!MoveFileExA(tmp, cached_info, MOVEFILE_REPLACE_EXISTING)) br_rm_rf(tmp);
#else
            if (rename(tmp, cached_info) != 0) br_rm_rf(tmp);
#endif
        } else {
            br_rm_rf(tmp);
        }
    }
    br_rm_rf(local_info);

    if (!ok && ran && !err[0]) {
        snprintf(err, err_cap, "tsc exited with code %d%s", eres.exit_code, eres.timed_out ? " (timed out)" : "");
    }
    if (out_ok) *out_ok = ok;
    if (out_ms) *out_ms = eres.elapsed_ms;
    return 1;
}

/* ============================================================================
 * Part 2: Per-File Runtime-Traced `node --test` Cache + Parallel LPT Sharding
 * ============================================================================ */

static const char *BR_DEP_TRACER_MJS =
    "import fs from 'node:fs';\n"
    "import module, { createRequire } from 'node:module';\n"
    "import path from 'node:path';\n"
    "import { fileURLToPath } from 'node:url';\n"
    "import cp from 'node:child_process';\n"
    "import { AsyncLocalStorage } from 'node:async_hooks';\n"
    "const origAppendGlobal = fs.appendFileSync.bind(fs);\n"
    "/* ---- Tier 5: Sub-file test-case sharding for large node:test files ---- */\n"
    "const subRaw = process.env.BR_SUBSHARD;\n"
    "const subTgt = process.env.BR_SUBSHARD_TARGET;\n"
    "const subMeta = process.env.BR_SUBSHARD_META;\n"
    "if (subRaw && subTgt && !(process.execArgv || []).includes('--test')) {\n"
    "  const isWinS = process.platform === 'win32';\n"
    "  const normP = p => {\n"
    "    let r = path.resolve(p);\n"
    "    try { r = fs.realpathSync(r); } catch {}\n"
    "    return isWinS ? r.toLowerCase() : r;\n"
    "  };\n"
    "  const match = !!process.argv[1] && (normP(process.argv[1]) === normP(subTgt));\n"
    "  if (match) {\n"
    "    delete process.env.BR_SUBSHARD;\n"
    "    delete process.env.BR_SUBSHARD_TARGET;\n"
    "    delete process.env.BR_SUBSHARD_META;\n"
    "    const parts = subRaw.split('/');\n"
    "    const sIdx = Number(parts[0]), sTot = Number(parts[1]);\n"
    "    if (Number.isInteger(sIdx) && Number.isInteger(sTot) && sTot >= 2 && sIdx >= 0 && sIdx < sTot && typeof module.registerHooks === 'function') {\n"
    "      try {\n"
    "        const req = createRequire(import.meta.url);\n"
    "        const nt = req('node:test');\n"
    "        const nameCounts = new Map();\n"
    "        const fnvHash = s => {\n"
    "          let h = 2166136261 >>> 0;\n"
    "          for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }\n"
    "          return h >>> 0;\n"
    "        };\n"
    "        let hookNoted = false;\n"
    "        const noteHook = () => {\n"
    "          if (hookNoted) return;\n"
    "          hookNoted = true;\n"
    "          if (subMeta) { origAppendGlobal(subMeta, 'HAS_HOOKS:1\\n'); }\n"
    "        };\n"
    "        for (const h of ['before','after','beforeEach','afterEach','describe','suite']) {\n"
    "          if (typeof nt[h] === 'function') {\n"
    "            const origH = nt[h];\n"
    "            const wh = function(...a) { noteHook(); return origH.apply(this, a); };\n"
    "            for (const pk of Object.keys(origH)) { try { wh[pk] = origH[pk]; } catch {} }\n"
    "            for (const pk of ['skip','only','todo']) {\n"
    "              if (typeof origH[pk] === 'function') {\n"
    "                const op = origH[pk];\n"
    "                try { wh[pk] = function(...a) { noteHook(); return op.apply(this, a); }; } catch {}\n"
    "              }\n"
    "            }\n"
    "            nt[h] = wh;\n"
    "          }\n"
    "        }\n"
        "        const inTestAls = new AsyncLocalStorage();\n"
        "        let callIdx = 0;\n"
        "        let subSig1 = 2166136261 >>> 0;\n"
        "        let subSig2 = 2166136261 >>> 0;\n"
        "        const wrapLeaf = (origFn) => {\n"
        "          const fn = function(...a) {\n"
        "            /* Never re-shard nested test() calls inside an already-selected test (sync, async/await, or callback!) */\n"
        "            if (inTestAls.getStore()) return origFn.apply(this, a);\n"
        "            for (const x of a) { if (x && typeof x === 'object' && x.concurrency) noteHook(); }\n"
        "            /* Hash deterministic registration index (not runtime-varying name!) so every test runs on exactly 1 shard! */\n"
        "            const regIdx = callIdx++;\n"
        "            const tName = (typeof a[0] === 'string') ? a[0] : '';\n"
        "            const stk = (new Error().stack || '').split('\\n')[2] || '';\n"
        "            const sigEntry = regIdx + '\\0' + tName + '\\0' + stk + '\\n';\n"
        "            for (let si = 0; si < sigEntry.length; si++) {\n"
        "              const ch = sigEntry.charCodeAt(si);\n"
        "              subSig1 = Math.imul((subSig1 ^ ch) >>> 0, 16777619) >>> 0;\n"
        "              subSig2 = Math.imul((subSig2 ^ (ch + si)) >>> 0, 2246822519) >>> 0;\n"
        "            }\n"
        "            const bucket = fnvHash('#' + regIdx) % sTot;\n"
        "            if (bucket !== sIdx) return Promise.resolve();\n"
        "            const wrappedArgs = a.map(arg => {\n"
        "              if (typeof arg !== 'function') return arg;\n"
        "              const isAsync = arg.constructor && arg.constructor.name === 'AsyncFunction';\n"
        "              const w = (!isAsync && arg.length >= 2)\n"
        "                ? function(t, done) { return inTestAls.run(true, () => arg.call(this, t, done)); }\n"
        "                : function(...cbArgs) { return inTestAls.run(true, () => arg.apply(this, cbArgs)); };\n"
        "              if (arg.name) { try { Object.defineProperty(w, 'name', { value: arg.name, configurable: true }); } catch {} }\n"
        "              return w;\n"
        "            });\n"
        "            return origFn.apply(this, wrappedArgs);\n"
        "          };\n"
    "          const hookedKeys = new Set(['before','after','beforeEach','afterEach','describe','suite']);\n"
    "          for (const k of Object.keys(origFn)) {\n"
    "            try { fn[k] = hookedKeys.has(k) ? nt[k] : origFn[k]; } catch {}\n"
    "          }\n"
    "          for (const k of ['skip','only','todo','mock','before','after','beforeEach','afterEach','describe','suite','run','snapshot','assert']) {\n"
    "            if (hookedKeys.has(k) && nt[k] !== undefined) { try { fn[k] = nt[k]; } catch {} }\n"
    "            else if (origFn[k] !== undefined) { try { fn[k] = origFn[k]; } catch {} }\n"
    "          }\n"
    "          return fn;\n"
    "        };\n"
    "        const origTest = nt.test;\n"
    "        const wTest = (typeof origTest === 'function') ? wrapLeaf(origTest) : null;\n"
    "        const wIt = (typeof nt.it === 'function') ? wrapLeaf(nt.it) : null;\n"
    "        if (wTest) {\n"
    "          nt.test = wTest; wTest.test = wTest; if (wIt) wTest.it = wIt;\n"
    "          if (nt.default === origTest) { try { nt.default = wTest; } catch {} }\n"
    "          const ModS = module.Module || module;\n"
    "          if (ModS && typeof ModS._load === 'function') {\n"
    "            const origLoadS = ModS._load;\n"
    "            ModS._load = function(request, parent, isMain) {\n"
    "              if (request === 'node:test') return wTest;\n"
    "              return origLoadS.apply(this, arguments);\n"
    "            };\n"
    "          }\n"
    "          if (typeof module.registerHooks === 'function') {\n"
    "            const sym = Symbol.for('bloodrun.shardedNodeTest');\n"
    "            globalThis[sym] = wTest;\n"
    "            module.registerHooks({\n"
    "              resolve(spec, ctx, nextResolve) {\n"
    "                if (spec === 'node:test') return { url: 'br-nt://sharded', shortCircuit: true };\n"
    "                return nextResolve(spec, ctx);\n"
    "              },\n"
    "              load(url, ctx, nextLoad) {\n"
    "                if (url === 'br-nt://sharded') {\n"
    "                  return {\n"
    "                    format: 'module',\n"
    "                    shortCircuit: true,\n"
    "                    source: \"const S=globalThis[Symbol.for('bloodrun.shardedNodeTest')];export default S;export const {test,it,describe,suite,before,after,beforeEach,afterEach,skip,todo,only,mock,run,snapshot,assert}=S;\",\n"
    "                  };\n"
    "                }\n"
    "                return nextLoad(url, ctx);\n"
    "              },\n"
    "            });\n"
    "          }\n"
    "        }\n"
    "        if (wIt) { nt.it = wIt; wIt.it = wIt; if (wTest) wIt.test = wTest; }\n"
    "        if (typeof module.syncBuiltinESMExports === 'function') module.syncBuiltinESMExports();\n"
    "        /* Emit INIT:1 ONLY after all CJS + ESM hooks are installed so any failure falls back safely! */\n"
    "        if (subMeta && wTest) {\n"
    "          origAppendGlobal(subMeta, 'INIT:1\\n');\n"
    "          process.on('exit', () => { try { origAppendGlobal(subMeta, 'SUB_COUNT:' + callIdx + '\\nSUB_SIG:' + subSig1.toString(16) + '_' + subSig2.toString(16) + '\\n'); } catch {} });\n"
    "        }\n"
    "      } catch {}\n"
    "    }\n"
    "  }\n"
    "}\n"
    "const logFile = process.env.BR_DEP_LOG;\n"
    "const wsRaw = process.env.BR_WS_ROOT;\n"
    "if (logFile && wsRaw && typeof module.registerHooks === 'function') {\n"
    "  const seen = new Set();\n"
    "  const isWin = process.platform === 'win32';\n"
    "  const wsRoots = [];\n"
    "  const addRoot = r => {\n"
    "    const abs = path.resolve(r);\n"
    "    const pfx = abs.endsWith(path.sep) ? abs : abs + path.sep;\n"
    "    const cmp = isWin ? pfx.toLowerCase() : pfx;\n"
    "    if (!wsRoots.some(x => x.cmp === cmp)) wsRoots.push({ abs, pfx, cmp, absCmp: isWin ? abs.toLowerCase() : abs });\n"
    "  };\n"
    "  addRoot(wsRaw);\n"
    "  try { addRoot(fs.realpathSync(wsRaw)); } catch {}\n"
    "  const origAppend = fs.appendFileSync.bind(fs);\n"
    "  const origExists = fs.existsSync.bind(fs);\n"
    "  const emit = line => {\n"
    "    if (seen.has(line)) return;\n"
    "    seen.add(line);\n"
    "    try { origAppend(logFile, line + '\\n'); } catch {}\n"
    "  };\n"
    "  const toStr = p => {\n"
    "    if (typeof p === 'string') return p;\n"
    "    if (Buffer.isBuffer(p)) return p.toString('utf8');\n"
    "    if (ArrayBuffer.isView(p)) return Buffer.from(p.buffer, p.byteOffset, p.byteLength).toString('utf8');\n"
    "    if (p instanceof URL) return p.href;\n"
    "    return '';\n"
    "  };\n"
    "  const origLstat = fs.lstatSync.bind(fs);\n"
    "  const origRealpath = fs.realpathSync.bind(fs);\n"
    "  const origReadFileSync = fs.readFileSync.bind(fs);\n"
    "  const lockedNmRaw = process.env.BR_LOCKED_NM_ROOTS || '';\n"
    "  const lockedNmRoots = [];\n"
    "  const addNmRoot = p => {\n"
    "    if (!p) return;\n"
    "    const abs = path.resolve(p);\n"
    "    const pfx = abs.endsWith(path.sep) ? abs : (abs + path.sep);\n"
    "    const absCmp = isWin ? abs.toLowerCase() : abs;\n"
    "    const cmp = isWin ? pfx.toLowerCase() : pfx;\n"
    "    if (!lockedNmRoots.some(r => r.absCmp === absCmp)) lockedNmRoots.push({ absCmp, cmp });\n"
    "  };\n"
    "  for (const rawNm of lockedNmRaw.split('\\n')) {\n"
    "    if (!rawNm) continue;\n"
    "    addNmRoot(rawNm);\n"
    "    try { addNmRoot(origRealpath(rawNm)); } catch {}\n"
    "  }\n"
    "  const rec = (tag, p, baseDir) => {\n"
    "    try {\n"
    "      if (!p || typeof p !== 'string') return;\n"
    "      if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\\/\\//.test(p) && !p.startsWith('file://')) return;\n"
    "      if (p.startsWith('file://')) p = fileURLToPath(p);\n"
    "      const abs = baseDir ? path.resolve(baseDir, p) : path.resolve(p);\n"
    "      const cmp = isWin ? abs.toLowerCase() : abs;\n"
    "      for (const r of wsRoots) {\n"
    "        if (cmp === r.absCmp) {\n"
    "          if (tag === 'D') emit('D:.');\n"
    "          return;\n"
    "        }\n"
    "        if (cmp.startsWith(r.cmp)) {\n"
    "          const rel = abs.slice(r.pfx.length).replace(/\\\\/g, '/');\n"
    "          if (!rel) return;\n"
    "          if (/[\\x00-\\x1f\\x7f]/.test(rel)) { emit('UNTRACED:1'); return; }\n"
    "          if (rel === '.git' || rel.startsWith('.git/')) { emit('UNTRACED:1'); return; }\n"
    "          /* Walk EVERY path prefix inside workspace checking symlinks BEFORE ENOENT on leaf! */\n"
    "          const segsAll = rel.split('/');\n"
    "          let curRel = '';\n"
    "          for (let si = 0; si < segsAll.length; si++) {\n"
    "            curRel = curRel ? (curRel + '/' + segsAll[si]) : segsAll[si];\n"
    "            try {\n"
    "              if (origLstat(path.join(r.abs, curRel)).isSymbolicLink()) { emit('UNTRACED:1'); return; }\n"
    "            } catch { break; }\n"
    "          }\n"
    "          if (rel === 'node_modules' || rel.startsWith('node_modules/') || rel.includes('/node_modules/')) {\n"
    "            if (rel.includes('/.prisma/') || rel.startsWith('node_modules/.prisma')) { emit('UNTRACED:1'); return; }\n"
    "            /* Only exempt node_modules directories whose exact lockfile was hashed in compute_accel_env_hash! */\n"
    "            const inLockedNm = lockedNmRoots.some(nr => cmp === nr.absCmp || cmp.startsWith(nr.cmp));\n"
    "            if (!inLockedNm) { emit(tag + ':' + rel); return; }\n"
    "            return;\n"
    "          }\n"
    "          emit(tag + ':' + rel);\n"
    "          return;\n"
    "        }\n"
    "      }\n"
    "    } catch {}\n"
    "  };\n"
    "  const recParentPkgs = p => {\n"
    "    try {\n"
    "      let d = path.dirname(path.resolve(p));\n"
    "      for (let i = 0; i < 16; i++) {\n"
    "        const pj = path.join(d, 'package.json');\n"
    "        /* Record even missing intermediate package.json as negative dep 'M' so adding one later invalidates cache! */\n"
    "        rec('F', pj);\n"
    "        const nd = path.dirname(d);\n"
    "        if (nd === d) break;\n"
    "        d = nd;\n"
    "      }\n"
    "    } catch {}\n"
    "  };\n"
    "  emit('OK:1');\n"
    "  const initCaCerts = process.env.NODE_EXTRA_CA_CERTS || '';\n"
    "  const initSslFile = process.env.SSL_CERT_FILE || '';\n"
    "  const initSslDir = process.env.SSL_CERT_DIR || '';\n"
    "  const initPath = process.env.PATH || '';\n"
    "  const isUntracedNativeEnvKey = kl => {\n"
    "    const k = isWin ? kl : kl.toLowerCase();\n"
    "    return k === 'openssl_conf' || k === 'node_icu_data' ||\n"
    "      k === 'openssl_modules' || k === 'openssl_engines' ||\n"
    "      k === 'ld_preload' || k === 'ld_library_path' || k === 'ld_audit' ||\n"
    "      k === 'dyld_insert_libraries' || k === 'dyld_library_path' ||\n"
    "      k === 'dyld_framework_path' || k === 'dyld_fallback_library_path';\n"
    "  };\n"
    "  for (const pk in process.env) { if (process.env[pk] && isUntracedNativeEnvKey(isWin ? pk.toLowerCase() : pk)) { emit('UNTRACED:1'); break; } }\n"
    "  const ownImportTok = '--import=' + import.meta.url;\n"
    "  const ownPath = fileURLToPath(import.meta.url);\n"
    "  let ownReal = ownPath;\n"
    "  try { ownReal = origRealpath(ownPath); } catch {}\n"
    "  const ownCmp = isWin ? ownReal.toLowerCase() : ownReal;\n"
    "  const isOwnImportTok = x => {\n"
    "    if (typeof x !== 'string' || !x.startsWith('--import=')) return false;\n"
    "    if (x === ownImportTok) return true;\n"
    "    const spec = x.slice(9);\n"
    "    try {\n"
    "      const p = spec.startsWith('file://') ? fileURLToPath(spec) : path.resolve(spec);\n"
    "      let rp = p;\n"
    "      try { rp = origRealpath(p); } catch {}\n"
    "      return (isWin ? rp.toLowerCase() : rp) === ownCmp;\n"
    "    } catch { return false; }\n"
    "  };\n"
    "  const normNodeFlagName = x => {\n"
    "    if (typeof x !== 'string') return '';\n"
    "    const eq = x.indexOf('=');\n"
    "    const head = (eq >= 0 ? x.slice(0, eq) : x);\n"
    "    return head.startsWith('--') ? head.replace(/_/g, '-') : head;\n"
    "  };\n"
    "  const isUntracedNodeFlag = x => {\n"
    "    if (typeof x !== 'string' || !x) return false;\n"
    "    if (isOwnImportTok(x)) return false;\n"
    "    const f = normNodeFlagName(x);\n"
    "    return f === '--permission' || f === '--experimental-permission' || f.startsWith('--allow-') ||\n"
    "      f === '--env-file' || f === '--env-file-if-exists' ||\n"
    "      f === '-r' || f === '--require' || f === '--import' ||\n"
    "      f === '--loader' || f === '--experimental-loader' ||\n"
    "      f === '--config-file' || f === '--experimental-config-file' ||\n"
    "      f === '--experimental-default-config-file' || f === '--icu-data-dir' ||\n"
    "      f === '--experimental-sea-config' || f === '--snapshot-blob' ||\n"
    "      f === '--build-snapshot' || f === '--build-snapshot-config' ||\n"
    "      f === '--openssl-config' || f === '--localstorage-file' ||\n"
    "      f === '--experimental-policy' || f.startsWith('--experimental-test-') ||\n"
    "      f === '--run' || f === '--check' || f === '-c' ||\n"
    "      f === '--watch' || f === '--watch-path' || f === '--watch-preserve-output';\n"
    "  };\n"
    "  const hasUntracedNodeOpts = noStr => {\n"
    "    if (typeof noStr !== 'string' || !noStr.trim()) return false;\n"
    "    if (noStr.includes('\"') || noStr.includes(\"'\") || noStr.includes('\\\\')) return true;\n"
    "    for (const tok of noStr.trim().split(/\\s+/)) {\n"
    "      const nf = normNodeFlagName(tok);\n"
    "      if (isUntracedNodeFlag(tok) || nf === '--test' || nf.startsWith('--test-')) return true;\n"
    "    }\n"
    "    return false;\n"
    "  };\n"
    "  for (const ea of (process.execArgv || [])) { if (isUntracedNodeFlag(ea)) emit('UNTRACED:1'); }\n"
    "  if (hasUntracedNodeOpts(process.env.NODE_OPTIONS || '')) emit('UNTRACED:1');\n"
    "  if (process.env.NODE_PATH) emit('UNTRACED:1');\n"
    "  const cmpP = p => (isWin ? p.toLowerCase() : p);\n"
    "  const hasWsSymlink = absP => {\n"
    "    try {\n"
    "      const abs = path.resolve(absP);\n"
    "      const cmp = cmpP(abs);\n"
    "      for (const r of wsRoots) {\n"
    "        if (cmp.startsWith(r.cmp)) {\n"
    "          const rel = abs.slice(r.pfx.length).replace(/\\\\/g, '/');\n"
    "          if (!rel) return false;\n"
    "          const segs = rel.split('/');\n"
    "          let curRel = '';\n"
    "          for (let si = 0; si < segs.length; si++) {\n"
    "            curRel = curRel ? (curRel + '/' + segs[si]) : segs[si];\n"
    "            try {\n"
    "              if (origLstat(path.join(r.abs, curRel)).isSymbolicLink()) return true;\n"
    "            } catch (e) {\n"
    "              if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) break;\n"
    "              return true;\n"
    "            }\n"
    "          }\n"
    "          return false;\n"
    "        }\n"
    "      }\n"
    "    } catch { return true; }\n"
    "    return false;\n"
    "  };\n"
    "  const pkgCache = new Map();\n"
    "  const readPkgSafe = dir => {\n"
    "    const k = cmpP(path.resolve(dir));\n"
    "    if (pkgCache.has(k)) return pkgCache.get(k);\n"
    "    const pj = path.join(dir, 'package.json');\n"
    "    let out = null;\n"
    "    try {\n"
    "      if (origLstat(pj).isSymbolicLink()) { out = { __symlink: true }; }\n"
    "      else { out = JSON.parse(origReadFileSync(pj, 'utf8')); }\n"
    "    } catch (e) {\n"
    "      if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) out = null;\n"
    "      else out = { __err: true };\n"
    "    }\n"
    "    pkgCache.set(k, out);\n"
    "    return out;\n"
    "  };\n"
    "  const extsAll = ['.js', '.cjs', '.mjs', '.json', '.node', '.ts', '.mts', '.cts'];\n"
    "  const hasTargetSymlink = absT => {\n"
    "    if (!inWs(absT)) return true;\n"
    "    if (hasWsSymlink(absT)) return true;\n"
    "    for (const e of extsAll) {\n"
    "      if (hasWsSymlink(absT + e) || hasWsSymlink(path.join(absT, 'index' + e))) return true;\n"
    "    }\n"
    "    if (hasWsSymlink(path.join(absT, 'package.json'))) return true;\n"
    "    return false;\n"
    "  };\n"
    "  const collectTargetStrings = (node, out, keyPat, specSub, depth, filterMatch = false) => {\n"
    "    if (depth > 16 || node == null) return;\n"
    "    if (typeof node === 'string') {\n"
    "      if (typeof keyPat === 'string' && keyPat.includes('*') && typeof specSub === 'string') {\n"
    "        const star = keyPat.indexOf('*');\n"
    "        const pre = keyPat.slice(0, star), suf = keyPat.slice(star + 1);\n"
    "        if (specSub.startsWith(pre) && specSub.endsWith(suf) && specSub.length >= pre.length + suf.length) {\n"
    "          const mid = specSub.slice(pre.length, suf.length ? specSub.length - suf.length : specSub.length);\n"
    "          out.push(node.includes('*') ? node.replace(/\\*/g, () => mid) : node);\n"
    "          return;\n"
    "        }\n"
    "        if (filterMatch) return;\n"
    "      }\n"
    "      if (node.endsWith('/') && typeof keyPat === 'string' && keyPat.endsWith('/') && typeof specSub === 'string') {\n"
    "        if (specSub.startsWith(keyPat)) {\n"
    "          out.push(node + specSub.slice(keyPat.length));\n"
    "          out.push(node);\n"
    "          return;\n"
    "        }\n"
    "        if (filterMatch) return;\n"
    "      }\n"
    "      if (filterMatch && typeof keyPat === 'string' && typeof specSub === 'string' && keyPat !== specSub) return;\n"
    "      out.push(node);\n"
    "      return;\n"
    "    }\n"
    "    if (Array.isArray(node)) { for (const x of node) collectTargetStrings(x, out, keyPat, specSub, depth + 1, filterMatch); return; }\n"
    "    if (typeof node === 'object') {\n"
    "      for (const [k, v] of Object.entries(node)) {\n"
    "        const nextPat = (k.startsWith('.') || k.startsWith('#')) ? k : keyPat;\n"
    "        collectTargetStrings(v, out, nextPat, specSub, depth + 1, filterMatch);\n"
    "      }\n"
    "    }\n"
    "  };\n"
    "  const checkPkgTargets = (pkgDir, specSub, resolvedFile, depth) => {\n"
    "    if (depth > 4) return true;\n"
    "    const pkg = readPkgSafe(pkgDir);\n"
    "    if (!pkg) return false;\n"
    "    if (pkg.__symlink || pkg.__err) return true;\n"
    "    const relTargets = [];\n"
    "    if (typeof pkg.main === 'string' && pkg.main) relTargets.push(pkg.main);\n"
    "    if (typeof pkg.module === 'string' && pkg.module) relTargets.push(pkg.module);\n"
    "    const mapTargets = [];\n"
    "    if (pkg.exports != null) collectTargetStrings(pkg.exports, mapTargets, null, specSub, 0, false);\n"
    "    const impTargets = [];\n"
    "    if (specSub && specSub.startsWith('#') && pkg.imports != null) collectTargetStrings(pkg.imports, impTargets, null, specSub, 0, true);\n"
    "    const checkRel = t => {\n"
    "      if (typeof t !== 'string' || !t) return false;\n"
    "      if (t.includes('*')) {\n"
    "        const pre = t.slice(0, t.indexOf('*'));\n"
    "        if (pre) {\n"
    "          const preAbs = path.resolve(pkgDir, pre);\n"
    "          if (!inWs(preAbs) || hasWsSymlink(preAbs)) return true;\n"
    "        }\n"
    "        return false;\n"
    "      }\n"
    "      const absT = path.resolve(pkgDir, t);\n"
    "      if (hasTargetSymlink(absT)) return true;\n"
    "      if (depth < 2 && inWs(absT)) {\n"
    "        try {\n"
    "          if (origLstat(absT).isDirectory() && checkPkgTargets(absT, '.', resolvedFile, depth + 1)) return true;\n"
    "        } catch {}\n"
    "      }\n"
    "      return false;\n"
    "    };\n"
    "    for (const t of relTargets) { if (checkRel(t)) return true; }\n"
    "    for (const t of mapTargets) {\n"
    "      if (typeof t !== 'string' || !t) continue;\n"
    "      if (t.startsWith('./') || t.startsWith('../') || t === '.' || t === '..' || path.isAbsolute(t)) {\n"
    "        if (checkRel(t)) return true;\n"
    "      }\n"
    "    }\n"
    "    for (const t of impTargets) {\n"
    "      if (typeof t !== 'string' || !t) continue;\n"
    "      if (t.startsWith('./') || t.startsWith('../') || t === '.' || t === '..' || path.isAbsolute(t)) {\n"
    "        if (checkRel(t)) return true;\n"
    "      } else if (!t.startsWith('node:') && !t.startsWith('data:')) {\n"
    "        recNegResolve(t, path.join(pkgDir, 'package.json'), resolvedFile, depth + 1);\n"
    "      }\n"
    "    }\n"
    "    return false;\n"
    "  };\n"
    "  const recNegResolve = (spec, parentFile, resolvedFile, depth = 0) => {\n"
    "    try {\n"
    "      if (depth > 4) { emit('UNTRACED:1'); return; }\n"
    "      if (typeof spec !== 'string' || !spec || typeof resolvedFile !== 'string' || !resolvedFile) return;\n"
    "      const pDir = parentFile ? path.dirname(parentFile) : process.cwd();\n"
    "      const isFileUrl = spec.startsWith('file://');\n"
    "      const cleanSpec = isFileUrl ? fileURLToPath(spec) : (spec.startsWith('#') ? spec.split('?')[0] : spec.split('?')[0].split('#')[0]);\n"
    "      const resAbs = path.resolve(resolvedFile);\n"
    "      /* Any resolved non-builtin module outside the workspace is untraced: fail closed! */\n"
    "      if (!inWs(resAbs)) { emit('UNTRACED:1'); return; }\n"
    "      const resCmp = cmpP(resAbs);\n"
    "      if (isFileUrl || cleanSpec === '.' || cleanSpec === '..' || cleanSpec.startsWith('./') || cleanSpec.startsWith('../') || cleanSpec.startsWith('.\\\\') || cleanSpec.startsWith('..\\\\') || path.isAbsolute(cleanSpec)) {\n"
    "        const base = isFileUrl ? path.resolve(cleanSpec) : path.resolve(pDir, cleanSpec);\n"
    "        const baseCmp = cmpP(base);\n"
    "        /* Inspect PRE-realpath specifier path inside workspace so symlinks (file, dir, extensionless, main/exports, or escaping) NEVER bypass tracing! */\n"
    "        if (!inWs(base)) { emit('UNTRACED:1'); return; }\n"
    "        if (!inWs(resAbs) || hasWsSymlink(base)) { emit('UNTRACED:1'); return; }\n"
    "        const lexMatch = resCmp === baseCmp || resCmp.startsWith(baseCmp + path.sep) || extsAll.some(e => resCmp === baseCmp + e);\n"
    "        if (!lexMatch) { emit('UNTRACED:1'); return; }\n"
    "        if (resCmp !== baseCmp) {\n"
    "          for (const e of extsAll) { if (hasWsSymlink(base + e)) { emit('UNTRACED:1'); return; } }\n"
    "          if (resCmp.startsWith(baseCmp + path.sep)) {\n"
    "            if (hasWsSymlink(path.join(base, 'package.json'))) { emit('UNTRACED:1'); return; }\n"
    "            for (const e of extsAll) { if (hasWsSymlink(path.join(base, 'index' + e))) { emit('UNTRACED:1'); return; } }\n"
    "            if (checkPkgTargets(base, '.', resAbs, depth)) { emit('UNTRACED:1'); return; }\n"
    "          }\n"
    "        }\n"
    "        if (resCmp !== baseCmp) {\n"
    "          if (resCmp === cmpP(base + '.json')) {\n"
    "            rec('F', base + '.js');\n"
    "          } else if (resCmp === cmpP(base + '.node')) {\n"
    "            rec('F', base + '.js'); rec('F', base + '.json');\n"
    "          } else if (resCmp.startsWith(baseCmp + path.sep)) {\n"
    "            rec('F', base + '.js'); rec('F', base + '.json'); rec('F', base + '.node');\n"
    "            rec('F', path.join(base, 'package.json'));\n"
    "            if (resCmp === cmpP(path.join(base, 'index.json'))) {\n"
    "              rec('F', path.join(base, 'index.js'));\n"
    "            } else if (resCmp === cmpP(path.join(base, 'index.node'))) {\n"
    "              rec('F', path.join(base, 'index.js')); rec('F', path.join(base, 'index.json'));\n"
    "            }\n"
    "            const bpkg = readPkgSafe(base);\n"
    "            if (bpkg && !bpkg.__symlink && !bpkg.__err && typeof bpkg.main === 'string' && bpkg.main) {\n"
    "              const mAbs = path.resolve(base, bpkg.main);\n"
    "              const mCmp = cmpP(mAbs);\n"
    "              if (resCmp === mCmp) {\n"
    "                /* exact main target */\n"
    "              } else if (resCmp === cmpP(mAbs + '.json')) {\n"
    "                rec('F', mAbs); rec('F', mAbs + '.js');\n"
    "              } else if (resCmp === cmpP(mAbs + '.node')) {\n"
    "                rec('F', mAbs); rec('F', mAbs + '.js'); rec('F', mAbs + '.json');\n"
    "              } else if (resCmp.startsWith(mCmp + path.sep)) {\n"
    "                rec('F', mAbs + '.js'); rec('F', mAbs + '.json'); rec('F', mAbs + '.node');\n"
    "                if (resCmp === cmpP(path.join(mAbs, 'index.json'))) rec('F', path.join(mAbs, 'index.js'));\n"
    "                else if (resCmp === cmpP(path.join(mAbs, 'index.node'))) { rec('F', path.join(mAbs, 'index.js')); rec('F', path.join(mAbs, 'index.json')); }\n"
    "              } else {\n"
    "                /* Missing package.json main fell back to index.* — record main candidates as negative deps! */\n"
    "                rec('F', mAbs); rec('F', mAbs + '.js'); rec('F', mAbs + '.json'); rec('F', mAbs + '.node');\n"
    "                rec('F', path.join(mAbs, 'index.js')); rec('F', path.join(mAbs, 'index.json')); rec('F', path.join(mAbs, 'index.node'));\n"
    "              }\n"
    "            }\n"
    "          }\n"
    "        }\n"
    "      } else if (!spec.startsWith('node:') && !spec.startsWith('data:') && !spec.startsWith('#')) {\n"
    "        if (!inWs(pDir)) { emit('UNTRACED:1'); return; }\n"
    "        const parts = cleanSpec.split('/');\n"
    "        const pkgName = cleanSpec.startsWith('@') ? (parts.length >= 2 ? parts[0] + '/' + parts[1] : '') : parts[0];\n"
    "        const pkgSub = (pkgName && cleanSpec.length > pkgName.length) ? ('.' + cleanSpec.slice(pkgName.length)) : '.';\n"
    "        if (pkgName) {\n"
    "          const rn = resAbs.replace(/\\\\/g, '/');\n"
    "          const nmIdx = rn.lastIndexOf('/node_modules/');\n"
    "          let nmHead = nmIdx >= 0 ? rn.slice(0, nmIdx) : '';\n"
    "          if (isWin && /^[A-Za-z]:$/.test(nmHead)) nmHead += '/';\n"
    "          const resNmParent = nmIdx >= 0 ? path.resolve(nmHead || '/') : '';\n"
    "          const resNmParentCmp = resNmParent ? cmpP(resNmParent) : '';\n"
    "          if (resNmParentCmp && !inWs(resNmParent)) { emit('UNTRACED:1'); return; }\n"
    "          /* Check package self-reference exports along ancestor package.json files */\n"
    "          let selfRefMatched = false;\n"
    "          let sc = path.resolve(pDir);\n"
    "          for (let sd = 0; sd < 32 && inWs(sc); sd++) {\n"
    "            const spkg = readPkgSafe(sc);\n"
    "            if (spkg && (spkg.__symlink || spkg.__err)) { emit('UNTRACED:1'); return; }\n"
    "            if (spkg && spkg.name === pkgName) {\n"
    "              selfRefMatched = true;\n"
    "              if (checkPkgTargets(sc, pkgSub, resAbs, depth)) { emit('UNTRACED:1'); return; }\n"
    "              break;\n"
    "            }\n"
    "            const sup = path.dirname(sc);\n"
    "            if (sup === sc) break;\n"
    "            sc = sup;\n"
    "          }\n"
    "          if (!resNmParentCmp && !selfRefMatched) { emit('UNTRACED:1'); return; }\n"
    "          let cur = path.resolve(pDir);\n"
    "          for (let d = 0; d < 32; d++) {\n"
    "            const curCmp = cmpP(cur);\n"
    "            const candPkg = path.join(cur, 'node_modules', pkgName);\n"
    "            const candFull = path.join(cur, 'node_modules', cleanSpec);\n"
    "            if (inWs(candPkg)) {\n"
    "              if (hasWsSymlink(candPkg) || hasWsSymlink(candFull)) { emit('UNTRACED:1'); return; }\n"
    "              for (const e of extsAll) {\n"
    "                if (hasWsSymlink(candPkg + e) || hasWsSymlink(candFull + e) || hasWsSymlink(path.join(candFull, 'index' + e))) { emit('UNTRACED:1'); return; }\n"
    "              }\n"
    "              let pkgExists = false;\n"
    "              try { origLstat(candPkg); pkgExists = true; } catch {}\n"
    "              if (pkgExists) {\n"
    "                const candPkgCmp = cmpP(path.resolve(candPkg));\n"
    "                if (!resNmParentCmp || curCmp === resNmParentCmp) {\n"
    "                  if (resCmp !== candPkgCmp && !resCmp.startsWith(candPkgCmp + path.sep)) { emit('UNTRACED:1'); return; }\n"
    "                }\n"
    "                if (checkPkgTargets(candPkg, pkgSub, resAbs, depth)) { emit('UNTRACED:1'); return; }\n"
    "              }\n"
    "              if (resNmParentCmp && curCmp !== resNmParentCmp) {\n"
    "                rec('F', candPkg);\n"
    "                rec('F', candPkg + '.js'); rec('F', candPkg + '.json'); rec('F', candPkg + '.node');\n"
    "                if (cleanSpec !== pkgName) {\n"
    "                  rec('F', candFull); rec('F', candFull + '.js'); rec('F', candFull + '.json'); rec('F', candFull + '.node');\n"
    "                }\n"
    "              } else if (resNmParentCmp && curCmp === resNmParentCmp) {\n"
    "                const cfCmp = cmpP(path.resolve(candFull));\n"
    "                if (resCmp !== cfCmp) {\n"
    "                  if (resCmp === cmpP(candFull + '.json')) {\n"
    "                    rec('F', candFull + '.js');\n"
    "                  } else if (resCmp === cmpP(candFull + '.node')) {\n"
    "                    rec('F', candFull + '.js'); rec('F', candFull + '.json');\n"
    "                  } else if (resCmp.startsWith(cfCmp + path.sep)) {\n"
    "                    rec('F', candFull + '.js'); rec('F', candFull + '.json'); rec('F', candFull + '.node');\n"
    "                    rec('F', path.join(candFull, 'package.json'));\n"
    "                    if (resCmp === cmpP(path.join(candFull, 'index.json'))) {\n"
    "                      rec('F', path.join(candFull, 'index.js'));\n"
    "                    } else if (resCmp === cmpP(path.join(candFull, 'index.node'))) {\n"
    "                      rec('F', path.join(candFull, 'index.js')); rec('F', path.join(candFull, 'index.json'));\n"
    "                    }\n"
    "                    const npkg = readPkgSafe(candFull);\n"
    "                    if (npkg && !npkg.__symlink && !npkg.__err && typeof npkg.main === 'string' && npkg.main) {\n"
    "                      const nmAbs = path.resolve(candFull, npkg.main);\n"
    "                      const nmCmp = cmpP(nmAbs);\n"
    "                      if (resCmp === nmCmp) {\n"
    "                        /* exact main target */\n"
    "                      } else if (resCmp === cmpP(nmAbs + '.json')) { rec('F', nmAbs); rec('F', nmAbs + '.js'); }\n"
    "                      else if (resCmp === cmpP(nmAbs + '.node')) { rec('F', nmAbs); rec('F', nmAbs + '.js'); rec('F', nmAbs + '.json'); }\n"
    "                      else if (resCmp.startsWith(nmCmp + path.sep)) {\n"
    "                        rec('F', nmAbs + '.js'); rec('F', nmAbs + '.json'); rec('F', nmAbs + '.node');\n"
    "                        if (resCmp === cmpP(path.join(nmAbs, 'index.json'))) rec('F', path.join(nmAbs, 'index.js'));\n"
    "                        else if (resCmp === cmpP(path.join(nmAbs, 'index.node'))) { rec('F', path.join(nmAbs, 'index.js')); rec('F', path.join(nmAbs, 'index.json')); }\n"
    "                      } else {\n"
    "                        rec('F', nmAbs); rec('F', nmAbs + '.js'); rec('F', nmAbs + '.json'); rec('F', nmAbs + '.node');\n"
    "                        rec('F', path.join(nmAbs, 'index.js')); rec('F', path.join(nmAbs, 'index.json')); rec('F', path.join(nmAbs, 'index.node'));\n"
    "                      }\n"
    "                    }\n"
    "                  }\n"
    "                }\n"
    "              }\n"
    "            }\n"
    "            if (resNmParentCmp && curCmp === resNmParentCmp) break;\n"
    "            const up = path.dirname(cur);\n"
    "            if (up === cur) break;\n"
    "            cur = up;\n"
    "          }\n"
    "        }\n"
    "      } else if (spec.startsWith('#')) {\n"
    "        if (!inWs(pDir) || !inWs(resAbs)) { emit('UNTRACED:1'); return; }\n"
    "        if (parentFile) recParentPkgs(parentFile);\n"
    "        let foundImpPkg = false;\n"
    "        let ic = path.resolve(pDir);\n"
    "        for (let id = 0; id < 32 && inWs(ic); id++) {\n"
    "          const ipkg = readPkgSafe(ic);\n"
    "          if (ipkg && (ipkg.__symlink || ipkg.__err)) { emit('UNTRACED:1'); return; }\n"
    "          if (ipkg && ipkg.imports != null) {\n"
    "            foundImpPkg = true;\n"
    "            if (checkPkgTargets(ic, cleanSpec, resAbs, depth)) { emit('UNTRACED:1'); return; }\n"
    "            break;\n"
    "          }\n"
    "          const iup = path.dirname(ic);\n"
    "          if (iup === ic) break;\n"
    "          ic = iup;\n"
    "        }\n"
    "        if (!foundImpPkg) { emit('UNTRACED:1'); return; }\n"
    "      }\n"
    "    } catch { emit('UNTRACED:1'); }\n"
    "  };\n"
    "  module.registerHooks({\n"
    "    resolve(specifier, ctx, nextResolve) {\n"
    "      if (specifier === 'node:sqlite' || specifier === 'sqlite') emit('UNTRACED:1');\n"
    "      try {\n"
    "        const res = nextResolve(specifier, ctx);\n"
    "        if (res && typeof res.url === 'string' && res.url.startsWith('file://')) {\n"
    "          const resFile = fileURLToPath(res.url);\n"
    "          rec('F', res.url); recParentPkgs(resFile);\n"
    "          const pFile = (ctx && typeof ctx.parentURL === 'string' && ctx.parentURL.startsWith('file://')) ? fileURLToPath(ctx.parentURL) : '';\n"
    "          recNegResolve(specifier, pFile, resFile);\n"
    "        }\n"
    "        return res;\n"
    "      } catch (e) {\n"
    "        /* Fail closed on negative ESM resolution so creating the missing module later never hits stale cache! */\n"
    "        emit('UNTRACED:1');\n"
    "        throw e;\n"
    "      }\n"
    "    },\n"
    "    load(url, ctx, nextLoad) {\n"
    "      if (url && url.startsWith('file://')) { rec('F', url); recParentPkgs(fileURLToPath(url)); }\n"
    "      return nextLoad(url, ctx);\n"
    "    },\n"
    "  });\n"
    "  const Mod = module.Module || module;\n"
    "  if (Mod && typeof Mod._resolveFilename === 'function') {\n"
    "    const origRes = Mod._resolveFilename;\n"
    "    Mod._resolveFilename = function(...args) {\n"
    "      if (args[0] === 'node:sqlite' || args[0] === 'sqlite') emit('UNTRACED:1');\n"
    "      if (args[3] && typeof args[3] === 'object' && Array.isArray(args[3].paths) && args[3].paths.length > 0) emit('UNTRACED:1');\n"
    "      try {\n"
    "        const r = origRes.apply(this, args);\n"
    "        if (typeof r === 'string' && r && !(typeof module.isBuiltin === 'function' && module.isBuiltin(r)) && path.isAbsolute(r)) {\n"
    "          rec('F', r); recParentPkgs(r);\n"
    "          recNegResolve(args[0], (args[1] && typeof args[1].filename === 'string') ? args[1].filename : '', r);\n"
    "        }\n"
    "        return r;\n"
    "      } catch (e) {\n"
    "        /* Fail closed on negative CJS require() lookups! */\n"
    "        emit('UNTRACED:1');\n"
    "        throw e;\n"
    "      }\n"
    "    };\n"
    "  }\n"
    "  const PROM = Symbol.for('nodejs.util.promisify.custom');\n"
    "  const wrapFn = (obj, fn, hook) => {\n"
    "    const orig = obj && obj[fn];\n"
    "    if (typeof orig !== 'function') return;\n"
    "    const wrapped = function(...a) { hook(a); return orig.apply(this, a); };\n"
    "    if (orig[PROM]) wrapped[PROM] = function(...a) { hook(a); return orig[PROM].apply(this, a); };\n"
    "    if (orig.native) wrapped.native = function(...a) { hook(a); return orig.native.apply(this, a); };\n"
    "    obj[fn] = wrapped;\n"
    "  };\n"
    "  const inWs = (p, baseDir) => {\n"
    "    try {\n"
    "      if (!p || typeof p !== 'string') return false;\n"
    "      if (p.startsWith('file://')) p = fileURLToPath(p);\n"
    "      const abs = baseDir ? path.resolve(baseDir, p) : path.resolve(p);\n"
    "      const cmp = isWin ? abs.toLowerCase() : abs;\n"
    "      for (const r of wsRoots) { if (cmp === r.absCmp || cmp.startsWith(r.cmp)) return true; }\n"
    "    } catch {}\n"
    "    return false;\n"
    "  };\n"
    "  const fHook = a => rec('F', toStr(a[0]));\n"
    "  const dHook = a => {\n"
    "    const p = toStr(a[0]);\n"
    "    const o = a[1];\n"
    "    if (o && typeof o === 'object' && o.recursive) { if (inWs(p)) emit('UNTRACED:1'); }\n"
    "    else rec('D', p);\n"
    "  };\n"
    "  if (typeof process.loadEnvFile === 'function') {\n"
    "    wrapFn(process, 'loadEnvFile', a => rec('F', (a.length > 0 && a[0] !== undefined) ? toStr(a[0]) : '.env'));\n"
    "  }\n"
    "  if (typeof process.dlopen === 'function') {\n"
    "    wrapFn(process, 'dlopen', () => emit('UNTRACED:1'));\n"
    "  }\n"
    "  if (typeof process.getBuiltinModule === 'function') {\n"
    "    wrapFn(process, 'getBuiltinModule', a => { if (a[0] === 'node:sqlite' || a[0] === 'sqlite') emit('UNTRACED:1'); });\n"
    "  }\n"
    "  if (typeof module.register === 'function') {\n"
    "    wrapFn(module, 'register', () => emit('UNTRACED:1'));\n"
    "  }\n"
    "  for (const fn of ['readFileSync','readFile','openSync','open','openAsBlob','statSync','stat','lstatSync','lstat',\n"
    "                    'accessSync','access','existsSync','exists','realpathSync','realpath','readlinkSync',\n"
    "                    'readlink','createReadStream','copyFileSync','copyFile','linkSync','link','renameSync','rename']) wrapFn(fs, fn, fHook);\n"
    "  for (const fn of ['readdirSync','readdir','opendirSync','opendir']) wrapFn(fs, fn, dHook);\n"
    "  for (const fn of ['cpSync','cp']) wrapFn(fs, fn, a => { if (inWs(toStr(a[0]))) emit('UNTRACED:1'); });\n"
    "  for (const fn of ['globSync','glob']) wrapFn(fs, fn, () => emit('UNTRACED:1'));\n"
    "  if (fs.promises) {\n"
    "    for (const fn of ['readFile','open','openAsBlob','stat','lstat','access','realpath','readlink','copyFile','link','rename']) wrapFn(fs.promises, fn, fHook);\n"
    "    for (const fn of ['readdir','opendir']) wrapFn(fs.promises, fn, dHook);\n"
    "    for (const fn of ['cp']) wrapFn(fs.promises, fn, a => { if (inWs(toStr(a[0]))) emit('UNTRACED:1'); });\n"
    "    for (const fn of ['glob']) wrapFn(fs.promises, fn, () => emit('UNTRACED:1'));\n"
    "  }\n"
    "  const isNodeBin = f => {\n"
    "    if (typeof f !== 'string') return false;\n"
    "    if (f === process.execPath) return true;\n"
    "    if (f.includes('/') || f.includes('\\\\')) return false;\n"
    "    const low = f.toLowerCase();\n"
    "    return low === 'node' || low === 'node.exe';\n"
    "  };\n"
    "  const cpHook = fn => a => {\n"
    "    const file = a[0];\n"
    "    const arr = Array.isArray(a[1]) ? a[1] : null;\n"
    "    const o = (arr || a[1] == null) ? a[2] : a[1];\n"
    "    let cwd = undefined;\n"
    "    if (o && typeof o === 'object' && o.cwd) {\n"
    "      if (typeof o.cwd === 'string') cwd = o.cwd;\n"
    "      else if (o.cwd instanceof URL) { try { cwd = fileURLToPath(o.cwd); } catch {} }\n"
    "    }\n"
    "    rec('F', toStr(file), cwd);\n"
    "    const isChildUntracedFlag = x => {\n"
    "      if (isUntracedNodeFlag(x)) return true;\n"
    "      const nf = normNodeFlagName(x);\n"
    "      return nf === '--test' || nf.startsWith('--test-');\n"
    "    };\n"
    "    if (arr) {\n"
    "      for (const x of arr) {\n"
    "        if (typeof x !== 'string' || !x) continue;\n"
    "        if (isChildUntracedFlag(x)) { emit('UNTRACED:1'); continue; }\n"
    "        if (x.startsWith('-')) continue;\n"
    "        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\\/\\//.test(x) && !x.startsWith('file://')) continue;\n"
    "        try {\n"
    "          const ax = cwd ? path.resolve(cwd, x) : path.resolve(x);\n"
    "          if (inWs(ax) && origExists(ax)) rec('F', ax);\n"
    "        } catch {}\n"
    "      }\n"
    "    }\n"
    "    if (o && typeof o === 'object' && Array.isArray(o.execArgv)) {\n"
    "      for (const x of o.execArgv) {\n"
    "        if (isChildUntracedFlag(x)) emit('UNTRACED:1');\n"
    "      }\n"
    "    }\n"
    "    if (o && typeof o === 'object' && o.shell) { emit('UNTRACED:1'); return; }\n"
    "    if (fn === 'fork' && o && typeof o === 'object' && o.execPath && !isNodeBin(o.execPath)) { emit('UNTRACED:1'); return; }\n"
    "    if (fn === 'fork' || isNodeBin(file)) {\n"
    "      const hasCustomEnv = !!(o && typeof o === 'object' && o.env);\n"
    "      const effEnv = hasCustomEnv ? o.env : process.env;\n"
    "      let effPathVal = '';\n"
    "      let pathKeyCount = 0;\n"
    "      if (effEnv && typeof effEnv === 'object') {\n"
    "        for (const k in effEnv) {\n"
    "          const v = effEnv[k];\n"
    "          if (v === undefined) continue;\n"
    "          const kl = isWin ? k.toLowerCase() : k;\n"
    "          if (hasCustomEnv && isWin && ((kl === 'node_options' && k !== 'NODE_OPTIONS') ||\n"
    "              (kl === 'br_dep_log' && k !== 'BR_DEP_LOG') ||\n"
    "              (kl === 'br_ws_root' && k !== 'BR_WS_ROOT') ||\n"
    "              (kl === 'br_locked_nm_roots' && k !== 'BR_LOCKED_NM_ROOTS'))) {\n"
    "            emit('UNTRACED:1');\n"
    "            break;\n"
    "          }\n"
    "          const vs = String(v);\n"
    "          if (kl === (isWin ? 'path' : 'PATH')) {\n"
    "            pathKeyCount++;\n"
    "            effPathVal = vs;\n"
    "          }\n"
    "          if (!vs) continue;\n"
    "          if (isUntracedNativeEnvKey(kl)) {\n"
    "            emit('UNTRACED:1');\n"
    "            break;\n"
    "          }\n"
    "          if (kl === (isWin ? 'node_extra_ca_certs' : 'NODE_EXTRA_CA_CERTS')) {\n"
    "            if (vs !== initCaCerts || inWs(vs, cwd)) { emit('UNTRACED:1'); break; }\n"
    "          } else if (kl === (isWin ? 'ssl_cert_file' : 'SSL_CERT_FILE')) {\n"
    "            if (vs !== initSslFile || inWs(vs, cwd)) { emit('UNTRACED:1'); break; }\n"
    "          } else if (kl === (isWin ? 'ssl_cert_dir' : 'SSL_CERT_DIR')) {\n"
    "            if (vs !== initSslDir || inWs(vs, cwd)) { emit('UNTRACED:1'); break; }\n"
    "          }\n"
    "        }\n"
    "      }\n"
    "      const spawnedBin = (fn === 'fork') ? ((o && typeof o === 'object' && o.execPath) ? o.execPath : process.execPath) : file;\n"
    "      if (spawnedBin !== process.execPath && (pathKeyCount > 1 || effPathVal !== initPath)) emit('UNTRACED:1');\n"
    "      const no = (effEnv && effEnv.NODE_OPTIONS) || '';\n"
    "      const noToks = typeof no === 'string' ? no.trim().split(/\\s+/) : [];\n"
    "      const effLockedNm = (effEnv && typeof effEnv.BR_LOCKED_NM_ROOTS === 'string') ? effEnv.BR_LOCKED_NM_ROOTS : '';\n"
    "      if (!noToks.some(isOwnImportTok) || !effEnv || effEnv.BR_DEP_LOG !== logFile || effEnv.BR_WS_ROOT !== wsRaw || effLockedNm !== lockedNmRaw || hasUntracedNodeOpts(no)) emit('UNTRACED:1');\n"
    "    } else {\n"
    "      /* Fail closed: ANY non-Node child process can read arbitrary untraced files */\n"
    "      emit('UNTRACED:1');\n"
    "    }\n"
    "  };\n"
    "  for (const fn of ['spawn','spawnSync','execFile','execFileSync','fork']) wrapFn(cp, fn, cpHook(fn));\n"
    "  for (const fn of ['exec','execSync']) wrapFn(cp, fn, () => emit('UNTRACED:1'));\n"
    "  try {\n"
    "    const wt = createRequire(import.meta.url)('node:worker_threads');\n"
    "    if (wt && typeof wt.Worker === 'function') {\n"
    "      const OrigW = wt.Worker;\n"
    "      wt.Worker = new Proxy(OrigW, { construct(t, a, nt2) { emit('UNTRACED:1'); return Reflect.construct(t, a, nt2); } });\n"
    "    }\n"
    "  } catch {}\n"
    "  if (typeof module.syncBuiltinESMExports === 'function') module.syncBuiltinESMExports();\n"
    "}\n";

/* Iterative O(N*M) wildcard matcher for a single path segment (`*` only) */
static bool seg_glob_match(const char *pat, const char *str) {
    const char *star = NULL, *ss = NULL;
    while (*str) {
        if (*pat == '*') {
            star = pat++;
            ss = str;
        } else if (*pat == *str) {
            pat++; str++;
        } else if (star) {
            pat = star + 1;
            str = ++ss;
        } else {
            return false;
        }
    }
    while (*pat == '*') pat++;
    return *pat == '\0';
}

/* Expand a pattern like test/<glob>.test.js or literal file test/foo.test.js inside workdir.
 * Bails out (returns false) on `?`, `[`, `]`, `**`, symlinked test files, or unsafe filenames! */
static bool expand_test_pattern(const char *workdir, const char *pat, br_strlist *out) {
    if (!pat || !*pat || strstr(pat, "..") != NULL) return false;
    if (strchr(pat, '?') || strchr(pat, '[') || strchr(pat, ']')) return false;
    const char *star = strchr(pat, '*');
    if (!star) {
        if (!is_safe_test_token(pat)) return false;
        char full[4096];
        if (!br_resolve_confined_path(workdir, pat, full, sizeof(full))) return false;
#ifdef _WIN32
        DWORD attr = GetFileAttributesA(full);
        if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
#else
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) return false;
#endif
        br_sl_push(out, pat);
        return true;
    }
    if (strstr(pat, "**") != NULL) return false;
    const char *slash = strrchr(pat, '/');
    if (slash && star < slash) return false;

    char dir_rel[1024] = {0};
    const char *file_pat = pat;
    char scan_dir[4096];
    if (slash) {
        size_t dl = (size_t)(slash - pat);
        if (dl >= sizeof(dir_rel)) return false;
        memcpy(dir_rel, pat, dl); dir_rel[dl] = '\0';
        file_pat = slash + 1;
        if (!br_resolve_confined_path(workdir, dir_rel, scan_dir, sizeof(scan_dir))) return false;
    } else {
        snprintf(scan_dir, sizeof(scan_dir), "%s", workdir);
    }
    if (!br_dir_exists(scan_dir)) return false;

    br_strlist found; br_sl_init(&found);
    bool unsafe_hit = false;
#ifdef _WIN32
    char wp[4096]; snprintf(wp, sizeof(wp), "%s\\*", scan_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(wp, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.cFileName[0] == '.' && file_pat[0] != '.') continue;
            if (!seg_glob_match(file_pat, fd.cFileName)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) { unsafe_hit = true; break; }
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            char rel[2048];
            if (dir_rel[0]) snprintf(rel, sizeof(rel), "%s/%s", dir_rel, fd.cFileName);
            else snprintf(rel, sizeof(rel), "%s", fd.cFileName);
            if (!is_safe_test_token(rel)) { unsafe_hit = true; break; }
            br_sl_push(&found, rel);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR *d = opendir(scan_dir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.' && file_pat[0] != '.') continue;
            if (!seg_glob_match(file_pat, de->d_name)) continue;
            char full[4096];
            br_path_join(full, sizeof(full), scan_dir, de->d_name);
            struct stat st;
            if (lstat(full, &st) != 0) continue;
            if (S_ISLNK(st.st_mode)) { unsafe_hit = true; break; }
            if (!S_ISREG(st.st_mode)) continue;
            char rel[2048];
            if (dir_rel[0]) snprintf(rel, sizeof(rel), "%s/%s", dir_rel, de->d_name);
            else snprintf(rel, sizeof(rel), "%s", de->d_name);
            if (!is_safe_test_token(rel)) { unsafe_hit = true; break; }
            br_sl_push(&found, rel);
        }
        closedir(d);
    }
#endif
    if (unsafe_hit || found.len == 0) {
        br_sl_free(&found);
        return false;
    }
    if (found.len > 1) qsort(found.items, found.len, sizeof(char *), cmp_str_accel);
    for (size_t i = 0; i < found.len; i++) br_sl_push(out, found.items[i]);
    br_sl_free(&found);
    return true;
}

/* Hash sorted entry names AND file types of a directory (catches added/removed/type-swapped entries!) */
static bool hash_dir_listing(const char *dir, char out_hex[65]) {
    if (!br_dir_exists(dir)) return false;
    br_strlist names; br_sl_init(&names);
#ifdef _WIN32
    char wp[4096]; snprintf(wp, sizeof(wp), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(wp, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        if (e != ERROR_FILE_NOT_FOUND) { br_sl_free(&names); return false; }
    } else {
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            char kind = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ? 'L'
                      : ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 'D' : 'F');
            char tagged[300];
            snprintf(tagged, sizeof(tagged), "%c:%s", kind, fd.cFileName);
            br_sl_push(&names, tagged);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR *d = opendir(dir);
    if (!d) { br_sl_free(&names); return false; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char full[4096];
        br_path_join(full, sizeof(full), dir, de->d_name);
        struct stat st;
        char kind = 'O';
        if (lstat(full, &st) == 0) {
            if (S_ISLNK(st.st_mode)) kind = 'L';
            else if (S_ISDIR(st.st_mode)) kind = 'D';
            else if (S_ISREG(st.st_mode)) kind = 'F';
        }
        char tagged[512];
        snprintf(tagged, sizeof(tagged), "%c:%s", kind, de->d_name);
        br_sl_push(&names, tagged);
    }
    closedir(d);
#endif
    if (names.len > 1) qsort(names.items, names.len, sizeof(char *), cmp_str_accel);
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, "dirlist-v2\n", 11);
    for (size_t i = 0; i < names.len; i++) {
        br_sha256_update(&ctx, names.items[i], strlen(names.items[i]) + 1);
    }
    uint8_t dig[32];
    br_sha256_final(&ctx, dig);
    br_hex_encode(dig, 32, out_hex);
    br_sl_free(&names);
    return true;
}

static bool is_allowed_node_test_flag_noarg(const char *t) {
    return strcmp(t, "--test-only") == 0 ||
           strcmp(t, "--test-force-exit") == 0 ||
           strcmp(t, "--no-warnings") == 0 ||
           strcmp(t, "--enable-source-maps") == 0 ||
           strcmp(t, "--experimental-strip-types") == 0 ||
           strncmp(t, "--test-concurrency=", 19) == 0 ||
           strncmp(t, "--test-reporter=", 16) == 0 ||
           strncmp(t, "--test-timeout=", 15) == 0 ||
           strncmp(t, "--test-name-pattern=", 20) == 0 ||
           strncmp(t, "--test-skip-pattern=", 20) == 0 ||
           strncmp(t, "--disable-warning=", 18) == 0;
}

static bool is_allowed_node_test_flag_with_val(const char *t) {
    return strcmp(t, "--test-concurrency") == 0 ||
           strcmp(t, "--test-reporter") == 0 ||
           strcmp(t, "--test-timeout") == 0 ||
           strcmp(t, "--test-name-pattern") == 0 ||
           strcmp(t, "--test-skip-pattern") == 0;
}

/* Parse `npm|pnpm|yarn test`, `npm|pnpm|yarn run <script>`, bare `pnpm <script>`, or `node --test [safe flags...] <files/globs...>` */
static bool parse_node_test_cmd(const char *cmd, const char *workdir,
                                br_strbuf *out_flags, br_strlist *out_files,
                                bool *out_from_npm, char *out_npm_script, size_t npm_script_cap,
                                char *out_npm_event, size_t npm_event_cap) {
    if (out_from_npm) *out_from_npm = false;
    if (out_npm_script && npm_script_cap > 0) out_npm_script[0] = '\0';
    if (out_npm_event && npm_event_cap > 0) out_npm_event[0] = '\0';
    if (!is_safe_accel_cmd(cmd)) return false;
    char resolved[2048];
    const char *c = cmd;
    while (*c == ' ' || *c == '\t') c++;

    const char *sn = NULL;
    if (strcmp(c, "npm test") == 0 || strcmp(c, "pnpm test") == 0 || strcmp(c, "yarn test") == 0) {
        sn = "test";
    } else if (strncmp(c, "npm run ", 8) == 0) {
        sn = c + 8;
    } else if (strncmp(c, "pnpm run ", 9) == 0) {
        sn = c + 9;
    } else if (strncmp(c, "yarn run ", 9) == 0) {
        sn = c + 9;
    } else if (strncmp(c, "pnpm ", 5) == 0) {
        const char *cand = c + 5;
        while (*cand == ' ' || *cand == '\t') cand++;
        size_t clen = strlen(cand);
        while (clen > 0 && (cand[clen - 1] == ' ' || cand[clen - 1] == '\t')) clen--;
        bool single_tok = clen > 0 && clen < 200 && cand[0] != '-';
        for (size_t ci = 0; ci < clen && single_tok; ci++) {
            if (cand[ci] == ' ' || cand[ci] == '\t') single_tok = false;
        }
        if (single_tok && !is_pnpm_builtin_subcmd_c(cand, clen)) sn = cand;
    }
    if (sn) {
        while (*sn == ' ' || *sn == '\t') sn++;
        size_t slen = strlen(sn);
        while (slen > 0 && (sn[slen - 1] == ' ' || sn[slen - 1] == '\t')) slen--;
        if (slen == 0 || slen >= 200) return false;
        char ev[200];
        memcpy(ev, sn, slen);
        ev[slen] = '\0';
        if (!is_safe_test_token(ev)) return false;
        if (!read_pkg_script(workdir, ev, resolved, sizeof(resolved))) return false;
        if (!is_safe_accel_cmd(resolved)) return false;
        if (out_from_npm) *out_from_npm = true;
        if (out_npm_script && npm_script_cap > 0) snprintf(out_npm_script, npm_script_cap, "%s", resolved);
        if (out_npm_event && npm_event_cap > 0) snprintf(out_npm_event, npm_event_cap, "%s", ev);
        c = resolved;
        while (*c == ' ' || *c == '\t') c++;
    }

    br_strlist toks; br_sl_init(&toks);
    if (!split_ws_tokens(c, &toks) || toks.len < 3) { br_sl_free(&toks); return false; }
    if (strcmp(toks.items[0], "node") != 0) { br_sl_free(&toks); return false; }

    bool has_test_flag = false;
    br_strlist pats; br_sl_init(&pats);
    for (size_t i = 1; i < toks.len; i++) {
        const char *t = toks.items[i];
        if (strcmp(t, "--test") == 0) {
            has_test_flag = true;
        } else if (t[0] == '-') {
            if (is_allowed_node_test_flag_noarg(t) && is_safe_test_token(t)) {
                if (out_flags->len > 0) br_sb_append_char(out_flags, ' ');
                br_sb_append_str(out_flags, t);
            } else if (is_allowed_node_test_flag_with_val(t) && i + 1 < toks.len && is_safe_test_token(toks.items[i + 1])) {
                if (out_flags->len > 0) br_sb_append_char(out_flags, ' ');
                br_sb_append_str(out_flags, t);
                br_sb_append_char(out_flags, ' ');
                br_sb_append_str(out_flags, toks.items[++i]);
            } else {
                /* Unknown/unsupported flag (e.g. coverage, reporter-destination, env-file, shard, watch) -> fall back! */
                br_sl_free(&pats); br_sl_free(&toks); return false;
            }
        } else {
            br_sl_push(&pats, t);
        }
    }
    br_sl_free(&toks);

    if (!has_test_flag || pats.len == 0) { br_sl_free(&pats); return false; }
    br_strlist raw_files; br_sl_init(&raw_files);
    for (size_t i = 0; i < pats.len; i++) {
        if (!expand_test_pattern(workdir, pats.items[i], &raw_files)) {
            br_sl_free(&raw_files);
            br_sl_free(&pats);
            return false;
        }
    }
    br_sl_free(&pats);

    /* Sort & deduplicate expanded test files */
    if (raw_files.len > 1) qsort(raw_files.items, raw_files.len, sizeof(char *), cmp_str_accel);
    for (size_t i = 0; i < raw_files.len; i++) {
        if (i > 0 && strcmp(raw_files.items[i], raw_files.items[i - 1]) == 0) continue;
        br_sl_push(out_files, raw_files.items[i]);
    }
    br_sl_free(&raw_files);
    return out_files->len >= 1;
}

typedef struct {
    char   *file;
    char    key[65];
    bool    cached;
    bool    no_subshard;
    size_t  file_bytes;
    double  hist_ms;
    double  run_ms;
    bool    ok;
    bool    need_retry;
    bool    emitted_side_effects;
    bool    streamed_live;
    int     sub_tot;
    char   *log;
    char    err[256];
} test_file_item;

static int cmp_tfi_lpt(const void *a, const void *b) {
    const test_file_item *ta = *(const test_file_item *const *)a;
    const test_file_item *tb = *(const test_file_item *const *)b;
    if (tb->hist_ms > ta->hist_ms) return 1;
    if (tb->hist_ms < ta->hist_ms) return -1;
    return strcmp(ta->file, tb->file);
}

static size_t get_file_size_bytes(const char *path) {
#ifdef _WIN32
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &fad)) return 0;
    return (size_t)(((uint64_t)fad.nFileSizeHigh << 32) | fad.nFileSizeLow);
#else
    struct stat st;
    if (stat(path, &st) != 0 || st.st_size < 0) return 0;
    return (size_t)st.st_size;
#endif
}

/* Fast static pre-scan for node:test hooks/suites (`describe`, `suite`, `before`, `after`, `beforeEach`, `afterEach`)
 * so large suite-based test files skip wasted speculative sub-sharding + serial retry on cold runs! */
static bool file_likely_uses_hooks(const char *path) {
    size_t len = 0;
    char *raw = br_read_file_safe_regular(path, 512 * 1024, &len);
    if (!raw) return false;
    static const char *hooks[] = { "describe", "suite", "beforeEach", "afterEach", "before", "after", NULL };
    bool found = false;
    for (size_t i = 0; i < len && !found; i++) {
        unsigned char c = (unsigned char)raw[i];
        if (c != 'd' && c != 's' && c != 'b' && c != 'a') continue;
        if (i > 0) {
            unsigned char prev = (unsigned char)raw[i - 1];
            if (isalnum(prev) || prev == '_' || prev == '$' || prev == '.') continue;
        }
        for (int hi = 0; hooks[hi]; hi++) {
            size_t hl = strlen(hooks[hi]);
            if (i + hl < len && memcmp(raw + i, hooks[hi], hl) == 0) {
                size_t j = i + hl;
                while (j < len && (raw[j] == ' ' || raw[j] == '\t')) j++;
                if (j < len && (raw[j] == '(' || raw[j] == '.')) {
                    found = true;
                    break;
                }
            }
        }
    }
    free(raw);
    return found;
}

static int detect_auto_shards(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int cpus = (int)si.dwNumberOfProcessors;
#elif defined(__linux__)
    int cpus = 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        cpus = CPU_COUNT(&set);
    }
    if (cpus <= 0) {
        long n_l = sysconf(_SC_NPROCESSORS_ONLN);
        cpus = (n_l > 0) ? (int)n_l : 4;
    }
#else
    long n_l = sysconf(_SC_NPROCESSORS_ONLN);
    int cpus = (n_l > 0) ? (int)n_l : 4;
#endif
    int n = (cpus / 2) + 1;
    if (n < 2) n = 2;
    if (n > 6) n = 6;
    return n;
}

static void test_cache_path(const char *cache_dir, const char key[65], char *out, size_t cap) {
    char dir[4096], fn[80];
    br_path_join(dir, sizeof(dir), cache_dir, "test-files");
    snprintf(fn, sizeof(fn), "%s.json", key);
    br_path_join(out, cap, dir, fn);
}

/* Bounded, O_NOFOLLOW + O_NONBLOCK read of dep_log; fails closed on >4 MiB overflow (never silently truncates!) */
#define BR_MAX_DEP_LOG_BYTES (4U * 1024U * 1024U)
static char *read_dep_log_safe(const char *path, size_t *out_len) {
    *out_len = 0;
    size_t got = 0;
    char *buf = br_read_file_safe_regular(path, BR_MAX_DEP_LOG_BYTES + 1U, &got);
    if (!buf) return NULL;
    if (got > BR_MAX_DEP_LOG_BYTES) {
        free(buf);
        return NULL;
    }
    *out_len = got;
    return buf;
}

static bool accel_is_symlink_or_reparse(const char *path) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
#else
    struct stat lst;
    return lstat(path, &lst) == 0 && S_ISLNK(lst.st_mode);
#endif
}

/* Walk EVERY path component from workspace down to rel (including intermediate directories!) rejecting any symlink/reparse point. */
static bool accel_has_symlink_component(const char *workspace, const char *rel) {
    if (!workspace || !*workspace || !rel || !*rel) return true;
    if (strcmp(rel, ".") == 0) return accel_is_symlink_or_reparse(workspace);
    char cur[4096];
    int n = snprintf(cur, sizeof(cur), "%s", workspace);
    if (n <= 0 || (size_t)n >= sizeof(cur)) return true;
    size_t cl = (size_t)n;
    while (cl > 1 && (cur[cl - 1] == '/' || cur[cl - 1] == '\\')) cur[--cl] = '\0';
    const char *p = rel;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        const char *q = p;
        while (*q && *q != '/' && *q != '\\') q++;
        size_t segl = (size_t)(q - p);
        if (segl == 1 && p[0] == '.') { p = q; continue; }
        if (segl == 2 && p[0] == '.' && p[1] == '.') return true;
        if (cl + 1 + segl >= sizeof(cur)) return true;
#ifdef _WIN32
        cur[cl] = '\\';
#else
        cur[cl] = '/';
#endif
        memcpy(cur + cl + 1, p, segl);
        cl += 1 + segl;
        cur[cl] = '\0';
        if (accel_is_symlink_or_reparse(cur)) return true;
        p = q;
    }
    return false;
}

#define BR_MAX_CACHED_TEST_LOG (1024U * 1024U)

/* Check per-file test cache: verifies EVERY recorded file ('F'), dir ('D'), and negative ('M') dep,
 * and restores the exact masked test stdout log for byte-identical replay on cache hit! */
static bool lookup_test_file_cache(const char *cache_dir, const char *workspace,
                                   const char *test_file_rel, const char key[65],
                                   const br_strlist *masks,
                                   double *out_hist_ms, bool *out_no_subshard, char **out_log) {
    if (out_log) *out_log = NULL;
    char path[4096];
    test_cache_path(cache_dir, key, path, sizeof(path));
    if (!br_file_exists(path)) return false;
    size_t len = 0;
    char *raw = br_read_file(path, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }

    double rec_ms = br_json_num(jv, "ms", 0.0);
    if (rec_ms > 0.0) *out_hist_ms = rec_ms;
    bool cached_no_sub = br_json_bool(jv, "no_subshard", false);
    if (!br_json_bool(jv, "ok", false)) { br_json_free(jv); return false; }
    const br_jval *deps = br_json_get(jv, "deps");
    if (!deps || deps->type != BR_J_ARR || deps->len == 0) { br_json_free(jv); return false; }
    const br_jval *log_v = br_json_get(jv, "log");
    if (!log_v || log_v->type != BR_J_STR || !log_v->sval) { br_json_free(jv); return false; }

    bool all_match = true;
    bool self_file_changed = false;
    size_t tflen = test_file_rel ? strlen(test_file_rel) : 0;
    for (size_t i = 0; i < deps->len; i++) {
        const br_jval *d = deps->items[i];
        if (!d || d->type != BR_J_OBJ) { all_match = false; break; }
        const char *dt = br_json_str(d, "t", "");
        const char *dp = br_json_str(d, "p", "");
        const char *dh = br_json_str(d, "h", "");
        if (!dp[0]) { all_match = false; break; }
        char full[4096];
        if (!br_resolve_confined_path(workspace, dp, full, sizeof(full))) { all_match = false; break; }
        if (accel_has_symlink_component(workspace, dp) || accel_is_symlink_or_reparse(full)) { all_match = false; break; }
        char cur_h[65];
        if (dt[0] == 'F') {
            if (strlen(dh) != 64 || !br_sha256_file(full, cur_h) || strcmp(cur_h, dh) != 0) {
                all_match = false;
                size_t dplen = strlen(dp);
                if (tflen > 0 && dplen >= tflen && strcmp(dp + dplen - tflen, test_file_rel) == 0 &&
                    (dplen == tflen || dp[dplen - tflen - 1] == '/')) {
                    self_file_changed = true;
                }
                break;
            }
        } else if (dt[0] == 'D') {
            if (accel_is_symlink_or_reparse(full) || strlen(dh) != 64 || !hash_dir_listing(full, cur_h) || strcmp(cur_h, dh) != 0) { all_match = false; break; }
        } else if (dt[0] == 'M') {
            /* Negative lookup: verify path STILL does not exist (including dangling symlinks!) */
            if (accel_is_symlink_or_reparse(full) || br_file_exists(full) || br_dir_exists(full)) { all_match = false; break; }
        } else {
            all_match = false;
            break;
        }
    }
    /* Re-probe sub-sharding if the test file itself was edited (e.g. hooks removed)! */
    if (out_no_subshard) *out_no_subshard = (cached_no_sub && !self_file_changed);
    if (all_match && out_log) {
        if (masks && masks->len > 0 && log_v->slen > 0) {
            br_strbuf mb; br_sb_init(&mb);
            br_mask_string(log_v->sval, log_v->slen, masks, &mb);
            *out_log = br_sb_take(&mb);
        } else {
            *out_log = br_strndup(log_v->sval, log_v->slen);
        }
    }
    br_json_free(jv);
    return all_match;
}

static void save_test_file_cache_multi(const char *cache_dir, const char *workspace, const char *workdir,
                                       const char *test_file_rel, const char key[65], double ms,
                                       bool no_subshard, const char *log_text, const br_strlist *masks,
                                       const char *const *dep_logs, size_t n_logs) {
    if (!dep_logs || n_logs == 0) return;

    const char *raw_log = log_text ? log_text : "";
    size_t raw_log_len = strlen(raw_log);
    /* Fail closed if log exceeds 1 MiB so cached replay is always 100% byte-identical, never truncated */
    if (raw_log_len > BR_MAX_CACHED_TEST_LOG) return;

    br_strbuf masked_log; br_sb_init(&masked_log);
    if (masks && masks->len > 0 && raw_log_len > 0) {
        br_mask_string(raw_log, raw_log_len, masks, &masked_log);
        if (masked_log.len > BR_MAX_CACHED_TEST_LOG) { br_sb_free(&masked_log); return; }
    } else if (raw_log_len > 0) {
        br_sb_append(&masked_log, raw_log, raw_log_len);
    }

    bool all_ok = true, saw_untraced = false;
    br_strlist entries; br_sl_init(&entries);

    for (size_t li = 0; li < n_logs; li++) {
        size_t llen = 0;
        char *raw = read_dep_log_safe(dep_logs[li], &llen);
        if (!raw) { all_ok = false; break; }
        bool saw_ok = false;
        size_t pos = 0;
        while (pos < llen) {
            const char *p = raw + pos;
            const char *eol = (const char *)memchr(p, '\n', llen - pos);
            size_t n = eol ? (size_t)(eol - p) : (llen - pos);
            size_t next_pos = eol ? (size_t)((eol - raw) + 1) : llen;
            if (memchr(p, 0, n) != NULL || memchr(p, '\r', n) != NULL) { saw_untraced = true; break; }
            if (n == 4 && memcmp(p, "OK:1", 4) == 0) saw_ok = true;
            else if (n == 10 && memcmp(p, "UNTRACED:1", 10) == 0) saw_untraced = true;
            else if (n > 2 && (p[0] == 'F' || p[0] == 'D') && p[1] == ':') {
                if (entries.len >= 16384) { saw_untraced = true; break; }
                br_sl_push_n(&entries, p, n);
            } else if (n > 0) {
                saw_untraced = true;
                break;
            }
            pos = next_pos;
        }
        free(raw);
        if (!saw_ok || saw_untraced) { all_ok = false; break; }
    }

    if (!all_ok || saw_untraced) {
        br_sl_free(&entries);
        br_sb_free(&masked_log);
        return;
    }

    char ws_pfx[4096];
    snprintf(ws_pfx, sizeof(ws_pfx), "%s", workspace);
    for (char *q = ws_pfx; *q; q++) if (*q == '\\') *q = '/';
    size_t wlen = strlen(ws_pfx);
    while (wlen > 1 && ws_pfx[wlen - 1] == '/') ws_pfx[--wlen] = '\0';

    const char *always_files[2] = { test_file_rel, "package.json" };
    for (int a = 0; a < 2; a++) {
        char full[4096];
        if (!br_resolve_confined_path(workdir, always_files[a], full, sizeof(full)) || !br_file_exists(full)) continue;
        char full_norm[4096];
        snprintf(full_norm, sizeof(full_norm), "%s", full);
        for (char *q = full_norm; *q; q++) if (*q == '\\') *q = '/';
#ifdef _WIN32
        bool pfx_match = (br_strncasecmp(full_norm, ws_pfx, wlen) == 0);
#else
        bool pfx_match = (strncmp(full_norm, ws_pfx, wlen) == 0);
#endif
        if (pfx_match && full_norm[wlen] == '/') {
            char line[4096];
            snprintf(line, sizeof(line), "F:%s", full_norm + wlen + 1);
            br_sl_push(&entries, line);
        }
    }

    if (entries.len == 0) { br_sl_free(&entries); br_sb_free(&masked_log); return; }
    if (entries.len > 1) qsort(entries.items, entries.len, sizeof(char *), cmp_str_accel);

    br_strbuf js; br_sb_init(&js);
    br_sb_append_fmt(&js, "{\"ok\":true,\"ms\":%.2f,\"no_subshard\":%s,\"log\":",
                     ms, no_subshard ? "true" : "false");
    br_sb_append_json_str(&js, masked_log.data ? masked_log.data : "", masked_log.len);
    br_sb_free(&masked_log);
    br_sb_append_str(&js, ",\"deps\":[");
    size_t written = 0;
    bool abort_cache = false;
    for (size_t i = 0; i < entries.len; i++) {
        if (i > 0 && strcmp(entries.items[i], entries.items[i - 1]) == 0) continue;
        char dt = entries.items[i][0];
        const char *rel = entries.items[i] + 2;
        char full[4096], h[65];
        if (!br_resolve_confined_path(workspace, rel, full, sizeof(full))) {
            abort_cache = true;
            break;
        }
        /* Reject symlinks at ANY component (intermediate dirs, dangling symlinks, or leaf!) before stat/sha256 */
        if (accel_has_symlink_component(workspace, rel) || accel_is_symlink_or_reparse(full)) {
            abort_cache = true;
            break;
        }
        char out_t = dt;
        bool has_hash = false;
        if (dt == 'F') {
            if (br_sha256_file(full, h)) {
                has_hash = true;
            } else if (br_dir_exists(full)) {
                if (hash_dir_listing(full, h)) { out_t = 'D'; has_hash = true; }
            } else if (!br_file_exists(full)) {
                /* Negative lookup (ENOENT) -> record 'M' so creating this file later invalidates cache! */
                out_t = 'M';
                snprintf(h, sizeof(h), "missing");
                has_hash = true;
            }
        } else {
            if (hash_dir_listing(full, h)) {
                has_hash = true;
            } else if (!br_file_exists(full) && !br_dir_exists(full)) {
                out_t = 'M';
                snprintf(h, sizeof(h), "missing");
                has_hash = true;
            }
        }
        if (!has_hash) {
            /* Fail closed: symlinks or unhashable dependencies must never be silently dropped from manifest! */
            abort_cache = true;
            break;
        }
        if (written > 0) br_sb_append_char(&js, ',');
        br_sb_append_fmt(&js, "{\"t\":\"%c\",\"p\":", out_t);
        br_sb_append_json_str(&js, rel, strlen(rel));
        br_sb_append_str(&js, ",\"h\":");
        br_sb_append_json_str(&js, h, strlen(h));
        br_sb_append_char(&js, '}');
        written++;
    }
    br_sb_append_str(&js, "]}");
    br_sl_free(&entries);

    if (abort_cache || written == 0) { br_sb_free(&js); return; }

    char tdir[4096], dst[4096], tmp[4128], rnd[9];
    br_path_join(tdir, sizeof(tdir), cache_dir, "test-files");
    if (!br_mkdir_p(tdir)) { br_sb_free(&js); return; }
    test_cache_path(cache_dir, key, dst, sizeof(dst));
    br_random_hex(rnd, 4);
    snprintf(tmp, sizeof(tmp), "%s.%s.tmp", dst, rnd);
    if (br_write_file_private(tmp, js.data, js.len)) {
#ifdef _WIN32
        if (!MoveFileExA(tmp, dst, MOVEFILE_REPLACE_EXISTING)) br_rm_rf(tmp);
#else
        if (rename(tmp, dst) != 0) br_rm_rf(tmp);
#endif
    } else {
        br_rm_rf(tmp);
    }
    br_sb_free(&js);
}

static void save_test_file_cache(const char *cache_dir, const char *workspace, const char *workdir,
                                 const char *test_file_rel, const char key[65], double ms,
                                 bool no_subshard, const char *log_text, const br_strlist *masks,
                                 const char *dep_log_path) {
    const char *arr[1] = { dep_log_path };
    save_test_file_cache_multi(cache_dir, workspace, workdir, test_file_rel, key, ms, no_subshard, log_text, masks, arr, 1);
}

typedef struct {
    test_file_item *item;
    int             sub_idx;   /* -1 = whole file; 0..sub_tot-1 = sub-shard */
    int             sub_tot;   /* 1 = whole file; >= 2 = sub-sharded */
    double          est_ms;
    char            dep_log[4096];
    bool            ok;
    bool            has_hooks;
    long            sub_count;
    char            sub_sig[64];
    bool            emitted_side_effects;
    double          run_ms;
    char           *log;
    char            err[256];
    br_kvmap        out_env;
    br_strlist      out_path;
    br_kvmap        out_outputs;
    br_kvmap        out_state;
    br_strlist      out_masks;
    br_strbuf       out_summary;
    bool            outs_inited;
} shard_task;

static int cmp_task_lpt(const void *a, const void *b) {
    const shard_task *ta = (const shard_task *)a;
    const shard_task *tb = (const shard_task *)b;
    if (tb->est_ms > ta->est_ms) return 1;
    if (tb->est_ms < ta->est_ms) return -1;
    int c = strcmp(ta->item->file, tb->item->file);
    if (c != 0) return c;
    return ta->sub_idx - tb->sub_idx;
}

static void shard_task_free_outs(shard_task *tk) {
    if (!tk || !tk->outs_inited) return;
    br_kv_free(&tk->out_env);
    br_sl_free(&tk->out_path);
    br_kv_free(&tk->out_outputs);
    br_kv_free(&tk->out_state);
    br_sl_free(&tk->out_masks);
    br_sb_free(&tk->out_summary);
    tk->outs_inited = false;
}

static void run_shard_task(const br_accel_req *req, const char *flags, const char *tracer_url,
                           const char *tmp_base, bool is_parallel, const char *locked_nm_roots, double deadline_ms, shard_task *tk) {
    /* Abort immediately without spawning doomed processes if already cancelled or past deadline */
    if (br_signal_stopped()) {
        tk->ok = false;
        snprintf(tk->err, sizeof(tk->err), "run cancelled");
        return;
    }
    if (req->cancel_file && *req->cancel_file) {
        bool hit_c = false;
        const char *cp = req->cancel_file;
        while (*cp) {
            const char *nl = strchr(cp, '\n');
            if (!nl) { if (*cp && br_file_exists(cp)) hit_c = true; break; }
            size_t cl = (size_t)(nl - cp);
            if (cl > 0 && cl < 4096) {
                char cbuf[4096];
                memcpy(cbuf, cp, cl);
                cbuf[cl] = '\0';
                if (br_file_exists(cbuf)) { hit_c = true; break; }
            }
            cp = nl + 1;
        }
        if (hit_c) {
            tk->ok = false;
            snprintf(tk->err, sizeof(tk->err), "run cancelled");
            return;
        }
    }
    int64_t rem_to = 0;
    if (deadline_ms > 0.0) {
        double left = deadline_ms - br_now_ms();
        if (left <= 0.0) {
            tk->ok = false;
            snprintf(tk->err, sizeof(tk->err), "test file '%s' timed out", tk->item->file);
            return;
        }
        rem_to = (int64_t)left;
        if (rem_to < 1) rem_to = 1;
    }

    char rnd[17], meta_log[4096] = {0};
    br_random_hex(rnd, 8);
    tk->dep_log[0] = '\0';

    br_kvmap tenv; br_kv_init(&tenv);
    br_kv_copy(&tenv, req->env);
    /* Always scrub internal preload control env vars (from workflow env: / GITHUB_ENV / host env) before injecting preload! */
#ifdef _WIN32
    br_kv_set_ci(&tenv, "BR_DEP_LOG", "");
    br_kv_set_ci(&tenv, "BR_WS_ROOT", "");
    br_kv_set_ci(&tenv, "BR_LOCKED_NM_ROOTS", "");
    br_kv_set_ci(&tenv, "BR_SUBSHARD", "");
    br_kv_set_ci(&tenv, "BR_SUBSHARD_TARGET", "");
    br_kv_set_ci(&tenv, "BR_SUBSHARD_META", "");
#else
    br_kv_set(&tenv, "BR_DEP_LOG", "");
    br_kv_set(&tenv, "BR_WS_ROOT", "");
    br_kv_set(&tenv, "BR_LOCKED_NM_ROOTS", "");
    br_kv_set(&tenv, "BR_SUBSHARD", "");
    br_kv_set(&tenv, "BR_SUBSHARD_TARGET", "");
    br_kv_set(&tenv, "BR_SUBSHARD_META", "");
#endif

    bool effective_cache = req->use_cache && !req->sandbox_strict;
    bool need_preload = (effective_cache || tk->sub_tot >= 2) && tracer_url && tracer_url[0];
    if (need_preload) {
        if (effective_cache) {
            snprintf(tk->dep_log, sizeof(tk->dep_log), "%s%sdeps-%s.log", tmp_base,
#ifdef _WIN32
                "\\",
#else
                "/",
#endif
                rnd);
            if (br_write_file_private(tk->dep_log, "", 0)) {
#ifdef _WIN32
                br_kv_set_ci(&tenv, "BR_DEP_LOG", tk->dep_log);
                br_kv_set_ci(&tenv, "BR_WS_ROOT", req->workspace);
                br_kv_set_ci(&tenv, "BR_LOCKED_NM_ROOTS", locked_nm_roots ? locked_nm_roots : "");
#else
                br_kv_set(&tenv, "BR_DEP_LOG", tk->dep_log);
                br_kv_set(&tenv, "BR_WS_ROOT", req->workspace);
                br_kv_set(&tenv, "BR_LOCKED_NM_ROOTS", locked_nm_roots ? locked_nm_roots : "");
#endif
            } else {
                tk->dep_log[0] = '\0';
            }
        }
        if (tk->sub_tot >= 2 && tk->sub_idx >= 0) {
            char sub_val[32], target_abs[4096];
            snprintf(sub_val, sizeof(sub_val), "%d/%d", tk->sub_idx, tk->sub_tot);
            if (br_resolve_confined_path(req->workdir, tk->item->file, target_abs, sizeof(target_abs))) {
                snprintf(meta_log, sizeof(meta_log), "%s%smeta-%s.log", tmp_base,
#ifdef _WIN32
                    "\\",
#else
                    "/",
#endif
                    rnd);
                (void)br_write_file_private(meta_log, "", 0);
#ifdef _WIN32
                br_kv_set_ci(&tenv, "BR_SUBSHARD", sub_val);
                br_kv_set_ci(&tenv, "BR_SUBSHARD_TARGET", target_abs);
                br_kv_set_ci(&tenv, "BR_SUBSHARD_META", meta_log);
#else
                br_kv_set(&tenv, "BR_SUBSHARD", sub_val);
                br_kv_set(&tenv, "BR_SUBSHARD_TARGET", target_abs);
                br_kv_set(&tenv, "BR_SUBSHARD_META", meta_log);
#endif
            }
        }
#ifdef _WIN32
        const char *prev_no = br_kv_get_ci(&tenv, "NODE_OPTIONS");
#else
        const char *prev_no = br_kv_get(&tenv, "NODE_OPTIONS");
#endif
        br_strbuf no_sb; br_sb_init(&no_sb);
        br_sb_append_str(&no_sb, "--import=");
        br_sb_append_str(&no_sb, tracer_url);
        if (prev_no && *prev_no) {
            br_sb_append_char(&no_sb, ' ');
            br_sb_append_str(&no_sb, prev_no);
        }
#ifdef _WIN32
        br_kv_set_ci(&tenv, "NODE_OPTIONS", no_sb.data ? no_sb.data : "");
#else
        br_kv_set(&tenv, "NODE_OPTIONS", no_sb.data ? no_sb.data : "");
#endif
        br_sb_free(&no_sb);
    }

    br_strbuf cmd; br_sb_init(&cmd);
    br_sb_append_str(&cmd, "node --test");
    if (flags && *flags) { br_sb_append_char(&cmd, ' '); br_sb_append_str(&cmd, flags); }
    br_sb_append_char(&cmd, ' ');
    br_sb_append_str(&cmd, tk->item->file);

    shard_task_free_outs(tk);
    br_kv_init(&tk->out_env); br_kv_init(&tk->out_outputs); br_kv_init(&tk->out_state);
    br_sl_init(&tk->out_path); br_sl_init(&tk->out_masks);
    br_sb_init(&tk->out_summary);
    tk->outs_inited = true;
    br_strbuf tlog; br_sb_init(&tlog);

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = cmd.data;
    ereq.shell = req->shell;
    ereq.workdir = req->workdir;
    ereq.workspace = req->workspace;
    ereq.env = &tenv;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = rem_to;
    ereq.sandbox = req->sandbox;
    ereq.sandbox_strict = req->sandbox_strict;
    ereq.stream_live = !is_parallel && req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.cancel_file = req->cancel_file;
    ereq.extra_rw_dir = tmp_base;
    ereq.event_path = req->event_path;
    ereq.out_env = &tk->out_env;
    ereq.out_path = &tk->out_path;
    ereq.out_outputs = &tk->out_outputs;
    ereq.out_state = &tk->out_state;
    ereq.out_summary = &tk->out_summary;
    ereq.out_masks = &tk->out_masks;
    ereq.out_log = &tlog;

    br_exec_res eres;
    char lerr[256] = {0};
    bool ran = br_exec_run(&ereq, &eres, lerr, sizeof(lerr));
    tk->run_ms = eres.elapsed_ms;
    tk->ok = ran && eres.exit_code == 0;
    if (tk->out_env.len > 0 || tk->out_path.len > 0 || tk->out_outputs.len > 0 ||
        tk->out_state.len > 0 || tk->out_masks.len > 0 || tk->out_summary.len > 0) {
        tk->emitted_side_effects = true;
    }
    tk->sub_count = -1;
    tk->sub_sig[0] = '\0';
    if (meta_log[0]) {
        size_t mlen = 0;
        char *mraw = read_dep_log_safe(meta_log, &mlen);
        /* Fail closed: if subMeta was unwritable/missing INIT:1, recorded HAS_HOOKS:1, or omitted/corrupted SUB_COUNT:/SUB_SIG:, force serial retry! */
        const char *scp = mraw ? strstr(mraw, "SUB_COUNT:") : NULL;
        const char *sgp = mraw ? strstr(mraw, "SUB_SIG:") : NULL;
        if (!mraw || strstr(mraw, "INIT:1") == NULL || strstr(mraw, "HAS_HOOKS:1") != NULL || !scp || !sgp) {
            tk->has_hooks = true;
        } else {
            char *ep = NULL;
            errno = 0;
            long cnt = strtol(scp + 10, &ep, 10);
            const char *sv = sgp + 8;
            size_t slen = 0;
            while (sv[slen] && sv[slen] != '\n' && sv[slen] != '\r' && slen < 63) slen++;
            if (errno == ERANGE || ep == scp + 10 || cnt < 0 || (*ep != '\n' && *ep != '\r' && *ep != '\0') ||
                slen == 0 || (sv[slen] != '\n' && sv[slen] != '\r' && sv[slen] != '\0')) {
                tk->has_hooks = true;
            } else {
                tk->sub_count = cnt;
                memcpy(tk->sub_sig, sv, slen);
                tk->sub_sig[slen] = '\0';
            }
        }
        free(mraw);
        br_rm_rf(meta_log);
    }
    if (!tk->ok) {
        if (lerr[0]) snprintf(tk->err, sizeof(tk->err), "%s", lerr);
        else snprintf(tk->err, sizeof(tk->err), "test file '%s' exited with code %d%s",
                      tk->item->file, eres.exit_code, eres.timed_out ? " (timed out)" : "");
    }
    free(tk->log);
    tk->log = br_sb_take(&tlog);

    br_sb_free(&cmd);
    br_kv_free(&tenv);
}

typedef struct {
    const br_accel_req *req;
    const char         *flags;
    const char         *tracer_url;
    const char         *tmp_base;
    const char         *locked_nm_roots;
    double              deadline_ms;
    shard_task         *tasks;
    size_t              task_len;
    size_t              next_idx;
#ifdef _WIN32
    CRITICAL_SECTION    mu;
#else
    pthread_mutex_t     mu;
#endif
} shard_pool;

#ifdef _WIN32
static DWORD WINAPI shard_worker(LPVOID arg)
#else
static void *shard_worker(void *arg)
#endif
{
    shard_pool *sp = (shard_pool *)arg;
    for (;;) {
        size_t idx;
#ifdef _WIN32
        EnterCriticalSection(&sp->mu);
        idx = sp->next_idx++;
        LeaveCriticalSection(&sp->mu);
#else
        pthread_mutex_lock(&sp->mu);
        idx = sp->next_idx++;
        pthread_mutex_unlock(&sp->mu);
#endif
        if (idx >= sp->task_len) break;
        run_shard_task(sp->req, sp->flags, sp->tracer_url, sp->tmp_base, true, sp->locked_nm_roots, sp->deadline_ms, &sp->tasks[idx]);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static bool flags_disallow_subshard(const char *flags) {
    if (!flags || !*flags) return false;
    return strstr(flags, "--test-only") != NULL ||
           strstr(flags, "--test-name-pattern") != NULL ||
           strstr(flags, "--test-skip-pattern") != NULL;
}

static void merge_task_outs_to_req(const shard_task *tk, const br_accel_req *req) {
    if (!tk || !tk->outs_inited || !req) return;
    if (req->out_env) br_kv_copy(req->out_env, &tk->out_env);
    if (req->out_outputs) br_kv_copy(req->out_outputs, &tk->out_outputs);
    if (req->out_state) br_kv_copy(req->out_state, &tk->out_state);
    if (req->out_path) {
        for (size_t i = 0; i < tk->out_path.len; i++) br_sl_push(req->out_path, tk->out_path.items[i]);
    }
    if (req->out_masks) {
        for (size_t i = 0; i < tk->out_masks.len; i++) br_sl_push(req->out_masks, tk->out_masks.items[i]);
    }
    if (req->out_summary && tk->out_summary.len > 0) {
        br_sb_append(req->out_summary, tk->out_summary.data, tk->out_summary.len);
    }
}

static bool is_unsafe_node_options(const char *no) {
    if (!no || !*no) return false;
    /* Fail closed on quotes, backslashes, or non-whitespace control chars (Node parses double-quoted NODE_OPTIONS!) */
    for (const unsigned char *q = (const unsigned char *)no; *q; q++) {
        if (*q == '"' || *q == '\'' || *q == '\\') return true;
        if (*q < 0x20 && !isspace(*q)) return true;
    }
    const char *p = no;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) p++;
        if (!*p) break;
        const char *s = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        size_t n = (size_t)(p - s);
        /* Extract flag name prefix before `=` and normalize `_` -> `-` for `--*` flags (matching Node's OptionsParser) */
        const char *eq = (const char *)memchr(s, '=', n);
        size_t flen = eq ? (size_t)(eq - s) : n;
        char fbuf[128];
        if (flen >= sizeof(fbuf)) flen = sizeof(fbuf) - 1;
        bool is_long = (flen >= 2 && s[0] == '-' && s[1] == '-');
        for (size_t i = 0; i < flen; i++) {
            fbuf[i] = (is_long && s[i] == '_') ? '-' : s[i];
        }
        fbuf[flen] = '\0';
        if (strcmp(fbuf, "--env-file") == 0 || strcmp(fbuf, "--env-file-if-exists") == 0 ||
            strcmp(fbuf, "-r") == 0 || strcmp(fbuf, "--require") == 0 ||
            strcmp(fbuf, "--import") == 0 || strcmp(fbuf, "--loader") == 0 ||
            strcmp(fbuf, "--experimental-loader") == 0 ||
            strcmp(fbuf, "--permission") == 0 || strcmp(fbuf, "--experimental-permission") == 0 ||
            strncmp(fbuf, "--allow-", 8) == 0 ||
            strcmp(fbuf, "--test") == 0 || strncmp(fbuf, "--test-", 7) == 0 ||
            strncmp(fbuf, "--experimental-test-", 20) == 0 ||
            strcmp(fbuf, "--config-file") == 0 ||
            strcmp(fbuf, "--experimental-config-file") == 0 ||
            strcmp(fbuf, "--experimental-default-config-file") == 0 ||
            strcmp(fbuf, "--icu-data-dir") == 0 ||
            strcmp(fbuf, "--experimental-sea-config") == 0 ||
            strcmp(fbuf, "--snapshot-blob") == 0 ||
            strcmp(fbuf, "--build-snapshot") == 0 ||
            strcmp(fbuf, "--build-snapshot-config") == 0 ||
            strcmp(fbuf, "--openssl-config") == 0 ||
            strcmp(fbuf, "--localstorage-file") == 0 ||
            strcmp(fbuf, "--experimental-policy") == 0 ||
            strcmp(fbuf, "--run") == 0 ||
            strcmp(fbuf, "--check") == 0 ||
            strcmp(fbuf, "-c") == 0 ||
            strcmp(fbuf, "--watch") == 0 ||
            strcmp(fbuf, "--watch-path") == 0 ||
            strcmp(fbuf, "--watch-preserve-output") == 0) {
            return true;
        }
    }
    return false;
}

static bool canon_path_for_prefix(const char *p, char *out, size_t cap) {
    if (!p || !*p || cap < 4) return false;
#ifdef _WIN32
    HANDLE h = CreateFileA(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        char fp[4096];
        DWORD n = GetFinalPathNameByHandleA(h, fp, sizeof(fp), FILE_NAME_NORMALIZED);
        CloseHandle(h);
        if (n > 0 && n < sizeof(fp)) {
            if (strncmp(fp, "\\\\?\\UNC\\", 8) == 0) {
                snprintf(out, cap, "\\\\%s", fp + 8);
            } else if (strncmp(fp, "\\\\?\\", 4) == 0) {
                snprintf(out, cap, "%s", fp + 4);
            } else {
                snprintf(out, cap, "%s", fp);
            }
            for (char *q = out; *q; q++) if (*q == '\\') *q = '/';
            size_t ol = strlen(out);
            while (ol > 1 && out[ol - 1] == '/' && !(ol == 3 && out[1] == ':')) out[--ol] = '\0';
            return true;
        }
    }
    return false;
#else
    char *rp = realpath(p, NULL);
    if (!rp) return false;
    snprintf(out, cap, "%s", rp);
    free(rp);
    size_t ol = strlen(out);
    while (ol > 1 && out[ol - 1] == '/') out[--ol] = '\0';
    return true;
#endif
}

static bool has_untraced_node_startup_env(const br_kvmap *env, const char *workspace) {
    static const char *req_keys[] = {
        "NODE_PATH",
        "OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES",
        "NODE_ICU_DATA", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "NODE_V8_COVERAGE",
        "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
        "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH", "DYLD_FRAMEWORK_PATH", "DYLD_FALLBACK_LIBRARY_PATH",
        NULL
    };
    if (env) {
        for (int i = 0; req_keys[i]; i++) {
#ifdef _WIN32
            const char *v = br_kv_get_ci(env, req_keys[i]);
#else
            const char *v = br_kv_get(env, req_keys[i]);
#endif
            if (v && *v) return true;
        }
    }
    /* Host-inherited cert env vars (forwarded by br_exec): fail closed if relative, uncanonicalizable, or inside workspace */
    static const char *host_cert_keys[] = { "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "SSL_CERT_DIR", NULL };
    char ws_canon[4096] = {0};
    bool has_ws_canon = workspace && *workspace && canon_path_for_prefix(workspace, ws_canon, sizeof(ws_canon));
    size_t wlen = has_ws_canon ? strlen(ws_canon) : 0;
    for (int i = 0; host_cert_keys[i]; i++) {
        const char *hv = getenv(host_cert_keys[i]);
        if (!hv || !*hv) continue;
#ifdef _WIN32
        bool is_abs = (isalpha((unsigned char)hv[0]) && hv[1] == ':' && (hv[2] == '\\' || hv[2] == '/')) ||
                      (hv[0] == '\\' && hv[1] == '\\') || (hv[0] == '/' && hv[1] == '/');
#else
        bool is_abs = (hv[0] == '/');
#endif
        if (!is_abs) return true;
        char hv_canon[4096] = {0};
        if (!canon_path_for_prefix(hv, hv_canon, sizeof(hv_canon))) return true;
        if (!has_ws_canon) return true;
#ifdef _WIN32
        if (br_strncasecmp(hv_canon, ws_canon, wlen) == 0 && (hv_canon[wlen] == '\0' || hv_canon[wlen] == '/')) return true;
#else
        if (strncmp(hv_canon, ws_canon, wlen) == 0 && (hv_canon[wlen] == '\0' || hv_canon[wlen] == '/')) return true;
#endif
    }
    return false;
}

int br_accel_node_test_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->cmd || !req->workdir || !req->workspace) return 0;
    if (req->sandbox_strict) return 0; /* never run shared test accelerator / /tmp tracer in strict fork-PR sandbox */
    if (!is_shell_compat(req->shell)) return 0;
    /* Fail closed if workflow NODE_OPTIONS or startup env vars specify untraced C/C++ files! */
#ifdef _WIN32
    const char *req_no = req->env ? br_kv_get_ci(req->env, "NODE_OPTIONS") : NULL;
#else
    const char *req_no = req->env ? br_kv_get(req->env, "NODE_OPTIONS") : NULL;
#endif
    if (is_unsafe_node_options(req_no) || has_untraced_node_startup_env(req->env, req->workspace)) return 0;
    bool effective_cache = req->use_cache && req->cache_dir && req->cache_dir[0];
    int req_shards = req->shard_tests;
    if (req_shards < 0) req_shards = detect_auto_shards();
    if (!effective_cache && req_shards <= 1) return 0;
    if (err && err_cap > 0) err[0] = '\0';

    br_strbuf flags; br_sb_init(&flags);
    br_strlist files; br_sl_init(&files);
    bool from_npm = false;
    char npm_script[2048] = {0};
    char npm_event[200] = {0};
    if (!parse_node_test_cmd(req->cmd, req->workdir, &flags, &files, &from_npm, npm_script, sizeof(npm_script), npm_event, sizeof(npm_event))) {
        br_sb_free(&flags);
        br_sl_free(&files);
        return 0;
    }
    if (files.len == 1) {
        bool single_subshardable = (req_shards >= 2) && !req->no_subshard && !flags_disallow_subshard(flags.data ? flags.data : "");
        if (single_subshardable && req->prefer_kernel_trace) {
            char full_one[4096] = {0};
            size_t one_bytes = 0;
            if (br_resolve_confined_path(req->workdir, files.items[0], full_one, sizeof(full_one))) {
                one_bytes = get_file_size_bytes(full_one);
            }
            if (one_bytes < 16384 || (full_one[0] && file_likely_uses_hooks(full_one))) {
                single_subshardable = false;
            }
        }
        if ((!effective_cache || req->prefer_kernel_trace) && !single_subshardable) {
            br_sb_free(&flags);
            br_sl_free(&files);
            return 0;
        }
    }

    /* When unwrapping `npm test` / `npm run test`, synthesize node_modules/.bin PATH and npm lifecycle env vars */
    br_accel_req eff_req = *req;
    br_kvmap npm_env; br_kv_init(&npm_env);
    br_strlist npm_extra_path; br_sl_init(&npm_extra_path);
    if (from_npm) {
        br_kv_copy(&npm_env, req->env);
        /* Note: br_exec.c:build_merged_env iterates extra_path IN REVERSE (last element = highest PATH priority!).
         * Push req->extra_path first, then ancestor node_modules/.bin from workspace DOWN to workdir so
         * <workdir>/node_modules/.bin is LAST in npm_extra_path -> FIRST in PATH (exact real `npm test` precedence!). */
        if (req->extra_path) {
            for (size_t pi = 0; pi < req->extra_path->len; pi++) {
                br_sl_push(&npm_extra_path, req->extra_path->items[pi]);
            }
        }
        br_strlist anc_bins; br_sl_init(&anc_bins);
        char ws_c[4096] = {0}, cur[4096] = {0};
        if (req->workspace && *req->workspace) {
            if (!canon_path_for_prefix(req->workspace, ws_c, sizeof(ws_c))) snprintf(ws_c, sizeof(ws_c), "%s", req->workspace);
        }
        if (req->workdir && *req->workdir) {
            if (!canon_path_for_prefix(req->workdir, cur, sizeof(cur))) snprintf(cur, sizeof(cur), "%s", req->workdir);
        }
        for (int depth = 0; depth < 32 && cur[0]; depth++) {
            char bin_dir[4096];
#ifdef _WIN32
            br_path_join(bin_dir, sizeof(bin_dir), cur, "node_modules\\.bin");
            for (char *q = bin_dir; *q; q++) if (*q == '/') *q = '\\';
#else
            br_path_join(bin_dir, sizeof(bin_dir), cur, "node_modules/.bin");
#endif
            if (br_dir_exists(bin_dir)) br_sl_push(&anc_bins, bin_dir);
            if (ws_c[0] && path_equals_os(cur, ws_c)) break;
            if (ws_c[0] && !path_is_same_or_inside(cur, ws_c)) break;
            if (!path_step_parent(cur)) break;
            if (ws_c[0] && !path_is_same_or_inside(cur, ws_c)) break;
        }
        for (size_t bi = anc_bins.len; bi > 0; bi--) {
            br_sl_push(&npm_extra_path, anc_bins.items[bi - 1]);
        }
        br_sl_free(&anc_bins);
        char pkg_json_p[4096];
        br_path_join(pkg_json_p, sizeof(pkg_json_p), req->workdir, "package.json");
#ifdef _WIN32
#  define BR_NPM_GET(m, k) br_kv_get_ci((m), (k))
#  define BR_NPM_SET(m, k, v) br_kv_set_ci((m), (k), (v))
#else
#  define BR_NPM_GET(m, k) br_kv_get((m), (k))
#  define BR_NPM_SET(m, k, v) br_kv_set((m), (k), (v))
#endif
        if (!BR_NPM_GET(&npm_env, "npm_lifecycle_event")) BR_NPM_SET(&npm_env, "npm_lifecycle_event", npm_event[0] ? npm_event : "test");
        if (npm_script[0] && !BR_NPM_GET(&npm_env, "npm_lifecycle_script")) BR_NPM_SET(&npm_env, "npm_lifecycle_script", npm_script);
        if (!BR_NPM_GET(&npm_env, "INIT_CWD")) BR_NPM_SET(&npm_env, "INIT_CWD", req->workdir);
        if (!BR_NPM_GET(&npm_env, "npm_package_json")) BR_NPM_SET(&npm_env, "npm_package_json", pkg_json_p);
        {
            size_t plen = 0;
            char *praw = br_read_file_safe_regular(pkg_json_p, 2 * 1024 * 1024, &plen);
            if (praw) {
                br_jval *pjv = br_json_parse(praw, plen);
                free(praw);
                if (pjv && pjv->type == BR_J_OBJ) {
                    const br_jval *pn = br_json_get(pjv, "name");
                    if (pn && pn->type == BR_J_STR && pn->sval && !BR_NPM_GET(&npm_env, "npm_package_name")) {
                        BR_NPM_SET(&npm_env, "npm_package_name", pn->sval);
                    }
                    const br_jval *pv = br_json_get(pjv, "version");
                    if (pv && pv->type == BR_J_STR && pv->sval && !BR_NPM_GET(&npm_env, "npm_package_version")) {
                        BR_NPM_SET(&npm_env, "npm_package_version", pv->sval);
                    }
                }
                br_json_free(pjv);
            }
        }
#undef BR_NPM_GET
#undef BR_NPM_SET
        eff_req.env = &npm_env;
        eff_req.extra_path = &npm_extra_path;
    }

    double t0 = br_now_ms();
    double deadline_ms = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    br_strbuf locked_nm_roots; br_sb_init(&locked_nm_roots);
    char base_env_hash[65];
    br_strbuf key_tag_extra; br_sb_init(&key_tag_extra);
    if (from_npm) {
        br_sb_append_str(&key_tag_extra, "npm:");
        if (npm_event[0]) { br_sb_append_str(&key_tag_extra, npm_event); br_sb_append_char(&key_tag_extra, ':'); }
        if (npm_script[0]) br_sb_append_str(&key_tag_extra, npm_script);
        br_sb_append_char(&key_tag_extra, ':');
    }
    if (flags.data) br_sb_append_str(&key_tag_extra, flags.data);
    /* Hash portable req->env & req->extra_path (never ephemeral isolated-ws INIT_CWD/npm_package_json/node_modules/.bin paths!).
     * Pass NULL for out_locked_nm_roots so BR_DEP_TRACER_MJS traces every actually-accessed node_modules/ file individually
     * instead of invalidating all tests on unrelated lockfile (e.g. Dependabot devDep) bumps. */
    compute_accel_env_hash("node-test-v4", req->workspace, req->workdir, req->logical_wd,
                           key_tag_extra.data ? key_tag_extra.data : "", req->env, req->extra_path,
                           req->sandbox, req->sandbox_strict, NULL, base_env_hash);
    br_sb_free(&key_tag_extra);
    const char *locked_nm_str = locked_nm_roots.data ? locked_nm_roots.data : "";

    test_file_item *items = (test_file_item *)calloc(files.len, sizeof(test_file_item));
    test_file_item **missed = (test_file_item **)calloc(files.len, sizeof(test_file_item *));
    if (!items || !missed) {
        free(items); free(missed); br_sb_free(&locked_nm_roots); br_kv_free(&npm_env); br_sl_free(&npm_extra_path); br_sb_free(&flags); br_sl_free(&files);
        return 0;
    }

    size_t cached_cnt = 0, missed_cnt = 0;
    for (size_t i = 0; i < files.len; i++) {
        items[i].file = files.items[i];
        char full_tf[4096] = {0};
        if (br_resolve_confined_path(req->workdir, items[i].file, full_tf, sizeof(full_tf))) {
            items[i].file_bytes = get_file_size_bytes(full_tf);
        } else {
            full_tf[0] = '\0';
        }
        /* Cold-run LPT heuristic: estimate runtime from file byte size before history exists! */
        items[i].hist_ms = 200.0 + (double)items[i].file_bytes * 0.30;

        char ksrc[2048];
        snprintf(ksrc, sizeof(ksrc), "%s::%s", base_env_hash, items[i].file);
        br_sha256_hex(ksrc, strlen(ksrc), items[i].key);

        char *cached_log = NULL;
        if (effective_cache && lookup_test_file_cache(req->cache_dir, req->workspace, items[i].file,
                                                     items[i].key, req->masks,
                                                     &items[i].hist_ms, &items[i].no_subshard, &cached_log)) {
            items[i].cached = true;
            items[i].ok = true;
            items[i].log = cached_log;
            cached_cnt++;
        } else {
            free(cached_log);
            if (!items[i].no_subshard && full_tf[0] && items[i].file_bytes >= 16384 && file_likely_uses_hooks(full_tf)) {
                items[i].no_subshard = true;
            }
            missed[missed_cnt++] = &items[i];
        }
    }

    size_t subsharded_files = 0;
    bool all_ok = true;
    if (missed_cnt > 0) {
        if (missed_cnt > 1) qsort(missed, missed_cnt, sizeof(test_file_item *), cmp_tfi_lpt);

        char tmp_root[2048], tmp_base[4096], rnd[17], sub_dir[32];
        br_temp_dir(tmp_root, sizeof(tmp_root));
        br_random_hex(rnd, 8);
        snprintf(sub_dir, sizeof(sub_dir), "br-tacc-%s", rnd);
        br_path_join(tmp_base, sizeof(tmp_base), tmp_root, sub_dir);
        if (!br_mkdir_private(tmp_base)) {
            free(items); free(missed); br_sb_free(&locked_nm_roots); br_kv_free(&npm_env); br_sl_free(&npm_extra_path); br_sb_free(&flags); br_sl_free(&files);
            return 0;
        }
#ifdef _WIN32
        {
            HANDLE th = CreateFileA(tmp_base, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (th != INVALID_HANDLE_VALUE) {
                char fp[4096];
                DWORD fn = GetFinalPathNameByHandleA(th, fp, sizeof(fp), FILE_NAME_NORMALIZED);
                CloseHandle(th);
                if (fn > 0 && fn < sizeof(fp)) {
                    if (strncmp(fp, "\\\\?\\UNC\\", 8) == 0) {
                        snprintf(tmp_base, sizeof(tmp_base), "\\\\%s", fp + 8);
                    } else if (strncmp(fp, "\\\\?\\", 4) == 0) {
                        snprintf(tmp_base, sizeof(tmp_base), "%s", fp + 4);
                    } else {
                        snprintf(tmp_base, sizeof(tmp_base), "%s", fp);
                    }
                }
            }
        }
#else
        {
            char *rp = realpath(tmp_base, NULL);
            if (rp) { snprintf(tmp_base, sizeof(tmp_base), "%s", rp); free(rp); }
        }
#endif

        const char *fstr = flags.data ? flags.data : "";
        const char *tc1 = strstr(fstr, "--test-concurrency=1");
        const char *tc2 = strstr(fstr, "--test-concurrency 1");
        bool force_serial = (tc1 != NULL && (tc1[20] == '\0' || tc1[20] == ' ')) ||
                            (tc2 != NULL && (tc2[20] == '\0' || tc2[20] == ' '));
        int eff_shards = force_serial ? 1 : req_shards;
        bool can_subshard = (eff_shards >= 2) && !req->no_subshard && !flags_disallow_subshard(fstr);

        /* Build unified dynamic work-stealing queue (whole files + sub-sharded large files!) */
        size_t total_tasks = 0;
        for (size_t i = 0; i < missed_cnt; i++) {
            test_file_item *it = missed[i];
            int stot = 1;
            if (can_subshard && !it->no_subshard) {
                if (it->hist_ms >= 20000.0 || it->file_bytes >= 65536) {
                    stot = req_shards < 4 ? req_shards : 4;
                } else if (it->hist_ms >= 8000.0 || it->file_bytes >= 16384) {
                    stot = req_shards < 2 ? req_shards : 2;
                }
            }
            it->sub_tot = stot;
            if (stot >= 2) subsharded_files++;
            total_tasks += (size_t)stot;
        }

        shard_task *tasks = (shard_task *)calloc(total_tasks, sizeof(shard_task));
        if (!tasks) {
            br_rm_rf(tmp_base);
            free(items); free(missed); br_sb_free(&locked_nm_roots); br_kv_free(&npm_env); br_sl_free(&npm_extra_path); br_sb_free(&flags); br_sl_free(&files);
            return 0;
        }
        size_t ti = 0;
        for (size_t i = 0; i < missed_cnt; i++) {
            test_file_item *it = missed[i];
            if (it->sub_tot >= 2) {
                for (int s = 0; s < it->sub_tot; s++) {
                    tasks[ti].item = it;
                    tasks[ti].sub_idx = s;
                    tasks[ti].sub_tot = it->sub_tot;
                    tasks[ti].est_ms = it->hist_ms / (double)it->sub_tot;
                    ti++;
                }
            } else {
                tasks[ti].item = it;
                tasks[ti].sub_idx = -1;
                tasks[ti].sub_tot = 1;
                tasks[ti].est_ms = it->hist_ms;
                ti++;
            }
        }
        if (total_tasks > 1) qsort(tasks, total_tasks, sizeof(shard_task), cmp_task_lpt);

        br_strbuf tracer_url; br_sb_init(&tracer_url);
        if (effective_cache || subsharded_files > 0) {
            char tracer_path[4096];
            br_path_join(tracer_path, sizeof(tracer_path), tmp_base, "br-dep-trace.mjs");
            if (!br_write_file_private(tracer_path, BR_DEP_TRACER_MJS, strlen(BR_DEP_TRACER_MJS))) {
                free(tasks);
                br_sb_free(&tracer_url);
                br_rm_rf(tmp_base);
                free(items); free(missed); br_sb_free(&locked_nm_roots); br_kv_free(&npm_env); br_sl_free(&npm_extra_path); br_sb_free(&flags); br_sl_free(&files);
                return 0;
            }
            char norm_tr[4096];
            snprintf(norm_tr, sizeof(norm_tr), "%s", tracer_path);
            for (char *p = norm_tr; *p; p++) if (*p == '\\') *p = '/';
#ifdef _WIN32
            if (norm_tr[0] == '/' && norm_tr[1] == '/') {
                br_sb_append_str(&tracer_url, "file:");
            } else {
                br_sb_append_str(&tracer_url, "file:///");
            }
#else
            br_sb_append_str(&tracer_url, "file://");
#endif
            append_percent_encoded_url_path(&tracer_url, norm_tr);
        }

        int nshards = eff_shards;
        if (nshards > (int)total_tasks) nshards = (int)total_tasks;
        if (nshards > 16) nshards = 16;

        const char *turl = tracer_url.data ? tracer_url.data : "";
        if (nshards > 1) {
            shard_pool sp;
            memset(&sp, 0, sizeof(sp));
            sp.req = &eff_req;
            sp.flags = fstr;
            sp.tracer_url = turl;
            sp.tmp_base = tmp_base;
            sp.locked_nm_roots = locked_nm_str;
            sp.deadline_ms = deadline_ms;
            sp.tasks = tasks;
            sp.task_len = total_tasks;
#ifdef _WIN32
            InitializeCriticalSection(&sp.mu);
            HANDLE *ths = (HANDLE *)calloc((size_t)nshards, sizeof(HANDLE));
            int created = 0;
            if (ths) {
                for (int t = 0; t < nshards; t++) {
                    HANDLE h = CreateThread(NULL, 0, shard_worker, &sp, 0, NULL);
                    if (h) ths[created++] = h;
                }
            }
            if (created == 0) shard_worker(&sp);
            for (int t = 0; t < created; t++) { WaitForSingleObject(ths[t], INFINITE); CloseHandle(ths[t]); }
            free(ths);
            DeleteCriticalSection(&sp.mu);
#else
            pthread_mutex_init(&sp.mu, NULL);
            pthread_t *ths = (pthread_t *)calloc((size_t)nshards, sizeof(pthread_t));
            int created = 0;
            if (ths) {
                for (int t = 0; t < nshards; t++) {
                    if (pthread_create(&ths[created], NULL, shard_worker, &sp) == 0) created++;
                }
            }
            if (created == 0) shard_worker(&sp);
            for (int t = 0; t < created; t++) pthread_join(ths[t], NULL);
            free(ths);
            pthread_mutex_destroy(&sp.mu);
#endif
        } else {
            for (size_t i = 0; i < total_tasks; i++) {
                run_shard_task(&eff_req, fstr, turl, tmp_base, false, locked_nm_str, deadline_ms, &tasks[i]);
            }
        }

        /* Aggregate tasks per file; retry serially if any shard failed or hit hooks! */
        for (size_t i = 0; i < missed_cnt; i++) {
            test_file_item *it = missed[i];
            bool file_ok = true, any_hooks = false, any_side = false;
            long expected_sub = -1;
            char expected_sig[64] = {0};
            double sum_ms = 0.0;
            const char *dlogs[16];
            size_t n_dlogs = 0;
            br_strbuf comb_log; br_sb_init(&comb_log);

            for (size_t j = 0; j < total_tasks; j++) {
                if (tasks[j].item != it) continue;
                sum_ms += tasks[j].run_ms;
                if (!tasks[j].ok) {
                    file_ok = false;
                    if (!it->err[0] && tasks[j].err[0]) snprintf(it->err, sizeof(it->err), "%s", tasks[j].err);
                }
                if (tasks[j].has_hooks) any_hooks = true;
                if (it->sub_tot >= 2) {
                    if (tasks[j].sub_count < 0 || !tasks[j].sub_sig[0]) any_hooks = true;
                    else if (expected_sub < 0) {
                        expected_sub = tasks[j].sub_count;
                        snprintf(expected_sig, sizeof(expected_sig), "%s", tasks[j].sub_sig);
                    } else if (tasks[j].sub_count != expected_sub || strcmp(tasks[j].sub_sig, expected_sig) != 0) {
                        any_hooks = true;
                    }
                }
                if (tasks[j].emitted_side_effects) any_side = true;
                if (tasks[j].dep_log[0] && n_dlogs < 16) dlogs[n_dlogs++] = tasks[j].dep_log;
                if (tasks[j].log) br_sb_append_str(&comb_log, tasks[j].log);
            }

            bool need_serial = (!file_ok && (nshards > 1 || it->sub_tot >= 2)) || (it->sub_tot >= 2 && any_hooks);
            if (need_serial) {
                br_sb_free(&comb_log);
                shard_task retry_tk;
                memset(&retry_tk, 0, sizeof(retry_tk));
                retry_tk.item = it;
                retry_tk.sub_idx = -1;
                retry_tk.sub_tot = 1;
                run_shard_task(&eff_req, fstr, turl, tmp_base, false, locked_nm_str, deadline_ms, &retry_tk);
                merge_task_outs_to_req(&retry_tk, &eff_req);
                it->streamed_live = eff_req.stream_live;
                it->ok = retry_tk.ok;
                it->run_ms = retry_tk.run_ms;
                it->emitted_side_effects = retry_tk.emitted_side_effects;
                snprintf(it->err, sizeof(it->err), "%s", retry_tk.err);
                free(it->log);
                it->log = retry_tk.log;
                if (it->ok && effective_cache && retry_tk.dep_log[0] && !it->emitted_side_effects) {
                    /* Learn no_subshard=true if sub-sharding failed or saw top-level hooks! */
                    bool learn_no_sub = (it->sub_tot >= 2);
                    save_test_file_cache(req->cache_dir, req->workspace, req->workdir,
                                         it->file, it->key, retry_tk.run_ms, learn_no_sub,
                                         it->log, req->masks, retry_tk.dep_log);
                }
                if (retry_tk.dep_log[0]) br_rm_rf(retry_tk.dep_log);
                shard_task_free_outs(&retry_tk);
            } else {
                for (size_t j = 0; j < total_tasks; j++) {
                    if (tasks[j].item == it) merge_task_outs_to_req(&tasks[j], &eff_req);
                }
                it->ok = file_ok;
                it->streamed_live = (nshards <= 1 && eff_req.stream_live);
                it->run_ms = sum_ms;
                it->emitted_side_effects = any_side;
                free(it->log);
                it->log = br_sb_take(&comb_log);
                if (it->ok && effective_cache && n_dlogs == (size_t)it->sub_tot && !it->emitted_side_effects) {
                    save_test_file_cache_multi(req->cache_dir, req->workspace, req->workdir,
                                               it->file, it->key, sum_ms, it->no_subshard,
                                               it->log, req->masks, dlogs, n_dlogs);
                }
            }
        }

        for (size_t j = 0; j < total_tasks; j++) {
            if (tasks[j].dep_log[0]) br_rm_rf(tasks[j].dep_log);
            shard_task_free_outs(&tasks[j]);
            free(tasks[j].log);
        }
        free(tasks);
        br_sb_free(&tracer_url);
        br_rm_rf(tmp_base);
    }

    double elapsed = br_now_ms() - t0;
    for (size_t i = 0; i < files.len; i++) {
        if (!items[i].ok) {
            all_ok = false;
            if (!err[0] && items[i].err[0]) snprintf(err, err_cap, "%s", items[i].err);
        }
        if (req->stream_live && !items[i].streamed_live && items[i].log && items[i].log[0] && (!items[i].ok || items[i].cached)) {
#ifdef _WIN32
            _lock_file(stdout);
            fwrite(items[i].log, 1, strlen(items[i].log), stdout);
            fflush(stdout);
            _unlock_file(stdout);
#else
            flockfile(stdout);
            fwrite(items[i].log, 1, strlen(items[i].log), stdout);
            fflush(stdout);
            funlockfile(stdout);
#endif
        }
        if (items[i].log && req->out_log) {
            br_sb_append_str(req->out_log, items[i].log);
        }
        free(items[i].log);
    }

    if (req->out_log) {
        br_sb_append_fmt(req->out_log,
                         "[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s)%s in %.1f ms\n",
                         cached_cnt, files.len, missed_cnt,
                         subsharded_files ? " (sub-sharded)" : "", elapsed);
    }
    if (req->stream_live) {
#ifdef _WIN32
        _lock_file(stdout);
        fprintf(stdout, "%s[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s)%s in %.1f ms\n",
                req->log_prefix ? req->log_prefix : "", cached_cnt, files.len, missed_cnt,
                subsharded_files ? " (sub-sharded)" : "", elapsed);
        fflush(stdout);
        _unlock_file(stdout);
#else
        flockfile(stdout);
        fprintf(stdout, "%s[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s)%s in %.1f ms\n",
                req->log_prefix ? req->log_prefix : "", cached_cnt, files.len, missed_cnt,
                subsharded_files ? " (sub-sharded)" : "", elapsed);
        fflush(stdout);
        funlockfile(stdout);
#endif
    }

    free(items);
    free(missed);
    br_sb_free(&locked_nm_roots);
    br_kv_free(&npm_env);
    br_sl_free(&npm_extra_path);
    br_sb_free(&flags);
    br_sl_free(&files);

    if (out_ok) *out_ok = all_ok;
    if (out_ms) *out_ms = elapsed;
    return 1;
}
