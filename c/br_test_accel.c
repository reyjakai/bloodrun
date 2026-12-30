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
 * Tier 4: Incremental TypeScript (`tsc --incremental`) + Per-File Runtime-Traced
 * Node.js Test Caching & Parallel LPT Test Sharding (br_test_accel.c)
 * ============================================================================ */

static bool is_safe_accel_cmd(const char *cmd) {
    if (!cmd || !*cmd) return false;
    for (const char *p = cmd; *p; p++) {
        char c = *p;
        if (c == '\n' || c == '\r' || c == '&' || c == ';' || c == '|' ||
            c == '>' || c == '<' || c == '`' || c == '$' || c == '(' || c == ')' ||
            c == '"' || c == '\'') {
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

/* Hash OS/arch + extra_path + step_env (excluding ephemeral workspace/sha) + optional package-lock.json */
static void compute_accel_env_hash(const char *tag, const char *workdir, const char *logical_wd,
                                   const char *extra_key, const br_kvmap *env, const br_strlist *extra_path,
                                   char out_hex[65]) {
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    const char *plat =
#if defined(_WIN32)
        "win-x64\n";
#elif defined(__APPLE__)
        "macos\n";
#else
#  if defined(__aarch64__)
        "linux-arm64\n";
#  else
        "linux-x64\n";
#  endif
#endif
    br_sha256_update(&ctx, tag, strlen(tag) + 1);
    br_sha256_update(&ctx, plat, strlen(plat));
    if (logical_wd) br_sha256_update(&ctx, logical_wd, strlen(logical_wd) + 1);
    if (extra_key) br_sha256_update(&ctx, extra_key, strlen(extra_key) + 1);

    if (workdir) {
        char lock_p[4096], lh[65];
        br_path_join(lock_p, sizeof(lock_p), workdir, "package-lock.json");
        if (br_sha256_file(lock_p, lh)) {
            br_sha256_update(&ctx, "LOCK:", 5);
            br_sha256_update(&ctx, lh, 64);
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
            for (size_t i = 0; i < env->len; i++) {
                if (strcmp(sorted[i].key, "GITHUB_WORKSPACE") == 0) continue;
                if (strcmp(sorted[i].key, "GITHUB_SHA") == 0) continue;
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

/* Read `scripts.<name>` from `<workdir>/package.json` */
static bool read_pkg_script(const char *workdir, const char *script_name, char *out, size_t cap) {
    char ppath[4096];
    br_path_join(ppath, sizeof(ppath), workdir, "package.json");
    if (!br_file_exists(ppath)) return false;
    size_t len = 0;
    char *raw = br_read_file(ppath, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }
    const br_jval *scripts = br_json_get(jv, "scripts");
    const char *val = (scripts && scripts->type == BR_J_OBJ) ? br_json_str(scripts, script_name, NULL) : NULL;
    bool ok = false;
    if (val && *val && strlen(val) < cap) {
        snprintf(out, cap, "%s", val);
        ok = true;
    }
    br_json_free(jv);
    return ok;
}

/* ============================================================================
 * Part 1: Incremental TypeScript Accelerator (`tsc --noEmit --incremental`)
 * Copies cached `.tsbuildinfo` INTO `<workdir>/.bloodrun.tsbuildinfo` so all
 * relative paths stay 100% portable across ephemeral isolated workspaces!
 * ============================================================================ */

static bool extract_tsc_args(const char *cmd, const char *workdir, char *out_args, size_t cap) {
    if (!is_safe_accel_cmd(cmd)) return false;
    char resolved[2048];
    const char *c = cmd;
    while (*c == ' ' || *c == '\t') c++;

    if (strncmp(c, "npm run ", 8) == 0) {
        const char *sn = c + 8;
        while (*sn == ' ' || *sn == '\t') sn++;
        /* Must be a single script name with no extra args */
        for (const char *p = sn; *p; p++) {
            if (*p == ' ' || *p == '\t') return false;
        }
        if (!read_pkg_script(workdir, sn, resolved, sizeof(resolved))) return false;
        if (!is_safe_accel_cmd(resolved)) return false;
        c = resolved;
        while (*c == ' ' || *c == '\t') c++;
    }

    const char *args = NULL;
    if (strncmp(c, "npm exec -- tsc ", 16) == 0) args = c + 16;
    else if (strncmp(c, "npx tsc ", 8) == 0) args = c + 8;
    else if (strncmp(c, "npx --no-install tsc ", 21) == 0) args = c + 21;
    else if (strncmp(c, "tsc ", 4) == 0) args = c + 4;
    else return false;

    if (strstr(args, "--noEmit") == NULL) return false;
    if (strstr(args, "--incremental") != NULL || strstr(args, "--tsBuildInfoFile") != NULL ||
        strstr(args, "--watch") != NULL || strstr(args, " -w") != NULL) {
        return false;
    }
    if (strlen(args) >= cap) return false;
    snprintf(out_args, cap, "%s", args);
    return true;
}

int br_accel_tsc_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->cmd || !req->workdir || !req->cache_dir) return 0;
    char tsc_args[2048];
    if (!extract_tsc_args(req->cmd, req->workdir, tsc_args, sizeof(tsc_args))) return 0;

    /* Locate local ./node_modules/.bin/tsc */
    char tsc_bin[4096];
#ifdef _WIN32
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, "node_modules\\.bin\\tsc.cmd");
#else
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, "node_modules/.bin/tsc");
#endif
    if (!br_file_exists(tsc_bin)) return 0;

    char ts_key[65];
    char key_extra[2560];
    snprintf(key_extra, sizeof(key_extra), "%s::%s", req->job_id ? req->job_id : "", tsc_args);
    compute_accel_env_hash("tsbuild-v1", req->workdir, req->logical_wd, key_extra, req->env, req->extra_path, ts_key);

    char ts_dir[4096], cached_info[4096], local_info[4096];
    br_path_join(ts_dir, sizeof(ts_dir), req->cache_dir, "tsbuild");
    char fname[96];
    snprintf(fname, sizeof(fname), "%s.tsbuildinfo", ts_key);
    br_path_join(cached_info, sizeof(cached_info), ts_dir, fname);
    br_path_join(local_info, sizeof(local_info), req->workdir, ".bloodrun.tsbuildinfo");

    /* Copy cached .tsbuildinfo into workdir (relative paths match across isolated workspaces!) */
    br_rm_rf(local_info);
    if (br_file_exists(cached_info)) {
        (void)br_copy_file_fast(cached_info, local_info, false);
    }

    br_strbuf full_cmd; br_sb_init(&full_cmd);
#ifdef _WIN32
    br_sb_append_str(&full_cmd, "node_modules\\.bin\\tsc.cmd --incremental --tsBuildInfoFile .bloodrun.tsbuildinfo ");
#else
    br_sb_append_str(&full_cmd, "./node_modules/.bin/tsc --incremental --tsBuildInfoFile .bloodrun.tsbuildinfo ");
#endif
    br_sb_append_str(&full_cmd, tsc_args);

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = full_cmd.data;
    ereq.shell = req->shell;
    ereq.workdir = req->workdir;
    ereq.env = req->env;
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
    bool ran = br_exec_run(&ereq, &eres, err, err_cap);
    br_sb_free(&full_cmd);

    bool ok = ran && eres.exit_code == 0;
    if (ok && br_file_exists(local_info) && br_mkdir_p(ts_dir)) {
        char rnd[9], tmp[4096];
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
    /* Always remove .bloodrun.tsbuildinfo from workdir so it never pollutes workspace/artifacts */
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
    "import module from 'node:module';\n"
    "import path from 'node:path';\n"
    "import { fileURLToPath } from 'node:url';\n"
    "import cp from 'node:child_process';\n"
    "const logFile = process.env.BR_DEP_LOG;\n"
    "const wsRoot = process.env.BR_WS_ROOT ? path.resolve(process.env.BR_WS_ROOT) : '';\n"
    "if (logFile && wsRoot && typeof module.registerHooks === 'function') {\n"
    "  const seen = new Set();\n"
    "  const wsPrefix = wsRoot.endsWith(path.sep) ? wsRoot : wsRoot + path.sep;\n"
    "  const isWin = process.platform === 'win32';\n"
    "  const wsCmp = isWin ? wsPrefix.toLowerCase() : wsPrefix;\n"
    "  const origAppend = fs.appendFileSync.bind(fs);\n"
    "  const rec = (tag, p) => {\n"
    "    try {\n"
    "      if (!p || typeof p !== 'string') return;\n"
    "      if (p.startsWith('file://')) p = fileURLToPath(p);\n"
    "      const abs = path.resolve(p);\n"
    "      const cmp = isWin ? abs.toLowerCase() : abs;\n"
    "      if (!cmp.startsWith(wsCmp)) return;\n"
    "      const rel = abs.slice(wsPrefix.length).replace(/\\\\/g, '/');\n"
    "      if (!rel || rel === '.git' || rel.startsWith('.git/') || rel === 'node_modules' ||\n"
    "          rel.startsWith('node_modules/') || rel.includes('/node_modules/')) return;\n"
    "      const line = tag + ':' + rel;\n"
    "      if (seen.has(line)) return;\n"
    "      seen.add(line);\n"
    "      origAppend(logFile, line + '\\n');\n"
    "    } catch {}\n"
    "  };\n"
    "  try { origAppend(logFile, 'OK:1\\n'); } catch {}\n"
    "  module.registerHooks({\n"
    "    load(url, ctx, nextLoad) {\n"
    "      if (url && url.startsWith('file://')) rec('F', url);\n"
    "      return nextLoad(url, ctx);\n"
    "    },\n"
    "  });\n"
    "  const Mod = module.Module || module;\n"
    "  if (Mod && typeof Mod._resolveFilename === 'function') {\n"
    "    const origRes = Mod._resolveFilename;\n"
    "    Mod._resolveFilename = function(...args) {\n"
    "      const r = origRes.apply(this, args);\n"
    "      if (typeof r === 'string') rec('F', r);\n"
    "      return r;\n"
    "    };\n"
    "  }\n"
    "  const toStr = p => (typeof p === 'string' ? p : (p instanceof URL ? p.href : ''));\n"
    "  for (const fn of ['readFileSync', 'openSync', 'statSync', 'lstatSync', 'accessSync']) {\n"
    "    const orig = fs[fn];\n"
    "    if (typeof orig === 'function') fs[fn] = function(p, ...a) { rec('F', toStr(p)); return orig.call(this, p, ...a); };\n"
    "  }\n"
    "  if (typeof fs.readdirSync === 'function') {\n"
    "    const orig = fs.readdirSync;\n"
    "    fs.readdirSync = function(p, ...a) { rec('D', toStr(p)); return orig.call(this, p, ...a); };\n"
    "  }\n"
    "  if (fs.promises) {\n"
    "    for (const fn of ['readFile', 'open', 'stat', 'lstat', 'access']) {\n"
    "      const orig = fs.promises[fn];\n"
    "      if (typeof orig === 'function') fs.promises[fn] = function(p, ...a) { rec('F', toStr(p)); return orig.call(this, p, ...a); };\n"
    "    }\n"
    "    if (typeof fs.promises.readdir === 'function') {\n"
    "      const orig = fs.promises.readdir;\n"
    "      fs.promises.readdir = function(p, ...a) { rec('D', toStr(p)); return orig.call(this, p, ...a); };\n"
    "    }\n"
    "  }\n"
    "  const isNodeBin = f => {\n"
    "    if (typeof f !== 'string') return false;\n"
    "    if (f === process.execPath) return true;\n"
    "    const b = path.basename(f).toLowerCase();\n"
    "    return b === 'node' || b === 'node.exe';\n"
    "  };\n"
    "  for (const fn of ['spawn', 'spawnSync', 'execFile', 'execFileSync', 'fork']) {\n"
    "    const orig = cp[fn];\n"
    "    if (typeof orig === 'function') {\n"
    "      cp[fn] = function(file, args, opts, ...rest) {\n"
    "        rec('F', file);\n"
    "        const arr = Array.isArray(args) ? args : null;\n"
    "        const o = arr ? opts : args;\n"
    "        if (arr) { for (const a of arr) if (typeof a === 'string' && !a.startsWith('-')) rec('F', a); }\n"
    "        if ((fn === 'fork' || isNodeBin(file)) && o && typeof o === 'object' && o.env && !o.env.NODE_OPTIONS) {\n"
    "          try { origAppend(logFile, 'UNTRACED:1\\n'); } catch {}\n"
    "        }\n"
    "        return orig.call(this, file, args, opts, ...rest);\n"
    "      };\n"
    "    }\n"
    "  }\n"
    "}\n";

/* Simple wildcard glob matcher for a single path segment (`*.test.js`, `foo*.mjs`) */
static bool seg_glob_match(const char *pat, const char *str) {
    while (*pat) {
        if (*pat == '*') {
            while (*pat == '*') pat++;
            if (!*pat) return true;
            for (const char *s = str; *s; s++) {
                if (seg_glob_match(pat, s)) return true;
            }
            return false;
        }
        if (*pat != *str) return false;
        pat++; str++;
    }
    return *str == '\0';
}

/* Expand a pattern like `test/*.test.js` or literal file `test/foo.test.js` inside workdir */
static bool expand_test_pattern(const char *workdir, const char *pat, br_strlist *out) {
    if (!pat || !*pat || strstr(pat, "..") != NULL) return false;
    const char *star = strchr(pat, '*');
    if (!star) {
        char full[4096];
        if (!br_resolve_confined_path(workdir, pat, full, sizeof(full))) return false;
        if (!br_file_exists(full)) return false;
        br_sl_push(out, pat);
        return true;
    }
    /* Support single-level directory globs like `test/*.test.js` or `*.test.js` (no `**`) */
    if (strstr(pat, "**") != NULL) return false;
    const char *slash = strrchr(pat, '/');
    if (slash && star < slash) return false; /* glob in dir component not supported */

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
#ifdef _WIN32
    char wp[4096]; snprintf(wp, sizeof(wp), "%s\\*", scan_dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(wp, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) continue;
            if (seg_glob_match(file_pat, fd.cFileName)) {
                char rel[2048];
                if (dir_rel[0]) snprintf(rel, sizeof(rel), "%s/%s", dir_rel, fd.cFileName);
                else snprintf(rel, sizeof(rel), "%s", fd.cFileName);
                br_sl_push(&found, rel);
            }
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR *d = opendir(scan_dir);
    if (d) {
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (de->d_name[0] == '.') continue;
            if (!seg_glob_match(file_pat, de->d_name)) continue;
            char full[4096];
            br_path_join(full, sizeof(full), scan_dir, de->d_name);
            struct stat st;
            if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
                char rel[2048];
                if (dir_rel[0]) snprintf(rel, sizeof(rel), "%s/%s", dir_rel, de->d_name);
                else snprintf(rel, sizeof(rel), "%s", de->d_name);
                br_sl_push(&found, rel);
            }
        }
        closedir(d);
    }
#endif
    if (found.len > 1) qsort(found.items, found.len, sizeof(char *), cmp_str_accel);
    for (size_t i = 0; i < found.len; i++) br_sl_push(out, found.items[i]);
    bool ok = found.len > 0;
    br_sl_free(&found);
    return ok;
}

/* Hash sorted entry names of a directory (catches added/removed files in watched fixture dirs) */
static bool hash_dir_listing(const char *dir, char out_hex[65]) {
    if (!br_dir_exists(dir)) return false;
    br_strlist names; br_sl_init(&names);
#ifdef _WIN32
    char wp[4096]; snprintf(wp, sizeof(wp), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(wp, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            br_sl_push(&names, fd.cFileName);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
#else
    DIR *d = opendir(dir);
    if (!d) { br_sl_free(&names); return false; }
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        br_sl_push(&names, de->d_name);
    }
    closedir(d);
#endif
    if (names.len > 1) qsort(names.items, names.len, sizeof(char *), cmp_str_accel);
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, "dirlist-v1\n", 11);
    for (size_t i = 0; i < names.len; i++) {
        br_sha256_update(&ctx, names.items[i], strlen(names.items[i]) + 1);
    }
    uint8_t dig[32];
    br_sha256_final(&ctx, dig);
    br_hex_encode(dig, 32, out_hex);
    br_sl_free(&names);
    return true;
}

/* Parse `npm test` or `node --test [flags...] <files/globs...>` */
static bool parse_node_test_cmd(const char *cmd, const char *workdir,
                                br_strbuf *out_flags, br_strlist *out_files) {
    if (!is_safe_accel_cmd(cmd)) return false;
    char resolved[2048];
    const char *c = cmd;
    while (*c == ' ' || *c == '\t') c++;

    if (strcmp(c, "npm test") == 0 || strcmp(c, "npm run test") == 0) {
        if (!read_pkg_script(workdir, "test", resolved, sizeof(resolved))) return false;
        if (!is_safe_accel_cmd(resolved)) return false;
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
            /* Keep user flags (e.g. --test-concurrency=1, --test-reporter=spec); reject --watch */
            if (strcmp(t, "--watch") == 0 || strcmp(t, "--test-shard") == 0) {
                br_sl_free(&pats); br_sl_free(&toks); return false;
            }
            if (out_flags->len > 0) br_sb_append_char(out_flags, ' ');
            br_sb_append_str(out_flags, t);
            /* Flags taking a separate value argument */
            if ((strcmp(t, "--test-concurrency") == 0 || strcmp(t, "--test-reporter") == 0 ||
                 strcmp(t, "--test-name-pattern") == 0 || strcmp(t, "--import") == 0) && i + 1 < toks.len) {
                br_sb_append_char(out_flags, ' ');
                br_sb_append_str(out_flags, toks.items[++i]);
            }
        } else {
            br_sl_push(&pats, t);
        }
    }
    br_sl_free(&toks);

    if (!has_test_flag || pats.len == 0) { br_sl_free(&pats); return false; }
    for (size_t i = 0; i < pats.len; i++) {
        if (!expand_test_pattern(workdir, pats.items[i], out_files)) {
            br_sl_free(&pats);
            return false;
        }
    }
    br_sl_free(&pats);
    /* Only accelerate multi-file suites (>= 2 files); 1-file suites use normal step cache */
    return out_files->len >= 2;
}

typedef struct {
    char   *file;        /* workdir-relative test file, e.g. "test/runner.test.js" */
    char    key[65];
    bool    cached;
    double  hist_ms;     /* historical duration for LPT ordering */
    double  run_ms;
    bool    ok;
    bool    need_retry;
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

static void test_cache_path(const char *cache_dir, const char key[65], char *out, size_t cap) {
    char dir[4096], fn[80];
    br_path_join(dir, sizeof(dir), cache_dir, "test-files");
    snprintf(fn, sizeof(fn), "%s.json", key);
    br_path_join(out, cap, dir, fn);
}

/* Check per-file test cache: verifies EVERY recorded file & dir dep still matches current workspace! */
static bool lookup_test_file_cache(const char *cache_dir, const char *workspace,
                                   const char key[65], double *out_hist_ms) {
    char path[4096];
    test_cache_path(cache_dir, key, path, sizeof(path));
    if (!br_file_exists(path)) return false;
    size_t len = 0;
    char *raw = br_read_file(path, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }

    *out_hist_ms = br_json_num(jv, "ms", 1000.0);
    if (!br_json_bool(jv, "ok", false)) { br_json_free(jv); return false; }
    const br_jval *deps = br_json_get(jv, "deps");
    if (!deps || deps->type != BR_J_ARR || deps->len == 0) { br_json_free(jv); return false; }

    bool all_match = true;
    for (size_t i = 0; i < deps->len; i++) {
        const br_jval *d = deps->items[i];
        if (!d || d->type != BR_J_OBJ) { all_match = false; break; }
        const char *dt = br_json_str(d, "t", "");
        const char *dp = br_json_str(d, "p", "");
        const char *dh = br_json_str(d, "h", "");
        if (!dp[0] || strlen(dh) != 64) { all_match = false; break; }
        char full[4096];
        if (!br_resolve_confined_path(workspace, dp, full, sizeof(full))) { all_match = false; break; }
        char cur_h[65];
        if (dt[0] == 'F') {
            if (!br_sha256_file(full, cur_h) || strcmp(cur_h, dh) != 0) { all_match = false; break; }
        } else if (dt[0] == 'D') {
            if (!hash_dir_listing(full, cur_h) || strcmp(cur_h, dh) != 0) { all_match = false; break; }
        } else {
            all_match = false;
            break;
        }
    }
    br_json_free(jv);
    return all_match;
}

static void save_test_file_cache(const char *cache_dir, const char *workspace, const char *workdir,
                                 const char *test_file_rel, const char key[65], double ms,
                                 const char *dep_log_path) {
    size_t llen = 0;
    char *raw = br_read_file(dep_log_path, &llen);
    if (!raw) return;

    bool saw_ok = false, saw_untraced = false;
    br_strlist entries; br_sl_init(&entries);

    /* Parse lines of BR_DEP_LOG */
    const char *p = raw;
    while (*p) {
        const char *eol = strchr(p, '\n');
        size_t n = eol ? (size_t)(eol - p) : strlen(p);
        while (n > 0 && (p[n - 1] == '\r' || p[n - 1] == ' ')) n--;
        if (n == 4 && memcmp(p, "OK:1", 4) == 0) saw_ok = true;
        else if (n == 10 && memcmp(p, "UNTRACED:1", 10) == 0) saw_untraced = true;
        else if (n > 2 && (p[0] == 'F' || p[0] == 'D') && p[1] == ':') {
            br_sl_push_n(&entries, p, n);
        }
        if (!eol) break;
        p = eol + 1;
    }
    free(raw);

    if (!saw_ok || saw_untraced) {
        br_sl_free(&entries);
        return;
    }

    /* Always include the test file itself + package.json + package-lock.json */
    char ws_pfx[4096];
    snprintf(ws_pfx, sizeof(ws_pfx), "%s", workspace);
    size_t wlen = strlen(ws_pfx);
    while (wlen > 1 && (ws_pfx[wlen - 1] == '/' || ws_pfx[wlen - 1] == '\\')) ws_pfx[--wlen] = '\0';

    const char *always_files[3] = { test_file_rel, "package.json", "package-lock.json" };
    for (int a = 0; a < 3; a++) {
        char full[4096];
        if (!br_resolve_confined_path(workdir, always_files[a], full, sizeof(full)) || !br_file_exists(full)) continue;
        if (strncmp(full, ws_pfx, wlen) == 0 && (full[wlen] == '/' || full[wlen] == '\\')) {
            char line[4096];
            snprintf(line, sizeof(line), "F:%s", full + wlen + 1);
            for (char *q = line + 2; *q; q++) if (*q == '\\') *q = '/';
            br_sl_push(&entries, line);
        }
    }

    if (entries.len == 0) { br_sl_free(&entries); return; }
    if (entries.len > 1) qsort(entries.items, entries.len, sizeof(char *), cmp_str_accel);

    br_strbuf js; br_sb_init(&js);
    br_sb_append_fmt(&js, "{\"ok\":true,\"ms\":%.2f,\"deps\":[", ms);
    size_t written = 0;
    for (size_t i = 0; i < entries.len; i++) {
        if (i > 0 && strcmp(entries.items[i], entries.items[i - 1]) == 0) continue;
        char dt = entries.items[i][0];
        const char *rel = entries.items[i] + 2;
        char full[4096], h[65];
        if (!br_resolve_confined_path(workspace, rel, full, sizeof(full))) continue;
        bool hashed = (dt == 'F') ? br_sha256_file(full, h) : hash_dir_listing(full, h);
        if (!hashed) continue;
        if (written > 0) br_sb_append_char(&js, ',');
        br_sb_append_fmt(&js, "{\"t\":\"%c\",\"p\":", dt);
        br_sb_append_json_str(&js, rel, strlen(rel));
        br_sb_append_str(&js, ",\"h\":");
        br_sb_append_json_str(&js, h, 64);
        br_sb_append_char(&js, '}');
        written++;
    }
    br_sb_append_str(&js, "]}");
    br_sl_free(&entries);

    if (written == 0) { br_sb_free(&js); return; }

    char tdir[4096], dst[4096], tmp[4096], rnd[9];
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

static void run_one_test_file(const br_accel_req *req, const char *flags, const char *tracer_url,
                              const char *tmp_base, bool isolate_tmp, test_file_item *it) {
    char rnd[17], dep_log[4096], sub_tmp[4096] = {0};
    br_random_hex(rnd, 8);
    snprintf(dep_log, sizeof(dep_log), "%s%sdeps-%s.log", tmp_base,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);
    br_write_file_private(dep_log, "", 0);

    br_kvmap tenv; br_kv_init(&tenv);
    br_kv_copy(&tenv, req->env);
    br_kv_set(&tenv, "BR_DEP_LOG", dep_log);
    br_kv_set(&tenv, "BR_WS_ROOT", req->workspace);

    const char *prev_no = br_kv_get(&tenv, "NODE_OPTIONS");
    if (!prev_no) prev_no = getenv("NODE_OPTIONS");
    char node_opts[4096];
    if (prev_no && *prev_no) snprintf(node_opts, sizeof(node_opts), "%s --import=%s", prev_no, tracer_url);
    else snprintf(node_opts, sizeof(node_opts), "--import=%s", tracer_url);
    br_kv_set(&tenv, "NODE_OPTIONS", node_opts);

    if (isolate_tmp) {
        snprintf(sub_tmp, sizeof(sub_tmp), "%s%stmp-%s", tmp_base,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
        br_mkdir_private(sub_tmp);
        br_kv_set(&tenv, "TMPDIR", sub_tmp);
        br_kv_set(&tenv, "TEMP", sub_tmp);
        br_kv_set(&tenv, "TMP", sub_tmp);
    }

    br_strbuf cmd; br_sb_init(&cmd);
    br_sb_append_str(&cmd, "node --test");
    if (flags && *flags) { br_sb_append_char(&cmd, ' '); br_sb_append_str(&cmd, flags); }
    br_sb_append_char(&cmd, ' ');
    br_sb_append_str(&cmd, it->file);

    br_strbuf tlog; br_sb_init(&tlog);
    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = cmd.data;
    ereq.shell = req->shell;
    ereq.workdir = req->workdir;
    ereq.env = &tenv;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = req->timeout_ms;
    ereq.sandbox = req->sandbox;
    ereq.stream_live = !isolate_tmp && req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.out_log = &tlog;

    br_exec_res eres;
    char lerr[256] = {0};
    bool ran = br_exec_run(&ereq, &eres, lerr, sizeof(lerr));
    it->run_ms = eres.elapsed_ms;
    it->ok = ran && eres.exit_code == 0;
    if (!it->ok) {
        if (lerr[0]) snprintf(it->err, sizeof(it->err), "%s", lerr);
        else snprintf(it->err, sizeof(it->err), "test file '%s' exited with code %d%s",
                      it->file, eres.exit_code, eres.timed_out ? " (timed out)" : "");
    } else if (req->use_cache) {
        save_test_file_cache(req->cache_dir, req->workspace, req->workdir, it->file, it->key, eres.elapsed_ms, dep_log);
    }
    free(it->log);
    it->log = br_sb_take(&tlog);

    br_rm_rf(dep_log);
    if (sub_tmp[0]) br_rm_rf(sub_tmp);
    br_sb_free(&cmd);
    br_kv_free(&tenv);
}

typedef struct {
    const br_accel_req *req;
    const char         *flags;
    const char         *tracer_url;
    const char         *tmp_base;
    test_file_item    **queue;
    size_t              queue_len;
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
        if (idx >= sp->queue_len) break;
        test_file_item *it = sp->queue[idx];
        run_one_test_file(sp->req, sp->flags, sp->tracer_url, sp->tmp_base, true, it);
        if (!it->ok) it->need_retry = true;
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

int br_accel_node_test_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->cmd || !req->workdir || !req->workspace) return 0;
    if (!req->use_cache && req->shard_tests <= 1) return 0;

    br_strbuf flags; br_sb_init(&flags);
    br_strlist files; br_sl_init(&files);
    if (!parse_node_test_cmd(req->cmd, req->workdir, &flags, &files)) {
        br_sb_free(&flags);
        br_sl_free(&files);
        return 0;
    }

    double t0 = br_now_ms();
    char base_env_hash[65];
    compute_accel_env_hash("node-test-v1", req->workdir, req->logical_wd,
                           flags.data ? flags.data : "", req->env, req->extra_path, base_env_hash);

    test_file_item *items = (test_file_item *)calloc(files.len, sizeof(test_file_item));
    test_file_item **missed = (test_file_item **)calloc(files.len, sizeof(test_file_item *));
    if (!items || !missed) {
        free(items); free(missed); br_sb_free(&flags); br_sl_free(&files);
        return 0;
    }

    size_t cached_cnt = 0, missed_cnt = 0;
    for (size_t i = 0; i < files.len; i++) {
        items[i].file = files.items[i];
        items[i].hist_ms = 1000.0;
        char ksrc[2048];
        snprintf(ksrc, sizeof(ksrc), "%s::%s", base_env_hash, items[i].file);
        br_sha256_hex(ksrc, strlen(ksrc), items[i].key);

        if (req->use_cache && lookup_test_file_cache(req->cache_dir, req->workspace, items[i].key, &items[i].hist_ms)) {
            items[i].cached = true;
            items[i].ok = true;
            cached_cnt++;
        } else {
            missed[missed_cnt++] = &items[i];
        }
    }

    bool all_ok = true;
    if (missed_cnt > 0) {
        /* Sort missed test files by historical duration descending (LPT) */
        if (missed_cnt > 1) qsort(missed, missed_cnt, sizeof(test_file_item *), cmp_tfi_lpt);

        /* Write runtime dependency tracer once to a private temp dir */
        char tmp_root[2048], tmp_base[4096], tracer_path[4096], tracer_url[4200], rnd[17];
        br_temp_dir(tmp_root, sizeof(tmp_root));
        br_random_hex(rnd, 8);
        snprintf(tmp_base, sizeof(tmp_base), "%s%sbr-tacc-%s", tmp_root,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
        br_mkdir_private(tmp_base);
        br_path_join(tracer_path, sizeof(tracer_path), tmp_base, "br-dep-trace.mjs");
        br_write_file_private(tracer_path, BR_DEP_TRACER_MJS, strlen(BR_DEP_TRACER_MJS));

        char norm_tr[4096];
        snprintf(norm_tr, sizeof(norm_tr), "%s", tracer_path);
        for (char *p = norm_tr; *p; p++) if (*p == '\\') *p = '/';
#ifdef _WIN32
        snprintf(tracer_url, sizeof(tracer_url), "file:///%s", norm_tr);
#else
        snprintf(tracer_url, sizeof(tracer_url), "file://%s", norm_tr);
#endif

        int nshards = req->shard_tests;
        if (nshards > (int)missed_cnt) nshards = (int)missed_cnt;
        if (nshards > 8) nshards = 8;

        if (nshards > 1) {
            shard_pool sp;
            memset(&sp, 0, sizeof(sp));
            sp.req = req;
            sp.flags = flags.data ? flags.data : "";
            sp.tracer_url = tracer_url;
            sp.tmp_base = tmp_base;
            sp.queue = missed;
            sp.queue_len = missed_cnt;
#ifdef _WIN32
            InitializeCriticalSection(&sp.mu);
            HANDLE *ths = (HANDLE *)calloc((size_t)nshards, sizeof(HANDLE));
            for (int t = 0; t < nshards; t++) ths[t] = CreateThread(NULL, 0, shard_worker, &sp, 0, NULL);
            for (int t = 0; t < nshards; t++) {
                if (ths[t]) { WaitForSingleObject(ths[t], INFINITE); CloseHandle(ths[t]); }
            }
            free(ths);
            DeleteCriticalSection(&sp.mu);
#else
            pthread_mutex_init(&sp.mu, NULL);
            pthread_t *ths = (pthread_t *)calloc((size_t)nshards, sizeof(pthread_t));
            int created = 0;
            for (int t = 0; t < nshards; t++) {
                if (pthread_create(&ths[created], NULL, shard_worker, &sp) == 0) created++;
            }
            for (int t = 0; t < created; t++) pthread_join(ths[t], NULL);
            free(ths);
            pthread_mutex_destroy(&sp.mu);
#endif
            /* Automatic single-worker serial retry for any file that flaked under parallel sharding! */
            for (size_t i = 0; i < missed_cnt; i++) {
                if (missed[i]->need_retry) {
                    missed[i]->need_retry = false;
                    missed[i]->err[0] = '\0';
                    run_one_test_file(req, flags.data ? flags.data : "", tracer_url, tmp_base, false, missed[i]);
                }
            }
        } else {
            for (size_t i = 0; i < missed_cnt; i++) {
                run_one_test_file(req, flags.data ? flags.data : "", tracer_url, tmp_base, false, missed[i]);
            }
        }

        br_rm_rf(tmp_base);
    }

    double elapsed = br_now_ms() - t0;
    for (size_t i = 0; i < files.len; i++) {
        if (!items[i].ok) {
            all_ok = false;
            if (!err[0] && items[i].err[0]) snprintf(err, err_cap, "%s", items[i].err);
        }
        if (items[i].log && req->out_log) {
            br_sb_append_str(req->out_log, items[i].log);
        }
        free(items[i].log);
    }

    if (req->out_log) {
        br_sb_append_fmt(req->out_log,
                         "[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s) in %.1f ms\n",
                         cached_cnt, files.len, missed_cnt, elapsed);
    }
    if (req->stream_live) {
        fprintf(stdout, "%s[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s) in %.1f ms\n",
                req->log_prefix ? req->log_prefix : "", cached_cnt, files.len, missed_cnt, elapsed);
        fflush(stdout);
    }

    free(items);
    free(missed);
    br_sb_free(&flags);
    br_sl_free(&files);

    if (out_ok) *out_ok = all_ok;
    if (out_ms) *out_ms = elapsed;
    return 1;
}
