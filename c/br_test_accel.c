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
#include <sys/stat.h>
#include <unistd.h>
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

/* Hash OS/arch + extra_path + step_env (excluding ephemeral workspace/sha) + lockfiles + host NODE_OPTIONS */
static void compute_accel_env_hash(const char *tag, const char *workspace, const char *workdir,
                                   const char *logical_wd, const char *extra_key,
                                   const br_kvmap *env, const br_strlist *extra_path,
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

    const char *locks[] = { "package-lock.json", "yarn.lock", "pnpm-lock.yaml" };
    const char *dirs[2] = { workdir, workspace };
    for (int d = 0; d < 2; d++) {
        if (!dirs[d] || (d == 1 && workdir && strcmp(dirs[0], dirs[1]) == 0)) continue;
        for (int l = 0; l < 3; l++) {
            char lp[4096], lh[65];
            br_path_join(lp, sizeof(lp), dirs[d], locks[l]);
            if (br_sha256_file(lp, lh)) {
                br_sha256_update(&ctx, "LOCK:", 5);
                br_sha256_update(&ctx, locks[l], strlen(locks[l]) + 1);
                br_sha256_update(&ctx, lh, 64);
            }
        }
    }

    const char *host_no = getenv("NODE_OPTIONS");
    if (host_no && *host_no) {
        br_sha256_update(&ctx, "HNO:", 4);
        br_sha256_update(&ctx, host_no, strlen(host_no) + 1);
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
            bool is_tsc = tag && strcmp(tag, "tsbuild-v2") == 0;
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
    char *raw = br_read_file(ppath, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }
    const br_jval *scripts = br_json_get(jv, "scripts");
    bool ok = false;
    if (scripts && scripts->type == BR_J_OBJ) {
        char pre_k[128], post_k[128];
        snprintf(pre_k, sizeof(pre_k), "pre%s", script_name);
        snprintf(post_k, sizeof(post_k), "post%s", script_name);
        if (!br_json_get(scripts, pre_k) && !br_json_get(scripts, post_k)) {
            const char *val = br_json_str(scripts, script_name, NULL);
            if (val && *val && strlen(val) < cap) {
                snprintf(out, cap, "%s", val);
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

static bool extract_tsc_args(const char *cmd, const char *workdir, char *out_args, size_t cap) {
    if (!is_safe_accel_cmd(cmd)) return false;
    char resolved[2048];
    const char *c = cmd;
    while (*c == ' ' || *c == '\t') c++;

    if (strncmp(c, "npm run ", 8) == 0) {
        const char *sn = c + 8;
        while (*sn == ' ' || *sn == '\t') sn++;
        if (!*sn) return false;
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

    /* Tokenize and require exact `--noEmit` while rejecting emitting/incompatible flags */
    br_strlist toks; br_sl_init(&toks);
    if (!split_ws_tokens(args, &toks) || toks.len == 0) { br_sl_free(&toks); return false; }
    bool has_no_emit = false;
    bool safe = true;
    for (size_t i = 0; i < toks.len; i++) {
        const char *t = toks.items[i];
        if (strcmp(t, "--noEmit") == 0) {
            has_no_emit = true;
        } else if (strcmp(t, "-i") == 0 || strcmp(t, "--incremental") == 0 ||
                   strcmp(t, "--tsBuildInfoFile") == 0 || strncmp(t, "--tsBuildInfoFile=", 18) == 0 ||
                   strcmp(t, "-w") == 0 || strcmp(t, "--watch") == 0 ||
                   strcmp(t, "-b") == 0 || strcmp(t, "--build") == 0 ||
                   strcmp(t, "--composite") == 0 || strcmp(t, "--init") == 0 ||
                   strcmp(t, "--showConfig") == 0 || strcmp(t, "--listFilesOnly") == 0 ||
                   strcmp(t, "--noEmitOnError") == 0) {
            safe = false;
            break;
        }
    }
    br_sl_free(&toks);
    if (!has_no_emit || !safe || strlen(args) >= cap) return false;
    snprintf(out_args, cap, "%s", args);
    return true;
}

bool br_accel_is_tsc_cmd(const char *cmd, const char *workdir) {
    if (!cmd || !workdir) return false;
    char tsc_args[2048];
    if (!extract_tsc_args(cmd, workdir, tsc_args, sizeof(tsc_args))) return false;
    char tsc_bin[4096];
#ifdef _WIN32
    br_path_join(tsc_bin, sizeof(tsc_bin), workdir, "node_modules\\.bin\\tsc.cmd");
#else
    br_path_join(tsc_bin, sizeof(tsc_bin), workdir, "node_modules/.bin/tsc");
#endif
    return br_file_exists(tsc_bin);
}

int br_accel_tsc_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->cmd || !req->workdir || !req->cache_dir) return 0;
    if (err && err_cap > 0) err[0] = '\0';
    char tsc_args[2048];
    if (!extract_tsc_args(req->cmd, req->workdir, tsc_args, sizeof(tsc_args))) return 0;

    char tsc_bin[4096];
#ifdef _WIN32
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, "node_modules\\.bin\\tsc.cmd");
#else
    br_path_join(tsc_bin, sizeof(tsc_bin), req->workdir, "node_modules/.bin/tsc");
#endif
    if (!br_file_exists(tsc_bin)) return 0;

    char ts_key[65];
    char key_extra[2800];
    char ts_pkg[4096], ts_ver_h[65] = {0};
    br_path_join(ts_pkg, sizeof(ts_pkg), req->workdir, "node_modules/typescript/package.json");
    (void)br_sha256_file(ts_pkg, ts_ver_h);
    snprintf(key_extra, sizeof(key_extra), "%s::%s::%s",
             req->job_id ? req->job_id : "", ts_ver_h, tsc_args);
    compute_accel_env_hash("tsbuild-v2", req->workspace, req->workdir, req->logical_wd,
                           key_extra, req->env, req->extra_path, ts_key);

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
    if (win_bash) br_sb_append_fmt(&full_cmd, "./node_modules/.bin/tsc.cmd --incremental --tsBuildInfoFile %s ", local_name);
    else br_sb_append_fmt(&full_cmd, "node_modules\\.bin\\tsc.cmd --incremental --tsBuildInfoFile %s ", local_name);
#else
    br_sb_append_fmt(&full_cmd, "./node_modules/.bin/tsc --incremental --tsBuildInfoFile %s ", local_name);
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
    "const origAppendGlobal = fs.appendFileSync.bind(fs);\n"
    "/* ---- Tier 5: Sub-file test-case sharding for large node:test files ---- */\n"
    "const subRaw = process.env.BR_SUBSHARD;\n"
    "const subTgt = process.env.BR_SUBSHARD_TARGET;\n"
    "const subMeta = process.env.BR_SUBSHARD_META;\n"
    "if (subRaw && subTgt && !process.argv.includes('--test')) {\n"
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
    "    if (Number.isInteger(sIdx) && Number.isInteger(sTot) && sTot >= 2 && sIdx >= 0 && sIdx < sTot) {\n"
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
    "          if (subMeta) { try { origAppendGlobal(subMeta, 'HAS_HOOKS:1\\n'); } catch {} }\n"
    "        };\n"
    "        for (const h of ['before','after','beforeEach','afterEach']) {\n"
    "          if (typeof nt[h] === 'function') {\n"
    "            const origH = nt[h];\n"
    "            nt[h] = function(...a) { noteHook(); return origH.apply(this, a); };\n"
    "          }\n"
    "        }\n"
    "        const wrapLeaf = (origFn) => {\n"
    "          const fn = function(...a) {\n"
    "            const rawName = (typeof a[0] === 'string') ? a[0] : (typeof a[0] === 'function' && a[0].name ? a[0].name : '<anon>');\n"
    "            const occ = nameCounts.get(rawName) || 0;\n"
    "            nameCounts.set(rawName, occ + 1);\n"
    "            const bucket = fnvHash(rawName + '#' + occ) % sTot;\n"
    "            if (bucket !== sIdx) return Promise.resolve();\n"
    "            return origFn.apply(this, a);\n"
    "          };\n"
    "          for (const k of Object.keys(origFn)) { try { fn[k] = origFn[k]; } catch {} }\n"
    "          for (const k of ['skip','only','todo','mock','before','after','beforeEach','afterEach','describe']) {\n"
    "            if (origFn[k] !== undefined) { try { fn[k] = origFn[k]; } catch {} }\n"
    "          }\n"
    "          return fn;\n"
    "        };\n"
    "        const wTest = (typeof nt.test === 'function') ? wrapLeaf(nt.test) : null;\n"
    "        const wIt = (typeof nt.it === 'function') ? wrapLeaf(nt.it) : null;\n"
    "        if (wTest) { nt.test = wTest; wTest.test = wTest; if (wIt) wTest.it = wIt; }\n"
    "        if (wIt) { nt.it = wIt; wIt.it = wIt; if (wTest) wIt.test = wTest; }\n"
    "        if (typeof module.syncBuiltinESMExports === 'function') module.syncBuiltinESMExports();\n"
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
    "    if (p instanceof URL) return p.href;\n"
    "    return '';\n"
    "  };\n"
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
    "          if (!rel || rel === '.git' || rel.startsWith('.git/') || rel === 'node_modules' ||\n"
    "              rel.startsWith('node_modules/') || rel.includes('/node_modules/')) return;\n"
    "          emit(tag + ':' + rel);\n"
    "          return;\n"
    "        }\n"
    "      }\n"
    "    } catch {}\n"
    "  };\n"
    "  emit('OK:1');\n"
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
    "  for (const fn of ['readFileSync','readFile','openSync','open','statSync','stat','lstatSync','lstat',\n"
    "                    'accessSync','access','existsSync','exists','realpathSync','realpath','readlinkSync',\n"
    "                    'readlink','createReadStream','copyFileSync','copyFile']) wrapFn(fs, fn, fHook);\n"
    "  for (const fn of ['readdirSync','readdir','opendirSync','opendir']) wrapFn(fs, fn, dHook);\n"
    "  for (const fn of ['cpSync','cp']) wrapFn(fs, fn, a => { if (inWs(toStr(a[0]))) emit('UNTRACED:1'); });\n"
    "  for (const fn of ['globSync','glob']) wrapFn(fs, fn, () => emit('UNTRACED:1'));\n"
    "  if (fs.promises) {\n"
    "    for (const fn of ['readFile','open','stat','lstat','access','realpath','readlink','copyFile']) wrapFn(fs.promises, fn, fHook);\n"
    "    for (const fn of ['readdir','opendir']) wrapFn(fs.promises, fn, dHook);\n"
    "    for (const fn of ['cp']) wrapFn(fs.promises, fn, a => { if (inWs(toStr(a[0]))) emit('UNTRACED:1'); });\n"
    "    for (const fn of ['glob']) wrapFn(fs.promises, fn, () => emit('UNTRACED:1'));\n"
    "  }\n"
    "  const isNodeBin = f => {\n"
    "    if (typeof f !== 'string') return false;\n"
    "    if (f === process.execPath) return true;\n"
    "    const b = path.basename(f).toLowerCase();\n"
    "    return b === 'node' || b === 'node.exe';\n"
    "  };\n"
    "  const cpHook = fn => a => {\n"
    "    const file = a[0];\n"
    "    const arr = Array.isArray(a[1]) ? a[1] : null;\n"
    "    const o = arr ? a[2] : a[1];\n"
    "    const cwd = (o && typeof o === 'object' && typeof o.cwd === 'string') ? o.cwd : undefined;\n"
    "    rec('F', toStr(file), cwd);\n"
    "    if (arr) {\n"
    "      for (const x of arr) {\n"
    "        if (typeof x !== 'string' || !x || x.startsWith('-')) continue;\n"
    "        if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\\/\\//.test(x) && !x.startsWith('file://')) continue;\n"
    "        try {\n"
    "          const ax = cwd ? path.resolve(cwd, x) : path.resolve(x);\n"
    "          if (inWs(ax) && origExists(ax)) rec('F', ax);\n"
    "        } catch {}\n"
    "      }\n"
    "    }\n"
    "    if (o && typeof o === 'object' && o.shell) { emit('UNTRACED:1'); return; }\n"
    "    if (fn === 'fork' || isNodeBin(file)) {\n"
    "      if (o && typeof o === 'object' && o.env) {\n"
    "        const no = o.env.NODE_OPTIONS || '';\n"
    "        if (!no.includes('br-dep-trace.mjs') || !o.env.BR_DEP_LOG || !o.env.BR_WS_ROOT) emit('UNTRACED:1');\n"
    "      }\n"
    "    } else if (typeof file === 'string') {\n"
    "      const b = path.basename(file).toLowerCase();\n"
    "      if (b === 'sh' || b === 'bash' || b === 'cmd' || b === 'cmd.exe' || b === 'npm' || b === 'npm.cmd' ||\n"
    "          b === 'npx' || b === 'npx.cmd' || b === 'python' || b === 'python3' || b === 'git') {\n"
    "        emit('UNTRACED:1');\n"
    "      }\n"
    "    }\n"
    "  };\n"
    "  for (const fn of ['spawn','spawnSync','execFile','execFileSync','fork']) wrapFn(cp, fn, cpHook(fn));\n"
    "  for (const fn of ['exec','execSync']) wrapFn(cp, fn, () => emit('UNTRACED:1'));\n"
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

/* Expand a pattern like `test/*.test.js` or literal file `test/foo.test.js` inside workdir.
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

/* Hash sorted entry names of a directory (catches added/removed files in watched fixture dirs) */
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

static bool is_allowed_node_test_flag_noarg(const char *t) {
    return strcmp(t, "--test-only") == 0 ||
           strcmp(t, "--test-force-exit") == 0 ||
           strcmp(t, "--no-warnings") == 0 ||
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

/* Parse `npm test` or `node --test [safe allowlisted flags...] <files/globs...>` */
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
    return out_files->len >= 2;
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

static int detect_auto_shards(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int cpus = (int)si.dwNumberOfProcessors;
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

/* Bounded, O_NOFOLLOW read of dep_log (guards against symlink/FIFO/flood DoS by untrusted tests) */
static char *read_dep_log_safe(const char *path, size_t *out_len) {
    *out_len = 0;
    const size_t MAX_LOG = 4 * 1024 * 1024;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || (size_t)sz > MAX_LOG) { fclose(f); return NULL; }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t n = fread(buf, 1, (size_t)sz, f);
    bool io_err = (ferror(f) != 0);
    fclose(f);
    if (io_err) { free(buf); return NULL; }
    buf[n] = '\0';
    *out_len = n;
    return buf;
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (size_t)st.st_size > MAX_LOG) {
        close(fd);
        return NULL;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = (char *)malloc(sz + 1);
    if (!buf) { close(fd); return NULL; }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            free(buf); close(fd); return NULL;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';
    *out_len = got;
    return buf;
#endif
}

/* Check per-file test cache: verifies EVERY recorded file ('F'), dir ('D'), and negative ('M') dep! */
static bool lookup_test_file_cache(const char *cache_dir, const char *workspace,
                                   const char *test_file_rel, const char key[65],
                                   double *out_hist_ms, bool *out_no_subshard) {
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
            if (strlen(dh) != 64 || !hash_dir_listing(full, cur_h) || strcmp(cur_h, dh) != 0) { all_match = false; break; }
        } else if (dt[0] == 'M') {
            /* Negative lookup: verify path STILL does not exist! */
            if (br_file_exists(full) || br_dir_exists(full)) { all_match = false; break; }
        } else {
            all_match = false;
            break;
        }
    }
    /* Re-probe sub-sharding if the test file itself was edited (e.g. hooks removed)! */
    if (out_no_subshard) *out_no_subshard = (cached_no_sub && !self_file_changed);
    br_json_free(jv);
    return all_match;
}

static void save_test_file_cache_multi(const char *cache_dir, const char *workspace, const char *workdir,
                                       const char *test_file_rel, const char key[65], double ms,
                                       bool no_subshard, const char *const *dep_logs, size_t n_logs) {
    if (!dep_logs || n_logs == 0) return;

    bool all_ok = true, saw_untraced = false;
    br_strlist entries; br_sl_init(&entries);

    for (size_t li = 0; li < n_logs; li++) {
        size_t llen = 0;
        char *raw = read_dep_log_safe(dep_logs[li], &llen);
        if (!raw) { all_ok = false; break; }
        bool saw_ok = false;
        const char *p = raw;
        while (*p) {
            const char *eol = strchr(p, '\n');
            size_t n = eol ? (size_t)(eol - p) : strlen(p);
            if (n > 0 && p[n - 1] == '\r') n--;
            if (n == 4 && memcmp(p, "OK:1", 4) == 0) saw_ok = true;
            else if (n == 10 && memcmp(p, "UNTRACED:1", 10) == 0) saw_untraced = true;
            else if (n > 2 && (p[0] == 'F' || p[0] == 'D') && p[1] == ':') {
                if (entries.len >= 16384) { saw_untraced = true; break; }
                br_sl_push_n(&entries, p, n);
            }
            if (!eol) break;
            p = eol + 1;
        }
        free(raw);
        if (!saw_ok || saw_untraced) { all_ok = false; break; }
    }

    if (!all_ok || saw_untraced) {
        br_sl_free(&entries);
        return;
    }

    char ws_pfx[4096];
    snprintf(ws_pfx, sizeof(ws_pfx), "%s", workspace);
    size_t wlen = strlen(ws_pfx);
    while (wlen > 1 && (ws_pfx[wlen - 1] == '/' || ws_pfx[wlen - 1] == '\\')) ws_pfx[--wlen] = '\0';

    const char *always_files[3] = { test_file_rel, "package.json", "package-lock.json" };
    for (int a = 0; a < 3; a++) {
        char full[4096];
        if (!br_resolve_confined_path(workdir, always_files[a], full, sizeof(full)) || !br_file_exists(full)) continue;
#ifdef _WIN32
        bool pfx_match = (br_strncasecmp(full, ws_pfx, wlen) == 0);
#else
        bool pfx_match = (strncmp(full, ws_pfx, wlen) == 0);
#endif
        if (pfx_match && (full[wlen] == '/' || full[wlen] == '\\')) {
            char line[4096];
            snprintf(line, sizeof(line), "F:%s", full + wlen + 1);
            for (char *q = line + 2; *q; q++) if (*q == '\\') *q = '/';
            br_sl_push(&entries, line);
        }
    }

    if (entries.len == 0) { br_sl_free(&entries); return; }
    if (entries.len > 1) qsort(entries.items, entries.len, sizeof(char *), cmp_str_accel);

    br_strbuf js; br_sb_init(&js);
    br_sb_append_fmt(&js, "{\"ok\":true,\"ms\":%.2f,\"no_subshard\":%s,\"deps\":[",
                     ms, no_subshard ? "true" : "false");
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
        if (!has_hash) continue;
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

static void save_test_file_cache(const char *cache_dir, const char *workspace, const char *workdir,
                                 const char *test_file_rel, const char key[65], double ms,
                                 bool no_subshard, const char *dep_log_path) {
    const char *arr[1] = { dep_log_path };
    save_test_file_cache_multi(cache_dir, workspace, workdir, test_file_rel, key, ms, no_subshard, arr, 1);
}

typedef struct {
    test_file_item *item;
    int             sub_idx;   /* -1 = whole file; 0..sub_tot-1 = sub-shard */
    int             sub_tot;   /* 1 = whole file; >= 2 = sub-sharded */
    double          est_ms;
    char            dep_log[4096];
    bool            ok;
    bool            has_hooks;
    bool            emitted_side_effects;
    double          run_ms;
    char           *log;
    char            err[256];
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

static void run_shard_task(const br_accel_req *req, const char *flags, const char *tracer_url,
                           const char *tmp_base, bool is_parallel, double deadline_ms, shard_task *tk) {
    char rnd[17], meta_log[4096] = {0};
    br_random_hex(rnd, 8);
    tk->dep_log[0] = '\0';

    br_kvmap tenv; br_kv_init(&tenv);
    br_kv_copy(&tenv, req->env);

    bool need_preload = (req->use_cache || tk->sub_tot >= 2) && tracer_url && tracer_url[0];
    if (need_preload) {
        if (req->use_cache) {
            snprintf(tk->dep_log, sizeof(tk->dep_log), "%s%sdeps-%s.log", tmp_base,
#ifdef _WIN32
                "\\",
#else
                "/",
#endif
                rnd);
            if (br_write_file_private(tk->dep_log, "", 0)) {
                br_kv_set(&tenv, "BR_DEP_LOG", tk->dep_log);
                br_kv_set(&tenv, "BR_WS_ROOT", req->workspace);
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
                br_kv_set(&tenv, "BR_SUBSHARD", sub_val);
                br_kv_set(&tenv, "BR_SUBSHARD_TARGET", target_abs);
                br_kv_set(&tenv, "BR_SUBSHARD_META", meta_log);
            }
        }
#ifdef _WIN32
        const char *prev_no = br_kv_get_ci(&tenv, "NODE_OPTIONS");
#else
        const char *prev_no = br_kv_get(&tenv, "NODE_OPTIONS");
#endif
        if (!prev_no) prev_no = getenv("NODE_OPTIONS");
        br_strbuf no_sb; br_sb_init(&no_sb);
        if (prev_no && *prev_no) {
            br_sb_append_str(&no_sb, prev_no);
            br_sb_append_char(&no_sb, ' ');
        }
        br_sb_append_str(&no_sb, "--import=");
        br_sb_append_str(&no_sb, tracer_url);
        br_kv_set(&tenv, "NODE_OPTIONS", no_sb.data ? no_sb.data : "");
        br_sb_free(&no_sb);
    }

    br_strbuf cmd; br_sb_init(&cmd);
    br_sb_append_str(&cmd, "node --test");
    if (flags && *flags) { br_sb_append_char(&cmd, ' '); br_sb_append_str(&cmd, flags); }
    br_sb_append_char(&cmd, ' ');
    br_sb_append_str(&cmd, tk->item->file);

    int64_t rem_to = 0;
    if (deadline_ms > 0.0) {
        double left = deadline_ms - br_now_ms();
        rem_to = left > 100.0 ? (int64_t)left : 100;
    }

    br_kvmap loc_env, loc_out, loc_state;
    br_kv_init(&loc_env); br_kv_init(&loc_out); br_kv_init(&loc_state);
    br_strlist loc_path, loc_masks;
    br_sl_init(&loc_path); br_sl_init(&loc_masks);
    br_strbuf tlog; br_sb_init(&tlog);

    br_exec_req ereq;
    memset(&ereq, 0, sizeof(ereq));
    ereq.command = cmd.data;
    ereq.shell = req->shell;
    ereq.workdir = req->workdir;
    ereq.env = &tenv;
    ereq.extra_path = req->extra_path;
    ereq.masks = req->masks;
    ereq.timeout_ms = rem_to;
    ereq.sandbox = req->sandbox;
    ereq.stream_live = !is_parallel && req->stream_live;
    ereq.log_prefix = req->log_prefix;
    ereq.out_env = &loc_env;
    ereq.out_path = &loc_path;
    ereq.out_outputs = &loc_out;
    ereq.out_state = &loc_state;
    ereq.out_masks = &loc_masks;
    ereq.out_log = &tlog;

    br_exec_res eres;
    char lerr[256] = {0};
    bool ran = br_exec_run(&ereq, &eres, lerr, sizeof(lerr));
    tk->run_ms = eres.elapsed_ms;
    tk->ok = ran && eres.exit_code == 0;
    if (loc_env.len > 0 || loc_path.len > 0 || loc_out.len > 0 || loc_masks.len > 0) {
        tk->emitted_side_effects = true;
    }
    if (meta_log[0]) {
        size_t mlen = 0;
        char *mraw = read_dep_log_safe(meta_log, &mlen);
        if (mraw && strstr(mraw, "HAS_HOOKS:1") != NULL) tk->has_hooks = true;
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

    br_kv_free(&loc_env); br_kv_free(&loc_out); br_kv_free(&loc_state);
    br_sl_free(&loc_path); br_sl_free(&loc_masks);
    br_sb_free(&cmd);
    br_kv_free(&tenv);
}

typedef struct {
    const br_accel_req *req;
    const char         *flags;
    const char         *tracer_url;
    const char         *tmp_base;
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
        run_shard_task(sp->req, sp->flags, sp->tracer_url, sp->tmp_base, true, sp->deadline_ms, &sp->tasks[idx]);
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

int br_accel_node_test_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req || !req->cmd || !req->workdir || !req->workspace) return 0;
    int req_shards = req->shard_tests;
    if (req_shards < 0) req_shards = detect_auto_shards();
    if (!req->use_cache && req_shards <= 1) return 0;
    if (err && err_cap > 0) err[0] = '\0';

    br_strbuf flags; br_sb_init(&flags);
    br_strlist files; br_sl_init(&files);
    if (!parse_node_test_cmd(req->cmd, req->workdir, &flags, &files)) {
        br_sb_free(&flags);
        br_sl_free(&files);
        return 0;
    }

    double t0 = br_now_ms();
    double deadline_ms = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    char base_env_hash[65];
    compute_accel_env_hash("node-test-v2", req->workspace, req->workdir, req->logical_wd,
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
        char full_tf[4096];
        if (br_resolve_confined_path(req->workdir, items[i].file, full_tf, sizeof(full_tf))) {
            items[i].file_bytes = get_file_size_bytes(full_tf);
        }
        /* Cold-run LPT heuristic: estimate runtime from file byte size before history exists! */
        items[i].hist_ms = 200.0 + (double)items[i].file_bytes * 0.30;

        char ksrc[2048];
        snprintf(ksrc, sizeof(ksrc), "%s::%s", base_env_hash, items[i].file);
        br_sha256_hex(ksrc, strlen(ksrc), items[i].key);

        if (req->use_cache && lookup_test_file_cache(req->cache_dir, req->workspace, items[i].file,
                                                     items[i].key, &items[i].hist_ms, &items[i].no_subshard)) {
            items[i].cached = true;
            items[i].ok = true;
            cached_cnt++;
        } else {
            missed[missed_cnt++] = &items[i];
        }
    }

    size_t subsharded_files = 0;
    bool all_ok = true;
    if (missed_cnt > 0) {
        if (missed_cnt > 1) qsort(missed, missed_cnt, sizeof(test_file_item *), cmp_tfi_lpt);

        char tmp_root[2048], tmp_base[4096], rnd[17];
        br_temp_dir(tmp_root, sizeof(tmp_root));
        br_random_hex(rnd, 8);
        snprintf(tmp_base, sizeof(tmp_base), "%s%sbr-tacc-%s", tmp_root,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
        if (!br_mkdir_private(tmp_base)) {
            free(items); free(missed); br_sb_free(&flags); br_sl_free(&files);
            return 0;
        }

        const char *fstr = flags.data ? flags.data : "";
        bool can_subshard = (req_shards >= 2) && !req->no_subshard && !flags_disallow_subshard(fstr);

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
            free(items); free(missed); br_sb_free(&flags); br_sl_free(&files);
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
        if (req->use_cache || subsharded_files > 0) {
            char tracer_path[4096];
            br_path_join(tracer_path, sizeof(tracer_path), tmp_base, "br-dep-trace.mjs");
            if (!br_write_file_private(tracer_path, BR_DEP_TRACER_MJS, strlen(BR_DEP_TRACER_MJS))) {
                free(tasks);
                br_sb_free(&tracer_url);
                br_rm_rf(tmp_base);
                free(items); free(missed); br_sb_free(&flags); br_sl_free(&files);
                return 0;
            }
            char norm_tr[4096];
            snprintf(norm_tr, sizeof(norm_tr), "%s", tracer_path);
            for (char *p = norm_tr; *p; p++) if (*p == '\\') *p = '/';
#ifdef _WIN32
            br_sb_append_str(&tracer_url, "file:///");
#else
            br_sb_append_str(&tracer_url, "file://");
#endif
            append_percent_encoded_url_path(&tracer_url, norm_tr);
        }

        int nshards = req_shards;
        if (nshards > (int)total_tasks) nshards = (int)total_tasks;
        if (nshards > 16) nshards = 16;

        const char *turl = tracer_url.data ? tracer_url.data : "";
        if (nshards > 1) {
            shard_pool sp;
            memset(&sp, 0, sizeof(sp));
            sp.req = req;
            sp.flags = fstr;
            sp.tracer_url = turl;
            sp.tmp_base = tmp_base;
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
                run_shard_task(req, fstr, turl, tmp_base, false, deadline_ms, &tasks[i]);
            }
        }

        /* Aggregate tasks per file; retry serially if any shard failed or hit hooks! */
        for (size_t i = 0; i < missed_cnt; i++) {
            test_file_item *it = missed[i];
            bool file_ok = true, any_hooks = false, any_side = false;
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
                run_shard_task(req, fstr, turl, tmp_base, false, deadline_ms, &retry_tk);
                it->ok = retry_tk.ok;
                it->run_ms = retry_tk.run_ms;
                it->emitted_side_effects = retry_tk.emitted_side_effects;
                snprintf(it->err, sizeof(it->err), "%s", retry_tk.err);
                free(it->log);
                it->log = retry_tk.log;
                if (it->ok && req->use_cache && retry_tk.dep_log[0] && !it->emitted_side_effects) {
                    /* Learn no_subshard=true if sub-sharding failed or saw top-level hooks! */
                    bool learn_no_sub = (it->sub_tot >= 2);
                    save_test_file_cache(req->cache_dir, req->workspace, req->workdir,
                                         it->file, it->key, retry_tk.run_ms, learn_no_sub, retry_tk.dep_log);
                }
                if (retry_tk.dep_log[0]) br_rm_rf(retry_tk.dep_log);
            } else {
                it->ok = file_ok;
                it->run_ms = sum_ms;
                it->emitted_side_effects = any_side;
                free(it->log);
                it->log = br_sb_take(&comb_log);
                if (it->ok && req->use_cache && n_dlogs == (size_t)it->sub_tot && !it->emitted_side_effects) {
                    save_test_file_cache_multi(req->cache_dir, req->workspace, req->workdir,
                                               it->file, it->key, sum_ms, it->no_subshard, dlogs, n_dlogs);
                }
            }
        }

        for (size_t j = 0; j < total_tasks; j++) {
            if (tasks[j].dep_log[0]) br_rm_rf(tasks[j].dep_log);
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
            if (req->stream_live && items[i].log && items[i].log[0]) {
                fwrite(items[i].log, 1, strlen(items[i].log), stdout);
                fflush(stdout);
            }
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
        fprintf(stdout, "%s[bloodrun test-cache] %zu/%zu test files cached, ran %zu affected file(s)%s in %.1f ms\n",
                req->log_prefix ? req->log_prefix : "", cached_cnt, files.len, missed_cnt,
                subsharded_files ? " (sub-sharded)" : "", elapsed);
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
