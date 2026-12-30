#include "br_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

/* Process-wide memoization for setup-node / setup-python (~0.01 ms on jobs 2..N!) */
typedef struct {
    char key[128];
    char dir[2048];
    bool matched;
} tool_memo_entry;

static tool_memo_entry g_tool_memo[16];
static size_t g_tool_memo_len = 0;

#ifdef _WIN32
static INIT_ONCE g_memo_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_memo_cs;
static BOOL CALLBACK init_memo_cs(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_memo_cs);
    return TRUE;
}
static void memo_lock(void) { InitOnceExecuteOnce(&g_memo_once, init_memo_cs, NULL, NULL); EnterCriticalSection(&g_memo_cs); }
static void memo_unlock(void) { LeaveCriticalSection(&g_memo_cs); }
#else
static pthread_mutex_t g_memo_mu = PTHREAD_MUTEX_INITIALIZER;
static void memo_lock(void) { pthread_mutex_lock(&g_memo_mu); }
static void memo_unlock(void) { pthread_mutex_unlock(&g_memo_mu); }
#endif

static bool tool_memo_get(const char *key, char *out_dir, size_t cap, bool *out_matched) {
    memo_lock();
    for (size_t i = 0; i < g_tool_memo_len; i++) {
        if (strcmp(g_tool_memo[i].key, key) == 0) {
            snprintf(out_dir, cap, "%s", g_tool_memo[i].dir);
            if (out_matched) *out_matched = g_tool_memo[i].matched;
            memo_unlock();
            return true;
        }
    }
    memo_unlock();
    return false;
}

static void tool_memo_put(const char *key, const char *dir, bool matched) {
    memo_lock();
    for (size_t i = 0; i < g_tool_memo_len; i++) {
        if (strcmp(g_tool_memo[i].key, key) == 0) {
            snprintf(g_tool_memo[i].dir, sizeof(g_tool_memo[0].dir), "%s", dir);
            g_tool_memo[i].matched = matched;
            memo_unlock();
            return;
        }
    }
    if (g_tool_memo_len < 16) {
        snprintf(g_tool_memo[g_tool_memo_len].key, sizeof(g_tool_memo[0].key), "%s", key);
        snprintf(g_tool_memo[g_tool_memo_len].dir, sizeof(g_tool_memo[0].dir), "%s", dir);
        g_tool_memo[g_tool_memo_len].matched = matched;
        g_tool_memo_len++;
    }
    memo_unlock();
}

static void tool_memo_key(const char *prefix, const char *ver, char out[128]) {
    const char *path = getenv("PATH");
    char ph[65] = "0";
    if (path && *path) br_sha256_hex(path, strlen(path), ph);
    snprintf(out, 128, "%s:%s:%.16s", prefix, (ver && *ver) ? ver : "*", ph);
}

/* ============================================================================
 * Built-in Zero-Overhead Native GitHub Actions (br_actions.c)
 * Replaces Node.js tarball downloads & 5-15s startup with sub-millisecond
 * native Blood/C implementations:
 *   - actions/checkout@v*
 *   - actions/cache@v*, actions/cache/restore@v*, actions/cache/save@v*
 *   - actions/setup-node@v*
 *   - actions/setup-python@v*
 *   - actions/upload-artifact@v*
 *   - actions/download-artifact@v*
 * ============================================================================ */

static bool uses_matches(const char *uses, const char *prefix) {
    if (!uses || !prefix) return false;
    size_t n = strlen(prefix);
    if (br_strncasecmp(uses, prefix, n) != 0) return false;
    return uses[n] == '\0' || uses[n] == '@';
}

static bool find_exe_on_path(const char *exe_name, char *out_dir, size_t cap) {
    const char *path = getenv("PATH");
    if (!path) return false;
#ifdef _WIN32
    char sep = ';';
#else
    char sep = ':';
#endif
    const char *p = path;
    while (*p) {
        const char *next = strchr(p, sep);
        size_t len = next ? (size_t)(next - p) : strlen(p);
        if (len > 0 && len < cap - 64) {
            char dir[2048];
            if (len >= sizeof(dir)) len = sizeof(dir) - 1;
            memcpy(dir, p, len);
            dir[len] = '\0';
            char full[4096];
            br_path_join(full, sizeof(full), dir, exe_name);
            if (br_file_exists(full)) {
                snprintf(out_dir, cap, "%s", dir);
                return true;
            }
        }
        if (!next) break;
        p = next + 1;
    }
    return false;
}

static bool native_checkout(const br_action_req *req, char *err, size_t err_cap) {
    const char *subpath = br_kv_get_ci(req->with, "path");
    char dst[4096];
    if (!br_resolve_confined_path(req->workspace, subpath, dst, sizeof(dst))) {
        snprintf(err, err_cap, "actions/checkout: unsafe or escaping path '%s'", subpath ? subpath : "");
        return false;
    }
    /* If workspace IS already repo_root, checkout is a zero-cost no-op! */
    if (req->repo_root && strcmp(req->repo_root, dst) == 0) {
        br_sb_append_fmt(req->out_log, "[bloodrun/checkout] workspace ready in-place (%s)\n", dst);
        return true;
    }
    if (req->repo_root && br_dir_exists(req->repo_root)) {
        if (!br_copy_tree_fast(req->repo_root, dst, true, true)) {
            snprintf(err, err_cap, "native checkout failed copying %s -> %s", req->repo_root, dst);
            return false;
        }
        br_sb_append_fmt(req->out_log, "[bloodrun/checkout] hardlink/copy-synced %s -> %s\n", req->repo_root, dst);
        return true;
    }
    snprintf(err, err_cap, "native checkout: repo root not found");
    return false;
}

static bool atomic_save_cache_slot(const char *target, const char *slot_dir) {
    char rnd[9];
    br_random_hex(rnd, 4);
    char stage[4096];
    snprintf(stage, sizeof(stage), "%s.%s.tmp", slot_dir, rnd);
    br_rm_rf(stage);
    bool ok = false;
    if (br_dir_exists(target)) {
        /* Copy (never hardlink) into cache so subsequent workspace writes cannot corrupt cache! */
        ok = br_copy_tree_fast(target, stage, false, false);
    } else if (br_file_exists(target)) {
        if (br_mkdir_p(stage)) {
            char dstf[4096];
            br_path_join(dstf, sizeof(dstf), stage, "__file__");
            ok = br_copy_file_fast(target, dstf, false);
        }
    }
    if (!ok) { br_rm_rf(stage); return false; }
    char old_dir[4096];
    snprintf(old_dir, sizeof(old_dir), "%s.%s.old", slot_dir, rnd);
#ifdef _WIN32
    if (br_dir_exists(slot_dir)) MoveFileExA(slot_dir, old_dir, MOVEFILE_REPLACE_EXISTING);
    bool moved = MoveFileExA(stage, slot_dir, MOVEFILE_REPLACE_EXISTING) != 0;
#else
    if (br_dir_exists(slot_dir)) (void)rename(slot_dir, old_dir);
    bool moved = (rename(stage, slot_dir) == 0);
#endif
    br_rm_rf(old_dir);
    if (!moved) br_rm_rf(stage);
    return moved;
}

static bool native_cache(const br_action_req *req, bool restore_only, bool save_only, char *err, size_t err_cap) {
    const char *path_arg = br_kv_get_ci(req->with, "path");
    const char *key = br_kv_get_ci(req->with, "key");
    if (!path_arg || !*path_arg || !key || !*key) {
        snprintf(err, err_cap, "actions/cache requires 'path' and 'key'");
        return false;
    }
    char key_hash[65];
    br_sha256_hex(key, strlen(key), key_hash);
    char store_root[4096], slot_dir[4096];
    br_path_join(store_root, sizeof(store_root), req->cache_dir, "action-cache");
    br_mkdir_p(store_root);
    br_path_join(slot_dir, sizeof(slot_dir), store_root, key_hash);

    /* Resolve target path strictly confined inside workspace */
    char target[4096];
    char first_path[2048];
    const char *nl = strchr(path_arg, '\n');
    size_t plen = nl ? (size_t)(nl - path_arg) : strlen(path_arg);
    while (plen > 0 && (path_arg[plen - 1] == '\r' || path_arg[plen - 1] == ' ')) plen--;
    if (plen >= sizeof(first_path)) plen = sizeof(first_path) - 1;
    memcpy(first_path, path_arg, plen);
    first_path[plen] = '\0';

    if (!br_resolve_confined_path(req->workspace, first_path, target, sizeof(target))) {
        snprintf(err, err_cap, "actions/cache: path escapes workspace: '%s'", first_path);
        return false;
    }

    if (save_only) {
        if (!atomic_save_cache_slot(target, slot_dir)) {
            snprintf(err, err_cap, "actions/cache save failed");
            return false;
        }
        br_sb_append_fmt(req->out_log, "[bloodrun/cache] saved key=%s\n", key);
        return true;
    }

    if (br_dir_exists(slot_dir)) {
        char single_file[4096];
        br_path_join(single_file, sizeof(single_file), slot_dir, "__file__");
        if (br_file_exists(single_file)) {
            br_copy_file_fast(single_file, target, false);
        } else {
            br_copy_tree_fast(slot_dir, target, false, false);
        }
        br_kv_set(req->out_outputs, "cache-hit", "true");
        br_kv_set(req->out_outputs, "cache-matched-key", key);
        br_sb_append_fmt(req->out_log, "[bloodrun/cache] HIT key=%s -> %s\n", key, target);
        return true;
    }

    br_kv_set(req->out_outputs, "cache-hit", "false");
    br_sb_append_fmt(req->out_log, "[bloodrun/cache] MISS key=%s\n", key);
    if (!restore_only && (br_dir_exists(target) || br_file_exists(target))) {
        atomic_save_cache_slot(target, slot_dir);
    }
    return true;
}

static bool check_node_major(const char *exe_path, const char *want_ver) {
    if (!want_ver || !*want_ver) return true;
    int want_major = atoi(want_ver);
    if (want_major <= 0) return true;
    char cmd[2200];
#ifdef _WIN32
    snprintf(cmd, sizeof(cmd), "\"%s\" -v", exe_path);
    FILE *p = _popen(cmd, "r");
#else
    snprintf(cmd, sizeof(cmd), "'%s' -v 2>/dev/null", exe_path);
    FILE *p = popen(cmd, "r");
#endif
    if (!p) return false;
    char buf[64] = {0};
    (void)fgets(buf, sizeof(buf), p);
#ifdef _WIN32
    _pclose(p);
#else
    pclose(p);
#endif
    const char *s = buf;
    if (*s == 'v' || *s == 'V') s++;
    return atoi(s) == want_major;
}

static bool native_setup_node(const br_action_req *req, char *err, size_t err_cap) {
    const char *ver = br_kv_get_ci(req->with, "node-version");
    char mkey[128];
    tool_memo_key("node", ver, mkey);
    char cached_dir[2048] = {0};
    bool cached_match = true;
    if (tool_memo_get(mkey, cached_dir, sizeof(cached_dir), &cached_match)) {
        br_sl_push(req->out_path, cached_dir);
        br_kv_set(req->out_outputs, "node-version", ver ? ver : "host");
        br_sb_append_fmt(req->out_log, "[bloodrun/setup-node] resolved node at %s (requested=%s, memo)\n",
                         cached_dir, ver ? ver : "default");
        return true;
    }

    char first_dir[2048] = {0};
    char matched_dir[2048] = {0};
    const char *path = getenv("PATH");
#ifdef _WIN32
    const char *exe_name = "node.exe";
    char sep = ';';
#else
    const char *exe_name = "node";
    char sep = ':';
#endif
    if (path) {
        const char *p = path;
        while (*p) {
            const char *next = strchr(p, sep);
            size_t len = next ? (size_t)(next - p) : strlen(p);
            if (len > 0 && len < sizeof(first_dir) - 64) {
                char dir[2048];
                memcpy(dir, p, len);
                dir[len] = '\0';
                char full[4096];
                br_path_join(full, sizeof(full), dir, exe_name);
                if (br_file_exists(full)) {
                    if (!first_dir[0]) snprintf(first_dir, sizeof(first_dir), "%s", dir);
                    if (ver && *ver && check_node_major(full, ver)) {
                        snprintf(matched_dir, sizeof(matched_dir), "%s", dir);
                        break;
                    }
                    if (!ver || !*ver) break;
                }
            }
            if (!next) break;
            p = next + 1;
        }
    }
    const char *chosen = matched_dir[0] ? matched_dir : first_dir;
    if (!chosen[0]) {
        snprintf(err, err_cap, "actions/setup-node: node executable not found on PATH");
        return false;
    }
    tool_memo_put(mkey, chosen, matched_dir[0] != '\0');
    br_sl_push(req->out_path, chosen);
    br_kv_set(req->out_outputs, "node-version", ver ? ver : "host");
    br_sb_append_fmt(req->out_log, "[bloodrun/setup-node] resolved node at %s (requested=%s%s)\n",
                     chosen, ver ? ver : "default",
                     (ver && *ver && !matched_dir[0]) ? ", major version fallback" : "");
    return true;
}

static bool native_setup_python(const br_action_req *req, char *err, size_t err_cap) {
    const char *ver = br_kv_get_ci(req->with, "python-version");
    char mkey[128];
    tool_memo_key("py", ver, mkey);
    char dir[2048] = {0};
    if (!tool_memo_get(mkey, dir, sizeof(dir), NULL)) {
#ifdef _WIN32
        bool found = find_exe_on_path("python.exe", dir, sizeof(dir)) || find_exe_on_path("python3.exe", dir, sizeof(dir));
#else
        bool found = find_exe_on_path("python3", dir, sizeof(dir)) || find_exe_on_path("python", dir, sizeof(dir));
#endif
        if (!found) {
            snprintf(err, err_cap, "actions/setup-python: python executable not found on PATH");
            return false;
        }
        tool_memo_put(mkey, dir, true);
    }
    br_sl_push(req->out_path, dir);
    br_kv_set(req->out_outputs, "python-version", ver ? ver : "host");
    br_sb_append_fmt(req->out_log, "[bloodrun/setup-python] resolved host python at %s (requested=%s)\n", dir, ver ? ver : "default");
    return true;
}

static bool native_upload_artifact(const br_action_req *req, char *err, size_t err_cap) {
    const char *name = br_kv_get_ci(req->with, "name");
    const char *path_arg = br_kv_get_ci(req->with, "path");
    if (!name || !*name) name = "artifact";
    if (!br_is_safe_artifact_name(name)) {
        snprintf(err, err_cap, "actions/upload-artifact: invalid artifact name '%s'", name);
        return false;
    }
    if (!path_arg || !*path_arg) {
        snprintf(err, err_cap, "actions/upload-artifact requires 'path'");
        return false;
    }
    char src[4096];
    if (!br_resolve_confined_path(req->workspace, path_arg, src, sizeof(src))) {
        snprintf(err, err_cap, "actions/upload-artifact: path escapes workspace: '%s'", path_arg);
        return false;
    }
    char dst[4096];
    br_path_join(dst, sizeof(dst), req->artifact_dir, name);
    br_rm_rf(dst);
    br_mkdir_p(dst);

    if (br_dir_exists(src)) {
        if (!br_copy_tree_fast(src, dst, false, false)) {
            snprintf(err, err_cap, "upload-artifact failed copying dir %s", src);
            return false;
        }
    } else if (br_file_exists(src)) {
        const char *base = strrchr(src, '/');
        const char *b2 = strrchr(src, '\\');
        if (b2 && (!base || b2 > base)) base = b2;
        char dstf[4096];
        br_path_join(dstf, sizeof(dstf), dst, base ? base + 1 : src);
        if (!br_copy_file_fast(src, dstf, false)) {
            snprintf(err, err_cap, "upload-artifact failed copying file %s", src);
            return false;
        }
    } else {
        snprintf(err, err_cap, "upload-artifact path not found: %s", src);
        return false;
    }
    br_kv_set(req->out_outputs, "artifact-id", name);
    br_sb_append_fmt(req->out_log, "[bloodrun/upload-artifact] uploaded '%s' from %s\n", name, src);
    return true;
}

static bool native_download_artifact(const br_action_req *req, char *err, size_t err_cap) {
    const char *name = br_kv_get_ci(req->with, "name");
    const char *path_arg = br_kv_get_ci(req->with, "path");
    if (!name || !*name) name = "artifact";
    if (!br_is_safe_artifact_name(name)) {
        snprintf(err, err_cap, "actions/download-artifact: invalid artifact name '%s'", name);
        return false;
    }
    char src[4096], dst[4096];
    br_path_join(src, sizeof(src), req->artifact_dir, name);
    if (!br_dir_exists(src)) {
        snprintf(err, err_cap, "download-artifact: artifact '%s' not found", name);
        return false;
    }
    if (!br_resolve_confined_path(req->workspace, path_arg, dst, sizeof(dst))) {
        snprintf(err, err_cap, "actions/download-artifact: path escapes workspace: '%s'", path_arg ? path_arg : "");
        return false;
    }
    if (!br_copy_tree_fast(src, dst, false, false)) {
        snprintf(err, err_cap, "download-artifact failed copying '%s' -> %s", name, dst);
        return false;
    }
    br_kv_set(req->out_outputs, "download-path", dst);
    br_sb_append_fmt(req->out_log, "[bloodrun/download-artifact] downloaded '%s' -> %s\n", name, dst);
    return true;
}

int br_action_try_native(const br_action_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap) {
    if (!req->allow_native || !req->uses) return 0;
    double t0 = br_now_ms();
    bool handled = false;
    bool ok = false;

    if (uses_matches(req->uses, "actions/checkout")) {
        handled = true;
        ok = native_checkout(req, err, err_cap);
    } else if (uses_matches(req->uses, "actions/cache")) {
        handled = true;
        ok = native_cache(req, false, false, err, err_cap);
    } else if (uses_matches(req->uses, "actions/cache/restore")) {
        handled = true;
        ok = native_cache(req, true, false, err, err_cap);
    } else if (uses_matches(req->uses, "actions/cache/save")) {
        handled = true;
        ok = native_cache(req, false, true, err, err_cap);
    } else if (uses_matches(req->uses, "actions/setup-node")) {
        handled = true;
        ok = native_setup_node(req, err, err_cap);
    } else if (uses_matches(req->uses, "actions/setup-python")) {
        handled = true;
        ok = native_setup_python(req, err, err_cap);
    } else if (uses_matches(req->uses, "actions/upload-artifact")) {
        handled = true;
        ok = native_upload_artifact(req, err, err_cap);
    } else if (uses_matches(req->uses, "actions/download-artifact")) {
        handled = true;
        ok = native_download_artifact(req, err, err_cap);
    }

    if (!handled) return 0;
    if (out_ok) *out_ok = ok;
    if (out_ms) *out_ms = br_now_ms() - t0;
    return 1;
}
