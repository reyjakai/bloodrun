#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "br_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sched.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#ifdef __APPLE__
#include <libproc.h>
#endif
#endif

/* ============================================================================
 * Thin Thread-Safe FFI Bridge for Blood 0.0.28 bloodrun (br_ffi.c)
 * Exposes ONLY low-level OS primitives (process/sandbox exec, Node test/tsc
 * accelerators, HTTP/TLS transport, hardlink/reflink tree copy, flock slots)
 * via handle + len + copy_free. Zero workflow/YAML/expr/DAG/cache logic here!
 * ============================================================================ */

typedef struct {
    char  *data;
    size_t len;
} br_ffi_buf;

static uint64_t make_ffi_buf(br_strbuf *sb) {
    br_ffi_buf *b = (br_ffi_buf *)malloc(sizeof(br_ffi_buf));
    if (!b) { br_sb_free(sb); return 0; }
    b->data = sb->data ? sb->data : br_strdup("");
    b->len  = sb->data ? sb->len : 0;
    sb->data = NULL; sb->len = 0; sb->cap = 0;
    return (uint64_t)(uintptr_t)b;
}

static uint64_t make_ffi_str(const char *s) {
    br_strbuf sb; br_sb_init(&sb);
    if (s) br_sb_append_str(&sb, s);
    return make_ffi_buf(&sb);
}

uint64_t br_ffi_res_len(uint64_t h) {
    if (!h) return 0;
    br_ffi_buf *b = (br_ffi_buf *)(uintptr_t)h;
    return (uint64_t)b->len;
}

int32_t br_ffi_res_copy_free(uint64_t h, uint8_t *out, size_t out_len) {
    if (!h) return 0;
    br_ffi_buf *b = (br_ffi_buf *)(uintptr_t)h;
    size_t n = b->len < out_len ? b->len : out_len;
    if (n > 0 && out && b->data) memcpy(out, b->data, n);
    free(b->data);
    free(b);
    return 1;
}

static char *dup_slice(const uint8_t *p, size_t n) {
    /* Reject embedded NUL bytes across Blood -> C FFI boundary (prevents path/cmd truncation) */
    if (n > 0 && p && memchr(p, 0, n) != NULL) return NULL;
    char *s = (char *)malloc(n + 1);
    if (!s) return NULL;
    if (n > 0 && p) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

static int64_t safe_d2i64(double v, int64_t lo, int64_t hi, int64_t def) {
    if (v != v) return def; /* NaN */
    if (v < (double)lo) return lo;
    if (v > (double)hi) return hi;
    return (int64_t)v;
}

/* Reject embedded NUL bytes (\u0000) in JSON strings AND object keys across Blood -> C FFI boundary (fail-closed!) */
static bool jval_has_nul_rec(const br_jval *v, int depth) {
    if (!v) return false;
    if (depth > 64) return true;
    if (v->type == BR_J_STR) {
        return v->sval && v->slen > 0 && memchr(v->sval, 0, v->slen) != NULL;
    }
    if (v->type == BR_J_ARR) {
        for (size_t i = 0; i < v->len; i++) {
            if (jval_has_nul_rec(v->items[i], depth + 1)) return true;
        }
    } else if (v->type == BR_J_OBJ) {
        for (size_t i = 0; i < v->len; i++) {
            if (v->keys && v->klens && v->keys[i] && v->klens[i] > 0 && memchr(v->keys[i], 0, v->klens[i]) != NULL) {
                return true;
            }
            if (jval_has_nul_rec(v->items[i], depth + 1)) return true;
        }
    }
    return false;
}

static void parse_kv_obj(const br_jval *obj, br_kvmap *dst) {
    if (!obj || obj->type != BR_J_OBJ) return;
    for (size_t i = 0; i < obj->len; i++) {
        const char *k = (obj->keys) ? obj->keys[i] : NULL;
        if (!k || !*k || strchr(k, '=') != NULL) continue;
        if (obj->items[i] && obj->items[i]->type == BR_J_STR) {
#ifdef _WIN32
            br_kv_set_ci(dst, k, obj->items[i]->sval);
#else
            br_kv_set(dst, k, obj->items[i]->sval);
#endif
        }
    }
}

static void parse_str_arr(const br_jval *arr, br_strlist *dst) {
    if (!arr || arr->type != BR_J_ARR) return;
    for (size_t i = 0; i < arr->len; i++) {
        if (arr->items[i] && arr->items[i]->type == BR_J_STR) {
            br_sl_push(dst, arr->items[i]->sval);
        }
    }
}

static void append_kv_json_ffi(br_strbuf *sb, const br_kvmap *m) {
    br_sb_append_char(sb, '{');
    for (size_t i = 0; i < m->len; i++) {
        if (i) br_sb_append_char(sb, ',');
        br_sb_append_json_str(sb, m->items[i].key, strlen(m->items[i].key));
        br_sb_append_char(sb, ':');
        br_sb_append_json_str(sb, m->items[i].val, strlen(m->items[i].val));
    }
    br_sb_append_char(sb, '}');
}

static void append_sl_json_ffi(br_strbuf *sb, const br_strlist *sl) {
    br_sb_append_char(sb, '[');
    for (size_t i = 0; i < sl->len; i++) {
        if (i) br_sb_append_char(sb, ',');
        br_sb_append_json_str(sb, sl->items[i], strlen(sl->items[i]));
    }
    br_sb_append_char(sb, ']');
}

/* ---- Process / Sandbox Execution FFI ---- */
uint64_t br_ffi_exec_run(const uint8_t *req_json, size_t req_len) {
    br_jval *j = br_json_parse((const char *)req_json, req_len);
    br_strbuf out; br_sb_init(&out);
    if (!j || j->type != BR_J_OBJ || jval_has_nul_rec(j, 0)) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"ran\":false,\"exit_code\":1,\"err\":\"invalid exec request JSON or embedded NUL byte\"}");
        return make_ffi_buf(&out);
    }

    br_kvmap env, out_env, out_outputs, out_state;
    br_kv_init(&env); br_kv_init(&out_env); br_kv_init(&out_outputs); br_kv_init(&out_state);
    br_strlist extra_path, masks, out_path, out_masks;
    br_sl_init(&extra_path); br_sl_init(&masks); br_sl_init(&out_path); br_sl_init(&out_masks);
    br_strbuf out_summary, out_log;
    br_sb_init(&out_summary); br_sb_init(&out_log);

    parse_kv_obj(br_json_get(j, "env"), &env);
    parse_str_arr(br_json_get(j, "extra_path"), &extra_path);
    parse_str_arr(br_json_get(j, "masks"), &masks);

    const char *sh = br_json_str(j, "shell", "");
    const char *ws = br_json_str(j, "workspace", "");
    br_exec_req req;
    memset(&req, 0, sizeof(req));
    req.command     = br_json_str(j, "command", "");
    req.shell       = (sh && *sh) ? sh : NULL;
    req.workdir     = br_json_str(j, "workdir", ".");
    req.workspace   = (ws && *ws) ? ws : NULL;
    req.env         = &env;
    req.extra_path  = &extra_path;
    req.masks       = &masks;
    const char *cf = br_json_str(j, "cancel_file", "");
    const char *erw = br_json_str(j, "extra_rw_dir", "");
    const char *evp = br_json_str(j, "event_path", "");
    const char *tdf = br_json_str(j, "trace_dep_file", "");
    req.timeout_ms     = safe_d2i64(br_json_num(j, "timeout_ms", 0), 0, 2147483647LL * 1000LL, 0);
    req.sandbox        = br_json_bool(j, "sandbox", false);
    req.sandbox_strict = br_json_bool(j, "sandbox_strict", false);
    req.stream_live    = br_json_bool(j, "stream_live", false);
    req.ignore_sig_stop = br_json_bool(j, "ignore_signal", false);
    req.log_prefix     = br_json_str(j, "log_prefix", "");
    req.cancel_file    = (cf && *cf) ? cf : NULL;
    req.extra_rw_dir   = (erw && *erw) ? erw : NULL;
    req.event_path     = (evp && *evp) ? evp : NULL;
    req.trace_dep_file = (tdf && *tdf) ? tdf : NULL;
    req.out_env     = &out_env;
    req.out_path    = &out_path;
    req.out_outputs = &out_outputs;
    req.out_state   = &out_state;
    req.out_summary = &out_summary;
    req.out_masks   = &out_masks;
    req.out_log     = &out_log;

    br_exec_res res;
    memset(&res, 0, sizeof(res));
    char err[512] = {0};
    bool ran = br_exec_run(&req, &res, err, sizeof(err));

    br_sb_append_fmt(&out, "{\"ran\":%s,\"exit_code\":%d,\"timed_out\":%s,\"elapsed_ms\":%.3f,\"err\":",
                     ran ? "true" : "false", res.exit_code, res.timed_out ? "true" : "false", res.elapsed_ms);
    br_sb_append_json_str(&out, err, strlen(err));
    br_sb_append_str(&out, ",\"out_env\":"); append_kv_json_ffi(&out, &out_env);
    br_sb_append_str(&out, ",\"out_path\":"); append_sl_json_ffi(&out, &out_path);
    br_sb_append_str(&out, ",\"out_outputs\":"); append_kv_json_ffi(&out, &out_outputs);
    br_sb_append_str(&out, ",\"out_state\":"); append_kv_json_ffi(&out, &out_state);
    br_sb_append_str(&out, ",\"out_masks\":"); append_sl_json_ffi(&out, &out_masks);
    br_sb_append_str(&out, ",\"out_summary\":"); br_sb_append_json_str(&out, out_summary.data ? out_summary.data : "", out_summary.len);
    br_sb_append_str(&out, ",\"out_log\":"); br_sb_append_json_str(&out, out_log.data ? out_log.data : "", out_log.len);
    br_sb_append_char(&out, '}');

    br_kv_free(&env); br_kv_free(&out_env); br_kv_free(&out_outputs); br_kv_free(&out_state);
    br_sl_free(&extra_path); br_sl_free(&masks); br_sl_free(&out_path); br_sl_free(&out_masks);
    br_sb_free(&out_summary); br_sb_free(&out_log);
    br_json_free(j);
    return make_ffi_buf(&out);
}

/* ---- Tier 4/5 Accelerator FFI (incremental tsc + node --test per-file/sub-file sharding) ---- */
int32_t br_ffi_accel_is_tsc(const uint8_t *cmd, size_t cmd_len, const uint8_t *wd, size_t wd_len) {
    char *c = dup_slice(cmd, cmd_len);
    char *w = dup_slice(wd, wd_len);
    bool ok = (c && w) ? br_accel_is_tsc_cmd(c, w) : false;
    free(c); free(w);
    return ok ? 1 : 0;
}

static uint64_t run_accel_common(const uint8_t *req_json, size_t req_len, bool is_tsc) {
    br_jval *j = br_json_parse((const char *)req_json, req_len);
    br_strbuf out; br_sb_init(&out);
    if (!j || j->type != BR_J_OBJ || jval_has_nul_rec(j, 0)) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"handled\":false,\"ok\":false,\"ms\":0,\"err\":\"invalid accel request or embedded NUL byte\"}");
        return make_ffi_buf(&out);
    }

    br_kvmap env, out_env, out_outputs, out_state;
    br_kv_init(&env); br_kv_init(&out_env); br_kv_init(&out_outputs); br_kv_init(&out_state);
    br_strlist extra_path, masks, out_path, out_masks;
    br_sl_init(&extra_path); br_sl_init(&masks); br_sl_init(&out_path); br_sl_init(&out_masks);
    br_strbuf out_summary, out_log;
    br_sb_init(&out_summary); br_sb_init(&out_log);

    parse_kv_obj(br_json_get(j, "env"), &env);
    parse_str_arr(br_json_get(j, "extra_path"), &extra_path);
    parse_str_arr(br_json_get(j, "masks"), &masks);

    const char *sh = br_json_str(j, "shell", "");
    br_accel_req req;
    memset(&req, 0, sizeof(req));
    req.job_id      = br_json_str(j, "job_id", "");
    req.cmd         = br_json_str(j, "cmd", "");
    req.shell       = (sh && *sh) ? sh : NULL;
    req.workspace   = br_json_str(j, "workspace", ".");
    req.workdir     = br_json_str(j, "workdir", ".");
    req.logical_wd  = br_json_str(j, "logical_wd", ".");
    req.cache_dir   = br_json_str(j, "cache_dir", "");
    req.env         = &env;
    req.extra_path  = &extra_path;
    req.masks       = &masks;
    req.timeout_ms  = safe_d2i64(br_json_num(j, "timeout_ms", 0), 0, 2147483647LL * 1000LL, 0);
    req.use_cache   = br_json_bool(j, "use_cache", false);
    req.shard_tests         = (int)safe_d2i64(br_json_num(j, "shard_tests", 0), -1, 64, 0);
    req.no_subshard         = br_json_bool(j, "no_subshard", false);
    req.prefer_kernel_trace = br_json_bool(j, "prefer_kernel_trace", false);
    req.sandbox             = br_json_bool(j, "sandbox", false);
    req.sandbox_strict = br_json_bool(j, "sandbox_strict", false);
    req.stream_live    = br_json_bool(j, "stream_live", false);
    req.log_prefix     = br_json_str(j, "log_prefix", "");
    const char *acf    = br_json_str(j, "cancel_file", "");
    const char *aevp   = br_json_str(j, "event_path", "");
    req.cancel_file    = (acf && *acf) ? acf : NULL;
    req.event_path     = (aevp && *aevp) ? aevp : NULL;
    req.out_env     = &out_env;
    req.out_path    = &out_path;
    req.out_outputs = &out_outputs;
    req.out_state   = &out_state;
    req.out_summary = &out_summary;
    req.out_masks   = &out_masks;
    req.out_log     = &out_log;

    bool ok = false;
    double ms = 0.0;
    char err[512] = {0};
    int handled = is_tsc
        ? br_accel_tsc_try_run(&req, &ok, &ms, err, sizeof(err))
        : br_accel_node_test_try_run(&req, &ok, &ms, err, sizeof(err));

    br_sb_append_fmt(&out, "{\"handled\":%s,\"ok\":%s,\"ms\":%.3f,\"err\":",
                     handled ? "true" : "false", ok ? "true" : "false", ms);
    br_sb_append_json_str(&out, err, strlen(err));
    br_sb_append_str(&out, ",\"out_env\":"); append_kv_json_ffi(&out, &out_env);
    br_sb_append_str(&out, ",\"out_path\":"); append_sl_json_ffi(&out, &out_path);
    br_sb_append_str(&out, ",\"out_outputs\":"); append_kv_json_ffi(&out, &out_outputs);
    br_sb_append_str(&out, ",\"out_state\":"); append_kv_json_ffi(&out, &out_state);
    br_sb_append_str(&out, ",\"out_masks\":"); append_sl_json_ffi(&out, &out_masks);
    br_sb_append_str(&out, ",\"out_summary\":"); br_sb_append_json_str(&out, out_summary.data ? out_summary.data : "", out_summary.len);
    br_sb_append_str(&out, ",\"out_log\":"); br_sb_append_json_str(&out, out_log.data ? out_log.data : "", out_log.len);
    br_sb_append_char(&out, '}');

    br_kv_free(&env); br_kv_free(&out_env); br_kv_free(&out_outputs); br_kv_free(&out_state);
    br_sl_free(&extra_path); br_sl_free(&masks); br_sl_free(&out_path); br_sl_free(&out_masks);
    br_sb_free(&out_summary); br_sb_free(&out_log);
    br_json_free(j);
    return make_ffi_buf(&out);
}

uint64_t br_ffi_accel_tsc(const uint8_t *req_json, size_t req_len) {
    return run_accel_common(req_json, req_len, true);
}

uint64_t br_ffi_accel_node_test(const uint8_t *req_json, size_t req_len) {
    return run_accel_common(req_json, req_len, false);
}

/* ---- HTTP / HTTPS Transport FFI ---- */
uint64_t br_ffi_http_req(const uint8_t *req_json, size_t req_len) {
    br_jval *j = br_json_parse((const char *)req_json, req_len);
    br_strbuf out; br_sb_init(&out);
    if (!j || j->type != BR_J_OBJ || jval_has_nul_rec(j, 0)) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"ok\":false,\"status\":0,\"body\":\"\",\"err\":\"invalid http request\"}");
        return make_ffi_buf(&out);
    }
    const char *url  = br_json_str(j, "url", "");
    const char *meth = br_json_str(j, "method", "GET");
    const char *auth = br_json_str(j, "auth", "");
    const br_jval *bv = br_json_get(j, "body");
    const char *body = (bv && bv->type == BR_J_STR && bv->sval) ? bv->sval : "";
    size_t body_len  = (bv && bv->type == BR_J_STR) ? bv->slen : 0;
    int timeout_ms   = (int)safe_d2i64(br_json_num(j, "timeout_ms", 30000), 1, 3600000, 30000);

    br_http_resp resp;
    char err[512] = {0};
    bool ok = br_http_request(url, meth, (auth && *auth) ? auth : NULL,
                              body_len > 0 ? body : NULL, body_len,
                              timeout_ms, &resp, err, sizeof(err));

    br_sb_append_fmt(&out, "{\"ok\":%s,\"status\":%d,\"retry_after_s\":%d,\"body\":",
                     ok ? "true" : "false", resp.status, resp.retry_after_s);
    br_sb_append_json_str(&out, resp.body.data ? resp.body.data : "", resp.body.len);
    br_sb_append_str(&out, ",\"err\":");
    br_sb_append_json_str(&out, err, strlen(err));
    br_sb_append_char(&out, '}');
    br_sb_free(&resp.body);
    br_json_free(j);
    return make_ffi_buf(&out);
}

/* ---- Fast OS Filesystem, Confined Path, Flock & CPU Count Primitives ---- */
int32_t br_ffi_copy_tree_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen,
                              int32_t try_hardlink, int32_t skip_git) {
    char *s = dup_slice(src, slen), *d = dup_slice(dst, dlen);
    bool ok = (s && d) ? br_copy_tree_fast(s, d, try_hardlink != 0, skip_git != 0) : false;
    free(s); free(d);
    return ok ? 1 : 0;
}

int32_t br_ffi_copy_tree_workspace(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen) {
    char *s = dup_slice(src, slen), *d = dup_slice(dst, dlen);
    bool ok = (s && d) ? br_copy_tree_workspace(s, d) : false;
    free(s); free(d);
    return ok ? 1 : 0;
}

uint64_t br_ffi_ws_list_nm_dirs(const uint8_t *ws, size_t wlen) {
    char *w = dup_slice(ws, wlen);
    char *lst = NULL;
    bool ok = w ? br_ws_list_nm_dirs(w, &lst) : false;
    free(w);
    if (!ok) { free(lst); return 0; }
    br_strbuf sb;
    br_sb_init(&sb);
    br_sb_append_str(&sb, "OK\n");
    if (lst && *lst) br_sb_append_str(&sb, lst);
    free(lst);
    uint64_t id = make_ffi_str(sb.data ? sb.data : "OK\n");
    br_sb_free(&sb);
    return id;
}

int32_t br_ffi_ws_nm_save(const uint8_t *ws, size_t wlen, const uint8_t *pre_nm, size_t plen, const uint8_t *stage, size_t slen) {
    char *w = dup_slice(ws, wlen), *p = dup_slice(pre_nm, plen), *s = dup_slice(stage, slen);
    bool ok = (w && p && s) ? br_ws_nm_save(w, p, s) : false;
    free(w); free(p); free(s);
    return ok ? 1 : 0;
}

int32_t br_ffi_ws_nm_restore(const uint8_t *slot, size_t slen, const uint8_t *ws, size_t wlen) {
    char *s = dup_slice(slot, slen), *w = dup_slice(ws, wlen);
    bool ok = (s && w) ? br_ws_nm_restore(s, w) : false;
    free(s); free(w);
    return ok ? 1 : 0;
}

uint64_t br_ffi_ws_non_nm_hash(const uint8_t *ws, size_t wlen, const uint8_t *pre_nm, size_t plen, int32_t skip_non_pre) {
    char *w = dup_slice(ws, wlen), *p = dup_slice(pre_nm, plen);
    char hex[65];
    hex[0] = '\0';
    bool ok = (w && p) ? br_ws_non_nm_hash(w, p, skip_non_pre != 0, hex) : false;
    free(w); free(p);
    if (!ok || !hex[0]) return 0;
    return make_ffi_str(hex);
}

int32_t br_ffi_copy_file_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen, int32_t try_hardlink) {
    char *s = dup_slice(src, slen), *d = dup_slice(dst, dlen);
    bool ok = (s && d) ? br_copy_file_fast(s, d, try_hardlink != 0) : false;
    free(s); free(d);
    return ok ? 1 : 0;
}

#ifndef _WIN32
static bool chmod_tree_ro_rec(const char *dir, int depth) {
    if (depth > 128) return false;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return false;
    DIR *d = fdopendir(dfd);
    if (!d) { close(dfd); return false; }
    char *full = (char *)malloc(4096);
    if (!full) { closedir(d); return false; }
    bool ok = true;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) { ok = false; break; }
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (strlen(dir) + 1 + strlen(de->d_name) + 1 > 4096) { ok = false; break; }
            br_path_join(full, 4096, dir, de->d_name);
            if (!chmod_tree_ro_rec(full, depth + 1)) { ok = false; break; }
        } else if (S_ISREG(st.st_mode)) {
            int ffd = openat(dirfd(d), de->d_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
            if (ffd < 0) { ok = false; break; }
            struct stat fst;
            mode_t ro = (st.st_mode & 0777) & ~(mode_t)0222;
            bool fok = (fstat(ffd, &fst) == 0 && S_ISREG(fst.st_mode) && fchmod(ffd, ro) == 0);
            close(ffd);
            if (!fok) { ok = false; break; }
        }
    }
    free(full);
    closedir(d);
    return ok;
}
#endif

#ifdef _WIN32
static bool win_chmod_tree_ro_rec(const char *dir, int depth) {
    if (depth > 64) return false;
    DWORD dir_attr = GetFileAttributesA(dir);
    if (dir_attr == INVALID_FILE_ATTRIBUTES ||
        (dir_attr & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !(dir_attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return false;
    }
    size_t dlen = strlen(dir);
    char *pat = (char *)malloc(dlen + 3);
    if (!pat) return false;
    snprintf(pat, dlen + 3, "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    free(pat);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        size_t clen = dlen + strlen(fd.cFileName) + 2;
        char *child = (char *)malloc(clen);
        if (!child) { ok = false; break; }
        snprintf(child, clen, "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!win_chmod_tree_ro_rec(child, depth + 1)) ok = false;
        } else {
            if (!SetFileAttributesA(child, fd.dwFileAttributes | FILE_ATTRIBUTE_READONLY)) ok = false;
        }
        free(child);
    } while (ok && FindNextFileA(h, &fd));
    FindClose(h);
    return ok;
}
#endif

int32_t br_ffi_chmod_tree_ro(const uint8_t *dir, size_t dlen) {
    char *raw = dup_slice(dir, dlen);
    char *d = raw ? br_strip_trailing_seps(raw) : NULL;
    free(raw);
#ifdef _WIN32
    bool ok = d ? win_chmod_tree_ro_rec(d, 0) : false;
#else
    bool ok = d ? chmod_tree_ro_rec(d, 0) : false;
#endif
    free(d);
    return ok ? 1 : 0;
}

int32_t br_ffi_rm_rf(const uint8_t *path, size_t plen) {
    char *p = dup_slice(path, plen);
    bool ok = p ? br_rm_rf(p) : false;
    free(p);
    return ok ? 1 : 0;
}

int32_t br_ffi_touch_mtime_ns(const uint8_t *path, size_t plen, int64_t mtime_ns) {
    char *p = dup_slice(path, plen);
    bool ok = p ? br_touch_mtime_ns(p, mtime_ns) : false;
    free(p);
    return ok ? 1 : 0;
}

int32_t br_ffi_move_dir_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen) {
    char *s = dup_slice(src, slen);
    char *d = dup_slice(dst, dlen);
    bool ok = (s && d) ? br_move_dir_fast(s, d) : false;
    free(s); free(d);
    return ok ? 1 : 0;
}

int32_t br_ffi_chmod(const uint8_t *path, size_t plen, uint32_t mode) {
    char *p = dup_slice(path, plen);
#ifdef _WIN32
    bool ok = false;
    if (p) {
        DWORD attr = GetFileAttributesA(p);
        if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
            DWORD next = (mode & 0200u) ? (attr & ~(DWORD)FILE_ATTRIBUTE_READONLY) : (attr | FILE_ATTRIBUTE_READONLY);
            ok = SetFileAttributesA(p, next) != 0;
        }
    }
#else
    bool ok = false;
    if (p) {
        int fd = open(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && !S_ISLNK(st.st_mode)) {
                ok = (fchmod(fd, (mode_t)(mode & 0777)) == 0);
            }
            close(fd);
        }
    }
#endif
    free(p);
    return ok ? 1 : 0;
}

int32_t br_ffi_symlink_rel(const uint8_t *target, size_t tlen, const uint8_t *link_path, size_t llen) {
#ifdef _WIN32
    (void)target; (void)tlen; (void)link_path; (void)llen;
    return 0;
#else
    char *t = dup_slice(target, tlen);
    char *lp = dup_slice(link_path, llen);
    bool ok = false;
    if (t && lp && t[0] != '\0' && t[0] != '/' && !strchr(t, '\\') && lp[0] != '\0') {
        (void)unlink(lp);
        ok = (symlink(t, lp) == 0);
    }
    free(t);
    free(lp);
    return ok ? 1 : 0;
#endif
}

#ifdef _WIN32
extern bool br_win_handle_owned_by_current_user(HANDLE h);
#endif

#ifndef _WIN32
static bool br_gid_is_user_private_group(gid_t gid, uid_t uid) {
    if (uid == 0 || uid != geteuid() || gid != getegid()) return false;
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static bool cached = false;
    static uid_t c_uid = 0;
    static gid_t c_gid = 0;
    static bool c_ok = false;
    pthread_mutex_lock(&mu);
    if (cached && c_uid == uid && c_gid == gid) {
        bool r = c_ok;
        pthread_mutex_unlock(&mu);
        return r;
    }
    bool ok = false;
    struct passwd pw;
    struct passwd *pwp = NULL;
    char pwbuf[4096];
    char uname[256];
    if (getpwuid_r(uid, &pw, pwbuf, sizeof(pwbuf), &pwp) == 0 && pwp && pwp->pw_name &&
        pwp->pw_gid == gid && strlen(pwp->pw_name) < sizeof(uname)) {
        strcpy(uname, pwp->pw_name);
        struct group gr;
        struct group *grp = NULL;
        char grbuf[16384];
        if (getgrgid_r(gid, &gr, grbuf, sizeof(grbuf), &grp) == 0 && grp && grp->gr_name &&
            strcmp(gr.gr_name, uname) == 0) {
            bool mem_ok = true;
            if (gr.gr_mem) {
                for (char **m = gr.gr_mem; *m; m++) {
                    if (strcmp(*m, uname) != 0) { mem_ok = false; break; }
                }
            }
            if (mem_ok) {
                bool other_primary = false;
                setpwent();
                struct passwd *pe;
                while ((pe = getpwent()) != NULL) {
                    if (pe->pw_gid == gid && pe->pw_uid != uid) {
                        other_primary = true;
                        break;
                    }
                }
                endpwent();
                ok = !other_primary;
            }
        }
    }
    cached = true;
    c_uid = uid;
    c_gid = gid;
    c_ok = ok;
    pthread_mutex_unlock(&mu);
    return ok;
}
#endif

int32_t br_ffi_path_owned_no_symlink(const uint8_t *path, size_t plen, int32_t want_dir, int32_t chmod_0700) {
    char *p = dup_slice(path, plen);
    if (!p) return 0;
#ifdef _WIN32
    (void)chmod_0700;
    HANDLE h = CreateFileA(p, READ_CONTROL | FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    bool ok = false;
    if (h != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        if (GetFileInformationByHandle(h, &info) != 0 &&
            !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
            bool is_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            bool kind_ok = (want_dir != 0) ? is_dir : !is_dir;
            if (kind_ok) ok = br_win_handle_owned_by_current_user(h);
        }
        CloseHandle(h);
    }
#else
    int flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (want_dir ? O_DIRECTORY : 0);
    int fd = open(p, flags);
    bool ok = false;
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_uid == geteuid()) {
            bool kind_ok = want_dir ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode);
            if (kind_ok) {
                if (chmod_0700 == 1) {
                    ok = (fchmod(fd, 0700) == 0);
                } else if (chmod_0700 == 2) {
                    if ((st.st_mode & S_IWOTH) != 0) {
                        ok = false;
                    } else if ((st.st_mode & S_IWGRP) != 0) {
                        ok = br_gid_is_user_private_group(st.st_gid, st.st_uid);
                    } else {
                        ok = true;
                    }
                } else {
                    ok = !(want_dir && (st.st_mode & S_IWOTH) != 0);
                }
            }
        }
        close(fd);
    }
#endif
    free(p);
    return ok ? 1 : 0;
}

int32_t br_ffi_ancestors_not_gw(const uint8_t *path, size_t plen) {
    char *p = dup_slice(path, plen);
    if (!p) return 0;
#ifdef _WIN32
    free(p);
    return 1;
#else
    char *rp = realpath(p, NULL);
    free(p);
    if (!rp) return 0;
    bool ok = true;
    size_t len = strlen(rp);
    while (len > 0) {
        struct stat st;
        if (stat(rp, &st) != 0) { ok = false; break; }
        /* Sticky directories like /tmp (01777) are safe and accepted by tox 4.71+. */
        if ((st.st_mode & S_ISVTX) == 0 && (st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
            ok = false;
            break;
        }
        if (len == 1 && rp[0] == '/') break;
        while (len > 1 && rp[len - 1] == '/') len--;
        while (len > 1 && rp[len - 1] != '/') len--;
        if (len > 1 && rp[len - 1] == '/') len--;
        rp[len] = '\0';
        if (len == 0) break;
    }
    free(rp);
    return ok ? 1 : 0;
#endif
}

int32_t br_ffi_write_file_private(const uint8_t *path, size_t plen, const uint8_t *data, size_t dlen) {
    char *p = dup_slice(path, plen);
    bool ok = p ? br_write_file_private(p, data, dlen) : false;
    free(p);
    return ok ? 1 : 0;
}

uint64_t br_ffi_read_file_safe_regular(const uint8_t *path, size_t plen, uint64_t max_bytes) {
    char *p = dup_slice(path, plen);
    if (!p) return 0;
    if (max_bytes == 0 || max_bytes > (64ULL * 1024ULL * 1024ULL + 1ULL)) { free(p); return 0; }
    size_t cap = (size_t)max_bytes;
    size_t len = 0;
    char *data = br_read_file_safe_regular(p, cap, &len);
    free(p);
    if (!data) return 0;
    br_ffi_buf *b = (br_ffi_buf *)malloc(sizeof(br_ffi_buf));
    if (!b) { free(data); return 0; }
    b->data = data;
    b->len = len;
    return (uint64_t)(uintptr_t)b;
}

int64_t br_ffi_sha256_file_raw_bounded(const uint8_t *path, size_t plen, uint64_t max_bytes, uint8_t *out, size_t out_len) {
    if (!out || out_len < 32) return -1;
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    int64_t r = br_sha256_file_raw_bounded(p, max_bytes, out);
    free(p);
    return r;
}

uint64_t br_ffi_resolve_confined(const uint8_t *base, size_t blen, const uint8_t *rel, size_t rlen) {
    char *b = dup_slice(base, blen);
    char *r = dup_slice(rel, rlen);
    char out[4096] = {0};
    bool ok = (b && r) ? br_resolve_confined_path(b, r, out, sizeof(out)) : false;
    free(b); free(r);
    return ok ? make_ffi_str(out) : 0;
}

uint64_t br_ffi_realpath(const uint8_t *path, size_t plen) {
    if (plen > 0) {
        char *p = dup_slice(path, plen);
        if (!p) return 0; /* fail closed on embedded NUL byte or allocation error! */
        char out[4096] = {0};
#ifdef _WIN32
        bool resolved = false;
        HANDLE h = CreateFileA(p, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            char fp[4096];
            DWORD n = GetFinalPathNameByHandleA(h, fp, sizeof(fp), FILE_NAME_NORMALIZED);
            CloseHandle(h);
            if (n > 0 && n < sizeof(fp)) {
                if (strncmp(fp, "\\\\?\\UNC\\", 8) == 0) {
                    snprintf(out, sizeof(out), "\\\\%s", fp + 8);
                } else if (strncmp(fp, "\\\\?\\", 4) == 0) {
                    snprintf(out, sizeof(out), "%s", fp + 4);
                } else {
                    snprintf(out, sizeof(out), "%s", fp);
                }
                resolved = true;
            }
        }
        if (!resolved) {
            if (!_fullpath(out, p, sizeof(out))) snprintf(out, sizeof(out), "%s", p);
        }
#else
        char *rp = realpath(p, NULL);
        if (rp) { snprintf(out, sizeof(out), "%s", rp); free(rp); }
        else snprintf(out, sizeof(out), "%s", p);
#endif
        free(p);
        return make_ffi_str(out);
    }
    char out[4096] = {0};
    if (!br_get_cwd(out, sizeof(out))) snprintf(out, sizeof(out), ".");
    return make_ffi_str(out);
}

uint64_t br_ffi_temp_dir(void) {
    char tmp[2048] = {0};
    br_temp_dir(tmp, sizeof(tmp));
    return make_ffi_str(tmp);
}

uint64_t br_ffi_home_dir(void) {
    const char *h = getenv("HOME");
#ifdef _WIN32
    if (!h || !*h) h = getenv("USERPROFILE");
#endif
    return make_ffi_str(h ? h : "");
}

int32_t br_ffi_cpu_count(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (int32_t)si.dwNumberOfProcessors : 4;
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    if (sched_getaffinity(0, sizeof(set), &set) == 0) {
        int c = CPU_COUNT(&set);
        if (c > 0) return (int32_t)c;
    }
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int32_t)n : 4;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int32_t)n : 4;
#endif
}

/* Deterministic per-(repo, job) flock-protected isolated workspace slot */
uint64_t br_ffi_acquire_ws_slot(const uint8_t *repo, size_t rlen, const uint8_t *job_id, size_t jlen) {
    char *r = dup_slice(repo, rlen);
    char *j = dup_slice(job_id, jlen);
    char ws[4096] = {0};
    int lock_fd = -1;
    char tmp_root[2048];
    br_temp_dir(tmp_root, sizeof(tmp_root));
#ifndef _WIN32
    char user_dir[2560];
    snprintf(user_dir, sizeof(user_dir), "%s/br-u%u", tmp_root, (unsigned)getuid());
    (void)mkdir(user_dir, 0700);
    int dfd = open(user_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd >= 0) {
        struct stat ust;
        bool dir_ok = (fstat(dfd, &ust) == 0 && S_ISDIR(ust.st_mode) && ust.st_uid == getuid() && fchmod(dfd, 0700) == 0);
        close(dfd);
        if (dir_ok) {
            char ksrc[4096], kh[65];
            snprintf(ksrc, sizeof(ksrc), "%s::%s", r ? r : "", j ? j : "");
            br_sha256_hex(ksrc, strlen(ksrc), kh);
            char tag[13];
            memcpy(tag, kh, 12); tag[12] = '\0';
            for (int slot = 0; slot < 16; slot++) {
                char lock_path[4096];
                snprintf(lock_path, sizeof(lock_path), "%s/ws-%s-%d.lock", user_dir, tag, slot);
                int fd = open(lock_path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd < 0) continue;
                if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
                    snprintf(ws, sizeof(ws), "%s/ws-%s-%d", user_dir, tag, slot);
                    lock_fd = fd;
                    break;
                }
                close(fd);
            }
        }
    }
#else
    char user_dir[2560];
    snprintf(user_dir, sizeof(user_dir), "%s\\br-ws-u", tmp_root);
    (void)CreateDirectoryA(user_dir, NULL);
    if (br_ffi_path_owned_no_symlink((const uint8_t *)user_dir, strlen(user_dir), 1, 0) != 0) {
        char ksrc[4096], kh[65];
        snprintf(ksrc, sizeof(ksrc), "%s::%s", r ? r : "", j ? j : "");
        br_sha256_hex(ksrc, strlen(ksrc), kh);
        char tag[13];
        memcpy(tag, kh, 12); tag[12] = '\0';
        for (int slot = 0; slot < 16; slot++) {
            char lock_path[4096];
            snprintf(lock_path, sizeof(lock_path), "%s\\ws-%s-%d.lock", user_dir, tag, slot);
            int32_t fd = br_ffi_flock_open((const uint8_t *)lock_path, strlen(lock_path), 0);
            if (fd >= 0) {
                snprintf(ws, sizeof(ws), "%s\\ws-%s-%d", user_dir, tag, slot);
                lock_fd = fd;
                break;
            }
        }
    }
#endif
    if (!ws[0]) {
        char rnd[17];
        br_random_hex(rnd, 8);
        snprintf(ws, sizeof(ws), "%s%sbr-ws-%s", tmp_root,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
    }
    free(r); free(j);

    br_strbuf out; br_sb_init(&out);
    br_sb_append_str(&out, "{\"path\":");
    br_sb_append_json_str(&out, ws, strlen(ws));
    br_sb_append_fmt(&out, ",\"lock_fd\":%d}", lock_fd);
    return make_ffi_buf(&out);
}

#ifdef _WIN32
#define BR_WIN_FLOCK_MAX 256
static INIT_ONCE g_win_flock_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_win_flock_cs;
static HANDLE g_win_flock_handles[BR_WIN_FLOCK_MAX];
static BOOL CALLBACK init_win_flock_cs(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_win_flock_cs);
    for (int i = 0; i < BR_WIN_FLOCK_MAX; i++) g_win_flock_handles[i] = INVALID_HANDLE_VALUE;
    return TRUE;
}
#endif

int32_t br_ffi_flock_open(const uint8_t *path, size_t plen, int32_t timeout_ms) {
#ifndef _WIN32
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    int fd = open(p, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    int oerr = errno;
    free(p);
    if (fd < 0) return (oerr == ENOENT) ? -2 : -1;
    int waited = 0;
    if (timeout_ms < 0) timeout_ms = 0;
    while (waited <= timeout_ms) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        if (errno == EINTR) continue;
        if (errno != EWOULDBLOCK && errno != EAGAIN) break;
        struct timespec ts = { 0, 20000000L };
        nanosleep(&ts, NULL);
        waited += 20;
    }
    close(fd);
    return -1;
#else
    InitOnceExecuteOnce(&g_win_flock_once, init_win_flock_cs, NULL, NULL);
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    /* Omit FILE_SHARE_DELETE so another process cannot unlink/replace the lock file, and reject reparse points */
    HANDLE h = CreateFileA(p, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD cerr = GetLastError();
    free(p);
    if (h == INVALID_HANDLE_VALUE) return (cerr == ERROR_PATH_NOT_FOUND) ? -2 : -1;
    BY_HANDLE_FILE_INFORMATION lfi;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &lfi) ||
        (lfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(h);
        return -1;
    }
    int waited = 0;
    if (timeout_ms < 0) timeout_ms = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    bool locked = false;
    while (waited <= timeout_ms) {
        if (LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
            locked = true;
            break;
        }
        DWORD e = GetLastError();
        if (e != ERROR_LOCK_VIOLATION && e != ERROR_IO_PENDING) break;
        Sleep(20);
        waited += 20;
    }
    if (!locked) { CloseHandle(h); return -1; }
    EnterCriticalSection(&g_win_flock_cs);
    int slot = -1;
    for (int i = 0; i < BR_WIN_FLOCK_MAX; i++) {
        if (g_win_flock_handles[i] == INVALID_HANDLE_VALUE) {
            g_win_flock_handles[i] = h;
            slot = 1000 + i;
            break;
        }
    }
    LeaveCriticalSection(&g_win_flock_cs);
    if (slot < 0) {
        UnlockFileEx(h, 0, 1, 0, &ov);
        CloseHandle(h);
        return -1;
    }
    return slot;
#endif
}

/* Read-only shared lock for RO bind-mounted directories (e.g., <state_dir>/artifacts in Linux --sandbox).
 * Returns fd/slot >= 0 when locked, -3 when lock file does not exist (ENOENT), or -1 on error/timeout. */
int32_t br_ffi_flock_open_ro(const uint8_t *path, size_t plen, int32_t timeout_ms) {
#ifndef _WIN32
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    int fd = open(p, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    int oerr = errno;
    free(p);
    if (fd < 0) return (oerr == ENOENT) ? -3 : -1;
    int waited = 0;
    if (timeout_ms < 0) timeout_ms = 0;
    while (waited <= timeout_ms) {
        if (flock(fd, LOCK_SH | LOCK_NB) == 0) return fd;
        if (errno == EINTR) continue;
        if (errno != EWOULDBLOCK && errno != EAGAIN) break;
        struct timespec ts = { 0, 20000000L };
        nanosleep(&ts, NULL);
        waited += 20;
    }
    close(fd);
    return -1;
#else
    InitOnceExecuteOnce(&g_win_flock_once, init_win_flock_cs, NULL, NULL);
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    HANDLE h = CreateFileA(p, GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD cerr = GetLastError();
    free(p);
    if (h == INVALID_HANDLE_VALUE) {
        return (cerr == ERROR_FILE_NOT_FOUND || cerr == ERROR_PATH_NOT_FOUND) ? -3 : -1;
    }
    BY_HANDLE_FILE_INFORMATION lfi;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &lfi) ||
        (lfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(h);
        return -1;
    }
    int waited = 0;
    if (timeout_ms < 0) timeout_ms = 0;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    bool locked = false;
    while (waited <= timeout_ms) {
        if (LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
            locked = true;
            break;
        }
        DWORD e = GetLastError();
        if (e != ERROR_LOCK_VIOLATION && e != ERROR_IO_PENDING) break;
        Sleep(20);
        waited += 20;
    }
    if (!locked) { CloseHandle(h); return -1; }
    EnterCriticalSection(&g_win_flock_cs);
    int slot = -1;
    for (int i = 0; i < BR_WIN_FLOCK_MAX; i++) {
        if (g_win_flock_handles[i] == INVALID_HANDLE_VALUE) {
            g_win_flock_handles[i] = h;
            slot = 1000 + i;
            break;
        }
    }
    LeaveCriticalSection(&g_win_flock_cs);
    if (slot < 0) {
        UnlockFileEx(h, 0, 1, 0, &ov);
        CloseHandle(h);
        return -1;
    }
    return slot;
#endif
}

uint64_t br_ffi_host_arch(void) {
#if defined(__aarch64__) || defined(_M_ARM64)
    return make_ffi_str("arm64");
#else
    return make_ffi_str("x64");
#endif
}

uint64_t br_ffi_current_username(void) {
#ifndef _WIN32
    struct passwd *pw = getpwuid(getuid());
    if (pw && pw->pw_name && pw->pw_name[0]) return make_ffi_str(pw->pw_name);
    const char *u = getenv("USER");
    return make_ffi_str(u ? u : "");
#else
    return make_ffi_str("");
#endif
}

int32_t br_ffi_run_sshd_pdeath(const uint8_t *bin, size_t blen, const uint8_t *cfg, size_t clen) {
#ifndef _WIN32
    char *b = dup_slice(bin, blen);
    char *c = dup_slice(cfg, clen);
    if (!b || !c) { free(b); free(c); return -1; }
    pid_t ppid = getpid();
    long pre_maxfd = sysconf(_SC_OPEN_MAX);
    if (pre_maxfd < 64) pre_maxfd = 4096;
    if (pre_maxfd > 65536) pre_maxfd = 65536;
    pid_t pid = fork();
    if (pid < 0) { free(b); free(c); return -1; }
    if (pid == 0) {
        signal(SIGPIPE, SIG_DFL);
#ifdef __linux__
        (void)prctl(PR_SET_PDEATHSIG, SIGTERM);
        if (getppid() != ppid) _exit(0);
#endif
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            if (devnull > 2) close(devnull);
        }
        /* Async-signal-safe close of inherited FDs >= 3 (no opendir/malloc/sysconf after fork!) */
        {
            bool closed_all = false;
#if defined(__linux__) && defined(SYS_close_range)
            if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) closed_all = true;
#endif
            if (!closed_all) {
                for (int fd = 3; fd < (int)pre_maxfd; fd++) close(fd);
            }
        }
        char *argv[] = { b, "-D", "-e", "-f", c, NULL };
        execv(b, argv);
        _exit(127);
    }
    free(b); free(c);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(st)) return WEXITSTATUS(st);
    return 128;
#else
    (void)bin; (void)blen; (void)cfg; (void)clen;
    return -1;
#endif
}

int32_t br_ffi_release_ws_slot(int32_t lock_fd) {
#ifndef _WIN32
    if (lock_fd > 2) close(lock_fd);
#else
    if (lock_fd >= 1000 && lock_fd < 1000 + BR_WIN_FLOCK_MAX) {
        InitOnceExecuteOnce(&g_win_flock_once, init_win_flock_cs, NULL, NULL);
        EnterCriticalSection(&g_win_flock_cs);
        HANDLE h = g_win_flock_handles[lock_fd - 1000];
        g_win_flock_handles[lock_fd - 1000] = INVALID_HANDLE_VALUE;
        LeaveCriticalSection(&g_win_flock_cs);
        if (h != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            UnlockFileEx(h, 0, 1, 0, &ov);
            CloseHandle(h);
        }
    }
#endif
    return 1;
}

uint64_t br_ffi_uuid_v4(void) {
    char u[37] = {0};
    br_uuid_v4(u);
    return make_ffi_str(u);
}

uint64_t br_ffi_random_hex(int32_t nbytes) {
    if (nbytes < 1) nbytes = 1;
    if (nbytes > 32) nbytes = 32;
    char buf[65] = {0};
    br_random_hex(buf, (size_t)nbytes);
    return make_ffi_str(buf);
}

int32_t br_ffi_sleep_ms(int32_t ms) {
    if (ms <= 0) return 0;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
    return 0;
}

int32_t br_ffi_set_sandbox_mask_dir(const uint8_t *dir, size_t dlen) {
    char *s = dup_slice(dir, dlen);
    if (!s) return 0;
    br_exec_set_sandbox_mask_dir(s);
    free(s);
    return 1;
}

int32_t br_ffi_set_sandbox_mask_file(const uint8_t *path, size_t plen) {
    char *s = dup_slice(path, plen);
    if (!s) return 0;
    br_exec_set_sandbox_mask_file(s);
    free(s);
    return 1;
}

int32_t br_ffi_set_sandbox_cache_dir(const uint8_t *dir, size_t dlen) {
    char *s = dup_slice(dir, dlen);
    if (!s) return 0;
    br_exec_set_sandbox_cache_dir(s);
    free(s);
    return 1;
}

int32_t br_ffi_set_non_dumpable(void) {
    br_exec_set_non_dumpable();
    return 1;
}

uint64_t br_ffi_rsa_sha256_sign(const uint8_t *pem, size_t pem_len, const uint8_t *msg, size_t msg_len) {
    if (!pem || pem_len == 0 || !msg) return 0;
    uint8_t sig[1024];
    size_t sig_len = sizeof(sig);
    if (!br_rsa_sha256_sign_pem((const char *)pem, pem_len, msg, msg_len, sig, &sig_len) || sig_len == 0) {
        return 0;
    }
    static const char b64u[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    br_strbuf out;
    br_sb_init_cap(&out, (sig_len * 4) / 3 + 4);
    size_t i = 0;
    while (i + 3 <= sig_len) {
        uint32_t v = ((uint32_t)sig[i] << 16) | ((uint32_t)sig[i + 1] << 8) | (uint32_t)sig[i + 2];
        br_sb_append_char(&out, b64u[(v >> 18) & 63]);
        br_sb_append_char(&out, b64u[(v >> 12) & 63]);
        br_sb_append_char(&out, b64u[(v >> 6) & 63]);
        br_sb_append_char(&out, b64u[v & 63]);
        i += 3;
    }
    if (i + 1 == sig_len) {
        uint32_t v = (uint32_t)sig[i] << 16;
        br_sb_append_char(&out, b64u[(v >> 18) & 63]);
        br_sb_append_char(&out, b64u[(v >> 12) & 63]);
    } else if (i + 2 == sig_len) {
        uint32_t v = ((uint32_t)sig[i] << 16) | ((uint32_t)sig[i + 1] << 8);
        br_sb_append_char(&out, b64u[(v >> 18) & 63]);
        br_sb_append_char(&out, b64u[(v >> 12) & 63]);
        br_sb_append_char(&out, b64u[(v >> 6) & 63]);
    }
    return make_ffi_buf(&out);
}

uint64_t br_ffi_trace_host_env_sig(const uint8_t *env_json, size_t env_len) {
    char *s = br_trace_host_env_sig_json((const char *)env_json, env_len);
    uint64_t h = make_ffi_str(s ? s : "");
    free(s);
    return h;
}

uint64_t br_ffi_trace_lookup(const uint8_t *req_json, size_t req_len) {
    if (req_len > 0 && req_json && memchr(req_json, 0, req_len) != NULL) {
        return make_ffi_str("{\"hit\":false}");
    }
    char *s = br_trace_lookup_json((const char *)req_json, req_len);
    uint64_t h = make_ffi_str(s ? s : "{\"hit\":false}");
    free(s);
    return h;
}

int32_t br_ffi_trace_restore(const uint8_t *cache_dir, size_t clen, const uint8_t *key, size_t klen, const uint8_t *ws, size_t wlen) {
    char *cd = dup_slice(cache_dir, clen);
    char *k  = dup_slice(key, klen);
    char *w  = dup_slice(ws, wlen);
    bool ok = (cd && k && w) ? br_trace_restore_manifest(cd, k, w) : false;
    free(cd); free(k); free(w);
    return ok ? 1 : 0;
}

uint64_t br_ffi_trace_save(const uint8_t *req_json, size_t req_len) {
    if (req_len > 0 && req_json && memchr(req_json, 0, req_len) != NULL) {
        return make_ffi_str("{\"saved\":false}");
    }
    char *s = br_trace_save_json((const char *)req_json, req_len);
    uint64_t h = make_ffi_str(s ? s : "{\"saved\":false}");
    free(s);
    return h;
}

/* ============================================================================
 * Signal Handling, Process Owner Identity, Run Tag & Dead-Owner Reaping
 * ============================================================================ */

#ifdef _WIN32
static volatile LONG g_br_sig_num = 0;

static BOOL WINAPI br_win_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT ||
        ctrl_type == CTRL_CLOSE_EVENT || ctrl_type == CTRL_SHUTDOWN_EVENT) {
        InterlockedCompareExchange(&g_br_sig_num, (ctrl_type == CTRL_C_EVENT) ? 2L : 15L, 0L);
        return TRUE;
    }
    return FALSE;
}

void br_install_signal_handlers(void) {
    static LONG installed = 0;
    if (InterlockedCompareExchange(&installed, 1, 0) == 0) {
        (void)SetConsoleCtrlHandler(br_win_ctrl_handler, TRUE);
    }
}

bool br_signal_stopped(void) {
    return InterlockedCompareExchange(&g_br_sig_num, 0, 0) != 0;
}

int br_signal_num(void) {
    return (int)InterlockedCompareExchange(&g_br_sig_num, 0, 0);
}
#else
static volatile sig_atomic_t g_br_sig_num = 0;

static void br_handle_stop_sig(int sig) {
    if (g_br_sig_num == 0) g_br_sig_num = sig;
}

void br_install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = br_handle_stop_sig;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);
    (void)signal(SIGPIPE, SIG_IGN);
}

bool br_signal_stopped(void) {
    return g_br_sig_num != 0;
}

int br_signal_num(void) {
    return (int)g_br_sig_num;
}
#endif

static char g_br_owner_id[64] = {0};
static uint64_t g_br_self_start = 0;
static char g_br_run_tag[128] = {0};

#ifdef __linux__
/* Returns 1 on valid stat parse, 0 if PID does not exist (ENOENT/ESRCH), -1 on permission/parse error. */
static int br_read_proc_stat_linux(long pid, char *out_state, uint64_t *out_start) {
    char pbuf[64];
    if (pid <= 0) snprintf(pbuf, sizeof(pbuf), "/proc/self/stat");
    else snprintf(pbuf, sizeof(pbuf), "/proc/%ld/stat", pid);
    int fd = open(pbuf, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT || errno == ESRCH) return 0;
        return -1;
    }
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    int rerr = errno;
    close(fd);
    if (n <= 0) {
        if (rerr == ESRCH || rerr == ENOENT) return 0;
        return -1;
    }
    buf[n] = '\0';
    const char *rp = strrchr(buf, ')');
    if (!rp) return -1;
    const char *p = rp + 1;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) return -1;
    if (out_state) *out_state = *p;
    /* Field 3 is state (token 0 after ')'); field 22 is starttime (token 19 after ')'). */
    for (int idx = 0; idx < 19; idx++) {
        while (*p && *p != ' ' && *p != '\t') p++;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p) return -1;
    }
    if (!isdigit((unsigned char)*p)) return -1;
    char *end = NULL;
    errno = 0;
    unsigned long long st = strtoull(p, &end, 10);
    if (errno != 0 || end == p || (*end != ' ' && *end != '\t' && *end != '\n' && *end != '\r' && *end != '\0')) {
        return -1;
    }
    if (out_start) *out_start = (uint64_t)st;
    return 1;
}
#endif

static bool br_is_valid_run_tag(const char *s) {
    if (!s || !*s) return false;
    size_t len = strlen(s);
    if (len == 0 || len > 96) return false;
    unsigned char c0 = (unsigned char)s[0];
    if (!(isalnum(c0) || c0 == '_')) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) return false;
    }
    return true;
}

static void br_init_identity_impl(void) {
#ifdef _WIN32
    DWORD pid = GetCurrentProcessId();
    FILETIME ct, et, kt, ut;
    uint64_t start = 0;
    if (GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut)) {
        start = ((uint64_t)ct.dwHighDateTime << 32) | (uint64_t)ct.dwLowDateTime;
    }
    g_br_self_start = start;
    snprintf(g_br_owner_id, sizeof(g_br_owner_id), "%lu-%llu", (unsigned long)pid, (unsigned long long)start);
#elif defined(__linux__)
    long pid = (long)getpid();
    uint64_t start = 0;
    if (br_read_proc_stat_linux(0, NULL, &start) != 1) start = 0;
    g_br_self_start = start;
    snprintf(g_br_owner_id, sizeof(g_br_owner_id), "%ld-%llu", pid, (unsigned long long)start);
#elif defined(__APPLE__)
    pid_t pid = getpid();
    uint64_t start = 0;
    struct proc_bsdinfo bi;
    if (proc_pidinfo((int)pid, PROC_PIDTBSDINFO, 0, &bi, (int)sizeof(bi)) > 0) {
        start = (uint64_t)bi.pbi_start_tvsec * 1000000ULL + (uint64_t)bi.pbi_start_tvusec;
    }
    g_br_self_start = start;
    snprintf(g_br_owner_id, sizeof(g_br_owner_id), "%ld-%llu", (long)pid, (unsigned long long)start);
#else
    long pid = (long)getpid();
    g_br_self_start = 0;
    snprintf(g_br_owner_id, sizeof(g_br_owner_id), "%ld-0", pid);
#endif

    const char *env_tag = getenv("BLOODRUN_RUN_TAG");
    if (env_tag && br_is_valid_run_tag(env_tag)) {
        snprintf(g_br_run_tag, sizeof(g_br_run_tag), "%s", env_tag);
    } else {
        char rnd[17] = {0};
        br_random_hex(rnd, 8);
#ifdef _WIN32
        unsigned long pid_u = (unsigned long)GetCurrentProcessId();
#else
        unsigned long pid_u = (unsigned long)getpid();
#endif
        snprintf(g_br_run_tag, sizeof(g_br_run_tag), "br-%lu-%s", pid_u, rnd);
    }
}

#ifdef _WIN32
static INIT_ONCE g_br_id_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK br_init_id_win(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    br_init_identity_impl();
    return TRUE;
}
static void br_ensure_identity(void) {
    InitOnceExecuteOnce(&g_br_id_once, br_init_id_win, NULL, NULL);
}
#else
static pthread_once_t g_br_id_once = PTHREAD_ONCE_INIT;
static void br_ensure_identity(void) {
    pthread_once(&g_br_id_once, br_init_identity_impl);
}
#endif

const char *br_process_owner_id(void) {
    br_ensure_identity();
    return g_br_owner_id;
}

const char *br_process_run_tag(void) {
    br_ensure_identity();
    return g_br_run_tag;
}

static bool br_parse_owner_id(const char *owner, uint64_t *out_pid, uint64_t *out_start) {
    if (!owner || !isdigit((unsigned char)owner[0])) return false;
    char *dash = NULL;
    errno = 0;
    unsigned long long pid = strtoull(owner, &dash, 10);
    if (errno != 0 || pid == 0 || !dash || *dash != '-') return false;
    const char *sp = dash + 1;
    if (!isdigit((unsigned char)*sp)) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long st = strtoull(sp, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out_pid = (uint64_t)pid;
    *out_start = (uint64_t)st;
    return true;
}

/* Fail-safe liveness check: returns false ONLY when confirmed dead (PID missing, zombie, or starttime mismatch). */
bool br_owner_is_alive(const char *owner) {
    br_ensure_identity();
    uint64_t pid = 0, start = 0;
    if (!br_parse_owner_id(owner, &pid, &start)) return true;
#if defined(_WIN32) || defined(__linux__) || defined(__APPLE__)
    /* Never reap uninitialized/sentinel starttime=0 owners. */
    if (start == 0) return true;
#endif
#ifdef _WIN32
    if ((DWORD)pid == GetCurrentProcessId() && start == g_br_self_start) return true;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    if (!h) {
        return (GetLastError() == ERROR_INVALID_PARAMETER) ? false : true;
    }
    DWORD ec = 0;
    if (GetExitCodeProcess(h, &ec) && ec != STILL_ACTIVE) {
        CloseHandle(h);
        return false;
    }
    FILETIME ct, et, kt, ut;
    bool got_t = GetProcessTimes(h, &ct, &et, &kt, &ut) != 0;
    CloseHandle(h);
    if (!got_t) return true;
    uint64_t actual = ((uint64_t)ct.dwHighDateTime << 32) | (uint64_t)ct.dwLowDateTime;
    return actual == start;
#elif defined(__linux__)
    if ((pid_t)pid == getpid() && start == g_br_self_start) return true;
    char state = 0;
    uint64_t actual = 0;
    int r = br_read_proc_stat_linux((long)pid, &state, &actual);
    if (r == 0) return false;
    if (r < 0) return true;
    if (state == 'Z' || state == 'X') return false;
    return actual == start;
#elif defined(__APPLE__)
    if ((pid_t)pid == getpid() && start == g_br_self_start) return true;
    struct proc_bsdinfo bi;
    if (proc_pidinfo((int)pid, PROC_PIDTBSDINFO, 0, &bi, (int)sizeof(bi)) <= 0) {
        return (errno == ESRCH) ? false : true;
    }
    if (bi.pbi_status == SZOMB) return false;
    uint64_t actual = (uint64_t)bi.pbi_start_tvsec * 1000000ULL + (uint64_t)bi.pbi_start_tvusec;
    return actual == start;
#else
    if ((pid_t)pid == getpid()) return true;
    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) return false;
    return true;
#endif
}

static bool br_parse_meta_dead_owner(const char *dir_path) {
    char meta_path[4096];
    br_path_join(meta_path, sizeof(meta_path), dir_path, ".bloodrun-meta");
    size_t mlen = 0;
    char *txt = br_read_file_safe_regular(meta_path, 4096, &mlen);
    if (!txt || mlen == 0) { free(txt); return false; }
    bool managed = false;
    char owner[128] = {0};
    char *p = txt;
    while (*p) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        size_t ll = strlen(p);
        while (ll > 0 && (p[ll - 1] == '\r' || p[ll - 1] == ' ' || p[ll - 1] == '\t')) p[--ll] = '\0';
        if (strcmp(p, "bloodrun.managed=1") == 0) {
            managed = true;
        } else if (strncmp(p, "bloodrun.owner=", 15) == 0) {
            snprintf(owner, sizeof(owner), "%s", p + 15);
        }
        if (!nl) break;
        p = nl + 1;
    }
    free(txt);
    if (!managed || !owner[0]) return false;
    return !br_owner_is_alive(owner);
}

static int br_reap_dead_temp_dirs(void) {
    char tmp_root[4096];
    br_temp_dir(tmp_root, sizeof(tmp_root));
    if (!tmp_root[0]) return 0;
    int reaped = 0;
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\br-*", tmp_root);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        const char *nm = fd.cFileName;
        if (strncmp(nm, "br-step-rt-", 11) != 0 && strncmp(nm, "br-dfc-", 7) != 0) continue;
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
            (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
        char full[4096];
        br_path_join(full, sizeof(full), tmp_root, nm);
        if (br_parse_meta_dead_owner(full)) {
            if (br_rm_rf(full)) reaped++;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    uid_t my_uid = getuid();
    DIR *d = opendir(tmp_root);
    if (!d) return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        if (strncmp(nm, "br-step-rt-", 11) != 0 && strncmp(nm, "br-dfc-", 7) != 0) continue;
        char full[4096];
        br_path_join(full, sizeof(full), tmp_root, nm);
        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != my_uid) continue;
        if (br_parse_meta_dead_owner(full)) {
            if (br_rm_rf(full)) reaped++;
        }
    }
    closedir(d);
#endif
    return reaped;
}

static bool br_is_safe_docker_id(const char *s) {
    if (!s) return false;
    size_t n = strlen(s);
    if (n < 12 || n > 128) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isxdigit(c)) return false;
    }
    return true;
}

static bool br_parse_http_cl(const char *hdrs, size_t hdr_len, int *out_status, long long *out_cl) {
    *out_status = 0;
    *out_cl = -1;
    const char *sp = (const char *)memchr(hdrs, ' ', hdr_len);
    if (sp && (size_t)(sp - hdrs) + 4 <= hdr_len) {
        *out_status = atoi(sp + 1);
    }
    const char *p = hdrs;
    const char *end = hdrs + hdr_len;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\n', (size_t)(end - p));
        size_t ll = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (ll >= 15 && br_strncasecmp(p, "content-length:", 15) == 0) {
            const char *v = p + 15;
            while (v < p + ll && (*v == ' ' || *v == '\t')) v++;
            if (v < p + ll && isdigit((unsigned char)*v)) {
                *out_cl = strtoll(v, NULL, 10);
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
    return *out_status > 0;
}

#ifndef _WIN32
static bool br_find_docker_unix_sock(char *out, size_t cap) {
    const char *dh = getenv("DOCKER_HOST");
    if (dh && *dh) {
        if (strncmp(dh, "unix://", 7) == 0 && dh[7] != '\0') {
            snprintf(out, cap, "%s", dh + 7);
            return access(out, R_OK | W_OK) == 0;
        }
        return false;
    }
    if (access("/var/run/docker.sock", R_OK | W_OK) == 0) {
        snprintf(out, cap, "/var/run/docker.sock");
        return true;
    }
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (xdg && *xdg) {
        snprintf(out, cap, "%s/docker.sock", xdg);
        if (access(out, R_OK | W_OK) == 0) return true;
    }
    return false;
}

static bool br_docker_local_http(const char *sock_path, const char *method, const char *uri,
                                 int timeout_sec, int *out_status, br_strbuf *out_body) {
    if (out_status) *out_status = 0;
    if (out_body) br_sb_clear(out_body);
    if (!sock_path || !*sock_path) return false;
    if (timeout_sec < 1) timeout_sec = 2;

    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    if (strlen(sock_path) >= sizeof(sun.sun_path)) return false;
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", sock_path);

#ifdef SOCK_CLOEXEC
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
#else
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd >= 0) (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
    if (fd < 0) return false;

    struct timeval tv;
    tv.tv_sec = timeout_sec;
    tv.tv_usec = 0;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
    { int one = 1; (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)); }
#endif

    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return false;
    }

    char req[1024];
    int rlen = snprintf(req, sizeof(req), "%s %s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n", method, uri);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) { close(fd); return false; }
    size_t sent = 0;
    while (sent < (size_t)rlen) {
#ifdef MSG_NOSIGNAL
        ssize_t w = send(fd, req + sent, (size_t)rlen - sent, MSG_NOSIGNAL);
#else
        ssize_t w = send(fd, req + sent, (size_t)rlen - sent, 0);
#endif
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        sent += (size_t)w;
    }

    br_strbuf raw; br_sb_init(&raw);
    char buf[8192];
    size_t hdr_end_pos = 0;
    bool got_hdrs = false;
    int status = 0;
    long long cl = -1;
    const size_t max_resp = 4 * 1024 * 1024;
    while (raw.len < max_resp) {
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (!br_sb_append(&raw, buf, (size_t)n)) break;
        if (!got_hdrs && raw.data) {
            const char *sep = strstr(raw.data, "\r\n\r\n");
            if (sep) {
                got_hdrs = true;
                hdr_end_pos = (size_t)(sep - raw.data) + 4;
                (void)br_parse_http_cl(raw.data, (size_t)(sep - raw.data), &status, &cl);
                if (status == 204 || status == 304 || cl == 0) break;
            }
        }
        if (got_hdrs && cl >= 0 && raw.len >= hdr_end_pos + (size_t)cl) break;
    }
    close(fd);

    if (!got_hdrs || status <= 0) {
        br_sb_free(&raw);
        return false;
    }
    if (out_status) *out_status = status;
    if (out_body && raw.len > hdr_end_pos) {
        size_t blen = raw.len - hdr_end_pos;
        if (cl >= 0 && blen > (size_t)cl) blen = (size_t)cl;
        (void)br_sb_append(out_body, raw.data + hdr_end_pos, blen);
    }
    br_sb_free(&raw);
    return true;
}
#else
static bool br_find_docker_unix_sock(char *out, size_t cap) {
    const char *dh = getenv("DOCKER_HOST");
    if (dh && *dh) {
        if (strncmp(dh, "npipe://", 8) == 0 && dh[8] != '\0') {
            const char *p = dh + 8;
            while (*p == '/') p++;
            snprintf(out, cap, "\\\\.\\%s", p);
            for (char *q = out; *q; q++) if (*q == '/') *q = '\\';
            return WaitNamedPipeA(out, 0) != 0;
        }
        return false;
    }
    snprintf(out, cap, "\\\\.\\pipe\\docker_engine");
    return WaitNamedPipeA(out, 0) != 0;
}

static bool br_docker_local_http(const char *pipe_path, const char *method, const char *uri,
                                 int timeout_sec, int *out_status, br_strbuf *out_body) {
    (void)timeout_sec;
    if (out_status) *out_status = 0;
    if (out_body) br_sb_clear(out_body);
    if (!pipe_path || !*pipe_path) return false;
    HANDLE h = CreateFileA(pipe_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;

    char req[1024];
    int rlen = snprintf(req, sizeof(req), "%s %s HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n", method, uri);
    if (rlen <= 0 || (size_t)rlen >= sizeof(req)) { CloseHandle(h); return false; }
    DWORD written = 0;
    if (!WriteFile(h, req, (DWORD)rlen, &written, NULL) || (int)written != rlen) {
        CloseHandle(h);
        return false;
    }

    br_strbuf raw; br_sb_init(&raw);
    char buf[8192];
    size_t hdr_end_pos = 0;
    bool got_hdrs = false;
    int status = 0;
    long long cl = -1;
    const size_t max_resp = 4 * 1024 * 1024;
    while (raw.len < max_resp) {
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, NULL) || got == 0) break;
        if (!br_sb_append(&raw, buf, (size_t)got)) break;
        if (!got_hdrs && raw.data) {
            const char *sep = strstr(raw.data, "\r\n\r\n");
            if (sep) {
                got_hdrs = true;
                hdr_end_pos = (size_t)(sep - raw.data) + 4;
                (void)br_parse_http_cl(raw.data, (size_t)(sep - raw.data), &status, &cl);
                if (status == 204 || status == 304 || cl == 0) break;
            }
        }
        if (got_hdrs && cl >= 0 && raw.len >= hdr_end_pos + (size_t)cl) break;
    }
    CloseHandle(h);

    if (!got_hdrs || status <= 0) {
        br_sb_free(&raw);
        return false;
    }
    if (out_status) *out_status = status;
    if (out_body && raw.len > hdr_end_pos) {
        size_t blen = raw.len - hdr_end_pos;
        if (cl >= 0 && blen > (size_t)cl) blen = (size_t)cl;
        (void)br_sb_append(out_body, raw.data + hdr_end_pos, blen);
    }
    br_sb_free(&raw);
    return true;
}
#endif

static int br_reap_dead_docker_resources(void) {
    char sock_path[512] = {0};
    if (!br_find_docker_unix_sock(sock_path, sizeof(sock_path))) return 0;

    int reaped = 0;
    int status = 0;
    br_strbuf body; br_sb_init(&body);

    /* 1) Reap dead-owner managed containers first (force=1&v=1 removes anonymous volumes too!) */
    if (br_docker_local_http(
            sock_path, "GET",
            "/containers/json?all=1&filters=%7B%22label%22%3A%5B%22bloodrun.managed%3D1%22%5D%7D",
            10, &status, &body) && status == 200 && body.data && body.len > 0) {
        br_jval *arr = br_json_parse(body.data, body.len);
        if (arr && arr->type == BR_J_ARR) {
            for (size_t i = 0; i < arr->len; i++) {
                const br_jval *it = arr->items[i];
                if (!it || it->type != BR_J_OBJ) continue;
                const char *id = br_json_str(it, "Id", "");
                const br_jval *lbl = br_json_get(it, "Labels");
                const char *mng = br_json_str(lbl, "bloodrun.managed", "");
                const char *own = br_json_str(lbl, "bloodrun.owner", "");
                if (br_is_safe_docker_id(id) && strcmp(mng, "1") == 0 && own[0] && !br_owner_is_alive(own)) {
                    char del_uri[256];
                    snprintf(del_uri, sizeof(del_uri), "/containers/%s?force=1&v=1", id);
                    int dst = 0;
                    if (br_docker_local_http(sock_path, "DELETE", del_uri, 45, &dst, NULL) && (dst == 204 || dst == 200)) {
                        reaped++;
                    }
                }
            }
        }
        br_json_free(arr);
    }

    /* 2) Reap dead-owner managed networks AFTER containers are detached/removed */
    if (br_docker_local_http(
            sock_path, "GET",
            "/networks?filters=%7B%22label%22%3A%5B%22bloodrun.managed%3D1%22%5D%7D",
            10, &status, &body) && status == 200 && body.data && body.len > 0) {
        br_jval *arr = br_json_parse(body.data, body.len);
        if (arr && arr->type == BR_J_ARR) {
            for (size_t i = 0; i < arr->len; i++) {
                const br_jval *it = arr->items[i];
                if (!it || it->type != BR_J_OBJ) continue;
                const char *id = br_json_str(it, "Id", "");
                const br_jval *lbl = br_json_get(it, "Labels");
                const char *mng = br_json_str(lbl, "bloodrun.managed", "");
                const char *own = br_json_str(lbl, "bloodrun.owner", "");
                if (br_is_safe_docker_id(id) && strcmp(mng, "1") == 0 && own[0] && !br_owner_is_alive(own)) {
                    char del_uri[256];
                    snprintf(del_uri, sizeof(del_uri), "/networks/%s", id);
                    int dst = 0;
                    if (br_docker_local_http(sock_path, "DELETE", del_uri, 30, &dst, NULL) && (dst == 204 || dst == 200)) {
                        reaped++;
                    }
                }
            }
        }
        br_json_free(arr);
    }

    br_sb_free(&body);
    return reaped;
}

int br_reap_dead_managed_resources(void) {
    int n = 0;
    n += br_reap_dead_temp_dirs();
    n += br_reap_dead_docker_resources();
    return n;
}

int32_t br_ffi_install_signal_handlers(void) {
    br_install_signal_handlers();
    return 1;
}

int32_t br_ffi_signal_stopped(void) {
    return br_signal_stopped() ? 1 : 0;
}

int32_t br_ffi_signal_num(void) {
    return (int32_t)br_signal_num();
}

uint64_t br_ffi_process_owner_id(void) {
    return make_ffi_str(br_process_owner_id());
}

uint64_t br_ffi_run_tag(void) {
    return make_ffi_str(br_process_run_tag());
}

int32_t br_ffi_reap_dead_managed(void) {
    return (int32_t)br_reap_dead_managed_resources();
}
