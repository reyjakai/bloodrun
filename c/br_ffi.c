#include "br_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

/* ============================================================================
 * Thin Thread-Safe FFI Bridge for Pure-Blood 0.0.28 bloodrun (br_ffi.c)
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
    char *s = (char *)malloc(n + 1);
    if (!s) return NULL;
    if (n > 0 && p) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

static void parse_kv_obj(const br_jval *obj, br_kvmap *dst) {
    if (!obj || obj->type != BR_J_OBJ) return;
    for (size_t i = 0; i < obj->len; i++) {
        if (obj->items[i] && obj->items[i]->type == BR_J_STR) {
            br_kv_set(dst, obj->keys[i], obj->items[i]->sval);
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
    if (!j || j->type != BR_J_OBJ) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"ran\":false,\"exit_code\":1,\"err\":\"invalid exec request JSON\"}");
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
    br_exec_req req;
    memset(&req, 0, sizeof(req));
    req.command     = br_json_str(j, "command", "");
    req.shell       = (sh && *sh) ? sh : NULL;
    req.workdir     = br_json_str(j, "workdir", ".");
    req.env         = &env;
    req.extra_path  = &extra_path;
    req.masks       = &masks;
    const char *cf = br_json_str(j, "cancel_file", "");
    req.timeout_ms     = (int64_t)br_json_num(j, "timeout_ms", 0);
    req.sandbox        = br_json_bool(j, "sandbox", false);
    req.sandbox_strict = br_json_bool(j, "sandbox_strict", false);
    req.stream_live    = br_json_bool(j, "stream_live", false);
    req.log_prefix     = br_json_str(j, "log_prefix", "");
    req.cancel_file    = (cf && *cf) ? cf : NULL;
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
    if (!j || j->type != BR_J_OBJ) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"handled\":false,\"ok\":false,\"ms\":0,\"err\":\"invalid accel request\"}");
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
    req.timeout_ms  = (int64_t)br_json_num(j, "timeout_ms", 0);
    req.use_cache   = br_json_bool(j, "use_cache", false);
    req.shard_tests = (int)br_json_num(j, "shard_tests", 0);
    req.no_subshard = br_json_bool(j, "no_subshard", false);
    req.sandbox     = br_json_bool(j, "sandbox", false);
    req.stream_live = br_json_bool(j, "stream_live", false);
    req.log_prefix  = br_json_str(j, "log_prefix", "");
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
    if (!j || j->type != BR_J_OBJ) {
        br_json_free(j);
        br_sb_append_str(&out, "{\"ok\":false,\"status\":0,\"body\":\"\",\"err\":\"invalid http request\"}");
        return make_ffi_buf(&out);
    }
    const char *url  = br_json_str(j, "url", "");
    const char *meth = br_json_str(j, "method", "GET");
    const char *auth = br_json_str(j, "auth", "");
    const char *body = br_json_str(j, "body", "");
    int timeout_ms   = (int)br_json_num(j, "timeout_ms", 30000);

    br_http_resp resp;
    char err[512] = {0};
    bool ok = br_http_request(url, meth, (auth && *auth) ? auth : NULL,
                              (body && *body) ? body : NULL, body ? strlen(body) : 0,
                              timeout_ms, &resp, err, sizeof(err));

    br_sb_append_fmt(&out, "{\"ok\":%s,\"status\":%d,\"body\":", ok ? "true" : "false", resp.status);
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

int32_t br_ffi_copy_file_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen, int32_t try_hardlink) {
    char *s = dup_slice(src, slen), *d = dup_slice(dst, dlen);
    bool ok = (s && d) ? br_copy_file_fast(s, d, try_hardlink != 0) : false;
    free(s); free(d);
    return ok ? 1 : 0;
}

#ifndef _WIN32
static bool chmod_tree_ro_rec(const char *dir, int depth) {
    if (depth > 128) return false;
    DIR *d = opendir(dir);
    if (!d) return false;
    char *full = (char *)malloc(4096);
    if (!full) { closedir(d); return false; }
    bool ok = true;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strlen(dir) + 1 + strlen(de->d_name) + 1 > 4096) { ok = false; break; }
        br_path_join(full, 4096, dir, de->d_name);
        struct stat st;
        if (lstat(full, &st) != 0) { ok = false; break; }
        if (S_ISLNK(st.st_mode)) continue;
        if (S_ISDIR(st.st_mode)) {
            if (!chmod_tree_ro_rec(full, depth + 1)) { ok = false; break; }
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

int32_t br_ffi_chmod_tree_ro(const uint8_t *dir, size_t dlen) {
#ifdef _WIN32
    (void)dir; (void)dlen;
    return 1;
#else
    char *d = dup_slice(dir, dlen);
    bool ok = d ? chmod_tree_ro_rec(d, 0) : false;
    free(d);
    return ok ? 1 : 0;
#endif
}

int32_t br_ffi_rm_rf(const uint8_t *path, size_t plen) {
    char *p = dup_slice(path, plen);
    bool ok = p ? br_rm_rf(p) : false;
    free(p);
    return ok ? 1 : 0;
}

int32_t br_ffi_chmod(const uint8_t *path, size_t plen, uint32_t mode) {
#ifdef _WIN32
    (void)path; (void)plen; (void)mode;
    return 1;
#else
    char *p = dup_slice(path, plen);
    bool ok = p ? (chmod(p, (mode_t)(mode & 0777)) == 0) : false;
    free(p);
    return ok ? 1 : 0;
#endif
}

int32_t br_ffi_write_file_private(const uint8_t *path, size_t plen, const uint8_t *data, size_t dlen) {
    char *p = dup_slice(path, plen);
    bool ok = p ? br_write_file_private(p, data, dlen) : false;
    free(p);
    return ok ? 1 : 0;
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
    char *p = dup_slice(path, plen);
    char out[4096] = {0};
    if (p && *p) {
#ifdef _WIN32
        if (!_fullpath(out, p, sizeof(out))) snprintf(out, sizeof(out), "%s", p);
#else
        char *rp = realpath(p, NULL);
        if (rp) { snprintf(out, sizeof(out), "%s", rp); free(rp); }
        else snprintf(out, sizeof(out), "%s", p);
#endif
    } else {
        if (!br_get_cwd(out, sizeof(out))) snprintf(out, sizeof(out), ".");
    }
    free(p);
    return make_ffi_str(out);
}

uint64_t br_ffi_temp_dir(void) {
    char tmp[2048] = {0};
    br_temp_dir(tmp, sizeof(tmp));
    return make_ffi_str(tmp);
}

int32_t br_ffi_cpu_count(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (int32_t)si.dwNumberOfProcessors : 4;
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

int32_t br_ffi_flock_open(const uint8_t *path, size_t plen, int32_t timeout_ms) {
#ifndef _WIN32
    char *p = dup_slice(path, plen);
    if (!p) return -1;
    int fd = open(p, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    free(p);
    if (fd < 0) return -1;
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
    (void)path; (void)plen; (void)timeout_ms;
    return 0;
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
    pid_t pid = fork();
    if (pid < 0) { free(b); free(c); return -1; }
    if (pid == 0) {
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
        long maxfd = sysconf(_SC_OPEN_MAX);
        if (maxfd < 64 || maxfd > 4096) maxfd = 1024;
        for (int fd = 3; fd < (int)maxfd; fd++) close(fd);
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
    if (lock_fd >= 0) close(lock_fd);
#else
    (void)lock_fd;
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
