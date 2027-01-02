#ifndef BR_CORE_H
#define BR_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BR_VERSION "0.12.0"

/* ---- Dynamic string buffer (used by minimal C OS/accel/HTTP shims) ---- */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} br_strbuf;

void br_sb_init(br_strbuf *sb);
void br_sb_init_cap(br_strbuf *sb, size_t cap);
void br_sb_free(br_strbuf *sb);
void br_sb_clear(br_strbuf *sb);
bool br_sb_reserve(br_strbuf *sb, size_t add);
bool br_sb_append(br_strbuf *sb, const char *s, size_t n);
bool br_sb_append_str(br_strbuf *sb, const char *s);
bool br_sb_append_char(br_strbuf *sb, char c);
bool br_sb_append_fmt(br_strbuf *sb, const char *fmt, ...);
bool br_sb_append_json_str(br_strbuf *sb, const char *s, size_t n);
char *br_sb_take(br_strbuf *sb);

/* ---- Key-Value Map ---- */
typedef struct {
    char *key;
    char *val;
} br_kv;

typedef struct {
    br_kv *items;
    size_t len;
    size_t cap;
} br_kvmap;

void br_kv_init(br_kvmap *m);
void br_kv_free(br_kvmap *m);
void br_kv_clear(br_kvmap *m);
bool br_kv_set(br_kvmap *m, const char *key, const char *val);
bool br_kv_set_ci(br_kvmap *m, const char *key, const char *val);
const char *br_kv_get(const br_kvmap *m, const char *key);
const char *br_kv_get_ci(const br_kvmap *m, const char *key);
bool br_kv_copy(br_kvmap *dst, const br_kvmap *src);

/* ---- String list ---- */
typedef struct {
    char **items;
    size_t len;
    size_t cap;
} br_strlist;

void br_sl_init(br_strlist *sl);
void br_sl_free(br_strlist *sl);
bool br_sl_push(br_strlist *sl, const char *s);
bool br_sl_push_n(br_strlist *sl, const char *s, size_t n);
bool br_sl_contains(const br_strlist *sl, const char *s);

/* ---- OS Filesystem & Util Primitives (br_util.c) ---- */
double br_now_ms(void);
int64_t br_now_epoch_s(void);
char *br_strdup(const char *s);
char *br_strndup(const char *s, size_t n);
int br_strcasecmp(const char *a, const char *b);
int br_strncasecmp(const char *a, const char *b, size_t n);
char *br_read_file(const char *path, size_t *out_len);
char *br_read_file_safe_regular(const char *path, size_t max_bytes, size_t *out_len);
bool br_write_file(const char *path, const void *data, size_t len);
bool br_write_file_private(const char *path, const void *data, size_t len);
bool br_file_exists(const char *path);
bool br_dir_exists(const char *path);
char *br_strip_trailing_seps(const char *path);
bool br_mkdir_p(const char *path);
bool br_mkdir_private(const char *path);
bool br_is_safe_artifact_name(const char *name);
bool br_resolve_confined_path(const char *base_dir, const char *rel_path, char *out, size_t cap);
bool br_rm_rf(const char *path);
bool br_copy_file_fast(const char *src, const char *dst, bool try_hardlink);
bool br_copy_tree_fast(const char *src, const char *dst, bool try_hardlink, bool skip_git_and_cache);
bool br_copy_tree_workspace(const char *src, const char *dst);
bool br_ws_list_nm_dirs(const char *ws_root, char **out_list);
bool br_ws_nm_save(const char *ws_root, const char *pre_nm_list, const char *stage_dir);
bool br_ws_nm_restore(const char *slot_dir, const char *dst_ws_root);
bool br_ws_non_nm_hash(const char *ws_root, const char *pre_nm_list, bool skip_non_pre_nm, char out_hex[65]);
bool br_touch_mtime_ns(const char *path, int64_t mtime_ns);
bool br_move_dir_fast(const char *src, const char *dst);
void br_path_join(char *out, size_t cap, const char *a, const char *b);
bool br_get_cwd(char *out, size_t cap);
void br_default_cache_dir(char *out, size_t cap);
void br_temp_dir(char *out, size_t cap);
void br_random_hex(char *out, size_t nbytes);
void br_uuid_v4(char out[37]);

/* ---- SHA-256 (used by br_test_accel.c & br_ffi.c) ---- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} br_sha256_ctx;

void br_sha256_init(br_sha256_ctx *ctx);
void br_sha256_update(br_sha256_ctx *ctx, const void *data, size_t len);
void br_sha256_final(br_sha256_ctx *ctx, uint8_t hash[32]);
void br_sha256_hex(const void *data, size_t len, char out[65]);
bool br_sha256_file(const char *path, char out[65]);
int64_t br_sha256_file_raw_bounded(const char *path, uint64_t max_bytes, uint8_t out[32]);
void br_hex_encode(const uint8_t *in, size_t len, char *out);
size_t br_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);

/* ---- Minimal JSON helpers (used by br_ffi.c & br_test_accel.c) ---- */
typedef enum {
    BR_J_NULL = 0,
    BR_J_BOOL,
    BR_J_NUM,
    BR_J_STR,
    BR_J_ARR,
    BR_J_OBJ
} br_jtype;

typedef struct br_jval br_jval;
struct br_jval {
    br_jtype type;
    bool     bval;
    double   nval;
    char    *sval;
    size_t   slen;
    char   **keys;
    size_t  *klens;
    br_jval **items;
    size_t   len;
    size_t   cap;
};

br_jval *br_json_parse(const char *text, size_t len);
void br_json_free(br_jval *v);
const br_jval *br_json_get(const br_jval *obj, const char *key);
const char *br_json_str(const br_jval *obj, const char *key, const char *def);
double br_json_num(const br_jval *obj, const char *key, double def);
bool br_json_bool(const br_jval *obj, const char *key, bool def);
void br_json_serialize(const br_jval *v, br_strbuf *sb);

/* ---- Native Process Executor & Workflow Commands (br_exec.c) ---- */
typedef struct {
    const char *command;
    const char *shell;
    const char *workdir;
    const char *workspace;
    const br_kvmap *env;
    const br_strlist *extra_path;
    const br_strlist *masks;
    int64_t timeout_ms;
    bool sandbox;
    bool sandbox_strict;
    bool stream_live;
    bool ignore_sig_stop;
    const char *log_prefix;
    const char *cancel_file;
    const char *extra_rw_dir;
    const char *event_path;
    const char *trace_dep_file;
    br_kvmap   *out_env;
    br_strlist *out_path;
    br_kvmap   *out_outputs;
    br_kvmap   *out_state;
    br_strbuf  *out_summary;
    br_strlist *out_masks;
    br_strbuf  *out_log;
} br_exec_req;

typedef struct {
    int    exit_code;
    bool   timed_out;
    double elapsed_ms;
    int    annotations_err;
    int    annotations_warn;
} br_exec_res;

bool br_exec_run(const br_exec_req *req, br_exec_res *res, char *err, size_t err_cap);
void br_exec_set_sandbox_mask_dir(const char *dir);
void br_exec_set_sandbox_mask_file(const char *path);
void br_exec_set_sandbox_cache_dir(const char *dir);
void br_exec_set_non_dumpable(void);
void br_mask_string(const char *in, size_t in_len, const br_strlist *masks, br_strbuf *out);

/* ---- Process Owner, Run Tag, Signal Handling & Dead-Owner Reaping (br_ffi.c) ---- */
void br_install_signal_handlers(void);
bool br_signal_stopped(void);
int  br_signal_num(void);
const char *br_process_owner_id(void);
const char *br_process_run_tag(void);
bool br_owner_is_alive(const char *owner);
int  br_reap_dead_managed_resources(void);

/* ---- Tier 4/5: Incremental TypeScript & Per-File/Sub-File Node Test Accelerator (br_test_accel.c) ---- */
typedef struct {
    const char *job_id;
    const char *cmd;
    const char *shell;
    const char *workspace;
    const char *workdir;
    const char *logical_wd;
    const char *cache_dir;
    const br_kvmap *env;
    const br_strlist *extra_path;
    const br_strlist *masks;
    int64_t     timeout_ms;
    bool        use_cache;
    int         shard_tests;
    bool        no_subshard;
    bool        prefer_kernel_trace;
    bool        sandbox;
    bool        sandbox_strict;
    bool        stream_live;
    const char *log_prefix;
    const char *cancel_file;
    const char *event_path;
    br_kvmap   *out_env;
    br_strlist *out_path;
    br_kvmap   *out_outputs;
    br_kvmap   *out_state;
    br_strbuf  *out_summary;
    br_strlist *out_masks;
    br_strbuf  *out_log;
} br_accel_req;

bool br_is_allowed_host_env(const char *k, const char *v);
#ifdef __linux__
#include <sys/types.h>
void br_trace_middleman_exec(
    pid_t parent_pid,
    const char *trace_dep_file,
    const char *ws_canon,
    const char *step_dir_canon,
    const char *runner_temp_canon,
    const char *event_path_canon,
    const char *workdir,
    char *const envp[],
    const char *exec_prog,
    char *const exec_argv[]
);
#endif
void br_trace_host_env_sha256(const br_kvmap *overlay, char out[65]);
char *br_trace_host_env_sig_json(const char *env_json, size_t env_len);
char *br_trace_lookup_json(const char *req_json, size_t req_len);
bool  br_trace_restore_manifest(const char *cache_dir, const char *key, const char *restore_ws);
char *br_trace_save_json(const char *req_json, size_t req_len);
bool br_accel_is_tsc_cmd(const char *cmd, const char *workdir);
int br_accel_tsc_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);
int br_accel_node_test_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);

/* ---- Minimal Native OS HTTP/HTTPS Transport (br_http.c) ---- */
typedef struct {
    int       status;
    int       retry_after_s;
    br_strbuf body;
} br_http_resp;

bool br_http_request(const char *url, const char *method,
                     const char *auth_header, const char *body, size_t body_len,
                     int timeout_ms, br_http_resp *resp, char *err, size_t err_cap);

bool br_rsa_sha256_sign_pem(const char *pem, size_t pem_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t *sig_out, size_t *sig_len_inout);

/* ---- Thin FFI Exports for Blood (`br_ffi_*` in br_ffi.c) ---- */
uint64_t br_ffi_res_len(uint64_t h);
int32_t  br_ffi_res_copy_free(uint64_t h, uint8_t *out, size_t out_len);
uint64_t br_ffi_exec_run(const uint8_t *req_json, size_t req_len);
int32_t  br_ffi_accel_is_tsc(const uint8_t *cmd, size_t cmd_len, const uint8_t *wd, size_t wd_len);
uint64_t br_ffi_accel_tsc(const uint8_t *req_json, size_t req_len);
uint64_t br_ffi_accel_node_test(const uint8_t *req_json, size_t req_len);
uint64_t br_ffi_http_req(const uint8_t *req_json, size_t req_len);
uint64_t br_ffi_rsa_sha256_sign(const uint8_t *pem, size_t pem_len, const uint8_t *msg, size_t msg_len);
int32_t  br_ffi_copy_tree_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen, int32_t try_hardlink, int32_t skip_git);
int32_t  br_ffi_copy_tree_workspace(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen);
uint64_t br_ffi_ws_list_nm_dirs(const uint8_t *ws, size_t wlen);
int32_t  br_ffi_ws_nm_save(const uint8_t *ws, size_t wlen, const uint8_t *pre_nm, size_t plen, const uint8_t *stage, size_t slen);
int32_t  br_ffi_ws_nm_restore(const uint8_t *slot, size_t slen, const uint8_t *ws, size_t wlen);
uint64_t br_ffi_ws_non_nm_hash(const uint8_t *ws, size_t wlen, const uint8_t *pre_nm, size_t plen, int32_t skip_non_pre);
int32_t  br_ffi_touch_mtime_ns(const uint8_t *path, size_t plen, int64_t mtime_ns);
int32_t  br_ffi_move_dir_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen);
int32_t  br_ffi_copy_file_fast(const uint8_t *src, size_t slen, const uint8_t *dst, size_t dlen, int32_t try_hardlink);
int32_t  br_ffi_chmod_tree_ro(const uint8_t *dir, size_t dlen);
int32_t  br_ffi_rm_rf(const uint8_t *path, size_t plen);
int32_t  br_ffi_chmod(const uint8_t *path, size_t plen, uint32_t mode);
int32_t  br_ffi_write_file_private(const uint8_t *path, size_t plen, const uint8_t *data, size_t dlen);
uint64_t br_ffi_read_file_safe_regular(const uint8_t *path, size_t plen, uint64_t max_bytes);
uint64_t br_ffi_resolve_confined(const uint8_t *base, size_t blen, const uint8_t *rel, size_t rlen);
uint64_t br_ffi_realpath(const uint8_t *path, size_t plen);
uint64_t br_ffi_temp_dir(void);
int32_t  br_ffi_cpu_count(void);
uint64_t br_ffi_acquire_ws_slot(const uint8_t *repo, size_t rlen, const uint8_t *job_id, size_t jlen);
int32_t  br_ffi_release_ws_slot(int32_t lock_fd);
int32_t  br_ffi_flock_open(const uint8_t *path, size_t plen, int32_t timeout_ms);
int32_t  br_ffi_path_owned_no_symlink(const uint8_t *path, size_t plen, int32_t want_dir, int32_t chmod_0700);
uint64_t br_ffi_uuid_v4(void);
uint64_t br_ffi_random_hex(int32_t nbytes);
int32_t  br_ffi_sleep_ms(int32_t ms);
int32_t  br_ffi_set_sandbox_mask_dir(const uint8_t *dir, size_t dlen);
int32_t  br_ffi_set_sandbox_mask_file(const uint8_t *path, size_t plen);
int32_t  br_ffi_set_sandbox_cache_dir(const uint8_t *dir, size_t dlen);
int32_t  br_ffi_set_non_dumpable(void);
uint64_t br_ffi_host_arch(void);
uint64_t br_ffi_trace_host_env_sig(const uint8_t *env_json, size_t env_len);
uint64_t br_ffi_trace_lookup(const uint8_t *req_json, size_t req_len);
int32_t  br_ffi_trace_restore(const uint8_t *cache_dir, size_t clen, const uint8_t *key, size_t klen, const uint8_t *ws, size_t wlen);
uint64_t br_ffi_trace_save(const uint8_t *req_json, size_t req_len);
int32_t  br_ffi_install_signal_handlers(void);
int32_t  br_ffi_signal_stopped(void);
int32_t  br_ffi_signal_num(void);
uint64_t br_ffi_process_owner_id(void);
uint64_t br_ffi_run_tag(void);
int32_t  br_ffi_reap_dead_managed(void);

#ifdef __cplusplus
}
#endif

#endif /* BR_CORE_H */
