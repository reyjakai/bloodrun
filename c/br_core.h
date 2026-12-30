#ifndef BR_CORE_H
#define BR_CORE_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define BR_VERSION "0.6.0"

/* ---- Dynamic string buffer ---- */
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

/* ---- Key-Value Map (order-preserving, linear/small-N fast) ---- */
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

/* ---- Utilities (br_util.c) ---- */
double br_now_ms(void);
int64_t br_now_epoch_s(void);
char *br_strdup(const char *s);
char *br_strndup(const char *s, size_t n);
int br_strcasecmp(const char *a, const char *b);
int br_strncasecmp(const char *a, const char *b, size_t n);
char *br_read_file(const char *path, size_t *out_len);
bool br_write_file(const char *path, const void *data, size_t len);
bool br_write_file_private(const char *path, const void *data, size_t len);
bool br_file_exists(const char *path);
bool br_dir_exists(const char *path);
bool br_mkdir_p(const char *path);
bool br_mkdir_private(const char *path);
bool br_is_safe_artifact_name(const char *name);
bool br_resolve_confined_path(const char *base_dir, const char *rel_path, char *out, size_t cap);
bool br_rm_rf(const char *path);
bool br_copy_file_fast(const char *src, const char *dst, bool try_hardlink);
bool br_copy_tree_fast(const char *src, const char *dst, bool try_hardlink, bool skip_git_and_cache);
bool br_copy_tree_workspace(const char *src, const char *dst);
void br_path_join(char *out, size_t cap, const char *a, const char *b);
bool br_get_cwd(char *out, size_t cap);
void br_default_cache_dir(char *out, size_t cap);
void br_temp_dir(char *out, size_t cap);
void br_random_hex(char *out, size_t nbytes);
void br_uuid_v4(char out[37]);

/* ---- SHA-256 & Base64url (br_util.c) ---- */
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
void br_hex_encode(const uint8_t *in, size_t len, char *out);
size_t br_base64url_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);
size_t br_base64_encode(const uint8_t *in, size_t len, char *out, size_t out_cap);

/* ---- Minimal JSON helpers (br_util.c) ---- */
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

/* ---- YAML AST (br_yaml.c) ---- */
typedef enum {
    BR_Y_NULL = 0,
    BR_Y_SCALAR,
    BR_Y_SEQ,
    BR_Y_MAP
} br_ytype;

typedef struct br_ynode br_ynode;
struct br_ynode {
    br_ytype  type;
    int       line;
    bool      quoted;
    char     *scalar;
    char    **keys;
    br_ynode **vals;
    size_t    len;
    size_t    cap;
};

br_ynode *br_yaml_parse(const char *text, size_t len, char *err, size_t err_cap);
void br_yaml_free(br_ynode *n);
const br_ynode *br_yaml_get(const br_ynode *map, const char *key);
const char *br_yaml_str(const br_ynode *map, const char *key, const char *def);
void br_yaml_to_json(const br_ynode *n, br_strbuf *sb);

/* ---- Expression Engine (br_expr.c) ---- */
typedef struct {
    br_kvmap github;
    br_kvmap env;
    br_kvmap vars;
    br_kvmap secrets;
    br_kvmap runner;
    br_kvmap inputs;
    br_kvmap matrix;
    br_kvmap strategy;
    br_kvmap job;
    /* steps.<id>.outputs.<k> -> "id.outputs.k" or "id.outcome" / "id.conclusion" */
    br_kvmap steps;
    /* needs.<id>.outputs.<k> or needs.<id>.result */
    br_kvmap needs;
    char    *workspace;
    bool     job_failed;
    bool     job_cancelled;
    bool     has_status_fn; /* set during eval if always()/failure()/success()/cancelled() seen */
} br_expr_ctx;

void br_expr_ctx_init(br_expr_ctx *ctx);
void br_expr_ctx_free(br_expr_ctx *ctx);
/* Evaluate raw expression (without ${{ }}) -> returns truthiness & string value */
bool br_expr_eval(const char *expr, const br_expr_ctx *ctx, br_strbuf *out_str, bool *out_truthy, bool *out_has_status, char *err, size_t err_cap);
/* Interpolate all ${{ ... }} inside a template string */
bool br_expr_interpolate(const char *tmpl, const br_expr_ctx *ctx, br_strbuf *out, char *err, size_t err_cap);
/* Evaluate a step/job `if:` condition (implicitly wrapped in ${{ }} if needed; default success()) */
bool br_expr_eval_if(const char *cond, const br_expr_ctx *ctx, bool *out_should_run, char *err, size_t err_cap);

/* ---- Workflow Model (br_engine.c) ---- */
typedef struct {
    char    *id;
    char    *name;
    char    *uses;
    char    *run;
    char    *shell;
    char    *working_dir;
    char    *if_cond;
    br_kvmap with;
    br_kvmap env;
    bool     continue_on_error;
    int      timeout_minutes;
    int      line;
} br_step;

typedef struct {
    char       *id;           /* original job id */
    char       *instance_id;  /* unique id incl. matrix suffix */
    char       *name;
    char       *runs_on;
    char       *if_cond;
    char       *defaults_shell;
    char       *defaults_workdir;
    br_strlist  needs;
    br_kvmap    env;
    br_kvmap    outputs_expr;
    br_kvmap    matrix_vals;
    br_step    *steps;
    size_t      step_count;
    int         timeout_minutes;
    bool        continue_on_error;
    bool        fail_fast;
    int         max_parallel;
    int         line;
} br_job;

typedef struct {
    char       *path;
    char       *name;
    br_strlist  events;
    br_kvmap    env;
    char       *defaults_shell;
    char       *defaults_workdir;
    br_job     *jobs;
    size_t      job_count;
} br_workflow;

bool br_workflow_load(const char *path, br_workflow *wf, char *err, size_t err_cap);
void br_workflow_free(br_workflow *wf);

/* ---- Native Process Executor & Workflow Commands (br_exec.c) ---- */
typedef struct {
    const char *command;
    const char *shell;       /* bash | sh | pwsh | powershell | cmd | python | NULL (default) */
    const char *workdir;
    const br_kvmap *env;
    const br_strlist *extra_path;
    const br_strlist *masks; /* secret values to redact in logs */
    int64_t timeout_ms;      /* <= 0 means no timeout */
    bool sandbox;            /* Linux namespaces / Windows Job Object isolation */
    bool stream_live;        /* stream output live to stdout */
    const char *log_prefix;  /* e.g. "[job/step] " */
    /* Output callbacks/files */
    br_kvmap   *out_env;     /* mutations from GITHUB_ENV */
    br_strlist *out_path;    /* mutations from GITHUB_PATH */
    br_kvmap   *out_outputs; /* mutations from GITHUB_OUTPUT & ::set-output:: */
    br_kvmap   *out_state;   /* mutations from GITHUB_STATE */
    br_strbuf  *out_summary; /* appended from GITHUB_STEP_SUMMARY */
    br_strlist *out_masks;   /* new masks from ::add-mask:: */
    br_strbuf  *out_log;     /* captured masked stdout+stderr */
} br_exec_req;

typedef struct {
    int    exit_code;
    bool   timed_out;
    double elapsed_ms;
    int    annotations_err;
    int    annotations_warn;
} br_exec_res;

bool br_exec_run(const br_exec_req *req, br_exec_res *res, char *err, size_t err_cap);
void br_mask_string(const char *in, size_t in_len, const br_strlist *masks, br_strbuf *out);

/* ---- Native Built-in Actions (br_actions.c) ---- */
typedef struct {
    const char *uses;
    const br_kvmap *with;
    const br_kvmap *env;
    const char *repo_root;
    const char *workspace;
    const char *cache_dir;
    const char *artifact_dir;
    bool        allow_native;
    br_kvmap   *out_env;
    br_strlist *out_path;
    br_kvmap   *out_outputs;
    br_strbuf  *out_log;
} br_action_req;

/* Returns 1 if handled natively (check *out_ok), 0 if unknown action (caller falls back) */
int br_action_try_native(const br_action_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);

/* ---- External & Local Action Runtime (composite / node / docker) & Lockfile Cache (br_action_rt.c) ---- */
typedef struct {
    const char *uses;
    const br_kvmap *with;
    const br_kvmap *env;
    const br_expr_ctx *parent_ctx;
    const br_strlist *extra_path;
    const br_strlist *masks;
    const char *repo_root;
    const char *workspace;
    const char *cache_dir;
    const char *artifact_dir;
    int64_t     timeout_ms;
    int         depth;
    bool        sandbox;
    bool        stream_live;
    const char *log_prefix;
    br_kvmap   *out_env;
    br_strlist *out_path;
    br_kvmap   *out_outputs;
    br_kvmap   *out_state;
    br_strbuf  *out_summary;
    br_strlist *out_masks;
    br_strbuf  *out_log;
} br_ext_action_req;

/* Returns 1 if executed (check *out_ok), 0 if unrecognized/unfetchable */
int br_action_run_external(const br_ext_action_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);

/* Instant lockfile-keyed `npm ci --ignore-scripts` cache (singleflight + read-only hardlinks) */
bool br_npm_ci_compute_key(const char *cmd, const char *workdir, const br_kvmap *env,
                           const br_strlist *extra_path, char out_pkg_rel[4096], char out_key[65]);
bool br_npm_ci_has_slot(const char *cache_dir, const char key[65]);
bool br_npm_ci_begin(const char *cache_dir, const char key[65]);
void br_npm_ci_end(const char key[65]);
bool br_npm_ci_restore_slot(const char *cache_dir, const char key[65], const char *dst_pkg_dir, double *out_ms);
void br_npm_ci_save(const char *cmd, const char *workdir, const char *cache_dir, const char key[65]);

/* ---- Content-Addressed Step & Artifact Cache (br_cache.c) ---- */
typedef struct {
    char    *rel_path;
    char     sha256[65];
    uint32_t mode;
} br_artifact_rec;

typedef struct {
    br_artifact_rec *items;
    size_t           len;
    size_t           cap;
} br_artifact_list;

void br_art_init(br_artifact_list *al);
void br_art_free(br_artifact_list *al);
bool br_art_push(br_artifact_list *al, const char *rel_path, const char sha256[65], uint32_t mode);

typedef struct {
    bool             hit;
    char             key[65];
    int              exit_code;
    br_kvmap         env_delta;
    br_strlist       path_delta;
    br_kvmap         outputs;
    br_artifact_list artifacts;
    br_strbuf        log;
} br_cache_entry;

void br_cache_entry_init(br_cache_entry *e);
void br_cache_entry_free(br_cache_entry *e);
void br_cache_compute_key(const char *job_id, const char *step_name, const char *run_or_uses,
                          const char *shell, const char *workdir, const br_kvmap *env,
                          const br_strlist *extra_path, bool exclude_default_github_sha,
                          const char *repo_tree_hash, char out_key[65]);
bool br_cache_lookup(const char *cache_dir, const char key[65], br_cache_entry *out);
bool br_cache_store(const char *cache_dir, const char key[65], int exit_code,
                    const br_kvmap *env_delta, const br_strlist *path_delta,
                    const br_kvmap *outputs, const br_artifact_list *artifacts,
                    const br_strbuf *log);
bool br_cache_store_blob(const char *cache_dir, const char *src_path, char out_sha[65]);
bool br_cache_restore_blob(const char *cache_dir, const char sha[65], const char *dst_path, uint32_t mode);
bool br_cache_stats(const char *cache_dir, size_t *out_entries, uint64_t *out_bytes);
bool br_cache_clear(const char *cache_dir);

/* ---- Tier 4: Incremental TypeScript & Per-File Node Test Accelerator (br_test_accel.c) ---- */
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
    bool        sandbox;
    bool        stream_live;
    const char *log_prefix;
    br_kvmap   *out_env;
    br_strlist *out_path;
    br_kvmap   *out_outputs;
    br_kvmap   *out_state;
    br_strbuf  *out_summary;
    br_strlist *out_masks;
    br_strbuf  *out_log;
} br_accel_req;

/* Returns 1 if handled (check *out_ok), 0 to fall back to standard step execution */
bool br_accel_is_tsc_cmd(const char *cmd, const char *workdir);
int br_accel_tsc_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);
int br_accel_node_test_try_run(const br_accel_req *req, bool *out_ok, double *out_ms, char *err, size_t err_cap);

/* ---- Workflow Execution Options & Entry Points (br_engine.c) ---- */
typedef struct {
    const char *workflow_path; /* file or dir; NULL -> .github/workflows */
    const char *repo_root;     /* NULL -> cwd */
    const char *event;         /* default "push" */
    const char *job_filter;    /* NULL -> all jobs */
    const char *cache_dir;     /* NULL -> default */
    int         workers;       /* <= 0 -> auto CPU count */
    int         shard_tests;   /* > 1: parallel shards; -1: auto CPU count */
    bool        no_subshard;   /* disable sub-file test-case sharding */
    bool        use_cache;
    bool        smart_cache;   /* default true: subtree-scoped cache + build artifact capture */
    bool        sandbox;
    bool        dry_run;
    bool        json_out;
    bool        quiet;
    bool        native_actions; /* default true */
    bool        allow_unsupported; /* default false: fail closed on unknown uses: */
    bool        isolate_jobs;   /* per-job hardlink/copy workspaces when parallel */
    br_kvmap    secrets;
    br_kvmap    vars;
    br_kvmap    inputs;
} br_run_opts;

/* ---- FFI Exports for Blood (`br_*`) ---- */
int32_t br_write_stdout(const uint8_t *buf, size_t len);
int32_t br_write_stderr(const uint8_t *buf, size_t len);
int32_t br_cli_run(const uint8_t *args_json, size_t args_len);
int32_t br_cli_list(const uint8_t *args_json, size_t args_len);
int32_t br_cli_validate(const uint8_t *args_json, size_t args_len);
int32_t br_cli_graph(const uint8_t *args_json, size_t args_len);
int32_t br_cli_cache(const uint8_t *args_json, size_t args_len);
int32_t br_cli_agent(const uint8_t *args_json, size_t args_len);
int32_t br_cli_bench(const uint8_t *args_json, size_t args_len);

#ifdef __cplusplus
}
#endif

#endif /* BR_CORE_H */
