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
 * Parallel DAG Workflow Scheduler, Matrix Expander & CLI Dispatcher
 * (br_engine.c)
 * ============================================================================ */

static int detect_cpus(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (int)si.dwNumberOfProcessors : 4;
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (int)n : 4;
#endif
}

static void step_free(br_step *s) {
    free(s->id);
    free(s->name);
    free(s->uses);
    free(s->run);
    free(s->shell);
    free(s->working_dir);
    free(s->if_cond);
    br_kv_free(&s->with);
    br_kv_free(&s->env);
}

static void job_free(br_job *j) {
    free(j->id);
    free(j->instance_id);
    free(j->name);
    free(j->runs_on);
    free(j->if_cond);
    free(j->defaults_shell);
    free(j->defaults_workdir);
    br_sl_free(&j->needs);
    br_kv_free(&j->env);
    br_kv_free(&j->outputs_expr);
    br_kv_free(&j->matrix_vals);
    for (size_t i = 0; i < j->step_count; i++) step_free(&j->steps[i]);
    free(j->steps);
}

void br_workflow_free(br_workflow *wf) {
    if (!wf) return;
    free(wf->path);
    free(wf->name);
    br_sl_free(&wf->events);
    br_kv_free(&wf->env);
    free(wf->defaults_shell);
    free(wf->defaults_workdir);
    for (size_t i = 0; i < wf->job_count; i++) job_free(&wf->jobs[i]);
    free(wf->jobs);
    memset(wf, 0, sizeof(*wf));
}

static void copy_map_to_kv(const br_ynode *map, br_kvmap *dst) {
    if (!map || map->type != BR_Y_MAP) return;
    for (size_t i = 0; i < map->len; i++) {
        const br_ynode *v = map->vals[i];
        if (!v || v->type == BR_Y_NULL) continue;
        if (v->type == BR_Y_SCALAR) {
            br_kv_set(dst, map->keys[i], v->scalar ? v->scalar : "");
        } else {
            br_strbuf sb; br_sb_init(&sb);
            br_yaml_to_json(v, &sb);
            br_kv_set(dst, map->keys[i], sb.data ? sb.data : "");
            br_sb_free(&sb);
        }
    }
}

static bool yaml_bool(const br_ynode *map, const char *key, bool def) {
    const char *s = br_yaml_str(map, key, NULL);
    if (!s) return def;
    if (br_strcasecmp(s, "true") == 0) return true;
    if (br_strcasecmp(s, "false") == 0) return false;
    return def;
}

static int yaml_int(const br_ynode *map, const char *key, int def) {
    const char *s = br_yaml_str(map, key, NULL);
    if (!s || !*s) return def;
    return atoi(s);
}

static char *ynode_scalar_str(const br_ynode *n) {
    if (!n || n->type == BR_Y_NULL) return br_strdup("");
    if (n->type == BR_Y_SCALAR) return br_strdup(n->scalar ? n->scalar : "");
    br_strbuf sb; br_sb_init(&sb);
    br_yaml_to_json(n, &sb);
    return br_sb_take(&sb);
}

/* Expand strategy.matrix into a list of br_kvmap combinations */
typedef struct {
    br_kvmap *combos;
    size_t    len;
    size_t    cap;
} matrix_list;

static void ml_init(matrix_list *ml) { ml->combos = NULL; ml->len = 0; ml->cap = 0; }
static void ml_free(matrix_list *ml) {
    for (size_t i = 0; i < ml->len; i++) br_kv_free(&ml->combos[i]);
    free(ml->combos);
    ml->combos = NULL; ml->len = 0; ml->cap = 0;
}

#define BR_MAX_MATRIX_COMBOS 256

static br_kvmap *ml_push(matrix_list *ml) {
    if (ml->len >= BR_MAX_MATRIX_COMBOS) return NULL;
    if (ml->len == ml->cap) {
        size_t nc = ml->cap ? ml->cap * 2 : 4;
        if (nc > BR_MAX_MATRIX_COMBOS) nc = BR_MAX_MATRIX_COMBOS;
        br_kvmap *ni = (br_kvmap *)realloc(ml->combos, nc * sizeof(br_kvmap));
        if (!ni) return NULL;
        ml->combos = ni; ml->cap = nc;
    }
    br_kv_init(&ml->combos[ml->len]);
    return &ml->combos[ml->len++];
}

static void expand_matrix(const br_ynode *matrix_node, matrix_list *out) {
    ml_init(out);
    if (!matrix_node || matrix_node->type != BR_Y_MAP) {
        ml_push(out); /* single empty combination */
        return;
    }
    /* Start with 1 empty combo */
    if (!ml_push(out)) return;

    /* Cartesian product of all non-include/exclude sequence keys (capped at 256) */
    for (size_t i = 0; i < matrix_node->len; i++) {
        const char *key = matrix_node->keys[i];
        const br_ynode *val = matrix_node->vals[i];
        if (strcmp(key, "include") == 0 || strcmp(key, "exclude") == 0) continue;
        if (!val || val->type != BR_Y_SEQ || val->len == 0) continue;

        matrix_list next; ml_init(&next);
        for (size_t c = 0; c < out->len; c++) {
            for (size_t v = 0; v < val->len; v++) {
                br_kvmap *dst = ml_push(&next);
                if (!dst) break;
                br_kv_copy(dst, &out->combos[c]);
                char *sv = ynode_scalar_str(val->vals[v]);
                br_kv_set(dst, key, sv);
                free(sv);
            }
        }
        ml_free(out);
        *out = next;
    }

    /* Apply exclude */
    const br_ynode *excl = br_yaml_get(matrix_node, "exclude");
    if (excl && excl->type == BR_Y_SEQ) {
        matrix_list kept; ml_init(&kept);
        for (size_t c = 0; c < out->len; c++) {
            bool drop = false;
            for (size_t e = 0; e < excl->len && !drop; e++) {
                const br_ynode *em = excl->vals[e];
                if (!em || em->type != BR_Y_MAP || em->len == 0) continue;
                bool match = true;
                for (size_t k = 0; k < em->len; k++) {
                    const char *cv = br_kv_get(&out->combos[c], em->keys[k]);
                    char *ev = ynode_scalar_str(em->vals[k]);
                    if (!cv || strcmp(cv, ev) != 0) match = false;
                    free(ev);
                    if (!match) break;
                }
                if (match) drop = true;
            }
            if (!drop) {
                br_kvmap *dst = ml_push(&kept);
                if (dst) br_kv_copy(dst, &out->combos[c]);
            }
        }
        ml_free(out);
        *out = kept;
    }

    /* Apply include */
    const br_ynode *incl = br_yaml_get(matrix_node, "include");
    if (incl && incl->type == BR_Y_SEQ) {
        for (size_t e = 0; e < incl->len; e++) {
            const br_ynode *im = incl->vals[e];
            if (!im || im->type != BR_Y_MAP) continue;
            bool augmented_any = false;
            for (size_t c = 0; c < out->len; c++) {
                if (out->combos[c].len == 0) continue;
                bool match = true;
                for (size_t k = 0; k < im->len; k++) {
                    const char *existing = br_kv_get(&out->combos[c], im->keys[k]);
                    if (existing) {
                        char *iv = ynode_scalar_str(im->vals[k]);
                        if (strcmp(existing, iv) != 0) match = false;
                        free(iv);
                        if (!match) break;
                    }
                }
                if (match) {
                    copy_map_to_kv(im, &out->combos[c]);
                    augmented_any = true;
                }
            }
            if (!augmented_any) {
                if (out->len == 1 && out->combos[0].len == 0) {
                    copy_map_to_kv(im, &out->combos[0]);
                } else {
                    br_kvmap *dst = ml_push(out);
                    if (dst) copy_map_to_kv(im, dst);
                }
            }
        }
    }
}

static bool clone_steps(const br_ynode *steps_node, br_step **out_steps, size_t *out_count) {
    *out_steps = NULL;
    *out_count = 0;
    if (!steps_node || steps_node->type != BR_Y_SEQ || steps_node->len == 0) return true;
    br_step *arr = (br_step *)calloc(steps_node->len, sizeof(br_step));
    if (!arr) return false;
    for (size_t i = 0; i < steps_node->len; i++) {
        const br_ynode *sn = steps_node->vals[i];
        if (!sn || sn->type != BR_Y_MAP) continue;
        br_step *st = &arr[i];
        st->line = sn->line;
        st->id = br_strdup(br_yaml_str(sn, "id", NULL));
        st->name = br_strdup(br_yaml_str(sn, "name", NULL));
        st->uses = br_strdup(br_yaml_str(sn, "uses", NULL));
        st->run = br_strdup(br_yaml_str(sn, "run", NULL));
        st->shell = br_strdup(br_yaml_str(sn, "shell", NULL));
        st->working_dir = br_strdup(br_yaml_str(sn, "working-directory", NULL));
        st->if_cond = br_strdup(br_yaml_str(sn, "if", NULL));
        st->continue_on_error = yaml_bool(sn, "continue-on-error", false);
        st->timeout_minutes = yaml_int(sn, "timeout-minutes", 0);
        br_kv_init(&st->with);
        br_kv_init(&st->env);
        copy_map_to_kv(br_yaml_get(sn, "with"), &st->with);
        copy_map_to_kv(br_yaml_get(sn, "env"), &st->env);
    }
    *out_steps = arr;
    *out_count = steps_node->len;
    return true;
}

bool br_workflow_load(const char *path, br_workflow *wf, char *err, size_t err_cap) {
    memset(wf, 0, sizeof(*wf));
    br_sl_init(&wf->events);
    br_kv_init(&wf->env);
    wf->path = br_strdup(path);

    size_t len = 0;
    char *raw = br_read_file(path, &len);
    if (!raw) {
        snprintf(err, err_cap, "cannot read workflow file: %s", path);
        return false;
    }
    br_ynode *root = br_yaml_parse(raw, len, err, err_cap);
    free(raw);
    if (!root) return false;
    if (root->type != BR_Y_MAP) {
        snprintf(err, err_cap, "workflow root must be a YAML mapping");
        br_yaml_free(root);
        return false;
    }

    wf->name = br_strdup(br_yaml_str(root, "name", path));
    copy_map_to_kv(br_yaml_get(root, "env"), &wf->env);

    /* defaults.run */
    const br_ynode *def = br_yaml_get(root, "defaults");
    const br_ynode *def_run = def ? br_yaml_get(def, "run") : NULL;
    if (def_run && def_run->type == BR_Y_MAP) {
        wf->defaults_shell = br_strdup(br_yaml_str(def_run, "shell", NULL));
        wf->defaults_workdir = br_strdup(br_yaml_str(def_run, "working-directory", NULL));
    }

    /* on: trigger events */
    const br_ynode *on_node = br_yaml_get(root, "on");
    if (on_node) {
        if (on_node->type == BR_Y_SCALAR && on_node->scalar) {
            br_sl_push(&wf->events, on_node->scalar);
        } else if (on_node->type == BR_Y_SEQ) {
            for (size_t i = 0; i < on_node->len; i++) {
                if (on_node->vals[i] && on_node->vals[i]->type == BR_Y_SCALAR) {
                    br_sl_push(&wf->events, on_node->vals[i]->scalar);
                }
            }
        } else if (on_node->type == BR_Y_MAP) {
            for (size_t i = 0; i < on_node->len; i++) br_sl_push(&wf->events, on_node->keys[i]);
        }
    }

    /* jobs: */
    const br_ynode *jobs_node = br_yaml_get(root, "jobs");
    if (!jobs_node || jobs_node->type != BR_Y_MAP || jobs_node->len == 0) {
        snprintf(err, err_cap, "workflow has no 'jobs' mapping");
        br_yaml_free(root);
        br_workflow_free(wf);
        return false;
    }

    size_t job_cap = jobs_node->len * 2;
    wf->jobs = (br_job *)calloc(job_cap, sizeof(br_job));
    if (!wf->jobs) {
        snprintf(err, err_cap, "out of memory allocating jobs");
        br_yaml_free(root);
        br_workflow_free(wf);
        return false;
    }
    wf->job_count = 0;

    for (size_t i = 0; i < jobs_node->len; i++) {
        const char *jid = jobs_node->keys[i];
        const br_ynode *jn = jobs_node->vals[i];
        if (!jn || jn->type != BR_Y_MAP) continue;

        const br_ynode *strat = br_yaml_get(jn, "strategy");
        const br_ynode *mat = strat ? br_yaml_get(strat, "matrix") : NULL;
        bool fail_fast = strat ? yaml_bool(strat, "fail-fast", true) : true;
        int max_par = strat ? yaml_int(strat, "max-parallel", 0) : 0;

        matrix_list combos;
        expand_matrix(mat, &combos);

        for (size_t c = 0; c < combos.len; c++) {
            if (wf->job_count == job_cap) {
                job_cap *= 2;
                br_job *nj = (br_job *)realloc(wf->jobs, job_cap * sizeof(br_job));
                if (!nj) {
                    ml_free(&combos);
                    snprintf(err, err_cap, "out of memory growing jobs");
                    br_yaml_free(root);
                    br_workflow_free(wf);
                    return false;
                }
                wf->jobs = nj;
            }
            br_job *job = &wf->jobs[wf->job_count++];
            memset(job, 0, sizeof(*job));
            job->line = jn->line;
            job->id = br_strdup(jid);
            if (combos.combos[c].len > 0) {
                br_strbuf iid; br_sb_init(&iid);
                br_sb_append_str(&iid, jid);
                br_sb_append_char(&iid, '[');
                for (size_t k = 0; k < combos.combos[c].len; k++) {
                    if (k) br_sb_append_char(&iid, ',');
                    br_sb_append_str(&iid, combos.combos[c].items[k].val);
                }
                br_sb_append_char(&iid, ']');
                job->instance_id = br_sb_take(&iid);
            } else {
                job->instance_id = br_strdup(jid);
            }
            const char *jname = br_yaml_str(jn, "name", NULL);
            job->name = br_strdup(jname ? jname : job->instance_id);
            const br_ynode *ro = br_yaml_get(jn, "runs-on");
            job->runs_on = ynode_scalar_str(ro);
            job->if_cond = br_strdup(br_yaml_str(jn, "if", NULL));
            job->timeout_minutes = yaml_int(jn, "timeout-minutes", 0);
            job->continue_on_error = yaml_bool(jn, "continue-on-error", false);
            job->fail_fast = fail_fast;
            job->max_parallel = max_par;

            const br_ynode *jdef = br_yaml_get(jn, "defaults");
            const br_ynode *jdef_run = jdef ? br_yaml_get(jdef, "run") : NULL;
            if (jdef_run && jdef_run->type == BR_Y_MAP) {
                job->defaults_shell = br_strdup(br_yaml_str(jdef_run, "shell", NULL));
                job->defaults_workdir = br_strdup(br_yaml_str(jdef_run, "working-directory", NULL));
            }

            br_sl_init(&job->needs);
            const br_ynode *needs = br_yaml_get(jn, "needs");
            if (needs) {
                if (needs->type == BR_Y_SCALAR && needs->scalar) br_sl_push(&job->needs, needs->scalar);
                else if (needs->type == BR_Y_SEQ) {
                    for (size_t n = 0; n < needs->len; n++) {
                        if (needs->vals[n] && needs->vals[n]->type == BR_Y_SCALAR) {
                            br_sl_push(&job->needs, needs->vals[n]->scalar);
                        }
                    }
                }
            }

            br_kv_init(&job->env);
            copy_map_to_kv(br_yaml_get(jn, "env"), &job->env);
            br_kv_init(&job->outputs_expr);
            copy_map_to_kv(br_yaml_get(jn, "outputs"), &job->outputs_expr);
            br_kv_init(&job->matrix_vals);
            br_kv_copy(&job->matrix_vals, &combos.combos[c]);
            clone_steps(br_yaml_get(jn, "steps"), &job->steps, &job->step_count);
        }
        ml_free(&combos);
    }

    br_yaml_free(root);
    return true;
}

/* Validate DAG: missing `needs` targets and cycles */
static bool validate_dag(const br_workflow *wf, char *err, size_t err_cap) {
    /* Verify every needs target exists */
    for (size_t i = 0; i < wf->job_count; i++) {
        for (size_t n = 0; n < wf->jobs[i].needs.len; n++) {
            const char *dep = wf->jobs[i].needs.items[n];
            bool found = false;
            for (size_t j = 0; j < wf->job_count; j++) {
                if (strcmp(wf->jobs[j].id, dep) == 0) { found = true; break; }
            }
            if (!found) {
                snprintf(err, err_cap, "job '%s' needs unknown job '%s'", wf->jobs[i].id, dep);
                return false;
            }
        }
    }
    /* Kahn / DFS 3-color cycle detection */
    int *color = (int *)calloc(wf->job_count, sizeof(int));
    bool has_cycle = false;
    for (size_t start = 0; start < wf->job_count && !has_cycle; start++) {
        if (color[start] != 0) continue;
        /* Iterative DFS stack */
        size_t *stk = (size_t *)malloc((wf->job_count + 1) * sizeof(size_t));
        size_t *edge = (size_t *)malloc((wf->job_count + 1) * sizeof(size_t));
        size_t sp = 0;
        stk[sp] = start; edge[sp] = 0; color[start] = 1; sp++;
        while (sp > 0 && !has_cycle) {
            size_t u = stk[sp - 1];
            if (edge[sp - 1] < wf->jobs[u].needs.len) {
                const char *dep = wf->jobs[u].needs.items[edge[sp - 1]++];
                for (size_t v = 0; v < wf->job_count; v++) {
                    if (strcmp(wf->jobs[v].id, dep) != 0) continue;
                    if (color[v] == 1) {
                        snprintf(err, err_cap, "cycle detected in job dependencies involving '%s' -> '%s'", wf->jobs[u].id, dep);
                        has_cycle = true;
                        break;
                    }
                    if (color[v] == 0) {
                        color[v] = 1;
                        stk[sp] = v; edge[sp] = 0; sp++;
                    }
                }
            } else {
                color[u] = 2;
                sp--;
            }
        }
        free(stk); free(edge);
    }
    free(color);
    return !has_cycle;
}

/* Compute content-addressed workspace fingerprint:
 *   - For Git repos: SHA-256(HEAD + `git diff HEAD` + untracked non-ignored files).
 *     Ignores .gitignore'd build outputs (no cache self-poisoning!) while catching
 *     edits at ANY directory depth!
 *   - For non-Git dirs: recursive SHA-256 of regular files (skipping .git/.bloodrun/node_modules). */
static void hash_tree_recursive(const char *dir, br_sha256_ctx *ctx, int depth) {
    if (depth > 64) return;
#ifdef _WIN32
    size_t dlen = strlen(dir);
    char *pat = (char *)malloc(dlen + 4);
    if (!pat) return;
    snprintf(pat, dlen + 4, "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    free(pat);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (strcmp(fd.cFileName, ".git") == 0 || strcmp(fd.cFileName, ".bloodrun") == 0 ||
            strcmp(fd.cFileName, "node_modules") == 0) continue;
        size_t cl = dlen + strlen(fd.cFileName) + 2;
        char *child = (char *)malloc(cl);
        if (!child) continue;
        snprintf(child, cl, "%s\\%s", dir, fd.cFileName);
        br_sha256_update(ctx, fd.cFileName, strlen(fd.cFileName) + 1);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            hash_tree_recursive(child, ctx, depth + 1);
        } else {
            char fh[65];
            if (br_sha256_file(child, fh)) br_sha256_update(ctx, fh, 64);
        }
        free(child);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir);
    if (!d) return;
    size_t dlen = strlen(dir);
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, ".bloodrun") == 0 ||
            strcmp(de->d_name, "node_modules") == 0) continue;
        size_t cl = dlen + strlen(de->d_name) + 2;
        char *child = (char *)malloc(cl);
        if (!child) continue;
        snprintf(child, cl, "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(child, &st) == 0) {
            br_sha256_update(ctx, de->d_name, strlen(de->d_name) + 1);
            if (S_ISDIR(st.st_mode)) hash_tree_recursive(child, ctx, depth + 1);
            else if (S_ISREG(st.st_mode)) {
                char fh[65];
                if (br_sha256_file(child, fh)) br_sha256_update(ctx, fh, 64);
            }
        }
        free(child);
    }
    closedir(d);
#endif
}

static bool is_safe_git_repo_path(const char *p) {
    if (!p || !*p || strlen(p) >= 3500) return false;
    for (const unsigned char *c = (const unsigned char *)p; *c; c++) {
        if (*c == '\'' || *c == '"' || *c == '\r' || *c == '\n' || *c == '%') return false;
    }
    return true;
}

static bool run_capture_git(const char *repo_root, const char *git_args, br_strbuf *out) {
    if (!is_safe_git_repo_path(repo_root)) return false;
    char cmd[4096];
#ifdef _WIN32
    snprintf(cmd, sizeof(cmd), "git -C \"%s\" %s", repo_root, git_args);
    FILE *p = _popen(cmd, "rb");
#else
    snprintf(cmd, sizeof(cmd), "git -C '%s' %s 2>/dev/null", repo_root, git_args);
    FILE *p = popen(cmd, "r");
#endif
    if (!p) return false;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), p)) > 0) {
        br_sb_append(out, buf, n);
    }
#ifdef _WIN32
    int rc = _pclose(p);
#else
    int rc = pclose(p);
#endif
    return rc == 0;
}

static bool is_abs_path_str(const char *p) {
    if (!p || !*p) return false;
#ifdef _WIN32
    return (strlen(p) >= 2 && p[1] == ':') || p[0] == '\\' || p[0] == '/';
#else
    return p[0] == '/';
#endif
}

/* Read git HEAD commit SHA directly in C (<0.1 ms, zero subprocess! Supports worktrees & submodules) */
static bool read_git_head_sha_fast(const char *repo_root, char out_sha[64]) {
    char git_dir[4096];
    br_path_join(git_dir, sizeof(git_dir), repo_root, ".git");
    if (br_file_exists(git_dir)) {
        size_t gl = 0;
        char *gd = br_read_file(git_dir, &gl);
        if (!gd) return false;
        if (strncmp(gd, "gitdir:", 7) == 0) {
            const char *p = gd + 7;
            while (*p == ' ' || *p == '\t') p++;
            size_t pl = strlen(p);
            while (pl > 0 && (p[pl - 1] == '\r' || p[pl - 1] == '\n' || p[pl - 1] == ' ')) pl--;
            if (pl > 0 && pl < sizeof(git_dir)) {
                char rel[4096];
                memcpy(rel, p, pl);
                rel[pl] = '\0';
                if (is_abs_path_str(rel)) snprintf(git_dir, sizeof(git_dir), "%s", rel);
                else br_path_join(git_dir, sizeof(git_dir), repo_root, rel);
            }
        }
        free(gd);
    }
    if (!br_dir_exists(git_dir)) return false;

    /* For git worktrees, refs & packed-refs live in <commondir> */
    char common_dir[4096];
    snprintf(common_dir, sizeof(common_dir), "%s", git_dir);
    char cd_file[4096];
    br_path_join(cd_file, sizeof(cd_file), git_dir, "commondir");
    if (br_file_exists(cd_file)) {
        size_t cdl = 0;
        char *cd = br_read_file(cd_file, &cdl);
        if (cd) {
            while (cdl > 0 && (cd[cdl - 1] == '\r' || cd[cdl - 1] == '\n' || cd[cdl - 1] == ' ')) cd[--cdl] = '\0';
            if (cdl > 0) {
                if (is_abs_path_str(cd)) snprintf(common_dir, sizeof(common_dir), "%s", cd);
                else br_path_join(common_dir, sizeof(common_dir), git_dir, cd);
            }
            free(cd);
        }
    }

    char head_path[4096];
    br_path_join(head_path, sizeof(head_path), git_dir, "HEAD");
    size_t hl = 0;
    char *head = br_read_file(head_path, &hl);
    if (!head) return false;
    while (hl > 0 && (head[hl - 1] == '\r' || head[hl - 1] == '\n' || head[hl - 1] == ' ')) head[--hl] = '\0';

    bool ok = false;
    if (strncmp(head, "ref:", 4) == 0) {
        const char *ref = head + 4;
        while (*ref == ' ' || *ref == '\t') ref++;
        char ref_path[4096];
        br_path_join(ref_path, sizeof(ref_path), common_dir, ref);
        size_t rl = 0;
        char *rv = br_read_file(ref_path, &rl);
        if (rv) {
            while (rl > 0 && (rv[rl - 1] == '\r' || rv[rl - 1] == '\n' || rv[rl - 1] == ' ')) rv[--rl] = '\0';
            if (rl >= 40) { snprintf(out_sha, 64, "%.40s", rv); ok = true; }
            free(rv);
        }
        if (!ok) {
            /* Fallback: scan packed-refs */
            char pr_path[4096];
            br_path_join(pr_path, sizeof(pr_path), common_dir, "packed-refs");
            size_t prl = 0;
            char *pr = br_read_file(pr_path, &prl);
            if (pr) {
                size_t reflen = strlen(ref);
                const char *cur = pr;
                while (*cur) {
                    const char *eol = strchr(cur, '\n');
                    size_t ln = eol ? (size_t)(eol - cur) : strlen(cur);
                    if (ln > 0 && cur[ln - 1] == '\r') ln--;
                    if (ln >= 41 + reflen && cur[0] != '#' && cur[0] != '^' && cur[40] == ' ' &&
                        ln == 41 + reflen && memcmp(cur + 41, ref, reflen) == 0) {
                        snprintf(out_sha, 64, "%.40s", cur);
                        ok = true;
                        break;
                    }
                    if (!eol) break;
                    cur = eol + 1;
                }
                free(pr);
            }
        }
    } else if (hl >= 40) {
        snprintf(out_sha, 64, "%.40s", head);
        ok = true;
    }
    free(head);
    return ok;
}

static void compute_repo_fingerprint(const char *repo_root, char out_hex[65]) {
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);

    char head_sha[64] = {0};
    bool used_git = false;
    if (is_safe_git_repo_path(repo_root) &&
        read_git_head_sha_fast(repo_root, head_sha)) {
        /* Single fast git call: `git status --porcelain=v1 -z -uall`
         * Clean tree -> 0 bytes -> done in ~3 ms! Dirty tree -> hash ONLY modified/untracked files! */
        br_strbuf st; br_sb_init(&st);
        if (run_capture_git(repo_root, "status --porcelain=v1 -z -uall", &st)) {
            used_git = true;
            br_sha256_update(&ctx, "git-v3\n", 7);
            br_sha256_update(&ctx, head_sha, strlen(head_sha));
            if (st.len > 0) {
                br_sha256_update(&ctx, "\ndirty:\n", 8);
                size_t pos = 0;
                while (pos < st.len) {
                    size_t end = pos;
                    while (end < st.len && st.data[end] != '\0') end++;
                    size_t elen = end - pos;
                    if (elen > 3) {
                        char xy0 = st.data[pos], xy1 = st.data[pos + 1];
                        const char *rel = st.data + pos + 3;
                        size_t rlen = elen - 3;
                        br_sha256_update(&ctx, st.data + pos, elen + (end < st.len ? 1 : 0));
                        char *rel_copy = br_strndup(rel, rlen);
                        char full[4096];
                        if (br_resolve_confined_path(repo_root, rel_copy, full, sizeof(full))) {
                            char fh[65];
                            if (br_sha256_file(full, fh)) br_sha256_update(&ctx, fh, 64);
                            else br_sha256_update(&ctx, "DELETED", 7);
                        }
                        free(rel_copy);
                        /* Rename/copy entries have an extra NUL-terminated orig-path token */
                        if (xy0 == 'R' || xy0 == 'C' || xy1 == 'R' || xy1 == 'C') {
                            size_t orig_start = end + 1;
                            size_t orig_end = orig_start;
                            while (orig_end < st.len && st.data[orig_end] != '\0') orig_end++;
                            if (orig_start < st.len) {
                                br_sha256_update(&ctx, st.data + orig_start,
                                                 (orig_end - orig_start) + (orig_end < st.len ? 1 : 0));
                            }
                            end = orig_end;
                        }
                    }
                    pos = end + 1;
                }
            }
        }
        br_sb_free(&st);
    }

    if (!used_git) {
        br_sha256_update(&ctx, "fs-v2\n", 6);
        hash_tree_recursive(repo_root, &ctx, 0);
    }
    uint8_t digest[32];
    br_sha256_final(&ctx, digest);
    br_hex_encode(digest, 32, out_hex);
}

/* ---- Parallel Job Execution State ---- */
typedef enum {
    JS_PENDING = 0,
    JS_RUNNING,
    JS_SUCCESS,
    JS_FAILURE,
    JS_SKIPPED
} job_state;

typedef struct {
    char      *name;
    char      *outcome;   /* success | failure | skipped | cached */
    double     ms;
    bool       cached;
    bool       native_action;
} step_report;

typedef struct {
    job_state    state;
    double       ms;
    br_kvmap     outputs;
    step_report *steps;
    size_t       step_count;
    char         error[512];
} job_run_result;

typedef struct {
    const br_workflow *wf;
    const br_run_opts *opts;
    char               repo_root[4096];
    char               cache_dir[4096];
    char               artifact_dir[4096];
    char               repo_hash[65];
    job_run_result    *results;
    bool              *selected;
    bool               isolate_this_run;
    size_t             remaining;
    bool               abort_all;
#ifdef _WIN32
    CRITICAL_SECTION   mu;
    CONDITION_VARIABLE cv;
#else
    pthread_mutex_t    mu;
    pthread_cond_t     cv;
#endif
} dag_sched;

static void sched_lock(dag_sched *s) {
#ifdef _WIN32
    EnterCriticalSection(&s->mu);
#else
    pthread_mutex_lock(&s->mu);
#endif
}

static void sched_unlock(dag_sched *s) {
#ifdef _WIN32
    LeaveCriticalSection(&s->mu);
#else
    pthread_mutex_unlock(&s->mu);
#endif
}

static void sched_broadcast(dag_sched *s) {
#ifdef _WIN32
    WakeAllConditionVariable(&s->cv);
#else
    pthread_cond_broadcast(&s->cv);
#endif
}

static void sched_wait(dag_sched *s) {
#ifdef _WIN32
    SleepConditionVariableCS(&s->cv, &s->mu, 50);
#else
    pthread_cond_wait(&s->cv, &s->mu);
#endif
}

static void init_expr_context(br_expr_ctx *ectx, const dag_sched *s, const br_job *job, const char *workspace) {
    br_expr_ctx_init(ectx);
    ectx->workspace = br_strdup(workspace);

    /* github context */
    br_kv_set(&ectx->github, "event_name", s->opts->event ? s->opts->event : "push");
    br_kv_set(&ectx->github, "ref", "refs/heads/main");
    br_kv_set(&ectx->github, "ref_name", "main");
    br_kv_set(&ectx->github, "sha", s->repo_hash);
    br_kv_set(&ectx->github, "workspace", workspace);
    br_kv_set(&ectx->github, "workflow", s->wf->name ? s->wf->name : "workflow");
    br_kv_set(&ectx->github, "job", job->id);
    br_kv_set(&ectx->github, "actor", "bloodrun");
    br_kv_set(&ectx->github, "repository", "local/repo");
    br_kv_set(&ectx->github, "run_id", "1");
    br_kv_set(&ectx->github, "run_number", "1");

    /* runner context */
#ifdef _WIN32
    br_kv_set(&ectx->runner, "os", "Windows");
    br_kv_set(&ectx->runner, "arch", "X64");
#else
    br_kv_set(&ectx->runner, "os", "Linux");
    br_kv_set(&ectx->runner, "arch", "X64");
#endif
    br_kv_set(&ectx->runner, "name", "bloodrun");
    char tmp[2048]; br_temp_dir(tmp, sizeof(tmp));
    br_kv_set(&ectx->runner, "temp", tmp);
    br_kv_set(&ectx->runner, "tool_cache", s->cache_dir);

    /* workflow -> job env */
    br_kv_copy(&ectx->env, &s->wf->env);
    br_kv_copy(&ectx->env, &job->env);
    br_kv_copy(&ectx->vars, &s->opts->vars);
    br_kv_copy(&ectx->secrets, &s->opts->secrets);
    br_kv_copy(&ectx->inputs, &s->opts->inputs);
    br_kv_copy(&ectx->matrix, &job->matrix_vals);
    br_kv_set(&ectx->strategy, "fail-fast", job->fail_fast ? "true" : "false");
    br_kv_set(&ectx->job, "status", "success");

    /* Populate needs.<dep>.result & needs.<dep>.outputs.<k> */
    for (size_t n = 0; n < job->needs.len; n++) {
        const char *dep = job->needs.items[n];
        const char *res_str = "success";
        for (size_t j = 0; j < s->wf->job_count; j++) {
            if (strcmp(s->wf->jobs[j].id, dep) != 0) continue;
            if (s->results[j].state == JS_FAILURE) res_str = "failure";
            else if (s->results[j].state == JS_SKIPPED && strcmp(res_str, "failure") != 0) res_str = "skipped";
            for (size_t k = 0; k < s->results[j].outputs.len; k++) {
                char key[512];
                snprintf(key, sizeof(key), "%s.outputs.%s", dep, s->results[j].outputs.items[k].key);
                br_kv_set(&ectx->needs, key, s->results[j].outputs.items[k].val);
            }
        }
        char rkey[256];
        snprintf(rkey, sizeof(rkey), "%s.result", dep);
        br_kv_set(&ectx->needs, rkey, res_str);
    }
}

static bool str_contains_ci(const char *hay, const char *ned) {
    if (!hay || !ned || !*ned) return false;
    size_t hl = strlen(hay), nl = strlen(ned);
    for (size_t i = 0; i + nl <= hl; i++) {
        if (br_strncasecmp(hay + i, ned, nl) == 0) return true;
    }
    return false;
}

static job_state execute_single_job(dag_sched *s, size_t idx) {
    const br_job *job = &s->wf->jobs[idx];
    job_run_result *jres = &s->results[idx];
    double jt0 = br_now_ms();

    /* Determine whether any upstream `needs` failed or was skipped (safe: all needs completed before lock release) */
    bool dep_failed = false;
    bool dep_skipped = false;
    for (size_t n = 0; n < job->needs.len; n++) {
        const char *dep = job->needs.items[n];
        for (size_t j = 0; j < s->wf->job_count; j++) {
            if (strcmp(s->wf->jobs[j].id, dep) != 0) continue;
            if (s->results[j].state == JS_FAILURE) dep_failed = true;
            else if (s->results[j].state == JS_SKIPPED) dep_skipped = true;
        }
    }

    char isolated_ws[4096] = {0};
    bool isolated_materialized = false;
    const char *workspace = s->repo_root;
    if (s->isolate_this_run && !s->opts->dry_run) {
        char tmp_root[2048], rnd[17];
        br_temp_dir(tmp_root, sizeof(tmp_root));
        br_random_hex(rnd, 8);
        snprintf(isolated_ws, sizeof(isolated_ws), "%s%sbr-ws-%s", tmp_root,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
        workspace = isolated_ws;
    }

    br_expr_ctx ectx;
    init_expr_context(&ectx, s, job, s->repo_root);
    ectx.job_failed = dep_failed;

    /* Evaluate job-level `if:` */
    bool should_run = true;
    char err[512] = {0};
    if (job->if_cond && *job->if_cond) {
        if (!br_expr_eval_if(job->if_cond, &ectx, &should_run, err, sizeof(err))) {
            snprintf(jres->error, sizeof(jres->error), "job if error: %s", err);
            jres->ms = br_now_ms() - jt0;
            br_expr_ctx_free(&ectx);
            return JS_FAILURE;
        }
    } else if (dep_failed || dep_skipped) {
        should_run = false;
    }

    if (!should_run) {
        jres->ms = br_now_ms() - jt0;
        br_expr_ctx_free(&ectx);
        return JS_SKIPPED;
    }

    /* Reset job_failed for step execution inside this job */
    ectx.job_failed = false;

    /* Collect secret masks */
    br_strlist masks; br_sl_init(&masks);
    for (size_t i = 0; i < s->opts->secrets.len; i++) {
        if (s->opts->secrets.items[i].val && strlen(s->opts->secrets.items[i].val) >= 3) {
            br_sl_push(&masks, s->opts->secrets.items[i].val);
        }
    }
    br_strlist extra_path; br_sl_init(&extra_path);
    br_strbuf summary; br_sb_init(&summary);

    jres->steps = (step_report *)calloc(job->step_count ? job->step_count : 1, sizeof(step_report));
    jres->step_count = job->step_count;

    /* Deferred lockfile-keyed npm ci restores: only flushed when isolated_ws actually materializes! */
    struct {
        char pkg_rel[4096];
        char key[65];
    } deferred_npm[8];
    size_t deferred_npm_len = 0;

    bool job_ok = true;

    for (size_t si = 0; si < job->step_count; si++) {
        const br_step *st = &job->steps[si];
        step_report *sr = &jres->steps[si];

        br_strbuf sname; br_sb_init(&sname);
        if (st->name && *st->name) {
            br_expr_interpolate(st->name, &ectx, &sname, err, sizeof(err));
        } else if (st->uses) {
            br_sb_append_str(&sname, st->uses);
        } else if (st->run) {
            size_t fl = strcspn(st->run, "\r\n");
            if (fl > 48) fl = 48;
            br_sb_append(&sname, st->run, fl);
        } else {
            br_sb_append_fmt(&sname, "Step %zu", si + 1);
        }
        sr->name = br_sb_take(&sname);

        /* Evaluate step `if:` */
        bool step_run = true;
        if (!br_expr_eval_if(st->if_cond, &ectx, &step_run, err, sizeof(err))) {
            sr->outcome = br_strdup("failure");
            job_ok = false;
            ectx.job_failed = true;
            br_kv_set(&ectx.job, "status", "failure");
            snprintf(jres->error, sizeof(jres->error), "step '%s' if error: %s", sr->name, err);
            continue;
        }
        if (!step_run) {
            sr->outcome = br_strdup("skipped");
            if (st->id && *st->id) {
                char k[256];
                snprintf(k, sizeof(k), "%s.outcome", st->id); br_kv_set(&ectx.steps, k, "skipped");
                snprintf(k, sizeof(k), "%s.conclusion", st->id); br_kv_set(&ectx.steps, k, "skipped");
            }
            continue;
        }

        if (s->opts->dry_run) {
            sr->outcome = br_strdup("success");
            sr->ms = 0.0;
            continue;
        }

        /* Build step env: ectx.env + interpolated st->env */
        br_kvmap step_env; br_kv_init(&step_env);
        br_kv_copy(&step_env, &ectx.env);
        br_kv_set(&step_env, "GITHUB_WORKSPACE", workspace);
        br_kv_set(&step_env, "GITHUB_WORKFLOW", s->wf->name ? s->wf->name : "workflow");
        br_kv_set(&step_env, "GITHUB_JOB", job->id);
        br_kv_set(&step_env, "GITHUB_REF", "refs/heads/main");
        br_kv_set(&step_env, "GITHUB_SHA", s->repo_hash);
        br_kv_set(&step_env, "GITHUB_EVENT_NAME", s->opts->event ? s->opts->event : "push");
        for (size_t k = 0; k < st->env.len; k++) {
            br_strbuf ev; br_sb_init(&ev);
            br_expr_interpolate(st->env.items[k].val, &ectx, &ev, err, sizeof(err));
            br_kv_set(&step_env, st->env.items[k].key, ev.data ? ev.data : "");
            br_sb_free(&ev);
        }

        /* Resolve working-directory (confined inside workspace!) */
        const char *wd_tmpl = st->working_dir ? st->working_dir :
                              (job->defaults_workdir ? job->defaults_workdir : s->wf->defaults_workdir);
        char workdir[4096];
        bool wd_ok = true;
        if (wd_tmpl && *wd_tmpl) {
            br_strbuf wdi; br_sb_init(&wdi);
            br_expr_interpolate(wd_tmpl, &ectx, &wdi, err, sizeof(err));
            if (!br_resolve_confined_path(workspace, wdi.data ? wdi.data : "", workdir, sizeof(workdir))) {
                snprintf(jres->error, sizeof(jres->error), "step '%s': working-directory escapes workspace", sr->name);
                wd_ok = false;
            }
            br_sb_free(&wdi);
        } else {
            snprintf(workdir, sizeof(workdir), "%s", workspace);
        }
        if (!wd_ok) {
            sr->outcome = br_strdup("failure");
            job_ok = false;
            ectx.job_failed = true;
            br_kv_set(&ectx.job, "status", "failure");
            br_kv_free(&step_env);
            continue;
        }

        const char *shell = st->shell ? st->shell :
                            (job->defaults_shell ? job->defaults_shell : s->wf->defaults_shell);
#ifdef _WIN32
        /* On Windows, if a job targets linux/ubuntu/macos and no shell was specified, default to bash! */
        if ((!shell || !*shell) && job->runs_on &&
            (str_contains_ci(job->runs_on, "linux") || str_contains_ci(job->runs_on, "ubuntu") || str_contains_ci(job->runs_on, "macos")) &&
            !str_contains_ci(job->runs_on, "windows")) {
            shell = "bash";
        }
#endif

        br_kvmap out_env; br_kv_init(&out_env);
        br_kvmap out_outputs; br_kv_init(&out_outputs);
        br_kvmap out_state; br_kv_init(&out_state);
        br_strbuf step_log; br_sb_init(&step_log);
        bool step_ok = true;
        bool step_unsupported = false;
        double st0 = br_now_ms();

        if (st->uses && *st->uses) {
            /* Interpolate `with:` map */
            br_kvmap with_resolved; br_kv_init(&with_resolved);
            for (size_t k = 0; k < st->with.len; k++) {
                br_strbuf wv; br_sb_init(&wv);
                br_expr_interpolate(st->with.items[k].val, &ectx, &wv, err, sizeof(err));
                br_kv_set(&with_resolved, st->with.items[k].key, wv.data ? wv.data : "");
                br_sb_free(&wv);
            }
            /* Materialize isolated workspace before mutating native actions even when --cache is enabled! */
            bool mutating_native =
                (br_strncasecmp(st->uses, "actions/cache", 13) == 0) ||
                (br_strncasecmp(st->uses, "actions/download-artifact", 25) == 0) ||
                (br_strncasecmp(st->uses, "actions/upload-artifact", 23) == 0) ||
                (br_strncasecmp(st->uses, "actions/checkout", 16) == 0 &&
                 br_kv_get(&with_resolved, "path") && br_kv_get(&with_resolved, "path")[0] &&
                 strcmp(br_kv_get(&with_resolved, "path"), ".") != 0);
            if (isolated_ws[0] && !isolated_materialized && (!s->opts->use_cache || mutating_native)) {
                br_copy_tree_workspace(s->repo_root, isolated_ws);
                isolated_materialized = true;
                free(ectx.workspace);
                ectx.workspace = br_strdup(isolated_ws);
                br_kv_set(&ectx.github, "workspace", isolated_ws);
                for (size_t dn = 0; dn < deferred_npm_len; dn++) {
                    char dst_pkg[4096];
                    if (br_resolve_confined_path(isolated_ws, deferred_npm[dn].pkg_rel, dst_pkg, sizeof(dst_pkg))) {
                        (void)br_npm_ci_restore_slot(s->cache_dir, deferred_npm[dn].key, dst_pkg, NULL);
                    }
                }
                deferred_npm_len = 0;
            }
            br_action_req areq;
            memset(&areq, 0, sizeof(areq));
            areq.uses = st->uses;
            areq.with = &with_resolved;
            areq.env = &step_env;
            areq.repo_root = s->repo_root;
            areq.workspace = (isolated_ws[0] && isolated_materialized) ? isolated_ws : s->repo_root;
            areq.cache_dir = s->cache_dir;
            areq.artifact_dir = s->artifact_dir;
            areq.allow_native = s->opts->native_actions;
            areq.out_env = &out_env;
            areq.out_path = &extra_path;
            areq.out_outputs = &out_outputs;
            areq.out_log = &step_log;

            double ams = 0.0;
            int handled = br_action_try_native(&areq, &step_ok, &ams, err, sizeof(err));
            if (handled == 1) {
                sr->native_action = true;
                sr->ms = ams;
                if (!step_ok) snprintf(jres->error, sizeof(jres->error), "%s", err);
            } else {
                /* Try real local/remote action.yml runtime (composite / node20 / node24 / docker) */
                char ckey[65] = {0};
                br_cache_entry centry;
                br_cache_entry_init(&centry);
                bool cache_hit = false;
                if (s->opts->use_cache) {
                    br_strbuf ukey; br_sb_init(&ukey);
                    br_sb_append_str(&ukey, st->uses);
                    for (size_t k = 0; k < with_resolved.len; k++) {
                        br_sb_append_char(&ukey, '\n');
                        br_sb_append_str(&ukey, with_resolved.items[k].key);
                        br_sb_append_char(&ukey, '=');
                        br_sb_append_str(&ukey, with_resolved.items[k].val);
                    }
                    br_cache_compute_key(job->instance_id, sr->name, ukey.data, "uses", ".", &step_env, s->repo_hash, ckey);
                    br_sb_free(&ukey);
                    cache_hit = br_cache_lookup(s->cache_dir, ckey, &centry);
                }
                if (cache_hit) {
                    sr->cached = true;
                    sr->ms = br_now_ms() - st0;
                    step_ok = (centry.exit_code == 0);
                    br_kv_copy(&out_env, &centry.env_delta);
                    br_kv_copy(&out_outputs, &centry.outputs);
                    if (centry.log.len > 0) br_sb_append(&step_log, centry.log.data, centry.log.len);
                } else {
                    if (isolated_ws[0] && !isolated_materialized) {
                        br_copy_tree_workspace(s->repo_root, isolated_ws);
                        isolated_materialized = true;
                        free(ectx.workspace);
                        ectx.workspace = br_strdup(isolated_ws);
                        br_kv_set(&ectx.github, "workspace", isolated_ws);
                        for (size_t dn = 0; dn < deferred_npm_len; dn++) {
                            char dst_pkg[4096];
                            if (br_resolve_confined_path(isolated_ws, deferred_npm[dn].pkg_rel, dst_pkg, sizeof(dst_pkg))) {
                                (void)br_npm_ci_restore_slot(s->cache_dir, deferred_npm[dn].key, dst_pkg, NULL);
                            }
                        }
                        deferred_npm_len = 0;
                    }
                    char prefix[128];
                    snprintf(prefix, sizeof(prefix), "[%s] ", job->instance_id);
                    br_ext_action_req xreq;
                    memset(&xreq, 0, sizeof(xreq));
                    xreq.uses = st->uses;
                    xreq.with = &with_resolved;
                    xreq.env = &step_env;
                    xreq.parent_ctx = &ectx;
                    xreq.extra_path = &extra_path;
                    xreq.masks = &masks;
                    xreq.repo_root = s->repo_root;
                    xreq.workspace = (isolated_ws[0] && isolated_materialized) ? isolated_ws : s->repo_root;
                    xreq.cache_dir = s->cache_dir;
                    xreq.artifact_dir = s->artifact_dir;
                    int tmin = st->timeout_minutes > 0 ? st->timeout_minutes : job->timeout_minutes;
                    if (tmin > 35000) tmin = 35000;
                    xreq.timeout_ms = tmin > 0 ? ((int64_t)tmin * 60LL * 1000LL) : 0;
                    xreq.sandbox = s->opts->sandbox;
                    xreq.stream_live = !s->opts->quiet && !s->opts->json_out;
                    xreq.log_prefix = prefix;
                    xreq.out_env = &out_env;
                    xreq.out_path = &extra_path;
                    xreq.out_outputs = &out_outputs;
                    xreq.out_state = &out_state;
                    xreq.out_summary = &summary;
                    xreq.out_masks = &masks;
                    xreq.out_log = &step_log;

                    size_t path_before = extra_path.len;
                    double xms = 0.0;
                    int ext_handled = br_action_run_external(&xreq, &step_ok, &xms, err, sizeof(err));
                    if (ext_handled == 1) {
                        sr->ms = xms;
                        if (!step_ok) {
                            snprintf(jres->error, sizeof(jres->error), "%s", err[0] ? err : "external action failed");
                        } else if (s->opts->use_cache && ckey[0] && extra_path.len == path_before) {
                            br_cache_store(s->cache_dir, ckey, 0, &out_env, &out_outputs, &step_log);
                        }
                    } else {
                        sr->ms = br_now_ms() - st0;
                        step_unsupported = true;
                        if (s->opts->allow_unsupported) {
                            if (!s->opts->quiet && !s->opts->json_out) {
                                fprintf(stderr, "bloodrun: warning: unsupported action '%s' skipped (--allow-unsupported-actions)\n", st->uses);
                            }
                            step_ok = true;
                        } else {
                            step_ok = false;
                            snprintf(jres->error, sizeof(jres->error),
                                     "unsupported third-party action '%s': %s (pass --allow-unsupported-actions to skip)",
                                     st->uses, err[0] ? err : "not found");
                        }
                    }
                }
                br_cache_entry_free(&centry);
            }
            br_kv_free(&with_resolved);
        } else if (st->run && *st->run) {
            br_strbuf cmd; br_sb_init(&cmd);
            if (!br_expr_interpolate(st->run, &ectx, &cmd, err, sizeof(err))) {
                step_ok = false;
                snprintf(jres->error, sizeof(jres->error), "step '%s' expr error: %s", sr->name, err);
            } else {
                const char *cmd_str = cmd.data ? cmd.data : "";
                /* Check whether this is a deterministic `npm ci --ignore-scripts` step:
                 * it MUST bypass generic step-cache so node_modules is always materialized
                 * whenever a subsequent step in the job runs! */
                char npm_pkg_rel[4096] = {0};
                char npm_key[65] = {0};
                bool is_npm_ci = false;
                if (s->opts->use_cache) {
                    char check_wd[4096];
                    const char *base_ws = (isolated_ws[0] && isolated_materialized) ? isolated_ws : s->repo_root;
                    if (wd_tmpl && *wd_tmpl) {
                        br_strbuf wdi; br_sb_init(&wdi);
                        br_expr_interpolate(wd_tmpl, &ectx, &wdi, err, sizeof(err));
                        if (!br_resolve_confined_path(base_ws, wdi.data ? wdi.data : "", check_wd, sizeof(check_wd))) {
                            snprintf(check_wd, sizeof(check_wd), "%s", base_ws);
                        }
                        br_sb_free(&wdi);
                    } else {
                        snprintf(check_wd, sizeof(check_wd), "%s", base_ws);
                    }
                    is_npm_ci = br_npm_ci_compute_key(cmd_str, check_wd, &step_env, &extra_path, npm_pkg_rel, npm_key);
                }

                /* Check content-addressed step cache if --cache enabled (non-npm-ci steps) */
                char ckey[65] = {0};
                br_cache_entry centry;
                br_cache_entry_init(&centry);
                bool cache_hit = false;
                if (s->opts->use_cache && !is_npm_ci) {
                    const char *logical_wd = wd_tmpl ? wd_tmpl : ".";
                    br_cache_compute_key(job->instance_id, sr->name, cmd_str,
                                         shell, logical_wd, &step_env, s->repo_hash, ckey);
                    cache_hit = br_cache_lookup(s->cache_dir, ckey, &centry);
                }
                if (cache_hit) {
                    sr->cached = true;
                    sr->ms = br_now_ms() - st0;
                    step_ok = (centry.exit_code == 0);
                    br_kv_copy(&out_env, &centry.env_delta);
                    br_kv_copy(&out_outputs, &centry.outputs);
                    if (centry.log.len > 0) br_sb_append(&step_log, centry.log.data, centry.log.len);
                } else if (is_npm_ci && br_npm_ci_has_slot(s->cache_dir, npm_key)) {
                    /* Lockfile-keyed `npm ci --ignore-scripts` cache HIT!
                     * If isolated_ws is not yet materialized, defer the restore until a later step
                     * actually misses cache (keeps unchanged warm runs at ~15 ms while guaranteeing
                     * node_modules is materialized whenever ANY downstream step runs!). */
                    if (isolated_ws[0] && !isolated_materialized && deferred_npm_len < 8) {
                        /* Resolve pkg path relative to workspace root */
                        char full_rel[4096];
                        if (wd_tmpl && *wd_tmpl) {
                            br_strbuf wdi; br_sb_init(&wdi);
                            br_expr_interpolate(wd_tmpl, &ectx, &wdi, err, sizeof(err));
                            if (strcmp(npm_pkg_rel, ".") == 0) snprintf(full_rel, sizeof(full_rel), "%s", wdi.data ? wdi.data : ".");
                            else br_path_join(full_rel, sizeof(full_rel), wdi.data ? wdi.data : ".", npm_pkg_rel);
                            br_sb_free(&wdi);
                        } else {
                            snprintf(full_rel, sizeof(full_rel), "%s", npm_pkg_rel);
                        }
                        snprintf(deferred_npm[deferred_npm_len].pkg_rel, sizeof(deferred_npm[deferred_npm_len].pkg_rel), "%s", full_rel);
                        memcpy(deferred_npm[deferred_npm_len].key, npm_key, 65);
                        deferred_npm_len++;
                        sr->cached = true;
                        sr->ms = br_now_ms() - st0;
                        step_ok = true;
                    } else {
                        char dst_pkg[4096];
                        if (strcmp(npm_pkg_rel, ".") == 0) snprintf(dst_pkg, sizeof(dst_pkg), "%s", workdir);
                        else if (!br_resolve_confined_path(workdir, npm_pkg_rel, dst_pkg, sizeof(dst_pkg))) {
                            snprintf(dst_pkg, sizeof(dst_pkg), "%s", workdir);
                        }
                        double npm_ms = 0.0;
                        if (br_npm_ci_restore_slot(s->cache_dir, npm_key, dst_pkg, &npm_ms)) {
                            sr->cached = true;
                            sr->ms = npm_ms;
                            step_ok = true;
                        } else {
                            goto run_real_step;
                        }
                    }
                } else {
                run_real_step:
                    /* Lazily materialize isolated workspace on first cache miss + flush deferred npm restores! */
                    if (isolated_ws[0] && !isolated_materialized) {
                        br_copy_tree_workspace(s->repo_root, isolated_ws);
                        isolated_materialized = true;
                        free(ectx.workspace);
                        ectx.workspace = br_strdup(isolated_ws);
                        br_kv_set(&ectx.github, "workspace", isolated_ws);
                        for (size_t dn = 0; dn < deferred_npm_len; dn++) {
                            char dst_pkg[4096];
                            if (br_resolve_confined_path(isolated_ws, deferred_npm[dn].pkg_rel, dst_pkg, sizeof(dst_pkg))) {
                                (void)br_npm_ci_restore_slot(s->cache_dir, deferred_npm[dn].key, dst_pkg, NULL);
                            }
                        }
                        deferred_npm_len = 0;
                    }
                    char prefix[128];
                    snprintf(prefix, sizeof(prefix), "[%s] ", job->instance_id);
                    br_exec_req ereq;
                    memset(&ereq, 0, sizeof(ereq));
                    ereq.command = cmd_str;
                    ereq.shell = shell;
                    ereq.workdir = workdir;
                    ereq.env = &step_env;
                    ereq.extra_path = &extra_path;
                    ereq.masks = &masks;
                    int tmin = st->timeout_minutes > 0 ? st->timeout_minutes : job->timeout_minutes;
                    if (tmin > 35000) tmin = 35000;
                    ereq.timeout_ms = tmin > 0 ? ((int64_t)tmin * 60LL * 1000LL) : 0;
                    ereq.sandbox = s->opts->sandbox;
                    ereq.stream_live = !s->opts->quiet && !s->opts->json_out;
                    ereq.log_prefix = prefix;
                    ereq.out_env = &out_env;
                    ereq.out_path = &extra_path;
                    ereq.out_outputs = &out_outputs;
                    ereq.out_state = &out_state;
                    ereq.out_summary = &summary;
                    ereq.out_masks = &masks;
                    ereq.out_log = &step_log;

                    br_exec_res eres;
                    if (!br_exec_run(&ereq, &eres, err, sizeof(err))) {
                        step_ok = false;
                        snprintf(jres->error, sizeof(jres->error), "%s", err);
                    } else {
                        sr->ms = eres.elapsed_ms;
                        step_ok = (eres.exit_code == 0);
                        if (!step_ok) {
                            snprintf(jres->error, sizeof(jres->error), "step '%s' exited with code %d%s",
                                     sr->name, eres.exit_code, eres.timed_out ? " (timed out)" : "");
                        } else if (s->opts->use_cache) {
                            if (is_npm_ci && npm_key[0]) br_npm_ci_save(cmd_str, workdir, s->cache_dir, npm_key);
                            else if (ckey[0]) br_cache_store(s->cache_dir, ckey, 0, &out_env, &out_outputs, &step_log);
                        }
                    }
                }
                br_cache_entry_free(&centry);
            }
            br_sb_free(&cmd);
        }

        /* Merge GITHUB_ENV into subsequent steps of this job */
        br_kv_copy(&ectx.env, &out_env);

        /* Record step outputs & outcome/conclusion */
        if (st->id && *st->id) {
            char k[512];
            for (size_t o = 0; o < out_outputs.len; o++) {
                snprintf(k, sizeof(k), "%s.outputs.%s", st->id, out_outputs.items[o].key);
                br_kv_set(&ectx.steps, k, out_outputs.items[o].val);
            }
            const char *outcome = step_ok ? "success" : "failure";
            const char *concl = (step_ok || st->continue_on_error) ? "success" : "failure";
            snprintf(k, sizeof(k), "%s.outcome", st->id); br_kv_set(&ectx.steps, k, outcome);
            snprintf(k, sizeof(k), "%s.conclusion", st->id); br_kv_set(&ectx.steps, k, concl);
        }

        if (sr->cached) sr->outcome = br_strdup("cached");
        else if (step_unsupported && step_ok) sr->outcome = br_strdup("unsupported");
        else sr->outcome = br_strdup(step_ok ? "success" : (st->continue_on_error ? "continued" : "failure"));

        if (!step_ok && !st->continue_on_error) {
            job_ok = false;
            ectx.job_failed = true;
            br_kv_set(&ectx.job, "status", "failure");
        }

        br_kv_free(&step_env);
        br_kv_free(&out_env);
        br_kv_free(&out_outputs);
        br_kv_free(&out_state);
        br_sb_free(&step_log);
    }

    /* Evaluate job-level `outputs:` expressions */
    for (size_t o = 0; o < job->outputs_expr.len; o++) {
        br_strbuf ov; br_sb_init(&ov);
        br_expr_interpolate(job->outputs_expr.items[o].val, &ectx, &ov, err, sizeof(err));
        br_kv_set(&jres->outputs, job->outputs_expr.items[o].key, ov.data ? ov.data : "");
        br_sb_free(&ov);
    }

    job_state final_state = (job_ok || job->continue_on_error) ? JS_SUCCESS : JS_FAILURE;
    jres->ms = br_now_ms() - jt0;

    br_sb_free(&summary);
    br_sl_free(&extra_path);
    br_sl_free(&masks);
    br_expr_ctx_free(&ectx);
    if (isolated_ws[0] && isolated_materialized) br_rm_rf(isolated_ws);
    return final_state;
}

static bool job_ready(const dag_sched *s, size_t idx) {
    if (!s->selected[idx] || s->results[idx].state != JS_PENDING) return false;
    const br_job *job = &s->wf->jobs[idx];
    for (size_t n = 0; n < job->needs.len; n++) {
        const char *dep = job->needs.items[n];
        for (size_t j = 0; j < s->wf->job_count; j++) {
            if (!s->selected[j] || strcmp(s->wf->jobs[j].id, dep) != 0) continue;
            if (s->results[j].state == JS_PENDING || s->results[j].state == JS_RUNNING) return false;
        }
    }
    return true;
}

#ifdef _WIN32
static DWORD WINAPI worker_thread(LPVOID arg)
#else
static void *worker_thread(void *arg)
#endif
{
    dag_sched *s = (dag_sched *)arg;
    for (;;) {
        sched_lock(s);
        size_t pick = (size_t)-1;
        while (s->remaining > 0) {
            for (size_t i = 0; i < s->wf->job_count; i++) {
                if (job_ready(s, i)) { pick = i; break; }
            }
            if (pick != (size_t)-1) {
                s->results[pick].state = JS_RUNNING;
                break;
            }
            sched_wait(s);
        }
        sched_unlock(s);

        if (pick == (size_t)-1) break;
        job_state final_state = execute_single_job(s, pick);

        sched_lock(s);
        s->results[pick].state = final_state;
        if (s->remaining > 0) s->remaining--;
        sched_broadcast(s);
        sched_unlock(s);
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

/* Discover workflow files if path is directory or NULL; resolve relative paths against repo_root first! */
static void discover_workflows(const char *path, const char *repo_root, br_strlist *out) {
    char target[4096];
    if (path && *path) {
        if (strcmp(path, "-") == 0) { br_sl_push(out, path); return; }
#ifdef _WIN32
        bool is_abs = (strlen(path) >= 2 && path[1] == ':') || path[0] == '\\' || path[0] == '/';
#else
        bool is_abs = (path[0] == '/');
#endif
        if (!is_abs && repo_root && *repo_root) {
            char cand[4096];
            br_path_join(cand, sizeof(cand), repo_root, path);
            if (br_file_exists(cand)) { br_sl_push(out, cand); return; }
            if (br_dir_exists(cand)) { snprintf(target, sizeof(target), "%s", cand); goto scan_dir; }
        }
        if (br_file_exists(path)) { br_sl_push(out, path); return; }
        snprintf(target, sizeof(target), "%s", path);
    } else {
        br_path_join(target, sizeof(target), repo_root, ".github/workflows");
    }
scan_dir:
    if (!br_dir_exists(target)) return;
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", target);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        size_t l = strlen(fd.cFileName);
        if ((l > 4 && br_strcasecmp(fd.cFileName + l - 4, ".yml") == 0) ||
            (l > 5 && br_strcasecmp(fd.cFileName + l - 5, ".yaml") == 0)) {
            char full[4096];
            br_path_join(full, sizeof(full), target, fd.cFileName);
            br_sl_push(out, full);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(target);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        size_t l = strlen(de->d_name);
        if ((l > 4 && br_strcasecmp(de->d_name + l - 4, ".yml") == 0) ||
            (l > 5 && br_strcasecmp(de->d_name + l - 5, ".yaml") == 0)) {
            char full[4096];
            br_path_join(full, sizeof(full), target, de->d_name);
            br_sl_push(out, full);
        }
    }
    closedir(d);
#endif
}

static void select_job_with_deps(const br_workflow *wf, const char *job_filter, bool *selected) {
    if (!job_filter || !*job_filter) {
        for (size_t i = 0; i < wf->job_count; i++) selected[i] = true;
        return;
    }
    for (size_t i = 0; i < wf->job_count; i++) {
        if (strcmp(wf->jobs[i].id, job_filter) == 0 || strcmp(wf->jobs[i].instance_id, job_filter) == 0) {
            selected[i] = true;
        }
    }
    /* Transitive closure over `needs` */
    bool changed = true;
    while (changed) {
        changed = false;
        for (size_t i = 0; i < wf->job_count; i++) {
            if (!selected[i]) continue;
            for (size_t n = 0; n < wf->jobs[i].needs.len; n++) {
                const char *dep = wf->jobs[i].needs.items[n];
                for (size_t j = 0; j < wf->job_count; j++) {
                    if (!selected[j] && strcmp(wf->jobs[j].id, dep) == 0) {
                        selected[j] = true;
                        changed = true;
                    }
                }
            }
        }
    }
}

static void parse_opts_from_json(const uint8_t *args_json, size_t args_len, br_run_opts *opts, br_jval **out_doc) {
    memset(opts, 0, sizeof(*opts));
    opts->event = "push";
    opts->native_actions = true;
    br_kv_init(&opts->secrets);
    br_kv_init(&opts->vars);
    br_kv_init(&opts->inputs);

    br_jval *doc = br_json_parse((const char *)args_json, args_len);
    *out_doc = doc;
    if (!doc || doc->type != BR_J_OBJ) return;

    opts->workflow_path = br_json_str(doc, "workflow", NULL);
    opts->repo_root     = br_json_str(doc, "workdir", NULL);
    opts->event         = br_json_str(doc, "event", "push");
    opts->job_filter    = br_json_str(doc, "job", NULL);
    opts->cache_dir     = br_json_str(doc, "cache_dir", NULL);
    opts->workers       = (int)br_json_num(doc, "workers", 0);
    opts->use_cache     = br_json_bool(doc, "cache", false);
    opts->sandbox       = br_json_bool(doc, "sandbox", false);
    opts->dry_run       = br_json_bool(doc, "dry_run", false);
    opts->json_out      = br_json_bool(doc, "json", false);
    opts->quiet         = br_json_bool(doc, "quiet", false);
    opts->native_actions = br_json_bool(doc, "native_actions", true);
    opts->allow_unsupported = br_json_bool(doc, "allow_unsupported", false);
    opts->isolate_jobs = br_json_bool(doc, "isolate_jobs", true);

    const br_jval *sec = br_json_get(doc, "secrets");
    if (sec && sec->type == BR_J_OBJ) {
        for (size_t i = 0; i < sec->len; i++) {
            if (sec->items[i]->type == BR_J_STR) br_kv_set(&opts->secrets, sec->keys[i], sec->items[i]->sval);
        }
    }
    const br_jval *vars = br_json_get(doc, "vars");
    if (vars && vars->type == BR_J_OBJ) {
        for (size_t i = 0; i < vars->len; i++) {
            if (vars->items[i]->type == BR_J_STR) br_kv_set(&opts->vars, vars->keys[i], vars->items[i]->sval);
        }
    }
    const br_jval *inp = br_json_get(doc, "inputs");
    if (inp && inp->type == BR_J_OBJ) {
        for (size_t i = 0; i < inp->len; i++) {
            if (inp->items[i]->type == BR_J_STR) br_kv_set(&opts->inputs, inp->keys[i], inp->items[i]->sval);
        }
    }
}

static void free_opts_kv(br_run_opts *opts) {
    br_kv_free(&opts->secrets);
    br_kv_free(&opts->vars);
    br_kv_free(&opts->inputs);
}

/* ---- FFI: br_cli_run ---- */
int32_t br_cli_run(const uint8_t *args_json, size_t args_len) {
    double wall0 = br_now_ms();
    br_run_opts opts;
    br_jval *doc = NULL;
    parse_opts_from_json(args_json, args_len, &opts, &doc);

    char raw_root[4096], repo_root[4096];
    if (opts.repo_root && *opts.repo_root) snprintf(raw_root, sizeof(raw_root), "%s", opts.repo_root);
    else if (!br_get_cwd(raw_root, sizeof(raw_root))) snprintf(raw_root, sizeof(raw_root), ".");
#ifdef _WIN32
    if (!_fullpath(repo_root, raw_root, sizeof(repo_root))) snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#else
    char *rp = realpath(raw_root, NULL);
    if (rp) { snprintf(repo_root, sizeof(repo_root), "%s", rp); free(rp); }
    else snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#endif

    br_strlist wfs; br_sl_init(&wfs);
    discover_workflows(opts.workflow_path, repo_root, &wfs);
    if (wfs.len == 0) {
        fprintf(stderr, "bloodrun: no workflow files found\n");
        br_sl_free(&wfs); free_opts_kv(&opts); br_json_free(doc);
        return 2;
    }

    int overall_exit = 0;
    br_strbuf json_rep; br_sb_init(&json_rep);
    if (opts.json_out) br_sb_append_str(&json_rep, "{\"workflows\":[");

    for (size_t wi = 0; wi < wfs.len; wi++) {
        br_workflow wf;
        char err[512] = {0};
        if (!br_workflow_load(wfs.items[wi], &wf, err, sizeof(err))) {
            fprintf(stderr, "bloodrun: %s\n", err);
            overall_exit = 1;
            continue;
        }
        if (!validate_dag(&wf, err, sizeof(err))) {
            fprintf(stderr, "bloodrun: %s\n", err);
            br_workflow_free(&wf);
            overall_exit = 1;
            continue;
        }

        dag_sched sched;
        memset(&sched, 0, sizeof(sched));
        sched.wf = &wf;
        sched.opts = &opts;
        snprintf(sched.repo_root, sizeof(sched.repo_root), "%s", repo_root);
        if (opts.cache_dir && *opts.cache_dir) snprintf(sched.cache_dir, sizeof(sched.cache_dir), "%s", opts.cache_dir);
        else br_default_cache_dir(sched.cache_dir, sizeof(sched.cache_dir));
        char rnd[17]; br_random_hex(rnd, 8);
        char tmp_root[2048]; br_temp_dir(tmp_root, sizeof(tmp_root));
        snprintf(sched.artifact_dir, sizeof(sched.artifact_dir), "%s%sbr-art-%s", tmp_root,
#ifdef _WIN32
            "\\",
#else
            "/",
#endif
            rnd);
        br_mkdir_p(sched.artifact_dir);
        compute_repo_fingerprint(repo_root, sched.repo_hash);

        sched.results = (job_run_result *)calloc(wf.job_count, sizeof(job_run_result));
        sched.selected = (bool *)calloc(wf.job_count, sizeof(bool));
        for (size_t i = 0; i < wf.job_count; i++) br_kv_init(&sched.results[i].outputs);
        select_job_with_deps(&wf, opts.job_filter, sched.selected);
        for (size_t i = 0; i < wf.job_count; i++) if (sched.selected[i]) sched.remaining++;

        if (sched.remaining == 0) {
            fprintf(stderr, "bloodrun: no matching jobs in %s\n", wfs.items[wi]);
            overall_exit = 2;
        } else {
            int nworkers = opts.workers > 0 ? opts.workers : detect_cpus();
            if ((size_t)nworkers > sched.remaining) nworkers = (int)sched.remaining;
            if (nworkers < 1) nworkers = 1;
            /* Automatically isolate per-job workspaces when multiple jobs execute concurrently! */
            sched.isolate_this_run = (opts.isolate_jobs && nworkers > 1 && sched.remaining > 1 && !opts.dry_run);

#ifdef _WIN32
            InitializeCriticalSection(&sched.mu);
            InitializeConditionVariable(&sched.cv);
            HANDLE *threads = (HANDLE *)calloc((size_t)nworkers, sizeof(HANDLE));
            for (int t = 0; t < nworkers; t++) threads[t] = CreateThread(NULL, 0, worker_thread, &sched, 0, NULL);
            for (int t = 0; t < nworkers; t++) {
                if (threads[t]) {
                    WaitForSingleObject(threads[t], INFINITE);
                    CloseHandle(threads[t]);
                }
            }
            free(threads);
            DeleteCriticalSection(&sched.mu);
#else
            pthread_mutex_init(&sched.mu, NULL);
            pthread_cond_init(&sched.cv, NULL);
            pthread_t *threads = (pthread_t *)calloc((size_t)nworkers, sizeof(pthread_t));
            int created = 0;
            for (int t = 0; t < nworkers; t++) {
                if (pthread_create(&threads[created], NULL, worker_thread, &sched) == 0) created++;
            }
            for (int t = 0; t < created; t++) pthread_join(threads[t], NULL);
            free(threads);
            pthread_cond_destroy(&sched.cv);
            pthread_mutex_destroy(&sched.mu);
#endif
        }

        double wf_ms = br_now_ms() - wall0;
        size_t passed = 0, failed = 0, skipped = 0, cached_steps = 0;

        if (opts.json_out) {
            if (wi > 0) br_sb_append_char(&json_rep, ',');
            br_sb_append_str(&json_rep, "{\"name\":");
            br_sb_append_json_str(&json_rep, wf.name, strlen(wf.name));
            br_sb_append_fmt(&json_rep, ",\"elapsed_ms\":%.2f,\"jobs\":[", wf_ms);
        } else if (!opts.quiet) {
            printf("bloodrun %s — %s (%zu jobs, %.1f ms wall)\n", BR_VERSION, wf.name, wf.job_count, wf_ms);
        }

        bool first_j = true;
        for (size_t i = 0; i < wf.job_count; i++) {
            if (!sched.selected[i]) continue;
            job_run_result *jr = &sched.results[i];
            const char *st_str = (jr->state == JS_SUCCESS) ? "success" :
                                 (jr->state == JS_SKIPPED) ? "skipped" : "failure";
            if (jr->state == JS_SUCCESS) passed++;
            else if (jr->state == JS_SKIPPED) skipped++;
            else { failed++; overall_exit = 1; }

            if (opts.json_out) {
                if (!first_j) br_sb_append_char(&json_rep, ',');
                first_j = false;
                br_sb_append_str(&json_rep, "{\"id\":");
                br_sb_append_json_str(&json_rep, wf.jobs[i].instance_id, strlen(wf.jobs[i].instance_id));
                br_sb_append_str(&json_rep, ",\"status\":");
                br_sb_append_json_str(&json_rep, st_str, strlen(st_str));
                br_sb_append_fmt(&json_rep, ",\"ms\":%.2f,\"error\":", jr->ms);
                br_sb_append_json_str(&json_rep, jr->error, strlen(jr->error));
                br_sb_append_str(&json_rep, ",\"outputs\":{");
                for (size_t o = 0; o < jr->outputs.len; o++) {
                    if (o) br_sb_append_char(&json_rep, ',');
                    br_sb_append_json_str(&json_rep, jr->outputs.items[o].key, strlen(jr->outputs.items[o].key));
                    br_sb_append_char(&json_rep, ':');
                    br_sb_append_json_str(&json_rep, jr->outputs.items[o].val, strlen(jr->outputs.items[o].val));
                }
                br_sb_append_str(&json_rep, "},\"steps\":[");
                for (size_t si = 0; si < jr->step_count; si++) {
                    if (si) br_sb_append_char(&json_rep, ',');
                    step_report *sr = &jr->steps[si];
                    if (sr->cached) cached_steps++;
                    br_sb_append_str(&json_rep, "{\"name\":");
                    br_sb_append_json_str(&json_rep, sr->name ? sr->name : "", sr->name ? strlen(sr->name) : 0);
                    br_sb_append_str(&json_rep, ",\"outcome\":");
                    const char *oc = sr->outcome ? sr->outcome : "skipped";
                    br_sb_append_json_str(&json_rep, oc, strlen(oc));
                    br_sb_append_fmt(&json_rep, ",\"ms\":%.2f,\"cached\":%s,\"native\":%s}",
                                     sr->ms, sr->cached ? "true" : "false", sr->native_action ? "true" : "false");
                }
                br_sb_append_str(&json_rep, "]}");
            } else if (!opts.quiet) {
                const char *badge = (jr->state == JS_SUCCESS) ? "PASS" :
                                    (jr->state == JS_SKIPPED) ? "SKIP" : "FAIL";
                printf("  [%s] %-28s (%.1f ms)\n", badge, wf.jobs[i].instance_id, jr->ms);
                for (size_t si = 0; si < jr->step_count; si++) {
                    step_report *sr = &jr->steps[si];
                    if (sr->cached) cached_steps++;
                    printf("        %-9s %-36s %.1f ms%s%s\n",
                           sr->outcome ? sr->outcome : "skipped",
                           sr->name ? sr->name : "",
                           sr->ms,
                           sr->cached ? " [cached]" : "",
                           sr->native_action ? " [native]" : "");
                }
                if (jr->error[0]) printf("        error: %s\n", jr->error);
            }
        }

        if (opts.json_out) {
            br_sb_append_fmt(&json_rep, "],\"passed\":%zu,\"failed\":%zu,\"skipped\":%zu,\"cached_steps\":%zu}",
                             passed, failed, skipped, cached_steps);
        } else if (!opts.quiet) {
            printf("Summary: %zu passed, %zu failed, %zu skipped%s (%.1f ms total)\n",
                   passed, failed, skipped, cached_steps ? " (cached hits)" : "", wf_ms);
        }

        for (size_t i = 0; i < wf.job_count; i++) {
            br_kv_free(&sched.results[i].outputs);
            for (size_t si = 0; si < sched.results[i].step_count; si++) {
                free(sched.results[i].steps[si].name);
                free(sched.results[i].steps[si].outcome);
            }
            free(sched.results[i].steps);
        }
        free(sched.results);
        free(sched.selected);
        br_rm_rf(sched.artifact_dir);
        br_workflow_free(&wf);
    }

    if (opts.json_out) {
        br_sb_append_fmt(&json_rep, "],\"total_ms\":%.2f,\"ok\":%s}\n",
                         br_now_ms() - wall0, overall_exit == 0 ? "true" : "false");
        fwrite(json_rep.data, 1, json_rep.len, stdout);
        fflush(stdout);
    }
    br_sb_free(&json_rep);
    br_sl_free(&wfs);
    free_opts_kv(&opts);
    br_json_free(doc);
    return overall_exit;
}

/* ---- FFI: br_cli_list ---- */
int32_t br_cli_list(const uint8_t *args_json, size_t args_len) {
    br_run_opts opts;
    br_jval *doc = NULL;
    parse_opts_from_json(args_json, args_len, &opts, &doc);

    char raw_root[4096], repo_root[4096];
    if (opts.repo_root && *opts.repo_root) snprintf(raw_root, sizeof(raw_root), "%s", opts.repo_root);
    else if (!br_get_cwd(raw_root, sizeof(raw_root))) snprintf(raw_root, sizeof(raw_root), ".");
#ifdef _WIN32
    if (!_fullpath(repo_root, raw_root, sizeof(repo_root))) snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#else
    char *rp = realpath(raw_root, NULL);
    if (rp) { snprintf(repo_root, sizeof(repo_root), "%s", rp); free(rp); }
    else snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#endif

    br_strlist wfs; br_sl_init(&wfs);
    discover_workflows(opts.workflow_path, repo_root, &wfs);
    if (wfs.len == 0) {
        fprintf(stderr, "bloodrun: no workflow files found\n");
        br_sl_free(&wfs); free_opts_kv(&opts); br_json_free(doc);
        return 2;
    }

    br_strbuf js; br_sb_init(&js);
    if (opts.json_out) br_sb_append_str(&js, "{\"workflows\":[");
    int rc = 0;
    for (size_t wi = 0; wi < wfs.len; wi++) {
        br_workflow wf;
        char err[512] = {0};
        if (!br_workflow_load(wfs.items[wi], &wf, err, sizeof(err))) {
            fprintf(stderr, "bloodrun: %s\n", err);
            rc = 1;
            continue;
        }
        if (opts.json_out) {
            if (wi > 0) br_sb_append_char(&js, ',');
            br_sb_append_str(&js, "{\"name\":");
            br_sb_append_json_str(&js, wf.name, strlen(wf.name));
            br_sb_append_str(&js, ",\"path\":");
            br_sb_append_json_str(&js, wf.path, strlen(wf.path));
            br_sb_append_str(&js, ",\"jobs\":[");
            for (size_t i = 0; i < wf.job_count; i++) {
                if (i) br_sb_append_char(&js, ',');
                br_sb_append_str(&js, "{\"id\":");
                br_sb_append_json_str(&js, wf.jobs[i].instance_id, strlen(wf.jobs[i].instance_id));
                br_sb_append_str(&js, ",\"name\":");
                br_sb_append_json_str(&js, wf.jobs[i].name, strlen(wf.jobs[i].name));
                br_sb_append_fmt(&js, ",\"steps\":%zu,\"needs\":[", wf.jobs[i].step_count);
                for (size_t n = 0; n < wf.jobs[i].needs.len; n++) {
                    if (n) br_sb_append_char(&js, ',');
                    br_sb_append_json_str(&js, wf.jobs[i].needs.items[n], strlen(wf.jobs[i].needs.items[n]));
                }
                br_sb_append_str(&js, "]}");
            }
            br_sb_append_str(&js, "]}");
        } else {
            printf("Workflow: %s (%s)\n", wf.name, wf.path);
            for (size_t i = 0; i < wf.job_count; i++) {
                printf("  - %-28s steps=%-2zu", wf.jobs[i].instance_id, wf.jobs[i].step_count);
                if (wf.jobs[i].needs.len > 0) {
                    printf(" needs=[");
                    for (size_t n = 0; n < wf.jobs[i].needs.len; n++) {
                        printf("%s%s", n ? "," : "", wf.jobs[i].needs.items[n]);
                    }
                    printf("]");
                }
                printf("\n");
            }
        }
        br_workflow_free(&wf);
    }
    if (opts.json_out) {
        br_sb_append_str(&js, "]}\n");
        fwrite(js.data, 1, js.len, stdout);
        fflush(stdout);
    }
    br_sb_free(&js);
    br_sl_free(&wfs);
    free_opts_kv(&opts);
    br_json_free(doc);
    return rc;
}

/* ---- FFI: br_cli_validate ---- */
int32_t br_cli_validate(const uint8_t *args_json, size_t args_len) {
    br_run_opts opts;
    br_jval *doc = NULL;
    parse_opts_from_json(args_json, args_len, &opts, &doc);

    char raw_root[4096], repo_root[4096];
    if (opts.repo_root && *opts.repo_root) snprintf(raw_root, sizeof(raw_root), "%s", opts.repo_root);
    else if (!br_get_cwd(raw_root, sizeof(raw_root))) snprintf(raw_root, sizeof(raw_root), ".");
#ifdef _WIN32
    if (!_fullpath(repo_root, raw_root, sizeof(repo_root))) snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#else
    char *rp = realpath(raw_root, NULL);
    if (rp) { snprintf(repo_root, sizeof(repo_root), "%s", rp); free(rp); }
    else snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#endif

    br_strlist wfs; br_sl_init(&wfs);
    discover_workflows(opts.workflow_path, repo_root, &wfs);
    if (wfs.len == 0) {
        fprintf(stderr, "bloodrun validate: no workflow files found\n");
        br_sl_free(&wfs); free_opts_kv(&opts); br_json_free(doc);
        return 2;
    }

    int rc = 0;
    for (size_t wi = 0; wi < wfs.len; wi++) {
        br_workflow wf;
        char err[512] = {0};
        if (!br_workflow_load(wfs.items[wi], &wf, err, sizeof(err))) {
            fprintf(stderr, "INVALID %s: %s\n", wfs.items[wi], err);
            rc = 1;
            continue;
        }
        if (!validate_dag(&wf, err, sizeof(err))) {
            fprintf(stderr, "INVALID %s: %s\n", wfs.items[wi], err);
            br_workflow_free(&wf);
            rc = 1;
            continue;
        }
        printf("VALID %s (%zu jobs)\n", wfs.items[wi], wf.job_count);
        br_workflow_free(&wf);
    }
    br_sl_free(&wfs);
    free_opts_kv(&opts);
    br_json_free(doc);
    return rc;
}

/* ---- FFI: br_cli_graph ---- */
int32_t br_cli_graph(const uint8_t *args_json, size_t args_len) {
    br_run_opts opts;
    br_jval *doc = NULL;
    parse_opts_from_json(args_json, args_len, &opts, &doc);

    char raw_root[4096], repo_root[4096];
    if (opts.repo_root && *opts.repo_root) snprintf(raw_root, sizeof(raw_root), "%s", opts.repo_root);
    else if (!br_get_cwd(raw_root, sizeof(raw_root))) snprintf(raw_root, sizeof(raw_root), ".");
#ifdef _WIN32
    if (!_fullpath(repo_root, raw_root, sizeof(repo_root))) snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#else
    char *rp = realpath(raw_root, NULL);
    if (rp) { snprintf(repo_root, sizeof(repo_root), "%s", rp); free(rp); }
    else snprintf(repo_root, sizeof(repo_root), "%s", raw_root);
#endif

    br_strlist wfs; br_sl_init(&wfs);
    discover_workflows(opts.workflow_path, repo_root, &wfs);
    if (wfs.len == 0) {
        fprintf(stderr, "bloodrun graph: no workflow files found\n");
        br_sl_free(&wfs); free_opts_kv(&opts); br_json_free(doc);
        return 2;
    }

    for (size_t wi = 0; wi < wfs.len; wi++) {
        br_workflow wf;
        char err[512] = {0};
        if (!br_workflow_load(wfs.items[wi], &wf, err, sizeof(err))) {
            fprintf(stderr, "bloodrun graph: %s\n", err);
            continue;
        }
        printf("flowchart LR\n");
        for (size_t i = 0; i < wf.job_count; i++) {
            printf("  %s[\"%s\"]\n", wf.jobs[i].id, wf.jobs[i].name);
            for (size_t n = 0; n < wf.jobs[i].needs.len; n++) {
                printf("  %s --> %s\n", wf.jobs[i].needs.items[n], wf.jobs[i].id);
            }
        }
        br_workflow_free(&wf);
    }
    br_sl_free(&wfs);
    free_opts_kv(&opts);
    br_json_free(doc);
    return 0;
}

/* ---- FFI: br_cli_cache ---- */
int32_t br_cli_cache(const uint8_t *args_json, size_t args_len) {
    br_jval *doc = br_json_parse((const char *)args_json, args_len);
    const char *action = br_json_str(doc, "action", "stats");
    const char *cdir_arg = br_json_str(doc, "cache_dir", NULL);
    char cache_dir[4096];
    if (cdir_arg && *cdir_arg) snprintf(cache_dir, sizeof(cache_dir), "%s", cdir_arg);
    else br_default_cache_dir(cache_dir, sizeof(cache_dir));

    int rc = 0;
    if (strcmp(action, "clear") == 0) {
        if (br_cache_clear(cache_dir)) printf("Cleared cache: %s\n", cache_dir);
        else { fprintf(stderr, "Failed to clear cache: %s\n", cache_dir); rc = 1; }
    } else {
        size_t entries = 0; uint64_t bytes = 0;
        br_cache_stats(cache_dir, &entries, &bytes);
        printf("Cache dir: %s\nEntries:   %zu\nSize:      %.2f KiB (%llu bytes)\n",
               cache_dir, entries, (double)bytes / 1024.0, (unsigned long long)bytes);
    }
    br_json_free(doc);
    return rc;
}

/* ---- FFI: br_cli_bench (built-in micro-benchmark) ---- */
int32_t br_cli_bench(const uint8_t *args_json, size_t args_len) {
    (void)args_json; (void)args_len;
    static const char *sample_wf =
        "name: Bench CI\n"
        "on: [push, pull_request]\n"
        "env:\n"
        "  NODE_ENV: test\n"
        "jobs:\n"
        "  lint:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo lint\n"
        "  build:\n"
        "    runs-on: ubuntu-latest\n"
        "    strategy:\n"
        "      matrix:\n"
        "        os: [linux, windows]\n"
        "        node: [20, 22, 24]\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo ${{ matrix.os }}-${{ matrix.node }}\n"
        "  deploy:\n"
        "    needs: [lint, build]\n"
        "    runs-on: ubuntu-latest\n"
        "    if: ${{ github.ref == 'refs/heads/main' && success() }}\n"
        "    steps:\n"
        "      - run: echo deploy\n";
    size_t slen = strlen(sample_wf);
    char err[256];
    const int iters = 1000;
    double t0 = br_now_ms();
    for (int i = 0; i < iters; i++) {
        br_ynode *n = br_yaml_parse(sample_wf, slen, err, sizeof(err));
        br_yaml_free(n);
    }
    double yaml_us = (br_now_ms() - t0) * 1000.0 / iters;

    br_expr_ctx ectx;
    br_expr_ctx_init(&ectx);
    br_kv_set(&ectx.github, "ref", "refs/heads/main");
    br_kv_set(&ectx.matrix, "os", "linux");
    br_kv_set(&ectx.matrix, "node", "24");
    t0 = br_now_ms();
    for (int i = 0; i < iters * 10; i++) {
        bool tr = false;
        br_expr_eval("github.ref == 'refs/heads/main' && contains(matrix.os, 'lin') && matrix.node == '24'",
                     &ectx, NULL, &tr, NULL, err, sizeof(err));
    }
    double expr_us = (br_now_ms() - t0) * 1000.0 / (iters * 10);
    br_expr_ctx_free(&ectx);

    printf("bloodrun %s micro-benchmark:\n", BR_VERSION);
    printf("  YAML workflow parse (3 jobs, 6-way matrix): %.2f us/parse (%.0f parses/sec)\n", yaml_us, 1e6 / yaml_us);
    printf("  Expression eval (${{ ... }}):               %.2f us/eval  (%.0f evals/sec)\n", expr_us, 1e6 / expr_us);
    return 0;
}
