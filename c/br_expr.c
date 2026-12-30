#include "br_core.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#endif

/* ============================================================================
 * GitHub Actions Expression Engine (${{ ... }}) — br_expr.c
 * Supports:
 *   - Literals: null, true, false, numbers (int/float/hex), 'single-quoted' ('' escape)
 *   - Contexts: github, env, vars, secrets, runner, inputs, matrix, strategy, job, steps, needs
 *   - Property access: a.b.c, a['b'], a[0]
 *   - Operators: !, ==, !=, <, <=, >, >=, &&, ||, (...)
 *   - Functions: contains, startsWith, endsWith, format, join, toJSON, fromJSON,
 *                hashFiles, success, failure, always, cancelled
 * ============================================================================ */

void br_expr_ctx_init(br_expr_ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    br_kv_init(&ctx->github);
    br_kv_init(&ctx->env);
    br_kv_init(&ctx->vars);
    br_kv_init(&ctx->secrets);
    br_kv_init(&ctx->runner);
    br_kv_init(&ctx->inputs);
    br_kv_init(&ctx->matrix);
    br_kv_init(&ctx->strategy);
    br_kv_init(&ctx->job);
    br_kv_init(&ctx->steps);
    br_kv_init(&ctx->needs);
}

void br_expr_ctx_free(br_expr_ctx *ctx) {
    br_kv_free(&ctx->github);
    br_kv_free(&ctx->env);
    br_kv_free(&ctx->vars);
    br_kv_free(&ctx->secrets);
    br_kv_free(&ctx->runner);
    br_kv_free(&ctx->inputs);
    br_kv_free(&ctx->matrix);
    br_kv_free(&ctx->strategy);
    br_kv_free(&ctx->job);
    br_kv_free(&ctx->steps);
    br_kv_free(&ctx->needs);
    free(ctx->workspace);
    ctx->workspace = NULL;
}

typedef enum {
    EV_NULL = 0,
    EV_BOOL,
    EV_NUM,
    EV_STR,
    EV_JSON /* serialized JSON array/object (e.g. from fromJSON or context object) */
} ev_type;

typedef struct {
    ev_type type;
    bool    bval;
    double  nval;
    char   *sval;
} eval_val;

static eval_val ev_null(void) { eval_val v = { EV_NULL, false, 0.0, NULL }; return v; }
static eval_val ev_bool(bool b) { eval_val v = { EV_BOOL, b, 0.0, NULL }; return v; }
static eval_val ev_num(double d) { eval_val v = { EV_NUM, false, d, NULL }; return v; }
static eval_val ev_str(const char *s) { eval_val v = { EV_STR, false, 0.0, br_strdup(s ? s : "") }; return v; }
static eval_val ev_json(const char *s) { eval_val v = { EV_JSON, false, 0.0, br_strdup(s ? s : "null") }; return v; }
static void ev_free(eval_val *v) { free(v->sval); v->sval = NULL; v->type = EV_NULL; }

static bool ev_truthy(const eval_val *v) {
    switch (v->type) {
        case EV_NULL: return false;
        case EV_BOOL: return v->bval;
        case EV_NUM:  return v->nval != 0.0 && !isnan(v->nval);
        case EV_STR:  return v->sval && v->sval[0] != '\0';
        case EV_JSON: return v->sval && strcmp(v->sval, "null") != 0 && strcmp(v->sval, "false") != 0 && v->sval[0] != '\0';
    }
    return false;
}

static void ev_to_str(const eval_val *v, br_strbuf *sb) {
    switch (v->type) {
        case EV_NULL: break;
        case EV_BOOL: br_sb_append_str(sb, v->bval ? "true" : "false"); break;
        case EV_NUM:
            if (isnan(v->nval)) br_sb_append_str(sb, "NaN");
            else br_sb_append_fmt(sb, "%.15g", v->nval);
            break;
        case EV_STR:  if (v->sval) br_sb_append_str(sb, v->sval); break;
        case EV_JSON: if (v->sval) br_sb_append_str(sb, v->sval); break;
    }
}

static double ev_to_num(const eval_val *v) {
    switch (v->type) {
        case EV_NULL: return 0.0;
        case EV_BOOL: return v->bval ? 1.0 : 0.0;
        case EV_NUM:  return v->nval;
        case EV_STR: {
            if (!v->sval || !*v->sval) return 0.0;
            char *end = NULL;
            double d = strtod(v->sval, &end);
            while (end && (*end == ' ' || *end == '\t')) end++;
            if (end && *end == '\0') return d;
            return NAN;
        }
        case EV_JSON: return NAN;
    }
    return 0.0;
}

static bool ev_equal(const eval_val *a, const eval_val *b) {
    if (a->type == EV_STR && b->type == EV_STR) {
        return br_strcasecmp(a->sval ? a->sval : "", b->sval ? b->sval : "") == 0;
    }
    if (a->type == EV_NULL && b->type == EV_NULL) return true;
    if (a->type == EV_BOOL && b->type == EV_BOOL) return a->bval == b->bval;
    if (a->type == EV_NUM && b->type == EV_NUM) return a->nval == b->nval;
    /* GitHub Actions coerces strings/bools/numbers on equality */
    if ((a->type == EV_STR && b->type == EV_BOOL) || (a->type == EV_BOOL && b->type == EV_STR)) {
        const char *s = (a->type == EV_STR) ? a->sval : b->sval;
        bool bv = (a->type == EV_BOOL) ? a->bval : b->bval;
        if (s && br_strcasecmp(s, "true") == 0) return bv == true;
        if (s && br_strcasecmp(s, "false") == 0) return bv == false;
    }
    if (a->type == EV_NULL || b->type == EV_NULL) {
        const eval_val *other = (a->type == EV_NULL) ? b : a;
        if (other->type == EV_STR) return !other->sval || other->sval[0] == '\0';
        return false;
    }
    double na = ev_to_num(a), nb = ev_to_num(b);
    if (!isnan(na) && !isnan(nb)) return na == nb;
    br_strbuf sa, sb;
    br_sb_init(&sa); br_sb_init(&sb);
    ev_to_str(a, &sa); ev_to_str(b, &sb);
    bool eq = br_strcasecmp(sa.data ? sa.data : "", sb.data ? sb.data : "") == 0;
    br_sb_free(&sa); br_sb_free(&sb);
    return eq;
}

static int ev_compare(const eval_val *a, const eval_val *b) {
    if (a->type == EV_STR && b->type == EV_STR) {
        return br_strcasecmp(a->sval ? a->sval : "", b->sval ? b->sval : "");
    }
    double na = ev_to_num(a), nb = ev_to_num(b);
    if (!isnan(na) && !isnan(nb)) {
        if (na < nb) return -1;
        if (na > nb) return 1;
        return 0;
    }
    br_strbuf sa, sb;
    br_sb_init(&sa); br_sb_init(&sb);
    ev_to_str(a, &sa); ev_to_str(b, &sb);
    int r = br_strcasecmp(sa.data ? sa.data : "", sb.data ? sb.data : "");
    br_sb_free(&sa); br_sb_free(&sb);
    return r;
}

/* Simple glob matcher supporting `*`, `**`, `?` */
static bool br_glob_match(const char *pat, const char *str) {
    while (*pat) {
        if (pat[0] == '*' && pat[1] == '*') {
            pat += 2;
            if (*pat == '/' || *pat == '\\') pat++;
            if (*pat == '\0') return true;
            for (const char *p = str; *p; p++) {
                if (br_glob_match(pat, p)) return true;
            }
            return br_glob_match(pat, "");
        } else if (*pat == '*') {
            pat++;
            if (*pat == '\0') return strchr(str, '/') == NULL;
            for (const char *p = str; *p && *p != '/'; p++) {
                if (br_glob_match(pat, p)) return true;
            }
            return br_glob_match(pat, str + strcspn(str, "/"));
        } else if (*pat == '?') {
            if (*str == '\0' || *str == '/') return false;
            pat++; str++;
        } else {
            char pc = (*pat == '\\') ? '/' : *pat;
            char sc = (*str == '\\') ? '/' : *str;
            if (pc != sc) return false;
            pat++; str++;
        }
    }
    return *str == '\0';
}

static void collect_files_recursive(const char *root, const char *rel, br_strlist *out) {
    char full[4096];
    if (rel && *rel) br_path_join(full, sizeof(full), root, rel);
    else snprintf(full, sizeof(full), "%s", root);
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", full);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (strcmp(fd.cFileName, ".git") == 0 || strcmp(fd.cFileName, "node_modules") == 0 || strcmp(fd.cFileName, ".bloodrun") == 0) continue;
        char nrel[4096];
        if (rel && *rel) snprintf(nrel, sizeof(nrel), "%s/%s", rel, fd.cFileName);
        else snprintf(nrel, sizeof(nrel), "%s", fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            collect_files_recursive(root, nrel, out);
        } else {
            br_sl_push(out, nrel);
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(full);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, "node_modules") == 0 || strcmp(de->d_name, ".bloodrun") == 0) continue;
        char nrel[4096];
        if (rel && *rel) snprintf(nrel, sizeof(nrel), "%s/%s", rel, de->d_name);
        else snprintf(nrel, sizeof(nrel), "%s", de->d_name);
        char child[4096];
        snprintf(child, sizeof(child), "%s/%s", full, de->d_name);
        struct stat st;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) collect_files_recursive(root, nrel, out);
        else if (S_ISREG(st.st_mode)) br_sl_push(out, nrel);
    }
    closedir(d);
#endif
}

static int cmp_str_ptr(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static eval_val fn_hash_files(const char *workspace, eval_val *args, size_t nargs) {
    if (!workspace || !*workspace || nargs == 0) return ev_str("");
    br_strlist all; br_sl_init(&all);
    collect_files_recursive(workspace, "", &all);
    if (all.len > 1) qsort(all.items, all.len, sizeof(char *), cmp_str_ptr);
    br_sha256_ctx outer;
    br_sha256_init(&outer);
    size_t matched = 0;
    for (size_t i = 0; i < all.len; i++) {
        bool inc = false;
        for (size_t a = 0; a < nargs; a++) {
            br_strbuf ps; br_sb_init(&ps);
            ev_to_str(&args[a], &ps);
            const char *p = ps.data ? ps.data : "";
            bool neg = (*p == '!');
            if (neg) p++;
            if (br_glob_match(p, all.items[i])) inc = !neg;
            br_sb_free(&ps);
        }
        if (inc) {
            char full[4096];
            br_path_join(full, sizeof(full), workspace, all.items[i]);
            char fhex[65];
            if (br_sha256_file(full, fhex)) {
                uint8_t raw[32];
                for (int k = 0; k < 32; k++) {
                    unsigned byte = 0;
                    sscanf(fhex + k * 2, "%2x", &byte);
                    raw[k] = (uint8_t)byte;
                }
                br_sha256_update(&outer, raw, 32);
                matched++;
            }
        }
    }
    br_sl_free(&all);
    if (matched == 0) return ev_str("");
    uint8_t h[32]; char hex[65];
    br_sha256_final(&outer, h);
    br_hex_encode(h, 32, hex);
    return ev_str(hex);
}

typedef struct {
    const char        *s;
    size_t             len;
    size_t             pos;
    const br_expr_ctx *ctx;
    bool               has_status;
    bool               failed;
    char              *err;
    size_t             err_cap;
    int                depth;
} ep_state;

static void ep_err(ep_state *p, const char *msg) {
    if (p->failed) return;
    p->failed = true;
    if (p->err && p->err_cap) snprintf(p->err, p->err_cap, "expr error at %zu: %s", p->pos, msg);
}

static void ep_ws(ep_state *p) {
    while (p->pos < p->len && (p->s[p->pos] == ' ' || p->s[p->pos] == '\t' || p->s[p->pos] == '\r' || p->s[p->pos] == '\n')) p->pos++;
}

static bool ep_match(ep_state *p, const char *tok) {
    ep_ws(p);
    size_t n = strlen(tok);
    if (p->pos + n <= p->len && memcmp(p->s + p->pos, tok, n) == 0) {
        p->pos += n;
        return true;
    }
    return false;
}

static eval_val ep_or(ep_state *p);

static const br_kvmap *resolve_root_kv(const br_expr_ctx *ctx, const char *name) {
    if (br_strcasecmp(name, "github") == 0)   return &ctx->github;
    if (br_strcasecmp(name, "env") == 0)      return &ctx->env;
    if (br_strcasecmp(name, "vars") == 0)     return &ctx->vars;
    if (br_strcasecmp(name, "secrets") == 0)  return &ctx->secrets;
    if (br_strcasecmp(name, "runner") == 0)   return &ctx->runner;
    if (br_strcasecmp(name, "inputs") == 0)   return &ctx->inputs;
    if (br_strcasecmp(name, "matrix") == 0)   return &ctx->matrix;
    if (br_strcasecmp(name, "strategy") == 0) return &ctx->strategy;
    if (br_strcasecmp(name, "job") == 0)      return &ctx->job;
    if (br_strcasecmp(name, "steps") == 0)    return &ctx->steps;
    if (br_strcasecmp(name, "needs") == 0)    return &ctx->needs;
    return NULL;
}

static char *kv_to_json(const br_kvmap *m) {
    br_strbuf sb; br_sb_init(&sb);
    br_sb_append_char(&sb, '{');
    for (size_t i = 0; i < m->len; i++) {
        if (i) br_sb_append_char(&sb, ',');
        br_sb_append_json_str(&sb, m->items[i].key, strlen(m->items[i].key));
        br_sb_append_char(&sb, ':');
        br_sb_append_json_str(&sb, m->items[i].val, strlen(m->items[i].val));
    }
    br_sb_append_char(&sb, '}');
    return br_sb_take(&sb);
}

static eval_val eval_call(ep_state *p, const char *fname, eval_val *args, size_t nargs) {
    if (br_strcasecmp(fname, "success") == 0) {
        p->has_status = true;
        return ev_bool(!p->ctx->job_failed && !p->ctx->job_cancelled);
    }
    if (br_strcasecmp(fname, "failure") == 0) {
        p->has_status = true;
        return ev_bool(p->ctx->job_failed);
    }
    if (br_strcasecmp(fname, "always") == 0) {
        p->has_status = true;
        return ev_bool(true);
    }
    if (br_strcasecmp(fname, "cancelled") == 0) {
        p->has_status = true;
        return ev_bool(p->ctx->job_cancelled);
    }
    if (br_strcasecmp(fname, "contains") == 0) {
        if (nargs < 2) return ev_bool(false);
        if (args[0].type == EV_JSON && args[0].sval && args[0].sval[0] == '[') {
            br_jval *arr = br_json_parse(args[0].sval, strlen(args[0].sval));
            bool found = false;
            if (arr && arr->type == BR_J_ARR) {
                br_strbuf needle; br_sb_init(&needle);
                ev_to_str(&args[1], &needle);
                for (size_t i = 0; i < arr->len; i++) {
                    br_strbuf el; br_sb_init(&el);
                    if (arr->items[i]->type == BR_J_STR) br_sb_append_str(&el, arr->items[i]->sval);
                    else br_json_serialize(arr->items[i], &el);
                    if (br_strcasecmp(el.data ? el.data : "", needle.data ? needle.data : "") == 0) found = true;
                    br_sb_free(&el);
                    if (found) break;
                }
                br_sb_free(&needle);
            }
            br_json_free(arr);
            return ev_bool(found);
        }
        br_strbuf hay, ned; br_sb_init(&hay); br_sb_init(&ned);
        ev_to_str(&args[0], &hay); ev_to_str(&args[1], &ned);
        const char *h = hay.data ? hay.data : "";
        const char *n = ned.data ? ned.data : "";
        size_t hl = strlen(h), nl = strlen(n);
        bool found = (nl == 0);
        for (size_t i = 0; !found && i + nl <= hl; i++) {
            if (br_strncasecmp(h + i, n, nl) == 0) found = true;
        }
        br_sb_free(&hay); br_sb_free(&ned);
        return ev_bool(found);
    }
    if (br_strcasecmp(fname, "startsWith") == 0) {
        if (nargs < 2) return ev_bool(false);
        br_strbuf a, b; br_sb_init(&a); br_sb_init(&b);
        ev_to_str(&args[0], &a); ev_to_str(&args[1], &b);
        bool ok = b.len <= a.len && br_strncasecmp(a.data ? a.data : "", b.data ? b.data : "", b.len) == 0;
        br_sb_free(&a); br_sb_free(&b);
        return ev_bool(ok);
    }
    if (br_strcasecmp(fname, "endsWith") == 0) {
        if (nargs < 2) return ev_bool(false);
        br_strbuf a, b; br_sb_init(&a); br_sb_init(&b);
        ev_to_str(&args[0], &a); ev_to_str(&args[1], &b);
        bool ok = b.len <= a.len && br_strncasecmp((a.data ? a.data : "") + (a.len - b.len), b.data ? b.data : "", b.len) == 0;
        br_sb_free(&a); br_sb_free(&b);
        return ev_bool(ok);
    }
    if (br_strcasecmp(fname, "format") == 0) {
        if (nargs == 0) return ev_str("");
        br_strbuf fmt, out; br_sb_init(&fmt); br_sb_init(&out);
        ev_to_str(&args[0], &fmt);
        const char *f = fmt.data ? fmt.data : "";
        for (size_t i = 0; f[i]; i++) {
            if (f[i] == '{' && f[i + 1] == '{') { br_sb_append_char(&out, '{'); i++; continue; }
            if (f[i] == '}' && f[i + 1] == '}') { br_sb_append_char(&out, '}'); i++; continue; }
            if (f[i] == '{' && isdigit((unsigned char)f[i + 1])) {
                size_t j = i + 1;
                unsigned idx = 0;
                while (isdigit((unsigned char)f[j])) { idx = idx * 10 + (unsigned)(f[j] - '0'); j++; }
                if (f[j] == '}' && idx + 1 < nargs) {
                    ev_to_str(&args[idx + 1], &out);
                    i = j;
                    continue;
                }
            }
            br_sb_append_char(&out, f[i]);
        }
        br_sb_free(&fmt);
        eval_val r = ev_str(out.data ? out.data : "");
        br_sb_free(&out);
        return r;
    }
    if (br_strcasecmp(fname, "join") == 0) {
        if (nargs == 0) return ev_str("");
        br_strbuf sep; br_sb_init(&sep);
        if (nargs >= 2) ev_to_str(&args[1], &sep);
        else br_sb_append_char(&sep, ',');
        br_strbuf out; br_sb_init(&out);
        if (args[0].type == EV_JSON && args[0].sval && args[0].sval[0] == '[') {
            br_jval *arr = br_json_parse(args[0].sval, strlen(args[0].sval));
            if (arr && arr->type == BR_J_ARR) {
                for (size_t i = 0; i < arr->len; i++) {
                    if (i) br_sb_append(&out, sep.data ? sep.data : ",", sep.len);
                    if (arr->items[i]->type == BR_J_STR) br_sb_append_str(&out, arr->items[i]->sval);
                    else br_json_serialize(arr->items[i], &out);
                }
            }
            br_json_free(arr);
        } else {
            ev_to_str(&args[0], &out);
        }
        br_sb_free(&sep);
        eval_val r = ev_str(out.data ? out.data : "");
        br_sb_free(&out);
        return r;
    }
    if (br_strcasecmp(fname, "toJSON") == 0) {
        if (nargs == 0) return ev_str("null");
        br_strbuf out; br_sb_init(&out);
        if (args[0].type == EV_JSON) br_sb_append_str(&out, args[0].sval ? args[0].sval : "null");
        else if (args[0].type == EV_NULL) br_sb_append_str(&out, "null");
        else if (args[0].type == EV_BOOL) br_sb_append_str(&out, args[0].bval ? "true" : "false");
        else if (args[0].type == EV_NUM) br_sb_append_fmt(&out, "%.15g", args[0].nval);
        else br_sb_append_json_str(&out, args[0].sval ? args[0].sval : "", args[0].sval ? strlen(args[0].sval) : 0);
        eval_val r = ev_str(out.data ? out.data : "null");
        br_sb_free(&out);
        return r;
    }
    if (br_strcasecmp(fname, "fromJSON") == 0) {
        if (nargs == 0) return ev_null();
        br_strbuf s; br_sb_init(&s);
        ev_to_str(&args[0], &s);
        br_jval *jv = br_json_parse(s.data ? s.data : "", s.len);
        br_sb_free(&s);
        if (!jv) return ev_null();
        eval_val r = ev_null();
        if (jv->type == BR_J_BOOL) r = ev_bool(jv->bval);
        else if (jv->type == BR_J_NUM) r = ev_num(jv->nval);
        else if (jv->type == BR_J_STR) r = ev_str(jv->sval);
        else if (jv->type == BR_J_ARR || jv->type == BR_J_OBJ) {
            br_strbuf js; br_sb_init(&js);
            br_json_serialize(jv, &js);
            r = ev_json(js.data ? js.data : "null");
            br_sb_free(&js);
        }
        br_json_free(jv);
        return r;
    }
    if (br_strcasecmp(fname, "hashFiles") == 0) {
        return fn_hash_files(p->ctx->workspace, args, nargs);
    }
    ep_err(p, "unknown function");
    return ev_null();
}

static eval_val resolve_path_lookup(const br_expr_ctx *ctx, const char *root, const br_strlist *parts) {
    const br_kvmap *kv = resolve_root_kv(ctx, root);
    if (!kv) return ev_null();
    if (parts->len == 0) {
        char *j = kv_to_json(kv);
        eval_val r = ev_json(j);
        free(j);
        return r;
    }
    /* Join parts with '.' for flat lookup (handles steps.id.outputs.k and needs.id.result) */
    br_strbuf joined; br_sb_init(&joined);
    for (size_t i = 0; i < parts->len; i++) {
        if (i) br_sb_append_char(&joined, '.');
        br_sb_append_str(&joined, parts->items[i]);
    }
    const char *v = br_kv_get_ci(kv, joined.data);
    br_sb_free(&joined);
    if (!v) return ev_null();
    return ev_str(v);
}

static eval_val ep_primary(ep_state *p) {
    if (p->failed || p->depth > 48) return ev_null();
    ep_ws(p);
    if (p->pos >= p->len) { ep_err(p, "unexpected end of expression"); return ev_null(); }
    char c = p->s[p->pos];

    /* Parenthesized expression */
    if (c == '(') {
        p->pos++;
        p->depth++;
        eval_val v = ep_or(p);
        p->depth--;
        if (!ep_match(p, ")")) ep_err(p, "expected ')'");
        return v;
    }

    /* Single-quoted string literal ('...' with '' escape) */
    if (c == '\'') {
        p->pos++;
        br_strbuf sb; br_sb_init(&sb);
        bool closed = false;
        while (p->pos < p->len) {
            if (p->s[p->pos] == '\'') {
                if (p->pos + 1 < p->len && p->s[p->pos + 1] == '\'') {
                    br_sb_append_char(&sb, '\'');
                    p->pos += 2;
                } else {
                    p->pos++;
                    closed = true;
                    break;
                }
            } else {
                br_sb_append_char(&sb, p->s[p->pos++]);
            }
        }
        if (!closed) { br_sb_free(&sb); ep_err(p, "unterminated string literal"); return ev_null(); }
        eval_val r = ev_str(sb.data ? sb.data : "");
        br_sb_free(&sb);
        return r;
    }

    /* Number literal */
    if (isdigit((unsigned char)c) || (c == '-' && p->pos + 1 < p->len && isdigit((unsigned char)p->s[p->pos + 1]))) {
        char *end = NULL;
        double d = strtod(p->s + p->pos, &end);
        if (end && end > p->s + p->pos) {
            p->pos = (size_t)(end - p->s);
            return ev_num(d);
        }
    }

    /* Identifier, literal keyword, function call, or context dereference */
    if (isalpha((unsigned char)c) || c == '_') {
        size_t start = p->pos;
        while (p->pos < p->len && (isalnum((unsigned char)p->s[p->pos]) || p->s[p->pos] == '_' || p->s[p->pos] == '-')) p->pos++;
        char *ident = br_strndup(p->s + start, p->pos - start);
        ep_ws(p);
        if (p->pos < p->len && p->s[p->pos] == '(') {
            /* Function call */
            p->pos++;
            eval_val args[16];
            size_t nargs = 0;
            ep_ws(p);
            if (p->pos < p->len && p->s[p->pos] == ')') {
                p->pos++;
            } else {
                while (p->pos < p->len && !p->failed) {
                    if (nargs < 16) {
                        p->depth++;
                        args[nargs++] = ep_or(p);
                        p->depth--;
                    } else {
                        eval_val drop = ep_or(p); ev_free(&drop);
                    }
                    ep_ws(p);
                    if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
                    if (p->pos < p->len && p->s[p->pos] == ')') { p->pos++; break; }
                    ep_err(p, "expected ',' or ')' in function call");
                    break;
                }
            }
            eval_val res = p->failed ? ev_null() : eval_call(p, ident, args, nargs);
            for (size_t i = 0; i < nargs; i++) ev_free(&args[i]);
            free(ident);
            /* Support trailing property/index dereference on JSON result (e.g. fromJSON(...).a) */
            while (!p->failed && res.type == EV_JSON && res.sval) {
                ep_ws(p);
                char *prop = NULL;
                int arr_idx = -1;
                if (p->pos < p->len && p->s[p->pos] == '.') {
                    p->pos++;
                    size_t ps = p->pos;
                    while (p->pos < p->len && (isalnum((unsigned char)p->s[p->pos]) || p->s[p->pos] == '_' || p->s[p->pos] == '-')) p->pos++;
                    prop = br_strndup(p->s + ps, p->pos - ps);
                } else if (p->pos < p->len && p->s[p->pos] == '[') {
                    p->pos++;
                    eval_val idxv = ep_or(p);
                    if (!ep_match(p, "]")) { ev_free(&idxv); ep_err(p, "expected ']'"); break; }
                    if (idxv.type == EV_NUM) arr_idx = (int)idxv.nval;
                    else { br_strbuf sb; br_sb_init(&sb); ev_to_str(&idxv, &sb); prop = br_sb_take(&sb); }
                    ev_free(&idxv);
                } else break;
                br_jval *jv = br_json_parse(res.sval, strlen(res.sval));
                ev_free(&res);
                const br_jval *child = NULL;
                if (jv && prop && jv->type == BR_J_OBJ) child = br_json_get(jv, prop);
                else if (jv && arr_idx >= 0 && jv->type == BR_J_ARR && (size_t)arr_idx < jv->len) child = jv->items[arr_idx];
                if (!child) res = ev_null();
                else if (child->type == BR_J_STR) res = ev_str(child->sval);
                else if (child->type == BR_J_BOOL) res = ev_bool(child->bval);
                else if (child->type == BR_J_NUM) res = ev_num(child->nval);
                else if (child->type == BR_J_NULL) res = ev_null();
                else { br_strbuf js; br_sb_init(&js); br_json_serialize(child, &js); res = ev_json(js.data); br_sb_free(&js); }
                br_json_free(jv);
                free(prop);
            }
            return res;
        }
        /* Keywords */
        if (br_strcasecmp(ident, "true") == 0)  { free(ident); return ev_bool(true); }
        if (br_strcasecmp(ident, "false") == 0) { free(ident); return ev_bool(false); }
        if (br_strcasecmp(ident, "null") == 0)  { free(ident); return ev_null(); }
        /* Property / index chain on context */
        br_strlist parts; br_sl_init(&parts);
        while (!p->failed) {
            ep_ws(p);
            if (p->pos < p->len && p->s[p->pos] == '.') {
                p->pos++;
                size_t ps = p->pos;
                while (p->pos < p->len && (isalnum((unsigned char)p->s[p->pos]) || p->s[p->pos] == '_' || p->s[p->pos] == '-' || p->s[p->pos] == '*')) p->pos++;
                br_sl_push_n(&parts, p->s + ps, p->pos - ps);
            } else if (p->pos < p->len && p->s[p->pos] == '[') {
                p->pos++;
                p->depth++;
                eval_val idxv = ep_or(p);
                p->depth--;
                if (!ep_match(p, "]")) { ev_free(&idxv); ep_err(p, "expected ']'"); break; }
                br_strbuf sb; br_sb_init(&sb);
                ev_to_str(&idxv, &sb);
                br_sl_push(&parts, sb.data ? sb.data : "");
                br_sb_free(&sb);
                ev_free(&idxv);
            } else {
                break;
            }
        }
        eval_val res = resolve_path_lookup(p->ctx, ident, &parts);
        br_sl_free(&parts);
        free(ident);
        return res;
    }

    ep_err(p, "unexpected token");
    return ev_null();
}

static eval_val ep_unary(ep_state *p) {
    if (p->failed || p->depth > 48) { ep_err(p, "expression nesting depth exceeded"); return ev_null(); }
    ep_ws(p);
    if (p->pos < p->len && p->s[p->pos] == '!') {
        p->pos++;
        p->depth++;
        eval_val v = ep_unary(p);
        p->depth--;
        bool t = ev_truthy(&v);
        ev_free(&v);
        return ev_bool(!t);
    }
    return ep_primary(p);
}

static eval_val ep_cmp(ep_state *p) {
    eval_val left = ep_unary(p);
    while (!p->failed) {
        int op = 0;
        if (ep_match(p, "<=")) op = 1;
        else if (ep_match(p, ">=")) op = 2;
        else if (ep_match(p, "<")) op = 3;
        else if (ep_match(p, ">")) op = 4;
        else break;
        eval_val right = ep_unary(p);
        int c = ev_compare(&left, &right);
        ev_free(&left); ev_free(&right);
        bool b = (op == 1) ? (c <= 0) : (op == 2) ? (c >= 0) : (op == 3) ? (c < 0) : (c > 0);
        left = ev_bool(b);
    }
    return left;
}

static eval_val ep_eq(ep_state *p) {
    eval_val left = ep_cmp(p);
    while (!p->failed) {
        int op = 0;
        if (ep_match(p, "==")) op = 1;
        else if (ep_match(p, "!=")) op = 2;
        else break;
        eval_val right = ep_cmp(p);
        bool eq = ev_equal(&left, &right);
        ev_free(&left); ev_free(&right);
        left = ev_bool(op == 1 ? eq : !eq);
    }
    return left;
}

static eval_val ep_and(ep_state *p) {
    eval_val left = ep_eq(p);
    while (!p->failed && ep_match(p, "&&")) {
        eval_val right = ep_eq(p);
        if (!ev_truthy(&left)) {
            ev_free(&right);
        } else {
            ev_free(&left);
            left = right;
        }
    }
    return left;
}

static eval_val ep_or(ep_state *p) {
    eval_val left = ep_and(p);
    while (!p->failed && ep_match(p, "||")) {
        eval_val right = ep_and(p);
        if (ev_truthy(&left)) {
            ev_free(&right);
        } else {
            ev_free(&left);
            left = right;
        }
    }
    return left;
}

bool br_expr_eval(const char *expr, const br_expr_ctx *ctx, br_strbuf *out_str, bool *out_truthy, bool *out_has_status, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!expr) {
        if (out_truthy) *out_truthy = false;
        if (out_has_status) *out_has_status = false;
        return true;
    }
    ep_state st = { expr, strlen(expr), 0, ctx, false, false, err, err_cap, 0 };
    eval_val v = ep_or(&st);
    ep_ws(&st);
    if (!st.failed && st.pos < st.len) {
        ep_err(&st, "trailing unexpected tokens");
    }
    if (st.failed) {
        ev_free(&v);
        return false;
    }
    if (out_str) ev_to_str(&v, out_str);
    if (out_truthy) *out_truthy = ev_truthy(&v);
    if (out_has_status) *out_has_status = st.has_status;
    ev_free(&v);
    return true;
}

bool br_expr_interpolate(const char *tmpl, const br_expr_ctx *ctx, br_strbuf *out, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!tmpl) return true;
    size_t len = strlen(tmpl);
    size_t i = 0;
    while (i < len) {
        if (i + 2 < len && tmpl[i] == '$' && tmpl[i + 1] == '{' && tmpl[i + 2] == '{') {
            size_t start = i + 3;
            size_t j = start;
            bool in_sq = false;
            bool found = false;
            while (j + 1 < len) {
                if (in_sq) {
                    if (tmpl[j] == '\'') {
                        if (j + 1 < len && tmpl[j + 1] == '\'') { j += 2; continue; }
                        in_sq = false;
                    }
                    j++;
                } else {
                    if (tmpl[j] == '\'') { in_sq = true; j++; continue; }
                    if (tmpl[j] == '}' && tmpl[j + 1] == '}') { found = true; break; }
                    j++;
                }
            }
            if (!found) {
                if (err && err_cap) snprintf(err, err_cap, "unclosed '${{' expression");
                return false;
            }
            char *sub = br_strndup(tmpl + start, j - start);
            bool ok = br_expr_eval(sub, ctx, out, NULL, NULL, err, err_cap);
            free(sub);
            if (!ok) return false;
            i = j + 2;
        } else {
            br_sb_append_char(out, tmpl[i++]);
        }
    }
    return true;
}

bool br_expr_eval_if(const char *cond, const br_expr_ctx *ctx, bool *out_should_run, char *err, size_t err_cap) {
    if (!cond || !*cond) {
        *out_should_run = (!ctx->job_failed && !ctx->job_cancelled);
        return true;
    }
    /* Strip optional outer ${{ ... }} */
    const char *s = cond;
    while (*s == ' ' || *s == '\t') s++;
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t')) len--;
    char *inner = NULL;
    if (len >= 5 && memcmp(s, "${{", 3) == 0 && memcmp(s + len - 2, "}}", 2) == 0) {
        inner = br_strndup(s + 3, len - 5);
    } else {
        inner = br_strndup(s, len);
    }
    bool truthy = false, has_status = false;
    bool ok = br_expr_eval(inner, ctx, NULL, &truthy, &has_status, err, err_cap);
    free(inner);
    if (!ok) return false;
    /* GitHub Actions semantics: if no status function is mentioned, implicitly AND with success() */
    if (!has_status && (ctx->job_failed || ctx->job_cancelled)) {
        *out_should_run = false;
    } else {
        *out_should_run = truthy;
    }
    return true;
}
