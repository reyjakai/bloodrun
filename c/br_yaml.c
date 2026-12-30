#include "br_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Fast GitHub-Actions YAML 1.2 Parser (br_yaml.c)
 * Supports:
 *   - Block mappings & nested sequences (`- item`, `- key: val` inline maps)
 *   - Literal (`|`, `|-`, `|+`) and folded (`>`, `>-`, `>+`) block scalars
 *   - Single-quoted (`''` escape) and double-quoted (`\n`, `\t`, `\"`, `\\`) scalars
 *   - Flow sequences `[a, b, c]` and flow mappings `{k: v, ...}`
 *   - Comments (`# ...`) outside quotes, CRLF & LF line endings, UTF-8 BOM
 * ============================================================================ */

typedef struct {
    const char *raw;
    size_t      len;
    int         indent;
    int         line_no;
    bool        blank;
} y_line;

typedef struct {
    y_line *lines;
    size_t  count;
    size_t  idx;
    char   *err;
    size_t  err_cap;
    bool    failed;
    int     depth;
} y_ctx;

static void y_error(y_ctx *c, int line, const char *msg) {
    if (c->failed) return;
    c->failed = true;
    if (c->err && c->err_cap > 0) {
        snprintf(c->err, c->err_cap, "YAML line %d: %s", line, msg);
    }
}

static br_ynode *y_new(br_ytype t, int line) {
    br_ynode *n = (br_ynode *)calloc(1, sizeof(br_ynode));
    if (n) { n->type = t; n->line = line; }
    return n;
}

void br_yaml_free(br_ynode *n) {
    if (!n) return;
    free(n->scalar);
    for (size_t i = 0; i < n->len; i++) {
        if (n->keys) free(n->keys[i]);
        br_yaml_free(n->vals[i]);
    }
    free(n->keys);
    free(n->vals);
    free(n);
}

static bool y_seq_push(br_ynode *seq, br_ynode *item) {
    if (seq->len == seq->cap) {
        size_t nc = seq->cap ? seq->cap * 2 : 8;
        br_ynode **nv = (br_ynode **)realloc(seq->vals, nc * sizeof(br_ynode *));
        if (!nv) return false;
        seq->vals = nv;
        seq->cap = nc;
    }
    seq->vals[seq->len++] = item;
    return true;
}

static bool y_map_set(br_ynode *map, char *key, br_ynode *val) {
    for (size_t i = 0; i < map->len; i++) {
        if (strcmp(map->keys[i], key) == 0) {
            free(key);
            br_yaml_free(map->vals[i]);
            map->vals[i] = val;
            return true;
        }
    }
    if (map->len == map->cap) {
        size_t nc = map->cap ? map->cap * 2 : 8;
        char **nk = (char **)realloc(map->keys, nc * sizeof(char *));
        br_ynode **nv = (br_ynode **)realloc(map->vals, nc * sizeof(br_ynode *));
        if (!nk || !nv) {
            if (nk) map->keys = nk;
            if (nv) map->vals = nv;
            return false;
        }
        map->keys = nk;
        map->vals = nv;
        map->cap = nc;
    }
    map->keys[map->len] = key;
    map->vals[map->len] = val;
    map->len++;
    return true;
}

/* Trim trailing comment (outside quotes) and whitespace */
static size_t y_strip_comment_and_trim(const char *s, size_t n) {
    bool in_sq = false, in_dq = false;
    size_t eff = n;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (in_sq) {
            if (c == '\'') {
                if (i + 1 < n && s[i + 1] == '\'') i++;
                else in_sq = false;
            }
        } else if (in_dq) {
            if (c == '\\' && i + 1 < n) i++;
            else if (c == '"') in_dq = false;
        } else {
            if (c == '\'') in_sq = true;
            else if (c == '"') in_dq = true;
            else if (c == '#' && (i == 0 || s[i - 1] == ' ' || s[i - 1] == '\t')) {
                eff = i;
                break;
            }
        }
    }
    while (eff > 0 && (s[eff - 1] == ' ' || s[eff - 1] == '\t')) eff--;
    return eff;
}

/* Parse quoted or plain scalar */
static char *y_unquote(const char *s, size_t n, bool *out_quoted) {
    if (out_quoted) *out_quoted = false;
    while (n > 0 && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    if (n >= 2 && s[0] == '\'' && s[n - 1] == '\'') {
        if (out_quoted) *out_quoted = true;
        br_strbuf sb; br_sb_init(&sb);
        for (size_t i = 1; i + 1 < n; i++) {
            if (s[i] == '\'' && i + 2 < n && s[i + 1] == '\'') {
                br_sb_append_char(&sb, '\'');
                i++;
            } else {
                br_sb_append_char(&sb, s[i]);
            }
        }
        return br_sb_take(&sb);
    }
    if (n >= 2 && s[0] == '"' && s[n - 1] == '"') {
        if (out_quoted) *out_quoted = true;
        br_strbuf sb; br_sb_init(&sb);
        for (size_t i = 1; i + 1 < n; i++) {
            if (s[i] == '\\' && i + 2 < n) {
                char e = s[++i];
                switch (e) {
                    case 'n': br_sb_append_char(&sb, '\n'); break;
                    case 'r': br_sb_append_char(&sb, '\r'); break;
                    case 't': br_sb_append_char(&sb, '\t'); break;
                    case '\\': br_sb_append_char(&sb, '\\'); break;
                    case '"': br_sb_append_char(&sb, '"'); break;
                    default: br_sb_append_char(&sb, e); break;
                }
            } else {
                br_sb_append_char(&sb, s[i]);
            }
        }
        return br_sb_take(&sb);
    }
    return br_strndup(s, n);
}

/* Find top-level ':' separating key and value (not inside quotes or flow brackets/braces or ${{ }}) */
static int y_find_colon(const char *s, size_t n) {
    bool in_sq = false, in_dq = false;
    int brace = 0, brack = 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (in_sq) {
            if (c == '\'') {
                if (i + 1 < n && s[i + 1] == '\'') i++;
                else in_sq = false;
            }
            continue;
        }
        if (in_dq) {
            if (c == '\\' && i + 1 < n) i++;
            else if (c == '"') in_dq = false;
            continue;
        }
        if (c == '\'') { in_sq = true; continue; }
        if (c == '"')  { in_dq = true; continue; }
        if (c == '{')  { brace++; continue; }
        if (c == '}')  { if (brace > 0) brace--; continue; }
        if (c == '[')  { brack++; continue; }
        if (c == ']')  { if (brack > 0) brack--; continue; }
        if (c == ':' && brace == 0 && brack == 0) {
            if (i + 1 == n || s[i + 1] == ' ' || s[i + 1] == '\t') {
                return (int)i;
            }
        }
    }
    return -1;
}

/* Parse flow value: [ ... ] or { ... } or scalar */
typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    int         line;
    int         depth;
} y_flow;

static void yf_ws(y_flow *f) {
    while (f->pos < f->len && (f->s[f->pos] == ' ' || f->s[f->pos] == '\t' || f->s[f->pos] == '\r' || f->s[f->pos] == '\n')) f->pos++;
}

static br_ynode *yf_parse(y_flow *f);

static char *yf_scalar_raw(y_flow *f, const char *stops, bool *quoted) {
    yf_ws(f);
    if (f->pos >= f->len) { if (quoted) *quoted = false; return br_strdup(""); }
    if (f->s[f->pos] == '\'' || f->s[f->pos] == '"') {
        char q = f->s[f->pos];
        size_t start = f->pos++;
        while (f->pos < f->len) {
            if (q == '"' && f->s[f->pos] == '\\' && f->pos + 1 < f->len) { f->pos += 2; continue; }
            if (q == '\'' && f->s[f->pos] == '\'' && f->pos + 1 < f->len && f->s[f->pos + 1] == '\'') { f->pos += 2; continue; }
            if (f->s[f->pos] == q) { f->pos++; break; }
            f->pos++;
        }
        return y_unquote(f->s + start, f->pos - start, quoted);
    }
    size_t start = f->pos;
    int brace = 0, brack = 0;
    while (f->pos < f->len) {
        char c = f->s[f->pos];
        if (c == '{') brace++;
        else if (c == '}' && brace > 0) brace--;
        else if (c == '[') brack++;
        else if (c == ']' && brack > 0) brack--;
        else if (brace == 0 && brack == 0 && strchr(stops, c)) {
            if (c != ':' || (f->pos + 1 >= f->len || f->s[f->pos + 1] == ' ' || f->s[f->pos + 1] == '\t' || f->s[f->pos + 1] == ',' || f->s[f->pos + 1] == '}')) {
                break;
            }
        }
        f->pos++;
    }
    size_t end = f->pos;
    while (end > start && (f->s[end - 1] == ' ' || f->s[end - 1] == '\t')) end--;
    if (quoted) *quoted = false;
    return br_strndup(f->s + start, end - start);
}

static br_ynode *yf_parse(y_flow *f) {
    if (f->depth > 64) return y_new(BR_Y_NULL, f->line);
    yf_ws(f);
    if (f->pos >= f->len) return y_new(BR_Y_NULL, f->line);
    char c = f->s[f->pos];
    if (c == '[') {
        f->pos++;
        f->depth++;
        br_ynode *seq = y_new(BR_Y_SEQ, f->line);
        yf_ws(f);
        if (f->pos < f->len && f->s[f->pos] == ']') { f->pos++; f->depth--; return seq; }
        while (f->pos < f->len) {
            br_ynode *item = yf_parse(f);
            y_seq_push(seq, item);
            yf_ws(f);
            if (f->pos < f->len && f->s[f->pos] == ',') { f->pos++; yf_ws(f); if (f->pos < f->len && f->s[f->pos] == ']') { f->pos++; break; } continue; }
            if (f->pos < f->len && f->s[f->pos] == ']') { f->pos++; break; }
            break;
        }
        f->depth--;
        return seq;
    }
    if (c == '{') {
        f->pos++;
        f->depth++;
        br_ynode *map = y_new(BR_Y_MAP, f->line);
        yf_ws(f);
        if (f->pos < f->len && f->s[f->pos] == '}') { f->pos++; f->depth--; return map; }
        while (f->pos < f->len) {
            bool q = false;
            char *k = yf_scalar_raw(f, ":}", &q);
            yf_ws(f);
            br_ynode *v = NULL;
            if (f->pos < f->len && f->s[f->pos] == ':') {
                f->pos++;
                v = yf_parse(f);
            } else {
                v = y_new(BR_Y_NULL, f->line);
            }
            y_map_set(map, k, v);
            yf_ws(f);
            if (f->pos < f->len && f->s[f->pos] == ',') { f->pos++; yf_ws(f); if (f->pos < f->len && f->s[f->pos] == '}') { f->pos++; break; } continue; }
            if (f->pos < f->len && f->s[f->pos] == '}') { f->pos++; break; }
            break;
        }
        f->depth--;
        return map;
    }
    bool q = false;
    char *s = yf_scalar_raw(f, ",]}", &q);
    if (!q && (strcmp(s, "null") == 0 || strcmp(s, "~") == 0)) {
        free(s);
        return y_new(BR_Y_NULL, f->line);
    }
    br_ynode *sc = y_new(BR_Y_SCALAR, f->line);
    sc->scalar = s;
    sc->quoted = q;
    return sc;
}

static void y_skip_blanks(y_ctx *c) {
    while (c->idx < c->count && c->lines[c->idx].blank) c->idx++;
}

static br_ynode *y_parse_block_scalar(y_ctx *c, int parent_indent, char style, char chomp, int line_no) {
    br_strbuf sb;
    br_sb_init(&sb);
    int content_indent = -1;
    size_t trailing_blanks = 0;
    while (c->idx < c->count) {
        y_line *ln = &c->lines[c->idx];
        if (ln->blank) {
            /* Check if blank line has spaces beyond content_indent? Treat as empty line */
            trailing_blanks++;
            c->idx++;
            continue;
        }
        if (content_indent < 0) {
            if (ln->indent <= parent_indent) break;
            content_indent = ln->indent;
        } else if (ln->indent < content_indent) {
            break;
        }
        if (sb.len > 0) {
            if (style == '>') {
                if (trailing_blanks > 0) {
                    for (size_t k = 0; k < trailing_blanks; k++) br_sb_append_char(&sb, '\n');
                } else {
                    br_sb_append_char(&sb, ' ');
                }
            } else {
                br_sb_append_char(&sb, '\n');
                for (size_t k = 0; k < trailing_blanks; k++) br_sb_append_char(&sb, '\n');
            }
        } else if (trailing_blanks > 0) {
            for (size_t k = 0; k < trailing_blanks; k++) br_sb_append_char(&sb, '\n');
        }
        trailing_blanks = 0;
        const char *text = ln->raw + content_indent;
        size_t tlen = (ln->len > (size_t)content_indent) ? (ln->len - (size_t)content_indent) : 0;
        br_sb_append(&sb, text, tlen);
        c->idx++;
    }
    if (chomp == '+') {
        br_sb_append_char(&sb, '\n');
        for (size_t k = 0; k < trailing_blanks; k++) br_sb_append_char(&sb, '\n');
    } else if (chomp == '\0') {
        if (sb.len > 0) br_sb_append_char(&sb, '\n');
    }
    /* chomp == '-' -> no trailing newline */
    br_ynode *sc = y_new(BR_Y_SCALAR, line_no);
    sc->scalar = br_sb_take(&sb);
    sc->quoted = true;
    return sc;
}

static br_ynode *y_parse_node(y_ctx *c, int min_indent);

static br_ynode *y_parse_inline_val(y_ctx *c, const char *val, size_t vlen, int parent_indent, int line_no) {
    while (vlen > 0 && (*val == ' ' || *val == '\t')) { val++; vlen--; }
    vlen = y_strip_comment_and_trim(val, vlen);
    if (vlen == 0) {
        y_skip_blanks(c);
        if (c->idx < c->count && c->lines[c->idx].indent > parent_indent) {
            return y_parse_node(c, c->lines[c->idx].indent);
        }
        /* YAML allows sequence items at same indent as mapping key */
        if (c->idx < c->count && c->lines[c->idx].indent == parent_indent) {
            y_line *nxt = &c->lines[c->idx];
            const char *p = nxt->raw + nxt->indent;
            size_t pl = nxt->len - (size_t)nxt->indent;
            if (pl >= 1 && p[0] == '-' && (pl == 1 || p[1] == ' ' || p[1] == '\t')) {
                return y_parse_node(c, nxt->indent);
            }
        }
        return y_new(BR_Y_NULL, line_no);
    }
    /* Block scalar header: |, |-, |+, >, >-, >+ */
    if ((val[0] == '|' || val[0] == '>') && (vlen == 1 || (vlen == 2 && (val[1] == '-' || val[1] == '+')))) {
        char chomp = (vlen == 2) ? val[1] : '\0';
        return y_parse_block_scalar(c, parent_indent, val[0], chomp, line_no);
    }
    /* Flow sequence or mapping (possibly multi-line!) */
    if (val[0] == '[' || val[0] == '{') {
        br_strbuf fb; br_sb_init(&fb);
        br_sb_append(&fb, val, vlen);
        /* Count open brackets/braces; if unclosed, pull subsequent lines */
        for (;;) {
            int depth = 0; bool sq = false, dq = false;
            for (size_t i = 0; i < fb.len; i++) {
                char ch = fb.data[i];
                if (sq) { if (ch == '\'') sq = false; continue; }
                if (dq) { if (ch == '\\' && i + 1 < fb.len) i++; else if (ch == '"') dq = false; continue; }
                if (ch == '\'') sq = true;
                else if (ch == '"') dq = true;
                else if (ch == '[' || ch == '{') depth++;
                else if (ch == ']' || ch == '}') depth--;
            }
            if (depth <= 0 || c->idx >= c->count) break;
            y_line *nl = &c->lines[c->idx++];
            if (!nl->blank) {
                const char *p = nl->raw + nl->indent;
                size_t pl = y_strip_comment_and_trim(p, nl->len - (size_t)nl->indent);
                br_sb_append_char(&fb, ' ');
                br_sb_append(&fb, p, pl);
            }
        }
        y_flow fl = { fb.data, fb.len, 0, line_no, 0 };
        br_ynode *res = yf_parse(&fl);
        br_sb_free(&fb);
        return res;
    }
    /* Scalar (check if plain multiline continuation follows) */
    bool q = false;
    char *s = y_unquote(val, vlen, &q);
    if (!q && (strcmp(s, "null") == 0 || strcmp(s, "~") == 0)) {
        free(s);
        return y_new(BR_Y_NULL, line_no);
    }
    br_ynode *sc = y_new(BR_Y_SCALAR, line_no);
    sc->scalar = s;
    sc->quoted = q;
    return sc;
}

static br_ynode *y_parse_map(y_ctx *c, int base_indent) {
    br_ynode *map = y_new(BR_Y_MAP, c->lines[c->idx].line_no);
    while (c->idx < c->count && !c->failed) {
        y_skip_blanks(c);
        if (c->idx >= c->count) break;
        y_line *ln = &c->lines[c->idx];
        if (ln->indent < base_indent) break;
        if (ln->indent > base_indent) {
            y_error(c, ln->line_no, "unexpected indentation in mapping");
            break;
        }
        const char *p = ln->raw + ln->indent;
        size_t pl = ln->len - (size_t)ln->indent;
        if (pl >= 1 && p[0] == '-' && (pl == 1 || p[1] == ' ' || p[1] == '\t')) break;
        int colon = y_find_colon(p, pl);
        if (colon < 0) {
            y_error(c, ln->line_no, "expected ':' in mapping entry");
            break;
        }
        bool kq = false;
        char *key = y_unquote(p, (size_t)colon, &kq);
        int line_no = ln->line_no;
        const char *vpart = p + colon + 1;
        size_t vlen = pl - (size_t)colon - 1;
        c->idx++;
        br_ynode *val = y_parse_inline_val(c, vpart, vlen, base_indent, line_no);
        y_map_set(map, key, val);
    }
    return map;
}

static br_ynode *y_parse_seq(y_ctx *c, int base_indent) {
    br_ynode *seq = y_new(BR_Y_SEQ, c->lines[c->idx].line_no);
    while (c->idx < c->count && !c->failed) {
        y_skip_blanks(c);
        if (c->idx >= c->count) break;
        y_line *ln = &c->lines[c->idx];
        if (ln->indent < base_indent) break;
        if (ln->indent > base_indent) {
            y_error(c, ln->line_no, "unexpected indentation in sequence");
            break;
        }
        const char *p = ln->raw + ln->indent;
        size_t pl = ln->len - (size_t)ln->indent;
        if (!(pl >= 1 && p[0] == '-' && (pl == 1 || p[1] == ' ' || p[1] == '\t'))) break;
        int line_no = ln->line_no;
        size_t after = 1;
        while (after < pl && (p[after] == ' ' || p[after] == '\t')) after++;
        int item_indent = base_indent + (int)after;
        const char *rest = p + after;
        size_t rlen = y_strip_comment_and_trim(rest, pl - after);
        c->idx++;
        if (rlen == 0) {
            y_skip_blanks(c);
            if (c->idx < c->count && c->lines[c->idx].indent > base_indent) {
                y_seq_push(seq, y_parse_node(c, c->lines[c->idx].indent));
            } else {
                y_seq_push(seq, y_new(BR_Y_NULL, line_no));
            }
            continue;
        }
        /* Check for inline mapping item: `- name: foo` followed by more keys at `item_indent` */
        int colon = y_find_colon(rest, rlen);
        if (colon >= 0 && rest[0] != '[' && rest[0] != '{') {
            br_ynode *item_map = y_new(BR_Y_MAP, line_no);
            bool kq = false;
            char *key = y_unquote(rest, (size_t)colon, &kq);
            const char *vpart = rest + colon + 1;
            size_t vlen = rlen - (size_t)colon - 1;
            br_ynode *val = y_parse_inline_val(c, vpart, vlen, item_indent, line_no);
            y_map_set(item_map, key, val);
            /* Parse any sibling keys indented at `item_indent` */
            while (c->idx < c->count && !c->failed) {
                y_skip_blanks(c);
                if (c->idx >= c->count) break;
                y_line *nl = &c->lines[c->idx];
                if (nl->indent < item_indent) break;
                if (nl->indent > item_indent) {
                    y_error(c, nl->line_no, "unexpected indentation in sequence map item");
                    break;
                }
                const char *np = nl->raw + nl->indent;
                size_t npl = nl->len - (size_t)nl->indent;
                if (npl >= 1 && np[0] == '-' && (npl == 1 || np[1] == ' ' || np[1] == '\t')) break;
                int nc = y_find_colon(np, npl);
                if (nc < 0) {
                    y_error(c, nl->line_no, "expected ':' in sequence map item");
                    break;
                }
                bool nkq = false;
                char *nkey = y_unquote(np, (size_t)nc, &nkq);
                int nline = nl->line_no;
                const char *nvpart = np + nc + 1;
                size_t nvlen = npl - (size_t)nc - 1;
                c->idx++;
                br_ynode *nval = y_parse_inline_val(c, nvpart, nvlen, item_indent, nline);
                y_map_set(item_map, nkey, nval);
            }
            y_seq_push(seq, item_map);
        } else {
            br_ynode *item = y_parse_inline_val(c, rest, rlen, item_indent, line_no);
            y_seq_push(seq, item);
        }
    }
    return seq;
}

static br_ynode *y_parse_node(y_ctx *c, int min_indent) {
    if (c->depth > 64) { y_error(c, c->idx < c->count ? c->lines[c->idx].line_no : 1, "YAML nesting depth exceeded"); return y_new(BR_Y_NULL, 1); }
    y_skip_blanks(c);
    if (c->idx >= c->count) return y_new(BR_Y_NULL, 1);
    y_line *ln = &c->lines[c->idx];
    if (ln->indent < min_indent) return y_new(BR_Y_NULL, ln->line_no);
    const char *p = ln->raw + ln->indent;
    size_t pl = ln->len - (size_t)ln->indent;
    c->depth++;
    br_ynode *res = NULL;
    if (pl >= 1 && p[0] == '-' && (pl == 1 || p[1] == ' ' || p[1] == '\t')) {
        res = y_parse_seq(c, ln->indent);
    } else if (y_find_colon(p, pl) >= 0) {
        res = y_parse_map(c, ln->indent);
    } else {
        int line_no = ln->line_no;
        c->idx++;
        res = y_parse_inline_val(c, p, pl, ln->indent, line_no);
    }
    c->depth--;
    return res;
}

br_ynode *br_yaml_parse(const char *text, size_t len, char *err, size_t err_cap) {
    if (err && err_cap) err[0] = '\0';
    if (!text) return y_new(BR_Y_NULL, 1);
    /* Strip UTF-8 BOM */
    if (len >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB && (unsigned char)text[2] == 0xBF) {
        text += 3; len -= 3;
    }
    size_t cap = 64, count = 0;
    y_line *lines = (y_line *)malloc(cap * sizeof(y_line));
    if (!lines) return NULL;
    size_t pos = 0;
    int line_no = 1;
    while (pos <= len) {
        size_t start = pos;
        while (pos < len && text[pos] != '\n') pos++;
        size_t l = pos - start;
        if (l > 0 && text[start + l - 1] == '\r') l--;
        if (count == cap) {
            cap *= 2;
            y_line *nl = (y_line *)realloc(lines, cap * sizeof(y_line));
            if (!nl) { free(lines); return NULL; }
            lines = nl;
        }
        int ind = 0;
        while ((size_t)ind < l && text[start + ind] == ' ') ind++;
        bool blank = ((size_t)ind == l) || (text[start + ind] == '#');
        /* Skip document markers `---` or `...` */
        if (!blank && ind == 0 && l == 3 &&
            (memcmp(text + start, "---", 3) == 0 || memcmp(text + start, "...", 3) == 0)) {
            blank = true;
        }
        lines[count].raw = text + start;
        lines[count].len = l;
        lines[count].indent = ind;
        lines[count].line_no = line_no++;
        lines[count].blank = blank;
        count++;
        if (pos >= len) break;
        pos++;
    }
    y_ctx ctx = { lines, count, 0, err, err_cap, false, 0 };
    br_ynode *root = y_parse_node(&ctx, 0);
    free(lines);
    if (ctx.failed) {
        br_yaml_free(root);
        return NULL;
    }
    return root;
}

const br_ynode *br_yaml_get(const br_ynode *map, const char *key) {
    if (!map || map->type != BR_Y_MAP || !key) return NULL;
    for (size_t i = 0; i < map->len; i++) {
        if (strcmp(map->keys[i], key) == 0) return map->vals[i];
    }
    return NULL;
}

const char *br_yaml_str(const br_ynode *map, const char *key, const char *def) {
    const br_ynode *v = br_yaml_get(map, key);
    if (!v || v->type != BR_Y_SCALAR || !v->scalar) return def;
    return v->scalar;
}

void br_yaml_to_json(const br_ynode *n, br_strbuf *sb) {
    if (!n || n->type == BR_Y_NULL) { br_sb_append_str(sb, "null"); return; }
    if (n->type == BR_Y_SCALAR) {
        const char *s = n->scalar ? n->scalar : "";
        if (!n->quoted) {
            if (strcmp(s, "true") == 0 || strcmp(s, "false") == 0) {
                br_sb_append_str(sb, s);
                return;
            }
            char *end = NULL;
            if (*s && (isdigit((unsigned char)*s) || (*s == '-' && isdigit((unsigned char)s[1])))) {
                (void)strtod(s, &end);
                if (end && *end == '\0') {
                    br_sb_append_str(sb, s);
                    return;
                }
            }
        }
        br_sb_append_json_str(sb, s, strlen(s));
        return;
    }
    if (n->type == BR_Y_SEQ) {
        br_sb_append_char(sb, '[');
        for (size_t i = 0; i < n->len; i++) {
            if (i) br_sb_append_char(sb, ',');
            br_yaml_to_json(n->vals[i], sb);
        }
        br_sb_append_char(sb, ']');
        return;
    }
    br_sb_append_char(sb, '{');
    for (size_t i = 0; i < n->len; i++) {
        if (i) br_sb_append_char(sb, ',');
        br_sb_append_json_str(sb, n->keys[i], strlen(n->keys[i]));
        br_sb_append_char(sb, ':');
        br_yaml_to_json(n->vals[i], sb);
    }
    br_sb_append_char(sb, '}');
}
