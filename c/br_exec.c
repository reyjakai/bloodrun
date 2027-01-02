#include "br_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <process.h>
#else
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <dirent.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#endif
extern char **environ;
#endif

static char g_sandbox_mask_dir[4096] = {0};
static char g_sandbox_mask_file[4096] = {0};
static char g_sandbox_cache_dir[4096] = {0};

#define BR_MAX_LOG_BYTES (16U * 1024U * 1024U)
#define BR_MAX_LINE_BYTES (1024U * 1024U)
#define BR_MAX_ACTIVE_MASKS 16384U
#define BR_MAX_MASK_LEN (1024U * 1024U)
#define BR_MAX_CMD_FILE_BYTES (4U * 1024U * 1024U)

void br_exec_set_sandbox_mask_dir(const char *dir) {
    if (!dir || !*dir) { g_sandbox_mask_dir[0] = '\0'; return; }
    int n = snprintf(g_sandbox_mask_dir, sizeof(g_sandbox_mask_dir), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(g_sandbox_mask_dir)) g_sandbox_mask_dir[0] = '\0';
}

void br_exec_set_sandbox_mask_file(const char *path) {
    if (!path || !*path) { g_sandbox_mask_file[0] = '\0'; return; }
    int n = snprintf(g_sandbox_mask_file, sizeof(g_sandbox_mask_file), "%s", path);
    if (n < 0 || (size_t)n >= sizeof(g_sandbox_mask_file)) g_sandbox_mask_file[0] = '\0';
}

void br_exec_set_sandbox_cache_dir(const char *dir) {
    if (!dir || !*dir) { g_sandbox_cache_dir[0] = '\0'; return; }
    int n = snprintf(g_sandbox_cache_dir, sizeof(g_sandbox_cache_dir), "%s", dir);
    if (n < 0 || (size_t)n >= sizeof(g_sandbox_cache_dir)) g_sandbox_cache_dir[0] = '\0';
}

void br_exec_set_non_dumpable(void) {
#ifdef __linux__
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

#ifdef __linux__
/* Heap-allocated pre-fork Linux sandbox & trace path buffers (keeps br_exec_run stack frame < 64 KB
 * so worker threads never hit stack overflow on constrained stacks / ulimit -s!). */
typedef struct {
    char sb_stg[4096];
    char sb_ns[4096];
    char sb_nt[4096];
    char sb_nt2[4096];
    char sb_wd_canon[4096];
    char sb_wd_expose[4096];
    char sb_extra_rw[4096];
    char sb_tmp_root[4096];
    char sb_slash_tmp_root[4096];
    char sb_dev_shm_root[4096];
    char sb_var_tmp_root[4096];
    char sb_var_tmp_wd_rel[4096];
    char sb_var_tmp_extra_rel[4096];
    char sb_var_tmp_ev_rel[4096];
    char sb_nt3[4096];
    char sb_step_rel[4096];
    char sb_wd_tmp_rel[4096];
    char sb_extra_tmp_rel[4096];
    char sb_ev_tmp_rel[4096];
    char sb_slash_tmp_wd_rel[4096];
    char sb_slash_tmp_extra_rel[4096];
    char sb_slash_tmp_ev_rel[4096];
    char sb_state_dir[4096];
    char sb_cache_dir[4096];
    char sb_mask_file[4096];
    char sb_anc_ro[48][4096];
    char sb_keep_src[4][4096];
    char sb_keep_dst[4][4096];
    char sb_keep_parent[4][4096];
    char sb_ev_src[4096];
    char sb_ev_dst[4096];
    char sb_ev_parent1[4096];
    char sb_ev_parent2[4096];
    char tr_ws_canon[4096];
    char tr_step_canon[4096];
    char tr_rtemp_canon[4096];
    char tr_ev_canon[4096];
} br_lx_bufs;

/* Query locked mount flags on a path via statvfs() BEFORE fork() so MS_BIND|MS_REMOUNT|MS_RDONLY
 * never fails with EPERM in an unprivileged user namespace (kernel >= 3.18)! */
static unsigned long br_statvfs_remount_flags(const char *path, bool *out_already_ro) {
    if (out_already_ro) *out_already_ro = false;
    struct statvfs sv;
    if (statvfs(path, &sv) != 0) return 0UL;
    unsigned long f = 0UL;
    if (sv.f_flag & ST_RDONLY) { f |= MS_RDONLY; if (out_already_ro) *out_already_ro = true; }
    if (sv.f_flag & ST_NOSUID) f |= MS_NOSUID;
    if (sv.f_flag & ST_NODEV)  f |= MS_NODEV;
    if (sv.f_flag & ST_NOEXEC) f |= MS_NOEXEC;
#ifdef ST_NOATIME
    if (sv.f_flag & ST_NOATIME) f |= MS_NOATIME;
#endif
#ifdef ST_NODIRATIME
    if (sv.f_flag & ST_NODIRATIME) f |= MS_NODIRATIME;
#endif
#ifdef ST_RELATIME
    if (sv.f_flag & ST_RELATIME) f |= MS_RELATIME;
#endif
    return f;
}

static bool br_is_anc_path(const char *anc, const char *child) {
    if (!anc || !*anc || !child || !*child) return false;
    size_t al = strlen(anc);
    if (al == 1 && anc[0] == '/') return child[0] == '/';
    return strncmp(child, anc, al) == 0 && (child[al] == '\0' || child[al] == '/');
}

/* Walk ALL ancestor directories of `target` up to `/` (excluding `/`, `/tmp`, and exact `step_dir`/`wd_p`)
 * so neither immediate parent nor grandparent `mv` can hijack mountpoints even when sharing a parent with `step_dir`/`wd_p`!
 * Any shared `step_dir`/`wd_p` beneath an RO ancestor is pre-bind-mounted RW before ancestors are remounted RO. */
static void br_collect_ro_ancestors(const char *target, const char *step_dir, const char *wd_p,
                                    const char *slash_tmp_real, bool wd_inside_target,
                                    char (*anc_out)[4096], unsigned long *flags_out, int *anc_n, int max_anc) {
    char cur[4096];
    int cn = snprintf(cur, sizeof(cur), "%s", target);
    if (cn <= 1 || (size_t)cn >= sizeof(cur)) return;
    for (;;) {
        char *sl = strrchr(cur, '/');
        if (!sl || sl == cur) break;
        *sl = '\0';
        if (strcmp(cur, "/tmp") == 0) break;
        if (slash_tmp_real && *slash_tmp_real && strcmp(cur, slash_tmp_real) == 0) break;
        if (step_dir && *step_dir && strcmp(cur, step_dir) == 0) continue;
        if (!wd_inside_target && wd_p && *wd_p && strcmp(cur, wd_p) == 0) continue;
        bool already_ro = false;
        unsigned long mf = br_statvfs_remount_flags(cur, &already_ro);
        if (already_ro) continue;
        struct stat st_anc;
        bool owned_by_me = (stat(cur, &st_anc) == 0 && st_anc.st_uid == getuid());
        if (!owned_by_me && access(cur, W_OK) != 0) continue;
        bool dup = false;
        for (int i = 0; i < *anc_n; i++) {
            if (strcmp(anc_out[i], cur) == 0) { dup = true; break; }
        }
        if (dup) continue;
        if (*anc_n >= max_anc) break;
        snprintf(anc_out[*anc_n], 4096, "%s", cur);
        flags_out[*anc_n] = mf;
        (*anc_n)++;
    }
}
#endif

/* ============================================================================
 * Native Process Executor, Sandbox, Workflow Commands & Secret Masking
 * (br_exec.c)
 * ============================================================================ */

void br_mask_string(const char *in, size_t in_len, const br_strlist *masks, br_strbuf *out) {
    if (!in || in_len == 0) return;
    if (!masks || masks->len == 0) {
        br_sb_append(out, in, in_len);
        return;
    }
    size_t mc = masks->len < BR_MAX_ACTIVE_MASKS ? masks->len : BR_MAX_ACTIVE_MASKS;
    const char *stack_pats[64];
    size_t stack_lens[64];
    const char **mpats = stack_pats;
    size_t *mlens = stack_lens;
    bool heap_masks = false;
    if (mc > 64) {
        const char **hp = (const char **)malloc(mc * sizeof(const char *));
        size_t *hl = (size_t *)malloc(mc * sizeof(size_t));
        if (hp && hl) {
            mpats = hp;
            mlens = hl;
            heap_masks = true;
        } else {
            free(hp);
            free(hl);
            mc = 64;
        }
    }
    size_t active_mc = 0;
    uint8_t first_hit[256];
    memset(first_hit, 0, sizeof(first_hit));
    for (size_t m = 0; m < mc; m++) {
        const char *pat = masks->items[m];
        if (!pat || !*pat) continue;
        size_t pl = strlen(pat);
        if (pl >= 3) {
            mpats[active_mc] = pat;
            mlens[active_mc] = pl;
            first_hit[(unsigned char)pat[0]] = 1;
            active_mc++;
        }
    }
    if (active_mc == 0) {
        if (heap_masks) { free(mpats); free(mlens); }
        br_sb_append(out, in, in_len);
        return;
    }
    size_t i = 0;
    while (i < in_len) {
        unsigned char c0 = (unsigned char)in[i];
        if (!first_hit[c0]) {
            br_sb_append_char(out, in[i++]);
            continue;
        }
        size_t best_len = 0;
        for (size_t m = 0; m < active_mc; m++) {
            size_t pl = mlens[m];
            if ((unsigned char)mpats[m][0] == c0 && i + pl <= in_len && memcmp(in + i, mpats[m], pl) == 0) {
                if (pl > best_len) best_len = pl;
            }
        }
        if (best_len > 0) {
            br_sb_append(out, "***", 3);
            i += best_len;
        } else {
            br_sb_append_char(out, in[i++]);
        }
    }
    if (heap_masks) { free(mpats); free(mlens); }
}

/* Normalize UTF-8 BOM and UTF-16LE BOM (PowerShell 5.1 `>>`) to UTF-8. Takes ownership of `raw`. */
static char *decode_gh_cmd_file_utf8(char *raw, size_t len, size_t *out_len) {
    if (!raw) { if (out_len) *out_len = 0; return NULL; }
    const unsigned char *u = (const unsigned char *)raw;
    if (len >= 3 && u[0] == 0xEF && u[1] == 0xBB && u[2] == 0xBF) {
        size_t n = len - 3;
        memmove(raw, raw + 3, n);
        raw[n] = '\0';
        if (out_len) *out_len = n;
        return raw;
    }
    if (len >= 2 && u[0] == 0xFF && u[1] == 0xFE) {
        br_strbuf sb; br_sb_init_cap(&sb, len);
        size_t i = 2;
        while (i + 1 < len) {
            uint32_t cp = (uint32_t)u[i] | ((uint32_t)u[i + 1] << 8);
            i += 2;
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < len) {
                uint32_t lo = (uint32_t)u[i] | ((uint32_t)u[i + 1] << 8);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                    i += 2;
                } else {
                    cp = 0xFFFD;
                }
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                cp = 0xFFFD;
            }
            if (cp < 0x80) {
                br_sb_append_char(&sb, (char)cp);
            } else if (cp < 0x800) {
                char buf[2] = { (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)) };
                br_sb_append(&sb, buf, 2);
            } else if (cp < 0x10000) {
                char buf[3] = {
                    (char)(0xE0 | (cp >> 12)),
                    (char)(0x80 | ((cp >> 6) & 0x3F)),
                    (char)(0x80 | (cp & 0x3F))
                };
                br_sb_append(&sb, buf, 3);
            } else {
                char buf[4] = {
                    (char)(0xF0 | (cp >> 18)),
                    (char)(0x80 | ((cp >> 12) & 0x3F)),
                    (char)(0x80 | ((cp >> 6) & 0x3F)),
                    (char)(0x80 | (cp & 0x3F))
                };
                br_sb_append(&sb, buf, 4);
            }
        }
        free(raw);
        if (out_len) *out_len = sb.len;
        return br_sb_take(&sb);
    }
    if (out_len) *out_len = len;
    return raw;
}

/* Parse GitHub Actions key-value file (GITHUB_ENV / GITHUB_OUTPUT / GITHUB_STATE)
 * Uses safe regular-file O_NOFOLLOW reader to block sandbox symlink/FIFO/OOM escapes. */
static void parse_gh_kv_file(const char *path, br_kvmap *dst) {
    if (!dst || !path || !*path) return;
    size_t len = 0;
    char *data = br_read_file_safe_regular(path, BR_MAX_CMD_FILE_BYTES, &len);
    if (!data) return;
    data = decode_gh_cmd_file_utf8(data, len, &len);
    if (!data) return;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && data[pos] != '\n') pos++;
        size_t l = pos - start;
        if (l > 0 && data[start + l - 1] == '\r') l--;
        if (pos < len) pos++;
        if (l == 0) continue;
        const char *line = data + start;
        /* Check for `<<` before `=` */
        const char *heredoc = NULL;
        const char *eq = NULL;
        for (size_t i = 0; i < l; i++) {
            if (!eq && line[i] == '=') eq = line + i;
            if (!heredoc && i + 1 < l && line[i] == '<' && line[i + 1] == '<') {
                if (!eq) heredoc = line + i;
                break;
            }
        }
        if (heredoc && heredoc > line) {
            char *key = br_strndup(line, (size_t)(heredoc - line));
            const char *delim_start = heredoc + 2;
            size_t delim_len = l - (size_t)(delim_start - line);
            br_strbuf val; br_sb_init(&val);
            bool first = true;
            while (pos < len) {
                size_t ls = pos;
                while (pos < len && data[pos] != '\n') pos++;
                size_t ll = pos - ls;
                if (ll > 0 && data[ls + ll - 1] == '\r') ll--;
                if (pos < len) pos++;
                if (ll == delim_len && memcmp(data + ls, delim_start, delim_len) == 0) break;
                if (!first) br_sb_append_char(&val, '\n');
                br_sb_append(&val, data + ls, ll);
                first = false;
            }
            br_kv_set(dst, key, val.data ? val.data : "");
            br_sb_free(&val);
            free(key);
        } else if (eq && eq > line) {
            char *key = br_strndup(line, (size_t)(eq - line));
            char *val = br_strndup(eq + 1, l - (size_t)(eq - line) - 1);
            br_kv_set(dst, key, val);
            free(key);
            free(val);
        }
    }
    free(data);
}

static void parse_gh_path_file(const char *path, br_strlist *dst) {
    if (!dst || !path || !*path) return;
    size_t len = 0;
    char *data = br_read_file_safe_regular(path, BR_MAX_CMD_FILE_BYTES, &len);
    if (!data) return;
    data = decode_gh_cmd_file_utf8(data, len, &len);
    if (!data) return;
    size_t pos = 0;
    while (pos < len) {
        size_t start = pos;
        while (pos < len && data[pos] != '\n') pos++;
        size_t l = pos - start;
        if (l > 0 && data[start + l - 1] == '\r') l--;
        if (pos < len) pos++;
        if (l > 0) br_sl_push_n(dst, data + start, l);
    }
    free(data);
}

typedef struct {
    const br_exec_req *req;
    br_exec_res       *res;
    br_strlist         active_masks;
    size_t             runtime_masks_added;
    char              *stop_token;
    size_t             stop_token_len;
    br_strbuf          line_buf;
    bool               log_truncated;
} log_processor;

static void push_mask_bounded(br_strlist *dst, const char *val, size_t len) {
    if (!dst || !val || len < 3 || dst->len >= BR_MAX_ACTIVE_MASKS) return;
    if (len > BR_MAX_MASK_LEN) len = BR_MAX_MASK_LEN;
    char *tmp = br_strndup(val, len);
    if (!tmp) return;
    if (!br_sl_contains(dst, tmp)) (void)br_sl_push(dst, tmp);
    free(tmp);
}

static void register_mask_lines(br_strlist *dst, const char *val, size_t len) {
    if (!dst || !val || len == 0) return;
    if (len >= 3) push_mask_bounded(dst, val, len);
    /* For PEM blocks, skip tiny trailing base64 lines (<12 chars) to avoid false-positive masking;
     * for all other multiline secrets, mask every line >= 3 chars so short lines never leak unmasked. */
    bool is_pem = (len >= 11 && memcmp(val, "-----BEGIN ", 11) == 0);
    size_t min_line = is_pem ? 12U : 3U;
    size_t pos = 0;
    while (pos < len) {
        size_t s = pos;
        while (pos < len && val[pos] != '\n' && val[pos] != '\r') pos++;
        size_t ln = pos - s;
        if (ln >= min_line && ln < len) push_mask_bounded(dst, val + s, ln);
        while (pos < len && (val[pos] == '\n' || val[pos] == '\r')) pos++;
    }
}

static char *unescape_wf_cmd_data(const char *s, size_t n, size_t *out_n) {
    /* Per GHA workflow command spec, command data unescapes ONLY %25, %0D, %0A (never %3A / %2C). */
    if (!s || n == 0) {
        if (out_n) *out_n = 0;
        return br_strdup("");
    }
    br_strbuf sb; br_sb_init_cap(&sb, n + 1);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n) {
            if (s[i + 1] == '2' && s[i + 2] == '5') { br_sb_append_char(&sb, '%'); i += 2; continue; }
            if (s[i + 1] == '0' && (s[i + 2] == 'D' || s[i + 2] == 'd')) { br_sb_append_char(&sb, '\r'); i += 2; continue; }
            if (s[i + 1] == '0' && (s[i + 2] == 'A' || s[i + 2] == 'a')) { br_sb_append_char(&sb, '\n'); i += 2; continue; }
        }
        br_sb_append_char(&sb, s[i]);
    }
    if (out_n) *out_n = sb.len;
    return sb.data ? br_sb_take(&sb) : br_strdup("");
}

static char *unescape_wf_cmd_prop(const char *s, size_t n, size_t *out_n) {
    /* Per GHA workflow command spec, command property values also unescape %3A (:) and %2C (,). */
    if (!s || n == 0) {
        if (out_n) *out_n = 0;
        return br_strdup("");
    }
    br_strbuf sb; br_sb_init_cap(&sb, n + 1);
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '%' && i + 2 < n) {
            if (s[i + 1] == '2' && s[i + 2] == '5') { br_sb_append_char(&sb, '%'); i += 2; continue; }
            if (s[i + 1] == '0' && (s[i + 2] == 'D' || s[i + 2] == 'd')) { br_sb_append_char(&sb, '\r'); i += 2; continue; }
            if (s[i + 1] == '0' && (s[i + 2] == 'A' || s[i + 2] == 'a')) { br_sb_append_char(&sb, '\n'); i += 2; continue; }
            if (s[i + 1] == '3' && (s[i + 2] == 'A' || s[i + 2] == 'a')) { br_sb_append_char(&sb, ':'); i += 2; continue; }
            if (s[i + 1] == '2' && (s[i + 2] == 'C' || s[i + 2] == 'c')) { br_sb_append_char(&sb, ','); i += 2; continue; }
        }
        br_sb_append_char(&sb, s[i]);
    }
    if (out_n) *out_n = sb.len;
    return sb.data ? br_sb_take(&sb) : br_strdup("");
}

static void lp_init(log_processor *lp, const br_exec_req *req, br_exec_res *res) {
    memset(lp, 0, sizeof(*lp));
    lp->req = req;
    lp->res = res;
    br_sl_init(&lp->active_masks);
    if (req->masks) {
        for (size_t i = 0; i < req->masks->len; i++) {
            register_mask_lines(&lp->active_masks, req->masks->items[i], strlen(req->masks->items[i]));
        }
    }
    br_sb_init(&lp->line_buf);
}

static void lp_free(log_processor *lp) {
    br_sl_free(&lp->active_masks);
    free(lp->stop_token);
    lp->stop_token = NULL;
    lp->stop_token_len = 0;
    br_sb_free(&lp->line_buf);
}

static bool wf_cmd_matches(const char *hdr, size_t hlen, const char *cmd, size_t clen) {
    return hlen >= clen && br_strncasecmp(hdr, cmd, clen) == 0 &&
           (hlen == clen || hdr[clen] == ' ' || hdr[clen] == '\t' || hdr[clen] == ',');
}

static char *wf_cmd_extract_param(const char *hdr, size_t hlen, size_t cmd_len, const char *key) {
    if (hlen <= cmd_len) return NULL;
    size_t klen = strlen(key);
    const char *p = hdr + cmd_len;
    const char *end = hdr + hlen;
    while (p < end) {
        while (p < end && (*p == ' ' || *p == '\t' || *p == ',')) p++;
        if (p >= end) break;
        const char *seg_end = p;
        while (seg_end < end && *seg_end != ',') seg_end++;
        const char *eq = p;
        while (eq < seg_end && *eq != '=') eq++;
        if (eq < seg_end && (size_t)(eq - p) == klen && br_strncasecmp(p, key, klen) == 0) {
            const char *vs = eq + 1;
            const char *ve = seg_end;
            while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            size_t ulen = 0;
            return unescape_wf_cmd_prop(vs, (size_t)(ve - vs), &ulen);
        }
        p = seg_end;
    }
    return NULL;
}

static void lp_process_line(log_processor *lp, const char *line, size_t len) {
    if (len > 0 && line[len - 1] == '\r') len--;
    /* Trim leading spaces/tabs for workflow command matching (GHA parity) */
    size_t lead = 0;
    while (lead < len && (line[lead] == ' ' || line[lead] == '\t')) lead++;
    const char *cline = line + lead;
    size_t clen = len - lead;
    /* Check workflow commands (`::cmd params::value`) */
    if (clen >= 4 && cline[0] == ':' && cline[1] == ':') {
        const char *sep = NULL;
        for (size_t i = 2; i + 1 < clen; i++) {
            if (cline[i] == ':' && cline[i + 1] == ':') { sep = cline + i; break; }
        }
        if (sep) {
            const char *hdr = cline + 2;
            size_t raw_hlen = (size_t)(sep - hdr);
            const char *val = sep + 2;
            size_t vlen = clen - (size_t)(val - cline);

            if (lp->stop_token && lp->stop_token_len > 0) {
                if (raw_hlen == lp->stop_token_len && memcmp(hdr, lp->stop_token, raw_hlen) == 0) {
                    free(lp->stop_token);
                    lp->stop_token = NULL;
                    lp->stop_token_len = 0;
                    return; /* Resume token itself is consumed and not echoed */
                }
                goto emit_line;
            }
            /* Trim trailing spaces/tabs on command header before `::` (GHA parity: `::add-mask ::secret`) */
            size_t hlen = raw_hlen;
            while (hlen > 0 && (hdr[hlen - 1] == ' ' || hdr[hlen - 1] == '\t')) hlen--;
            if (hlen == 13 && br_strncasecmp(hdr, "stop-commands", 13) == 0) {
                free(lp->stop_token);
                lp->stop_token = NULL;
                lp->stop_token_len = 0;
                if (vlen > 0) {
                    size_t ulen = 0;
                    char *utok = unescape_wf_cmd_data(val, vlen, &ulen);
                    if (utok && ulen > 0) {
                        lp->stop_token = utok;
                        lp->stop_token_len = ulen;
                    } else {
                        free(utok);
                    }
                }
                return;
            }
            if (hlen == 8 && br_strncasecmp(hdr, "add-mask", 8) == 0) {
                if (vlen > 0 && lp->runtime_masks_added < BR_MAX_ACTIVE_MASKS) {
                    size_t ulen = 0;
                    char *uval = unescape_wf_cmd_data(val, vlen, &ulen);
                    if (uval && ulen > 0) {
                        size_t before = lp->active_masks.len;
                        register_mask_lines(&lp->active_masks, uval, ulen);
                        if (lp->req->out_masks) register_mask_lines(lp->req->out_masks, uval, ulen);
                        if (lp->active_masks.len > before) lp->runtime_masks_added += (lp->active_masks.len - before);
                    }
                    free(uval);
                }
                return;
            }
            if (wf_cmd_matches(hdr, hlen, "set-output", 10)) {
                char *k = wf_cmd_extract_param(hdr, hlen, 10, "name");
                if (k && lp->req->out_outputs) {
                    size_t ulen = 0;
                    char *v = unescape_wf_cmd_data(val, vlen, &ulen);
                    if (v) br_kv_set(lp->req->out_outputs, k, v);
                    free(v);
                }
                free(k);
                return;
            }
            if (wf_cmd_matches(hdr, hlen, "save-state", 10)) {
                char *k = wf_cmd_extract_param(hdr, hlen, 10, "name");
                if (k && lp->req->out_state) {
                    size_t ulen = 0;
                    char *v = unescape_wf_cmd_data(val, vlen, &ulen);
                    if (v) br_kv_set(lp->req->out_state, k, v);
                    free(v);
                }
                free(k);
                return;
            }
            if (hlen == 5 && br_strncasecmp(hdr, "debug", 5) == 0) return;
            if (hlen == 8 && br_strncasecmp(hdr, "endgroup", 8) == 0) return;
            if (hlen == 5 && br_strncasecmp(hdr, "group", 5) == 0) goto emit_line;
            if (wf_cmd_matches(hdr, hlen, "error", 5)) lp->res->annotations_err++;
            else if (wf_cmd_matches(hdr, hlen, "warning", 7)) lp->res->annotations_warn++;
        }
    }
emit_line:;
    /* Skip expensive masking if log output is already truncated AND live streaming is disabled */
    if ((!lp->req->out_log || lp->log_truncated) && !lp->req->stream_live) return;
    br_strbuf masked; br_sb_init(&masked);
    br_mask_string(line, len, &lp->active_masks, &masked);
    if (lp->req->out_log && !lp->log_truncated) {
        if (lp->req->out_log->len + masked.len + 1 > BR_MAX_LOG_BYTES) {
            br_sb_append_str(lp->req->out_log, "\n[bloodrun: step log truncated at 16 MiB]\n");
            lp->log_truncated = true;
        } else {
            br_sb_append(lp->req->out_log, masked.data ? masked.data : "", masked.len);
            br_sb_append_char(lp->req->out_log, '\n');
        }
    }
    if (lp->req->stream_live) {
        br_strbuf line_out; br_sb_init(&line_out);
        if (lp->req->log_prefix) br_sb_append_str(&line_out, lp->req->log_prefix);
        if (masked.len) br_sb_append(&line_out, masked.data, masked.len);
        br_sb_append_char(&line_out, '\n');
#ifdef _WIN32
        _lock_file(stdout);
        fwrite(line_out.data, 1, line_out.len, stdout);
        fflush(stdout);
        _unlock_file(stdout);
#else
        flockfile(stdout);
        fwrite(line_out.data, 1, line_out.len, stdout);
        fflush(stdout);
        funlockfile(stdout);
#endif
        br_sb_free(&line_out);
    }
    br_sb_free(&masked);
}

static void lp_feed(log_processor *lp, const char *chunk, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (chunk[i] == '\n') {
            lp_process_line(lp, lp->line_buf.data ? lp->line_buf.data : "", lp->line_buf.len);
            br_sb_clear(&lp->line_buf);
        } else if (lp->line_buf.len < BR_MAX_LINE_BYTES) {
            br_sb_append_char(&lp->line_buf, chunk[i]);
        }
    }
}

static void lp_flush(log_processor *lp) {
    if (lp->line_buf.len > 0) {
        lp_process_line(lp, lp->line_buf.data, lp->line_buf.len);
        br_sb_clear(&lp->line_buf);
    }
}

/* Strict host-environment allowlist: prevents AWS_SECRET_ACCESS_KEY, DATABASE_URL,
 * SSH_AUTH_SOCK, KUBECONFIG, server tokens, or PEM keys from leaking into CI jobs. */
static bool br_cancel_file_hit(const char *cf) {
    if (!cf || !*cf) return false;
    const char *p = cf;
    while (*p) {
        const char *nl = strchr(p, '\n');
        if (!nl) return *p ? br_file_exists(p) : false;
        size_t len = (size_t)(nl - p);
        if (len > 0 && len < 4096) {
            char buf[4096];
            memcpy(buf, p, len);
            buf[len] = '\0';
            if (br_file_exists(buf)) return true;
        }
        p = nl + 1;
    }
    return false;
}

bool br_is_allowed_host_env(const char *k, const char *v) {
    if (!k || !*k) return false;
#ifdef _WIN32
    static const char *allowed[] = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP",
        "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA",
        "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "PROGRAMDATA",
        "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
        "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS",
        "USERNAME", "COMPUTERNAME", "TERM", "LANG", "TZ",
        "NO_COLOR", "FORCE_COLOR", "NODE_ENV",
        "BLOODWRIGHT_TEST_CHROME", "PLAYWRIGHT_BROWSERS_PATH",
        "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOCACHE", "GOMODCACHE",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
        NULL
    };
    for (int i = 0; allowed[i]; i++) {
        if (br_strcasecmp(k, allowed[i]) == 0) return true;
    }
    return false;
#else
    static const char *allowed[] = {
        "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "COLORTERM",
        "LANG", "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "TZ",
        "TMPDIR", "TMP", "TEMP",
        "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
        "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NO_PROXY", "no_proxy",
        "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOMODCACHE", "GOCACHE",
        "NVM_DIR", "VOLTA_HOME", "FNM_DIR", "PYENV_ROOT", "VIRTUAL_ENV", "UV_CACHE_DIR",
        "NPM_CONFIG_CACHE", "NODE_ENV",
        "BLOODWRIGHT_TEST_CHROME", "PLAYWRIGHT_BROWSERS_PATH", "CHROME_BIN", "CHROMIUM_BIN",
        "BLOOD_HOME", "BLOOD_BIN",
        "NO_COLOR", "FORCE_COLOR", "EDITOR", "PAGER",
        NULL
    };
    for (int i = 0; allowed[i]; i++) {
        if (strcmp(k, allowed[i]) == 0) return true;
    }
    /* Allow proxy URLs only when they do not embed user:pass@ credentials */
    if (br_strcasecmp(k, "HTTP_PROXY") == 0 || br_strcasecmp(k, "HTTPS_PROXY") == 0) {
        return v && !strchr(v, '@');
    }
    return false;
#endif
}

static void build_merged_env(const br_kvmap *overlay, const br_strlist *extra_path,
                             const char *env_file, const char *path_file,
                             const char *out_file, const char *state_file, const char *sum_file,
                             br_kvmap *merged) {
    /* Inherit ONLY explicitly allowlisted host OS/toolchain environment variables */
#ifdef _WIN32
    LPCH block = GetEnvironmentStringsA();
    if (block) {
        for (const char *p = block; *p; p += strlen(p) + 1) {
            const char *eq = strchr(p, '=');
            if (eq && eq > p) {
                char *k = br_strndup(p, (size_t)(eq - p));
                if (br_is_allowed_host_env(k, eq + 1)) br_kv_set_ci(merged, k, eq + 1);
                free(k);
            }
        }
        FreeEnvironmentStringsA(block);
    }
#else
    if (environ) {
        for (char **e = environ; *e; e++) {
            const char *eq = strchr(*e, '=');
            if (eq && eq > *e) {
                char *k = br_strndup(*e, (size_t)(eq - *e));
                if (br_is_allowed_host_env(k, eq + 1)) br_kv_set(merged, k, eq + 1);
                free(k);
            }
        }
    }
#endif
    /* Apply workflow/job/step env overlay (reject empty keys or keys containing '=' to prevent shadowing!) */
    /* Seed default runner markers BEFORE overlay so workflows can override e.g. `env: { CI: "false" }`! */
#ifdef _WIN32
    br_kv_set_ci(merged, "CI", "true");
    br_kv_set_ci(merged, "GITHUB_ACTIONS", "true");
    br_kv_set_ci(merged, "BLOODRUN", "1");
#else
    br_kv_set(merged, "CI", "true");
    br_kv_set(merged, "GITHUB_ACTIONS", "true");
    br_kv_set(merged, "BLOODRUN", "1");
#endif
    /* Apply workflow/job/step env overlay */
    if (overlay) {
        for (size_t i = 0; i < overlay->len; i++) {
            const char *ok = overlay->items[i].key;
            if (!ok || !*ok || strchr(ok, '=') != NULL) continue;
#ifdef _WIN32
            br_kv_set_ci(merged, ok, overlay->items[i].val);
#else
            br_kv_set(merged, ok, overlay->items[i].val);
#endif
        }
    }
    /* Prepend GITHUB_PATH additions */
    if (extra_path && extra_path->len > 0) {
#ifdef _WIN32
        const char *old_path = br_kv_get_ci(merged, "PATH");
        char sep = ';';
#else
        const char *old_path = br_kv_get(merged, "PATH");
        char sep = ':';
#endif
        br_strbuf np; br_sb_init(&np);
        for (size_t i = extra_path->len; i > 0; i--) {
            if (np.len) br_sb_append_char(&np, sep);
            br_sb_append_str(&np, extra_path->items[i - 1]);
        }
        if (old_path && *old_path) {
            if (np.len) br_sb_append_char(&np, sep);
            br_sb_append_str(&np, old_path);
        }
#ifdef _WIN32
        br_kv_set_ci(merged, "PATH", np.data ? np.data : "");
#else
        br_kv_set(merged, "PATH", np.data ? np.data : "");
#endif
        br_sb_free(&np);
    }
    /* Force runner file-command paths AFTER overlay (never override user-set CI/GITHUB_ACTIONS!) */
#ifdef _WIN32
    br_kv_set_ci(merged, "GITHUB_ENV", env_file);
    br_kv_set_ci(merged, "GITHUB_PATH", path_file);
    br_kv_set_ci(merged, "GITHUB_OUTPUT", out_file);
    br_kv_set_ci(merged, "GITHUB_STATE", state_file);
    br_kv_set_ci(merged, "GITHUB_STEP_SUMMARY", sum_file);
#else
    br_kv_set(merged, "GITHUB_ENV", env_file);
    br_kv_set(merged, "GITHUB_PATH", path_file);
    br_kv_set(merged, "GITHUB_OUTPUT", out_file);
    br_kv_set(merged, "GITHUB_STATE", state_file);
    br_kv_set(merged, "GITHUB_STEP_SUMMARY", sum_file);
#endif
}

#ifdef _WIN32
static bool find_bash_win(char *out, size_t cap) {
    static const char *cands[] = {
        "C:\\Program Files\\Git\\bin\\bash.exe",
        "C:\\Program Files\\Git\\usr\\bin\\bash.exe",
        "C:\\Program Files (x86)\\Git\\bin\\bash.exe",
        NULL
    };
    for (int i = 0; cands[i]; i++) {
        if (br_file_exists(cands[i])) { snprintf(out, cap, "%s", cands[i]); return true; }
    }
    return false;
}

static bool is_win_wsl_bash_path(const char *p) {
    if (!p) return false;
    size_t bl = strlen(p);
    if (bl >= 18 && br_strcasecmp(p + bl - 18, "\\System32\\bash.exe") == 0) return true;
    if (bl >= 18 && br_strcasecmp(p + bl - 18, "\\SysWOW64\\bash.exe") == 0) return true;
    if (bl >= 21 && br_strcasecmp(p + bl - 21, "\\WindowsApps\\bash.exe") == 0) return true;
    return false;
}

/* Scan EVERY ';'-separated entry of path_env for exe_base (appending ".exe" if absent),
 * skipping WSL launchers (%SystemRoot%\System32\bash.exe etc.) so later Git/MSYS2/Scoop entries are found! */
static bool find_non_wsl_exe_in_path(const char *path_env, const char *exe_base, char *out, size_t cap) {
    if (!path_env || !*path_env || !exe_base || !*exe_base || !out || cap == 0) return false;
    char fname[256];
    if (strchr(exe_base, '.')) {
        snprintf(fname, sizeof(fname), "%s", exe_base);
    } else {
        snprintf(fname, sizeof(fname), "%s.exe", exe_base);
    }
    const char *p = path_env;
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        while (len > 0 && (*p == ' ' || *p == '\t' || *p == '"')) { p++; len--; }
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '"' || p[len - 1] == '\\' || p[len - 1] == '/')) len--;
        if (len > 0 && len + 1 + strlen(fname) + 1 < cap) {
            char cand[4096];
            int n = snprintf(cand, sizeof(cand), "%.*s\\%s", (int)len, p, fname);
            if (n > 0 && (size_t)n < sizeof(cand) && (size_t)n < cap && !is_win_wsl_bash_path(cand)) {
                DWORD attr = GetFileAttributesA(cand);
                if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                    memcpy(out, cand, (size_t)n + 1);
                    return true;
                }
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    return false;
}

/* Directory-first Windows PATH search (matches Windows PATHEXT precedence: check all extensions
 * inside dir 0 before moving to dir 1 so GITHUB_PATH .cmd/.bat shims override later system .exe!). */
static bool find_exe_in_path_dir_first(const char *path_env, const char *prog, char *out, size_t cap) {
    if (!path_env || !*path_env || !prog || !*prog || !out || cap == 0) return false;
    size_t plen = strlen(prog);
    bool has_dot = (strchr(prog, '.') != NULL);
    bool has_win_ext = (plen >= 4 && (br_strcasecmp(prog + plen - 4, ".exe") == 0 ||
                                      br_strcasecmp(prog + plen - 4, ".com") == 0 ||
                                      br_strcasecmp(prog + plen - 4, ".cmd") == 0 ||
                                      br_strcasecmp(prog + plen - 4, ".bat") == 0));
    static const char *exts[] = { "", ".exe", ".com", ".cmd", ".bat", NULL };
    int start_ei = has_dot ? 0 : 1;
    const char *p = path_env;
    while (*p) {
        const char *semi = strchr(p, ';');
        size_t len = semi ? (size_t)(semi - p) : strlen(p);
        while (len > 0 && (*p == ' ' || *p == '\t' || *p == '"')) { p++; len--; }
        while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '"' || p[len - 1] == '\\' || p[len - 1] == '/')) len--;
        if (len > 0) {
            for (int ei = start_ei; exts[ei]; ei++) {
                char cand[4096];
                int n = snprintf(cand, sizeof(cand), "%.*s\\%s%s", (int)len, p, prog, exts[ei]);
                if (n > 0 && (size_t)n < sizeof(cand) && (size_t)n < cap) {
                    DWORD attr = GetFileAttributesA(cand);
                    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
                        memcpy(out, cand, (size_t)n + 1);
                        return true;
                    }
                }
                if (has_win_ext) break;
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    return false;
}

/* Safe argument quoting for cmd.exe /D /E:ON /V:OFF /S /C "<bat>" (BatBadBut / CVE-2024-24576 defense):
 * Rejects CR, LF, embedded double quotes, and '%' (which cmd.exe expands even inside quotes), and
 * wraps any whitespace or cmd.exe metacharacters (& | < > ^ ( ) ! , ; =) in double quotes! */
static bool win_append_cmd_bat_arg(br_strbuf *out, const char *arg) {
    if (!arg) arg = "";
    bool need_q = (arg[0] == '\0');
    for (const char *p = arg; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c == '\r' || c == '\n' || c == '"' || c == '%') return false;
        if (c <= 0x20 || c == '&' || c == '|' || c == '<' || c == '>' || c == '^' ||
            c == '(' || c == ')' || c == '!' || c == ',' || c == ';' || c == '=' ||
            c == '\'' || c == '`') {
            need_q = true;
        }
    }
    if (!need_q) {
        br_sb_append_str(out, arg);
        return true;
    }
    br_sb_append_char(out, '"');
    br_sb_append_str(out, arg);
    br_sb_append_char(out, '"');
    return true;
}
#endif

#ifdef _WIN32
static INIT_ONCE g_spawn_cs_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_spawn_cs;
static BOOL CALLBACK init_spawn_cs(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    InitializeCriticalSection(&g_spawn_cs);
    return TRUE;
}
#endif

#ifdef _WIN32
static void win_append_quoted_arg(br_strbuf *out, const char *arg) {
    if (!arg) arg = "";
    bool need_q = (arg[0] == '\0');
    for (const char *p = arg; *p; p++) {
        if (*p == ' ' || *p == '\t' || *p == '"' || *p == '\n' || *p == '\r') {
            need_q = true;
            break;
        }
    }
    if (!need_q) {
        br_sb_append_str(out, arg);
        return;
    }
    br_sb_append_char(out, '"');
    size_t bs = 0;
    for (const char *p = arg; *p; p++) {
        if (*p == '\\') {
            bs++;
        } else if (*p == '"') {
            for (size_t i = 0; i < bs * 2 + 1; i++) br_sb_append_char(out, '\\');
            br_sb_append_char(out, '"');
            bs = 0;
        } else {
            for (size_t i = 0; i < bs; i++) br_sb_append_char(out, '\\');
            br_sb_append_char(out, *p);
            bs = 0;
        }
    }
    for (size_t i = 0; i < bs * 2; i++) br_sb_append_char(out, '\\');
    br_sb_append_char(out, '"');
}
#endif

bool br_exec_run(const br_exec_req *req, br_exec_res *res, char *err, size_t err_cap) {
    memset(res, 0, sizeof(*res));
    double t0 = br_now_ms();

#ifdef _WIN32
    if (req->sandbox || req->sandbox_strict) {
        res->exit_code = 126;
        snprintf(err, err_cap, "bloodrun: --sandbox mount/user namespaces are supported on Linux only");
        return false;
    }
#endif

    if (!req->ignore_sig_stop && br_signal_stopped()) {
        int sn = br_signal_num();
        res->exit_code = (sn > 0 && sn < 126) ? (128 + sn) : 143;
        res->elapsed_ms = br_now_ms() - t0;
        return true;
    }

    /* Create private per-step temp dir (0700 on POSIX) for runner command files + script.
     * Canonicalize tmp_root on POSIX so a symlinked TMPDIR (e.g. /tmp/mytmp -> /var/tmp/real) never
     * breaks under --sandbox-strict when /tmp is replaced by a fresh tmpfs! */
    char tmp_root[4096], step_dir[4096], rnd[17];
    br_temp_dir(tmp_root, sizeof(tmp_root));
#ifndef _WIN32
    {
        char tmp_canon[4096];
        if (realpath(tmp_root, tmp_canon)) {
            snprintf(tmp_root, sizeof(tmp_root), "%s", tmp_canon);
        }
    }
#endif
    br_random_hex(rnd, 8);
    int sdn = snprintf(step_dir, sizeof(step_dir), "%s%sbr-step-%s", tmp_root,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);
    if (sdn < 0 || (size_t)sdn >= sizeof(step_dir) || !br_mkdir_private(step_dir)) {
        snprintf(err, err_cap, "failed to create step temp dir");
        return false;
    }

    char env_file[4096], path_file[4096], out_file[4096], state_file[4096], sum_file[4096];
    br_path_join(env_file, sizeof(env_file), step_dir, "github_env");
    br_path_join(path_file, sizeof(path_file), step_dir, "github_path");
    br_path_join(out_file, sizeof(out_file), step_dir, "github_output");
    br_path_join(state_file, sizeof(state_file), step_dir, "github_state");
    br_path_join(sum_file, sizeof(sum_file), step_dir, "github_summary");
    if (!br_write_file_private(env_file, "", 0) || !br_write_file_private(path_file, "", 0) ||
        !br_write_file_private(out_file, "", 0) || !br_write_file_private(state_file, "", 0) ||
        !br_write_file_private(sum_file, "", 0)) {
        snprintf(err, err_cap, "failed to initialize runner command files");
        br_rm_rf(step_dir);
        return false;
    }

    br_kvmap merged_env;
    br_kv_init(&merged_env);
    build_merged_env(req->env, req->extra_path, env_file, path_file, out_file, state_file, sum_file, &merged_env);
    if (req->sandbox_strict) {
        /* Force child temp dirs inside the isolated per-step directory */
        br_kv_set(&merged_env, "TMPDIR", step_dir);
        br_kv_set(&merged_env, "TMP", step_dir);
        br_kv_set(&merged_env, "TEMP", step_dir);
    }

    const char *shell = req->shell;
    if (!shell || !*shell) {
#ifdef _WIN32
        const char *win_p = NULL;
        for (size_t i = 0; i < merged_env.len; i++) {
            if (br_strcasecmp(merged_env.items[i].key, "PATH") == 0) { win_p = merged_env.items[i].val; break; }
        }
        char pwsh_probe[2048] = {0};
        shell = find_exe_in_path_dir_first(win_p, "pwsh", pwsh_probe, sizeof(pwsh_probe)) ? "pwsh" : "powershell";
#else
        shell = "bash";
#endif
    }

    bool direct_node = (br_strcasecmp(shell, "node-direct") == 0);
    bool direct_argv = (br_strcasecmp(shell, "argv-direct") == 0);

    /* Write script file to avoid quoting hell on multiline commands */
    char script_path[4096] = {0};
    char *ps_encoded = NULL;
    if (!direct_node && !direct_argv) {
        const char *ext = ".sh";
        if (br_strcasecmp(shell, "pwsh") == 0 || br_strcasecmp(shell, "powershell") == 0) ext = ".ps1";
        else if (br_strcasecmp(shell, "cmd") == 0) ext = ".cmd";
        else if (br_strcasecmp(shell, "python") == 0) ext = ".py";
        char sname[32];
        snprintf(sname, sizeof(sname), "run%s", ext);
        br_path_join(script_path, sizeof(script_path), step_dir, sname);

        br_strbuf script_body; br_sb_init(&script_body);
        if (br_strcasecmp(shell, "bash") == 0) {
            br_sb_append_str(&script_body, "set -eo pipefail\n");
        } else if (br_strcasecmp(shell, "sh") == 0) {
            br_sb_append_str(&script_body, "set -e\n");
        } else if (br_strcasecmp(shell, "pwsh") == 0 || br_strcasecmp(shell, "powershell") == 0) {
            br_sb_append_str(&script_body, "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n");
        } else if (br_strcasecmp(shell, "cmd") == 0) {
            br_sb_append_str(&script_body, "@echo off\r\n");
        }
        br_sb_append_str(&script_body, req->command ? req->command : "");
        if (br_strcasecmp(shell, "pwsh") == 0 || br_strcasecmp(shell, "powershell") == 0) {
            /* Match GitHub Actions: propagate failing native command $LASTEXITCODE on PowerShell */
            br_sb_append_str(&script_body, "\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE) -and $LASTEXITCODE -ne 0) { exit $LASTEXITCODE }\n");
        } else {
            br_sb_append_char(&script_body, '\n');
        }

        bool script_ok = true;
#ifdef _WIN32
        (void)ps_encoded;
        /* Always write PowerShell scripts to a private 0600 .ps1 file (never leak secrets via -EncodedCommand on cmdline!) */
        if (br_strcasecmp(shell, "pwsh") == 0 || br_strcasecmp(shell, "powershell") == 0) {
            /* Prepend UTF-8 BOM so Windows PowerShell 5.1 reads UTF-8 scripts cleanly */
            br_strbuf bom; br_sb_init_cap(&bom, script_body.len + 3);
            br_sb_append(&bom, "\xEF\xBB\xBF", 3);
            br_sb_append(&bom, script_body.data, script_body.len);
            script_ok = br_write_file_private(script_path, bom.data, bom.len);
            br_sb_free(&bom);
        } else {
            script_ok = br_write_file_private(script_path, script_body.data, script_body.len);
        }
#else
        (void)ps_encoded;
        script_ok = br_write_file_private(script_path, script_body.data, script_body.len);
#endif
        br_sb_free(&script_body);
        if (!script_ok) {
            free(ps_encoded);
            snprintf(err, err_cap, "failed to write step script file");
            br_kv_free(&merged_env);
            br_rm_rf(step_dir);
            return false;
        }
    }

    log_processor lp;
    lp_init(&lp, req, res);

#ifdef _WIN32
    br_strbuf cmdbuf; br_sb_init(&cmdbuf);
    br_strlist win_args; br_sl_init(&win_args);
    char win_prog[1024] = {0};
    const char *win_child_path = NULL;
    for (size_t i = 0; i < merged_env.len; i++) {
        if (br_strcasecmp(merged_env.items[i].key, "PATH") == 0) {
            win_child_path = merged_env.items[i].val;
            break;
        }
    }
    if (direct_argv) {
        const char *jtxt = req->command ? req->command : "";
        br_jval *jv = br_json_parse(jtxt, strlen(jtxt));
        if (!jv || jv->type != BR_J_ARR || jv->len == 0) {
            br_json_free(jv);
            br_sb_free(&cmdbuf);
            br_sl_free(&win_args);
            free(ps_encoded);
            snprintf(err, err_cap, "argv-direct requires a non-empty JSON string array");
            br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
            return false;
        }
        for (size_t ai = 0; ai < jv->len; ai++) {
            const br_jval *el = jv->items[ai];
            if (!el || el->type != BR_J_STR || !el->sval) {
                br_json_free(jv);
                br_sb_free(&cmdbuf);
                br_sl_free(&win_args);
                free(ps_encoded);
                snprintf(err, err_cap, "argv-direct element must be a string");
                br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
                return false;
            }
            if (ai == 0) {
                snprintf(win_prog, sizeof(win_prog), "%s", el->sval);
            } else {
                br_sb_append_char(&cmdbuf, ' ');
            }
            win_append_quoted_arg(&cmdbuf, el->sval);
            br_sl_push(&win_args, el->sval);
        }
        br_json_free(jv);
    } else if (direct_node) {
        snprintf(win_prog, sizeof(win_prog), "node");
        br_sl_push(&win_args, "node");
        br_sl_push(&win_args, req->command ? req->command : "");
        br_sb_append_str(&cmdbuf, "node \"");
        const char *nc = req->command ? req->command : "";
        size_t bs = 0;
        for (const char *p = nc; *p; p++) {
            if (*p == '\\') {
                bs++;
                br_sb_append_char(&cmdbuf, '\\');
            } else if (*p == '"') {
                while (bs > 0) { br_sb_append_char(&cmdbuf, '\\'); bs--; }
                br_sb_append_str(&cmdbuf, "\\\"");
            } else {
                bs = 0;
                br_sb_append_char(&cmdbuf, *p);
            }
        }
        while (bs > 0) { br_sb_append_char(&cmdbuf, '\\'); bs--; }
        br_sb_append_char(&cmdbuf, '"');
    } else if (br_strcasecmp(shell, "bash") == 0 || br_strcasecmp(shell, "sh") == 0) {
        char bash_exe[2048] = {0};
        if (find_non_wsl_exe_in_path(win_child_path, "bash", bash_exe, sizeof(bash_exe)) ||
            find_bash_win(bash_exe, sizeof(bash_exe))) {
            br_sb_append_fmt(&cmdbuf, "\"%s\" --noprofile --norc \"%s\"", bash_exe, script_path);
        } else {
            br_sb_free(&cmdbuf);
            br_sl_free(&win_args);
            free(ps_encoded);
            snprintf(err, err_cap, "bash executable not found on PATH (WSL System32\\bash.exe skipped)");
            br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
            return false;
        }
    } else if (br_strcasecmp(shell, "pwsh") == 0) {
        snprintf(win_prog, sizeof(win_prog), "pwsh");
        br_sl_push(&win_args, "pwsh");
        br_sl_push(&win_args, "-NoProfile");
        br_sl_push(&win_args, "-NonInteractive");
        br_sl_push(&win_args, "-OutputFormat");
        br_sl_push(&win_args, "Text");
        br_sl_push(&win_args, "-ExecutionPolicy");
        br_sl_push(&win_args, "Bypass");
        br_sl_push(&win_args, "-File");
        br_sl_push(&win_args, script_path);
        br_sb_append_fmt(&cmdbuf, "pwsh -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -File \"%s\"", script_path);
    } else if (br_strcasecmp(shell, "powershell") == 0) {
        snprintf(win_prog, sizeof(win_prog), "powershell.exe");
        br_sb_append_fmt(&cmdbuf, "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -File \"%s\"", script_path);
    } else if (br_strcasecmp(shell, "cmd") == 0) {
        snprintf(win_prog, sizeof(win_prog), "cmd.exe");
        br_sb_append_fmt(&cmdbuf, "cmd.exe /D /E:ON /V:OFF /S /C \"\"%s\"\"", script_path);
    } else if (br_strcasecmp(shell, "python") == 0) {
        snprintf(win_prog, sizeof(win_prog), "python");
        br_sl_push(&win_args, "python");
        br_sl_push(&win_args, script_path);
        br_sb_append_fmt(&cmdbuf, "python \"%s\"", script_path);
    } else {
        bool saw_ph = false;
        const char *sp = shell;
        int tok_i = 0;
        while (*sp && tok_i < 62) {
            while (*sp == ' ' || *sp == '\t') sp++;
            if (!*sp) break;
            br_strbuf tb; br_sb_init(&tb);
            int q = 0; /* 0=none, 1=single, 2=double */
            while (*sp) {
                if (q == 0 && (*sp == ' ' || *sp == '\t')) break;
                if (sp[0] == '{' && sp[1] == '0' && sp[2] == '}') {
                    br_sb_append_str(&tb, script_path);
                    saw_ph = true;
                    sp += 3;
                    continue;
                }
                if (q == 0) {
                    if (*sp == '\'') { q = 1; sp++; continue; }
                    if (*sp == '"')  { q = 2; sp++; continue; }
                    br_sb_append_char(&tb, *sp++);
                } else if (q == 1) {
                    if (*sp == '\'') { q = 0; sp++; continue; }
                    br_sb_append_char(&tb, *sp++);
                } else {
                    if (*sp == '"') { q = 0; sp++; continue; }
                    if (*sp == '\\' && sp[1] == '"') { br_sb_append_char(&tb, '"'); sp += 2; continue; }
                    br_sb_append_char(&tb, *sp++);
                }
            }
            if (tok_i == 0 && tb.data && tb.len > 0 && tb.len < sizeof(win_prog)) {
                memcpy(win_prog, tb.data, tb.len + 1);
            }
            if (tok_i > 0) br_sb_append_char(&cmdbuf, ' ');
            win_append_quoted_arg(&cmdbuf, tb.data ? tb.data : "");
            br_sl_push(&win_args, tb.data ? tb.data : "");
            br_sb_free(&tb);
            tok_i++;
        }
        if (!saw_ph) {
            if (tok_i > 0) br_sb_append_char(&cmdbuf, ' ');
            win_append_quoted_arg(&cmdbuf, script_path);
            br_sl_push(&win_args, script_path);
        }
    }
    free(ps_encoded);
    char *cmdline = br_sb_take(&cmdbuf);

    /* Resolve bare executable name against child's merged PATH (GITHUB_PATH / extra_path / env.PATH),
     * directory-first so GITHUB_PATH shims (.cmd/.bat) properly shadow later system .exe binaries! */
    char win_app_path[4096] = {0};
    if (win_prog[0] != '\0' &&
        !strchr(win_prog, '\\') && !strchr(win_prog, '/') && !strchr(win_prog, ':')) {
        bool prog_is_bash = (br_strcasecmp(win_prog, "bash") == 0 || br_strcasecmp(win_prog, "bash.exe") == 0);
        bool prog_is_sh = (br_strcasecmp(win_prog, "sh") == 0 || br_strcasecmp(win_prog, "sh.exe") == 0);
        if (prog_is_bash || prog_is_sh) {
            bool found_sh = false;
            if (prog_is_sh && find_non_wsl_exe_in_path(win_child_path, "sh", win_app_path, sizeof(win_app_path))) {
                found_sh = true;
            } else if (find_non_wsl_exe_in_path(win_child_path, "bash", win_app_path, sizeof(win_app_path)) ||
                       find_bash_win(win_app_path, sizeof(win_app_path))) {
                found_sh = true;
            }
            if (!found_sh) {
                free(cmdline);
                br_sl_free(&win_args);
                snprintf(err, err_cap, "%s executable not found on PATH (WSL System32\\bash.exe skipped)", win_prog);
                br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
                return false;
            }
        } else if (win_child_path && *win_child_path) {
            (void)find_exe_in_path_dir_first(win_child_path, win_prog, win_app_path, sizeof(win_app_path));
        }
    } else if (win_prog[0] != '\0') {
        size_t wplen = strlen(win_prog);
        if (wplen >= 4 && (br_strcasecmp(win_prog + wplen - 4, ".cmd") == 0 ||
                           br_strcasecmp(win_prog + wplen - 4, ".bat") == 0)) {
            snprintf(win_app_path, sizeof(win_app_path), "%s", win_prog);
        }
    }
    if (win_app_path[0] != '\0') {
        size_t alen = strlen(win_app_path);
        bool is_batch = (alen >= 4 && (br_strcasecmp(win_app_path + alen - 4, ".cmd") == 0 ||
                                       br_strcasecmp(win_app_path + alen - 4, ".bat") == 0));
        if (is_batch) {
            /* Safe BatBadBut-hardened .cmd/.bat dispatch: rebuild cmdline from raw win_args with cmd.exe quoting! */
            br_strbuf bcmd; br_sb_init(&bcmd);
            br_sb_append_str(&bcmd, "cmd.exe /D /E:ON /V:OFF /S /C \"");
            bool bat_ok = win_append_cmd_bat_arg(&bcmd, win_app_path);
            for (size_t wi = 1; bat_ok && wi < win_args.len; wi++) {
                br_sb_append_char(&bcmd, ' ');
                bat_ok = win_append_cmd_bat_arg(&bcmd, win_args.items[wi]);
            }
            br_sb_append_char(&bcmd, '"');
            if (!bat_ok) {
                br_sb_free(&bcmd);
                free(cmdline);
                br_sl_free(&win_args);
                snprintf(err, err_cap, "cannot safely pass CR/LF, quote, or '%%' argument to Windows .cmd/.bat wrapper");
                br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
                return false;
            }
            free(cmdline);
            cmdline = br_sb_take(&bcmd);
            win_app_path[0] = '\0';
        }
    }
    br_sl_free(&win_args);

    /* Build case-insensitively sorted Windows NUL-terminated ANSI environment block */
    br_kv *sorted_env = NULL;
    if (merged_env.len > 0) {
        sorted_env = (br_kv *)malloc(merged_env.len * sizeof(br_kv));
        if (sorted_env) {
            memcpy(sorted_env, merged_env.items, merged_env.len * sizeof(br_kv));
            /* Insertion sort (fast, no extra global comparator needed) */
            for (size_t i = 1; i < merged_env.len; i++) {
                br_kv cur = sorted_env[i];
                size_t j = i;
                while (j > 0 && _stricmp(sorted_env[j - 1].key, cur.key) > 0) {
                    sorted_env[j] = sorted_env[j - 1];
                    j--;
                }
                sorted_env[j] = cur;
            }
        }
    }
    br_strbuf env_blk; br_sb_init(&env_blk);
    const br_kv *ekv = sorted_env ? sorted_env : merged_env.items;
    for (size_t i = 0; i < merged_env.len; i++) {
        br_sb_append_str(&env_blk, ekv[i].key);
        br_sb_append_char(&env_blk, '=');
        br_sb_append_str(&env_blk, ekv[i].val);
        br_sb_append_char(&env_blk, '\0');
    }
    br_sb_append_char(&env_blk, '\0');
    free(sorted_env);

    InitOnceExecuteOnce(&g_spawn_cs_once, init_spawn_cs, NULL, NULL);
    EnterCriticalSection(&g_spawn_cs);

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rd_pipe = NULL, wr_pipe = NULL;
    if (!CreatePipe(&rd_pipe, &wr_pipe, &sa, 0)) {
        LeaveCriticalSection(&g_spawn_cs);
        snprintf(err, err_cap, "CreatePipe failed");
        free(cmdline);
        br_sb_free(&env_blk); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }
    SetHandleInformation(rd_pipe, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul_in = CreateFileA("NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, NULL);

    HANDLE job = CreateJobObjectA(NULL, NULL);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
        memset(&jeli, 0, sizeof(jeli));
        jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr_pipe;
    si.hStdError = wr_pipe;
    si.hStdInput = (nul_in != INVALID_HANDLE_VALUE) ? nul_in : GetStdHandle(STD_INPUT_HANDLE);

    BOOL ok = CreateProcessA(
        win_app_path[0] ? win_app_path : NULL, cmdline, NULL, NULL, TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW,
        env_blk.data,
        (req->workdir && *req->workdir) ? req->workdir : NULL,
        &si, &pi
    );
    CloseHandle(wr_pipe);
    if (nul_in != INVALID_HANDLE_VALUE) CloseHandle(nul_in);
    LeaveCriticalSection(&g_spawn_cs);
    free(cmdline);
    br_sb_free(&env_blk);

    if (!ok) {
        DWORD e = GetLastError();
        snprintf(err, err_cap, "CreateProcessA failed (err=%lu) for shell '%s'", (unsigned long)e, shell);
        CloseHandle(rd_pipe);
        if (job) CloseHandle(job);
        br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }

    if (job && !AssignProcessToJobObject(job, pi.hProcess)) {
        CloseHandle(job);
        job = NULL;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    /* Non-blocking drain loop with wall-clock timeout & cancellation polling */
    double deadline = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    double next_cancel_chk = t0 + 50.0;
    bool cancelled = false;
    bool sig_cancelled = false;
    char buf[8192];
    for (;;) {
        DWORD avail = 0;
        bool read_any = false;
        if (PeekNamedPipe(rd_pipe, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD got = 0;
            DWORD to_read = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            if (ReadFile(rd_pipe, buf, to_read, &got, NULL) && got > 0) {
                lp_feed(&lp, buf, got);
                read_any = true;
            }
        }
        /* Always check signal stop, cancellation & timeout even under continuous stdout/stderr */
        double now_w = br_now_ms();
        bool sig_hit = (!req->ignore_sig_stop && br_signal_stopped());
        if (sig_hit || (req->cancel_file && *req->cancel_file && now_w >= next_cancel_chk)) {
            if (!sig_hit) next_cancel_chk = now_w + 50.0;
            if (sig_hit || br_cancel_file_hit(req->cancel_file)) {
                cancelled = true;
                sig_cancelled = sig_hit;
                int sn = sig_hit ? br_signal_num() : 0;
                DWORD ec = (sig_hit && sn > 0 && sn < 126) ? (DWORD)(128 + sn) : (sig_hit ? 143u : 130u);
                if (job) TerminateJobObject(job, ec);
                else TerminateProcess(pi.hProcess, ec);
                WaitForSingleObject(pi.hProcess, 2000);
                break;
            }
        }
        if (deadline > 0.0 && now_w >= deadline) {
            res->timed_out = true;
            if (job) TerminateJobObject(job, 124);
            else TerminateProcess(pi.hProcess, 124);
            WaitForSingleObject(pi.hProcess, 2000);
            break;
        }
        if (read_any) continue;
        DWORD wait = WaitForSingleObject(pi.hProcess, 5);
        if (wait == WAIT_OBJECT_0) {
            /* Final pipe drain */
            while (PeekNamedPipe(rd_pipe, NULL, 0, NULL, &avail, NULL) && avail > 0) {
                DWORD got = 0;
                if (!ReadFile(rd_pipe, buf, sizeof(buf), &got, NULL) || got == 0) break;
                lp_feed(&lp, buf, got);
            }
            break;
        }
    }

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    if (sig_cancelled) {
        int sn = br_signal_num();
        res->exit_code = (sn > 0 && sn < 126) ? (128 + sn) : 143;
    } else {
        res->exit_code = cancelled ? 130 : (res->timed_out ? 124 : (int)exit_code);
    }
    CloseHandle(pi.hProcess);
    CloseHandle(rd_pipe);
    if (job) CloseHandle(job); /* guarantees full process-tree cleanup! */
#else
    /* Build POSIX envp with OOM checks */
    char **envp = (char **)calloc(merged_env.len + 1, sizeof(char *));
    if (!envp) {
        snprintf(err, err_cap, "out of memory");
        br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }
    for (size_t i = 0; i < merged_env.len; i++) {
        size_t kl = strlen(merged_env.items[i].key), vl = strlen(merged_env.items[i].val);
        char *entry = (char *)malloc(kl + vl + 2);
        if (!entry) {
            for (size_t j = 0; j < i; j++) free(envp[j]);
            free(envp);
            snprintf(err, err_cap, "out of memory");
            br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
            return false;
        }
        memcpy(entry, merged_env.items[i].key, kl);
        entry[kl] = '=';
        memcpy(entry + kl + 1, merged_env.items[i].val, vl + 1);
        envp[i] = entry;
    }

#ifdef __linux__
    br_lx_bufs *lx = NULL;
#define BR_LX_FREE() do { free(lx); lx = NULL; } while (0)
#else
#define BR_LX_FREE() do { } while (0)
#endif
    int pipefd[2];
#ifdef __linux__
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
#else
    if (pipe(pipefd) != 0 || fcntl(pipefd[0], F_SETFD, FD_CLOEXEC) != 0 || fcntl(pipefd[1], F_SETFD, FD_CLOEXEC) != 0) {
#endif
        snprintf(err, err_cap, "pipe() failed");
        for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
        free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
        return false;
    }

    /* Pre-parse shell argv, maxfd & ALL sandbox paths/strings BEFORE fork() (100% async-signal safe post-fork!) */
    char *pre_cargv[64];
    int pre_cargc = 0;
    char *pre_cargv_allocs[64];
    int pre_calloc_n = 0;
    char *pre_exec_prog = NULL;
    char *pre_exec_argv[8] = {0};
    if (direct_argv) {
        /* Parsed right before fork() into direct_argv_vec so there is no 64-arg limit and no /bin/sh env stripping! */
    } else if (direct_node) {
        pre_exec_prog = "node";
        pre_exec_argv[0] = "node";
        pre_exec_argv[1] = (char *)(req->command ? req->command : "");
        pre_exec_argv[2] = NULL;
    } else if (br_strcasecmp(shell, "bash") == 0) {
        pre_exec_prog = "bash";
        pre_exec_argv[0] = "bash"; pre_exec_argv[1] = "--noprofile"; pre_exec_argv[2] = "--norc"; pre_exec_argv[3] = script_path; pre_exec_argv[4] = NULL;
    } else if (br_strcasecmp(shell, "sh") == 0) {
        pre_exec_prog = "sh";
        pre_exec_argv[0] = "sh"; pre_exec_argv[1] = script_path; pre_exec_argv[2] = NULL;
    } else if (br_strcasecmp(shell, "pwsh") == 0) {
        pre_exec_prog = "pwsh";
        pre_exec_argv[0] = "pwsh"; pre_exec_argv[1] = "-NoProfile"; pre_exec_argv[2] = "-NonInteractive"; pre_exec_argv[3] = "-File"; pre_exec_argv[4] = script_path; pre_exec_argv[5] = NULL;
    } else if (br_strcasecmp(shell, "python") == 0) {
        pre_exec_prog = "python3";
        pre_exec_argv[0] = "python3"; pre_exec_argv[1] = script_path; pre_exec_argv[2] = NULL;
    } else {
        bool saw_ph = false;
        const char *sp = shell;
        while (*sp && pre_cargc < 62) {
            while (*sp == ' ' || *sp == '\t') sp++;
            if (!*sp) break;
            br_strbuf tb; br_sb_init(&tb);
            int q = 0; /* 0=none, 1=single, 2=double */
            while (*sp) {
                if (q == 0 && (*sp == ' ' || *sp == '\t')) break;
                if (sp[0] == '{' && sp[1] == '0' && sp[2] == '}') {
                    br_sb_append_str(&tb, script_path);
                    saw_ph = true;
                    sp += 3;
                    continue;
                }
                if (q == 0) {
                    if (*sp == '\'') { q = 1; sp++; continue; }
                    if (*sp == '"')  { q = 2; sp++; continue; }
                    if (*sp == '\\' && sp[1]) { br_sb_append_char(&tb, sp[1]); sp += 2; continue; }
                    br_sb_append_char(&tb, *sp++);
                } else if (q == 1) {
                    if (*sp == '\'') { q = 0; sp++; continue; }
                    br_sb_append_char(&tb, *sp++);
                } else {
                    if (*sp == '"') { q = 0; sp++; continue; }
                    if (*sp == '\\' && (sp[1] == '"' || sp[1] == '\\' || sp[1] == '$' || sp[1] == '`')) {
                        br_sb_append_char(&tb, sp[1]); sp += 2; continue;
                    }
                    br_sb_append_char(&tb, *sp++);
                }
            }
            char *tok = br_sb_take(&tb);
            if (tok) {
                pre_cargv[pre_cargc++] = tok;
                pre_cargv_allocs[pre_calloc_n++] = tok;
            }
        }
        if (!saw_ph && pre_cargc < 63) pre_cargv[pre_cargc++] = script_path;
        pre_cargv[pre_cargc] = NULL;
    }
    long pre_maxfd = sysconf(_SC_OPEN_MAX);
    if (pre_maxfd < 64) pre_maxfd = 4096;
    if (pre_maxfd > 65536) pre_maxfd = 65536;

#ifdef __linux__
    /* Pre-format ALL Linux sandbox maps, staging dirs, and ancestor RO mounts before fork() */
    uid_t pre_uid = getuid();
    gid_t pre_gid = getgid();
    char pre_uid_map[64] = {0}, pre_gid_map[64] = {0};
    size_t pre_uid_map_len = (size_t)snprintf(pre_uid_map, sizeof(pre_uid_map), "%u %u 1\n", (unsigned)pre_uid, (unsigned)pre_uid);
    size_t pre_gid_map_len = (size_t)snprintf(pre_gid_map, sizeof(pre_gid_map), "%u %u 1\n", (unsigned)pre_gid, (unsigned)pre_gid);

    lx = (br_lx_bufs *)calloc(1, sizeof(br_lx_bufs));
    if (!lx) {
        snprintf(err, err_cap, "out of memory allocating Linux exec buffers");
        close(pipefd[0]); close(pipefd[1]);
        for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
        for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
        free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }
#define sb_stg               (lx->sb_stg)
#define sb_ns                (lx->sb_ns)
#define sb_nt                (lx->sb_nt)
#define sb_nt2               (lx->sb_nt2)
#define sb_wd_canon          (lx->sb_wd_canon)
#define sb_wd_expose         (lx->sb_wd_expose)
#define sb_extra_rw          (lx->sb_extra_rw)
#define sb_tmp_root          (lx->sb_tmp_root)
#define sb_slash_tmp_root    (lx->sb_slash_tmp_root)
#define sb_dev_shm_root      (lx->sb_dev_shm_root)
#define sb_var_tmp_root      (lx->sb_var_tmp_root)
#define sb_var_tmp_wd_rel    (lx->sb_var_tmp_wd_rel)
#define sb_var_tmp_extra_rel (lx->sb_var_tmp_extra_rel)
#define sb_var_tmp_ev_rel    (lx->sb_var_tmp_ev_rel)
#define sb_nt3               (lx->sb_nt3)
#define sb_step_rel          (lx->sb_step_rel)
#define sb_wd_tmp_rel        (lx->sb_wd_tmp_rel)
#define sb_extra_tmp_rel     (lx->sb_extra_tmp_rel)
#define sb_ev_tmp_rel        (lx->sb_ev_tmp_rel)
#define sb_slash_tmp_wd_rel    (lx->sb_slash_tmp_wd_rel)
#define sb_slash_tmp_extra_rel (lx->sb_slash_tmp_extra_rel)
#define sb_slash_tmp_ev_rel    (lx->sb_slash_tmp_ev_rel)
#define sb_state_dir         (lx->sb_state_dir)
#define sb_cache_dir         (lx->sb_cache_dir)
#define sb_mask_file         (lx->sb_mask_file)
#define sb_anc_ro            (lx->sb_anc_ro)
#define sb_keep_src          (lx->sb_keep_src)
#define sb_keep_dst          (lx->sb_keep_dst)
#define sb_keep_parent       (lx->sb_keep_parent)
#define sb_ev_src            (lx->sb_ev_src)
#define sb_ev_dst            (lx->sb_ev_dst)
#define sb_ev_parent1        (lx->sb_ev_parent1)
#define sb_ev_parent2        (lx->sb_ev_parent2)
#define tr_ws_canon          (lx->tr_ws_canon)
#define tr_step_canon        (lx->tr_step_canon)
#define tr_rtemp_canon       (lx->tr_rtemp_canon)
#define tr_ev_canon          (lx->tr_ev_canon)

    bool sb_prebind_step_rw = false;
    bool sb_prebind_wd_rw = false;
    bool sb_prebind_extra_rw = false;
    bool sb_has_tmp_base = false;
    bool sb_also_mask_slash_tmp = false;
    bool sb_mask_dev_shm = false;
    bool sb_mask_var_tmp = false;
    unsigned long sb_devnull_flags = 0UL;
    unsigned long sb_anc_ro_flags[48];
    int sb_anc_ro_n = 0;
    bool sb_keep_ro[4] = { false, false, false, false };
    unsigned long sb_keep_flags[4] = { 0UL, 0UL, 0UL, 0UL };
    int sb_keep_n = 0;
    unsigned long sb_ev_flags = 0UL;

    bool use_sandbox = req->sandbox || req->sandbox_strict;
    bool use_trace = (!use_sandbox && req->trace_dep_file && req->trace_dep_file[0] != '\0');
    pid_t pre_ppid = getpid();
    if (use_trace && req->env) {
        static const char *const tr_sens_envs[] = { "GOCACHE", "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "HOME", NULL };
        for (int si = 0; tr_sens_envs[si]; si++) {
            const char *ov = br_kv_get(req->env, tr_sens_envs[si]);
            if (ov) {
                const char *hv = getenv(tr_sens_envs[si]);
                if (!hv || strcmp(ov, hv) != 0) {
                    use_trace = false;
                    break;
                }
            }
        }
    }
    if (use_trace) {
        const char *ws_src = (req->workspace && req->workspace[0]) ? req->workspace : req->workdir;
        if (ws_src && *ws_src) {
            if (!realpath(ws_src, tr_ws_canon)) snprintf(tr_ws_canon, sizeof(tr_ws_canon), "%s", ws_src);
            size_t wl = strlen(tr_ws_canon);
            while (wl > 1 && tr_ws_canon[wl - 1] == '/') tr_ws_canon[--wl] = '\0';
        }
        if (!realpath(step_dir, tr_step_canon)) snprintf(tr_step_canon, sizeof(tr_step_canon), "%s", step_dir);
        size_t sl = strlen(tr_step_canon);
        while (sl > 1 && tr_step_canon[sl - 1] == '/') tr_step_canon[--sl] = '\0';
        const char *rt_env = br_kv_get(&merged_env, "RUNNER_TEMP");
        if (rt_env && *rt_env) {
            char *tmp_base = (char *)malloc(4096);
            char *tmp_canon = (char *)malloc(4096);
            char *rt_try = (char *)malloc(4096);
            if (tmp_base && tmp_canon && rt_try) {
                tmp_base[0] = '\0';
                br_temp_dir(tmp_base, 4096);
                const char *tc = (tmp_base[0] && realpath(tmp_base, tmp_canon)) ? tmp_canon : tmp_base;
                if (tc && *tc && realpath(rt_env, rt_try)) {
                    size_t tcl = strlen(tc);
                    if (tc == tmp_canon) {
                        while (tcl > 1 && tmp_canon[tcl - 1] == '/') tmp_canon[--tcl] = '\0';
                    }
                    /* Only trust RUNNER_TEMP as an ignore prefix when it is a bloodrun-owned br-step-rt-* dir under temp_dir! */
                    if (strncmp(rt_try, tc, tcl) == 0 && strncmp(rt_try + tcl, "/br-step-rt-", 12) == 0 &&
                        strchr(rt_try + tcl + 12, '/') == NULL) {
                        struct stat rst;
                        if (lstat(rt_try, &rst) == 0 && S_ISDIR(rst.st_mode) && rst.st_uid == getuid() && (rst.st_mode & 0022U) == 0) {
                            snprintf(tr_rtemp_canon, sizeof(tr_rtemp_canon), "%s", rt_try);
                        }
                    }
                }
            }
            free(tmp_base);
            free(tmp_canon);
            free(rt_try);
        }
        if (req->event_path && req->event_path[0]) {
            if (!realpath(req->event_path, tr_ev_canon)) snprintf(tr_ev_canon, sizeof(tr_ev_canon), "%s", req->event_path);
        }
    }
    if (use_sandbox) {
        char step_canon[4096];
        const char *step_cmp = realpath(step_dir, step_canon) ? step_canon : step_dir;
        /* Always canonicalize workdir (falling back to getcwd if empty/relative) so post-mount chdir() crosses overmounts! */
        if (req->workdir && *req->workdir) {
            if (!realpath(req->workdir, sb_wd_canon)) {
                snprintf(err, err_cap, "bloodrun: --sandbox failed: cannot canonicalize workdir '%s'", req->workdir);
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
        } else {
            if (!getcwd(sb_wd_canon, sizeof(sb_wd_canon))) {
                snprintf(err, err_cap, "bloodrun: --sandbox failed: cannot determine current working directory");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
        }
        if (sb_wd_canon[0] != '/') {
            snprintf(err, err_cap, "bloodrun: --sandbox failed: canonical workdir is not absolute");
            close(pipefd[0]); close(pipefd[1]);
            for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
            for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
            free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
            return false;
        }
        const char *wd_p = sb_wd_canon;
        snprintf(sb_wd_expose, sizeof(sb_wd_expose), "%s", sb_wd_canon);
        if (req->extra_rw_dir && req->extra_rw_dir[0]) {
            char er_real[4096];
            const char *er_src = realpath(req->extra_rw_dir, er_real) ? er_real : req->extra_rw_dir;
            struct stat st_er;
            if (er_src[0] == '/' && stat(er_src, &st_er) == 0 && S_ISDIR(st_er.st_mode)) {
                snprintf(sb_extra_rw, sizeof(sb_extra_rw), "%s", er_src);
                size_t erl = strlen(sb_extra_rw);
                while (erl > 1 && sb_extra_rw[erl - 1] == '/') sb_extra_rw[--erl] = '\0';
            }
        }
        char slash_tmp_canon[4096];
        if (!realpath("/tmp", slash_tmp_canon)) snprintf(slash_tmp_canon, sizeof(slash_tmp_canon), "/tmp");
        {
            size_t stcl = strlen(slash_tmp_canon);
            while (stcl > 1 && slash_tmp_canon[stcl - 1] == '/') slash_tmp_canon[--stcl] = '\0';
        }
        bool sb_wd_inside_state = false;
        if (snprintf(sb_stg, sizeof(sb_stg), "%s/.sb", step_cmp) >= (int)sizeof(sb_stg)) sb_stg[0] = '\0';
        if (sb_stg[0]) (void)mkdir(sb_stg, 0700);
        if (snprintf(sb_ns, sizeof(sb_ns), "%s/ns", sb_stg) >= (int)sizeof(sb_ns)) sb_ns[0] = '\0';
        if (snprintf(sb_nt, sizeof(sb_nt), "%s/nt", sb_stg) >= (int)sizeof(sb_nt)) sb_nt[0] = '\0';
        if (snprintf(sb_nt2, sizeof(sb_nt2), "%s/nt2", sb_stg) >= (int)sizeof(sb_nt2)) sb_nt2[0] = '\0';
        if (snprintf(sb_nt3, sizeof(sb_nt3), "%s/nt3", sb_stg) >= (int)sizeof(sb_nt3)) sb_nt3[0] = '\0';

        /* 1) Prepare state_dir whole-directory tmpfs mount + ancestor RO bind-mounts (canonicalized, fail-closed!) */
        if (g_sandbox_mask_dir[0] != '\0') {
            char sd_real[4096];
            const char *sd_src = realpath(g_sandbox_mask_dir, sd_real) ? sd_real : g_sandbox_mask_dir;
            struct stat st_sd;
            if (stat(sd_src, &st_sd) != 0 || !S_ISDIR(st_sd.st_mode)) {
                res->exit_code = 126;
                snprintf(err, err_cap, "bloodrun: --sandbox failed: cannot stat configured state mask dir");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
            {
                snprintf(sb_state_dir, sizeof(sb_state_dir), "%s", sd_src);
                size_t sdl = strlen(sb_state_dir);
                while (sdl > 1 && sb_state_dir[sdl - 1] == '/') sb_state_dir[--sdl] = '\0';

                bool wd_inside_state = br_is_anc_path(sb_state_dir, wd_p);
                sb_wd_inside_state = wd_inside_state;
                br_collect_ro_ancestors(sb_state_dir, step_cmp, wd_p, slash_tmp_canon, wd_inside_state,
                                        sb_anc_ro, sb_anc_ro_flags, &sb_anc_ro_n, 48);

                /* Scope <state_dir>/work to ONLY this run's workdir (<state_dir>/work/<run_dir>) in BOTH normal & strict --sandbox! */
                char work_root[4096];
                int wrn = snprintf(work_root, sizeof(work_root), "%s/work", sb_state_dir);
                if (wrn > 0 && (size_t)wrn < sizeof(work_root)) {
                    size_t wrl = (size_t)wrn;
                    char ws_canon[4096] = {0};
                    const char *work_probe = wd_p;
                    if (!(work_probe[0] && strncmp(work_probe, work_root, wrl) == 0 && work_probe[wrl] == '/')) {
                        if (req->workspace && req->workspace[0] && realpath(req->workspace, ws_canon)) {
                            work_probe = ws_canon;
                        }
                    }
                    if (work_probe[0] && strncmp(work_probe, work_root, wrl) == 0 && work_probe[wrl] == '/') {
                        const char *rem = work_probe + wrl + 1;
                        const char *rsl = strchr(rem, '/');
                        size_t clen = rsl ? (size_t)(rsl - rem) : strlen(rem);
                        if (clen > 0 && clen < 256 && sb_keep_n < 4) {
                            int n1 = snprintf(sb_keep_parent[sb_keep_n], sizeof(sb_keep_parent[0]), "%s/work", sb_ns);
                            int n2 = snprintf(sb_keep_src[sb_keep_n], sizeof(sb_keep_src[0]), "%s/%.*s", work_root, (int)clen, rem);
                            int n3 = snprintf(sb_keep_dst[sb_keep_n], sizeof(sb_keep_dst[0]), "%s/work/%.*s", sb_ns, (int)clen, rem);
                            if (n1 > 0 && (size_t)n1 < sizeof(sb_keep_parent[0]) &&
                                n2 > 0 && (size_t)n2 < sizeof(sb_keep_src[0]) &&
                                n3 > 0 && (size_t)n3 < sizeof(sb_keep_dst[0])) {
                                memcpy(sb_wd_expose, sb_keep_src[sb_keep_n], sizeof(sb_wd_expose));
                                sb_wd_expose[sizeof(sb_wd_expose) - 1] = '\0';
                                sb_keep_ro[sb_keep_n] = false;
                                sb_keep_flags[sb_keep_n] = 0UL;
                                sb_keep_n++;
                            }
                        }
                    }
                    /* Expose ONLY this run's trusted out-of-band req->event_path (<state_dir>/work/<run>.priv/event.json)
                     * strictly READ-ONLY (NEVER trust step-overridable merged_env["GITHUB_EVENT_PATH"]!) */
                    const char *ev_env = (req->event_path && req->event_path[0] == '/') ? req->event_path : NULL;
                    if (ev_env) {
                        char ev_real[4096];
                        const char *ev_src = realpath(ev_env, ev_real) ? ev_real : ev_env;
                        struct stat st_ev;
                        if (stat(ev_src, &st_ev) == 0 && S_ISREG(st_ev.st_mode) && st_ev.st_uid == pre_uid &&
                            strncmp(ev_src, work_root, wrl) == 0 && ev_src[wrl] == '/') {
                            const char *erem = ev_src + wrl + 1;
                            const char *esl = strchr(erem, '/');
                            if (esl && strcmp(esl + 1, "event.json") == 0) {
                                size_t edlen = (size_t)(esl - erem);
                                if (edlen > 5 && edlen < 256 && memcmp(erem + edlen - 5, ".priv", 5) == 0) {
                                    int m1 = snprintf(sb_ev_parent1, sizeof(sb_ev_parent1), "%s/work", sb_ns);
                                    int m2 = snprintf(sb_ev_parent2, sizeof(sb_ev_parent2), "%s/work/%.*s", sb_ns, (int)edlen, erem);
                                    int m3 = snprintf(sb_ev_dst, sizeof(sb_ev_dst), "%s/work/%.*s/event.json", sb_ns, (int)edlen, erem);
                                    int m4 = snprintf(sb_ev_src, sizeof(sb_ev_src), "%s", ev_src);
                                    if (m1 > 0 && (size_t)m1 < sizeof(sb_ev_parent1) &&
                                        m2 > 0 && (size_t)m2 < sizeof(sb_ev_parent2) &&
                                        m3 > 0 && (size_t)m3 < sizeof(sb_ev_dst) &&
                                        m4 > 0 && (size_t)m4 < sizeof(sb_ev_src)) {
                                        sb_ev_flags = br_statvfs_remount_flags(ev_src, NULL);
                                    } else {
                                        sb_ev_src[0] = '\0';
                                        sb_ev_dst[0] = '\0';
                                    }
                                }
                            }
                        }
                    }
                }
                if (!req->sandbox_strict) {
                    /* Normal --sandbox: expose bin/ strictly READ-ONLY. Never expose all of artifacts/ across repos;
                     * only bind-mount artifacts/<repo_slug> RO when trusted <run>.priv/artifacts_slug names one safe repo dir! */
                    if (sb_keep_n < 4) {
                        char sp[4096];
                        int sn = snprintf(sp, sizeof(sp), "%s/bin", sb_state_dir);
                        struct stat kst;
                        if (sn > 0 && (size_t)sn < sizeof(sp) && stat(sp, &kst) == 0 && S_ISDIR(kst.st_mode)) {
                            sb_keep_parent[sb_keep_n][0] = '\0';
                            int n2 = snprintf(sb_keep_src[sb_keep_n], sizeof(sb_keep_src[0]), "%s", sp);
                            int n3 = snprintf(sb_keep_dst[sb_keep_n], sizeof(sb_keep_dst[0]), "%s/bin", sb_ns);
                            if (n2 > 0 && (size_t)n2 < sizeof(sb_keep_src[0]) &&
                                n3 > 0 && (size_t)n3 < sizeof(sb_keep_dst[0])) {
                                sb_keep_ro[sb_keep_n] = true;
                                sb_keep_flags[sb_keep_n] = br_statvfs_remount_flags(sp, NULL);
                                sb_keep_n++;
                            }
                        }
                    }
                    if (sb_keep_n < 4 && sb_ev_src[0] != '\0') {
                        const char *ev_slash = strrchr(sb_ev_src, '/');
                        if (ev_slash && strcmp(ev_slash + 1, "event.json") == 0) {
                            char slug_file[4096];
                            size_t dlen = (size_t)(ev_slash - sb_ev_src);
                            int sfn = snprintf(slug_file, sizeof(slug_file), "%.*s/artifacts_slug", (int)dlen, sb_ev_src);
                            if (sfn > 0 && (size_t)sfn < sizeof(slug_file)) {
                                int sfd = open(slug_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
                                if (sfd >= 0) {
                                    struct stat sst;
                                    char slug[256] = {0};
                                    ssize_t nr = 0;
                                    if (fstat(sfd, &sst) == 0 && S_ISREG(sst.st_mode) && sst.st_uid == pre_uid &&
                                        sst.st_size > 0 && sst.st_size < (off_t)sizeof(slug)) {
                                        nr = read(sfd, slug, (size_t)sst.st_size);
                                    }
                                    close(sfd);
                                    while (nr > 0 && (slug[nr - 1] == '\n' || slug[nr - 1] == '\r')) slug[--nr] = '\0';
                                    bool slug_ok = (nr > 0 && strcmp(slug, ".") != 0 && strcmp(slug, "..") != 0);
                                    for (ssize_t si = 0; slug_ok && si < nr; si++) {
                                        unsigned char ch = (unsigned char)slug[si];
                                        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                                              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) {
                                            slug_ok = false;
                                        }
                                    }
                                    if (slug_ok) {
                                        char art_root[4096], art_repo[4096], ar_real[4096], ap_real[4096];
                                        int an1 = snprintf(art_root, sizeof(art_root), "%s/artifacts", sb_state_dir);
                                        int an2 = snprintf(art_repo, sizeof(art_repo), "%s/artifacts/%s", sb_state_dir, slug);
                                        struct stat ast;
                                        if (an1 > 0 && (size_t)an1 < sizeof(art_root) &&
                                            an2 > 0 && (size_t)an2 < sizeof(art_repo) &&
                                            realpath(art_root, ar_real) && realpath(art_repo, ap_real) &&
                                            stat(ap_real, &ast) == 0 && S_ISDIR(ast.st_mode)) {
                                            size_t arl = strlen(ar_real);
                                            while (arl > 1 && ar_real[arl - 1] == '/') ar_real[--arl] = '\0';
                                            if (strncmp(ap_real, ar_real, arl) == 0 && ap_real[arl] == '/' &&
                                                strchr(ap_real + arl + 1, '/') == NULL) {
                                                int m1 = snprintf(sb_keep_parent[sb_keep_n], sizeof(sb_keep_parent[0]), "%s/artifacts", sb_ns);
                                                int m2 = snprintf(sb_keep_src[sb_keep_n], sizeof(sb_keep_src[0]), "%s", ap_real);
                                                int m3 = snprintf(sb_keep_dst[sb_keep_n], sizeof(sb_keep_dst[0]), "%s/artifacts/%s", sb_ns, slug);
                                                if (m1 > 0 && (size_t)m1 < sizeof(sb_keep_parent[0]) &&
                                                    m2 > 0 && (size_t)m2 < sizeof(sb_keep_src[0]) &&
                                                    m3 > 0 && (size_t)m3 < sizeof(sb_keep_dst[0])) {
                                                    sb_keep_ro[sb_keep_n] = true;
                                                    sb_keep_flags[sb_keep_n] = br_statvfs_remount_flags(ap_real, NULL);
                                                    sb_keep_n++;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        /* 2) Prepare cache_dir mask in sandbox_strict (canonicalized, fail-closed, skip if hidden under sb_state_dir!) */
        if (req->sandbox_strict && g_sandbox_cache_dir[0] != '\0') {
            if (!br_dir_exists(g_sandbox_cache_dir)) (void)br_mkdir_private(g_sandbox_cache_dir);
            char c_real[4096];
            const char *c_src = realpath(g_sandbox_cache_dir, c_real) ? c_real : g_sandbox_cache_dir;
            struct stat st_c;
            if (stat(c_src, &st_c) != 0 || !S_ISDIR(st_c.st_mode)) {
                res->exit_code = 126;
                snprintf(err, err_cap, "bloodrun: --sandbox strict failed: cannot prepare configured cache mask dir");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
            {
                char c_clean[4096];
                snprintf(c_clean, sizeof(c_clean), "%s", c_src);
                size_t cdl = strlen(c_clean);
                while (cdl > 1 && c_clean[cdl - 1] == '/') c_clean[--cdl] = '\0';
                bool hidden_by_state = sb_state_dir[0] != '\0' && br_is_anc_path(sb_state_dir, c_clean);
                for (int ki = 0; hidden_by_state && ki < sb_keep_n; ki++) {
                    if (br_is_anc_path(sb_keep_src[ki], c_clean)) hidden_by_state = false;
                }
                if (!hidden_by_state) {
                    snprintf(sb_cache_dir, sizeof(sb_cache_dir), "%s", c_clean);
                    br_collect_ro_ancestors(sb_cache_dir, step_cmp, wd_p, slash_tmp_canon, false,
                                            sb_anc_ro, sb_anc_ro_flags, &sb_anc_ro_n, 48);
                }
            }
        }

        /* 3) Prepare external private key / agent config file mask (canonicalized, fail-closed, skip if hidden under sb_state_dir!) */
        if (g_sandbox_mask_file[0] != '\0') {
            char mf_real[4096];
            const char *mf_src = realpath(g_sandbox_mask_file, mf_real) ? mf_real : g_sandbox_mask_file;
            struct stat st_f;
            if (stat(mf_src, &st_f) != 0 || !S_ISREG(st_f.st_mode)) {
                res->exit_code = 126;
                snprintf(err, err_cap, "bloodrun: --sandbox failed: cannot stat configured secret mask file");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
            {
                bool hidden_by_state = sb_state_dir[0] != '\0' && br_is_anc_path(sb_state_dir, mf_src);
                for (int ki = 0; hidden_by_state && ki < sb_keep_n; ki++) {
                    if (br_is_anc_path(sb_keep_src[ki], mf_src)) hidden_by_state = false;
                }
                if (!hidden_by_state) {
                    snprintf(sb_mask_file, sizeof(sb_mask_file), "%s", mf_src);
                    sb_devnull_flags = br_statvfs_remount_flags("/dev/null", NULL);
                    br_collect_ro_ancestors(sb_mask_file, step_cmp, wd_p, slash_tmp_canon, false,
                                            sb_anc_ro, sb_anc_ro_flags, &sb_anc_ro_n, 48);
                }
            }
        }

        /* Sort collected RO ancestors shallowest -> deepest so parent mounts are always applied before child mounts! */
        for (int i = 0; i < sb_anc_ro_n; i++) {
            for (int j = i + 1; j < sb_anc_ro_n; j++) {
                if (strlen(sb_anc_ro[j]) < strlen(sb_anc_ro[i])) {
                    char tmp_p[4096];
                    memcpy(tmp_p, sb_anc_ro[i], 4096);
                    memcpy(sb_anc_ro[i], sb_anc_ro[j], 4096);
                    memcpy(sb_anc_ro[j], tmp_p, 4096);
                    unsigned long tf = sb_anc_ro_flags[i];
                    sb_anc_ro_flags[i] = sb_anc_ro_flags[j];
                    sb_anc_ro_flags[j] = tf;
                }
            }
        }

        /* Widen sb_wd_expose to trusted canonical req->workspace (NEVER step-overridable GITHUB_WORKSPACE env!) when
         * step runs in a subdir (`working-directory:`) outside state_dir, keeping sibling dirs RW under --sandbox/--sandbox-strict! */
        if (!sb_wd_inside_state && sb_wd_canon[0] == '/' && req->workspace && req->workspace[0] == '/') {
            char ws_canon[4096];
            if (realpath(req->workspace, ws_canon)) {
                size_t wsl = strlen(ws_canon);
                while (wsl > 1 && ws_canon[wsl - 1] == '/') ws_canon[--wsl] = '\0';
                bool safe_ws = (ws_canon[0] == '/' && wsl > 1) &&
                               strcmp(ws_canon, "/tmp") != 0 &&
                               strcmp(ws_canon, slash_tmp_canon) != 0 &&
                               br_is_anc_path(ws_canon, sb_wd_canon) &&
                               !br_is_anc_path(ws_canon, step_cmp) &&
                               !(sb_state_dir[0] && (br_is_anc_path(ws_canon, sb_state_dir) || br_is_anc_path(sb_state_dir, ws_canon))) &&
                               !(sb_cache_dir[0] && (br_is_anc_path(ws_canon, sb_cache_dir) || br_is_anc_path(sb_cache_dir, ws_canon))) &&
                               !(sb_mask_file[0] && br_is_anc_path(ws_canon, sb_mask_file));
                if (safe_ws) {
                    snprintf(sb_wd_expose, sizeof(sb_wd_expose), "%s", ws_canon);
                }
            }
        }

        /* 4) Prepare isolated temp dir (/tmp and custom TMPDIR) whenever sandbox_strict is active (fail-closed!) */
        if (req->sandbox_strict) {
            char tmp_real[4096], step_real[4096];
            if (!realpath(tmp_root, tmp_real) || !realpath(step_dir, step_real)) {
                snprintf(err, err_cap, "bloodrun: --sandbox strict failed: cannot canonicalize temp directory");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
            /* Canonicalize /tmp itself so symlinked /tmp (e.g. /tmp -> /var/tmp) is never double-mounted! */
            char slash_tmp_real[4096];
            if (!realpath("/tmp", slash_tmp_real)) snprintf(slash_tmp_real, sizeof(slash_tmp_real), "/tmp");
            size_t strl = strlen(slash_tmp_real);
            while (strl > 1 && slash_tmp_real[strl - 1] == '/') slash_tmp_real[--strl] = '\0';
            /* If TMPDIR is inside canonical /tmp, isolate at canonical /tmp directly so it never hides step_dir! */
            if (br_is_anc_path(slash_tmp_real, tmp_real)) {
                snprintf(sb_tmp_root, sizeof(sb_tmp_root), "%s", slash_tmp_real);
            } else {
                snprintf(sb_tmp_root, sizeof(sb_tmp_root), "%s", tmp_real);
            }
            size_t trl = strlen(sb_tmp_root);
            while (trl > 1 && sb_tmp_root[trl - 1] == '/') sb_tmp_root[--trl] = '\0';
            if (sb_tmp_root[0] != '/' || trl <= 1 || strncmp(step_real, sb_tmp_root, trl) != 0 || step_real[trl] != '/') {
                snprintf(err, err_cap, "bloodrun: --sandbox strict failed: step temp dir outside canonical temp root");
                close(pipefd[0]); close(pipefd[1]);
                for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
                for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
                free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
                return false;
            }
            sb_has_tmp_base = true;
            /* Also preserve trusted CLI req->event_path outside state_dir (e.g., /tmp/br-art-.../event.json) RO inside tmpfs! */
            if (sb_ev_src[0] == '\0' && req->event_path && req->event_path[0] == '/') {
                char ev_real2[4096];
                const char *ev_src2 = realpath(req->event_path, ev_real2) ? ev_real2 : req->event_path;
                struct stat st_ev2;
                bool inside_state = sb_state_dir[0] != '\0' && br_is_anc_path(sb_state_dir, ev_src2);
                if (!inside_state && stat(ev_src2, &st_ev2) == 0 && S_ISREG(st_ev2.st_mode) && st_ev2.st_uid == pre_uid) {
                    int m4 = snprintf(sb_ev_src, sizeof(sb_ev_src), "%s", ev_src2);
                    if (m4 > 0 && (size_t)m4 < sizeof(sb_ev_src)) {
                        sb_ev_flags = br_statvfs_remount_flags(ev_src2, NULL);
                    } else {
                        sb_ev_src[0] = '\0';
                    }
                }
            }
            snprintf(sb_step_rel, sizeof(sb_step_rel), "%s", step_real + trl + 1);
            if (sb_wd_expose[0] && strncmp(sb_wd_expose, sb_tmp_root, trl) == 0 && sb_wd_expose[trl] == '/') {
                snprintf(sb_wd_tmp_rel, sizeof(sb_wd_tmp_rel), "%s", sb_wd_expose + trl + 1);
            }
            if (sb_extra_rw[0] && strncmp(sb_extra_rw, sb_tmp_root, trl) == 0 && sb_extra_rw[trl] == '/') {
                snprintf(sb_extra_tmp_rel, sizeof(sb_extra_tmp_rel), "%s", sb_extra_rw + trl + 1);
            }
            if (sb_ev_src[0] && strncmp(sb_ev_src, sb_tmp_root, trl) == 0 && sb_ev_src[trl] == '/') {
                snprintf(sb_ev_tmp_rel, sizeof(sb_ev_tmp_rel), "%s", sb_ev_src + trl + 1);
            }
            if (strcmp(sb_tmp_root, slash_tmp_real) != 0 && slash_tmp_real[0] == '/' && strl > 1) {
                /* Always isolate host /tmp too (even when workdir lives inside /tmp, exposing ONLY run workspace!) */
                sb_also_mask_slash_tmp = true;
                snprintf(sb_slash_tmp_root, sizeof(sb_slash_tmp_root), "%s", slash_tmp_real);
                if (sb_wd_expose[0] && strncmp(sb_wd_expose, slash_tmp_real, strl) == 0 && sb_wd_expose[strl] == '/') {
                    snprintf(sb_slash_tmp_wd_rel, sizeof(sb_slash_tmp_wd_rel), "%s", sb_wd_expose + strl + 1);
                }
                if (sb_extra_rw[0] && strncmp(sb_extra_rw, slash_tmp_real, strl) == 0 && sb_extra_rw[strl] == '/') {
                    snprintf(sb_slash_tmp_extra_rel, sizeof(sb_slash_tmp_extra_rel), "%s", sb_extra_rw + strl + 1);
                }
                if (sb_ev_src[0] && strncmp(sb_ev_src, slash_tmp_real, strl) == 0 && sb_ev_src[strl] == '/') {
                    snprintf(sb_slash_tmp_ev_rel, sizeof(sb_slash_tmp_ev_rel), "%s", sb_ev_src + strl + 1);
                }
            }
            /* Also isolate /dev/shm and /var/tmp in sandbox_strict so concurrent jobs cannot share POSIX shm or /var/tmp state! */
            {
                struct stat st_ds;
                if (stat("/dev/shm", &st_ds) == 0 && S_ISDIR(st_ds.st_mode)) {
                    char ds_real[4096];
                    const char *ds_p = realpath("/dev/shm", ds_real) ? ds_real : "/dev/shm";
                    char ds_clean[4096];
                    snprintf(ds_clean, sizeof(ds_clean), "%s", ds_p);
                    size_t dsl = strlen(ds_clean);
                    while (dsl > 1 && ds_clean[dsl - 1] == '/') ds_clean[--dsl] = '\0';
                    if (ds_clean[0] == '/' && dsl > 1 &&
                        strcmp(ds_clean, sb_tmp_root) != 0 &&
                        (!sb_also_mask_slash_tmp || strcmp(ds_clean, sb_slash_tmp_root) != 0) &&
                        !br_is_anc_path(ds_clean, step_cmp) &&
                        !br_is_anc_path(ds_clean, sb_wd_expose) &&
                        !(sb_extra_rw[0] && br_is_anc_path(ds_clean, sb_extra_rw)) &&
                        !(sb_state_dir[0] && br_is_anc_path(ds_clean, sb_state_dir)) &&
                        !(sb_cache_dir[0] && br_is_anc_path(ds_clean, sb_cache_dir)) &&
                        !(sb_mask_file[0] && br_is_anc_path(ds_clean, sb_mask_file))) {
                        sb_mask_dev_shm = true;
                        snprintf(sb_dev_shm_root, sizeof(sb_dev_shm_root), "%s", ds_clean);
                    }
                }
            }
            {
                struct stat st_vt;
                if (stat("/var/tmp", &st_vt) == 0 && S_ISDIR(st_vt.st_mode)) {
                    char vt_real[4096];
                    const char *vt_p = realpath("/var/tmp", vt_real) ? vt_real : "/var/tmp";
                    char vt_clean[4096];
                    snprintf(vt_clean, sizeof(vt_clean), "%s", vt_p);
                    size_t vtl = strlen(vt_clean);
                    while (vtl > 1 && vt_clean[vtl - 1] == '/') vt_clean[--vtl] = '\0';
                    if (vt_clean[0] == '/' && vtl > 1 &&
                        strcmp(vt_clean, sb_tmp_root) != 0 &&
                        (!sb_also_mask_slash_tmp || strcmp(vt_clean, sb_slash_tmp_root) != 0) &&
                        (!sb_mask_dev_shm || strcmp(vt_clean, sb_dev_shm_root) != 0) &&
                        !br_is_anc_path(vt_clean, step_cmp) &&
                        !(sb_state_dir[0] && br_is_anc_path(vt_clean, sb_state_dir)) &&
                        !(sb_cache_dir[0] && br_is_anc_path(vt_clean, sb_cache_dir)) &&
                        !(sb_mask_file[0] && br_is_anc_path(vt_clean, sb_mask_file))) {
                        sb_mask_var_tmp = true;
                        snprintf(sb_var_tmp_root, sizeof(sb_var_tmp_root), "%s", vt_clean);
                        if (sb_wd_expose[0] && strncmp(sb_wd_expose, vt_clean, vtl) == 0 && sb_wd_expose[vtl] == '/') {
                            snprintf(sb_var_tmp_wd_rel, sizeof(sb_var_tmp_wd_rel), "%s", sb_wd_expose + vtl + 1);
                        }
                        if (sb_extra_rw[0] && strncmp(sb_extra_rw, vt_clean, vtl) == 0 && sb_extra_rw[vtl] == '/') {
                            snprintf(sb_var_tmp_extra_rel, sizeof(sb_var_tmp_extra_rel), "%s", sb_extra_rw + vtl + 1);
                        }
                        if (sb_ev_src[0] && strncmp(sb_ev_src, vt_clean, vtl) == 0 && sb_ev_src[vtl] == '/') {
                            snprintf(sb_var_tmp_ev_rel, sizeof(sb_var_tmp_ev_rel), "%s", sb_ev_src + vtl + 1);
                        }
                    }
                }
            }
        }
        /* Pre-bind step_dir, extra_rw_dir, and external workdir RW before any shared ancestor dir is remounted RO!
         * Note: MUST also run when sb_has_tmp_base is true so a bind-mount of step_dir into sb_nt
         * never inherits MNT_READONLY when TMPDIR shares a writable ancestor (e.g. $HOME) with state_dir! */
        for (int ai = 0; ai < sb_anc_ro_n; ai++) {
            if (br_is_anc_path(sb_anc_ro[ai], step_cmp) && strcmp(sb_anc_ro[ai], step_cmp) != 0) {
                sb_prebind_step_rw = true;
            }
            if (!sb_wd_inside_state && br_is_anc_path(sb_anc_ro[ai], sb_wd_expose) && strcmp(sb_anc_ro[ai], sb_wd_expose) != 0) {
                sb_prebind_wd_rw = true;
            }
            if (sb_extra_rw[0] && br_is_anc_path(sb_anc_ro[ai], sb_extra_rw) && strcmp(sb_anc_ro[ai], sb_extra_rw) != 0) {
                sb_prebind_extra_rw = true;
            }
        }
    }
#endif

    br_jval *direct_jv = NULL;
    char **direct_argv_vec = NULL;
    if (direct_argv) {
        const char *jtxt = req->command ? req->command : "";
        direct_jv = br_json_parse(jtxt, strlen(jtxt));
        bool valid_da = (direct_jv && direct_jv->type == BR_J_ARR && direct_jv->len > 0);
        if (valid_da) {
            direct_argv_vec = (char **)calloc(direct_jv->len + 1, sizeof(char *));
            if (!direct_argv_vec) {
                valid_da = false;
            } else {
                for (size_t ai = 0; ai < direct_jv->len; ai++) {
                    const br_jval *el = direct_jv->items[ai];
                    if (!el || el->type != BR_J_STR || !el->sval) { valid_da = false; break; }
                    direct_argv_vec[ai] = el->sval;
                }
            }
        }
        if (!valid_da) {
            free(direct_argv_vec);
            br_json_free(direct_jv);
            snprintf(err, err_cap, "argv-direct requires a non-empty JSON string array");
            close(pipefd[0]); close(pipefd[1]);
            for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
            for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
            free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
            return false;
        }
    }

    pid_t pid = fork();
    if (pid < 0) {
        free(direct_argv_vec);
        br_json_free(direct_jv);
        snprintf(err, err_cap, "fork() failed");
        close(pipefd[0]); close(pipefd[1]);
        for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);
        for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
        free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir); BR_LX_FREE();
        return false;
    }
    if (pid == 0) {
        setpgid(0, 0);
        signal(SIGPIPE, SIG_DFL); /* restore default SIGPIPE (parent may ignore it for OpenSSL) */
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        if (pipefd[1] > 2) close(pipefd[1]);
        int dn = open("/dev/null", O_RDONLY);
        if (dn >= 0) {
            dup2(dn, STDIN_FILENO);
            if (dn > 2) close(dn);
        }
        /* Async-signal-safe close of all inherited FDs >= 3 (no opendir/malloc/sysconf after fork!) */
        {
            bool closed_all = false;
#if defined(__linux__) && defined(SYS_close_range)
            if (syscall(SYS_close_range, 3U, ~0U, 0U) == 0) closed_all = true;
#endif
            if (!closed_all) {
                for (int fdnum = 3; fdnum < (int)pre_maxfd; fdnum++) close(fdnum);
            }
        }
        if (req->sandbox || req->sandbox_strict) {
#ifdef __linux__
            if (pre_uid == 0) {
                const char *msg = "bloodrun: --sandbox refuses to run as root (uid 0 retains CAP_SYS_ADMIN in userns); run bloodrun as a non-root user\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            if (unshare(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNS) != 0) {
                const char *msg = "bloodrun: --sandbox failed: unshare(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNS) denied by kernel/AppArmor\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            /* Re-enable PR_SET_DUMPABLE briefly so /proc/self/{setgroups,uid_map,gid_map} are owned by this uid
             * (bloodrun server/agent call PR_SET_DUMPABLE=0, which otherwise makes /proc/self/setgroups EACCES!). */
            (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
            int fd = open("/proc/self/setgroups", O_WRONLY);
            if (fd < 0 || write(fd, "deny", 4) != 4) {
                if (fd >= 0) close(fd);
                const char *msg = "bloodrun: --sandbox failed: unable to write /proc/self/setgroups\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            close(fd);
            fd = open("/proc/self/uid_map", O_WRONLY);
            if (fd < 0 || write(fd, pre_uid_map, pre_uid_map_len) != (ssize_t)pre_uid_map_len) {
                if (fd >= 0) close(fd);
                const char *msg = "bloodrun: --sandbox failed: unable to write /proc/self/uid_map\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            close(fd);
            fd = open("/proc/self/gid_map", O_WRONLY);
            if (fd < 0 || write(fd, pre_gid_map, pre_gid_map_len) != (ssize_t)pre_gid_map_len) {
                if (fd >= 0) close(fd);
                const char *msg = "bloodrun: --sandbox failed: unable to write /proc/self/gid_map\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            close(fd);
            (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
            if (sethostname("bloodrun-sandbox", 16) != 0) { /* best-effort UTS label */ }

            /* Isolate mount propagation before installing read-only masks */
            if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
                const char *msg = "bloodrun: --sandbox failed: mount(MS_PRIVATE) failed\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }

            /* Mount private staging tmpfs on pre-created <step_dir>/.sb (no snprintf post-fork!) */
            bool stg_mounted = false;
            if (sb_state_dir[0] != '\0' || sb_has_tmp_base) {
                if (mount("tmpfs", sb_stg, "tmpfs", MS_NOSUID | MS_NODEV, "size=16m,mode=0700") != 0) _exit(126);
                stg_mounted = true;
            }

            /* 1) Stage allowed keep subdirs RW BEFORE marking parent dirs read-only! */
            if (sb_state_dir[0] != '\0') {
                if (mkdir(sb_ns, 0755) != 0 || mount("tmpfs", sb_ns, "tmpfs", MS_NOSUID | MS_NODEV, "size=8m,mode=0755") != 0) _exit(126);
                for (int ki = 0; ki < sb_keep_n; ki++) {
                    if (sb_keep_parent[ki][0] != '\0') (void)mkdir(sb_keep_parent[ki], 0755);
                    if (mkdir(sb_keep_dst[ki], 0755) != 0 || mount(sb_keep_src[ki], sb_keep_dst[ki], NULL, MS_BIND, NULL) != 0) _exit(126);
                    if (sb_keep_ro[ki] && mount(NULL, sb_keep_dst[ki], NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_keep_flags[ki], NULL) != 0) _exit(126);
                }
                if (sb_ev_src[0] != '\0' && sb_ev_dst[0] != '\0') {
                    (void)mkdir(sb_ev_parent1, 0755);
                    (void)mkdir(sb_ev_parent2, 0700);
                    int efd = open(sb_ev_dst, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
                    if (efd < 0) _exit(126);
                    close(efd);
                    if (mount(sb_ev_src, sb_ev_dst, NULL, MS_BIND, NULL) != 0) _exit(126);
                    if (mount(NULL, sb_ev_dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_ev_flags, NULL) != 0) _exit(126);
                }
            }

            /* 1b) Pre-bind step_dir, extra_rw_dir, and external workdir RW so remounting shared parent dirs RO preserves RW access! */
            if (sb_prebind_step_rw) {
                if (mount(step_dir, step_dir, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(126);
            }
            if (sb_prebind_wd_rw) {
                if (mount(sb_wd_expose, sb_wd_expose, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(126);
            }
            if (sb_prebind_extra_rw) {
                if (mount(sb_extra_rw, sb_extra_rw, NULL, MS_BIND | MS_REC, NULL) != 0) _exit(126);
            }

            /* 2) Read-only bind-mount ALL writable ancestor dirs shallowest -> deepest using MS_BIND|MS_REC (preserves submounts!) */
            for (int ai = 0; ai < sb_anc_ro_n; ai++) {
                if (mount(sb_anc_ro[ai], sb_anc_ro[ai], NULL, MS_BIND | MS_REC, NULL) != 0) _exit(126);
                if (mount(NULL, sb_anc_ro[ai], NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_anc_ro_flags[ai], NULL) != 0) _exit(126);
            }

            /* 3) Move staged tmpfs onto <state_dir> and remount <state_dir> itself read-only (keep submounts stay RW!) */
            if (sb_state_dir[0] != '\0') {
                if (mount(sb_ns, sb_state_dir, NULL, MS_MOVE, NULL) != 0) _exit(126);
                if (mount(NULL, sb_state_dir, NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) != 0) _exit(126);
            }

            /* 4) Mask shared <cache_dir> in sandbox_strict */
            if (sb_cache_dir[0] != '\0') {
                if (mount("tmpfs", sb_cache_dir, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "size=4k,mode=000") != 0) {
                    const char *msg = "bloodrun: --sandbox strict failed: unable to mask shared cache directory\n";
                    ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                    _exit(126);
                }
            }

            /* 5) Mask external private key / agent config file read-only (preserving /dev/null mount flags!) */
            if (sb_mask_file[0] != '\0') {
                if (mount("/dev/null", sb_mask_file, NULL, MS_BIND, NULL) != 0) {
                    const char *msg = "bloodrun: --sandbox failed: unable to mask external private key file\n";
                    ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                    _exit(126);
                }
                if (mount(NULL, sb_mask_file, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_devnull_flags, NULL) != 0) {
                    _exit(126);
                }
            }

            /* 5) Isolate temp dir (/tmp and custom TMPDIR) in sandbox_strict exposing ONLY step_dir (& workdir if inside) */
            if (sb_has_tmp_base) {
                if (mkdir(sb_nt, 0755) != 0 || mount("tmpfs", sb_nt, "tmpfs", MS_NOSUID | MS_NODEV, "size=256m,mode=1777") != 0) _exit(126);
                /* Async-signal-safe mkdir -p inside sb_nt for sb_step_rel */
                char cur[4096];
                size_t ntl = strlen(sb_nt);
                if (ntl >= sizeof(cur) - 2) _exit(126);
                memcpy(cur, sb_nt, ntl + 1);
                const char *p = sb_step_rel;
                while (*p) {
                    const char *sl = strchr(p, '/');
                    size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                    if (segl > 0) {
                        size_t cl = strlen(cur);
                        if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                        cur[cl] = '/';
                        memcpy(cur + cl + 1, p, segl);
                        cur[cl + 1 + segl] = '\0';
                        (void)mkdir(cur, 0700);
                    }
                    if (!sl) break;
                    p = sl + 1;
                }
                if (mount(step_dir, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                if (sb_wd_tmp_rel[0] != '\0') {
                    memcpy(cur, sb_nt, ntl + 1);
                    p = sb_wd_tmp_rel;
                    while (*p) {
                        const char *sl = strchr(p, '/');
                        size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                        if (segl > 0) {
                            size_t cl = strlen(cur);
                            if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                            cur[cl] = '/';
                            memcpy(cur + cl + 1, p, segl);
                            cur[cl + 1 + segl] = '\0';
                            (void)mkdir(cur, 0700);
                        }
                        if (!sl) break;
                        p = sl + 1;
                    }
                    if (mount(sb_wd_expose, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                }
                if (sb_extra_tmp_rel[0] != '\0') {
                    memcpy(cur, sb_nt, ntl + 1);
                    p = sb_extra_tmp_rel;
                    while (*p) {
                        const char *sl = strchr(p, '/');
                        size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                        if (segl > 0) {
                            size_t cl = strlen(cur);
                            if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                            cur[cl] = '/';
                            memcpy(cur + cl + 1, p, segl);
                            cur[cl + 1 + segl] = '\0';
                            (void)mkdir(cur, 0700);
                        }
                        if (!sl) break;
                        p = sl + 1;
                    }
                    if (mount(sb_extra_rw, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                }
                if (sb_ev_tmp_rel[0] != '\0' && sb_ev_src[0] != '\0') {
                    memcpy(cur, sb_nt, ntl + 1);
                    p = sb_ev_tmp_rel;
                    while (*p) {
                        const char *sl = strchr(p, '/');
                        size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                        if (segl > 0) {
                            size_t cl = strlen(cur);
                            if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                            cur[cl] = '/';
                            memcpy(cur + cl + 1, p, segl);
                            cur[cl + 1 + segl] = '\0';
                            if (sl) {
                                (void)mkdir(cur, 0700);
                            } else {
                                int efd = open(cur, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
                                if (efd < 0) _exit(126);
                                close(efd);
                            }
                        }
                        if (!sl) break;
                        p = sl + 1;
                    }
                    if (mount(sb_ev_src, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                    if (mount(NULL, cur, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_ev_flags, NULL) != 0) _exit(126);
                }
                if (mount(sb_nt, sb_tmp_root, NULL, MS_MOVE, NULL) != 0) _exit(126);
                if (sb_also_mask_slash_tmp) {
                    if (sb_slash_tmp_wd_rel[0] != '\0' || sb_slash_tmp_extra_rel[0] != '\0' || (sb_slash_tmp_ev_rel[0] != '\0' && sb_ev_src[0] != '\0')) {
                        if (mkdir(sb_nt2, 0755) != 0 || mount("tmpfs", sb_nt2, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777") != 0) _exit(126);
                        size_t nt2l = strlen(sb_nt2);
                        if (nt2l >= sizeof(cur) - 2) _exit(126);
                        if (sb_slash_tmp_wd_rel[0] != '\0') {
                            memcpy(cur, sb_nt2, nt2l + 1);
                            p = sb_slash_tmp_wd_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    (void)mkdir(cur, 0700);
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_wd_expose, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                        }
                        if (sb_slash_tmp_extra_rel[0] != '\0') {
                            memcpy(cur, sb_nt2, nt2l + 1);
                            p = sb_slash_tmp_extra_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    (void)mkdir(cur, 0700);
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_extra_rw, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                        }
                        if (sb_slash_tmp_ev_rel[0] != '\0' && sb_ev_src[0] != '\0') {
                            memcpy(cur, sb_nt2, nt2l + 1);
                            p = sb_slash_tmp_ev_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    if (sl) {
                                        (void)mkdir(cur, 0700);
                                    } else {
                                        int efd = open(cur, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
                                        if (efd < 0) _exit(126);
                                        close(efd);
                                    }
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_ev_src, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                            if (mount(NULL, cur, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_ev_flags, NULL) != 0) _exit(126);
                        }
                        if (mount(sb_nt2, sb_slash_tmp_root, NULL, MS_MOVE, NULL) != 0) _exit(126);
                    } else {
                        if (mount("tmpfs", sb_slash_tmp_root, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777") != 0) _exit(126);
                    }
                }
                if (sb_mask_dev_shm) {
                    if (mount("tmpfs", sb_dev_shm_root, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777") != 0) _exit(126);
                }
                if (sb_mask_var_tmp) {
                    if (sb_var_tmp_wd_rel[0] != '\0' || sb_var_tmp_extra_rel[0] != '\0' || (sb_var_tmp_ev_rel[0] != '\0' && sb_ev_src[0] != '\0')) {
                        if (mkdir(sb_nt3, 0755) != 0 || mount("tmpfs", sb_nt3, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777") != 0) _exit(126);
                        size_t nt3l = strlen(sb_nt3);
                        if (nt3l >= sizeof(cur) - 2) _exit(126);
                        if (sb_var_tmp_wd_rel[0] != '\0') {
                            memcpy(cur, sb_nt3, nt3l + 1);
                            p = sb_var_tmp_wd_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    (void)mkdir(cur, 0700);
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_wd_expose, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                        }
                        if (sb_var_tmp_extra_rel[0] != '\0') {
                            memcpy(cur, sb_nt3, nt3l + 1);
                            p = sb_var_tmp_extra_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    (void)mkdir(cur, 0700);
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_extra_rw, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                        }
                        if (sb_var_tmp_ev_rel[0] != '\0' && sb_ev_src[0] != '\0') {
                            memcpy(cur, sb_nt3, nt3l + 1);
                            p = sb_var_tmp_ev_rel;
                            while (*p) {
                                const char *sl = strchr(p, '/');
                                size_t segl = sl ? (size_t)(sl - p) : strlen(p);
                                if (segl > 0) {
                                    size_t cl = strlen(cur);
                                    if (cl + 1 + segl >= sizeof(cur)) _exit(126);
                                    cur[cl] = '/';
                                    memcpy(cur + cl + 1, p, segl);
                                    cur[cl + 1 + segl] = '\0';
                                    if (sl) {
                                        (void)mkdir(cur, 0700);
                                    } else {
                                        int efd = open(cur, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0444);
                                        if (efd < 0) _exit(126);
                                        close(efd);
                                    }
                                }
                                if (!sl) break;
                                p = sl + 1;
                            }
                            if (mount(sb_ev_src, cur, NULL, MS_BIND, NULL) != 0) _exit(126);
                            if (mount(NULL, cur, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | sb_ev_flags, NULL) != 0) _exit(126);
                        }
                        if (mount(sb_nt3, sb_var_tmp_root, NULL, MS_MOVE, NULL) != 0) _exit(126);
                    } else {
                        if (mount("tmpfs", sb_var_tmp_root, "tmpfs", MS_NOSUID | MS_NODEV, "size=64m,mode=1777") != 0) _exit(126);
                    }
                }
            }
            if (stg_mounted) {
                (void)umount2(sb_stg, MNT_DETACH);
            }
            (void)rmdir(sb_stg);

            struct rlimit rl_core = { 0, 0 };
            (void)setrlimit(RLIMIT_CORE, &rl_core);
            /* Race-free inner PID-1 fork: sync_pipe detects if outer died before PR_SET_PDEATHSIG! */
            int pdeath_pipe[2] = { -1, -1 };
            if (pipe2(pdeath_pipe, O_CLOEXEC) != 0) { pdeath_pipe[0] = -1; pdeath_pipe[1] = -1; }
            pid_t inner = fork();
            if (inner < 0) _exit(126);
            if (inner > 0) {
                if (pdeath_pipe[0] >= 0) close(pdeath_pipe[0]);
                int ist = 0;
                while (waitpid(inner, &ist, 0) < 0) {
                    if (errno != EINTR) _exit(1);
                }
                if (pdeath_pipe[1] >= 0) close(pdeath_pipe[1]);
                if (WIFEXITED(ist)) _exit(WEXITSTATUS(ist));
                if (WIFSIGNALED(ist)) _exit(128 + WTERMSIG(ist));
                _exit(1);
            }
            if (pdeath_pipe[1] >= 0) close(pdeath_pipe[1]);
            (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
            if (pdeath_pipe[0] >= 0) {
                struct pollfd pfd = { pdeath_pipe[0], POLLIN, 0 };
                if (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLHUP)) _exit(126);
                close(pdeath_pipe[0]);
            }
            /* Remount private /proc inside PID namespace so /proc/<host_pid>/root cannot escape mount masks! */
            if (mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) != 0) {
                const char *msg = "bloodrun: --sandbox failed: unable to remount private /proc in PID namespace\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
                const char *msg = "bloodrun: --sandbox failed: PR_SET_NO_NEW_PRIVS failed\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
#else
            const char *msg = "bloodrun: --sandbox mount/user namespaces are supported on Linux only\n";
            ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
            _exit(126);
#endif
        }
        /* chdir AFTER sandbox mount masks are in place (use canonical absolute path in sandbox so fs->pwd crosses overmounts!) */
#ifdef __linux__
        if (use_trace) {
            const char *tr_prog = NULL;
            char *const *tr_argv = NULL;
            if (direct_argv_vec) {
                tr_prog = direct_argv_vec[0]; tr_argv = direct_argv_vec;
            } else if (pre_exec_prog) {
                tr_prog = pre_exec_prog; tr_argv = pre_exec_argv;
            } else if (pre_cargc > 0) {
                tr_prog = pre_cargv[0]; tr_argv = pre_cargv;
            }
            if (tr_prog) {
                br_trace_middleman_exec(
                    pre_ppid,
                    req->trace_dep_file,
                    tr_ws_canon,
                    tr_step_canon,
                    tr_rtemp_canon,
                    tr_ev_canon,
                    req->workdir,
                    envp,
                    tr_prog,
                    tr_argv
                );
            }
            _exit(127);
        }
        if (use_sandbox) {
            if (chdir(sb_wd_canon) != 0) _exit(126);
        } else
#endif
        if (req->workdir && *req->workdir) {
            if (chdir(req->workdir) != 0) _exit(126);
        }
        /* Apply envp via environ for execvp (no br_strcasecmp/tolower post-fork!) */
        environ = envp;
        if (direct_argv_vec) {
            execvp(direct_argv_vec[0], direct_argv_vec);
        } else if (pre_exec_prog) {
            execvp(pre_exec_prog, pre_exec_argv);
        } else if (pre_cargc > 0) {
            execvp(pre_cargv[0], pre_cargv);
        }
        _exit(127);
    }
    free(direct_argv_vec);
    br_json_free(direct_jv);
    for (int ci = 0; ci < pre_calloc_n; ci++) free(pre_cargv_allocs[ci]);

    (void)setpgid(pid, pid); /* avoid parent/child setpgid race */
    close(pipefd[1]);
    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    double deadline = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    double next_cancel_chk = t0 + 50.0;
    bool cancelled = false;
    bool sig_cancelled = false;
    bool pipe_open = true;
    int status = 0;
    bool reaped = false;
    char buf[8192];

    while (!reaped || pipe_open) {
        if (pipe_open) {
            struct pollfd pfd = { pipefd[0], POLLIN, 0 };
            int poll_ms = 5;
            if (poll(&pfd, 1, poll_ms) > 0) {
                ssize_t n = read(pipefd[0], buf, sizeof(buf));
                if (n > 0) lp_feed(&lp, buf, (size_t)n);
                else if (n == 0) pipe_open = false;
                else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) pipe_open = false;
            }
        } else if (!reaped) {
            /* Avoid 100% CPU busy-spin if child closed stdout/stderr before exiting */
            (void)poll(NULL, 0, 5);
        }
        if (!reaped) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid || (r < 0 && errno != EINTR)) {
                reaped = true;
                /* Reap any orphaned background grandchildren in the step process group */
                kill(-pid, SIGKILL);
                /* Drain remaining buffered pipe bytes cleanly */
                while (pipe_open) {
                    ssize_t n = read(pipefd[0], buf, sizeof(buf));
                    if (n > 0) lp_feed(&lp, buf, (size_t)n);
                    else if (n < 0 && errno == EINTR) continue;
                    else pipe_open = false;
                }
            } else {
                double now_p = br_now_ms();
                bool sig_hit = (!req->ignore_sig_stop && br_signal_stopped());
                if (sig_hit || (req->cancel_file && *req->cancel_file && now_p >= next_cancel_chk)) {
                    if (!sig_hit) next_cancel_chk = now_p + 50.0;
                    if (sig_hit || br_cancel_file_hit(req->cancel_file)) {
                        cancelled = true;
                        sig_cancelled = sig_hit;
                        if (sig_hit) {
                            kill(-pid, SIGTERM);
                            kill(pid, SIGTERM);
                            double kill_dl = br_now_ms() + 500.0;
                            while (br_now_ms() < kill_dl) {
                                pid_t wr = waitpid(pid, &status, WNOHANG);
                                if (wr == pid || (wr < 0 && errno != EINTR)) {
                                    reaped = true;
                                    break;
                                }
                                (void)poll(NULL, 0, 10);
                            }
                        }
                        if (!reaped) {
                            kill(-pid, SIGKILL);
                            kill(pid, SIGKILL);
                            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                            reaped = true;
                        } else {
                            kill(-pid, SIGKILL);
                        }
                        pipe_open = false;
                    }
                } else if (deadline > 0.0 && now_p >= deadline) {
                    res->timed_out = true;
                    kill(-pid, SIGKILL);
                    kill(pid, SIGKILL);
                    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                    reaped = true;
                    pipe_open = false;
                }
            }
        }
    }
    close(pipefd[0]);
    for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
    free(envp);

    if (sig_cancelled) {
        int sn = br_signal_num();
        res->exit_code = (sn > 0 && sn < 126) ? (128 + sn) : 143;
    } else if (cancelled) res->exit_code = 130;
    else if (res->timed_out) res->exit_code = 124;
    else if (WIFEXITED(status)) res->exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res->exit_code = 128 + WTERMSIG(status);
    else res->exit_code = 1;
    BR_LX_FREE();
#undef BR_LX_FREE
#ifdef __linux__
#undef sb_stg
#undef sb_ns
#undef sb_nt
#undef sb_nt2
#undef sb_wd_canon
#undef sb_wd_expose
#undef sb_extra_rw
#undef sb_tmp_root
#undef sb_slash_tmp_root
#undef sb_dev_shm_root
#undef sb_var_tmp_root
#undef sb_var_tmp_wd_rel
#undef sb_var_tmp_extra_rel
#undef sb_var_tmp_ev_rel
#undef sb_nt3
#undef sb_step_rel
#undef sb_wd_tmp_rel
#undef sb_extra_tmp_rel
#undef sb_ev_tmp_rel
#undef sb_slash_tmp_wd_rel
#undef sb_slash_tmp_extra_rel
#undef sb_slash_tmp_ev_rel
#undef sb_state_dir
#undef sb_cache_dir
#undef sb_mask_file
#undef sb_anc_ro
#undef sb_keep_src
#undef sb_keep_dst
#undef sb_keep_parent
#undef sb_ev_src
#undef sb_ev_dst
#undef sb_ev_parent1
#undef sb_ev_parent2
#undef tr_ws_canon
#undef tr_step_canon
#undef tr_rtemp_canon
#undef tr_ev_canon
#endif
#endif

    lp_flush(&lp);

    /* Harvest GitHub Actions file-command outputs safely (O_NOFOLLOW + regular file + UID + cap) */
    parse_gh_kv_file(env_file, req->out_env);
    parse_gh_path_file(path_file, req->out_path);
    parse_gh_kv_file(out_file, req->out_outputs);
    parse_gh_kv_file(state_file, req->out_state);
    if (req->out_summary) {
        size_t sl = 0;
        char *sd = br_read_file_safe_regular(sum_file, BR_MAX_CMD_FILE_BYTES, &sl);
        if (sd && sl > 0) {
            sd = decode_gh_cmd_file_utf8(sd, sl, &sl);
            if (sd && sl > 0) br_mask_string(sd, sl, &lp.active_masks, req->out_summary);
        }
        free(sd);
    }

    lp_free(&lp);
    br_kv_free(&merged_env);
    br_rm_rf(step_dir);
    res->elapsed_ms = br_now_ms() - t0;
    return true;
}
