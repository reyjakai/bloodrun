#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include "br_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <direct.h>
#include <io.h>
#include <sys/stat.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#endif
#endif

/* ---- Stdout / stderr FFI helpers ---- */
int32_t br_write_stdout(const uint8_t *buf, size_t len) {
    if (!buf || len == 0) return 0;
    size_t w = fwrite(buf, 1, len, stdout);
    fflush(stdout);
    return (w == len) ? 0 : -1;
}

int32_t br_write_stderr(const uint8_t *buf, size_t len) {
    if (!buf || len == 0) return 0;
    size_t w = fwrite(buf, 1, len, stderr);
    fflush(stderr);
    return (w == len) ? 0 : -1;
}

/* ---- Dynamic string buffer ---- */
void br_sb_init(br_strbuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void br_sb_init_cap(br_strbuf *sb, size_t cap) {
    br_sb_init(sb);
    if (cap > 0) br_sb_reserve(sb, cap);
}

void br_sb_free(br_strbuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

void br_sb_clear(br_strbuf *sb) {
    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

bool br_sb_reserve(br_strbuf *sb, size_t add) {
    if (add >= SIZE_MAX - sb->len) return false;
    size_t need = sb->len + add + 1;
    if (need <= sb->cap) return true;
    size_t ncap = sb->cap ? sb->cap : 64;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2)) return false;
        ncap *= 2;
    }
    char *p = (char *)realloc(sb->data, ncap);
    if (!p) return false;
    sb->data = p;
    sb->cap = ncap;
    return true;
}

bool br_sb_append(br_strbuf *sb, const char *s, size_t n) {
    if (n == 0) {
        if (!sb->data) {
            if (!br_sb_reserve(sb, 1)) return false;
            sb->data[0] = '\0';
        }
        return true;
    }
    if (!br_sb_reserve(sb, n)) return false;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

bool br_sb_append_str(br_strbuf *sb, const char *s) {
    if (!s) return true;
    return br_sb_append(sb, s, strlen(s));
}

bool br_sb_append_char(br_strbuf *sb, char c) {
    if (!br_sb_reserve(sb, 1)) return false;
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
    return true;
}

bool br_sb_append_fmt(br_strbuf *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) { va_end(ap2); return false; }
    if (!br_sb_reserve(sb, (size_t)n)) { va_end(ap2); return false; }
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
    return true;
}

bool br_sb_append_json_str(br_strbuf *sb, const char *s, size_t n) {
    if (!br_sb_append_char(sb, '"')) return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
            case '"':  if (!br_sb_append(sb, "\\\"", 2)) return false; break;
            case '\\': if (!br_sb_append(sb, "\\\\", 2)) return false; break;
            case '\b': if (!br_sb_append(sb, "\\b", 2)) return false; break;
            case '\f': if (!br_sb_append(sb, "\\f", 2)) return false; break;
            case '\n': if (!br_sb_append(sb, "\\n", 2)) return false; break;
            case '\r': if (!br_sb_append(sb, "\\r", 2)) return false; break;
            case '\t': if (!br_sb_append(sb, "\\t", 2)) return false; break;
            default:
                if (c < 0x20) {
                    if (!br_sb_append_fmt(sb, "\\u%04x", (unsigned)c)) return false;
                } else if (c < 0x80) {
                    if (!br_sb_append_char(sb, (char)c)) return false;
                } else {
                    /* Validate UTF-8 sequence; emit \uFFFD for ill-formed bytes so Blood UTF-8 decode never fails */
                    size_t need = 0;
                    uint32_t cp = 0;
                    if ((c & 0xE0) == 0xC0 && c >= 0xC2) { need = 2; cp = c & 0x1F; }
                    else if ((c & 0xF0) == 0xE0) { need = 3; cp = c & 0x0F; }
                    else if ((c & 0xF8) == 0xF0 && c <= 0xF4) { need = 4; cp = c & 0x07; }
                    bool valid = (need > 0 && i + need <= n);
                    for (size_t k = 1; valid && k < need; k++) {
                        unsigned char b = (unsigned char)s[i + k];
                        if ((b & 0xC0) != 0x80) valid = false;
                        cp = (cp << 6) | (b & 0x3F);
                    }
                    if (valid) {
                        if ((need == 3 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) ||
                            (need == 4 && (cp < 0x10000 || cp > 0x10FFFF))) {
                            valid = false;
                        }
                    }
                    if (valid) {
                        if (!br_sb_append(sb, s + i, need)) return false;
                        i += need - 1;
                    } else {
                        if (!br_sb_append(sb, "\\ufffd", 6)) return false;
                    }
                }
                break;
        }
    }
    return br_sb_append_char(sb, '"');
}

char *br_sb_take(br_strbuf *sb) {
    if (!sb->data) return br_strdup("");
    char *p = sb->data;
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
    return p;
}

/* ---- Key-value map ---- */
void br_kv_init(br_kvmap *m) {
    m->items = NULL;
    m->len = 0;
    m->cap = 0;
}

void br_kv_clear(br_kvmap *m) {
    for (size_t i = 0; i < m->len; i++) {
        free(m->items[i].key);
        free(m->items[i].val);
    }
    m->len = 0;
}

void br_kv_free(br_kvmap *m) {
    br_kv_clear(m);
    free(m->items);
    m->items = NULL;
    m->cap = 0;
}

static bool br_kv_set_impl(br_kvmap *m, const char *key, const char *val, bool ci) {
    if (!key) return false;
    if (!val) val = "";
    for (size_t i = 0; i < m->len; i++) {
        int cmp = ci ? br_strcasecmp(m->items[i].key, key) : strcmp(m->items[i].key, key);
        if (cmp == 0) {
            char *nv = br_strdup(val);
            if (!nv) return false;
            free(m->items[i].val);
            m->items[i].val = nv;
            return true;
        }
    }
    if (m->len == m->cap) {
        size_t ncap = m->cap ? m->cap * 2 : 8;
        br_kv *ni = (br_kv *)realloc(m->items, ncap * sizeof(br_kv));
        if (!ni) return false;
        m->items = ni;
        m->cap = ncap;
    }
    m->items[m->len].key = br_strdup(key);
    m->items[m->len].val = br_strdup(val);
    if (!m->items[m->len].key || !m->items[m->len].val) {
        free(m->items[m->len].key);
        free(m->items[m->len].val);
        return false;
    }
    m->len++;
    return true;
}

bool br_kv_set(br_kvmap *m, const char *key, const char *val) {
    return br_kv_set_impl(m, key, val, false);
}

bool br_kv_set_ci(br_kvmap *m, const char *key, const char *val) {
    return br_kv_set_impl(m, key, val, true);
}

const char *br_kv_get(const br_kvmap *m, const char *key) {
    if (!m || !key) return NULL;
    for (size_t i = 0; i < m->len; i++) {
        if (strcmp(m->items[i].key, key) == 0) return m->items[i].val;
    }
    return NULL;
}

const char *br_kv_get_ci(const br_kvmap *m, const char *key) {
    if (!m || !key) return NULL;
    for (size_t i = 0; i < m->len; i++) {
        if (br_strcasecmp(m->items[i].key, key) == 0) return m->items[i].val;
    }
    return NULL;
}

bool br_kv_copy(br_kvmap *dst, const br_kvmap *src) {
    if (!src) return true;
    for (size_t i = 0; i < src->len; i++) {
        if (!br_kv_set(dst, src->items[i].key, src->items[i].val)) return false;
    }
    return true;
}

/* ---- String list ---- */
void br_sl_init(br_strlist *sl) {
    sl->items = NULL;
    sl->len = 0;
    sl->cap = 0;
}

void br_sl_free(br_strlist *sl) {
    for (size_t i = 0; i < sl->len; i++) free(sl->items[i]);
    free(sl->items);
    sl->items = NULL;
    sl->len = 0;
    sl->cap = 0;
}

bool br_sl_push_n(br_strlist *sl, const char *s, size_t n) {
    if (sl->len == sl->cap) {
        size_t ncap = sl->cap ? sl->cap * 2 : 8;
        char **ni = (char **)realloc(sl->items, ncap * sizeof(char *));
        if (!ni) return false;
        sl->items = ni;
        sl->cap = ncap;
    }
    char *copy = br_strndup(s ? s : "", n);
    if (!copy) return false;
    sl->items[sl->len++] = copy;
    return true;
}

bool br_sl_push(br_strlist *sl, const char *s) {
    return br_sl_push_n(sl, s ? s : "", s ? strlen(s) : 0);
}

bool br_sl_contains(const br_strlist *sl, const char *s) {
    if (!sl || !s) return false;
    for (size_t i = 0; i < sl->len; i++) {
        if (strcmp(sl->items[i], s) == 0) return true;
    }
    return false;
}

/* ---- Basic utilities ---- */
#ifdef _WIN32
static INIT_ONCE g_qpc_once = INIT_ONCE_STATIC_INIT;
static LARGE_INTEGER g_qpc_freq;
static BOOL CALLBACK init_qpc_freq(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    QueryPerformanceFrequency(&g_qpc_freq);
    return TRUE;
}
#endif

double br_now_ms(void) {
#ifdef _WIN32
    InitOnceExecuteOnce(&g_qpc_once, init_qpc_freq, NULL, NULL);
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart * 1000.0 / (double)g_qpc_freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
#endif
}

int64_t br_now_epoch_s(void) {
    return (int64_t)time(NULL);
}

char *br_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (p) memcpy(p, s, n + 1);
    return p;
}

char *br_strndup(const char *s, size_t n) {
    if (!s) return NULL;
    char *p = (char *)malloc(n + 1);
    if (p) {
        memcpy(p, s, n);
        p[n] = '\0';
    }
    return p;
}

int br_strcasecmp(const char *a, const char *b) {
    if (!a && !b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++; b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int br_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        int da = tolower(ca);
        int db = tolower(cb);
        if (da != db) return da - db;
        if (ca == 0) return 0;
    }
    return 0;
}

char *br_read_file(const char *path, size_t *out_len) {
    if (out_len) *out_len = 0;
    bool is_stdin = (path && strcmp(path, "-") == 0);
    FILE *f = is_stdin ? stdin : fopen(path, "rb");
    if (!f) return NULL;
    if (!is_stdin && fseek(f, 0, SEEK_END) == 0) {
        long sz = ftell(f);
        if (sz >= 0 && fseek(f, 0, SEEK_SET) == 0) {
            char *buf = (char *)malloc((size_t)sz + 1);
            if (!buf) { fclose(f); return NULL; }
            size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
            fclose(f);
            buf[rd] = '\0';
            if (out_len) *out_len = rd;
            return buf;
        }
        rewind(f);
    }
    /* Stream-read fallback for pipes, /dev/stdin, /proc, FIFOs */
    br_strbuf sb; br_sb_init(&sb);
    char chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (!br_sb_append(&sb, chunk, n)) {
            br_sb_free(&sb);
            if (!is_stdin) fclose(f);
            return NULL;
        }
    }
    if (!is_stdin) fclose(f);
    if (out_len) *out_len = sb.len;
    return br_sb_take(&sb);
}

bool br_write_file(const char *path, const void *data, size_t len) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        DWORD chunk = (len - off > 0x7fffffffU) ? 0x7fffffffU : (DWORD)(len - off);
        DWORD wr = 0;
        if (!WriteFile(h, p + off, chunk, &wr, NULL) || wr == 0) { ok = false; break; }
        off += wr;
    }
    if (!CloseHandle(h)) ok = false;
    return ok;
#else
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    bool ok = (len == 0) || (fwrite(data, 1, len, f) == len);
    if (fclose(f) != 0) ok = false;
    return ok;
#endif
}

bool br_write_file_private(const char *path, const void *data, size_t len) {
#ifdef _WIN32
    return br_write_file(path, data, len);
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    (void)fchmod(fd, 0600);
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w <= 0) { ok = false; break; }
        off += (size_t)w;
    }
    if (close(fd) != 0) ok = false;
    return ok;
#endif
}

bool br_mkdir_private(const char *path) {
    if (!path || !*path) return false;
#ifdef _WIN32
    return br_mkdir_p(path);
#else
    if (br_dir_exists(path)) {
        chmod(path, 0700);
        return true;
    }
    if (mkdir(path, 0700) == 0) return true;
    if (!br_mkdir_p(path)) return false;
    chmod(path, 0700);
    return true;
#endif
}

bool br_is_safe_artifact_name(const char *name) {
    if (!name || !*name) return false;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p < 0x20 || *p == 0x7f || *p == '/' || *p == '\\' || *p == ':') return false;
    }
    return true;
}

static bool br_canonical_prefix_inside(const char *base_dir, const char *candidate) {
#ifdef _WIN32
    char base_abs[4096], cand_abs[4096];
    if (!_fullpath(base_abs, base_dir, sizeof(base_abs))) return false;
    if (!_fullpath(cand_abs, candidate, sizeof(cand_abs))) return false;
    /* Check if any existing prefix of candidate is a reparse point (symlink/junction) escaping base */
    char probe[4096];
    snprintf(probe, sizeof(probe), "%s", cand_abs);
    size_t blen = strlen(base_abs);
    while (blen > 1 && (base_abs[blen - 1] == '\\' || base_abs[blen - 1] == '/')) base_abs[--blen] = '\0';
    for (;;) {
        DWORD attr = GetFileAttributesA(probe);
        if (attr != INVALID_FILE_ATTRIBUTES) {
            HANDLE h = CreateFileA(probe, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h == INVALID_HANDLE_VALUE) {
                /* Reject dangling reparse points / symlinks */
                if (attr & FILE_ATTRIBUTE_REPARSE_POINT) return false;
            } else {
                char final_p[4096];
                DWORD n = GetFinalPathNameByHandleA(h, final_p, sizeof(final_p), FILE_NAME_NORMALIZED);
                CloseHandle(h);
                if (n > 0 && n < sizeof(final_p)) {
                    const char *fp = final_p;
                    if (strncmp(fp, "\\\\?\\", 4) == 0) fp += 4;
                    HANDLE hb = CreateFileA(base_abs, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
                    if (hb != INVALID_HANDLE_VALUE) {
                        char base_final[4096];
                        DWORD bn = GetFinalPathNameByHandleA(hb, base_final, sizeof(base_final), FILE_NAME_NORMALIZED);
                        CloseHandle(hb);
                        if (bn > 0 && bn < sizeof(base_final)) {
                            const char *bp = base_final;
                            if (strncmp(bp, "\\\\?\\", 4) == 0) bp += 4;
                            size_t bpl = strlen(bp);
                            while (bpl > 1 && bp[bpl - 1] == '\\') bpl--;
                            if (br_strncasecmp(fp, bp, bpl) != 0) return false;
                            if (fp[bpl] != '\0' && fp[bpl] != '\\' && fp[bpl] != '/') return false;
                        }
                    }
                }
            }
            break;
        }
        char *sep = strrchr(probe, '\\');
        if (!sep || (size_t)(sep - probe) < blen) break;
        *sep = '\0';
    }
    return true;
#else
    char base_real[4096];
    if (!realpath(base_dir, base_real)) return true; /* base not yet created */
    size_t blen = strlen(base_real);
    while (blen > 1 && base_real[blen - 1] == '/') base_real[--blen] = '\0';
    char probe[4096];
    snprintf(probe, sizeof(probe), "%s", candidate);
    for (;;) {
        char p_real[4096];
        if (realpath(probe, p_real)) {
            if (strncmp(p_real, base_real, blen) != 0) return false;
            if (p_real[blen] != '\0' && p_real[blen] != '/') return false;
            return true;
        }
        /* Reject dangling symlinks (lstat succeeds with S_ISLNK while realpath fails ENOENT) */
        struct stat lst;
        if (lstat(probe, &lst) == 0 && S_ISLNK(lst.st_mode)) return false;
        char *sep = strrchr(probe, '/');
        if (!sep || sep == probe) break;
        *sep = '\0';
    }
    return true;
#endif
}

bool br_resolve_confined_path(const char *base_dir, const char *rel_path, char *out, size_t cap) {
    if (!base_dir || !*base_dir || !out || cap == 0) return false;
    if (!rel_path || !*rel_path || strcmp(rel_path, ".") == 0) {
        snprintf(out, cap, "%s", base_dir);
        return true;
    }
    /* Reject absolute paths, drive letters, UNC paths, and control characters */
    if (rel_path[0] == '/' || rel_path[0] == '\\') return false;
    if (isalpha((unsigned char)rel_path[0]) && rel_path[1] == ':') return false;
    for (const unsigned char *p = (const unsigned char *)rel_path; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return false;
    }
    /* Walk normalized relative segments and ensure depth never goes negative (no `..` escape) */
    br_strlist segs; br_sl_init(&segs);
    const char *p = rel_path;
    bool ok = true;
    while (*p) {
        while (*p == '/' || *p == '\\') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '/' && *p != '\\') p++;
        size_t n = (size_t)(p - s);
        if (n == 1 && s[0] == '.') continue;
        if (n == 2 && s[0] == '.' && s[1] == '.') {
            if (segs.len == 0) { ok = false; break; }
            free(segs.items[--segs.len]);
            continue;
        }
        if (memchr(s, ':', n) != NULL) { ok = false; break; }
        br_sl_push_n(&segs, s, n);
    }
    if (!ok) { br_sl_free(&segs); return false; }
    br_strbuf joined; br_sb_init(&joined);
    br_sb_append_str(&joined, base_dir);
    for (size_t i = 0; i < segs.len; i++) {
        if (joined.len > 0 && joined.data[joined.len - 1] != '/' && joined.data[joined.len - 1] != '\\') {
#ifdef _WIN32
            br_sb_append_char(&joined, '\\');
#else
            br_sb_append_char(&joined, '/');
#endif
        }
        br_sb_append_str(&joined, segs.items[i]);
    }
    bool fits = joined.len < cap;
    if (fits) {
        memcpy(out, joined.data, joined.len + 1);
        if (!br_canonical_prefix_inside(base_dir, out)) fits = false;
    }
    br_sb_free(&joined);
    br_sl_free(&segs);
    return fits;
}

bool br_file_exists(const char *path) {
    if (!path || !*path) return false;
    if (strcmp(path, "-") == 0) return true;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && !(attr & FILE_ATTRIBUTE_DIRECTORY);
#else
    struct stat st;
    return stat(path, &st) == 0 && !S_ISDIR(st.st_mode);
#endif
}

bool br_dir_exists(const char *path) {
    if (!path || !*path) return false;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    return (attr != INVALID_FILE_ATTRIBUTES) && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
#else
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
#endif
}

bool br_mkdir_p(const char *path) {
    if (!path || !*path) return false;
    if (br_dir_exists(path)) return true;
    char *tmp = br_strdup(path);
    if (!tmp) return false;
    size_t len = strlen(tmp);
    while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\')) {
        tmp[--len] = '\0';
    }
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/' || tmp[i] == '\\') {
#ifdef _WIN32
            if (i == 2 && tmp[1] == ':') continue;
#endif
            char saved = tmp[i];
            tmp[i] = '\0';
            if (!br_dir_exists(tmp)) {
#ifdef _WIN32
                _mkdir(tmp);
#else
                mkdir(tmp, 0755);
#endif
            }
            tmp[i] = saved;
        }
    }
    bool ok = true;
    if (!br_dir_exists(tmp)) {
#ifdef _WIN32
        ok = (_mkdir(tmp) == 0 || errno == EEXIST);
#else
        ok = (mkdir(tmp, 0755) == 0 || errno == EEXIST);
#endif
    }
    free(tmp);
    return ok;
}

static bool br_rm_rf_depth(const char *path, int depth) {
    if (!path || !*path || depth > 128) return false;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES) return true;
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT) {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) return RemoveDirectoryA(path) != 0;
        return DeleteFileA(path) != 0;
    }
    if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
        return DeleteFileA(path) != 0;
    }
    size_t plen = strlen(path);
    char *pattern = (char *)malloc(plen + 4);
    if (!pattern) return false;
    snprintf(pattern, plen + 4, "%s\\*", path);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
            size_t clen = plen + strlen(fd.cFileName) + 2;
            char *child = (char *)malloc(clen);
            if (!child) continue;
            snprintf(child, clen, "%s\\%s", path, fd.cFileName);
            br_rm_rf_depth(child, depth + 1);
            free(child);
        } while (FindNextFileA(h, &fd));
        FindClose(h);
    }
    SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
    return RemoveDirectoryA(path) != 0;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return true;
    if (!S_ISDIR(st.st_mode)) {
        return unlink(path) == 0;
    }
    DIR *d = opendir(path);
    if (d) {
        size_t plen = strlen(path);
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
            size_t clen = plen + strlen(de->d_name) + 2;
            char *child = (char *)malloc(clen);
            if (!child) continue;
            snprintf(child, clen, "%s/%s", path, de->d_name);
            br_rm_rf_depth(child, depth + 1);
            free(child);
        }
        closedir(d);
    }
    return rmdir(path) == 0;
#endif
}

bool br_rm_rf(const char *path) {
    return br_rm_rf_depth(path, 0);
}

static bool br_same_file(const char *a, const char *b) {
#ifdef _WIN32
    HANDLE ha = CreateFileA(a, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (ha == INVALID_HANDLE_VALUE) return false;
    HANDLE hb = CreateFileA(b, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hb == INVALID_HANDLE_VALUE) { CloseHandle(ha); return false; }
    BY_HANDLE_FILE_INFORMATION ia, ib;
    bool same = GetFileInformationByHandle(ha, &ia) && GetFileInformationByHandle(hb, &ib) &&
                ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber &&
                ia.nFileIndexHigh == ib.nFileIndexHigh &&
                ia.nFileIndexLow == ib.nFileIndexLow;
    CloseHandle(ha);
    CloseHandle(hb);
    return same;
#else
    struct stat sa, sb;
    return stat(a, &sa) == 0 && stat(b, &sb) == 0 && sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
#endif
}

bool br_copy_file_fast(const char *src, const char *dst, bool try_hardlink) {
    if (br_same_file(src, dst)) return true;
#ifdef _WIN32
    if (try_hardlink) {
        DeleteFileA(dst);
        if (CreateHardLinkA(dst, src, NULL)) return true;
    }
    return CopyFileA(src, dst, FALSE) != 0;
#else
    if (try_hardlink) {
        unlink(dst);
        if (link(src, dst) == 0) return true;
    }
    int in_fd = open(src, O_RDONLY | O_NOFOLLOW);
    if (in_fd < 0) return false;
    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(in_fd); return false; }
    /* Unlink dst first + O_EXCL|O_NOFOLLOW: never follow dangling symlinks or overwrite hardlinks in place */
    unlink(dst);
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, st.st_mode & 0777);
    if (out_fd < 0) { close(in_fd); return false; }
    bool ok = true;
    bool done = false;
#ifdef __linux__
#ifdef FICLONE
    /* Fast path 1: O(1) CoW reflink on Btrfs/XFS/overlayfs */
    if (ioctl(out_fd, FICLONE, in_fd) == 0) done = true;
#endif
    /* Fast path 2: in-kernel zero-copy copy_file_range() */
    if (!done && st.st_size > 0) {
        size_t rem = (size_t)st.st_size;
        bool cfr_ok = true;
        while (rem > 0) {
            ssize_t copied = copy_file_range(in_fd, NULL, out_fd, NULL, rem, 0);
            if (copied > 0) {
                rem -= (size_t)copied;
            } else if (copied == 0) {
                break;
            } else {
                if (errno == EINTR) continue;
                /* EXDEV / ENOSYS / EINVAL: fall back to userspace copy from start */
                cfr_ok = false;
                break;
            }
        }
        if (cfr_ok) {
            done = true;
        } else {
            if (lseek(in_fd, 0, SEEK_SET) < 0 || lseek(out_fd, 0, SEEK_SET) < 0 || ftruncate(out_fd, 0) != 0) {
                ok = false;
                done = true;
            }
        }
    } else if (!done && st.st_size == 0) {
        done = true;
    }
#endif
    if (!done) {
        char *buf = (char *)malloc(262144);
        if (!buf) { ok = false; }
        else {
            ssize_t n;
            for (;;) {
                n = read(in_fd, buf, 262144);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    ok = false;
                    break;
                }
                if (n == 0) break;
                ssize_t off = 0;
                while (off < n) {
                    ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
                    if (w < 0) {
                        if (errno == EINTR) continue;
                        ok = false;
                        break;
                    }
                    if (w == 0) { ok = false; break; }
                    off += w;
                }
                if (!ok) break;
            }
            free(buf);
        }
    }
#ifdef __linux__
    if (ok) {
        struct timespec ts[2] = { st.st_atim, st.st_mtim };
        (void)futimens(out_fd, ts);
    }
#endif
    close(in_fd);
    if (close(out_fd) != 0) ok = false;
    if (!ok) unlink(dst);
    return ok;
#endif
}

#ifndef _WIN32
/* Verify a relative symlink target stays within `depth` parent hops AND its resolved realpath stays inside `root_real` */
static bool is_safe_rel_symlink(const char *target, int depth) {
    if (!target || !*target || target[0] == '/') return false;
    int cur = depth;
    const char *p = target;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '/') p++;
        size_t n = (size_t)(p - s);
        if (n == 1 && s[0] == '.') continue;
        if (n == 2 && s[0] == '.' && s[1] == '.') {
            cur--;
            if (cur < 0) return false;
        } else {
            cur++;
        }
    }
    return true;
}

static bool symlink_target_confined(const char *link_path, const char *root_real) {
    if (!root_real || !*root_real) return false;
    char resolved[4096];
    if (!realpath(link_path, resolved)) return false;
    size_t rlen = strlen(root_real);
    while (rlen > 1 && root_real[rlen - 1] == '/') rlen--;
    if (strncmp(resolved, root_real, rlen) != 0) return false;
    return resolved[rlen] == '\0' || resolved[rlen] == '/';
}
#endif

static bool br_copy_tree_depth(const char *src, const char *dst, bool try_hardlink, bool skip_git_and_cache, int depth, const char *root_real) {
    if (depth > 128) return false;
    if (br_same_file(src, dst)) return true;
    if (!br_mkdir_p(dst)) return false;
#ifdef _WIN32
    size_t slen = strlen(src), dlen = strlen(dst);
    char *pattern = (char *)malloc(slen + 4);
    if (!pattern) return false;
    snprintf(pattern, slen + 4, "%s\\*", src);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (skip_git_and_cache && (strcmp(fd.cFileName, ".bloodrun") == 0 || strcmp(fd.cFileName, "node_modules") == 0)) continue;
        size_t fn = strlen(fd.cFileName);
        char *s = (char *)malloc(slen + fn + 2);
        char *d = (char *)malloc(dlen + fn + 2);
        if (!s || !d) { free(s); free(d); ok = false; continue; }
        snprintf(s, slen + fn + 2, "%s\\%s", src, fd.cFileName);
        snprintf(d, dlen + fn + 2, "%s\\%s", dst, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!br_copy_tree_depth(s, d, try_hardlink, skip_git_and_cache, depth + 1, root_real)) ok = false;
        } else {
            if (!br_copy_file_fast(s, d, try_hardlink)) ok = false;
        }
        free(s); free(d);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return ok;
#else
    DIR *dir = opendir(src);
    if (!dir) return false;
    size_t slen = strlen(src), dlen = strlen(dst);
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (skip_git_and_cache && (strcmp(de->d_name, ".bloodrun") == 0 || strcmp(de->d_name, "node_modules") == 0)) continue;
        size_t fn = strlen(de->d_name);
        char *s = (char *)malloc(slen + fn + 2);
        char *d = (char *)malloc(dlen + fn + 2);
        if (!s || !d) { free(s); free(d); ok = false; continue; }
        snprintf(s, slen + fn + 2, "%s/%s", src, de->d_name);
        snprintf(d, dlen + fn + 2, "%s/%s", dst, de->d_name);
        struct stat st;
        if (lstat(s, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                if (!br_copy_tree_depth(s, d, try_hardlink, skip_git_and_cache, depth + 1, root_real)) ok = false;
            } else if (S_ISLNK(st.st_mode)) {
                char target[4096];
                ssize_t ln = readlink(s, target, sizeof(target) - 1);
                if (ln > 0) {
                    target[ln] = '\0';
                    if (is_safe_rel_symlink(target, depth) && symlink_target_confined(s, root_real)) {
                        unlink(d);
                        if (symlink(target, d) != 0) ok = false;
                    }
                }
            } else if (S_ISREG(st.st_mode)) {
                if (!br_copy_file_fast(s, d, try_hardlink)) ok = false;
            }
        }
        free(s); free(d);
    }
    closedir(dir);
    return ok;
#endif
}

bool br_copy_tree_fast(const char *src, const char *dst, bool try_hardlink, bool skip_git_and_cache) {
#ifdef _WIN32
    return br_copy_tree_depth(src, dst, try_hardlink, skip_git_and_cache, 0, NULL);
#else
    char root_real[4096];
    const char *rr = realpath(src, root_real) ? root_real : NULL;
    return br_copy_tree_depth(src, dst, try_hardlink, skip_git_and_cache, 0, rr);
#endif
}

/* Safe isolated workspace creator:
 * - Copies (never hardlinks) writable working-tree files so concurrent jobs cannot mutate host repo
 * - Preserves safe relative symlinks on POSIX (both lexically and via realpath confinement)
 * - Isolates `.git` by hardlinking immutable `.git/objects/` (O(1) zero-copy!) and copying
 *   mutable HEAD/refs/config/index so git & Docker-mounted tools (like TruffleHog) work cleanly! */
static bool br_copy_ws_depth(const char *src, const char *dst, int depth, const char *root_real) {
    if (depth > 128) return false;
    if (br_same_file(src, dst)) return true;
    if (!br_mkdir_p(dst)) return false;
#ifdef _WIN32
    size_t slen = strlen(src), dlen = strlen(dst);
    char *pattern = (char *)malloc(slen + 4);
    if (!pattern) return false;
    snprintf(pattern, slen + 4, "%s\\*", src);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (strcmp(fd.cFileName, ".git") == 0 || strcmp(fd.cFileName, ".bloodrun") == 0 ||
            strcmp(fd.cFileName, "node_modules") == 0) continue;
        size_t fn = strlen(fd.cFileName);
        char *s = (char *)malloc(slen + fn + 2);
        char *d = (char *)malloc(dlen + fn + 2);
        if (!s || !d) { free(s); free(d); ok = false; continue; }
        snprintf(s, slen + fn + 2, "%s\\%s", src, fd.cFileName);
        snprintf(d, dlen + fn + 2, "%s\\%s", dst, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!br_copy_ws_depth(s, d, depth + 1, root_real)) ok = false;
        } else {
            if (!br_copy_file_fast(s, d, false)) ok = false;
        }
        free(s); free(d);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return ok;
#else
    DIR *dir = opendir(src);
    if (!dir) return false;
    size_t slen = strlen(src), dlen = strlen(dst);
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, ".bloodrun") == 0 ||
            strcmp(de->d_name, "node_modules") == 0) continue;
        size_t fn = strlen(de->d_name);
        char *s = (char *)malloc(slen + fn + 2);
        char *d = (char *)malloc(dlen + fn + 2);
        if (!s || !d) { free(s); free(d); ok = false; continue; }
        snprintf(s, slen + fn + 2, "%s/%s", src, de->d_name);
        snprintf(d, dlen + fn + 2, "%s/%s", dst, de->d_name);
        struct stat st;
        if (lstat(s, &st) == 0) {
            if (S_ISDIR(st.st_mode)) {
                if (!br_copy_ws_depth(s, d, depth + 1, root_real)) ok = false;
            } else if (S_ISLNK(st.st_mode)) {
                char target[4096];
                ssize_t ln = readlink(s, target, sizeof(target) - 1);
                if (ln > 0) {
                    target[ln] = '\0';
                    if (is_safe_rel_symlink(target, depth) && symlink_target_confined(s, root_real)) {
                        unlink(d);
                        if (symlink(target, d) != 0) ok = false;
                    }
                }
            } else if (S_ISREG(st.st_mode)) {
                if (!br_copy_file_fast(s, d, false)) ok = false;
            }
        }
        free(s); free(d);
    }
    closedir(dir);
    return ok;
#endif
}

static bool copy_git_dir_isolated(const char *src_git, const char *dst_git) {
    if (!br_mkdir_p(dst_git)) return false;
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", src_git);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return true;
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        char s[4096], d[4096];
        snprintf(s, sizeof(s), "%s\\%s", src_git, fd.cFileName);
        snprintf(d, sizeof(d), "%s\\%s", dst_git, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            /* Immutable git objects can be hardlinked in O(1); mutable refs/logs are copied! */
            bool immut = (strcmp(fd.cFileName, "objects") == 0);
            if (!br_copy_tree_fast(s, d, immut, false)) ok = false;
        } else {
            if (!br_copy_file_fast(s, d, false)) ok = false;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return ok;
#else
    DIR *dir = opendir(src_git);
    if (!dir) return false;
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char s[4096], d[4096];
        snprintf(s, sizeof(s), "%s/%s", src_git, de->d_name);
        snprintf(d, sizeof(d), "%s/%s", dst_git, de->d_name);
        struct stat st;
        if (lstat(s, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            bool immut = (strcmp(de->d_name, "objects") == 0);
            if (!br_copy_tree_fast(s, d, immut, false)) ok = false;
        } else if (S_ISREG(st.st_mode)) {
            if (!br_copy_file_fast(s, d, false)) ok = false;
        }
    }
    closedir(dir);
    return ok;
#endif
}

bool br_copy_tree_workspace(const char *src, const char *dst) {
#ifdef _WIN32
    if (!br_copy_ws_depth(src, dst, 0, NULL)) return false;
#else
    char root_real[4096];
    const char *rr = realpath(src, root_real) ? root_real : NULL;
    if (!br_copy_ws_depth(src, dst, 0, rr)) return false;
#endif
    char src_git[4096], dst_git[4096];
    br_path_join(src_git, sizeof(src_git), src, ".git");
    br_path_join(dst_git, sizeof(dst_git), dst, ".git");
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(src_git);
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) copy_git_dir_isolated(src_git, dst_git);
        else br_copy_file_fast(src_git, dst_git, false);
    }
#else
    struct stat st;
    if (lstat(src_git, &st) == 0 && !S_ISLNK(st.st_mode)) {
        if (S_ISDIR(st.st_mode)) copy_git_dir_isolated(src_git, dst_git);
        else if (S_ISREG(st.st_mode)) br_copy_file_fast(src_git, dst_git, false);
    }
#endif
    return true;
}

void br_path_join(char *out, size_t cap, const char *a, const char *b) {
    if (!a || !*a) { snprintf(out, cap, "%s", b ? b : ""); return; }
    if (!b || !*b) { snprintf(out, cap, "%s", a); return; }
    size_t la = strlen(a);
    bool sep = (a[la - 1] == '/' || a[la - 1] == '\\');
#ifdef _WIN32
    snprintf(out, cap, "%s%s%s", a, sep ? "" : "\\", b);
#else
    snprintf(out, cap, "%s%s%s", a, sep ? "" : "/", b);
#endif
}

bool br_get_cwd(char *out, size_t cap) {
#ifdef _WIN32
    return _getcwd(out, (int)cap) != NULL;
#else
    return getcwd(out, cap) != NULL;
#endif
}

void br_default_cache_dir(char *out, size_t cap) {
    const char *env = getenv("BLOODRUN_CACHE_DIR");
    if (env && *env) { snprintf(out, cap, "%s", env); return; }
#ifdef _WIN32
    const char *local = getenv("LOCALAPPDATA");
    if (local && *local) { snprintf(out, cap, "%s\\bloodrun\\cache", local); return; }
    const char *tmp = getenv("TEMP");
    snprintf(out, cap, "%s\\bloodrun-cache", tmp ? tmp : ".");
#else
    const char *xdg = getenv("XDG_CACHE_HOME");
    if (xdg && *xdg) { snprintf(out, cap, "%s/bloodrun", xdg); return; }
    const char *home = getenv("HOME");
    if (home && *home) { snprintf(out, cap, "%s/.cache/bloodrun", home); return; }
    snprintf(out, cap, "/tmp/bloodrun-cache");
#endif
}

void br_temp_dir(char *out, size_t cap) {
#ifdef _WIN32
    const char *t = getenv("TEMP");
    if (!t || !*t) t = getenv("TMP");
    snprintf(out, cap, "%s", (t && *t) ? t : ".");
#else
    const char *t = getenv("TMPDIR");
    snprintf(out, cap, "%s", (t && *t) ? t : "/tmp");
#endif
}

static void br_random_bytes(uint8_t *out, size_t n) {
#ifdef _WIN32
    if (BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return;
#else
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, out + got, n - got);
            if (r <= 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == n) return;
    }
#endif
    uint64_t s = (uint64_t)time(NULL) ^ (uint64_t)(uintptr_t)out ^ (uint64_t)(br_now_ms() * 1000.0);
    for (size_t i = 0; i < n; i++) {
        s ^= s << 13; s ^= s >> 7; s ^= s << 17;
        out[i] = (uint8_t)(s & 0xff);
    }
}

void br_hex_encode(const uint8_t *in, size_t len, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0xf];
        out[i * 2 + 1] = hex[in[i] & 0xf];
    }
    out[len * 2] = '\0';
}

void br_random_hex(char *out, size_t nbytes) {
    uint8_t buf[64];
    if (nbytes > sizeof(buf)) nbytes = sizeof(buf);
    br_random_bytes(buf, nbytes);
    br_hex_encode(buf, nbytes, out);
}

void br_uuid_v4(char out[37]) {
    uint8_t b[16];
    br_random_bytes(b, 16);
    b[6] = (uint8_t)((b[6] & 0x0f) | 0x40);
    b[8] = (uint8_t)((b[8] & 0x3f) | 0x80);
    snprintf(out, 37,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* ---- SHA-256 (FIPS 180-4) ---- */
static const uint32_t BR_SHA256_K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t br_rotr32(uint32_t x, uint32_t n) { return (x >> n) | (x << (32 - n)); }

static void br_sha256_transform(br_sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = br_rotr32(m[i - 15], 7) ^ br_rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = br_rotr32(m[i - 2], 17) ^ br_rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = br_rotr32(e, 6) ^ br_rotr32(e, 11) ^ br_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + BR_SHA256_K[i] + m[i];
        uint32_t S0 = br_rotr32(a, 2) ^ br_rotr32(a, 13) ^ br_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void br_sha256_init(br_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

void br_sha256_update(br_sha256_ctx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        if (ctx->datalen == 0 && len >= 64) {
            br_sha256_transform(ctx, p);
            ctx->bitlen += 512;
            p += 64;
            len -= 64;
        } else {
            size_t take = 64 - ctx->datalen;
            if (take > len) take = len;
            memcpy(ctx->data + ctx->datalen, p, take);
            ctx->datalen += take;
            p += take;
            len -= take;
            if (ctx->datalen == 64) {
                br_sha256_transform(ctx, ctx->data);
                ctx->bitlen += 512;
                ctx->datalen = 0;
            }
        }
    }
}

void br_sha256_final(br_sha256_ctx *ctx, uint8_t hash[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8u;
    ctx->data[i++] = 0x80;
    if (i > 56) {
        memset(ctx->data + i, 0, 64 - i);
        br_sha256_transform(ctx, ctx->data);
        i = 0;
    }
    memset(ctx->data + i, 0, 56 - i);
    for (int j = 0; j < 8; j++) {
        ctx->data[63 - j] = (uint8_t)((ctx->bitlen >> (j * 8)) & 0xffu);
    }
    br_sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; j++) {
        hash[j * 4]     = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        hash[j * 4 + 1] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        hash[j * 4 + 2] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        hash[j * 4 + 3] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

void br_sha256_hex(const void *data, size_t len, char out[65]) {
    br_sha256_ctx ctx;
    uint8_t h[32];
    br_sha256_init(&ctx);
    br_sha256_update(&ctx, data, len);
    br_sha256_final(&ctx, h);
    br_hex_encode(h, 32, out);
}

bool br_sha256_file(const char *path, char out[65]) {
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    uint8_t buf[65536];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
        br_sha256_update(&ctx, buf, n);
    }
    bool io_err = (ferror(f) != 0);
    fclose(f);
    if (io_err) return false;
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        br_sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
#endif
    uint8_t h[32];
    br_sha256_final(&ctx, h);
    br_hex_encode(h, 32, out);
    return true;
}

static size_t br_b64_impl(const uint8_t *in, size_t len, char *out, size_t cap, const char *tbl, bool pad) {
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = ((uint32_t)in[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)in[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)in[i + 2];
        if (o + 4 >= cap) break;
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        if (i + 1 < len) out[o++] = tbl[(v >> 6) & 63];
        else if (pad) out[o++] = '=';
        if (i + 2 < len) out[o++] = tbl[v & 63];
        else if (pad) out[o++] = '=';
    }
    if (o < cap) out[o] = '\0';
    return o;
}

size_t br_base64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return br_b64_impl(in, len, out, cap, T, true);
}

size_t br_base64url_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
    static const char T[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return br_b64_impl(in, len, out, cap, T, false);
}

/* ---- Minimal recursive-descent JSON parser ---- */
typedef struct {
    const char *s;
    size_t      len;
    size_t      pos;
    int         depth;
} br_jparser;

static void jp_ws(br_jparser *p) {
    while (p->pos < p->len) {
        char c = p->s[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') p->pos++;
        else break;
    }
}

static br_jval *jp_new(br_jtype t) {
    br_jval *v = (br_jval *)calloc(1, sizeof(br_jval));
    if (v) v->type = t;
    return v;
}

void br_json_free(br_jval *v) {
    if (!v) return;
    free(v->sval);
    for (size_t i = 0; i < v->len; i++) {
        if (v->keys) free(v->keys[i]);
        br_json_free(v->items[i]);
    }
    free(v->keys);
    free(v->items);
    free(v);
}

static br_jval *jp_val(br_jparser *p);

static bool jp_str_raw(br_jparser *p, char **out_s, size_t *out_n) {
    if (p->pos >= p->len || p->s[p->pos] != '"') return false;
    p->pos++;
    br_strbuf sb;
    br_sb_init(&sb);
    while (p->pos < p->len) {
        char c = p->s[p->pos++];
        if (c == '"') {
            *out_n = sb.len;
            *out_s = br_sb_take(&sb);
            return true;
        }
        if (c == '\\') {
            if (p->pos >= p->len) { br_sb_free(&sb); return false; }
            char e = p->s[p->pos++];
            switch (e) {
                case '"':  br_sb_append_char(&sb, '"'); break;
                case '\\': br_sb_append_char(&sb, '\\'); break;
                case '/':  br_sb_append_char(&sb, '/'); break;
                case 'b':  br_sb_append_char(&sb, '\b'); break;
                case 'f':  br_sb_append_char(&sb, '\f'); break;
                case 'n':  br_sb_append_char(&sb, '\n'); break;
                case 'r':  br_sb_append_char(&sb, '\r'); break;
                case 't':  br_sb_append_char(&sb, '\t'); break;
                case 'u': {
                    if (p->pos + 4 > p->len) { br_sb_free(&sb); return false; }
                    unsigned cp = 0;
                    for (int k = 0; k < 4; k++) {
                        char h = p->s[p->pos++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (unsigned)(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (unsigned)(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp |= (unsigned)(h - 'A' + 10);
                        else { br_sb_free(&sb); return false; }
                    }
                    if (cp < 0x80) br_sb_append_char(&sb, (char)cp);
                    else if (cp < 0x800) {
                        br_sb_append_char(&sb, (char)(0xC0 | (cp >> 6)));
                        br_sb_append_char(&sb, (char)(0x80 | (cp & 0x3F)));
                    } else {
                        br_sb_append_char(&sb, (char)(0xE0 | (cp >> 12)));
                        br_sb_append_char(&sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        br_sb_append_char(&sb, (char)(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: br_sb_append_char(&sb, e); break;
            }
        } else {
            br_sb_append_char(&sb, c);
        }
    }
    br_sb_free(&sb);
    return false;
}

static br_jval *jp_val(br_jparser *p) {
    if (p->depth > 64) return NULL;
    jp_ws(p);
    if (p->pos >= p->len) return NULL;
    char c = p->s[p->pos];
    if (c == '"') {
        char *s = NULL; size_t n = 0;
        if (!jp_str_raw(p, &s, &n)) return NULL;
        br_jval *v = jp_new(BR_J_STR);
        if (!v) { free(s); return NULL; }
        v->sval = s; v->slen = n;
        return v;
    }
    if (c == '[') {
        p->pos++;
        p->depth++;
        br_jval *v = jp_new(BR_J_ARR);
        if (!v) return NULL;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return v; }
        while (p->pos < p->len) {
            br_jval *el = jp_val(p);
            if (!el) { br_json_free(v); return NULL; }
            if (v->len == v->cap) {
                size_t nc = v->cap ? v->cap * 2 : 8;
                br_jval **ni = (br_jval **)realloc(v->items, nc * sizeof(br_jval *));
                if (!ni) { br_json_free(el); br_json_free(v); return NULL; }
                v->items = ni; v->cap = nc;
            }
            v->items[v->len++] = el;
            jp_ws(p);
            if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
            if (p->pos < p->len && p->s[p->pos] == ']') { p->pos++; p->depth--; return v; }
            br_json_free(v); return NULL;
        }
        br_json_free(v); return NULL;
    }
    if (c == '{') {
        p->pos++;
        p->depth++;
        br_jval *v = jp_new(BR_J_OBJ);
        if (!v) return NULL;
        jp_ws(p);
        if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return v; }
        while (p->pos < p->len) {
            jp_ws(p);
            char *k = NULL; size_t kn = 0;
            if (!jp_str_raw(p, &k, &kn)) { br_json_free(v); return NULL; }
            jp_ws(p);
            if (p->pos >= p->len || p->s[p->pos] != ':') { free(k); br_json_free(v); return NULL; }
            p->pos++;
            br_jval *el = jp_val(p);
            if (!el) { free(k); br_json_free(v); return NULL; }
            if (v->len == v->cap) {
                size_t nc = v->cap ? v->cap * 2 : 8;
                char **nk = (char **)realloc(v->keys, nc * sizeof(char *));
                br_jval **ni = (br_jval **)realloc(v->items, nc * sizeof(br_jval *));
                if (!nk || !ni) {
                    if (nk) v->keys = nk;
                    if (ni) v->items = ni;
                    free(k); br_json_free(el); br_json_free(v); return NULL;
                }
                v->keys = nk; v->items = ni; v->cap = nc;
            }
            v->keys[v->len] = k;
            v->items[v->len] = el;
            v->len++;
            jp_ws(p);
            if (p->pos < p->len && p->s[p->pos] == ',') { p->pos++; continue; }
            if (p->pos < p->len && p->s[p->pos] == '}') { p->pos++; p->depth--; return v; }
            br_json_free(v); return NULL;
        }
        br_json_free(v); return NULL;
    }
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "true", 4) == 0) {
        p->pos += 4; br_jval *v = jp_new(BR_J_BOOL); if (v) v->bval = true; return v;
    }
    if (p->pos + 5 <= p->len && memcmp(p->s + p->pos, "false", 5) == 0) {
        p->pos += 5; br_jval *v = jp_new(BR_J_BOOL); if (v) v->bval = false; return v;
    }
    if (p->pos + 4 <= p->len && memcmp(p->s + p->pos, "null", 4) == 0) {
        p->pos += 4; return jp_new(BR_J_NULL);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        char nb[64];
        size_t n = 0;
        while (p->pos + n < p->len && n < sizeof(nb) - 1) {
            char ch = p->s[p->pos + n];
            if ((ch >= '0' && ch <= '9') || ch == '-' || ch == '+' || ch == '.' || ch == 'e' || ch == 'E') {
                nb[n++] = ch;
            } else break;
        }
        nb[n] = '\0';
        char *end = NULL;
        double d = strtod(nb, &end);
        if (!end || end == nb) return NULL;
        p->pos += (size_t)(end - nb);
        br_jval *v = jp_new(BR_J_NUM);
        if (v) v->nval = d;
        return v;
    }
    return NULL;
}

br_jval *br_json_parse(const char *text, size_t len) {
    if (!text) return NULL;
    br_jparser p = { text, len, 0, 0 };
    return jp_val(&p);
}

const br_jval *br_json_get(const br_jval *obj, const char *key) {
    if (!obj || obj->type != BR_J_OBJ || !key) return NULL;
    for (size_t i = 0; i < obj->len; i++) {
        if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
    }
    return NULL;
}

const char *br_json_str(const br_jval *obj, const char *key, const char *def) {
    const br_jval *v = br_json_get(obj, key);
    if (!v || v->type != BR_J_STR || !v->sval) return def;
    return v->sval;
}

double br_json_num(const br_jval *obj, const char *key, double def) {
    const br_jval *v = br_json_get(obj, key);
    if (!v || v->type != BR_J_NUM) return def;
    return v->nval;
}

bool br_json_bool(const br_jval *obj, const char *key, bool def) {
    const br_jval *v = br_json_get(obj, key);
    if (!v || v->type != BR_J_BOOL) return def;
    return v->bval;
}

void br_json_serialize(const br_jval *v, br_strbuf *sb) {
    if (!v) { br_sb_append_str(sb, "null"); return; }
    switch (v->type) {
        case BR_J_NULL: br_sb_append_str(sb, "null"); break;
        case BR_J_BOOL: br_sb_append_str(sb, v->bval ? "true" : "false"); break;
        case BR_J_NUM:  br_sb_append_fmt(sb, "%.15g", v->nval); break;
        case BR_J_STR:  br_sb_append_json_str(sb, v->sval ? v->sval : "", v->slen); break;
        case BR_J_ARR:
            br_sb_append_char(sb, '[');
            for (size_t i = 0; i < v->len; i++) {
                if (i) br_sb_append_char(sb, ',');
                br_json_serialize(v->items[i], sb);
            }
            br_sb_append_char(sb, ']');
            break;
        case BR_J_OBJ:
            br_sb_append_char(sb, '{');
            for (size_t i = 0; i < v->len; i++) {
                if (i) br_sb_append_char(sb, ',');
                br_sb_append_json_str(sb, v->keys[i], strlen(v->keys[i]));
                br_sb_append_char(sb, ':');
                br_json_serialize(v->items[i], sb);
            }
            br_sb_append_char(sb, '}');
            break;
    }
}
