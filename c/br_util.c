#ifndef _WIN32
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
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
#include <aclapi.h>
#include <bcrypt.h>
#include <direct.h>
#include <io.h>
#include <sddl.h>
#include <sys/stat.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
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
    if (sb->len == 0) sb->data[0] = '\0';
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
#ifdef _WIN32
    FILE *f = is_stdin ? stdin : fopen(path, "rb");
#else
    FILE *f = NULL;
    if (is_stdin) {
        f = stdin;
    } else {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return NULL;
        f = fdopen(fd, "rb");
        if (!f) { close(fd); return NULL; }
    }
#endif
    if (!f) return NULL;
    if (!is_stdin) {
#ifdef _WIN32
        struct _stat64 st64;
        if (_fstat64(_fileno(f), &st64) == 0 && (st64.st_mode & _S_IFREG) && st64.st_size >= 0 && st64.st_size <= (int64_t)(256U * 1024U * 1024U)) {
            size_t sz = (size_t)st64.st_size;
            char *buf = (char *)malloc(sz + 1);
            if (!buf) { fclose(f); return NULL; }
            size_t rd = sz > 0 ? fread(buf, 1, sz, f) : 0;
            bool had_err = ferror(f) != 0;
            fclose(f);
            if (had_err) { free(buf); return NULL; }
            buf[rd] = '\0';
            if (out_len) *out_len = rd;
            return buf;
        }
#else
        if (fseek(f, 0, SEEK_END) == 0) {
            long sz = ftell(f);
            if (sz >= 0 && (size_t)sz <= (256U * 1024U * 1024U) && fseek(f, 0, SEEK_SET) == 0) {
                char *buf = (char *)malloc((size_t)sz + 1);
                if (!buf) { fclose(f); return NULL; }
                size_t rd = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
                bool had_err = ferror(f) != 0;
                fclose(f);
                if (had_err) { free(buf); return NULL; }
                buf[rd] = '\0';
                if (out_len) *out_len = rd;
                return buf;
            }
            rewind(f);
        }
#endif
    }
    /* Stream-read fallback for pipes, /dev/stdin, /proc, FIFOs (bounded at 256 MiB) */
    br_strbuf sb; br_sb_init(&sb);
    char chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) {
        if (sb.len + n > (256U * 1024U * 1024U) || !br_sb_append(&sb, chunk, n)) {
            br_sb_free(&sb);
            if (!is_stdin) fclose(f);
            return NULL;
        }
    }
    bool had_err = ferror(f) != 0;
    if (!is_stdin) fclose(f);
    if (had_err) { br_sb_free(&sb); return NULL; }
    if (out_len) *out_len = sb.len;
    return br_sb_take(&sb);
}

#ifdef _WIN32
bool br_win_handle_owned_by_current_user(HANDLE h) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    DWORD u_need = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &u_need);
    TOKEN_USER *tu = u_need ? (TOKEN_USER *)malloc(u_need) : NULL;
    if (!tu || !GetTokenInformation(tok, TokenUser, tu, u_need, &u_need)) {
        free(tu);
        CloseHandle(tok);
        return false;
    }
    DWORD o_need = 0;
    GetTokenInformation(tok, TokenOwner, NULL, 0, &o_need);
    TOKEN_OWNER *to = o_need ? (TOKEN_OWNER *)malloc(o_need) : NULL;
    bool has_to = (to != NULL && GetTokenInformation(tok, TokenOwner, to, o_need, &o_need) != 0);
    CloseHandle(tok);
    PSID owner_sid = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    DWORD rc = GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                               &owner_sid, NULL, NULL, NULL, &sd);
    bool owned = (rc == ERROR_SUCCESS && owner_sid != NULL &&
                  (EqualSid(owner_sid, tu->User.Sid) != 0 ||
                   (has_to && to->Owner != NULL && EqualSid(owner_sid, to->Owner) != 0)));
    if (sd) LocalFree(sd);
    free(to);
    free(tu);
    return owned;
}
#endif

/* Safely read a regular, non-symlink, same-UID file with strict byte cap (prevents sandbox symlink/FIFO/OOM escapes). */
char *br_read_file_safe_regular(const char *path, size_t max_bytes, size_t *out_len) {
    if (out_len) *out_len = 0;
    if (!path || !*path || max_bytes == 0) return NULL;
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_READ | READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    BY_HANDLE_FILE_INFORMATION fi;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !br_win_handle_owned_by_current_user(h)) {
        CloseHandle(h);
        return NULL;
    }
    br_strbuf sb; br_sb_init(&sb);
    char buf[8192];
    for (;;) {
        DWORD want = (DWORD)((max_bytes - sb.len < sizeof(buf)) ? (max_bytes - sb.len) : sizeof(buf));
        if (want == 0) break;
        DWORD got = 0;
        if (!ReadFile(h, buf, want, &got, NULL)) { CloseHandle(h); br_sb_free(&sb); return NULL; }
        if (got == 0) break;
        if (!br_sb_append(&sb, buf, got)) { CloseHandle(h); br_sb_free(&sb); return NULL; }
    }
    CloseHandle(h);
    if (out_len) *out_len = sb.len;
    return sb.data ? br_sb_take(&sb) : br_strdup("");
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid()) {
        close(fd);
        return NULL;
    }
    br_strbuf sb; br_sb_init(&sb);
    char buf[8192];
    for (;;) {
        size_t rem = max_bytes - sb.len;
        if (rem == 0) break;
        size_t want = rem < sizeof(buf) ? rem : sizeof(buf);
        ssize_t n = read(fd, buf, want);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            br_sb_free(&sb);
            return NULL;
        }
        if (n == 0) break;
        if (!br_sb_append(&sb, buf, (size_t)n)) { close(fd); br_sb_free(&sb); return NULL; }
    }
    close(fd);
    if (out_len) *out_len = sb.len;
    return sb.data ? br_sb_take(&sb) : br_strdup("");
#endif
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

#ifdef _WIN32
/* Build a protected owner-only DACL SECURITY_DESCRIPTOR ("D:P(A;;GA;;;<user_sid>)") so private files/dirs
 * on Windows never inherit permissive ACLs from shared directories such as C:\Temp or C:\ProgramData. */
static PSECURITY_DESCRIPTOR br_win_owner_only_sd(bool is_dir) {
    HANDLE tok = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return NULL;
    DWORD need = 0;
    GetTokenInformation(tok, TokenUser, NULL, 0, &need);
    if (need == 0) { CloseHandle(tok); return NULL; }
    TOKEN_USER *tu = (TOKEN_USER *)malloc(need);
    if (!tu) { CloseHandle(tok); return NULL; }
    if (!GetTokenInformation(tok, TokenUser, tu, need, &need)) {
        free(tu);
        CloseHandle(tok);
        return NULL;
    }
    DWORD o_need = 0;
    GetTokenInformation(tok, TokenOwner, NULL, 0, &o_need);
    TOKEN_OWNER *to = o_need ? (TOKEN_OWNER *)malloc(o_need) : NULL;
    bool has_distinct_owner = (to != NULL && GetTokenInformation(tok, TokenOwner, to, o_need, &o_need) != 0 &&
                               to->Owner != NULL && EqualSid(to->Owner, tu->User.Sid) == 0);
    CloseHandle(tok);
    LPSTR sid_str = NULL;
    if (!ConvertSidToStringSidA(tu->User.Sid, &sid_str) || !sid_str) {
        free(to);
        free(tu);
        return NULL;
    }
    LPSTR own_str = NULL;
    if (has_distinct_owner) {
        if (!ConvertSidToStringSidA(to->Owner, &own_str)) own_str = NULL;
    }
    free(to);
    free(tu);
    char sddl[512];
    int sn;
    if (own_str) {
        sn = snprintf(sddl, sizeof(sddl),
                      is_dir ? "D:P(A;OICI;GA;;;%s)(A;OICI;GA;;;%s)" : "D:P(A;;GA;;;%s)(A;;GA;;;%s)",
                      sid_str, own_str);
        LocalFree(own_str);
    } else {
        sn = snprintf(sddl, sizeof(sddl), is_dir ? "D:P(A;OICI;GA;;;%s)" : "D:P(A;;GA;;;%s)", sid_str);
    }
    LocalFree(sid_str);
    if (sn <= 0 || (size_t)sn >= sizeof(sddl)) return NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &sd, NULL)) {
        return NULL;
    }
    return sd;
}

static bool br_win_apply_sd_dacl(HANDLE h, PSECURITY_DESCRIPTOR sd) {
    BOOL present = FALSE, def = FALSE;
    PACL dacl = NULL;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &def) || !present || !dacl) return false;
    DWORD rc = SetSecurityInfo(h, SE_FILE_OBJECT,
                               DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                               NULL, NULL, dacl, NULL);
    return rc == ERROR_SUCCESS;
}
#endif

bool br_write_file_private(const char *path, const void *data, size_t len) {
#ifdef _WIN32
    /* Reject existing reparse points (symlinks/junctions) BEFORE opening/truncating */
    DWORD attr = GetFileAttributesA(path);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    PSECURITY_DESCRIPTOR sd = br_win_owner_only_sd(false);
    if (!sd) return false;
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    HANDLE h = CreateFileA(path, GENERIC_WRITE | WRITE_DAC | READ_CONTROL, 0, &sa, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        LocalFree(sd);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION fi;
    if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
        !br_win_handle_owned_by_current_user(h) ||
        !br_win_apply_sd_dacl(h, sd)) {
        CloseHandle(h);
        LocalFree(sd);
        return false;
    }
    LocalFree(sd);
    if (!SetEndOfFile(h)) {
        CloseHandle(h);
        return false;
    }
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
    int fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid()) {
        close(fd);
        return false;
    }
    if (((st.st_mode & 07777) != 0600 && fchmod(fd, 0600) != 0) ||
        (st.st_size != 0 && ftruncate(fd, 0) != 0)) {
        close(fd);
        return false;
    }
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    bool ok = true;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            ok = false; break;
        }
        if (w == 0) { ok = false; break; }
        off += (size_t)w;
    }
    if (close(fd) != 0) ok = false;
    return ok;
#endif
}

#ifndef _WIN32
static bool br_mkdir_p_mode(const char *path, mode_t mode) {
    if (!path || !*path) return false;
    char *tmp = br_strdup(path);
    if (!tmp) return false;
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (!br_dir_exists(tmp)) {
                if (mkdir(tmp, mode) != 0 && errno != EEXIST) { free(tmp); return false; }
            }
            *p = '/';
        }
    }
    bool ok = br_dir_exists(tmp) || (mkdir(tmp, mode) == 0 || errno == EEXIST);
    free(tmp);
    return ok;
}
#endif

char *br_strip_trailing_seps(const char *path) {
    if (!path) return NULL;
    char *clean = br_strdup(path);
    if (!clean) return NULL;
    size_t len = strlen(clean);
#ifdef _WIN32
    while (len > 1 && (clean[len - 1] == '\\' || clean[len - 1] == '/') &&
           !(len == 3 && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/'))) {
        clean[--len] = '\0';
    }
#else
    while (len > 1 && clean[len - 1] == '/') {
        clean[--len] = '\0';
    }
#endif
    return clean;
}

bool br_mkdir_private(const char *path) {
    if (!path || !*path) return false;
#ifdef _WIN32
    char *clean = br_strip_trailing_seps(path);
    if (!clean) return false;
    PSECURITY_DESCRIPTOR sd = br_win_owner_only_sd(true);
    if (!sd) { free(clean); return false; }
    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    DWORD attr = GetFileAttributesA(clean);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        char *tmp = br_strdup(clean);
        if (!tmp) { LocalFree(sd); free(clean); return false; }
        char *sep = strrchr(tmp, '\\');
        char *sep2 = strrchr(tmp, '/');
        if (sep2 && (!sep || sep2 > sep)) sep = sep2;
        if (sep && sep > tmp && !(sep == tmp + 2 && tmp[1] == ':')) {
            *sep = '\0';
            if (!br_dir_exists(tmp) && !br_mkdir_p(tmp)) {
                free(tmp);
                LocalFree(sd);
                free(clean);
                return false;
            }
        }
        free(tmp);
        if (!CreateDirectoryA(clean, &sa) && GetLastError() != ERROR_ALREADY_EXISTS) {
            LocalFree(sd);
            free(clean);
            return false;
        }
    } else if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        LocalFree(sd);
        free(clean);
        return false;
    }
    HANDLE h = CreateFileA(clean, WRITE_DAC | READ_CONTROL,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    free(clean);
    if (h == INVALID_HANDLE_VALUE) {
        LocalFree(sd);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION fi;
    bool ok = GetFileInformationByHandle(h, &fi) &&
              (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
              !(fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
              br_win_handle_owned_by_current_user(h) &&
              br_win_apply_sd_dacl(h, sd);
    CloseHandle(h);
    LocalFree(sd);
    return ok;
#else
    char *clean = br_strip_trailing_seps(path);
    if (!clean) return false;
    if (mkdir(clean, 0700) != 0 && errno != EEXIST) {
        if (!br_mkdir_p_mode(clean, 0700)) { free(clean); return false; }
    }
    int dfd = open(clean, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    free(clean);
    if (dfd < 0) return false;
    struct stat st;
    bool ok = (fstat(dfd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == getuid() && fchmod(dfd, 0700) == 0);
    close(dfd);
    return ok;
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

#ifdef _WIN32
static bool is_win_reserved_device_seg(const char *s, size_t n) {
    /* Strip trailing dots/spaces, split stem before first '.', and strip spaces before '.' (matches Win32 RtlIsDosDeviceName_U) */
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '.')) n--;
    size_t stem = 0;
    while (stem < n && s[stem] != '.') stem++;
    while (stem > 0 && s[stem - 1] == ' ') stem--;
    if (stem == 3) {
        if (br_strncasecmp(s, "CON", 3) == 0 || br_strncasecmp(s, "PRN", 3) == 0 ||
            br_strncasecmp(s, "AUX", 3) == 0 || br_strncasecmp(s, "NUL", 3) == 0) return true;
    } else if (stem == 4) {
        if ((br_strncasecmp(s, "COM", 3) == 0 || br_strncasecmp(s, "LPT", 3) == 0) &&
            s[3] >= '0' && s[3] <= '9') return true;
    } else if (stem == 6) {
        if (br_strncasecmp(s, "CONIN$", 6) == 0) return true;
    } else if (stem == 7) {
        if (br_strncasecmp(s, "CONOUT$", 7) == 0) return true;
    }
    return false;
}
#endif

static bool br_canonical_prefix_inside(const char *base_dir, const char *candidate) {
#ifdef _WIN32
    char base_abs[4096], cand_abs[4096];
    if (!_fullpath(base_abs, base_dir, sizeof(base_abs))) return false;
    if (!_fullpath(cand_abs, candidate, sizeof(cand_abs))) return false;
    size_t blen = strlen(base_abs);
    /* Preserve trailing backslash on drive roots like "C:\\" so CreateFileA never sees drive-relative "C:" */
    while (blen > 1 && (base_abs[blen - 1] == '\\' || base_abs[blen - 1] == '/') &&
           !(blen == 3 && base_abs[1] == ':' && (base_abs[2] == '\\' || base_abs[2] == '/'))) {
        base_abs[--blen] = '\0';
    }
    DWORD base_attr = GetFileAttributesA(base_abs);
    if (base_attr == INVALID_FILE_ATTRIBUTES) {
        DWORD berr = GetLastError();
        if (berr != ERROR_FILE_NOT_FOUND && berr != ERROR_PATH_NOT_FOUND) return false;
        /* Walk up non-existent base_dir to its nearest existing ancestor, rejecting dangling/live reparse points and non-NOT_FOUND errors */
        char bprobe[4096];
        int bpn = snprintf(bprobe, sizeof(bprobe), "%s", base_abs);
        if (bpn < 0 || (size_t)bpn >= sizeof(bprobe)) return false;
        bool anc_ok = false;
        for (;;) {
            DWORD a = GetFileAttributesA(bprobe);
            if (a != INVALID_FILE_ATTRIBUTES) {
                /* Open via CreateFileA + GetFinalPathNameByHandleA so valid volume mountpoints/junctions
                 * succeed while dangling reparse points and unreadable ancestors fail closed! */
                HANDLE ha = CreateFileA(bprobe, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
                if (ha == INVALID_HANDLE_VALUE) { anc_ok = false; break; }
                char anc_final[4096];
                DWORD an = GetFinalPathNameByHandleA(ha, anc_final, sizeof(anc_final), FILE_NAME_NORMALIZED);
                CloseHandle(ha);
                if (an == 0 || an >= sizeof(anc_final)) { anc_ok = false; break; }
                DWORD cattr = GetFileAttributesA(cand_abs);
                if (cattr != INVALID_FILE_ATTRIBUTES) {
                    anc_ok = !(cattr & FILE_ATTRIBUTE_REPARSE_POINT);
                } else {
                    DWORD cerr = GetLastError();
                    anc_ok = (cerr == ERROR_FILE_NOT_FOUND || cerr == ERROR_PATH_NOT_FOUND);
                }
                break;
            }
            DWORD aerr = GetLastError();
            if (aerr != ERROR_FILE_NOT_FOUND && aerr != ERROR_PATH_NOT_FOUND) { anc_ok = false; break; }
            size_t plen = strlen(bprobe);
            if (plen <= 3 && bprobe[1] == ':' && (plen == 2 || bprobe[2] == '\\')) { anc_ok = false; break; }
            char *sep = strrchr(bprobe, '\\');
            if (!sep) { anc_ok = false; break; }
            if (sep == bprobe + 2 && bprobe[1] == ':') {
                bprobe[3] = '\0';
            } else {
                *sep = '\0';
            }
        }
        return anc_ok;
    }
    HANDLE hb = CreateFileA(base_abs, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (hb == INVALID_HANDLE_VALUE) return false;
    char base_final[4096];
    DWORD bn = GetFinalPathNameByHandleA(hb, base_final, sizeof(base_final), FILE_NAME_NORMALIZED);
    CloseHandle(hb);
    if (bn == 0 || bn >= sizeof(base_final)) return false;
    const char *bp = base_final;
    if (strncmp(bp, "\\\\?\\", 4) == 0) bp += 4;
    size_t bpl = strlen(bp);
    while (bpl > 1 && bp[bpl - 1] == '\\' && !(bpl == 3 && bp[1] == ':' && bp[2] == '\\')) bpl--;

    char probe[4096];
    int pn = snprintf(probe, sizeof(probe), "%s", cand_abs);
    if (pn < 0 || (size_t)pn >= sizeof(probe)) return false;
    for (;;) {
        DWORD attr = GetFileAttributesA(probe);
        if (attr != INVALID_FILE_ATTRIBUTES) {
            HANDLE h = CreateFileA(probe, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
            if (h == INVALID_HANDLE_VALUE) {
                return false; /* fail closed on unreadable existing path or dangling reparse point */
            }
            char final_p[4096];
            DWORD n = GetFinalPathNameByHandleA(h, final_p, sizeof(final_p), FILE_NAME_NORMALIZED);
            CloseHandle(h);
            if (n == 0 || n >= sizeof(final_p)) return false;
            const char *fp = final_p;
            if (strncmp(fp, "\\\\?\\", 4) == 0) fp += 4;
            if (br_strncasecmp(fp, bp, bpl) != 0) return false;
            if (bpl == 3 && bp[1] == ':' && bp[2] == '\\') return true;
            if (fp[bpl] != '\0' && fp[bpl] != '\\' && fp[bpl] != '/') return false;
            return true;
        }
        DWORD perr = GetLastError();
        if (perr != ERROR_FILE_NOT_FOUND && perr != ERROR_PATH_NOT_FOUND) return false;
        char *sep = strrchr(probe, '\\');
        if (!sep || (size_t)(sep - probe) < blen) break;
        *sep = '\0';
    }
    return true;
#else
    char *base_real = realpath(base_dir, NULL);
    if (!base_real) {
        if (errno != ENOENT && errno != ENOTDIR) return false;
        /* Walk up base_dir to its nearest existing ancestor and verify no dangling symlink (anchor relative base_dir to cwd!) */
        char base_abs_buf[4096];
        char *bprobe = NULL;
        if (base_dir[0] != '/') {
            char cwd_b[4096];
            if (!getcwd(cwd_b, sizeof(cwd_b))) return false;
            int bn = snprintf(base_abs_buf, sizeof(base_abs_buf), "%s/%s", cwd_b, base_dir);
            if (bn < 0 || (size_t)bn >= sizeof(base_abs_buf)) return false;
            bprobe = br_strdup(base_abs_buf);
        } else {
            bprobe = br_strdup(base_dir);
        }
        if (!bprobe) return false;
        bool anc_ok = false;
        for (;;) {
            char *br = realpath(bprobe, NULL);
            if (br) {
                /* Live ancestor (including system symlinks like macOS /tmp -> private/tmp): verify candidate has no symlink */
                struct stat clst;
                anc_ok = !(lstat(candidate, &clst) == 0 && S_ISLNK(clst.st_mode));
                free(br);
                break;
            }
            int re = errno;
            /* Reject dangling symlinks and non-ENOENT errors when realpath failed */
            struct stat blst;
            if (lstat(bprobe, &blst) == 0 && S_ISLNK(blst.st_mode)) { anc_ok = false; break; }
            if (re != ENOENT && re != ENOTDIR) { anc_ok = false; break; }
            char *sep = strrchr(bprobe, '/');
            if (!sep) { anc_ok = false; break; }
            if (sep == bprobe) { anc_ok = true; break; }
            *sep = '\0';
        }
        free(bprobe);
        return anc_ok;
    }
    size_t blen = strlen(base_real);
    while (blen > 1 && base_real[blen - 1] == '/') base_real[--blen] = '\0';
    bool base_is_root = (blen == 1 && base_real[0] == '/');
    char *probe = br_strdup(candidate);
    if (!probe) { free(base_real); return false; }
    bool ok = false;
    for (;;) {
        char *p_real = realpath(probe, NULL);
        if (p_real) {
            if (base_is_root) {
                ok = (p_real[0] == '/');
            } else {
                ok = (strncmp(p_real, base_real, blen) == 0 &&
                      (p_real[blen] == '\0' || p_real[blen] == '/'));
            }
            free(p_real);
            break;
        }
        int re = errno;
        /* Reject dangling symlinks and non-ENOENT resolution errors */
        struct stat lst;
        if (lstat(probe, &lst) == 0 && S_ISLNK(lst.st_mode)) { ok = false; break; }
        if (re != ENOENT && re != ENOTDIR) { ok = false; break; }
        char *sep = strrchr(probe, '/');
        if (!sep) { ok = false; break; }
        if (sep == probe) { ok = base_is_root; break; }
        *sep = '\0';
    }
    free(probe);
    free(base_real);
    return ok;
#endif
}

bool br_resolve_confined_path(const char *base_dir, const char *rel_path, char *out, size_t cap) {
    if (!base_dir || !*base_dir || !out || cap == 0) return false;
    if (!rel_path || !*rel_path || strcmp(rel_path, ".") == 0) {
        size_t bl = strlen(base_dir);
        if (bl >= cap) return false;
        memcpy(out, base_dir, bl + 1);
        return br_canonical_prefix_inside(base_dir, out);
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
#ifdef _WIN32
        if (is_win_reserved_device_seg(s, n)) { ok = false; break; }
#endif
        if (!br_sl_push_n(&segs, s, n)) { ok = false; break; }
    }
    if (!ok) { br_sl_free(&segs); return false; }
    br_strbuf joined; br_sb_init(&joined);
    bool build_ok = br_sb_append_str(&joined, base_dir);
    for (size_t i = 0; build_ok && i < segs.len; i++) {
        if (joined.len > 0 && joined.data[joined.len - 1] != '/' && joined.data[joined.len - 1] != '\\') {
#ifdef _WIN32
            build_ok = br_sb_append_char(&joined, '\\');
#else
            build_ok = br_sb_append_char(&joined, '/');
#endif
        }
        if (build_ok) build_ok = br_sb_append_str(&joined, segs.items[i]);
    }
    bool fits = build_ok && joined.data && joined.len < cap;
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

#ifndef _WIN32
static bool br_rm_rf_at(int parent_fd, const char *name, int depth) {
    if (!name || !*name || depth > 128) return false;
    struct stat st;
    if (fstatat(parent_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT;
    }
    if (!S_ISDIR(st.st_mode)) {
        return unlinkat(parent_fd, name, 0) == 0 || errno == ENOENT;
    }
    /* Race-free dirfd-relative open (O_DIRECTORY | O_NOFOLLOW) -> fchmod -> fdopendir -> openat/unlinkat */
    int dfd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0 && errno == EACCES) {
#ifdef __linux__
        bool chmod_ok = false;
#ifdef SYS_fchmodat2
        if (syscall(SYS_fchmodat2, parent_fd, name, (mode_t)0700, AT_SYMLINK_NOFOLLOW) == 0) {
            chmod_ok = true;
        }
#endif
        if (!chmod_ok) {
            int pfd = openat(parent_fd, name, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (pfd >= 0) {
                struct stat pst;
                if (fstat(pfd, &pst) == 0 && S_ISDIR(pst.st_mode)) {
                    char fdpath[64];
                    snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", pfd);
                    if (chmod(fdpath, 0700) == 0) {
                        chmod_ok = true;
                    } else if (errno == EACCES) {
                        /* Under PR_SET_DUMPABLE == 0 on Linux < 6.6 (no fchmodat2), /proc/self/fd is root-only 0500:
                         * fork a tiny async-signal-safe helper that enables PR_SET_DUMPABLE ONLY for itself and
                         * chmods the inherited pinned O_PATH|O_DIRECTORY|O_NOFOLLOW fd — zero TOCTOU, zero parent exposure! */
                        pid_t cpid = fork();
                        if (cpid == 0) {
                            (void)prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
                            int rc = chmod(fdpath, 0700);
                            _exit(rc == 0 ? 0 : 1);
                        } else if (cpid > 0) {
                            int wst = 0;
                            while (waitpid(cpid, &wst, 0) < 0 && errno == EINTR) {}
                            if (WIFEXITED(wst) && WEXITSTATUS(wst) == 0) chmod_ok = true;
                        }
                    }
                }
                close(pfd);
            }
        }
#else
        (void)fchmodat(parent_fd, name, 0700, AT_SYMLINK_NOFOLLOW);
#endif
        dfd = openat(parent_fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (dfd >= 0) {
        struct stat dst;
        if (fstat(dfd, &dst) == 0 && S_ISDIR(dst.st_mode) && (dst.st_mode & 0700) != 0700) {
            (void)fchmod(dfd, 0700);
        }
        DIR *d = fdopendir(dfd);
        if (!d) {
            close(dfd);
        } else {
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                struct stat cst;
                if (fstatat(dirfd(d), de->d_name, &cst, AT_SYMLINK_NOFOLLOW) == 0 && !S_ISDIR(cst.st_mode)) {
                    (void)unlinkat(dirfd(d), de->d_name, 0);
                    continue;
                }
                (void)br_rm_rf_at(dirfd(d), de->d_name, depth + 1);
            }
            closedir(d);
        }
    }
    return unlinkat(parent_fd, name, AT_REMOVEDIR) == 0 || errno == ENOENT;
}
#endif

static bool br_rm_rf_depth(const char *path, int depth) {
    if (!path || !*path || depth > 128) return false;
#ifdef _WIN32
    /* Strip trailing '\\' and '/' (preserving drive roots like "C:\\") so Win32 GetFileAttributesA never dereferences a directory symlink/junction! */
    size_t raw_len = strlen(path);
    if (raw_len > 1 && (path[raw_len - 1] == '\\' || path[raw_len - 1] == '/') &&
        !(raw_len == 3 && path[1] == ':' && (path[2] == '\\' || path[2] == '/'))) {
        char *clean = br_strip_trailing_seps(path);
        if (!clean) return false;
        bool ok = br_rm_rf_depth(clean, depth);
        free(clean);
        return ok;
    }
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
    /* Strip trailing slashes (preserving "/") so POSIX fstatat/openat with O_NOFOLLOW never dereference symlinked dirs */
    size_t plen = strlen(path);
    while (plen > 1 && path[plen - 1] == '/') plen--;
    if (path[plen] != '\0') {
        char *clean = br_strndup(path, plen);
        if (!clean) return false;
        bool ok = br_rm_rf_at(AT_FDCWD, clean, depth);
        free(clean);
        return ok;
    }
    return br_rm_rf_at(AT_FDCWD, path, depth);
#endif
}

bool br_rm_rf(const char *path) {
    return br_rm_rf_depth(path, 0);
}

static bool br_same_file(const char *a, const char *b) {
#ifdef _WIN32
    HANDLE ha = CreateFileA(a, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (ha == INVALID_HANDLE_VALUE) return false;
    HANDLE hb = CreateFileA(b, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (hb == INVALID_HANDLE_VALUE) { CloseHandle(ha); return false; }
    BY_HANDLE_FILE_INFORMATION ia, ib;
    bool same = GetFileInformationByHandle(ha, &ia) && GetFileInformationByHandle(hb, &ib) &&
                !(ia.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                !(ib.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                ia.dwVolumeSerialNumber == ib.dwVolumeSerialNumber &&
                ia.nFileIndexHigh == ib.nFileIndexHigh &&
                ia.nFileIndexLow == ib.nFileIndexLow;
    CloseHandle(ha);
    CloseHandle(hb);
    return same;
#else
    struct stat sa, sb;
    return lstat(a, &sa) == 0 && lstat(b, &sb) == 0 &&
           !S_ISLNK(sa.st_mode) && !S_ISLNK(sb.st_mode) &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
#endif
}

bool br_copy_file_fast(const char *src, const char *dst, bool try_hardlink) {
    if (br_same_file(src, dst)) return true;
#ifdef _WIN32
    DWORD sattr = GetFileAttributesA(src);
    if (sattr == INVALID_FILE_ATTRIBUTES || (sattr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    DWORD dattr = GetFileAttributesA(dst);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if (dattr & FILE_ATTRIBUTE_READONLY) SetFileAttributesA(dst, dattr & ~FILE_ATTRIBUTE_READONLY);
        DeleteFileA(dst);
    }
    if (try_hardlink) {
        if (CreateHardLinkA(dst, src, NULL)) return true;
    }
    return CopyFileA(src, dst, TRUE) != 0;
#else
    if (try_hardlink) {
        struct stat hst;
        if (lstat(src, &hst) == 0 && S_ISREG(hst.st_mode)) {
            unlink(dst);
            if (link(src, dst) == 0) return true;
        }
    }
    int in_fd = open(src, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (in_fd < 0) return false;
    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(in_fd); return false; }
    /* Unlink dst first + O_EXCL|O_NOFOLLOW: never follow dangling symlinks or overwrite hardlinks in place */
    unlink(dst);
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, st.st_mode & 0777);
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

/* Dirfd-relative regular file copy (immune to intermediate directory symlink TOCTOU escapes!) */
static bool br_copy_file_at(int src_dfd, int dst_dfd, const char *name, bool try_hardlink) {
    struct stat sst;
    if (fstatat(src_dfd, name, &sst, AT_SYMLINK_NOFOLLOW) != 0 || !S_ISREG(sst.st_mode)) return false;
    struct stat dst_st;
    if (fstatat(dst_dfd, name, &dst_st, AT_SYMLINK_NOFOLLOW) == 0) {
        if (sst.st_dev == dst_st.st_dev && sst.st_ino == dst_st.st_ino) return true;
        if (S_ISDIR(dst_st.st_mode)) return false;
        (void)unlinkat(dst_dfd, name, 0);
    }
    if (try_hardlink) {
        if (linkat(src_dfd, name, dst_dfd, name, 0) == 0) return true;
    }
    int in_fd = openat(src_dfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (in_fd < 0) return false;
    struct stat in_st;
    if (fstat(in_fd, &in_st) != 0 || !S_ISREG(in_st.st_mode)) { close(in_fd); return false; }
    mode_t mode = in_st.st_mode & 0777;
    if ((mode & 0600) == 0) mode |= 0600;
    int out_fd = openat(dst_dfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (out_fd < 0) { close(in_fd); return false; }
    bool ok = true;
#ifdef __linux__
    if (ioctl(out_fd, FICLONE, in_fd) != 0) {
        off_t remain = in_st.st_size;
        bool cfr_ok = true;
        while (remain > 0) {
            ssize_t n = copy_file_range(in_fd, NULL, out_fd, NULL,
                                        (size_t)(remain > (off_t)(16 * 1024 * 1024) ? (16 * 1024 * 1024) : remain), 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                cfr_ok = false; break;
            }
            if (n == 0) break;
            remain -= n;
        }
        if (!cfr_ok) {
            if (lseek(in_fd, 0, SEEK_SET) < 0 || ftruncate(out_fd, 0) != 0 || lseek(out_fd, 0, SEEK_SET) < 0) {
                ok = false;
            } else {
                char buf[65536];
                for (;;) {
                    ssize_t rd = read(in_fd, buf, sizeof(buf));
                    if (rd < 0) { if (errno == EINTR) continue; ok = false; break; }
                    if (rd == 0) break;
                    ssize_t off = 0;
                    while (off < rd) {
                        ssize_t wr = write(out_fd, buf + off, (size_t)(rd - off));
                        if (wr < 0) { if (errno == EINTR) continue; ok = false; break; }
                        off += wr;
                    }
                    if (!ok) break;
                }
            }
        }
    }
#else
    char buf[65536];
    for (;;) {
        ssize_t rd = read(in_fd, buf, sizeof(buf));
        if (rd < 0) { if (errno == EINTR) continue; ok = false; break; }
        if (rd == 0) break;
        ssize_t off = 0;
        while (off < rd) {
            ssize_t wr = write(out_fd, buf + off, (size_t)(rd - off));
            if (wr < 0) { if (errno == EINTR) continue; ok = false; break; }
            off += wr;
        }
        if (!ok) break;
    }
#endif
    if (ok) {
        (void)fchmod(out_fd, mode);
        struct timespec ts[2];
#ifdef __APPLE__
        ts[0] = in_st.st_atimespec;
        ts[1] = in_st.st_mtimespec;
#else
        ts[0] = in_st.st_atim;
        ts[1] = in_st.st_mtim;
#endif
        (void)futimens(out_fd, ts);
    }
    if (close(out_fd) != 0) ok = false;
    close(in_fd);
    if (!ok) (void)unlinkat(dst_dfd, name, 0);
    return ok;
}

#define BR_COPY_POOL_WORKERS 3
#define BR_COPY_POOL_MAX_Q 24

typedef struct {
    int sfd;
    int dfd;
    char *src_path;
    int depth;
} BrCopyDirTask;

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    BrCopyDirTask q[BR_COPY_POOL_MAX_Q];
    int q_len;
    int active;
    bool ok;
    bool try_hardlink;
    bool skip_git_and_cache;
    bool skip_ws_meta;
    const char *root_real;
} BrCopyPool;

static bool br_copy_dir_one(BrCopyPool *pool, int src_dfd, int dst_dfd, const char *src_path,
                            bool try_hardlink, bool skip_git_and_cache, bool skip_ws_meta,
                            int depth, const char *root_real) {
    if (depth > 128) return false;
    struct stat sst, dst_st;
    if (fstat(src_dfd, &sst) != 0 || fstat(dst_dfd, &dst_st) != 0) return false;
    if (sst.st_dev == dst_st.st_dev && sst.st_ino == dst_st.st_ino) return true;
    int dup_s = dup(src_dfd);
    if (dup_s < 0) return false;
    DIR *dir = fdopendir(dup_s);
    if (!dir) { close(dup_s); return false; }
    size_t slen = strlen(src_path);
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (skip_ws_meta && (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, "node_modules") == 0)) continue;
        if (skip_git_and_cache && strcmp(de->d_name, "node_modules") == 0) continue;
        struct stat st;
        if (fstatat(src_dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int c_sfd = openat(src_dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (c_sfd < 0) { ok = false; continue; }
            if (mkdirat(dst_dfd, de->d_name, 0755) != 0 && errno != EEXIST) {
                close(c_sfd); ok = false; continue;
            }
            /* O_DIRECTORY | O_NOFOLLOW refuses pre-existing symlinks in dst! */
            int c_dfd = openat(dst_dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (c_dfd < 0) {
                close(c_sfd); ok = false; continue;
            }
            size_t fn = strlen(de->d_name);
            char *cs = (char *)malloc(slen + fn + 2);
            if (!cs) { close(c_sfd); close(c_dfd); ok = false; continue; }
            snprintf(cs, slen + fn + 2, "%s/%s", src_path, de->d_name);
            bool queued = false;
            if (pool != NULL && depth + 1 <= 128) {
                pthread_mutex_lock(&pool->mu);
                if (pool->q_len < BR_COPY_POOL_MAX_Q) {
                    pool->q[pool->q_len].sfd = c_sfd;
                    pool->q[pool->q_len].dfd = c_dfd;
                    pool->q[pool->q_len].src_path = cs;
                    pool->q[pool->q_len].depth = depth + 1;
                    pool->q_len++;
                    pthread_cond_signal(&pool->cv);
                    queued = true;
                }
                pthread_mutex_unlock(&pool->mu);
            }
            if (!queued) {
                if (!br_copy_dir_one(pool, c_sfd, c_dfd, cs, try_hardlink, skip_git_and_cache, skip_ws_meta, depth + 1, root_real)) ok = false;
                free(cs);
                close(c_sfd);
                close(c_dfd);
            }
        } else if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t ln = readlinkat(src_dfd, de->d_name, target, sizeof(target) - 1);
            if (ln > 0) {
                target[ln] = '\0';
                size_t fn = strlen(de->d_name);
                char *cs = (char *)malloc(slen + fn + 2);
                if (cs) {
                    snprintf(cs, slen + fn + 2, "%s/%s", src_path, de->d_name);
                    if (is_safe_rel_symlink(target, depth) && symlink_target_confined(cs, root_real)) {
                        (void)unlinkat(dst_dfd, de->d_name, 0);
                        if (symlinkat(target, dst_dfd, de->d_name) != 0) ok = false;
                    }
                    free(cs);
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            if (!br_copy_file_at(src_dfd, dst_dfd, de->d_name, try_hardlink)) ok = false;
        }
    }
    closedir(dir);
    return ok;
}

static void *br_copy_pool_worker(void *arg) {
    BrCopyPool *p = (BrCopyPool *)arg;
    for (;;) {
        BrCopyDirTask task;
        pthread_mutex_lock(&p->mu);
        while (p->q_len == 0 && p->active > 0) {
            pthread_cond_wait(&p->cv, &p->mu);
        }
        if (p->q_len == 0) {
            pthread_mutex_unlock(&p->mu);
            break;
        }
        task = p->q[--p->q_len];
        p->active++;
        pthread_mutex_unlock(&p->mu);

        bool tok = br_copy_dir_one(p, task.sfd, task.dfd, task.src_path,
                                   p->try_hardlink, p->skip_git_and_cache, p->skip_ws_meta,
                                   task.depth, p->root_real);
        free(task.src_path);
        close(task.sfd);
        close(task.dfd);

        pthread_mutex_lock(&p->mu);
        if (!tok) p->ok = false;
        p->active--;
        if (p->q_len == 0 && p->active == 0) {
            pthread_cond_broadcast(&p->cv);
        }
        pthread_mutex_unlock(&p->mu);
    }
    return NULL;
}

static bool br_copy_tree_dfd(int src_dfd, int dst_dfd, const char *src_path, bool try_hardlink,
                             bool skip_git_and_cache, bool skip_ws_meta, int depth, const char *root_real) {
    if (depth != 0) {
        return br_copy_dir_one(NULL, src_dfd, dst_dfd, src_path, try_hardlink, skip_git_and_cache, skip_ws_meta, depth, root_real);
    }
    struct stat sst, dst_st;
    if (fstat(src_dfd, &sst) != 0 || fstat(dst_dfd, &dst_st) != 0) return false;
    if (sst.st_dev == dst_st.st_dev && sst.st_ino == dst_st.st_ino) return true;
    int dup_s = dup(src_dfd);
    if (dup_s < 0) return false;
    DIR *dir = fdopendir(dup_s);
    if (!dir) { close(dup_s); return false; }

    size_t slen = strlen(src_path);
    struct dirent *de;
    bool root_ok = true;
    bool has_first = false;
    BrCopyDirTask first = { -1, -1, NULL, 0 };
    bool pool_started = false;
    BrCopyPool pool;
    pthread_t ths[BR_COPY_POOL_WORKERS];
    int n_spawned = 0;

    while ((de = readdir(dir)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (skip_ws_meta && (strcmp(de->d_name, ".git") == 0 || strcmp(de->d_name, "node_modules") == 0)) continue;
        if (skip_git_and_cache && strcmp(de->d_name, "node_modules") == 0) continue;
        struct stat st;
        if (fstatat(src_dfd, de->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            int c_sfd = openat(src_dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (c_sfd < 0) { root_ok = false; continue; }
            if (mkdirat(dst_dfd, de->d_name, 0755) != 0 && errno != EEXIST) {
                close(c_sfd); root_ok = false; continue;
            }
            int c_dfd = openat(dst_dfd, de->d_name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (c_dfd < 0) { close(c_sfd); root_ok = false; continue; }
            size_t fn = strlen(de->d_name);
            char *cs = (char *)malloc(slen + fn + 2);
            if (!cs) { close(c_sfd); close(c_dfd); root_ok = false; continue; }
            snprintf(cs, slen + fn + 2, "%s/%s", src_path, de->d_name);

            if (!has_first && !pool_started) {
                first.sfd = c_sfd;
                first.dfd = c_dfd;
                first.src_path = cs;
                first.depth = 1;
                has_first = true;
            } else if (!pool_started) {
                memset(&pool, 0, sizeof(pool));
                pthread_mutex_init(&pool.mu, NULL);
                pthread_cond_init(&pool.cv, NULL);
                pool.active = 1; /* main thread still scanning root */
                pool.ok = true;
                pool.try_hardlink = try_hardlink;
                pool.skip_git_and_cache = skip_git_and_cache;
                pool.skip_ws_meta = skip_ws_meta;
                pool.root_real = root_real;
                pool.q[0] = first;
                pool.q[1].sfd = c_sfd;
                pool.q[1].dfd = c_dfd;
                pool.q[1].src_path = cs;
                pool.q[1].depth = 1;
                pool.q_len = 2;
                has_first = false;
                pool_started = true;
                for (int w = 0; w < BR_COPY_POOL_WORKERS; w++) {
                    if (pthread_create(&ths[n_spawned], NULL, br_copy_pool_worker, &pool) == 0) {
                        n_spawned++;
                    }
                }
            } else {
                bool queued = false;
                pthread_mutex_lock(&pool.mu);
                if (pool.q_len < BR_COPY_POOL_MAX_Q) {
                    pool.q[pool.q_len].sfd = c_sfd;
                    pool.q[pool.q_len].dfd = c_dfd;
                    pool.q[pool.q_len].src_path = cs;
                    pool.q[pool.q_len].depth = 1;
                    pool.q_len++;
                    pthread_cond_signal(&pool.cv);
                    queued = true;
                }
                pthread_mutex_unlock(&pool.mu);
                if (!queued) {
                    if (!br_copy_dir_one(&pool, c_sfd, c_dfd, cs, try_hardlink, skip_git_and_cache, skip_ws_meta, 1, root_real)) root_ok = false;
                    free(cs);
                    close(c_sfd);
                    close(c_dfd);
                }
            }
        } else if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t ln = readlinkat(src_dfd, de->d_name, target, sizeof(target) - 1);
            if (ln > 0) {
                target[ln] = '\0';
                size_t fn = strlen(de->d_name);
                char *cs = (char *)malloc(slen + fn + 2);
                if (cs) {
                    snprintf(cs, slen + fn + 2, "%s/%s", src_path, de->d_name);
                    if (is_safe_rel_symlink(target, 0) && symlink_target_confined(cs, root_real)) {
                        (void)unlinkat(dst_dfd, de->d_name, 0);
                        if (symlinkat(target, dst_dfd, de->d_name) != 0) root_ok = false;
                    }
                    free(cs);
                }
            }
        } else if (S_ISREG(st.st_mode)) {
            if (!br_copy_file_at(src_dfd, dst_dfd, de->d_name, try_hardlink)) root_ok = false;
        }
    }
    closedir(dir);

    if (pool_started) {
        pthread_mutex_lock(&pool.mu);
        if (!root_ok) pool.ok = false;
        pool.active--;
        if (pool.q_len == 0 && pool.active == 0) {
            pthread_cond_broadcast(&pool.cv);
        }
        pthread_mutex_unlock(&pool.mu);
        br_copy_pool_worker(&pool);
        for (int w = 0; w < n_spawned; w++) {
            pthread_join(ths[w], NULL);
        }
        bool final_ok = pool.ok;
        pthread_cond_destroy(&pool.cv);
        pthread_mutex_destroy(&pool.mu);
        return final_ok;
    }
    if (has_first) {
        if (!br_copy_dir_one(NULL, first.sfd, first.dfd, first.src_path, try_hardlink, skip_git_and_cache, skip_ws_meta, 1, root_real)) root_ok = false;
        free(first.src_path);
        close(first.sfd);
        close(first.dfd);
    }
    return root_ok;
}
#endif

static bool br_copy_tree_depth(const char *src_in, const char *dst_in, bool try_hardlink, bool skip_git_and_cache, int depth, const char *root_real) {
    if (depth > 128 || !src_in || !dst_in) return false;
    char *src_c = (depth == 0) ? br_strip_trailing_seps(src_in) : NULL;
    char *dst_c = (depth == 0) ? br_strip_trailing_seps(dst_in) : NULL;
    if (depth == 0 && (!src_c || !dst_c)) { free(src_c); free(dst_c); return false; }
    const char *src = src_c ? src_c : src_in;
    const char *dst = dst_c ? dst_c : dst_in;
    if (br_same_file(src, dst)) { free(src_c); free(dst_c); return true; }
#ifdef _WIN32
    /* Refuse pre-existing directory symlinks / NTFS junctions in dst! */
    DWORD dattr = GetFileAttributesA(dst);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if ((dattr & FILE_ATTRIBUTE_REPARSE_POINT) || !(dattr & FILE_ATTRIBUTE_DIRECTORY)) { free(src_c); free(dst_c); return false; }
    } else if (!br_mkdir_p(dst)) {
        free(src_c); free(dst_c); return false;
    }
    size_t slen = strlen(src), dlen = strlen(dst);
    char *pattern = (char *)malloc(slen + 4);
    if (!pattern) { free(src_c); free(dst_c); return false; }
    snprintf(pattern, slen + 4, "%s\\*", src);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        bool empty_ok = (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_NO_MORE_FILES) && br_dir_exists(src);
        free(src_c); free(dst_c);
        return empty_ok;
    }
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (skip_git_and_cache && strcmp(fd.cFileName, "node_modules") == 0) continue;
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
    free(src_c); free(dst_c);
    return ok;
#else
    struct stat dst_lst;
    if (lstat(dst, &dst_lst) == 0) {
        if (S_ISLNK(dst_lst.st_mode) || !S_ISDIR(dst_lst.st_mode)) { free(src_c); free(dst_c); return false; }
    } else if (!br_mkdir_p(dst)) {
        free(src_c); free(dst_c); return false;
    }
    int sfd = open(src, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) { free(src_c); free(dst_c); return false; }
    int dfd = open(dst, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) { close(sfd); free(src_c); free(dst_c); return false; }
    bool ok = br_copy_tree_dfd(sfd, dfd, src, try_hardlink, skip_git_and_cache, false, depth, root_real);
    close(sfd);
    close(dfd);
    free(src_c); free(dst_c);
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
 * - Uses dirfd-relative O_NOFOLLOW traversal on POSIX and reparse checks on Windows */
static bool br_copy_ws_depth(const char *src_in, const char *dst_in, int depth, const char *root_real) {
    if (depth > 128 || !src_in || !dst_in) return false;
    char *src_c = (depth == 0) ? br_strip_trailing_seps(src_in) : NULL;
    char *dst_c = (depth == 0) ? br_strip_trailing_seps(dst_in) : NULL;
    if (depth == 0 && (!src_c || !dst_c)) { free(src_c); free(dst_c); return false; }
    const char *src = src_c ? src_c : src_in;
    const char *dst = dst_c ? dst_c : dst_in;
    if (br_same_file(src, dst)) { free(src_c); free(dst_c); return true; }
#ifdef _WIN32
    DWORD dattr = GetFileAttributesA(dst);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if ((dattr & FILE_ATTRIBUTE_REPARSE_POINT) || !(dattr & FILE_ATTRIBUTE_DIRECTORY)) { free(src_c); free(dst_c); return false; }
    } else if (!br_mkdir_p(dst)) {
        free(src_c); free(dst_c); return false;
    }
    size_t slen = strlen(src), dlen = strlen(dst);
    char *pattern = (char *)malloc(slen + 4);
    if (!pattern) { free(src_c); free(dst_c); return false; }
    snprintf(pattern, slen + 4, "%s\\*", src);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    free(pattern);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        bool empty_ok = (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_NO_MORE_FILES) && br_dir_exists(src);
        free(src_c); free(dst_c);
        return empty_ok;
    }
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if (strcmp(fd.cFileName, ".git") == 0 || strcmp(fd.cFileName, "node_modules") == 0) continue;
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
    free(src_c); free(dst_c);
    return ok;
#else
    struct stat dst_lst;
    if (lstat(dst, &dst_lst) == 0) {
        if (S_ISLNK(dst_lst.st_mode) || !S_ISDIR(dst_lst.st_mode)) { free(src_c); free(dst_c); return false; }
    } else if (!br_mkdir_p(dst)) {
        free(src_c); free(dst_c); return false;
    }
    int sfd = open(src, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) { free(src_c); free(dst_c); return false; }
    int dfd = open(dst, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) { close(sfd); free(src_c); free(dst_c); return false; }
    bool ok = br_copy_tree_dfd(sfd, dfd, src, false, false, true, depth, root_real);
    close(sfd);
    close(dfd);
    free(src_c); free(dst_c);
    return ok;
#endif
}

static bool copy_git_dir_isolated(const char *src_git_in, const char *dst_git_in) {
    char *src_git = br_strip_trailing_seps(src_git_in);
    char *dst_git = br_strip_trailing_seps(dst_git_in);
    if (!src_git || !dst_git) { free(src_git); free(dst_git); return false; }
#ifdef _WIN32
    DWORD dattr = GetFileAttributesA(dst_git);
    if (dattr != INVALID_FILE_ATTRIBUTES) {
        if ((dattr & FILE_ATTRIBUTE_REPARSE_POINT) || !(dattr & FILE_ATTRIBUTE_DIRECTORY)) { free(src_git); free(dst_git); return false; }
    } else if (!br_mkdir_p(dst_git)) {
        free(src_git); free(dst_git); return false;
    }
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", src_git);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        bool empty_ok = (gle == ERROR_FILE_NOT_FOUND || gle == ERROR_NO_MORE_FILES) && br_dir_exists(src_git);
        free(src_git); free(dst_git);
        return empty_ok;
    }
    bool ok = true;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        char s[4096], d[4096];
        snprintf(s, sizeof(s), "%s\\%s", src_git, fd.cFileName);
        snprintf(d, sizeof(d), "%s\\%s", dst_git, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            /* Never hardlink .git/objects so sandboxed jobs cannot overwrite shared mirror packfiles */
            if (!br_copy_tree_fast(s, d, false, false)) ok = false;
        } else {
            if (!br_copy_file_fast(s, d, false)) ok = false;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    free(src_git); free(dst_git);
    return ok;
#else
    struct stat dst_lst;
    if (lstat(dst_git, &dst_lst) == 0) {
        if (S_ISLNK(dst_lst.st_mode) || !S_ISDIR(dst_lst.st_mode)) { free(src_git); free(dst_git); return false; }
    } else if (!br_mkdir_p(dst_git)) {
        free(src_git); free(dst_git); return false;
    }
    int sfd = open(src_git, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sfd < 0) { free(src_git); free(dst_git); return false; }
    int dfd = open(dst_git, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) { close(sfd); free(src_git); free(dst_git); return false; }
    /* Copy .git using dirfd-relative O_NOFOLLOW traversal (never hardlinking .git/objects!) */
    bool ok = br_copy_tree_dfd(sfd, dfd, src_git, false, false, false, 0, NULL);
    close(sfd);
    close(dfd);
    free(src_git); free(dst_git);
    return ok;
#endif
}

bool br_copy_tree_workspace(const char *src, const char *dst) {
#ifdef _WIN32
    if (!br_copy_ws_depth(src, dst, 0, NULL)) return false;
#else
    char *rr = realpath(src, NULL);
    bool ws_ok = br_copy_ws_depth(src, dst, 0, rr);
    free(rr);
    if (!ws_ok) return false;
#endif
    char src_git[4096], dst_git[4096];
    br_path_join(src_git, sizeof(src_git), src, ".git");
    br_path_join(dst_git, sizeof(dst_git), dst, ".git");
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(src_git);
    if (attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (attr & FILE_ATTRIBUTE_DIRECTORY) { if (!copy_git_dir_isolated(src_git, dst_git)) return false; }
        else { if (!br_copy_file_fast(src_git, dst_git, false)) return false; }
    }
#else
    struct stat st;
    if (lstat(src_git, &st) == 0 && !S_ISLNK(st.st_mode)) {
        if (S_ISDIR(st.st_mode)) { if (!copy_git_dir_isolated(src_git, dst_git)) return false; }
        else if (S_ISREG(st.st_mode)) { if (!br_copy_file_fast(src_git, dst_git, false)) return false; }
    }
#endif
    return true;
}

#ifndef _WIN32
static bool br_path_within_real(const char *cand, const char *root_real) {
    if (!cand || !root_real || !*root_real) return false;
    size_t rlen = strlen(root_real);
    while (rlen > 1 && root_real[rlen - 1] == '/') rlen--;
    if (strncmp(cand, root_real, rlen) != 0) return false;
    return cand[rlen] == '\0' || cand[rlen] == '/';
}

static bool br_symlink_confined_ws_or_dangling(const char *full_link, const char *rel_link, const char *target, const char *ws_real) {
    if (!target || !*target || target[0] == '/' || strchr(target, '\\') ||
        strchr(target, '\n') || strchr(target, '\r') || strchr(target, '\t')) return false;
    int depth = 0;
    for (const char *p = rel_link; *p; p++) if (*p == '/') depth++;
    if (!is_safe_rel_symlink(target, depth)) return false;
    char resolved[4096];
    if (realpath(full_link, resolved)) {
        return br_path_within_real(resolved, ws_real);
    }
    if (errno != ENOENT) return false;
    /* Dangling relative link (e.g. workspace .bin/cli -> ../pkg/dist/cli.js before build):
     * resolve parent dir realpath, apply target lexically, and verify deepest existing ancestor stays inside ws_real. */
    char par_path[4096];
    const char *sl = strrchr(full_link, '/');
    if (!sl || (size_t)(sl - full_link) >= sizeof(par_path)) return false;
    memcpy(par_path, full_link, (size_t)(sl - full_link));
    par_path[sl - full_link] = '\0';
    char par_real[4096];
    if (!realpath(par_path, par_real) || !br_path_within_real(par_real, ws_real)) return false;
    char joined[4096];
    if (snprintf(joined, sizeof(joined), "%s/%s", par_real, target) >= (int)sizeof(joined)) return false;
    /* Lexically normalize joined path and verify every ancestor stays inside ws_real */
    char norm[4096];
    size_t npos = 0;
    const char *q = joined;
    while (*q) {
        while (*q == '/') q++;
        if (!*q) break;
        const char *seg = q;
        while (*q && *q != '/') q++;
        size_t slen = (size_t)(q - seg);
        if (slen == 1 && seg[0] == '.') continue;
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            while (npos > 0 && norm[npos - 1] != '/') npos--;
            if (npos > 0) npos--;
            norm[npos] = '\0';
            continue;
        }
        if (npos + 1 + slen + 1 >= sizeof(norm)) return false;
        norm[npos++] = '/';
        memcpy(norm + npos, seg, slen);
        npos += slen;
        norm[npos] = '\0';
    }
    if (npos == 0) { norm[0] = '/'; norm[1] = '\0'; }
    if (!br_path_within_real(norm, ws_real)) return false;
    char anc[4096];
    memcpy(anc, norm, strlen(norm) + 1);
    for (;;) {
        char anc_real[4096];
        if (realpath(anc, anc_real)) {
            return br_path_within_real(anc_real, ws_real);
        }
        char *ls = strrchr(anc, '/');
        if (!ls || ls == anc) return false;
        *ls = '\0';
    }
}

typedef struct {
    char **items;
    size_t len;
    size_t cap;
    bool   overflow;
} BrWsStrList;

static bool br_ws_sl_push(BrWsStrList *sl, const char *s, size_t max_items) {
    if (sl->len >= max_items) { sl->overflow = true; return false; }
    if (sl->len == sl->cap) {
        size_t nc = sl->cap ? sl->cap * 2 : 32;
        char **ni = (char **)realloc(sl->items, nc * sizeof(char *));
        if (!ni) { sl->overflow = true; return false; }
        sl->items = ni;
        sl->cap = nc;
    }
    sl->items[sl->len] = strdup(s);
    if (!sl->items[sl->len]) { sl->overflow = true; return false; }
    sl->len++;
    return true;
}

static void br_ws_sl_free(BrWsStrList *sl) {
    for (size_t i = 0; i < sl->len; i++) free(sl->items[i]);
    free(sl->items);
    sl->items = NULL; sl->len = sl->cap = 0;
}

static int br_cmp_cstr_ptr(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static bool br_nm_list_contains(const char *list, const char *rel) {
    if (!list || !*list || !rel || !*rel) return false;
    size_t rlen = strlen(rel);
    const char *p = list;
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len == rlen && memcmp(p, rel, rlen) == 0) return true;
        if (!nl) break;
        p = nl + 1;
    }
    return false;
}

static bool br_ws_find_nm_dirs(const char *ws_root, const char *rel, int depth, BrWsStrList *out) {
    if (depth > 24 || out->overflow) return false;
    char dir[4096];
    if (*rel) {
        if (snprintf(dir, sizeof(dir), "%s/%s", ws_root, rel) >= (int)sizeof(dir)) return false;
    } else {
        if (snprintf(dir, sizeof(dir), "%s", ws_root) >= (int)sizeof(dir)) return false;
    }
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(d)) != NULL && ok) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (depth == 0 && strcmp(de->d_name, ".git") == 0) continue;
        char child[4096], nrel[4096];
        if (snprintf(child, sizeof(child), "%s/%s", dir, de->d_name) >= (int)sizeof(child)) { ok = false; break; }
        if (*rel) {
            if (snprintf(nrel, sizeof(nrel), "%s/%s", rel, de->d_name) >= (int)sizeof(nrel)) { ok = false; break; }
        } else {
            if (snprintf(nrel, sizeof(nrel), "%s", de->d_name) >= (int)sizeof(nrel)) { ok = false; break; }
        }
        struct stat st;
        if (lstat(child, &st) != 0) { ok = false; break; }
        if (!S_ISDIR(st.st_mode)) continue;
        if (strcmp(de->d_name, "node_modules") == 0) {
            if (!br_ws_sl_push(out, nrel, 2048)) { ok = false; break; }
            continue; /* never recurse inside node_modules when enumerating workspace node_modules roots */
        }
        if (strcmp(de->d_name, ".git") == 0) continue;
        if (!br_ws_find_nm_dirs(ws_root, nrel, depth + 1, out)) { ok = false; break; }
    }
    closedir(d);
    return ok && !out->overflow;
}

static bool br_ws_scan_nm_links(
    const char *ws_root, const char *ws_real, const char *nm_real,
    const char *rel_cur, int nm_depth, size_t *seen, br_strbuf *links_sb
) {
    if (nm_depth > 32 || *seen > 1048576U) return false;
    char dir[4096];
    if (snprintf(dir, sizeof(dir), "%s/%s", ws_root, rel_cur) >= (int)sizeof(dir)) return false;
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    bool ok = true;
    while ((de = readdir(d)) != NULL && ok) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (++(*seen) > 1048576U) { ok = false; break; }
        char full[4096], nrel[4096];
        if (snprintf(full, sizeof(full), "%s/%s", dir, de->d_name) >= (int)sizeof(full)) { ok = false; break; }
        if (snprintf(nrel, sizeof(nrel), "%s/%s", rel_cur, de->d_name) >= (int)sizeof(nrel)) { ok = false; break; }
        struct stat st;
        if (lstat(full, &st) != 0) { ok = false; break; }
        if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t tn = readlink(full, target, sizeof(target) - 1);
            if (tn <= 0) { ok = false; break; }
            target[tn] = '\0';
            if (!br_symlink_confined_ws_or_dangling(full, nrel, target, ws_real)) { ok = false; break; }
            /* If br_copy_tree_fast will skip this symlink (crosses out of nm_real or dangling), save in manifest! */
            if (!(is_safe_rel_symlink(target, nm_depth) && symlink_target_confined(full, nm_real))) {
                br_sb_append_str(links_sb, nrel);
                br_sb_append_char(links_sb, '\t');
                br_sb_append_str(links_sb, target);
                br_sb_append_char(links_sb, '\n');
            }
        } else if (S_ISDIR(st.st_mode)) {
            if (!br_ws_scan_nm_links(ws_root, ws_real, nm_real, nrel, nm_depth + 1, seen, links_sb)) { ok = false; break; }
        }
    }
    closedir(d);
    return ok;
}

static bool br_ws_non_nm_hash_rec(
    const char *ws_root, const char *rel, int depth,
    const char *pre_nm_list, bool skip_non_pre_nm,
    size_t *seen, br_sha256_ctx *h
) {
    if (depth > 28 || *seen > 262144U) return false;
    char dir[4096];
    if (*rel) {
        if (snprintf(dir, sizeof(dir), "%s/%s", ws_root, rel) >= (int)sizeof(dir)) return false;
    } else {
        if (snprintf(dir, sizeof(dir), "%s", ws_root) >= (int)sizeof(dir)) return false;
    }
    DIR *d = opendir(dir);
    if (!d) return false;
    BrWsStrList names = { NULL, 0, 0, false };
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        if (strcmp(de->d_name, ".git") == 0) continue;
        if (!br_ws_sl_push(&names, de->d_name, 32768)) break;
    }
    closedir(d);
    if (names.overflow) { br_ws_sl_free(&names); return false; }
    if (names.len > 1) qsort(names.items, names.len, sizeof(char *), br_cmp_cstr_ptr);
    bool ok = true;
    for (size_t i = 0; i < names.len && ok; i++) {
        char full[4096], nrel[4096];
        if (snprintf(full, sizeof(full), "%s/%s", dir, names.items[i]) >= (int)sizeof(full)) { ok = false; break; }
        if (*rel) {
            if (snprintf(nrel, sizeof(nrel), "%s/%s", rel, names.items[i]) >= (int)sizeof(nrel)) { ok = false; break; }
        } else {
            if (snprintf(nrel, sizeof(nrel), "%s", names.items[i]) >= (int)sizeof(nrel)) { ok = false; break; }
        }
        struct stat st;
        if (lstat(full, &st) != 0) { ok = false; break; }
        if (skip_non_pre_nm && S_ISDIR(st.st_mode) && strcmp(names.items[i], "node_modules") == 0 &&
            !br_nm_list_contains(pre_nm_list, nrel)) {
            continue;
        }
        if (++(*seen) > 262144U) { ok = false; break; }
        char rec[4352];
        int rlen = 0;
        if (S_ISDIR(st.st_mode)) {
            rlen = snprintf(rec, sizeof(rec), "D:%s\n", nrel);
            if (rlen <= 0 || (size_t)rlen >= sizeof(rec)) { ok = false; break; }
            br_sha256_update(h, rec, (size_t)rlen);
            if (!br_ws_non_nm_hash_rec(ws_root, nrel, depth + 1, pre_nm_list, skip_non_pre_nm, seen, h)) { ok = false; break; }
        } else if (S_ISREG(st.st_mode)) {
#ifdef __APPLE__
            int64_t mt = (int64_t)st.st_mtimespec.tv_sec * 1000000000LL + (int64_t)st.st_mtimespec.tv_nsec;
#else
            int64_t mt = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
#endif
            rlen = snprintf(rec, sizeof(rec), "F:%s:%lld:%lld:%u\n",
                            nrel, (long long)st.st_size, (long long)mt, (unsigned)(st.st_mode & 0777U));
            if (rlen <= 0 || (size_t)rlen >= sizeof(rec)) { ok = false; break; }
            br_sha256_update(h, rec, (size_t)rlen);
        } else if (S_ISLNK(st.st_mode)) {
            char lt[4096];
            ssize_t ln = readlink(full, lt, sizeof(lt) - 1);
            if (ln < 0) { ok = false; break; }
            lt[ln] = '\0';
            rlen = snprintf(rec, sizeof(rec), "L:%s:", nrel);
            if (rlen <= 0 || (size_t)rlen >= sizeof(rec)) { ok = false; break; }
            br_sha256_update(h, rec, (size_t)rlen);
            br_sha256_update(h, lt, (size_t)ln);
            br_sha256_update(h, "\n", 1);
        } else {
            ok = false; break;
        }
    }
    br_ws_sl_free(&names);
    return ok;
}
#endif

bool br_ws_list_nm_dirs(const char *ws_root, char **out_list) {
    if (out_list) *out_list = NULL;
#ifdef _WIN32
    (void)ws_root;
    return false;
#else
    if (!ws_root || !*ws_root || !out_list) return false;
    char ws_real[4096];
    if (!realpath(ws_root, ws_real)) return false;
    BrWsStrList nm_dirs = { NULL, 0, 0, false };
    if (!br_ws_find_nm_dirs(ws_real, "", 0, &nm_dirs)) {
        br_ws_sl_free(&nm_dirs);
        return false;
    }
    if (nm_dirs.len > 1) qsort(nm_dirs.items, nm_dirs.len, sizeof(char *), br_cmp_cstr_ptr);
    br_strbuf sb;
    br_sb_init(&sb);
    for (size_t i = 0; i < nm_dirs.len; i++) {
        br_sb_append_str(&sb, nm_dirs.items[i]);
        br_sb_append_char(&sb, '\n');
    }
    br_ws_sl_free(&nm_dirs);
    *out_list = strdup(sb.data ? sb.data : "");
    br_sb_free(&sb);
    return *out_list != NULL;
#endif
}

bool br_ws_nm_save(const char *ws_root, const char *pre_nm_list, const char *stage_dir) {
#ifdef _WIN32
    (void)ws_root; (void)pre_nm_list; (void)stage_dir;
    return false;
#else
    if (!ws_root || !*ws_root || !stage_dir || !*stage_dir) return false;
    char ws_real[4096];
    if (!realpath(ws_root, ws_real)) return false;
    BrWsStrList all_nm = { NULL, 0, 0, false };
    if (!br_ws_find_nm_dirs(ws_real, "", 0, &all_nm) || all_nm.len == 0) {
        br_ws_sl_free(&all_nm);
        return false;
    }
    if (all_nm.len > 1) qsort(all_nm.items, all_nm.len, sizeof(char *), br_cmp_cstr_ptr);
    BrWsStrList nm_dirs = { NULL, 0, 0, false };
    bool has_root_nm = false;
    for (size_t i = 0; i < all_nm.len; i++) {
        if (br_nm_list_contains(pre_nm_list, all_nm.items[i])) continue;
        if (strcmp(all_nm.items[i], "node_modules") == 0) has_root_nm = true;
        if (!br_ws_sl_push(&nm_dirs, all_nm.items[i], 2048)) break;
    }
    br_ws_sl_free(&all_nm);
    if (nm_dirs.overflow || nm_dirs.len == 0 || !has_root_nm) {
        br_ws_sl_free(&nm_dirs);
        return false;
    }
    char nm_base[4096];
    br_path_join(nm_base, sizeof(nm_base), stage_dir, "nm");
    if (!br_mkdir_p(nm_base)) { br_ws_sl_free(&nm_dirs); return false; }

    br_strbuf dirs_sb, links_sb;
    br_sb_init(&dirs_sb);
    br_sb_init(&links_sb);
    size_t seen_links = 0;
    bool ok = true;
    for (size_t i = 0; i < nm_dirs.len && ok; i++) {
        const char *rel_nm = nm_dirs.items[i];
        char src_nm[4096], nm_real[4096], dst_nm[4096];
        if (snprintf(src_nm, sizeof(src_nm), "%s/%s", ws_real, rel_nm) >= (int)sizeof(src_nm)) { ok = false; break; }
        if (!realpath(src_nm, nm_real) || !br_path_within_real(nm_real, ws_real)) { ok = false; break; }
        if (!br_ws_scan_nm_links(ws_real, ws_real, nm_real, rel_nm, 0, &seen_links, &links_sb)) { ok = false; break; }
        if (snprintf(dst_nm, sizeof(dst_nm), "%s/%zu", nm_base, i) >= (int)sizeof(dst_nm)) { ok = false; break; }
        if (!br_copy_tree_fast(nm_real, dst_nm, false, false)) { ok = false; break; }
        br_sb_append_fmt(&dirs_sb, "%zu\t%s\n", i, rel_nm);
    }
    if (ok) {
        char p_dirs[4096], p_links[4096];
        br_path_join(p_dirs, sizeof(p_dirs), stage_dir, ".bloodrun-ws-dirs");
        br_path_join(p_links, sizeof(p_links), stage_dir, ".bloodrun-ws-links");
        if (!br_write_file_private(p_dirs, dirs_sb.data ? dirs_sb.data : "", dirs_sb.len)) ok = false;
        if (ok && links_sb.len > 0) {
            if (!br_write_file_private(p_links, links_sb.data, links_sb.len)) ok = false;
        }
    }
    br_sb_free(&dirs_sb);
    br_sb_free(&links_sb);
    br_ws_sl_free(&nm_dirs);
    return ok;
#endif
}

bool br_ws_nm_restore(const char *slot_dir, const char *dst_ws_root) {
#ifdef _WIN32
    (void)slot_dir; (void)dst_ws_root;
    return false;
#else
    if (!slot_dir || !*slot_dir || !dst_ws_root || !*dst_ws_root) return false;
    char dst_real[4096];
    if (!realpath(dst_ws_root, dst_real)) return false;
    char p_dirs[4096];
    br_path_join(p_dirs, sizeof(p_dirs), slot_dir, ".bloodrun-ws-dirs");
    size_t dlen = 0;
    char *dirs_txt = br_read_file_safe_regular(p_dirs, 2U * 1024U * 1024U, &dlen);
    if (!dirs_txt) return false;

    bool ok = true;
    char *cur = dirs_txt;
    while (*cur && ok) {
        char *nl = strchr(cur, '\n');
        if (nl) *nl = '\0';
        if (*cur) {
            char *tab = strchr(cur, '\t');
            if (!tab) { ok = false; break; }
            *tab = '\0';
            const char *idx_s = cur;
            const char *rel_nm = tab + 1;
            if (!*idx_s || !*rel_nm || rel_nm[0] == '/' || strstr(rel_nm, "..") || strchr(rel_nm, '\\')) { ok = false; break; }
            for (const char *p = idx_s; *p; p++) if (*p < '0' || *p > '9') { ok = false; break; }
            if (!ok) break;
            size_t rnl = strlen(rel_nm);
            if (!(strcmp(rel_nm, "node_modules") == 0 ||
                  (rnl > 13 && strcmp(rel_nm + rnl - 13, "/node_modules") == 0))) { ok = false; break; }
            /* Verify parent directory exists and is strictly confined inside dst_real */
            char dst_nm[4096], src_nm[4096], par_chk[4096], par_real[4096];
            if (snprintf(dst_nm, sizeof(dst_nm), "%s/%s", dst_real, rel_nm) >= (int)sizeof(dst_nm)) { ok = false; break; }
            const char *ls = strrchr(dst_nm, '/');
            if (!ls || (size_t)(ls - dst_nm) >= sizeof(par_chk)) { ok = false; break; }
            memcpy(par_chk, dst_nm, (size_t)(ls - dst_nm));
            par_chk[ls - dst_nm] = '\0';
            if (!realpath(par_chk, par_real) || !br_path_within_real(par_real, dst_real)) { ok = false; break; }
            if (snprintf(src_nm, sizeof(src_nm), "%s/nm/%s", slot_dir, idx_s) >= (int)sizeof(src_nm)) { ok = false; break; }
            struct stat est;
            if (lstat(dst_nm, &est) == 0 || errno != ENOENT) {
                /* Never overwrite a pre-existing directory/file/fixture node_modules! */
                ok = false; break;
            }
            if (!br_copy_tree_fast(src_nm, dst_nm, false, false)) { ok = false; break; }
        }
        cur = nl ? nl + 1 : cur + strlen(cur);
    }
    free(dirs_txt);
    if (!ok) return false;

    char p_links[4096];
    br_path_join(p_links, sizeof(p_links), slot_dir, ".bloodrun-ws-links");
    if (br_file_exists(p_links)) {
        size_t llen = 0;
        char *ltxt = br_read_file_safe_regular(p_links, 16U * 1024U * 1024U, &llen);
        if (!ltxt) return false;
        char *lc = ltxt;
        while (*lc && ok) {
            char *nl = strchr(lc, '\n');
            if (nl) *nl = '\0';
            if (*lc) {
                char *tab = strchr(lc, '\t');
                if (!tab) { ok = false; break; }
                *tab = '\0';
                const char *rel_link = lc;
                const char *target = tab + 1;
                if (!*rel_link || rel_link[0] == '/' || strstr(rel_link, "..") || strchr(rel_link, '\\') ||
                    strstr(rel_link, "node_modules/") == NULL ||
                    !*target || target[0] == '/' || strchr(target, '\\')) { ok = false; break; }
                int depth = 0;
                for (const char *p = rel_link; *p; p++) if (*p == '/') depth++;
                if (!is_safe_rel_symlink(target, depth)) { ok = false; break; }
                char full_lp[4096], par_lp[4096], par_real[4096];
                if (snprintf(full_lp, sizeof(full_lp), "%s/%s", dst_real, rel_link) >= (int)sizeof(full_lp)) { ok = false; break; }
                const char *ls = strrchr(full_lp, '/');
                if (!ls || (size_t)(ls - full_lp) >= sizeof(par_lp)) { ok = false; break; }
                memcpy(par_lp, full_lp, (size_t)(ls - full_lp));
                par_lp[ls - full_lp] = '\0';
                if (!br_mkdir_p(par_lp) || !realpath(par_lp, par_real) || !br_path_within_real(par_real, dst_real)) { ok = false; break; }
                struct stat lst;
                if (lstat(full_lp, &lst) == 0 && S_ISDIR(lst.st_mode)) { ok = false; break; }
                (void)unlink(full_lp);
                if (symlink(target, full_lp) != 0) { ok = false; break; }
            }
            lc = nl ? nl + 1 : lc + strlen(lc);
        }
        free(ltxt);
    }
    return ok;
#endif
}

bool br_ws_non_nm_hash(const char *ws_root, const char *pre_nm_list, bool skip_non_pre_nm, char out_hex[65]) {
    if (out_hex) out_hex[0] = '\0';
#ifdef _WIN32
    (void)ws_root; (void)pre_nm_list; (void)skip_non_pre_nm;
    return false;
#else
    if (!ws_root || !*ws_root || !out_hex) return false;
    char ws_real[4096];
    if (!realpath(ws_root, ws_real)) return false;
    br_sha256_ctx h;
    br_sha256_init(&h);
    br_sha256_update(&h, "ws-non-nm-v2\n", 13);
    size_t seen = 0;
    if (!br_ws_non_nm_hash_rec(ws_real, "", 0, pre_nm_list, skip_non_pre_nm, &seen, &h)) return false;
    uint8_t dig[32];
    br_sha256_final(&h, dig);
    static const char hx[16] = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out_hex[i * 2] = hx[dig[i] >> 4];
        out_hex[i * 2 + 1] = hx[dig[i] & 15];
    }
    out_hex[64] = '\0';
    return true;
#endif
}

bool br_touch_mtime_ns(const char *path, int64_t mtime_ns) {
    if (!path || !*path || mtime_ns <= 0) return false;
#ifdef _WIN32
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT) || (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return false;
    }
    HANDLE h = CreateFileA(path, FILE_WRITE_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    uint64_t ft100 = (uint64_t)(mtime_ns / 100LL) + 116444736000000000ULL;
    FILETIME ft;
    ft.dwLowDateTime = (DWORD)(ft100 & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)(ft100 >> 32);
    BOOL ok = SetFileTime(h, NULL, &ft, &ft);
    CloseHandle(h);
    return ok != 0;
#else
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)(mtime_ns / 1000000000LL);
    ts[0].tv_nsec = (long)(mtime_ns % 1000000000LL);
    ts[1] = ts[0];
    return utimensat(AT_FDCWD, path, ts, AT_SYMLINK_NOFOLLOW) == 0;
#endif
}

bool br_move_dir_fast(const char *src_in, const char *dst_in) {
    if (!src_in || !*src_in || !dst_in || !*dst_in) return false;
    char *src = br_strip_trailing_seps(src_in);
    char *dst = br_strip_trailing_seps(dst_in);
    if (!src || !dst) { free(src); free(dst); return false; }
#ifdef _WIN32
    DWORD sattr = GetFileAttributesA(src);
    if (sattr == INVALID_FILE_ATTRIBUTES || (sattr & FILE_ATTRIBUTE_REPARSE_POINT) || !(sattr & FILE_ATTRIBUTE_DIRECTORY)) {
        free(src); free(dst); return false;
    }
    if (GetFileAttributesA(dst) != INVALID_FILE_ATTRIBUTES) {
        free(src); free(dst); return false;
    }
    if (MoveFileExA(src, dst, 0)) { free(src); free(dst); return true; }
    if (GetLastError() != ERROR_NOT_SAME_DEVICE) { free(src); free(dst); return false; }
    bool ok = br_copy_tree_fast(src, dst, false, false);
    if (ok) { (void)br_rm_rf(src); } else { (void)br_rm_rf(dst); }
    free(src); free(dst);
    return ok;
#else
    struct stat sst, dst_st;
    if (lstat(src, &sst) != 0 || !S_ISDIR(sst.st_mode)) { free(src); free(dst); return false; }
    if (lstat(dst, &dst_st) == 0) { free(src); free(dst); return false; }
    if (rename(src, dst) == 0) { free(src); free(dst); return true; }
    if (errno != EXDEV) { free(src); free(dst); return false; }
    bool ok = br_copy_tree_fast(src, dst, false, false);
    if (ok) { (void)br_rm_rf(src); } else { (void)br_rm_rf(dst); }
    free(src); free(dst);
    return ok;
#endif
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
    if (n == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0) return;
#elif defined(__APPLE__)
    arc4random_buf(out, n);
    return;
#else
#if defined(__linux__) && defined(SYS_getrandom)
    size_t got_gr = 0;
    while (got_gr < n) {
        long r = syscall(SYS_getrandom, out + got_gr, n - got_gr, 0);
        if (r > 0) { got_gr += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    if (got_gr == n) return;
#endif
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t got = 0;
        while (got < n) {
            ssize_t r = read(fd, out + got, n - got);
            if (r < 0) { if (errno == EINTR) continue; break; }
            if (r == 0) break;
            got += (size_t)r;
        }
        close(fd);
        if (got == n) return;
    }
#endif
    /* Fail closed: never generate predictable non-cryptographic tokens */
    fprintf(stderr, "bloodrun: fatal: OS CSPRNG unavailable\n");
    abort();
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
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (fh == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi;
    if (GetFileType(fh) != FILE_TYPE_DISK || !GetFileInformationByHandle(fh, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(fh);
        return false;
    }
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(fh, buf, sizeof(buf), &got, NULL)) { CloseHandle(fh); return false; }
        if (got == 0) break;
        br_sha256_update(&ctx, buf, got);
    }
    CloseHandle(fh);
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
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

/* Streaming, O_NOFOLLOW + O_NONBLOCK + S_ISREG + size-bounded raw SHA-256 (for host hashFiles() OOM/DoS protection).
 * Returns bytes hashed (>= 0) on success, -2 if file exceeds max_bytes, or -1 on open/read/non-regular error. */
int64_t br_sha256_file_raw_bounded(const char *path, uint64_t max_bytes, uint8_t out[32]) {
    if (!path || !*path || !out) return -1;
    uint64_t total = 0;
#ifdef _WIN32
    HANDLE fh = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (fh == INVALID_HANDLE_VALUE) return -1;
    BY_HANDLE_FILE_INFORMATION fi;
    if (GetFileType(fh) != FILE_TYPE_DISK || !GetFileInformationByHandle(fh, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        CloseHandle(fh);
        return -1;
    }
    uint64_t fsz = (((uint64_t)fi.nFileSizeHigh) << 32) | (uint64_t)fi.nFileSizeLow;
    if (fsz > max_bytes) { CloseHandle(fh); return -2; }
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(fh, buf, sizeof(buf), &got, NULL)) { CloseHandle(fh); return -1; }
        if (got == 0) break;
        if (total + (uint64_t)got > max_bytes) { CloseHandle(fh); return -2; }
        total += (uint64_t)got;
        br_sha256_update(&ctx, buf, got);
    }
    CloseHandle(fh);
#else
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return -1; }
    if (st.st_size < 0 || (uint64_t)st.st_size > max_bytes) { close(fd); return -2; }
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (n == 0) break;
        if (total + (uint64_t)n > max_bytes) { close(fd); return -2; }
        total += (uint64_t)n;
        br_sha256_update(&ctx, buf, (size_t)n);
    }
    close(fd);
#endif
    br_sha256_final(&ctx, out);
    return (int64_t)total;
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
    free(v->klens);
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
                    /* Properly combine UTF-16 surrogate pairs into valid 4-byte UTF-8 */
                    if (cp >= 0xD800 && cp <= 0xDBFF) {
                        if (p->pos + 6 <= p->len && p->s[p->pos] == '\\' && p->s[p->pos + 1] == 'u') {
                            unsigned lo = 0;
                            bool lo_ok = true;
                            for (int k = 0; k < 4; k++) {
                                char h = p->s[p->pos + 2 + k];
                                lo <<= 4;
                                if (h >= '0' && h <= '9') lo |= (unsigned)(h - '0');
                                else if (h >= 'a' && h <= 'f') lo |= (unsigned)(h - 'a' + 10);
                                else if (h >= 'A' && h <= 'F') lo |= (unsigned)(h - 'A' + 10);
                                else { lo_ok = false; break; }
                            }
                            if (lo_ok && lo >= 0xDC00 && lo <= 0xDFFF) {
                                p->pos += 6;
                                cp = 0x10000U + (((cp - 0xD800U) << 10) | (lo - 0xDC00U));
                            } else {
                                cp = 0xFFFD;
                            }
                        } else {
                            cp = 0xFFFD;
                        }
                    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                        cp = 0xFFFD;
                    }
                    if (cp < 0x80) br_sb_append_char(&sb, (char)cp);
                    else if (cp < 0x800) {
                        br_sb_append_char(&sb, (char)(0xC0 | (cp >> 6)));
                        br_sb_append_char(&sb, (char)(0x80 | (cp & 0x3F)));
                    } else if (cp < 0x10000) {
                        br_sb_append_char(&sb, (char)(0xE0 | (cp >> 12)));
                        br_sb_append_char(&sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        br_sb_append_char(&sb, (char)(0x80 | (cp & 0x3F)));
                    } else {
                        br_sb_append_char(&sb, (char)(0xF0 | (cp >> 18)));
                        br_sb_append_char(&sb, (char)(0x80 | ((cp >> 12) & 0x3F)));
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
                size_t *nl = (size_t *)realloc(v->klens, nc * sizeof(size_t));
                br_jval **ni = (br_jval **)realloc(v->items, nc * sizeof(br_jval *));
                if (!nk || !nl || !ni) {
                    if (nk) v->keys = nk;
                    if (nl) v->klens = nl;
                    if (ni) v->items = ni;
                    free(k); br_json_free(el); br_json_free(v); return NULL;
                }
                v->keys = nk; v->klens = nl; v->items = ni; v->cap = nc;
            }
            v->keys[v->len] = k;
            v->klens[v->len] = kn;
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
    size_t klen = strlen(key);
    /* Last-key-wins (matches JS JSON.parse) + exact klens comparison (immune to embedded NUL keys!) */
    for (size_t i = obj->len; i > 0; i--) {
        size_t idx = i - 1;
        if (obj->keys && obj->klens && obj->keys[idx] && obj->klens[idx] == klen &&
            memcmp(obj->keys[idx], key, klen) == 0) {
            return obj->items[idx];
        }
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
