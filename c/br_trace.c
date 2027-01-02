#include "br_core.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__

#include <arpa/inet.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__aarch64__)
#include <asm/ptrace.h>
#endif

extern char **environ;

#ifndef PTRACE_EVENT_SECCOMP
#define PTRACE_EVENT_SECCOMP 7
#endif
#ifndef PTRACE_O_TRACESECCOMP
#define PTRACE_O_TRACESECCOMP 0x00000080
#endif
#ifndef PTRACE_O_EXITKILL
#define PTRACE_O_EXITKILL 0x00100000
#endif
#ifndef SECCOMP_RET_TRACE
#define SECCOMP_RET_TRACE 0x7ff00000U
#endif
#ifndef SECCOMP_RET_ALLOW
#define SECCOMP_RET_ALLOW 0x7fff0000U
#endif
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif
#ifndef SYS_move_mount
#define SYS_move_mount 429
#endif
#ifndef SYS_fsopen
#define SYS_fsopen 430
#endif
#ifndef SYS_fsconfig
#define SYS_fsconfig 431
#endif
#ifndef SYS_fsmount
#define SYS_fsmount 432
#endif
#ifndef SYS_fspick
#define SYS_fspick 433
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
#ifndef SYS_mount_setattr
#define SYS_mount_setattr 442
#endif
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef SYS_faccessat2
#define SYS_faccessat2 439
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#ifndef SYS_io_uring_setup
#define SYS_io_uring_setup 425
#endif
#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE 2
#endif
#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT 4
#endif
#ifndef AT_SYMLINK_FOLLOW
#define AT_SYMLINK_FOLLOW 0x400
#endif
#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_EACCESS
#define AT_EACCESS 0x200
#endif

#if defined(__x86_64__)
#define BR_TRACE_ARCH AUDIT_ARCH_X86_64
#define BR_TRACE_SUPPORTED_ARCH 1
#elif defined(__aarch64__)
#define BR_TRACE_ARCH AUDIT_ARCH_AARCH64
#define BR_TRACE_SUPPORTED_ARCH 1
#else
#define BR_TRACE_SUPPORTED_ARCH 0
#endif

/* ============================================================================
 * Linux SECCOMP_RET_TRACE + ptrace Kernel-Provable Exact-Dependency Step Cache
 *
 * Architecture:
 *  - Inside br_exec_run()'s post-fork child (pid == 0), br_trace_middleman_exec()
 *    becomes a single-threaded tracer using an anonymous mmap arena (100%
 *    async-signal-safe: ZERO malloc/stdio/locks after multi-threaded fork!).
 *  - Forks the tracee, which installs a minimal Seccomp-BPF filter trapping
 *    only filesystem, symlink, directory-listing, mutation, and network/escape
 *    syscalls. Hot non-FS syscalls (read, write, mmap, futex, poll, epoll,
 *    connected sendto) run at full native kernel speed with ZERO traps.
 *  - Writes a private 0600 trace report after root tracee exit.
 *  - Parent process validates/hashes artifacts and saves manifest JSON under
 *    <cache_dir>/traced-steps/<key>.json (0600 atomic write under .cas-put.lock).
 *  - On lookup, verifies EVERY F/D/K/L/M/E dependency against live disk before
 *    reporting a cache hit or restoring artifacts.
 *
 * Threat-model note:
 *  - SECCOMP_RET_TRACE inspects pointer arguments (paths, open_how, sockaddr,
 *    msghdr) in tracee memory before the kernel re-reads them, so adversarial
 *    multi-threaded (CLONE_VM) code can race arguments (TOCTOU). br_trace runs
 *    only when !sandbox && !sandbox_strict; untrusted code MUST use --sandbox.
 * ============================================================================ */

#define TR_ARENA_BYTES      (64U * 1024U * 1024U)
#define TR_TID_CAP          8192U
#define TR_DEP_CAP          65536U
#define TR_DEP_HT_CAP       262144U
#define TR_PATHSET_CAP      32768U
#define TR_PATHSET_HT_CAP   131072U
#define TR_DIR_MAX_ENTRIES  16384U
#define TR_EXT_FAST_MIN_SZ  (4ULL * 1024ULL * 1024ULL)
#define TR_MAX_ART_FILES    4096U
#define TR_MAX_ART_DIRS     2048U
#define TR_MAX_ART_BYTES    (64ULL * 1024ULL * 1024ULL)

enum {
    TR_DEP_FILE = 1, /* F: workspace regular file (sha256 + mode) */
    TR_DEP_DIR  = 2, /* D: dir listing via getdents (sorted name+type sha256) */
    TR_DEP_KIND = 3, /* K: path kind + mode (stat dir / access) */
    TR_DEP_LINK = 4, /* L: symlink target */
    TR_DEP_MISS = 5, /* M: negative ENOENT/ENOTDIR probe */
    TR_DEP_EXT  = 6  /* E: external regular file (meta + sha256) */
};

typedef struct {
    pid_t   tid;
    uint8_t state;     /* 0=empty, 1=expect_attach, 2=running, 3=tombstone, 4=expect_bind_exit */
    int8_t  bind_slot; /* -1 or index in tr_ctx.bind_paths[] */
} tr_tid_slot;

typedef struct {
    uint8_t  kind;
    uint8_t  scope;     /* 'W' workspace-relative, 'E' external absolute */
    uint8_t  subkind;   /* for K: 'D', 'F', 'O'; for E: racy (0/1) */
    uint8_t  hashed;    /* 1 if extra already holds sha256 hex, 0 if deferred to post-exit save */
    uint32_t mode;
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    int64_t  mtime_ns;
    int64_t  ctime_ns;
    char    *path;
    char    *extra;     /* sha256 hex for F/D/E (or NULL if deferred), symlink target for L */
} tr_dep_entry;

typedef struct {
    uint32_t ht[TR_PATHSET_HT_CAP]; /* 0=empty, 1..len = index+1 */
    char    *paths[TR_PATHSET_CAP];
    uint8_t  flags[TR_PATHSET_CAP]; /* bit0: written, bit1: created, bit2: wtree, bit3: deleted */
    uint32_t len;
} tr_pathset;

typedef struct {
    uint8_t *base;
    size_t   cap;
    size_t   pos;
} tr_arena;

typedef struct {
    tr_arena     arena;
    tr_tid_slot  tids[TR_TID_CAP];
    uint32_t     dep_ht[TR_DEP_HT_CAP];
    tr_dep_entry deps[TR_DEP_CAP];
    uint32_t     dep_len;
    tr_pathset   ws_writes;     /* workspace-relative paths written/created/renamed */
    tr_pathset   ws_del_pre;    /* workspace-relative pre-existing paths unlinked/moved away */
    tr_pathset   all_created;   /* canonical absolute paths created by this step */
    tr_pathset   all_written;   /* canonical absolute paths written by this step */
    tr_pathset   nosym_dirs;    /* confirmed symlink-free canonical directories (speedup cache) */
    tr_pathset   bound_unix;    /* AF_UNIX paths bound by this step */

    const char  *ws_canon;
    size_t       ws_len;
    const char  *step_canon;
    size_t       step_len;
    char         rtemp_canon[4096];
    size_t       rtemp_len;
    const char  *ev_canon;
    size_t       ev_len;
    char         gocache_canon[4096];
    size_t       gocache_len;
    char         gotelem_canon[4096];
    size_t       gotelem_len;
    char         glint_cache_canon[4096];
    size_t       glint_cache_len;
    char         npm_logs_canon[4096];
    size_t       npm_logs_len;
    char         hsperf_prefix[256];
    size_t       hsperf_len;
    char         bind_paths[64][4096];
    uint8_t      bind_used[64];
    int64_t      start_sec;

    bool         needs_sha;
    bool         needs_event_sha;
    bool         del_preexisting;
    bool         sym_out;
    bool         tid_overflow;
    char         untraced[96];
} tr_ctx;

/* ---- Async-signal-safe minimal string/arena helpers ---- */
static uint32_t tr_fnv1a(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t h = 2166136261U;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619U;
    }
    return h ? h : 1U;
}

static void tr_set_untraced(tr_ctx *c, const char *reason) {
    if (c->untraced[0] != '\0') return;
    size_t i = 0;
    while (reason[i] && i + 1 < sizeof(c->untraced)) {
        c->untraced[i] = reason[i];
        i++;
    }
    c->untraced[i] = '\0';
}

static void *tr_arena_alloc(tr_ctx *c, size_t sz, size_t align) {
    size_t p = (c->arena.pos + (align - 1)) & ~(align - 1);
    if (p + sz > c->arena.cap) {
        tr_set_untraced(c, "ARENA_FULL");
        return NULL;
    }
    void *ptr = c->arena.base + p;
    c->arena.pos = p + sz;
    return ptr;
}

static char *tr_arena_strdup_n(tr_ctx *c, const char *s, size_t n) {
    char *p = (char *)tr_arena_alloc(c, n + 1, 1);
    if (!p) return NULL;
    if (n > 0) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static char *tr_arena_strdup(tr_ctx *c, const char *s) {
    return tr_arena_strdup_n(c, s, strlen(s));
}

static size_t tr_u64_to_dec(uint64_t v, char *buf) {
    char tmp[32];
    size_t n = 0;
    if (v == 0) { buf[0] = '0'; return 1; }
    while (v > 0) { tmp[n++] = (char)('0' + (v % 10)); v /= 10; }
    for (size_t i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
    return n;
}

static size_t tr_i64_to_dec(int64_t v, char *buf) {
    if (v < 0) {
        buf[0] = '-';
        uint64_t uv = (uint64_t)(-(v + 1)) + 1ULL;
        return 1 + tr_u64_to_dec(uv, buf + 1);
    }
    return tr_u64_to_dec((uint64_t)v, buf);
}

static size_t tr_u32_to_oct(uint32_t v, char *buf) {
    char tmp[16];
    size_t n = 0;
    if (v == 0) { buf[0] = '0'; return 1; }
    while (v > 0) { tmp[n++] = (char)('0' + (v & 7U)); v >>= 3; }
    for (size_t i = 0; i < n; i++) buf[i] = tmp[n - 1 - i];
    return n;
}

static bool tr_path_prefix_eq(const char *path, const char *pfx, size_t pfx_len) {
    if (!pfx || pfx_len == 0) return false;
    if (pfx_len == 1 && pfx[0] == '/') return path[0] == '/';
    return strncmp(path, pfx, pfx_len) == 0 && (path[pfx_len] == '\0' || path[pfx_len] == '/');
}

/* ---- TID hash table ---- */
static tr_tid_slot *tr_tid_find(tr_ctx *c, pid_t tid, bool create) {
    uint32_t h = ((uint32_t)tid * 2654435761U) & (TR_TID_CAP - 1);
    tr_tid_slot *first_tomb = NULL;
    for (uint32_t i = 0; i < TR_TID_CAP; i++) {
        tr_tid_slot *s = &c->tids[(h + i) & (TR_TID_CAP - 1)];
        if (s->state == 0) {
            if (!create) return NULL;
            tr_tid_slot *dst = first_tomb ? first_tomb : s;
            dst->tid = tid;
            dst->state = 0;
            dst->bind_slot = -1;
            return dst;
        }
        if (s->state == 3) {
            if (!first_tomb) first_tomb = s;
            continue;
        }
        if (s->tid == tid) return s;
    }
    if (create && first_tomb) {
        first_tomb->tid = tid;
        first_tomb->state = 0;
        first_tomb->bind_slot = -1;
        return first_tomb;
    }
    return NULL;
}

static void tr_tid_remove(tr_ctx *c, pid_t tid) {
    tr_tid_slot *s = tr_tid_find(c, tid, false);
    if (s) {
        if (s->bind_slot >= 0 && s->bind_slot < 64) c->bind_used[s->bind_slot] = 0;
        s->bind_slot = -1;
        s->tid = 0;
        s->state = 3;
    }
}

/* ---- Pathset hash table ---- */
static int tr_ps_find_idx(const tr_pathset *ps, const char *path) {
    size_t plen = strlen(path);
    uint32_t h = tr_fnv1a(path, plen) & (TR_PATHSET_HT_CAP - 1);
    for (uint32_t i = 0; i < TR_PATHSET_HT_CAP; i++) {
        uint32_t slot = ps->ht[(h + i) & (TR_PATHSET_HT_CAP - 1)];
        if (slot == 0) return -1;
        uint32_t idx = slot - 1;
        if (strcmp(ps->paths[idx], path) == 0) return (int)idx;
    }
    return -1;
}

static bool tr_ps_has(const tr_pathset *ps, const char *path, uint8_t req_mask) {
    int idx = tr_ps_find_idx(ps, path);
    if (idx < 0) return false;
    return (ps->flags[idx] & req_mask) == req_mask && !(ps->flags[idx] & 8U);
}

static bool tr_is_created_or_under(const tr_pathset *created, const char *abs_p) {
    if (!created || created->len == 0 || !abs_p || abs_p[0] != '/') return false;
    if (tr_ps_has(created, abs_p, 2U)) return true;
    char tmp[4096];
    size_t n = strlen(abs_p);
    if (n >= sizeof(tmp)) return false;
    memcpy(tmp, abs_p, n + 1);
    while (n > 1) {
        char *sl = strrchr(tmp, '/');
        if (!sl || sl == tmp) break;
        *sl = '\0';
        n = (size_t)(sl - tmp);
        if (tr_ps_has(created, tmp, 2U)) return true;
    }
    return false;
}

static void tr_ps_set(tr_ctx *c, tr_pathset *ps, const char *path, uint8_t add_flags) {
    size_t plen = strlen(path);
    uint32_t h = tr_fnv1a(path, plen) & (TR_PATHSET_HT_CAP - 1);
    for (uint32_t i = 0; i < TR_PATHSET_HT_CAP; i++) {
        uint32_t pos = (h + i) & (TR_PATHSET_HT_CAP - 1);
        uint32_t slot = ps->ht[pos];
        if (slot == 0) {
            if (ps->len >= TR_PATHSET_CAP) {
                tr_set_untraced(c, "WRITE_OVERFLOW");
                return;
            }
            char *dup = tr_arena_strdup_n(c, path, plen);
            if (!dup) return;
            uint32_t idx = ps->len++;
            ps->paths[idx] = dup;
            ps->flags[idx] = add_flags;
            ps->ht[pos] = idx + 1;
            return;
        }
        uint32_t idx = slot - 1;
        if (strcmp(ps->paths[idx], path) == 0) {
            ps->flags[idx] = (uint8_t)((ps->flags[idx] & ~8U) | add_flags);
            return;
        }
    }
    tr_set_untraced(c, "WRITE_HT_FULL");
}

static void tr_ps_mark_deleted(tr_pathset *ps, const char *path) {
    int idx = tr_ps_find_idx(ps, path);
    if (idx >= 0) ps->flags[idx] = (uint8_t)((ps->flags[idx] & ~3U) | 8U);
}

static void tr_ps_invalidate_prefix(tr_pathset *ps, const char *dir) {
    if (!dir || !*dir) return;
    size_t dlen = strlen(dir);
    for (uint32_t i = 0; i < ps->len; i++) {
        if ((ps->flags[i] & 8U) == 0 && tr_path_prefix_eq(ps->paths[i], dir, dlen)) {
            ps->flags[i] = (uint8_t)((ps->flags[i] & ~3U) | 8U);
        }
    }
}

/* ---- Dep table ---- */
static uint32_t tr_dep_hash(uint8_t kind, uint8_t scope, const char *path) {
    uint32_t h = 2166136261U;
    h ^= kind;  h *= 16777619U;
    h ^= scope; h *= 16777619U;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        h ^= *p;
        h *= 16777619U;
    }
    return h ? h : 1U;
}

static tr_dep_entry *tr_dep_find(tr_ctx *c, uint8_t kind, uint8_t scope, const char *path) {
    uint32_t h = tr_dep_hash(kind, scope, path) & (TR_DEP_HT_CAP - 1);
    for (uint32_t i = 0; i < TR_DEP_HT_CAP; i++) {
        uint32_t slot = c->dep_ht[(h + i) & (TR_DEP_HT_CAP - 1)];
        if (slot == 0) return NULL;
        tr_dep_entry *e = &c->deps[slot - 1];
        if (e->kind == kind && e->scope == scope && strcmp(e->path, path) == 0) return e;
    }
    return NULL;
}

static bool tr_dep_exists(const tr_ctx *c, uint8_t kind, uint8_t scope, const char *path) {
    uint32_t h = tr_dep_hash(kind, scope, path) & (TR_DEP_HT_CAP - 1);
    for (uint32_t i = 0; i < TR_DEP_HT_CAP; i++) {
        uint32_t slot = c->dep_ht[(h + i) & (TR_DEP_HT_CAP - 1)];
        if (slot == 0) return false;
        const tr_dep_entry *e = &c->deps[slot - 1];
        if (e->kind == kind && e->scope == scope && strcmp(e->path, path) == 0) return true;
    }
    return false;
}

static tr_dep_entry *tr_dep_insert(tr_ctx *c, uint8_t kind, uint8_t scope, const char *path) {
    uint32_t h = tr_dep_hash(kind, scope, path) & (TR_DEP_HT_CAP - 1);
    for (uint32_t i = 0; i < TR_DEP_HT_CAP; i++) {
        uint32_t pos = (h + i) & (TR_DEP_HT_CAP - 1);
        uint32_t slot = c->dep_ht[pos];
        if (slot == 0) {
            if (c->dep_len >= TR_DEP_CAP) {
                tr_set_untraced(c, "DEP_OVERFLOW");
                return NULL;
            }
            char *dup = tr_arena_strdup(c, path);
            if (!dup) return NULL;
            uint32_t idx = c->dep_len++;
            tr_dep_entry *e = &c->deps[idx];
            memset(e, 0, sizeof(*e));
            e->kind = kind;
            e->scope = scope;
            e->path = dup;
            c->dep_ht[pos] = idx + 1;
            return e;
        }
        tr_dep_entry *e = &c->deps[slot - 1];
        if (e->kind == kind && e->scope == scope && strcmp(e->path, path) == 0) return NULL; /* already recorded */
    }
    tr_set_untraced(c, "DEP_HT_FULL");
    return NULL;
}

/* ---- Shared directory-listing hasher (100% async-signal-safe, used by BOTH tracer AND lookup!) ---- */
struct tr_linux_dirent64 {
    uint64_t       d_ino;
    int64_t        d_off;
    unsigned short d_reclen;
    unsigned char  d_type;
    char           d_name[];
};

typedef struct {
    char   *name;
    char    kind; /* 'D', 'F', 'L', 'O' */
} tr_dirent_item;

static void tr_heapsort_dirents(tr_dirent_item *arr, size_t n) {
    if (n < 2) return;
    for (size_t i = n / 2; i > 0; i--) {
        size_t root = i - 1;
        for (;;) {
            size_t child = root * 2 + 1;
            if (child >= n) break;
            if (child + 1 < n && strcmp(arr[child].name, arr[child + 1].name) < 0) child++;
            if (strcmp(arr[root].name, arr[child].name) < 0) {
                tr_dirent_item tmp = arr[root]; arr[root] = arr[child]; arr[child] = tmp;
                root = child;
            } else break;
        }
    }
    for (size_t end = n - 1; end > 0; end--) {
        tr_dirent_item tmp = arr[0]; arr[0] = arr[end]; arr[end] = tmp;
        size_t root = 0;
        for (;;) {
            size_t child = root * 2 + 1;
            if (child >= end) break;
            if (child + 1 < end && strcmp(arr[child].name, arr[child + 1].name) < 0) child++;
            if (strcmp(arr[root].name, arr[child].name) < 0) {
                tr_dirent_item t2 = arr[root]; arr[root] = arr[child]; arr[child] = t2;
                root = child;
            } else break;
        }
    }
}

static bool br_hash_dir_listing_ex(const char *dir_path, const tr_pathset *exclude_created, bool ignore_pycache, char out_hex[65]) {
    int fd = open(dir_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;

    /* Scratch mmap for names & items (async-signal-safe, freed before return) */
    size_t map_sz = 2U * 1024U * 1024U;
    uint8_t *buf = (uint8_t *)mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) { close(fd); return false; }

    tr_dirent_item *items = (tr_dirent_item *)buf;
    size_t items_off = TR_DIR_MAX_ENTRIES * sizeof(tr_dirent_item);
    char *str_cur = (char *)(buf + items_off);
    char *str_end = (char *)(buf + map_sz);
    size_t count = 0;
    bool ok = true;

    size_t dlen = strlen(dir_path);
    char full_tmp[4096];
    char getd_buf[16384];
    for (;;) {
        long nread = syscall(SYS_getdents64, fd, getd_buf, (long)sizeof(getd_buf));
        if (nread < 0) { ok = false; break; }
        if (nread == 0) break;
        long bpos = 0;
        while (bpos < nread) {
            struct tr_linux_dirent64 *d = (struct tr_linux_dirent64 *)(getd_buf + bpos);
            bpos += d->d_reclen;
            const char *nm = d->d_name;
            if (nm[0] == '.' && (nm[1] == '\0' || (nm[1] == '.' && nm[2] == '\0'))) continue;
            if (ignore_pycache && strcmp(nm, "__pycache__") == 0) continue;
            size_t nmlen = strlen(nm);
            if (exclude_created && exclude_created->len > 0 && dlen + 1 + nmlen + 1 < sizeof(full_tmp)) {
                memcpy(full_tmp, dir_path, dlen);
                if (dlen > 1) { full_tmp[dlen] = '/'; memcpy(full_tmp + dlen + 1, nm, nmlen + 1); }
                else { memcpy(full_tmp + 1, nm, nmlen + 1); }
                if (tr_ps_has(exclude_created, full_tmp, 2U)) continue;
            }
            if (count >= TR_DIR_MAX_ENTRIES || str_cur + nmlen + 1 > str_end) { ok = false; break; }
            char kch = 'O';
            if (d->d_type == DT_DIR) kch = 'D';
            else if (d->d_type == DT_REG) kch = 'F';
            else if (d->d_type == DT_LNK) kch = 'L';
            else if (d->d_type == DT_UNKNOWN) {
                struct stat st;
                if (fstatat(fd, nm, &st, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (S_ISDIR(st.st_mode)) kch = 'D';
                    else if (S_ISREG(st.st_mode)) kch = 'F';
                    else if (S_ISLNK(st.st_mode)) kch = 'L';
                }
            }
            memcpy(str_cur, nm, nmlen + 1);
            items[count].name = str_cur;
            items[count].kind = kch;
            str_cur += nmlen + 1;
            count++;
        }
        if (!ok) break;
    }
    close(fd);
    if (ok) {
        tr_heapsort_dirents(items, count);
        br_sha256_ctx sha;
        br_sha256_init(&sha);
        for (size_t i = 0; i < count; i++) {
            char hdr[2] = { items[i].kind, ':' };
            br_sha256_update(&sha, hdr, 2);
            br_sha256_update(&sha, items[i].name, strlen(items[i].name) + 1);
        }
        uint8_t digest[32];
        br_sha256_final(&sha, digest);
        br_hex_encode(digest, 32, out_hex);
    }
    munmap(buf, map_sz);
    return ok;
}

/* ---- SHA-256 of file + optional GITHUB_SHA scan (async-signal-safe) ---- */
static bool tr_hash_file_and_scan(const char *path, bool scan_github_sha, char out_hex[65], bool *out_has_sha) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }

    br_sha256_ctx sha;
    br_sha256_init(&sha);
    uint8_t buf[32768];
    uint8_t tail[16];
    size_t tail_len = 0;
    bool found_sha = false;
    static const char needle_sha[10] = "GITHUB_SHA";
    static const char needle_ref[10] = "GITHUB_REF";

    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (n == 0) break;
        br_sha256_update(&sha, buf, (size_t)n);
        if (scan_github_sha && !found_sha) {
            /* Check boundary crossing with tail */
            if (tail_len > 0) {
                uint8_t bridge[32];
                size_t take = (size_t)n < 10 ? (size_t)n : 10;
                memcpy(bridge, tail, tail_len);
                memcpy(bridge + tail_len, buf, take);
                size_t bl = tail_len + take;
                for (size_t i = 0; i + 10 <= bl; i++) {
                    if (bridge[i] == 'G' && (memcmp(bridge + i, needle_sha, 10) == 0 || memcmp(bridge + i, needle_ref, 10) == 0)) {
                        found_sha = true;
                        break;
                    }
                }
            }
            if (!found_sha && (size_t)n >= 10) {
                for (size_t i = 0; i + 10 <= (size_t)n; i++) {
                    if (buf[i] == 'G' && (memcmp(buf + i, needle_sha, 10) == 0 || memcmp(buf + i, needle_ref, 10) == 0)) {
                        found_sha = true;
                        break;
                    }
                }
            }
            if ((size_t)n >= 9) {
                memcpy(tail, buf + ((size_t)n - 9), 9);
                tail_len = 9;
            } else {
                size_t keep = (tail_len + (size_t)n > 9) ? (9 - (size_t)n) : tail_len;
                if (keep > 0) memmove(tail, tail + (tail_len - keep), keep);
                memcpy(tail + keep, buf, (size_t)n);
                tail_len = keep + (size_t)n;
            }
        }
    }
    close(fd);
    uint8_t digest[32];
    br_sha256_final(&sha, digest);
    br_hex_encode(digest, 32, out_hex);
    if (out_has_sha && found_sha) *out_has_sha = true;
    return true;
}

static bool tr_is_proc_safe_stat(const char *p) {
    if (strcmp(p, "/proc/cpuinfo") == 0 || strcmp(p, "/proc/meminfo") == 0 ||
        strcmp(p, "/proc/stat") == 0 || strcmp(p, "/proc/loadavg") == 0 ||
        strcmp(p, "/proc/uptime") == 0 || strcmp(p, "/proc/version") == 0 ||
        strcmp(p, "/proc/version_signature") == 0 ||
        strcmp(p, "/proc/filesystems") == 0 || strcmp(p, "/proc/partitions") == 0 ||
        strcmp(p, "/proc/sys/vm/overcommit_memory") == 0 ||
        tr_path_prefix_eq(p, "/proc/sys/kernel", 16)) {
        return true;
    }
    if (strcmp(p, "/proc/self/stat") == 0 || strcmp(p, "/proc/self/status") == 0 ||
        strcmp(p, "/proc/self/statm") == 0 || strcmp(p, "/proc/self/maps") == 0 ||
        strcmp(p, "/proc/self/cgroup") == 0 || strcmp(p, "/proc/self/mountinfo") == 0 ||
        strcmp(p, "/proc/self/mounts") == 0 || strcmp(p, "/proc/self/auxv") == 0 ||
        strcmp(p, "/proc/self/limits") == 0 || strcmp(p, "/proc/self/oom_score_adj") == 0 ||
        strcmp(p, "/proc/self/schedstat") == 0 || strcmp(p, "/proc/self/comm") == 0 ||
        strcmp(p, "/proc/thread-self/stat") == 0 || strcmp(p, "/proc/thread-self/status") == 0 ||
        strcmp(p, "/proc/thread-self/statm") == 0 || strcmp(p, "/proc/thread-self/maps") == 0 ||
        strcmp(p, "/proc/thread-self/cgroup") == 0 || strcmp(p, "/proc/thread-self/mountinfo") == 0 ||
        strcmp(p, "/proc/thread-self/mounts") == 0) {
        return true;
    }
    /* Also allow numeric /proc/<pid>/<safe-stat> and /proc/<pid>/task/<tid>/<safe-stat>
     * (e.g. Node 26/V8/vitest/JVM/Python reading cgroup, thread status, or mount table);
     * never includes sensitive entries (environ/cmdline/mem/maps/smaps/fdinfo/root/cwd/map_files). */
    if (strncmp(p, "/proc/", 6) == 0 && p[6] >= '0' && p[6] <= '9') {
        const char *q = p + 6;
        while (*q >= '0' && *q <= '9') q++;
        if (*q == '/') {
            const char *leaf = q + 1;
            if (strcmp(leaf, "cgroup") == 0 || strcmp(leaf, "stat") == 0 ||
                strcmp(leaf, "status") == 0 || strcmp(leaf, "statm") == 0 ||
                strcmp(leaf, "limits") == 0 || strcmp(leaf, "oom_score_adj") == 0 ||
                strcmp(leaf, "schedstat") == 0 || strcmp(leaf, "comm") == 0 ||
                strcmp(leaf, "mounts") == 0 || strcmp(leaf, "mountinfo") == 0) {
                return true;
            }
            if (strncmp(leaf, "task/", 5) == 0 && leaf[5] >= '0' && leaf[5] <= '9') {
                const char *tq = leaf + 5;
                while (*tq >= '0' && *tq <= '9') tq++;
                if (*tq == '/') {
                    const char *tl = tq + 1;
                    if (strcmp(tl, "cgroup") == 0 || strcmp(tl, "stat") == 0 ||
                        strcmp(tl, "status") == 0 || strcmp(tl, "statm") == 0 ||
                        strcmp(tl, "limits") == 0 || strcmp(tl, "oom_score_adj") == 0 ||
                        strcmp(tl, "schedstat") == 0 || strcmp(tl, "comm") == 0) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static bool tr_is_proc_sensitive(const char *p) {
    if (!tr_path_prefix_eq(p, "/proc", 5)) return false;
    if (tr_is_proc_safe_stat(p)) return false;
    const char *s = p + 5;
    if (*s != '/') return false;
    s++;
    const char *sl = strchr(s, '/');
    if (!sl) return false;
    const char *leaf = sl + 1;
    if (strcmp(leaf, "environ") == 0 || strcmp(leaf, "cmdline") == 0 ||
        strcmp(leaf, "mem") == 0 || strcmp(leaf, "maps") == 0 ||
        strcmp(leaf, "smaps") == 0 || strcmp(leaf, "mounts") == 0 ||
        strcmp(leaf, "mountinfo") == 0 || tr_path_prefix_eq(leaf, "fdinfo", 6) ||
        tr_path_prefix_eq(leaf, "root", 4) || tr_path_prefix_eq(leaf, "cwd", 3) ||
        tr_path_prefix_eq(leaf, "map_files", 9)) {
        return true;
    }
    /* Also catch /proc/<pid>/task/<tid>/{environ,cmdline,mem,...} */
    if (strncmp(leaf, "task/", 5) == 0) {
        const char *sl2 = strchr(leaf + 5, '/');
        if (sl2) {
            const char *tl = sl2 + 1;
            if (strcmp(tl, "environ") == 0 || strcmp(tl, "cmdline") == 0 ||
                strcmp(tl, "mem") == 0 || strcmp(tl, "maps") == 0 ||
                strcmp(tl, "smaps") == 0 || strcmp(tl, "mounts") == 0 ||
                strcmp(tl, "mountinfo") == 0 || tr_path_prefix_eq(tl, "fdinfo", 6)) {
                return true;
            }
        }
    }
    return false;
}

static bool tr_is_step_cmd_file(const tr_ctx *c, const char *p) {
    if (c->step_len == 0 || strncmp(p, c->step_canon, c->step_len) != 0) return false;
    if (p[c->step_len] != '/') return false;
    const char *f = p + c->step_len + 1;
    return strcmp(f, "github_env") == 0 || strcmp(f, "github_path") == 0 || strcmp(f, "github_output") == 0 ||
           strcmp(f, "github_state") == 0 || strcmp(f, "github_summary") == 0 ||
           strcmp(f, "env") == 0 || strcmp(f, "path") == 0 || strcmp(f, "output") == 0 ||
           strcmp(f, "state") == 0 || strcmp(f, "summary") == 0 ||
           strncmp(f, "run.", 4) == 0;
}

static bool tr_is_own_proc_cmdline(const tr_ctx *c, const char *p) {
    if (!c || !p) return false;
    if (strcmp(p, "/proc/self/cmdline") == 0 || strcmp(p, "/proc/thread-self/cmdline") == 0 ||
        strcmp(p, "/proc/self/fd") == 0 || strcmp(p, "/proc/thread-self/fd") == 0) return true;
    if (strncmp(p, "/proc/", 6) == 0 && p[6] >= '1' && p[6] <= '9') {
        const char *q = p + 6;
        uint64_t val = 0;
        while (*q >= '0' && *q <= '9') {
            if (val > 4194304ULL) return false;
            val = val * 10ULL + (uint64_t)(*q - '0');
            q++;
        }
        /* Match only exact /cmdline or /fd directory (never /fd/<N>, which resolves to its real target). */
        if ((strcmp(q, "/cmdline") == 0 || strcmp(q, "/fd") == 0) && val > 0) {
            pid_t pid = (pid_t)val;
            uint32_t h = ((uint32_t)pid * 2654435761U) & (TR_TID_CAP - 1);
            for (uint32_t i = 0; i < TR_TID_CAP; i++) {
                const tr_tid_slot *s = &c->tids[(h + i) & (TR_TID_CAP - 1)];
                if (s->state == 0) return false;
                if (s->state != 3 && s->tid == pid) return true;
            }
        }
    }
    return false;
}

/* ---- Classify paths: ignored virtual/ephemeral/tool-cache vs workspace vs external ---- */
static bool tr_is_ignored_path(const tr_ctx *c, const char *p, uint8_t dep_kind) {
    if (!p || p[0] != '/') return true;
    if (tr_is_step_cmd_file(c, p)) return true;
    if (c->ev_len > 0 && strcmp(p, c->ev_canon) == 0) return true;
    /* Virtual kernel & device filesystems (never ignore /dev/shm or /proc magic links/environ!) */
    if (tr_is_proc_safe_stat(p) || tr_is_own_proc_cmdline(c, p)) return true;
    if (tr_path_prefix_eq(p, "/sys", 4)) return true;
    if (tr_path_prefix_eq(p, "/dev", 4) && !tr_path_prefix_eq(p, "/dev/shm", 8)) return true;
    /* Standard immutable OS runtime & resolver configs */
    if (strcmp(p, "/etc/localtime") == 0 || tr_path_prefix_eq(p, "/usr/share/zoneinfo", 19)) return true;
    if (strcmp(p, "/etc/ld.so.cache") == 0 || strcmp(p, "/etc/ld.so.preload") == 0) return true;
    if (strcmp(p, "/etc/nsswitch.conf") == 0 || strcmp(p, "/etc/hosts") == 0 ||
        strcmp(p, "/etc/resolv.conf") == 0 || strcmp(p, "/etc/passwd") == 0 ||
        strcmp(p, "/etc/group") == 0 || strcmp(p, "/etc/gai.conf") == 0 ||
        strcmp(p, "/etc/host.conf") == 0 || strcmp(p, "/etc/services") == 0 ||
        strcmp(p, "/etc/protocols") == 0) return true;
    if (tr_path_prefix_eq(p, "/etc/ssl", 8) || tr_path_prefix_eq(p, "/etc/ca-certificates", 20) ||
        tr_path_prefix_eq(p, "/usr/share/ca-certificates", 26)) return true;
    if (tr_path_prefix_eq(p, "/run/systemd/resolve", 20)) return true;
    /* JVM HotSpot perf data (own user only), Node V8 compile cache, & Go / golangci-lint / npm log internal caches */
    if (dep_kind != TR_DEP_LINK) {
        if (c->hsperf_len > 0 && tr_path_prefix_eq(p, c->hsperf_prefix, c->hsperf_len)) return true;
        if (tr_path_prefix_eq(p, "/tmp/node-compile-cache", 23)) return true;
        if (c->gocache_len > 0 && tr_path_prefix_eq(p, c->gocache_canon, c->gocache_len)) return true;
        if (c->gotelem_len > 0 && tr_path_prefix_eq(p, c->gotelem_canon, c->gotelem_len)) return true;
        if (c->glint_cache_len > 0 && tr_path_prefix_eq(p, c->glint_cache_canon, c->glint_cache_len)) return true;
        if (c->npm_logs_len > 0 && tr_path_prefix_eq(p, c->npm_logs_canon, c->npm_logs_len)) return true;
    }
    /* Volatile /tmp, /var/tmp, RUNNER_TEMP, and bloodrun's isolated-workspace slot container (/tmp/br-u<uid>)
     * directory listings/stats (specific file probes like /tmp/br-u1000/package.json are NOT ignored!). */
    if (dep_kind == TR_DEP_DIR || dep_kind == TR_DEP_KIND) {
        if (strcmp(p, "/tmp") == 0 || strcmp(p, "/var/tmp") == 0) return true;
        if (c->rtemp_len > 0 && (strcmp(p, c->rtemp_canon) == 0 ||
            (strncmp(p, c->rtemp_canon, c->rtemp_len) == 0 && strcmp(p + c->rtemp_len, "/py-fallback") == 0))) return true;
        size_t plen = strlen(p);
        if (c->ws_len > plen + 1 && strncmp(c->ws_canon, p, plen) == 0 && c->ws_canon[plen] == '/' &&
            strchr(c->ws_canon + plen + 1, '/') == NULL) {
            const char *base = strrchr(p, '/');
            if (base && strncmp(base, "/br-u", 5) == 0 && base[5] >= '0' && base[5] <= '9') {
                const char *dg = base + 5;
                while (*dg >= '0' && *dg <= '9') dg++;
                if (*dg == '\0') return true;
            }
        }
    }
    /* Bloodrun's own per-job py-fallback/python symlink resolves to the host python3 binary, which is tracked as E:. */
    if (dep_kind == TR_DEP_LINK && c->rtemp_len > 0 && strncmp(p, c->rtemp_canon, c->rtemp_len) == 0 &&
        strcmp(p + c->rtemp_len, "/py-fallback/python") == 0) {
        return true;
    }
    /* Negative probes (M:) inside RUNNER_TEMP are ephemeral random temp names */
    if (dep_kind == TR_DEP_MISS && c->rtemp_len > 0 && tr_path_prefix_eq(p, c->rtemp_canon, c->rtemp_len)) {
        return true;
    }
    /* Volatile external Python stdlib/toolchain bytecode cache (__pycache__ and __pycache__/<name>.pyc) outside workspace:
     * Python always reads and tracks the corresponding .py source file as E: (content-hashed for site-packages). */
    if (dep_kind != TR_DEP_LINK && strstr(p, "/lib/python") != NULL) {
        const char *pc = strstr(p, "/__pycache__");
        if (pc != NULL) {
            bool in_ws = (c->ws_len > 0 && (strcmp(p, c->ws_canon) == 0 ||
                          (strncmp(p, c->ws_canon, c->ws_len) == 0 && p[c->ws_len] == '/')));
            if (!in_ws) {
                const char *after = pc + 12;
                if (*after == '\0') {
                    if (dep_kind == TR_DEP_DIR || dep_kind == TR_DEP_KIND || dep_kind == TR_DEP_MISS) return true;
                } else if (*after == '/') {
                    size_t al = strlen(after);
                    if ((al >= 4 && strcmp(after + al - 4, ".pyc") == 0) || strstr(after, ".pyc.") != NULL) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

static bool tr_is_in_ws(const tr_ctx *c, const char *abs_p, const char **out_rel) {
    if (c->ws_len == 0) return false;
    if (strcmp(abs_p, c->ws_canon) == 0) {
        if (out_rel) *out_rel = ".";
        return true;
    }
    if (strncmp(abs_p, c->ws_canon, c->ws_len) == 0 && abs_p[c->ws_len] == '/') {
        if (out_rel) *out_rel = abs_p + c->ws_len + 1;
        return true;
    }
    return false;
}

static bool tr_rel_in_node_modules(const char *rel) {
    if (!rel) return false;
    if (strncmp(rel, "node_modules/", 13) == 0 || strcmp(rel, "node_modules") == 0) return true;
    return strstr(rel, "/node_modules/") != NULL;
}

/* ---- Record dependency helpers ---- */
static void tr_record_miss(tr_ctx *c, const char *abs_p) {
    if (c->untraced[0]) return;
    if (tr_is_ignored_path(c, abs_p, TR_DEP_MISS)) return;
    if (tr_ps_has(&c->all_written, abs_p, 1U) || tr_is_created_or_under(&c->all_created, abs_p)) return;
    const char *rel = NULL;
    if (tr_is_in_ws(c, abs_p, &rel)) {
        (void)tr_dep_insert(c, TR_DEP_MISS, 'W', rel);
    } else {
        (void)tr_dep_insert(c, TR_DEP_MISS, 'E', abs_p);
    }
}

static void tr_record_link(tr_ctx *c, const char *abs_p, const char *target) {
    if (c->untraced[0]) return;
    if (tr_is_ignored_path(c, abs_p, TR_DEP_LINK)) return;
    if (tr_ps_has(&c->all_written, abs_p, 1U) || tr_is_created_or_under(&c->all_created, abs_p)) return;
    const char *rel = NULL;
    uint8_t scope = 'E';
    const char *key = abs_p;
    if (tr_is_in_ws(c, abs_p, &rel)) { scope = 'W'; key = rel; }
    tr_dep_entry *e = tr_dep_insert(c, TR_DEP_LINK, scope, key);
    if (e) e->extra = tr_arena_strdup(c, target);
}

static void tr_record_kind(tr_ctx *c, const char *abs_p, const struct stat *st) {
    if (c->untraced[0]) return;
    if (c->ev_len > 0 && strcmp(abs_p, c->ev_canon) == 0) { c->needs_event_sha = true; return; }
    if (tr_is_ignored_path(c, abs_p, TR_DEP_KIND)) return;
    if (tr_ps_has(&c->all_written, abs_p, 1U) || tr_is_created_or_under(&c->all_created, abs_p)) return;
    const char *rel = NULL;
    uint8_t scope = 'E';
    const char *key = abs_p;
    if (tr_is_in_ws(c, abs_p, &rel)) { scope = 'W'; key = rel; }
    tr_dep_entry *e = tr_dep_insert(c, TR_DEP_KIND, scope, key);
    if (e) {
        e->subkind = S_ISDIR(st->st_mode) ? 'D' : (S_ISREG(st->st_mode) ? 'F' : 'O');
        e->mode = (uint32_t)(st->st_mode & 0777U);
    }
}

static void tr_ensure_hashed_before_mutate(tr_ctx *c, const char *abs_p) {
    if (c->untraced[0]) return;
    const char *rel = NULL;
    if (tr_is_in_ws(c, abs_p, &rel)) {
        tr_dep_entry *e = tr_dep_find(c, TR_DEP_FILE, 'W', rel);
        if (e && !e->hashed) {
            char hex[65];
            bool has_sha = false;
            if (tr_hash_file_and_scan(abs_p, !tr_rel_in_node_modules(rel), hex, &has_sha)) {
                if (has_sha) c->needs_sha = true;
                e->extra = tr_arena_strdup_n(c, hex, 64);
                e->hashed = 1;
            }
        }
    } else {
        tr_dep_entry *e = tr_dep_find(c, TR_DEP_EXT, 'E', abs_p);
        if (e && !e->hashed) {
            char hex[65];
            if (tr_hash_file_and_scan(abs_p, false, hex, NULL)) {
                e->extra = tr_arena_strdup_n(c, hex, 64);
                e->hashed = 1;
            }
        }
    }
}

static void tr_record_file(tr_ctx *c, const char *abs_p, const struct stat *st) {
    if (c->untraced[0]) return;
    if (c->ev_len > 0 && strcmp(abs_p, c->ev_canon) == 0) { c->needs_event_sha = true; return; }
    if (tr_is_ignored_path(c, abs_p, TR_DEP_FILE)) return;
    if (tr_ps_has(&c->all_written, abs_p, 1U) || tr_is_created_or_under(&c->all_created, abs_p)) return;
    /* Reading a pre-existing file inside RUNNER_TEMP that this step did not create -> fail closed.
     * Opening the RUNNER_TEMP directory itself or bloodrun's own static py-fallback shim dir is not a file read. */
    if (c->rtemp_len > 0 && tr_path_prefix_eq(abs_p, c->rtemp_canon, c->rtemp_len)) {
        if (S_ISDIR(st->st_mode) &&
            (strcmp(abs_p, c->rtemp_canon) == 0 || strcmp(abs_p + c->rtemp_len, "/py-fallback") == 0)) {
            return;
        }
        tr_set_untraced(c, "RUNNER_TEMP_READ");
        return;
    }
    if (!S_ISREG(st->st_mode)) {
        tr_record_kind(c, abs_p, st);
        return;
    }
    /* Lazy post-exit hashing: record metadata in O(1) without blocking tracee on SHA-256!
     * Any file later mutated/unlinked by this step is hashed immediately before mutation via tr_ensure_hashed_before_mutate(). */
    const char *rel = NULL;
    if (tr_is_in_ws(c, abs_p, &rel)) {
        tr_dep_entry *e = tr_dep_insert(c, TR_DEP_FILE, 'W', rel);
        if (e) {
            e->mode = (uint32_t)(st->st_mode & 0777U);
            e->hashed = 0;
            e->extra = NULL;
        }
    } else {
        /* If an external regular file is unreadable by our UID (e.g. /etc/shadow- probed with EACCES),
         * the tracee could not read its bytes; record K: (kind+mode) so permission changes still invalidate. */
        if (access(abs_p, R_OK) != 0) {
            tr_record_kind(c, abs_p, st);
            return;
        }
        tr_dep_entry *e = tr_dep_insert(c, TR_DEP_EXT, 'E', abs_p);
        if (e) {
            e->dev = (uint64_t)st->st_dev;
            e->ino = (uint64_t)st->st_ino;
            e->size = (uint64_t)st->st_size;
            e->mtime_ns = (int64_t)st->st_mtim.tv_sec * 1000000000LL + (int64_t)st->st_mtim.tv_nsec;
            e->ctime_ns = (int64_t)st->st_ctim.tv_sec * 1000000000LL + (int64_t)st->st_ctim.tv_nsec;
            e->subkind = (st->st_ctim.tv_sec + 2 >= c->start_sec) ? 1 : 0; /* racy if ctime near run start */
            e->hashed = 0;
            e->extra = NULL;
        }
    }
}

static void tr_record_dir_listing(tr_ctx *c, const char *abs_p) {
    if (c->untraced[0]) return;
    if (tr_is_ignored_path(c, abs_p, TR_DEP_DIR)) return;
    /* If this directory itself (or an ancestor) was newly created by this step, its listing is not a pre-step input */
    if (tr_is_created_or_under(&c->all_created, abs_p)) return;
    if (c->rtemp_len > 0 && tr_path_prefix_eq(abs_p, c->rtemp_canon, c->rtemp_len)) {
        tr_set_untraced(c, "RUNNER_TEMP_DIR");
        return;
    }
    const char *rel = NULL;
    uint8_t scope = 'E';
    const char *key = abs_p;
    if (tr_is_in_ws(c, abs_p, &rel)) { scope = 'W'; key = rel; }
    if (tr_dep_exists(c, TR_DEP_DIR, scope, key)) return;
    char hex[65];
    if (!br_hash_dir_listing_ex(abs_p, &c->all_created, scope == 'E' && strstr(abs_p, "/lib/python") != NULL, hex)) {
        tr_set_untraced(c, "DIR_HASH_FAIL");
        return;
    }
    tr_dep_entry *e = tr_dep_insert(c, TR_DEP_DIR, scope, key);
    if (e) e->extra = tr_arena_strdup_n(c, hex, 64);
}

static void tr_mark_written(tr_ctx *c, const char *abs_p, bool is_created, bool is_wtree) {
    /* If this path was read earlier in this step and not yet hashed, hash pre-mutation bytes NOW! */
    if (!is_created) tr_ensure_hashed_before_mutate(c, abs_p);
    uint8_t fl = (uint8_t)(1U | (is_created ? 2U : 0U) | (is_wtree ? 4U : 0U));
    tr_ps_set(c, &c->all_written, abs_p, fl);
    if (is_created) tr_ps_set(c, &c->all_created, abs_p, 2U);
    const char *rel = NULL;
    if (tr_is_in_ws(c, abs_p, &rel) && strcmp(rel, ".") != 0) {
        tr_ps_set(c, &c->ws_writes, rel, fl);
    }
}

/* ---- Read tracee memory (process_vm_readv fast path + PTRACE_PEEKDATA fallback) ---- */
static bool tr_read_mem(pid_t tid, uint64_t addr, void *dst, size_t len) {
    if (addr == 0 || len == 0) return false;
    struct iovec local = { dst, len };
    struct iovec remote = { (void *)(uintptr_t)addr, len };
    ssize_t r = process_vm_readv(tid, &local, 1, &remote, 1, 0);
    if (r == (ssize_t)len) return true;
    /* Fallback to PTRACE_PEEKDATA */
    uint8_t *out = (uint8_t *)dst;
    size_t copied = 0;
    while (copied < len) {
        uint64_t cur = addr + copied;
        uint64_t aligned = cur & ~(uint64_t)(sizeof(long) - 1);
        size_t off = (size_t)(cur - aligned);
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
        if (word == -1 && errno != 0) return false;
        size_t avail = sizeof(long) - off;
        size_t take = (len - copied < avail) ? (len - copied) : avail;
        memcpy(out + copied, ((const uint8_t *)&word) + off, take);
        copied += take;
    }
    return true;
}

static bool tr_read_cstr(pid_t tid, uint64_t addr, char *dst, size_t cap) {
    if (addr == 0 || cap < 2) return false;
    size_t total = 0;
    while (total < cap - 1) {
        uint64_t cur = addr + total;
        size_t page_rem = 4096U - (size_t)(cur & 4095U);
        size_t chunk = cap - 1 - total;
        if (chunk > page_rem) chunk = page_rem;
        struct iovec local = { dst + total, chunk };
        struct iovec remote = { (void *)(uintptr_t)cur, chunk };
        ssize_t r = process_vm_readv(tid, &local, 1, &remote, 1, 0);
        if (r > 0) {
            void *nul = memchr(dst + total, '\0', (size_t)r);
            if (nul) return true;
            total += (size_t)r;
            continue;
        }
        /* Fallback word-by-word PTRACE_PEEKDATA */
        while (total < cap - 1) {
            uint64_t a = addr + total;
            uint64_t aligned = a & ~(uint64_t)(sizeof(long) - 1);
            size_t off = (size_t)(a - aligned);
            errno = 0;
            long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(uintptr_t)aligned, NULL);
            if (word == -1 && errno != 0) return false;
            const uint8_t *wb = (const uint8_t *)&word;
            for (size_t k = off; k < sizeof(long) && total < cap - 1; k++) {
                dst[total] = (char)wb[k];
                if (wb[k] == '\0') return true;
                total++;
            }
        }
        dst[cap - 1] = '\0';
        return true;
    }
    dst[cap - 1] = '\0';
    return true;
}

static bool tr_read_proc_link(pid_t tid, int dirfd, bool is_cwd, char *out, size_t cap) {
    char pbuf[96];
    size_t p = 0;
    memcpy(pbuf, "/proc/", 6); p = 6;
    p += tr_u64_to_dec((uint64_t)tid, pbuf + p);
    if (is_cwd) {
        memcpy(pbuf + p, "/cwd", 5);
    } else {
        memcpy(pbuf + p, "/fd/", 4); p += 4;
        p += tr_u64_to_dec((uint64_t)(unsigned int)dirfd, pbuf + p);
        pbuf[p] = '\0';
    }
    ssize_t n = readlink(pbuf, out, cap - 1);
    if (n <= 0 || (size_t)n >= cap) return false;
    out[n] = '\0';
    return true;
}

/* ---- Component-by-component symlink-aware path resolver ----
 * Returns:
 *   1 = target exists (out_abs populated, out_st populated)
 *   0 = target missing (ENOENT/ENOTDIR; out_abs = missing path if parent exists, else first missing ancestor;
 *       out_parent_exists = true iff direct parent dir exists and only final component was missing)
 *  -1 = non-filesystem / error (ignored)
 */
static int tr_resolve_at(
    tr_ctx *c, pid_t tid, int dirfd, const char *raw_path,
    bool follow_last, bool record_intermediates,
    char out_abs[4096], struct stat *out_st, bool *out_parent_exists
) {
    if (out_parent_exists) *out_parent_exists = false;
    if (!raw_path || !*raw_path) return -1;

    char cur[4096];
    char rem_buf[4096];
    size_t rlen = strlen(raw_path);
    if (rlen >= sizeof(rem_buf)) { tr_set_untraced(c, "PATH_TOO_LONG"); return -1; }

    /* Fast path for clean absolute paths (no "..", no "//", no "/.") */
    if (raw_path[0] == '/' && strstr(raw_path, "..") == NULL && strstr(raw_path, "//") == NULL) {
        /* Instant bypass for safe self/kernel /proc stats (must run before walking /proc/self -> /proc/<tid>) */
        if (tr_is_proc_safe_stat(raw_path) || tr_is_own_proc_cmdline(c, raw_path)) {
            return -1;
        }
        /* Fail closed on sensitive /proc entries (environ, cmdline, mem, maps, mounts, fdinfo, root, cwd) */
        if (tr_is_proc_sensitive(raw_path)) {
            tr_set_untraced(c, "PROC_SENSITIVE");
            return -1;
        }
        /* Instant bypass ONLY for immutable non-symlink kernel pseudo-trees (never /proc magic links, /dev/shm, or writable caches!) */
        if (tr_path_prefix_eq(raw_path, "/sys", 4) ||
            (tr_path_prefix_eq(raw_path, "/dev", 4) && !tr_path_prefix_eq(raw_path, "/dev/shm", 8))) {
            return -1;
        }
        /* Single-lstat fast path when parent directory is already cached symlink-free! */
        size_t clean_len = rlen;
        while (clean_len > 1 && raw_path[clean_len - 1] == '/') clean_len--;
        if (strstr(raw_path, "/.") == NULL) {
            const char *last_sl = NULL;
            for (size_t k = clean_len; k > 0; k--) {
                if (raw_path[k - 1] == '/') { last_sl = raw_path + (k - 1); break; }
            }
            if (last_sl) {
                char par[4096];
                size_t plen = (last_sl == raw_path) ? 1 : (size_t)(last_sl - raw_path);
                memcpy(par, raw_path, plen);
                par[plen] = '\0';
                if (plen == 1 || tr_ps_has(&c->nosym_dirs, par, 1U)) {
                    memcpy(cur, raw_path, clean_len);
                    cur[clean_len] = '\0';
                    struct stat fst;
                    if (lstat(cur, &fst) == 0) {
                        if (!S_ISLNK(fst.st_mode)) {
                            if (S_ISDIR(fst.st_mode)) tr_ps_set(c, &c->nosym_dirs, cur, 1U);
                            *out_st = fst;
                            memcpy(out_abs, cur, clean_len + 1);
                            if (out_parent_exists) *out_parent_exists = true;
                            return 1;
                        }
                    } else if (errno == ENOENT) {
                        memcpy(out_abs, cur, clean_len + 1);
                        if (out_parent_exists) *out_parent_exists = true;
                        return 0;
                    }
                }
            }
        }
    }

    memcpy(rem_buf, raw_path, rlen + 1);
    if (rlen > 1 && rem_buf[rlen - 1] == '/') follow_last = true;

    char *rem = rem_buf;
    if (rem_buf[0] == '/') {
        /* Jump directly past canonical ws_canon prefix when path starts with ws_canon/ */
        if (c->ws_len > 1 && strncmp(rem_buf, c->ws_canon, c->ws_len) == 0 &&
            (rem_buf[c->ws_len] == '/' || rem_buf[c->ws_len] == '\0')) {
            memcpy(cur, c->ws_canon, c->ws_len + 1);
            rem = rem_buf + c->ws_len;
        } else {
            cur[0] = '/'; cur[1] = '\0';
        }
    } else {
        bool ok_base = false;
        if (dirfd == AT_FDCWD) ok_base = tr_read_proc_link(tid, 0, true, cur, sizeof(cur));
        else if (dirfd >= 0) ok_base = tr_read_proc_link(tid, dirfd, false, cur, sizeof(cur));
        if (!ok_base || cur[0] != '/') return -1;
        size_t cl = strlen(cur);
        if (cl > 10 && strcmp(cur + cl - 10, " (deleted)") == 0) {
            tr_set_untraced(c, "DELETED_FD");
            return -1;
        }
        tr_ps_set(c, &c->nosym_dirs, cur, 1U);
    }

    int sym_depth = 0;
    for (;;) {
        while (*rem == '/') rem++;
        if (*rem == '\0') {
            if (lstat(cur, out_st) == 0) {
                memcpy(out_abs, cur, strlen(cur) + 1);
                if (out_parent_exists) *out_parent_exists = true;
                return 1;
            }
            memcpy(out_abs, cur, strlen(cur) + 1);
            return 0;
        }
        char *sl = strchr(rem, '/');
        size_t segl = sl ? (size_t)(sl - rem) : strlen(rem);
        bool is_last = (sl == NULL);
        if (sl) {
            const char *after = sl;
            while (*after == '/') after++;
            if (*after == '\0') is_last = true;
        }
        if (segl == 1 && rem[0] == '.') {
            rem += segl;
            continue;
        }
        if (segl == 2 && rem[0] == '.' && rem[1] == '.') {
            size_t cl = strlen(cur);
            if (cl > 1) {
                char *last_sl = strrchr(cur, '/');
                if (last_sl == cur) cur[1] = '\0';
                else if (last_sl) *last_sl = '\0';
            }
            rem += segl;
            continue;
        }

        size_t cl = strlen(cur);
        size_t need = (cl == 1 ? 1 : cl + 1) + segl + 1;
        if (need >= sizeof(cur)) { tr_set_untraced(c, "PATH_TOO_LONG"); return -1; }
        size_t prev_cl = cl;
        if (cl > 1) cur[cl++] = '/';
        memcpy(cur + cl, rem, segl);
        cur[cl + segl] = '\0';
        rem += segl;

        struct stat st;
        if (lstat(cur, &st) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                memcpy(out_abs, cur, strlen(cur) + 1);
                if (out_parent_exists) {
                    /* Parent exists iff this was the last component and lstat gave ENOENT */
                    *out_parent_exists = (is_last && errno == ENOENT);
                }
                if (record_intermediates && !is_last) {
                    tr_record_miss(c, cur);
                }
                return 0;
            }
            return -1;
        }

        if (!tr_is_own_proc_cmdline(c, cur) && tr_is_proc_sensitive(cur)) {
            tr_set_untraced(c, "PROC_SENSITIVE");
            return -1;
        }
        if (S_ISLNK(st.st_mode)) {
            char target[4096];
            ssize_t tn = readlink(cur, target, sizeof(target) - 1);
            if (tn <= 0) return -1;
            target[tn] = '\0';
            /* Handle /proc/<pid>/fd/N pointing to deleted files or non-FS kernel objects, and map /proc/self to tracee tid */
            if (tr_path_prefix_eq(cur, "/proc", 5)) {
                if (strcmp(cur, "/proc/self") == 0 || strcmp(cur, "/proc/thread-self") == 0) {
                    int n = snprintf(target, sizeof(target), "/proc/%d", (int)tid);
                    if (n <= 0 || (size_t)n >= sizeof(target)) return -1;
                    tn = (ssize_t)n;
                } else {
                    size_t tln = (size_t)tn;
                    if (tln > 10 && strcmp(target + tln - 10, " (deleted)") == 0) {
                        tr_set_untraced(c, "DELETED_FD");
                        return -1;
                    }
                    if (target[0] != '/') return -1;
                }
            } else if (record_intermediates) {
                tr_record_link(c, cur, target);
            }
            if (!is_last || follow_last) {
                if (++sym_depth > 40) return -1; /* ELOOP */
                /* Prepend target to remaining path */
                char next_rem[4096];
                while (*rem == '/') rem++;
                size_t rem_left = strlen(rem);
                if ((size_t)tn + 1 + rem_left + 1 >= sizeof(next_rem)) {
                    tr_set_untraced(c, "PATH_TOO_LONG");
                    return -1;
                }
                memcpy(next_rem, target, (size_t)tn);
                if (rem_left > 0) {
                    next_rem[tn] = '/';
                    memcpy(next_rem + tn + 1, rem, rem_left + 1);
                } else {
                    next_rem[tn] = '\0';
                }
                if (target[0] == '/') {
                    cur[0] = '/'; cur[1] = '\0';
                } else {
                    cur[prev_cl] = '\0';
                }
                memcpy(rem_buf, next_rem, strlen(next_rem) + 1);
                rem = rem_buf;
                continue;
            }
            *out_st = st;
            memcpy(out_abs, cur, strlen(cur) + 1);
            if (out_parent_exists) *out_parent_exists = true;
            return 1;
        }

        if (S_ISDIR(st.st_mode)) {
            tr_ps_set(c, &c->nosym_dirs, cur, 1U);
        }
        if (is_last) {
            if (tr_is_own_proc_cmdline(c, cur)) return -1;
            if (tr_is_proc_sensitive(cur)) {
                tr_set_untraced(c, "PROC_SENSITIVE");
                return -1;
            }
            *out_st = st;
            memcpy(out_abs, cur, strlen(cur) + 1);
            if (out_parent_exists) *out_parent_exists = true;
            return 1;
        }
    }
}

/* ---- Network sockaddr checker ---- */
static bool tr_check_sockaddr(tr_ctx *c, pid_t tid, uint64_t addr_ptr, uint64_t addr_len, bool is_connect) {
    if (addr_ptr == 0 || addr_len < 2) return true;
    uint8_t sa_buf[256];
    size_t to_read = addr_len < sizeof(sa_buf) ? (size_t)addr_len : sizeof(sa_buf);
    if (!tr_read_mem(tid, addr_ptr, sa_buf, to_read)) {
        tr_set_untraced(c, "NET_MEMREAD");
        return false;
    }
    sa_family_t fam = 0;
    memcpy(&fam, sa_buf, sizeof(fam));
    if (fam == AF_UNSPEC || fam == AF_NETLINK) return true;
    if (fam == AF_INET) {
        if (to_read < sizeof(struct sockaddr_in)) { tr_set_untraced(c, "NET_AF_INET"); return false; }
        struct sockaddr_in sin;
        memcpy(&sin, sa_buf, sizeof(sin));
        uint32_t ip = ntohl(sin.sin_addr.s_addr);
        uint16_t port = ntohs(sin.sin_port);
        if ((ip & 0xFF000000U) == 0x7F000000U) return true; /* 127.0.0.0/8 */
        if (is_connect && ip == 0U) return true; /* 0.0.0.0 connect stays local; bind(0.0.0.0) exposes externally! */
        char why[80];
        size_t pos = 0;
        memcpy(why, "NET_IPV4:", 9); pos = 9;
        pos += tr_u64_to_dec((ip >> 24) & 255U, why + pos); why[pos++] = '.';
        pos += tr_u64_to_dec((ip >> 16) & 255U, why + pos); why[pos++] = '.';
        pos += tr_u64_to_dec((ip >> 8) & 255U, why + pos); why[pos++] = '.';
        pos += tr_u64_to_dec(ip & 255U, why + pos); why[pos++] = ':';
        pos += tr_u64_to_dec(port, why + pos);
        why[pos] = '\0';
        tr_set_untraced(c, why);
        return false;
    }
    if (fam == AF_INET6) {
        if (to_read < sizeof(struct sockaddr_in6)) { tr_set_untraced(c, "NET_AF_INET6"); return false; }
        struct sockaddr_in6 sin6;
        memcpy(&sin6, sa_buf, sizeof(sin6));
        const uint8_t *b = sin6.sin6_addr.s6_addr;
        uint16_t port = ntohs(sin6.sin6_port);
        bool all_zero = true;
        for (int i = 0; i < 15; i++) if (b[i] != 0) { all_zero = false; break; }
        if (all_zero && (b[15] == 1 || (is_connect && b[15] == 0))) return true; /* ::1 (or :: on connect only) */
        /* IPv4-mapped ::ffff:127.x.x.x */
        bool v4map = true;
        for (int i = 0; i < 10; i++) if (b[i] != 0) { v4map = false; break; }
        if (v4map && b[10] == 0xFF && b[11] == 0xFF && b[12] == 127) return true;
        static const char hx[16] = "0123456789abcdef";
        char why[80];
        size_t pos = 0;
        memcpy(why, "NET_IPV6:", 9); pos = 9;
        for (int i = 0; i < 16; i++) {
            why[pos++] = hx[b[i] >> 4];
            why[pos++] = hx[b[i] & 15];
        }
        why[pos++] = ':';
        pos += tr_u64_to_dec(port, why + pos);
        why[pos] = '\0';
        tr_set_untraced(c, why);
        return false;
    }
    if (fam == AF_UNIX) {
        if (to_read <= offsetof(struct sockaddr_un, sun_path)) return true;
        size_t plen = to_read - offsetof(struct sockaddr_un, sun_path);
        const char *up = (const char *)(sa_buf + offsetof(struct sockaddr_un, sun_path));
        if (up[0] == '\0') {
            /* Abstract socket: allow only if empty */
            if (plen <= 1) return true;
            tr_set_untraced(c, "NET_UNIX_ABS");
            return false;
        }
        char spath[128];
        size_t n = 0;
        while (n < plen && n + 1 < sizeof(spath) && up[n] != '\0') { spath[n] = up[n]; n++; }
        spath[n] = '\0';
        /* Allow standard write-only OS syslog socket /dev/log (root-owned socket or missing -> ENOENT). */
        if (strcmp(spath, "/dev/log") == 0) {
            struct stat dst;
            if (stat("/dev/log", &dst) == 0 && S_ISSOCK(dst.st_mode) && dst.st_uid == 0) return true;
            if (errno == ENOENT) { tr_record_miss(c, "/dev/log"); return true; }
        }
        /* Always canonicalize AF_UNIX paths (resolves ".." and symlinks) before checking allowlists! */
        char uabs[4096];
        struct stat ust;
        bool u_pok = false;
        int ur = tr_resolve_at(c, tid, AT_FDCWD, spath, true, false, uabs, &ust, &u_pok);
        /* On Linux hosts without nscd (e.g. Ubuntu), glibc/JVM/dotnet getpwuid() probes
         * /var/run/nscd/socket -> /run/nscd (ENOENT on intermediate dir, so u_pok == false).
         * Record the missing dir dep and allow since connect() is guaranteed to fail with ENOENT. */
        if (ur == 0 && (strcmp(uabs, "/run/nscd") == 0 || strcmp(uabs, "/var/run/nscd") == 0 ||
                        tr_path_prefix_eq(uabs, "/run/systemd/resolve", 20))) {
            tr_record_miss(c, uabs);
            return true;
        }
        const char *chk = (ur == 1 || (ur == 0 && u_pok)) ? uabs : NULL;
        if (chk) {
            if (strcmp(chk, "/run/nscd/socket") == 0 || strcmp(chk, "/var/run/nscd/socket") == 0 ||
                tr_path_prefix_eq(chk, "/run/systemd/resolve", 20)) return true;
            if (c->step_len > 0 && tr_path_prefix_eq(chk, c->step_canon, c->step_len)) return true;
            if (c->rtemp_len > 0 && tr_path_prefix_eq(chk, c->rtemp_canon, c->rtemp_len)) return true;
            if (tr_ps_has(&c->bound_unix, chk, 1U)) return true;
        }
        tr_set_untraced(c, "NET_UNIX");
        return false;
    }
    tr_set_untraced(c, "NET_OTHER");
    return false;
}

/* ---- Handle open/openat/openat2/creat ---- */
static void tr_handle_open(tr_ctx *c, pid_t tid, int dirfd, uint64_t path_ptr, uint64_t flags) {
    char raw[4096];
    if (!tr_read_cstr(tid, path_ptr, raw, sizeof(raw))) return;
    int acc = (int)(flags & O_ACCMODE);
    bool is_write  = (acc == O_WRONLY || acc == O_RDWR);
    bool is_trunc  = (flags & O_TRUNC) != 0;
    bool is_creat  = (flags & O_CREAT) != 0;
    bool is_excl   = (flags & O_EXCL) != 0;
    bool is_append = (flags & O_APPEND) != 0;
    bool is_dir    = (flags & O_DIRECTORY) != 0;
    bool is_tmpfile = false;
#ifdef O_TMPFILE
    if ((flags & O_TMPFILE) == O_TMPFILE) is_tmpfile = true;
#endif
    bool follow_last = !(flags & O_NOFOLLOW) && !(is_creat && is_excl);

    char abs_p[4096];
    struct stat st;
    bool parent_ok = false;
    int r = tr_resolve_at(c, tid, dirfd, raw, follow_last, true, abs_p, &st, &parent_ok);
    if (r < 0) return;

    if (is_tmpfile || is_dir) {
        if (r == 1) tr_record_kind(c, abs_p, &st);
        else tr_record_miss(c, abs_p);
        return;
    }
    if (!is_write && !is_trunc && !is_creat) {
        if (r == 1) tr_record_file(c, abs_p, &st);
        else tr_record_miss(c, abs_p);
        return;
    }
    /* Pure create/overwrite that discards or does not depend on pre-existing content */
    bool target_writable_reg = (r == 1 && S_ISREG(st.st_mode) && faccessat(AT_FDCWD, abs_p, W_OK, AT_EACCESS) == 0);
    bool pure_create = (r == 0 && parent_ok && acc == O_WRONLY && is_creat && is_trunc && !is_excl && !is_append);
    bool pure_trunc  = (target_writable_reg && is_trunc && !is_excl && !is_append);
    if (pure_create) {
        tr_mark_written(c, abs_p, true, false);
        return;
    }
    if (pure_trunc) {
        tr_mark_written(c, abs_p, false, false);
        return;
    }
    /* Otherwise syscall outcome or output depends on existing file or absence: record dep FIRST! */
    if (r == 1) tr_record_file(c, abs_p, &st);
    else tr_record_miss(c, abs_p);
    if (r == 1 || (parent_ok && is_creat)) {
        tr_mark_written(c, abs_p, (r == 0 && is_creat), false);
    }
}

/* ---- Handle trapped seccomp syscall (returns true to stop at syscall exit) ---- */
static bool tr_handle_syscall(tr_ctx *c, pid_t tid, tr_tid_slot *ts) {
    unsigned long msg = 0;
    if (ptrace(PTRACE_GETEVENTMSG, tid, NULL, &msg) == 0 && msg == 0xFFFFUL) {
        tr_set_untraced(c, "ARCH_MISMATCH");
        return false;
    }
    if (c->untraced[0]) return false;

    uint64_t nr = 0, a0 = 0, a1 = 0, a2 = 0, a3 = 0, a4 = 0, a5 = 0;
#if defined(__x86_64__)
    struct user_regs_struct regs;
    struct iovec iov = { &regs, sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &iov) != 0) return false;
    nr = (uint64_t)regs.orig_rax;
    a0 = (uint64_t)regs.rdi; a1 = (uint64_t)regs.rsi; a2 = (uint64_t)regs.rdx;
    a3 = (uint64_t)regs.r10; a4 = (uint64_t)regs.r8;  a5 = (uint64_t)regs.r9;
#elif defined(__aarch64__)
    struct user_pt_regs regs;
    struct iovec iov = { &regs, sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &iov) != 0) return false;
    nr = (uint64_t)regs.regs[8];
    a0 = (uint64_t)regs.regs[0]; a1 = (uint64_t)regs.regs[1]; a2 = (uint64_t)regs.regs[2];
    a3 = (uint64_t)regs.regs[3]; a4 = (uint64_t)regs.regs[4]; a5 = (uint64_t)regs.regs[5];
#endif
    (void)a5;

    char raw[4096], abs_p[4096];
    struct stat st;
    bool parent_ok = false;

    /* ---- Opens ---- */
#ifdef SYS_open
    if (nr == SYS_open) { tr_handle_open(c, tid, AT_FDCWD, a0, a1); return false; }
#endif
    if (nr == SYS_openat) { tr_handle_open(c, tid, (int)a0, a1, a2); return false; }
    if (nr == SYS_openat2) {
        struct { uint64_t flags; uint64_t mode; uint64_t resolve; } how;
        if (a3 < 24 || a3 > 4096) {
            tr_set_untraced(c, "OPENAT2_SIZE");
            return false;
        }
        if (tr_read_mem(tid, a2, &how, sizeof(how))) {
            if (how.resolve != 0) {
                tr_set_untraced(c, "OPENAT2_RESOLVE");
                return false;
            }
            if (a3 > 24) {
                uint8_t extra[64];
                size_t rem = (size_t)(a3 - 24);
                size_t off = 0;
                while (off < rem) {
                    size_t chk = (rem - off) < sizeof(extra) ? (rem - off) : sizeof(extra);
                    if (!tr_read_mem(tid, a2 + 24 + off, extra, chk)) {
                        tr_set_untraced(c, "OPENAT2_MEM");
                        return false;
                    }
                    for (size_t ei = 0; ei < chk; ei++) {
                        if (extra[ei] != 0) {
                            tr_set_untraced(c, "OPENAT2_EXT");
                            return false;
                        }
                    }
                    off += chk;
                }
            }
            tr_handle_open(c, tid, (int)a0, a1, how.flags);
        } else {
            tr_set_untraced(c, "OPENAT2_MEM");
        }
        return false;
    }
#ifdef SYS_creat
    if (nr == SYS_creat) { tr_handle_open(c, tid, AT_FDCWD, a0, O_CREAT | O_WRONLY | O_TRUNC); return false; }
#endif

    /* ---- Stat / Access / Readlink / Exec / Chdir ---- */
#ifdef SYS_stat
    if (nr == SYS_stat) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 1) tr_record_file(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
#endif
#ifdef SYS_lstat
    if (nr == SYS_lstat) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, false, true, abs_p, &st, NULL);
            if (r == 1 && !S_ISLNK(st.st_mode)) tr_record_file(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
#endif
    if (nr == SYS_newfstatat || nr == SYS_statx) {
        uint64_t fl = (nr == SYS_newfstatat) ? a3 : a2;
        bool follow = !(fl & AT_SYMLINK_NOFOLLOW);
        if (tr_read_cstr(tid, a1, raw, sizeof(raw))) {
            if (raw[0] == '\0') {
                if ((fl & AT_EMPTY_PATH) && (int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p))) {
                    if (abs_p[0] == '/' && lstat(abs_p, &st) == 0) tr_record_file(c, abs_p, &st);
                }
            } else {
                int r = tr_resolve_at(c, tid, (int)a0, raw, follow, true, abs_p, &st, NULL);
                if (r == 1 && !S_ISLNK(st.st_mode)) tr_record_file(c, abs_p, &st);
                else if (r == 0) tr_record_miss(c, abs_p);
            }
        }
        return false;
    }
#ifdef SYS_access
    if (nr == SYS_access) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 1) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
#endif
    if (nr == SYS_faccessat || nr == SYS_faccessat2) {
        bool follow = (nr == SYS_faccessat2) ? !(a3 & AT_SYMLINK_NOFOLLOW) : true;
        if (tr_read_cstr(tid, a1, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, (int)a0, raw, follow, true, abs_p, &st, NULL);
            if (r == 1 && !S_ISLNK(st.st_mode)) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
#ifdef SYS_readlink
    if (nr == SYS_readlink) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, false, true, abs_p, &st, NULL);
            if (r == 1 && !S_ISLNK(st.st_mode)) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
#endif
    if (nr == SYS_readlinkat) {
        if (tr_read_cstr(tid, a1, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, (int)a0, raw, false, true, abs_p, &st, NULL);
            if (r == 1 && !S_ISLNK(st.st_mode)) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
    if (nr == SYS_execve || nr == SYS_execveat) {
        int dfd = (nr == SYS_execve) ? AT_FDCWD : (int)a0;
        uint64_t pptr = (nr == SYS_execve) ? a0 : a1;
        bool follow = (nr == SYS_execveat) ? !(a4 & AT_SYMLINK_NOFOLLOW) : true;
        if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            if (raw[0] == '\0' && nr == SYS_execveat && (a4 & AT_EMPTY_PATH)) {
                if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/' && lstat(abs_p, &st) == 0) {
                    tr_record_file(c, abs_p, &st);
                }
            } else {
                int r = tr_resolve_at(c, tid, dfd, raw, follow, true, abs_p, &st, NULL);
                if (r == 1) tr_record_file(c, abs_p, &st);
                else if (r == 0) tr_record_miss(c, abs_p);
            }
        }
        return false;
    }
    if (nr == SYS_chdir) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 1) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
    if (nr == SYS_statfs) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 1) tr_record_kind(c, abs_p, &st);
            else if (r == 0) tr_record_miss(c, abs_p);
        }
        return false;
    }
    if (nr == SYS_fstatfs) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            if (lstat(abs_p, &st) == 0) tr_record_kind(c, abs_p, &st);
        }
        return false;
    }
    if (nr == SYS_getdents64
#ifdef SYS_getdents
        || nr == SYS_getdents
#endif
    ) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            size_t al = strlen(abs_p);
            if (al > 10 && strcmp(abs_p + al - 10, " (deleted)") == 0) return false;
            tr_record_dir_listing(c, abs_p);
        }
        return false;
    }

    /* ---- Mutations ---- */
#ifdef SYS_mkdir
    if (nr == SYS_mkdir) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, false, true, abs_p, &st, &parent_ok);
            if (r == 1) tr_record_kind(c, abs_p, &st);
            else if (r == 0) {
                tr_record_miss(c, abs_p);
                if (parent_ok) tr_mark_written(c, abs_p, true, false);
            }
        }
        return false;
    }
#endif
    if (nr == SYS_mkdirat) {
        if (tr_read_cstr(tid, a1, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, (int)a0, raw, false, true, abs_p, &st, &parent_ok);
            if (r == 1) tr_record_kind(c, abs_p, &st);
            else if (r == 0) {
                tr_record_miss(c, abs_p);
                if (parent_ok) tr_mark_written(c, abs_p, true, false);
            }
        }
        return false;
    }
    if (nr == SYS_unlinkat
#ifdef SYS_unlink
        || nr == SYS_unlink
#endif
#ifdef SYS_rmdir
        || nr == SYS_rmdir
#endif
    ) {
        int dfd = (nr == SYS_unlinkat) ? (int)a0 : AT_FDCWD;
        uint64_t pptr = (nr == SYS_unlinkat) ? a1 : a0;
        if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, false, true, abs_p, &st, NULL);
            if (r == 0) {
                tr_record_miss(c, abs_p);
            } else if (r == 1) {
                if (tr_is_created_or_under(&c->all_created, abs_p)) {
                    bool is_dir_rm = (nr == SYS_unlinkat) ? ((a2 & AT_REMOVEDIR) != 0) :
#ifdef SYS_rmdir
                                     (nr == SYS_rmdir);
#else
                                     false;
#endif
                    if (!S_ISDIR(st.st_mode) || is_dir_rm) {
                        if (S_ISDIR(st.st_mode)) tr_ps_invalidate_prefix(&c->nosym_dirs, abs_p);
                        const char *rel = NULL;
                        if (tr_is_in_ws(c, abs_p, &rel)) tr_ps_mark_deleted(&c->ws_writes, rel);
                    }
                } else {
                    if (S_ISDIR(st.st_mode)) tr_ps_invalidate_prefix(&c->nosym_dirs, abs_p);
                    tr_record_file(c, abs_p, &st);
                    tr_ensure_hashed_before_mutate(c, abs_p);
                    const char *rel = NULL;
                    if (tr_is_in_ws(c, abs_p, &rel) && strcmp(rel, ".") != 0) {
                        tr_ps_set(c, &c->ws_del_pre, rel, 1U);
                    }
                }
            }
        }
        return false;
    }
    if (nr == SYS_renameat || nr == SYS_renameat2
#ifdef SYS_rename
        || nr == SYS_rename
#endif
    ) {
        int odfd = AT_FDCWD, ndfd = AT_FDCWD;
        uint64_t optr = a0, nptr = a1, rflags = 0;
        if (nr == SYS_renameat || nr == SYS_renameat2) {
            odfd = (int)a0; optr = a1; ndfd = (int)a2; nptr = a3;
            if (nr == SYS_renameat2) rflags = a4;
        }
        if ((rflags & ~(uint64_t)(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT)) != 0) {
            tr_set_untraced(c, "RENAME2_FLAG");
            return false;
        }
        char raw_old[4096], raw_new[4096], abs_old[4096], abs_new[4096];
        struct stat st_old, st_new;
        bool new_parent_ok = false;
        if (tr_read_cstr(tid, optr, raw_old, sizeof(raw_old)) &&
            tr_read_cstr(tid, nptr, raw_new, sizeof(raw_new))) {
            int ro = tr_resolve_at(c, tid, odfd, raw_old, false, true, abs_old, &st_old, NULL);
            int rn = tr_resolve_at(c, tid, ndfd, raw_new, false, true, abs_new, &st_new, &new_parent_ok);
            if (ro == 0) {
                tr_record_miss(c, abs_old);
                return false;
            }
            if (ro == 1 && (rn == 1 || new_parent_ok)) {
                bool old_was_created = tr_is_created_or_under(&c->all_created, abs_old);
                bool old_is_dir = S_ISDIR(st_old.st_mode);
                if (old_is_dir && !old_was_created) {
                    tr_set_untraced(c, "RENAME_PRE_DIR");
                    return false;
                }
                if (rflags & RENAME_EXCHANGE) {
                    if (rn != 1) { tr_record_miss(c, abs_new); return false; }
                    bool new_was_created = tr_is_created_or_under(&c->all_created, abs_new);
                    bool new_is_dir = S_ISDIR(st_new.st_mode);
                    if (new_is_dir && !new_was_created) {
                        tr_set_untraced(c, "RENAME_PRE_DIR");
                        return false;
                    }
                    if (old_is_dir) tr_ps_invalidate_prefix(&c->nosym_dirs, abs_old);
                    if (new_is_dir) tr_ps_invalidate_prefix(&c->nosym_dirs, abs_new);
                    tr_record_file(c, abs_old, &st_old);
                    tr_ensure_hashed_before_mutate(c, abs_old);
                    tr_record_file(c, abs_new, &st_new);
                    tr_ensure_hashed_before_mutate(c, abs_new);
                    tr_mark_written(c, abs_old, false, new_is_dir);
                    tr_mark_written(c, abs_new, false, old_is_dir);
                    return false;
                }
                if (rflags & RENAME_NOREPLACE) {
                    if (rn == 1) { tr_record_kind(c, abs_new, &st_new); return false; }
                    tr_record_miss(c, abs_new);
                }
                const char *rel_old = NULL;
                if (old_is_dir) tr_ps_invalidate_prefix(&c->nosym_dirs, abs_old);
                if (old_was_created) {
                    if (tr_is_in_ws(c, abs_old, &rel_old)) tr_ps_mark_deleted(&c->ws_writes, rel_old);
                } else {
                    tr_record_file(c, abs_old, &st_old);
                    tr_ensure_hashed_before_mutate(c, abs_old);
                    if (tr_is_in_ws(c, abs_old, &rel_old) && strcmp(rel_old, ".") != 0) {
                        tr_ps_set(c, &c->ws_del_pre, rel_old, 1U);
                    }
                }
                if (rn == 1 && S_ISDIR(st_new.st_mode) && !tr_is_created_or_under(&c->all_created, abs_new)) {
                    const char *rel_new = NULL;
                    if (tr_is_in_ws(c, abs_new, &rel_new)) c->del_preexisting = true;
                }
                tr_mark_written(c, abs_new, (rn == 0), old_is_dir);
            }
        }
        return false;
    }
    if (nr == SYS_symlinkat
#ifdef SYS_symlink
        || nr == SYS_symlink
#endif
    ) {
        int dfd = (nr == SYS_symlinkat) ? (int)a1 : AT_FDCWD;
        uint64_t pptr = (nr == SYS_symlinkat) ? a2 : a1;
        if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, false, true, abs_p, &st, &parent_ok);
            if (r == 0 && parent_ok) {
                tr_mark_written(c, abs_p, true, false);
                const char *rel = NULL;
                if (tr_is_in_ws(c, abs_p, &rel)) c->sym_out = true;
            }
        }
        return false;
    }
    if (nr == SYS_linkat
#ifdef SYS_link
        || nr == SYS_link
#endif
    ) {
        int odfd = AT_FDCWD, ndfd = AT_FDCWD;
        uint64_t optr = a0, nptr = a1, lflags = 0;
        if (nr == SYS_linkat) { odfd = (int)a0; optr = a1; ndfd = (int)a2; nptr = a3; lflags = a4; }
        bool follow_old = (lflags & AT_SYMLINK_FOLLOW) != 0;
        char raw_old[4096], raw_new[4096], abs_old[4096], abs_new[4096];
        struct stat st_old, st_new;
        bool new_parent_ok = false;
        if (tr_read_cstr(tid, optr, raw_old, sizeof(raw_old)) &&
            tr_read_cstr(tid, nptr, raw_new, sizeof(raw_new))) {
            int ro = -1;
            if (raw_old[0] == '\0' && (lflags & AT_EMPTY_PATH)) {
                if (odfd >= 0 && tr_read_proc_link(tid, odfd, false, abs_old, sizeof(abs_old)) && abs_old[0] == '/' && lstat(abs_old, &st_old) == 0) {
                    ro = 1;
                }
            } else {
                ro = tr_resolve_at(c, tid, odfd, raw_old, follow_old, true, abs_old, &st_old, NULL);
            }
            if (ro == 1) {
                tr_record_file(c, abs_old, &st_old);
                if (!tr_is_created_or_under(&c->all_created, abs_old)) {
                    const char *rel_o = NULL;
                    if (tr_is_in_ws(c, abs_old, &rel_o)) {
                        tr_ensure_hashed_before_mutate(c, abs_old);
                    } else if (S_ISREG(st_old.st_mode)) {
                        tr_set_untraced(c, "LINK_EXT_PRE");
                        return false;
                    }
                }
            } else if (ro == 0) {
                tr_record_miss(c, abs_old);
            }
            int rn = tr_resolve_at(c, tid, ndfd, raw_new, false, true, abs_new, &st_new, &new_parent_ok);
            if (rn == 0 && new_parent_ok) tr_mark_written(c, abs_new, true, false);
        }
        return false;
    }
    if (nr == SYS_truncate) {
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 0) tr_record_miss(c, abs_p);
            else if (r == 1) {
                if (a1 > 0) tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
    if (nr == SYS_ftruncate) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            if (!tr_is_ignored_path(c, abs_p, TR_DEP_FILE) && !tr_is_created_or_under(&c->all_created, abs_p)) {
                if (lstat(abs_p, &st) == 0) {
                    if (a1 > 0) tr_record_file(c, abs_p, &st);
                    tr_mark_written(c, abs_p, false, false);
                }
            }
        }
        return false;
    }
    if (nr == SYS_utimensat
#ifdef SYS_utime
        || nr == SYS_utime
#endif
#ifdef SYS_utimes
        || nr == SYS_utimes
#endif
#ifdef SYS_futimesat
        || nr == SYS_futimesat
#endif
    ) {
        int dfd = AT_FDCWD;
        uint64_t pptr = a0;
        bool follow = true;
        if (nr == SYS_utimensat) { dfd = (int)a0; pptr = a1; follow = !(a3 & AT_SYMLINK_NOFOLLOW); }
#ifdef SYS_futimesat
        else if (nr == SYS_futimesat) { dfd = (int)a0; pptr = a1; }
#endif
        if (pptr == 0) {
            if (dfd >= 0 && tr_read_proc_link(tid, dfd, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
                if (!tr_is_ignored_path(c, abs_p, TR_DEP_FILE) && !tr_is_created_or_under(&c->all_created, abs_p)) {
                    if (lstat(abs_p, &st) == 0) { tr_record_file(c, abs_p, &st); tr_mark_written(c, abs_p, false, false); }
                }
            }
        } else if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, follow, true, abs_p, &st, NULL);
            if (r == 0) tr_record_miss(c, abs_p);
            else if (r == 1 && !tr_is_ignored_path(c, abs_p, TR_DEP_FILE) && !tr_is_created_or_under(&c->all_created, abs_p)) {
                tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
    if (nr == SYS_fchmodat || nr == SYS_fchmodat2
#ifdef SYS_chmod
        || nr == SYS_chmod
#endif
    ) {
        int dfd = (nr == SYS_fchmodat || nr == SYS_fchmodat2) ? (int)a0 : AT_FDCWD;
        uint64_t pptr = (nr == SYS_fchmodat || nr == SYS_fchmodat2) ? a1 : a0;
        if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, true, true, abs_p, &st, NULL);
            if (r == 0) tr_record_miss(c, abs_p);
            else if (r == 1) {
                tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
    if (nr == SYS_fchmod) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            if (lstat(abs_p, &st) == 0) {
                tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
    if (nr == SYS_fchownat
#ifdef SYS_chown
        || nr == SYS_chown
#endif
#ifdef SYS_lchown
        || nr == SYS_lchown
#endif
    ) {
        int dfd = (nr == SYS_fchownat) ? (int)a0 : AT_FDCWD;
        uint64_t pptr = (nr == SYS_fchownat) ? a1 : a0;
        bool follow = true;
#ifdef SYS_lchown
        if (nr == SYS_lchown) follow = false;
#endif
        if (nr == SYS_fchownat) follow = !(a4 & AT_SYMLINK_NOFOLLOW);
        if (tr_read_cstr(tid, pptr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, follow, true, abs_p, &st, NULL);
            if (r == 0) tr_record_miss(c, abs_p);
            else if (r == 1) {
                tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
    if (nr == SYS_fchown) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            if (lstat(abs_p, &st) == 0) {
                tr_record_file(c, abs_p, &st);
                tr_mark_written(c, abs_p, false, false);
            }
        }
        return false;
    }
#ifdef SYS_flistxattr
    if (nr == SYS_flistxattr) {
        if ((int)a0 >= 0 && tr_read_proc_link(tid, (int)a0, false, abs_p, sizeof(abs_p)) && abs_p[0] == '/') {
            if (tr_is_created_or_under(&c->all_created, abs_p)) return false;
        }
        tr_set_untraced(c, "XATTR_PRE_FILE");
        return false;
    }
#endif
#if defined(SYS_listxattr) || defined(SYS_llistxattr)
    if (0
#ifdef SYS_listxattr
        || nr == SYS_listxattr
#endif
#ifdef SYS_llistxattr
        || nr == SYS_llistxattr
#endif
    ) {
        bool follow = true;
#ifdef SYS_llistxattr
        if (nr == SYS_llistxattr) follow = false;
#endif
        if (tr_read_cstr(tid, a0, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, follow, true, abs_p, &st, NULL);
            if (r == 0) { tr_record_miss(c, abs_p); return false; }
            if (r == 1 && tr_is_created_or_under(&c->all_created, abs_p)) return false;
        }
        tr_set_untraced(c, "XATTR_PRE_FILE");
        return false;
    }
#endif

    /* ---- Network & Fail-closed syscalls ---- */
    if (nr == SYS_bind) {
        if (a1 != 0 && a2 >= 2) {
            uint8_t sb[256];
            size_t to_r = a2 < sizeof(sb) ? (size_t)a2 : sizeof(sb);
            if (!tr_read_mem(tid, a1, sb, to_r)) {
                tr_set_untraced(c, "NET_MEMREAD");
                return false;
            }
            sa_family_t fam = 0;
            memcpy(&fam, sb, sizeof(fam));
            if (fam == AF_INET || fam == AF_INET6) {
                (void)tr_check_sockaddr(c, tid, a1, a2, false);
                return false;
            }
            if (fam == AF_UNIX && to_r > offsetof(struct sockaddr_un, sun_path)) {
                const char *up = (const char *)(sb + offsetof(struct sockaddr_un, sun_path));
                size_t plen = to_r - offsetof(struct sockaddr_un, sun_path);
                if (plen > 0 && up[0] != '\0') {
                    char sp[128];
                    size_t n = 0;
                    while (n < plen && n + 1 < sizeof(sp) && up[n] != '\0') { sp[n] = up[n]; n++; }
                    sp[n] = '\0';
                    char uabs[4096];
                    struct stat ust;
                    bool u_pok = false;
                    int ur = tr_resolve_at(c, tid, AT_FDCWD, sp, false, false, uabs, &ust, &u_pok);
                    if ((ur == 0 && u_pok) || ur == 1) {
                        if (ts) {
                            int bslot = -1;
                            for (int bi = 0; bi < 64; bi++) {
                                if (!c->bind_used[bi]) { bslot = bi; break; }
                            }
                            if (bslot < 0) {
                                tr_set_untraced(c, "BIND_OVERFLOW");
                                return false;
                            }
                            size_t ul = strlen(uabs);
                            memcpy(c->bind_paths[bslot], uabs, ul + 1);
                            c->bind_used[bslot] = 1;
                            ts->bind_slot = (int8_t)bslot;
                            ts->state = 4;
                            return true; /* commit to bound_unix ONLY if bind() returns 0! */
                        }
                    }
                }
            }
        }
        return false;
    }
    if (nr == SYS_connect) {
        (void)tr_check_sockaddr(c, tid, a1, a2, true);
        return false;
    }
    if (nr == SYS_sendto) {
        if (a4 != 0 && a5 > 0) (void)tr_check_sockaddr(c, tid, a4, a5, false);
        return false;
    }
    if (nr == SYS_sendmsg) {
        struct msghdr mh;
        if (tr_read_mem(tid, a1, &mh, sizeof(mh))) {
            if (mh.msg_name != NULL && mh.msg_namelen > 0) {
                (void)tr_check_sockaddr(c, tid, (uint64_t)(uintptr_t)mh.msg_name, (uint64_t)mh.msg_namelen, false);
            }
        } else {
            tr_set_untraced(c, "SENDMSG_MEM");
        }
        return false;
    }
    if (nr == SYS_sendmmsg) {
        if (a2 > 64) {
            tr_set_untraced(c, "SENDMMSG_OVERFLOW");
            return false;
        }
        for (uint64_t i = 0; i < a2 && !c->untraced[0]; i++) {
            struct mmsghdr mmh;
            if (tr_read_mem(tid, a1 + i * sizeof(struct mmsghdr), &mmh, sizeof(mmh))) {
                if (mmh.msg_hdr.msg_name != NULL && mmh.msg_hdr.msg_namelen > 0) {
                    (void)tr_check_sockaddr(c, tid, (uint64_t)(uintptr_t)mmh.msg_hdr.msg_name, (uint64_t)mmh.msg_hdr.msg_namelen, false);
                }
            } else {
                tr_set_untraced(c, "SENDMMSG_MEM");
                break;
            }
        }
        return false;
    }
#ifdef SYS_inotify_add_watch
    if (nr == SYS_inotify_add_watch) {
        if (tr_read_cstr(tid, a1, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, AT_FDCWD, raw, true, true, abs_p, &st, NULL);
            if (r == 0) {
                tr_record_miss(c, abs_p);
                return false;
            }
            if (r == 1) {
                const char *rel = NULL;
                if (tr_is_in_ws(c, abs_p, &rel) || tr_is_ignored_path(c, abs_p, TR_DEP_KIND)) {
                    tr_record_kind(c, abs_p, &st);
                    return false;
                }
            }
        }
        tr_set_untraced(c, "INOTIFY_EXT");
        return false;
    }
#endif
    if (nr == SYS_mknodat
#ifdef SYS_mknod
        || nr == SYS_mknod
#endif
    ) {
        int dfd = (nr == SYS_mknodat) ? (int)a0 : AT_FDCWD;
        uint64_t p_addr = (nr == SYS_mknodat) ? a1 : a0;
        mode_t mmode = (mode_t)((nr == SYS_mknodat) ? a2 : a1);
        /* Only allow freshly created temporary IPC named pipes (S_IFIFO, e.g. .NET/pwsh CoreFxPipe_*)
         * strictly under /tmp, /var/tmp, or RUNNER_TEMP (never inside workspace, never pre-existing,
         * and never block/char device nodes!). */
        if ((mmode & S_IFMT) == S_IFIFO && tr_read_cstr(tid, p_addr, raw, sizeof(raw))) {
            int r = tr_resolve_at(c, tid, dfd, raw, false, true, abs_p, &st, &parent_ok);
            const char *rel = NULL;
            if (r == 0 && parent_ok && !tr_is_in_ws(c, abs_p, &rel) &&
                (tr_path_prefix_eq(abs_p, "/tmp", 4) ||
                 tr_path_prefix_eq(abs_p, "/var/tmp", 8) ||
                 (c->rtemp_len > 0 && tr_path_prefix_eq(abs_p, c->rtemp_canon, c->rtemp_len)))) {
                tr_record_miss(c, abs_p);
                tr_mark_written(c, abs_p, true, false);
                return false;
            }
        }
        tr_set_untraced(c, "MKNOD_UNSAFE");
        return false;
    }
    /* Anything else trapped is an explicit fail-closed syscall (open_by_handle_at, mount, unshare, setns, xattr, ptrace, bpf, etc.) */
    {
        char why[64];
        memcpy(why, "UNSUPPORTED_SYSCALL:", 20);
        size_t n = tr_u64_to_dec(nr, why + 20);
        why[20 + n] = '\0';
        tr_set_untraced(c, why);
    }
    return false;
}

/* ---- Write trace report file (async-signal-safe buffered writer, 0600 O_EXCL|O_NOFOLLOW) ---- */
typedef struct {
    int    fd;
    char   buf[16384];
    size_t pos;
    bool   err;
} tr_writer;

static void tr_w_flush(tr_writer *w) {
    size_t off = 0;
    while (off < w->pos && !w->err) {
        ssize_t n = write(w->fd, w->buf + off, w->pos - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            w->err = true;
            break;
        }
        off += (size_t)n;
    }
    w->pos = 0;
}

static void tr_w_bytes(tr_writer *w, const char *s, size_t n) {
    if (w->err || n == 0) return;
    if (w->pos + n > sizeof(w->buf)) tr_w_flush(w);
    if (n > sizeof(w->buf)) {
        size_t off = 0;
        while (off < n && !w->err) {
            ssize_t r = write(w->fd, s + off, n - off);
            if (r < 0) { if (errno == EINTR) continue; w->err = true; break; }
            off += (size_t)r;
        }
        return;
    }
    memcpy(w->buf + w->pos, s, n);
    w->pos += n;
}

static void tr_w_str(tr_writer *w, const char *s) {
    tr_w_bytes(w, s, strlen(s));
}

static void tr_w_ch(tr_writer *w, char ch) {
    tr_w_bytes(w, &ch, 1);
}

static void tr_w_esc(tr_writer *w, const char *s) {
    static const char hx[16] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char b = *p;
        if (b < 0x20U || b == 0x7FU || b == '\\' || b == '\t') {
            char e[4] = { '\\', 'x', hx[b >> 4], hx[b & 0xFU] };
            tr_w_bytes(w, e, 4);
        } else {
            tr_w_ch(w, (char)b);
        }
    }
}

static void tr_w_u64(tr_writer *w, uint64_t v) {
    char b[32];
    size_t n = tr_u64_to_dec(v, b);
    tr_w_bytes(w, b, n);
}

static void tr_w_i64(tr_writer *w, int64_t v) {
    char b[32];
    size_t n = tr_i64_to_dec(v, b);
    tr_w_bytes(w, b, n);
}

static void tr_w_oct(tr_writer *w, uint32_t v) {
    char b[16];
    size_t n = tr_u32_to_oct(v, b);
    tr_w_bytes(w, b, n);
}

static void tr_write_report(const tr_ctx *c, const char *path) {
    if (!path || !*path) return;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    tr_writer w;
    w.fd = fd; w.pos = 0; w.err = false;
    if (c->untraced[0]) {
        tr_w_str(&w, "OK\t0\nUNTRACED\t");
        tr_w_esc(&w, c->untraced);
        tr_w_ch(&w, '\n');
    } else {
        tr_w_str(&w, "OK\t1\nNEEDS_SHA\t");
        tr_w_ch(&w, c->needs_sha ? '1' : '0');
        tr_w_str(&w, "\nNEEDS_EV\t");
        tr_w_ch(&w, c->needs_event_sha ? '1' : '0');
        tr_w_str(&w, "\nDEL_PRE\t");
        tr_w_ch(&w, c->del_preexisting ? '1' : '0');
        tr_w_str(&w, "\nSYM_OUT\t");
        tr_w_ch(&w, c->sym_out ? '1' : '0');
        tr_w_ch(&w, '\n');

        for (uint32_t i = 0; i < c->dep_len; i++) {
            const tr_dep_entry *e = &c->deps[i];
            if (e->kind == TR_DEP_FILE) {
                tr_w_str(&w, "F\t");
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\t');
                tr_w_str(&w, (e->hashed && e->extra) ? e->extra : "-");
                tr_w_ch(&w, '\t');
                tr_w_oct(&w, e->mode);
                tr_w_ch(&w, '\n');
            } else if (e->kind == TR_DEP_DIR) {
                tr_w_str(&w, "D\t");
                tr_w_ch(&w, (char)e->scope);
                tr_w_ch(&w, '\t');
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\t');
                tr_w_str(&w, e->extra ? e->extra : "");
                tr_w_ch(&w, '\n');
            } else if (e->kind == TR_DEP_KIND) {
                tr_w_str(&w, "K\t");
                tr_w_ch(&w, (char)e->scope);
                tr_w_ch(&w, '\t');
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\t');
                tr_w_ch(&w, (char)e->subkind);
                tr_w_ch(&w, '\t');
                tr_w_oct(&w, e->mode);
                tr_w_ch(&w, '\n');
            } else if (e->kind == TR_DEP_LINK) {
                tr_w_str(&w, "L\t");
                tr_w_ch(&w, (char)e->scope);
                tr_w_ch(&w, '\t');
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\t');
                tr_w_esc(&w, e->extra ? e->extra : "");
                tr_w_ch(&w, '\n');
            } else if (e->kind == TR_DEP_MISS) {
                tr_w_str(&w, "M\t");
                tr_w_ch(&w, (char)e->scope);
                tr_w_ch(&w, '\t');
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\n');
            } else if (e->kind == TR_DEP_EXT) {
                tr_w_str(&w, "E\t");
                tr_w_esc(&w, e->path);
                tr_w_ch(&w, '\t');
                tr_w_u64(&w, e->dev);
                tr_w_ch(&w, '\t');
                tr_w_u64(&w, e->ino);
                tr_w_ch(&w, '\t');
                tr_w_u64(&w, e->size);
                tr_w_ch(&w, '\t');
                tr_w_i64(&w, e->mtime_ns);
                tr_w_ch(&w, '\t');
                tr_w_i64(&w, e->ctime_ns);
                tr_w_ch(&w, '\t');
                tr_w_ch(&w, e->subkind ? '1' : '0');
                tr_w_ch(&w, '\t');
                tr_w_str(&w, (e->hashed && e->extra) ? e->extra : "-");
                tr_w_ch(&w, '\n');
            }
        }
        for (uint32_t i = 0; i < c->ws_writes.len; i++) {
            uint8_t fl = c->ws_writes.flags[i];
            if (fl & 8U) continue; /* created and later deleted */
            tr_w_str(&w, (fl & 4U) ? "T\t" : "W\t");
            tr_w_esc(&w, c->ws_writes.paths[i]);
            tr_w_ch(&w, '\n');
        }
        for (uint32_t i = 0; i < c->ws_del_pre.len; i++) {
            tr_w_str(&w, "P\t");
            tr_w_esc(&w, c->ws_del_pre.paths[i]);
            tr_w_ch(&w, '\n');
        }
    }
    tr_w_str(&w, "END\t1\n");
    tr_w_flush(&w);
    close(fd);
    if (w.err) (void)unlink(path);
}

/* ---- Build Seccomp-BPF filter program ---- */
static size_t tr_build_bpf(struct sock_filter *f, size_t max_len) {
#if BR_TRACE_SUPPORTED_ARCH
    size_t n = 0;
#define EMIT(_c, _jt, _jf, _k) do { if (n < max_len) { f[n].code = (uint16_t)(_c); f[n].jt = (uint8_t)(_jt); f[n].jf = (uint8_t)(_jf); f[n].k = (uint32_t)(_k); } n++; } while (0)
    /* 1. Verify arch; foreign arch (e.g. i386 compat) traps with data 0xFFFF -> fail closed */
    EMIT(BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)offsetof(struct seccomp_data, arch));
    EMIT(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, BR_TRACE_ARCH);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE | 0xFFFFU);

    /* 2. Load syscall nr */
    EMIT(BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)offsetof(struct seccomp_data, nr));
#if defined(__x86_64__)
    /* 2b. Reject x32 ABI syscalls (nr & 0x40000000) which share AUDIT_ARCH_X86_64 */
    EMIT(BPF_JMP | BPF_JSET | BPF_K, 0, 1, 0x40000000U);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE | 0xFFFFU);
#endif

    /* 3. Special fast-path for sendto: ALLOW if dest_addr (arg4) == NULL! */
    EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, (uint32_t)SYS_sendto);
    EMIT(BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)(offsetof(struct seccomp_data, args[4])));
    EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 3, 0U);
    EMIT(BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)(offsetof(struct seccomp_data, args[4]) + 4));
    EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0U);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE | 1U);

    /* 3b. Force io_uring_setup -> -ENOSYS so libuv/Node22/tokio cleanly fall back to traced POSIX syscalls! */
    EMIT(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)SYS_io_uring_setup);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ERRNO | (uint32_t)ENOSYS);

    /* 4. Trapped syscall list: jump to RET_TRACE */
    static const uint32_t trap_nrs[] = {
#ifdef SYS_open
        SYS_open,
#endif
        SYS_openat,
        SYS_openat2,
#ifdef SYS_creat
        SYS_creat,
#endif
#ifdef SYS_stat
        SYS_stat,
#endif
#ifdef SYS_lstat
        SYS_lstat,
#endif
        SYS_newfstatat,
        SYS_statx,
#ifdef SYS_access
        SYS_access,
#endif
        SYS_faccessat,
        SYS_faccessat2,
#ifdef SYS_readlink
        SYS_readlink,
#endif
        SYS_readlinkat,
        SYS_execve,
        SYS_execveat,
        SYS_chdir,
#ifdef SYS_getdents
        SYS_getdents,
#endif
        SYS_getdents64,
#ifdef SYS_mkdir
        SYS_mkdir,
#endif
        SYS_mkdirat,
#ifdef SYS_rename
        SYS_rename,
#endif
        SYS_renameat,
        SYS_renameat2,
#ifdef SYS_unlink
        SYS_unlink,
#endif
        SYS_unlinkat,
#ifdef SYS_rmdir
        SYS_rmdir,
#endif
#ifdef SYS_symlink
        SYS_symlink,
#endif
        SYS_symlinkat,
#ifdef SYS_link
        SYS_link,
#endif
        SYS_linkat,
        SYS_truncate,
        SYS_ftruncate,
#ifdef SYS_chmod
        SYS_chmod,
#endif
        SYS_fchmodat,
        SYS_fchmodat2,
        SYS_fchmod,
#ifdef SYS_utime
        SYS_utime,
#endif
#ifdef SYS_utimes
        SYS_utimes,
#endif
#ifdef SYS_futimesat
        SYS_futimesat,
#endif
        SYS_utimensat,
        SYS_statfs,
        SYS_fstatfs,
        SYS_bind,
        SYS_connect,
        SYS_sendmsg,
        SYS_sendmmsg,
        SYS_open_by_handle_at,
        SYS_mount,
        SYS_umount2,
        SYS_unshare,
        SYS_setns,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_fsconfig,
        SYS_fsmount,
        SYS_fspick,
        SYS_mount_setattr,
        SYS_chroot,
        SYS_pivot_root,
        SYS_ptrace,
        SYS_bpf,
#ifdef SYS_mknod
        SYS_mknod,
#endif
        SYS_mknodat,
#ifdef SYS_chown
        SYS_chown,
#endif
#ifdef SYS_lchown
        SYS_lchown,
#endif
        SYS_fchown,
        SYS_fchownat,
#ifdef SYS_getxattr
        SYS_getxattr,
#endif
#ifdef SYS_lgetxattr
        SYS_lgetxattr,
#endif
#ifdef SYS_listxattr
        SYS_listxattr,
#endif
#ifdef SYS_llistxattr
        SYS_llistxattr,
#endif
#ifdef SYS_setxattr
        SYS_setxattr,
#endif
#ifdef SYS_lsetxattr
        SYS_lsetxattr,
#endif
#ifdef SYS_removexattr
        SYS_removexattr,
#endif
#ifdef SYS_lremovexattr
        SYS_lremovexattr,
#endif
#ifdef SYS_fgetxattr
        SYS_fgetxattr,
#endif
#ifdef SYS_flistxattr
        SYS_flistxattr,
#endif
#ifdef SYS_fsetxattr
        SYS_fsetxattr,
#endif
#ifdef SYS_fremovexattr
        SYS_fremovexattr,
#endif
#ifdef SYS_inotify_add_watch
        SYS_inotify_add_watch,
#endif
#ifdef SYS_fanotify_mark
        SYS_fanotify_mark,
#endif
        SYS_pidfd_getfd,
#ifdef SYS_process_vm_readv
        SYS_process_vm_readv,
#endif
#ifdef SYS_process_vm_writev
        SYS_process_vm_writev,
#endif
    };
    size_t n_traps = sizeof(trap_nrs) / sizeof(trap_nrs[0]);
    for (size_t i = 0; i < n_traps; i++) {
        size_t dist_to_trace = (n_traps - i); /* skips remaining JEQs + RET_ALLOW */
        EMIT(BPF_JMP | BPF_JEQ | BPF_K, (uint8_t)dist_to_trace, 0, trap_nrs[i]);
    }
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW);
    EMIT(BPF_RET | BPF_K, 0, 0, SECCOMP_RET_TRACE | 2U);
#undef EMIT
    return n;
#else
    (void)f; (void)max_len;
    return 0;
#endif
}

static const char *tr_envp_get(char *const envp[], const char *key) {
    if (!envp || !key) return NULL;
    size_t kl = strlen(key);
    for (size_t i = 0; envp[i]; i++) {
        if (strncmp(envp[i], key, kl) == 0 && envp[i][kl] == '=') return envp[i] + kl + 1;
    }
    return NULL;
}

static void tr_copy_strip_slash(char *dst, size_t cap, const char *src) {
    if (!src || !*src) { dst[0] = '\0'; return; }
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
    while (n > 1 && dst[n - 1] == '/') dst[--n] = '\0';
}

static void tr_set_safe_ignored_dir(tr_ctx *c, char dst[4096], size_t *out_len, const char *raw) {
    dst[0] = '\0';
    *out_len = 0;
    if (!raw || raw[0] != '/') return;
    char rc[4096];
    if (!realpath(raw, rc)) return;
    size_t n = strlen(rc);
    while (n > 1 && rc[n - 1] == '/') rc[--n] = '\0';
    if (n <= 1) return; /* never ignore "/" */
    struct stat st;
    if (lstat(rc, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    if (c->ws_len > 0 && (tr_path_prefix_eq(rc, c->ws_canon, c->ws_len) || tr_path_prefix_eq(c->ws_canon, rc, n))) {
        return; /* never ignore any prefix overlapping workspace! */
    }
    memcpy(dst, rc, n + 1);
    *out_len = n;
}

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
) {
#if !BR_TRACE_SUPPORTED_ARCH
    (void)parent_pid; (void)trace_dep_file; (void)ws_canon; (void)step_dir_canon;
    (void)runner_temp_canon; (void)event_path_canon;
    if (workdir && *workdir && chdir(workdir) != 0) _exit(126);
    environ = (char **)envp;
    execvp(exec_prog, exec_argv);
    _exit(127);
#else
    (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
    if (getppid() != parent_pid) _exit(126);

    struct sock_filter bpf[256];
    size_t bpf_len = tr_build_bpf(bpf, 256);
    if (bpf_len == 0 || bpf_len > 256) goto fallback_exec;

    int probe_pipe[2];
    if (pipe2(probe_pipe, O_CLOEXEC) != 0) goto fallback_exec;

    pid_t mid_pid = getpid();
    pid_t child = fork();
    if (child < 0) {
        close(probe_pipe[0]); close(probe_pipe[1]);
        goto fallback_exec;
    }
    if (child == 0) {
        (void)prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != mid_pid) _exit(126);
        close(probe_pipe[0]);
        if (workdir && *workdir && chdir(workdir) != 0) {
            char b = 'W'; ssize_t r = write(probe_pipe[1], &b, 1); (void)r;
            close(probe_pipe[1]);
            _exit(126);
        }
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) != 0) {
            char b = 'F'; ssize_t r = write(probe_pipe[1], &b, 1); (void)r;
            close(probe_pipe[1]);
            _exit(0);
        }
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
            char b = 'F'; ssize_t r = write(probe_pipe[1], &b, 1); (void)r;
            close(probe_pipe[1]);
            _exit(0);
        }
        struct sock_fprog prog;
        prog.len = (unsigned short)bpf_len;
        prog.filter = bpf;
        if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
            char b = 'F'; ssize_t r = write(probe_pipe[1], &b, 1); (void)r;
            close(probe_pipe[1]);
            _exit(0);
        }
        close(probe_pipe[1]); /* EOF signals setup OK! */
        raise(SIGSTOP);
        environ = (char **)envp;
        execvp(exec_prog, exec_argv);
        _exit(127);
    }

    close(probe_pipe[1]);
    char pbyte = 0;
    ssize_t pr = read(probe_pipe[0], &pbyte, 1);
    close(probe_pipe[0]);
    if (pr == 1) {
        int fst = 0;
        while (waitpid(child, &fst, 0) < 0 && errno == EINTR) {}
        if (pbyte == 'W') _exit(126);
        goto fallback_exec;
    }

    /* Allocate async-signal-safe mmap workspace (context + string arena) */
    size_t total_map = sizeof(tr_ctx) + TR_ARENA_BYTES;
    uint8_t *mem = (uint8_t *)mmap(NULL, total_map, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        kill(child, SIGKILL);
        int fst = 0;
        while (waitpid(child, &fst, 0) < 0 && errno == EINTR) {}
        goto fallback_exec;
    }
    tr_ctx *ctx = (tr_ctx *)mem;
    ctx->arena.base = mem + sizeof(tr_ctx);
    ctx->arena.cap  = TR_ARENA_BYTES;
    ctx->arena.pos  = 0;

    ctx->ws_canon    = ws_canon ? ws_canon : "";
    ctx->ws_len      = strlen(ctx->ws_canon);
    if (ctx->ws_len > 0) tr_ps_set(ctx, &ctx->nosym_dirs, ctx->ws_canon, 1U);
    ctx->step_canon  = step_dir_canon ? step_dir_canon : "";
    ctx->step_len    = strlen(ctx->step_canon);
    tr_set_safe_ignored_dir(ctx, ctx->rtemp_canon, &ctx->rtemp_len, runner_temp_canon);
    ctx->ev_canon    = event_path_canon ? event_path_canon : "";
    ctx->ev_len      = strlen(ctx->ev_canon);

    struct timespec ts_now;
    clock_gettime(CLOCK_REALTIME, &ts_now);
    ctx->start_sec = (int64_t)ts_now.tv_sec;

    /* Populate well-known self-mutated internal tool cache paths (canonicalized & never overlapping workspace!) */
    const char *home = tr_envp_get(envp, "HOME");
    const char *xdg  = tr_envp_get(envp, "XDG_CACHE_HOME");
    const char *xdgc = tr_envp_get(envp, "XDG_CONFIG_HOME");
    const char *gc   = tr_envp_get(envp, "GOCACHE");
    const char *user = tr_envp_get(envp, "USER");
    char raw_tmp[4096];
    raw_tmp[0] = '\0';
    if (gc && gc[0] == '/') {
        tr_copy_strip_slash(raw_tmp, sizeof(raw_tmp), gc);
    } else if (xdg && xdg[0] == '/') {
        size_t xl = strlen(xdg);
        if (xl + 10 < sizeof(raw_tmp)) { memcpy(raw_tmp, xdg, xl); memcpy(raw_tmp + xl, "/go-build", 10); }
    } else if (home && home[0] == '/') {
        size_t hl = strlen(home);
        if (hl + 17 < sizeof(raw_tmp)) { memcpy(raw_tmp, home, hl); memcpy(raw_tmp + hl, "/.cache/go-build", 17); }
    }
    tr_set_safe_ignored_dir(ctx, ctx->gocache_canon, &ctx->gocache_len, raw_tmp);

    raw_tmp[0] = '\0';
    if (xdgc && xdgc[0] == '/') {
        size_t xl = strlen(xdgc);
        if (xl + 14 < sizeof(raw_tmp)) { memcpy(raw_tmp, xdgc, xl); memcpy(raw_tmp + xl, "/go/telemetry", 14); }
    } else if (home && home[0] == '/') {
        size_t hl = strlen(home);
        if (hl + 22 < sizeof(raw_tmp)) { memcpy(raw_tmp, home, hl); memcpy(raw_tmp + hl, "/.config/go/telemetry", 22); }
    }
    tr_set_safe_ignored_dir(ctx, ctx->gotelem_canon, &ctx->gotelem_len, raw_tmp);

    raw_tmp[0] = '\0';
    if (xdg && xdg[0] == '/') {
        size_t xl = strlen(xdg);
        if (xl + 16 < sizeof(raw_tmp)) { memcpy(raw_tmp, xdg, xl); memcpy(raw_tmp + xl, "/golangci-lint", 15); }
    } else if (home && home[0] == '/') {
        size_t hl = strlen(home);
        if (hl + 23 < sizeof(raw_tmp)) { memcpy(raw_tmp, home, hl); memcpy(raw_tmp + hl, "/.cache/golangci-lint", 22); }
    }
    tr_set_safe_ignored_dir(ctx, ctx->glint_cache_canon, &ctx->glint_cache_len, raw_tmp);

    raw_tmp[0] = '\0';
    if (home && home[0] == '/') {
        size_t hl = strlen(home);
        if (hl + 13 < sizeof(raw_tmp)) { memcpy(raw_tmp, home, hl); memcpy(raw_tmp + hl, "/.npm/_logs", 12); }
    }
    tr_set_safe_ignored_dir(ctx, ctx->npm_logs_canon, &ctx->npm_logs_len, raw_tmp);

    if (user && *user) {
        size_t ul = strlen(user);
        if (16 + ul < sizeof(ctx->hsperf_prefix)) {
            memcpy(ctx->hsperf_prefix, "/tmp/hsperfdata_", 16);
            memcpy(ctx->hsperf_prefix + 16, user, ul + 1);
            ctx->hsperf_len = 16 + ul;
        }
    }

    tr_tid_slot *rs = tr_tid_find(ctx, child, true);
    if (rs) rs->state = 1; /* expecting initial attach SIGSTOP */

    bool options_set = false;
    bool root_done = false;
    int  root_exit = 1;

    while (!root_done) {
        int st = 0;
        pid_t w = waitpid(-1, &st, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            if (errno == ECHILD) break;
            break;
        }
        if (WIFEXITED(st)) {
            if (w == child) { root_exit = WEXITSTATUS(st); root_done = true; }
            tr_tid_remove(ctx, w);
            continue;
        }
        if (WIFSIGNALED(st)) {
            if (w == child) { root_exit = 128 + WTERMSIG(st); root_done = true; }
            tr_tid_remove(ctx, w);
            continue;
        }
        if (WIFSTOPPED(st)) {
            int sig = WSTOPSIG(st);
            unsigned int ev = (unsigned int)(st >> 16);
            if (sig == (SIGTRAP | 0x80) && ev == 0) {
                tr_tid_slot *bs = tr_tid_find(ctx, w, false);
                if (bs && bs->state == 4) {
                    int64_t ret = -1;
#if defined(__x86_64__)
                    struct user_regs_struct bregs;
                    struct iovec biov = { &bregs, sizeof(bregs) };
                    if (ptrace(PTRACE_GETREGSET, w, (void *)NT_PRSTATUS, &biov) == 0) ret = (int64_t)bregs.rax;
#elif defined(__aarch64__)
                    struct user_pt_regs bregs;
                    struct iovec biov = { &bregs, sizeof(bregs) };
                    if (ptrace(PTRACE_GETREGSET, w, (void *)NT_PRSTATUS, &biov) == 0) ret = (int64_t)bregs.regs[0];
#endif
                    if (bs->bind_slot >= 0 && bs->bind_slot < 64) {
                        if (ret == 0) tr_ps_set(ctx, &ctx->bound_unix, ctx->bind_paths[bs->bind_slot], 1U);
                        ctx->bind_used[bs->bind_slot] = 0;
                        bs->bind_slot = -1;
                    }
                    bs->state = 2;
                }
                (void)ptrace(PTRACE_CONT, w, NULL, (void *)0);
                continue;
            }
            if (sig == SIGTRAP && ev != 0) {
                bool step_exit = false;
                if (ev == PTRACE_EVENT_SECCOMP) {
                    tr_tid_slot *ss = tr_tid_find(ctx, w, true);
                    if (!ss) { ctx->tid_overflow = true; tr_set_untraced(ctx, "TID_OVERFLOW"); }
                    step_exit = tr_handle_syscall(ctx, w, ss);
                } else if (ev == PTRACE_EVENT_FORK || ev == PTRACE_EVENT_VFORK || ev == PTRACE_EVENT_CLONE) {
                    unsigned long new_tid = 0;
                    if (ptrace(PTRACE_GETEVENTMSG, w, NULL, &new_tid) == 0 && new_tid > 0) {
                        tr_tid_slot *ns = tr_tid_find(ctx, (pid_t)new_tid, true);
                        if (!ns) { ctx->tid_overflow = true; tr_set_untraced(ctx, "TID_OVERFLOW"); }
                        else if (ns->state == 0) ns->state = 1;
                    }
                }
                (void)ptrace(step_exit ? PTRACE_SYSCALL : PTRACE_CONT, w, NULL, (void *)0);
                continue;
            }
            if (sig == SIGSTOP) {
                tr_tid_slot *ts = tr_tid_find(ctx, w, true);
                if (!ts) {
                    ctx->tid_overflow = true;
                    tr_set_untraced(ctx, "TID_OVERFLOW");
                    (void)ptrace(PTRACE_CONT, w, NULL, (void *)0);
                    continue;
                }
                if (ts->state == 0 || ts->state == 1) {
                    ts->state = 2; /* initial attach SIGSTOP consumed */
                    if (w == child && !options_set) {
                        long opts = PTRACE_O_TRACESECCOMP | PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK |
                                    PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL |
                                    PTRACE_O_TRACESYSGOOD;
                        if (ptrace(PTRACE_SETOPTIONS, w, NULL, (void *)opts) != 0) {
                            tr_set_untraced(ctx, "SETOPTIONS_FAIL");
                        }
                        options_set = true;
                    }
                    (void)ptrace(PTRACE_CONT, w, NULL, (void *)0);
                    continue;
                }
            }
            /* Real signal (SIGURG/SIGSEGV/SIGUSR1/SIGUSR2/SIGPIPE/etc.): forward faithfully! */
            (void)ptrace(PTRACE_CONT, w, NULL, (void *)(long)sig);
        }
    }

    if (root_done && root_exit == 0 && trace_dep_file && *trace_dep_file) {
        tr_write_report(ctx, trace_dep_file);
    }
    _exit(root_exit);

fallback_exec:
    if (workdir && *workdir && chdir(workdir) != 0) _exit(126);
    environ = (char **)envp;
    execvp(exec_prog, exec_argv);
    _exit(127);
#endif
}

/* ============================================================================
 * Host Environment Fingerprint (matches br_exec.c:build_merged_env allowlist)
 * ============================================================================ */
typedef struct { const char *k; const char *v; } tr_kv_ref;

static int cmp_kv_ref(const void *a, const void *b) {
    return strcmp(((const tr_kv_ref *)a)->k, ((const tr_kv_ref *)b)->k);
}

void br_trace_host_env_sha256(const br_kvmap *overlay, char out[65]) {
    br_sha256_ctx sha;
    br_sha256_init(&sha);
    br_sha256_update(&sha, "host-env-v1\n", 12);

    size_t cap = 64, len = 0;
    tr_kv_ref *arr = (tr_kv_ref *)malloc(cap * sizeof(tr_kv_ref));
    if (arr && environ) {
        for (char **e = environ; *e; e++) {
            const char *eq = strchr(*e, '=');
            if (!eq || eq == *e) continue;
            size_t kl = (size_t)(eq - *e);
            char kbuf[256];
            if (kl >= sizeof(kbuf)) continue;
            memcpy(kbuf, *e, kl);
            kbuf[kl] = '\0';
            if (strcmp(kbuf, "TMPDIR") == 0 || strcmp(kbuf, "TMP") == 0 || strcmp(kbuf, "TEMP") == 0) continue;
            if (!br_is_allowed_host_env(kbuf, eq + 1)) continue;
            if (overlay && br_kv_get(overlay, kbuf) != NULL) continue;
            if (len == cap) {
                cap *= 2;
                tr_kv_ref *na = (tr_kv_ref *)realloc(arr, cap * sizeof(tr_kv_ref));
                if (!na) break;
                arr = na;
            }
            arr[len].k = *e;
            arr[len].v = eq + 1;
            len++;
        }
        qsort(arr, len, sizeof(tr_kv_ref), cmp_kv_ref);
        for (size_t i = 0; i < len; i++) {
            br_sha256_update(&sha, arr[i].k, strlen(arr[i].k) + 1);
        }
    }
    free(arr);
    uint8_t digest[32];
    br_sha256_final(&sha, digest);
    br_hex_encode(digest, 32, out);
}

/* ============================================================================
 * Parent-Side Traced Cache Save, Lookup & Restore (C FFI Helpers)
 * ============================================================================ */

static int tr_hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *tr_unescape_field(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] == '\\' && i + 3 < n && s[i + 1] == 'x') {
            int hi = tr_hex_val(s[i + 2]), lo = tr_hex_val(s[i + 3]);
            if (hi >= 0 && lo >= 0) {
                out[o++] = (char)((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out[o++] = s[i];
    }
    out[o] = '\0';
    return out;
}

static bool tr_is_valid_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (int i = 0; i < 64; i++) {
        if (tr_hex_val(s[i]) < 0) return false;
    }
    return true;
}

static int tr_flock_acquire_local(const char *path, int timeout_ms) {
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    double end = br_now_ms() + (double)timeout_ms;
    for (;;) {
        if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
        if (errno != EWOULDBLOCK && errno != EINTR) { close(fd); return -1; }
        if (br_now_ms() >= end) { close(fd); return -1; }
        struct timespec ts = { 0, 5000000L };
        nanosleep(&ts, NULL);
    }
}

static bool tr_blob_has_secret(const uint8_t *raw, size_t len, const br_strlist *masks) {
    if (!raw || len == 0 || !masks || masks->len == 0) return false;
    for (size_t i = 0; i < masks->len; i++) {
        const char *m = masks->items[i];
        if (!m) continue;
        const char *p = m;
        while (*p) {
            const char *nl = strpbrk(p, "\r\n");
            size_t ll = nl ? (size_t)(nl - p) : strlen(p);
            while (ll > 0 && (*p == ' ' || *p == '\t')) { p++; ll--; }
            while (ll > 0 && (p[ll - 1] == ' ' || p[ll - 1] == '\t')) ll--;
            if (ll >= 3) {
                if (memmem(raw, len, p, ll) != NULL) return true;
                if (ll <= 4096) {
                    /* Also match JSON-escaped forms (e.g. JSON.stringify(secret) in $GITHUB_OUTPUT or JSON blobs). */
                    static const char jhx[16] = "0123456789abcdef";
                    char jesc[8200];
                    size_t ji = 0;
                    bool has_esc = false;
                    for (size_t k = 0; k < ll && ji + 6 < sizeof(jesc); k++) {
                        unsigned char ch = (unsigned char)p[k];
                        if (ch == '"' || ch == '\\') {
                            jesc[ji++] = '\\'; jesc[ji++] = (char)ch; has_esc = true;
                        } else if (ch == '\t') {
                            jesc[ji++] = '\\'; jesc[ji++] = 't'; has_esc = true;
                        } else if (ch == '\b') {
                            jesc[ji++] = '\\'; jesc[ji++] = 'b'; has_esc = true;
                        } else if (ch == '\f') {
                            jesc[ji++] = '\\'; jesc[ji++] = 'f'; has_esc = true;
                        } else if (ch < 0x20U) {
                            jesc[ji++] = '\\'; jesc[ji++] = 'u'; jesc[ji++] = '0'; jesc[ji++] = '0';
                            jesc[ji++] = jhx[ch >> 4]; jesc[ji++] = jhx[ch & 15U]; has_esc = true;
                        } else {
                            jesc[ji++] = (char)ch;
                        }
                    }
                    if (has_esc && ji >= 3 && memmem(raw, len, jesc, ji) != NULL) return true;
                }
                if (ll >= 6 && ll <= 4096) {
                    char b64[6000];
                    size_t bl = br_base64_encode((const uint8_t *)p, ll, b64, sizeof(b64));
                    if (bl > 4) bl -= 2;
                    if (bl >= 6 && memmem(raw, len, b64, bl) != NULL) return true;
                }
            }
            if (!nl) break;
            p = nl + 1;
        }
    }
    return false;
}

static bool tr_jval_has_secret(const br_jval *v, const br_strlist *masks) {
    if (!v || !masks || masks->len == 0) return false;
    if (v->type == BR_J_STR) {
        return v->sval && tr_blob_has_secret((const uint8_t *)v->sval, v->slen, masks);
    }
    if (v->type == BR_J_ARR) {
        for (size_t i = 0; i < v->len; i++) {
            if (tr_jval_has_secret(v->items[i], masks)) return true;
        }
    } else if (v->type == BR_J_OBJ) {
        for (size_t i = 0; i < v->len; i++) {
            if (v->keys && v->keys[i] && tr_blob_has_secret((const uint8_t *)v->keys[i], strlen(v->keys[i]), masks)) return true;
            if (tr_jval_has_secret(v->items[i], masks)) return true;
        }
    }
    return false;
}

static bool tr_store_blob_locked(const char *cache_dir, const uint8_t *raw, size_t len, char out_sha[65]) {
    br_sha256_hex(raw, len, out_sha);
    char blobs_dir[4096], dst[4096], tmp[4096], rnd[16];
    br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
    br_path_join(dst, sizeof(dst), blobs_dir, out_sha);
    if (br_file_exists(dst)) return true;
    br_random_hex(rnd, 6);
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%s", dst, rnd) >= (int)sizeof(tmp)) return false;
    if (!br_write_file_private(tmp, raw, len)) { (void)unlink(tmp); return false; }
    if (rename(tmp, dst) != 0) {
        (void)unlink(tmp);
        return br_file_exists(dst);
    }
    return true;
}

typedef struct {
    char    *rel;
    char     sha[65];
    uint32_t mode;
} tr_art_file;

typedef struct {
    tr_art_file *files;
    size_t       flen, fcap;
    char       **dirs;
    size_t       dlen, dcap;
    uint64_t     total_bytes;
    bool         overflow;
    bool         secret_hit;
    bool         symlink_hit;
    bool         contains_ws;
} tr_art_bag;

static void tr_art_bag_free(tr_art_bag *b) {
    for (size_t i = 0; i < b->flen; i++) free(b->files[i].rel);
    free(b->files);
    for (size_t i = 0; i < b->dlen; i++) free(b->dirs[i]);
    free(b->dirs);
    memset(b, 0, sizeof(*b));
}

static bool tr_art_bag_has_file(const tr_art_bag *b, const char *rel) {
    for (size_t i = 0; i < b->flen; i++) if (strcmp(b->files[i].rel, rel) == 0) return true;
    return false;
}

static bool tr_art_bag_has_dir(const tr_art_bag *b, const char *rel) {
    for (size_t i = 0; i < b->dlen; i++) if (strcmp(b->dirs[i], rel) == 0) return true;
    return false;
}

static void tr_art_collect_path(
    tr_art_bag *bag, const char *ws_canon, const char *cache_dir,
    const char *rel, const br_strlist *masks, bool recurse_dir, int depth
) {
    if (bag->overflow || bag->secret_hit || bag->symlink_hit || depth > 64) return;
    char full[4096];
    if (!br_resolve_confined_path(ws_canon, rel, full, sizeof(full))) return;
    struct stat st;
    if (lstat(full, &st) != 0) return; /* ephemeral file deleted before step exit */
    if (S_ISLNK(st.st_mode)) { bag->symlink_hit = true; return; }
    if (S_ISDIR(st.st_mode)) {
        if (!tr_art_bag_has_dir(bag, rel)) {
            if (bag->dlen >= TR_MAX_ART_DIRS) { bag->overflow = true; return; }
            if (bag->dlen == bag->dcap) {
                size_t nc = bag->dcap ? bag->dcap * 2 : 32;
                char **nd = (char **)realloc(bag->dirs, nc * sizeof(char *));
                if (!nd) { bag->overflow = true; return; }
                bag->dirs = nd; bag->dcap = nc;
            }
            bag->dirs[bag->dlen++] = br_strdup(rel);
        }
        if (recurse_dir) {
            int dfd = open(full, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (dfd < 0) return;
            DIR *d = fdopendir(dfd);
            if (!d) { close(dfd); return; }
            struct dirent *de;
            while ((de = readdir(d)) != NULL && !bag->overflow && !bag->secret_hit && !bag->symlink_hit) {
                if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
                char crel[4096];
                if (snprintf(crel, sizeof(crel), "%s/%s", rel, de->d_name) >= (int)sizeof(crel)) {
                    bag->overflow = true; break;
                }
                tr_art_collect_path(bag, ws_canon, cache_dir, crel, masks, true, depth + 1);
            }
            closedir(d);
        }
        return;
    }
    if (!S_ISREG(st.st_mode)) { bag->symlink_hit = true; return; }
    if (tr_art_bag_has_file(bag, rel)) return;
    if (bag->flen >= TR_MAX_ART_FILES || (uint64_t)st.st_size > TR_MAX_ART_BYTES ||
        bag->total_bytes + (uint64_t)st.st_size > TR_MAX_ART_BYTES) {
        bag->overflow = true;
        return;
    }
    size_t rlen = 0;
    char *raw = br_read_file_safe_regular(full, (size_t)TR_MAX_ART_BYTES, &rlen);
    if (!raw) { bag->overflow = true; return; }
    if (tr_blob_has_secret((const uint8_t *)raw, rlen, masks)) {
        free(raw);
        bag->secret_hit = true;
        return;
    }
    size_t wsl = strlen(ws_canon);
    if (wsl >= 4 && rlen >= wsl && memmem(raw, rlen, ws_canon, wsl) != NULL) {
        bag->contains_ws = true;
    }
    char sha[65];
    bool ok = tr_store_blob_locked(cache_dir, (const uint8_t *)raw, rlen, sha);
    free(raw);
    if (!ok) { bag->overflow = true; return; }
    if (bag->flen == bag->fcap) {
        size_t nc = bag->fcap ? bag->fcap * 2 : 64;
        tr_art_file *nf = (tr_art_file *)realloc(bag->files, nc * sizeof(tr_art_file));
        if (!nf) { bag->overflow = true; return; }
        bag->files = nf; bag->fcap = nc;
    }
    bag->files[bag->flen].rel = br_strdup(rel);
    memcpy(bag->files[bag->flen].sha, sha, 65);
    bag->files[bag->flen].mode = (uint32_t)(st.st_mode & 0777U);
    bag->flen++;
    bag->total_bytes += rlen;
}

static bool tr_expand_path_delta_ok(const char *cache_dir, const char *raw_p, const char *workspace) {
    if (!raw_p || !*raw_p) return false;
    char exp[4096];
    const char *pfx = "$$BLOODRUN_CACHE";
    size_t pl = strlen(pfx);
    if (strncmp(raw_p, pfx, pl) == 0 && (raw_p[pl] == '\0' || raw_p[pl] == '/')) {
        if (snprintf(exp, sizeof(exp), "%s%s", cache_dir, raw_p + pl) >= (int)sizeof(exp)) return false;
    } else {
        if (snprintf(exp, sizeof(exp), "%s", raw_p) >= (int)sizeof(exp)) return false;
    }
    if (exp[0] == '/' || !workspace || !*workspace) return br_dir_exists(exp);
    char conf[4096];
    if (!br_resolve_confined_path(workspace, exp, conf, sizeof(conf))) return false;
    return br_dir_exists(conf);
}

static bool tr_restore_manifest_artifacts(const char *cache_dir, const br_jval *j, const char *restore_ws, bool *out_any) {
    if (out_any) *out_any = false;
    const br_jval *dirs = br_json_get(j, "dirs");
    const br_jval *arts = br_json_get(j, "artifacts");
    if (dirs && dirs->type == BR_J_ARR) {
        for (size_t i = 0; i < dirs->len; i++) {
            const br_jval *d = dirs->items[i];
            if (!d || d->type != BR_J_STR || !d->sval || !*d->sval) return false;
            char dst[4096];
            if (!br_resolve_confined_path(restore_ws, d->sval, dst, sizeof(dst))) return false;
            if (!br_mkdir_p(dst)) return false;
            if (out_any) *out_any = true;
        }
    }
    if (arts && arts->type == BR_J_ARR) {
        for (size_t i = 0; i < arts->len; i++) {
            const br_jval *a = arts->items[i];
            if (!a || a->type != BR_J_OBJ) return false;
            const char *ap = br_json_str(a, "path", "");
            const char *ash = br_json_str(a, "sha256", "");
            uint32_t mode = (uint32_t)br_json_num(a, "mode", 0) & 0777U;
            if (!*ap || !tr_is_valid_hex64(ash)) return false;
            char dst[4096], src[4096], blobs_dir[4096];
            if (!br_resolve_confined_path(restore_ws, ap, dst, sizeof(dst))) return false;
            br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
            br_path_join(src, sizeof(src), blobs_dir, ash);
            char parent[4096];
            snprintf(parent, sizeof(parent), "%s", dst);
            char *sl = strrchr(parent, '/');
            if (sl && sl != parent) { *sl = '\0'; if (!br_mkdir_p(parent)) return false; }
            if (!br_copy_file_fast(src, dst, false)) return false;
            if (mode != 0) (void)chmod(dst, (mode_t)mode);
            if (out_any) *out_any = true;
        }
    }
    return true;
}

static bool tr_debug_enabled(void) {
    const char *v = getenv("BLOODRUN_TRACE_DEBUG");
    return v && v[0] == '1';
}

static void tr_debug_miss(const char *key, const char *why, const char *detail) {
    if (!tr_debug_enabled()) return;
    if (why && strcmp(why, "SAVE_UNTRACED") == 0 && detail && detail[0]) {
        bool safe = true;
        size_t i = 0;
        for (; detail[i] && i < 40; i++) {
            char ch = detail[i];
            if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_')) { safe = false; break; }
        }
        if (safe && detail[i] == '\0') {
            fprintf(stderr, "[bloodrun:trace-miss] %.12s %s:%s\n", key ? key : "", why, detail);
            return;
        }
    }
    fprintf(stderr, "[bloodrun:trace-miss] %.12s %s\n", key ? key : "", why ? why : "");
}

/* ---- Verify all deps in manifest against live check_ws ---- */
/* Linux-only safe relative path join inside canonical workspace root `check_ws_canon`.
 * Unlike Windows-safe br_resolve_confined_path, permits ':' in Linux path components
 * (e.g. Vite/Vitest probing `node_modules/node:vm`), while strictly rejecting absolute paths,
 * backslashes, control chars, `..` traversal, and escaping ancestor symlinks. */
static bool tr_join_ws_rel_linux(const char *ws_canon, const char *rel, char *out, size_t cap) {
    if (!ws_canon || ws_canon[0] != '/' || !rel || !rel[0] || !out || cap < 2) return false;
    if (strcmp(rel, ".") == 0) {
        size_t wl = strlen(ws_canon);
        if (wl >= cap) return false;
        memcpy(out, ws_canon, wl + 1);
        return true;
    }
    if (rel[0] == '/') return false;
    size_t wl = strlen(ws_canon);
    while (wl > 1 && ws_canon[wl - 1] == '/') wl--;
    if (wl + 1 >= cap) return false;
    memcpy(out, ws_canon, wl);
    size_t pos = wl;
    const char *p = rel;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *s = p;
        while (*p && *p != '/') {
            unsigned char ch = (unsigned char)*p;
            if (ch < 0x20 || ch == 0x7f || ch == '\\') return false;
            p++;
        }
        size_t n = (size_t)(p - s);
        if (n == 1 && s[0] == '.') continue;
        if (n == 2 && s[0] == '.' && s[1] == '.') return false;
        if (pos + 1 + n >= cap) return false;
        if (pos > 1 || out[0] != '/') out[pos++] = '/';
        memcpy(out + pos, s, n);
        pos += n;
        out[pos] = '\0';
        /* Check intermediate ancestors (not final leaf, which may be a symlink dep itself). */
        if (*p == '/') {
            struct stat ast;
            if (lstat(out, &ast) == 0 && S_ISLNK(ast.st_mode)) {
                char resolved[4096];
                if (!realpath(out, resolved)) return false;
                if (strncmp(resolved, ws_canon, wl) != 0 ||
                    (resolved[wl] != '\0' && resolved[wl] != '/')) {
                    return false;
                }
            }
        }
    }
    out[pos] = '\0';
    return pos > 0;
}

static bool tr_verify_manifest_deps(const char *key, const br_jval *deps, const char *check_ws_canon) {
    if (!deps || deps->type != BR_J_ARR) return false;
    for (size_t i = 0; i < deps->len; i++) {
        const br_jval *d = deps->items[i];
        if (!d || d->type != BR_J_OBJ) return false;
        const char *t = br_json_str(d, "t", "");
        const char *sc = br_json_str(d, "sc", "W");
        const char *p = br_json_str(d, "p", "");
        if (!t[0] || !p[0]) return false;

        char full[4096];
        if (sc[0] == 'W') {
            if (!tr_join_ws_rel_linux(check_ws_canon, p, full, sizeof(full))) {
                tr_debug_miss(key, "CONFINED", p);
                return false;
            }
        } else {
            if (p[0] != '/') return false;
            snprintf(full, sizeof(full), "%s", p);
        }

        if (t[0] == 'F') {
            struct stat st;
            if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) { tr_debug_miss(key, "F_STAT", p); return false; }
            uint32_t want_m = (uint32_t)br_json_num(d, "m", 0) & 0777U;
            /* Check owner rwx, group rx, other rwx (0757U): ignores only the group-write bit (0020)
             * that differs between umask 0002 (UPG) and umask 0022 isolated workspace copies, while
             * still invalidating executable or confidentiality mode changes (e.g. 0600 -> 0644). */
            if (((uint32_t)st.st_mode & 0757U) != (want_m & 0757U)) { tr_debug_miss(key, "F_MODE", p); return false; }
            const char *want_h = br_json_str(d, "h", "");
            char cur_h[65];
            if (!br_sha256_file(full, cur_h) || strcmp(cur_h, want_h) != 0) {
                tr_debug_miss(key, "F_HASH", p);
                return false;
            }
        } else if (t[0] == 'D') {
            struct stat st;
            if (lstat(full, &st) != 0 || !S_ISDIR(st.st_mode)) { tr_debug_miss(key, "D_STAT", p); return false; }
            const char *want_h = br_json_str(d, "h", "");
            char cur_h[65];
            if (!br_hash_dir_listing_ex(full, NULL, sc[0] == 'E' && strstr(full, "/lib/python") != NULL, cur_h) || strcmp(cur_h, want_h) != 0) {
                tr_debug_miss(key, "D_HASH", p);
                return false;
            }
        } else if (t[0] == 'K') {
            struct stat st;
            if (lstat(full, &st) != 0) { tr_debug_miss(key, "K_STAT", p); return false; }
            const char *want_k = br_json_str(d, "k", "");
            char cur_k = S_ISDIR(st.st_mode) ? 'D' : (S_ISREG(st.st_mode) ? 'F' : 'O');
            uint32_t want_m = (uint32_t)br_json_num(d, "m", 0) & 0777U;
            /* Directories compare owner rwx (0700U) because mkdtemp() repo roots are 0700 while
             * isolated workspace copies are created with 0755/0775; non-directories use 0757U. */
            uint32_t mode_mask = (cur_k == 'D') ? 0700U : 0757U;
            if (cur_k != want_k[0] || ((uint32_t)st.st_mode & mode_mask) != (want_m & mode_mask)) {
                tr_debug_miss(key, "K_MISMATCH", p);
                return false;
            }
        } else if (t[0] == 'L') {
            struct stat st;
            if (lstat(full, &st) != 0 || !S_ISLNK(st.st_mode)) { tr_debug_miss(key, "L_STAT", p); return false; }
            char target[4096];
            ssize_t tn = readlink(full, target, sizeof(target) - 1);
            if (tn < 0) return false;
            target[tn] = '\0';
            const char *want_tgt = br_json_str(d, "tgt", "");
            if (strcmp(target, want_tgt) != 0) { tr_debug_miss(key, "L_TGT", p); return false; }
        } else if (t[0] == 'M') {
            struct stat st;
            if (lstat(full, &st) == 0) { tr_debug_miss(key, "M_NOW_EXISTS", p); return false; }
            if (errno != ENOENT && errno != ENOTDIR) { tr_debug_miss(key, "M_ERR", p); return false; }
        } else if (t[0] == 'E') {
            struct stat st;
            if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) { tr_debug_miss(key, "E_STAT", p); return false; }
            uint64_t want_sz = (uint64_t)strtoull(br_json_str(d, "sz", "0"), NULL, 10);
            if ((uint64_t)st.st_size != want_sz) { tr_debug_miss(key, "E_SIZE", p); return false; }
            const char *want_h = br_json_str(d, "h", "");
            bool racy = br_json_bool(d, "rc", true);
            bool meta_only = (want_h[0] == '\0');
            bool fast_ok = false;
            if (!racy && (meta_only || want_sz > TR_EXT_FAST_MIN_SZ)) {
                uint64_t want_dev = (uint64_t)strtoull(br_json_str(d, "dev", "0"), NULL, 10);
                uint64_t want_ino = (uint64_t)strtoull(br_json_str(d, "ino", "0"), NULL, 10);
                int64_t want_mt   = (int64_t)strtoll(br_json_str(d, "mt", "0"), NULL, 10);
                int64_t want_ct   = (int64_t)strtoll(br_json_str(d, "ct", "0"), NULL, 10);
                int64_t cur_mt = (int64_t)st.st_mtim.tv_sec * 1000000000LL + (int64_t)st.st_mtim.tv_nsec;
                int64_t cur_ct = (int64_t)st.st_ctim.tv_sec * 1000000000LL + (int64_t)st.st_ctim.tv_nsec;
                if ((uint64_t)st.st_dev == want_dev && (uint64_t)st.st_ino == want_ino &&
                    cur_mt == want_mt && cur_ct == want_ct) {
                    fast_ok = true;
                }
            }
            if (!fast_ok) {
                if (meta_only) { tr_debug_miss(key, "E_META", p); return false; }
                char cur_h[65];
                if (!br_sha256_file(full, cur_h) || strcmp(cur_h, want_h) != 0) {
                    tr_debug_miss(key, "E_HASH", p);
                    return false;
                }
            }
        } else {
            return false;
        }
    }
    return true;
}

/* ---- FFI: br_trace_lookup_json / br_trace_restore_json / br_trace_save_json ---- */
char *br_trace_host_env_sig_json(const char *env_json, size_t env_len) {
    br_kvmap env; br_kv_init(&env);
    br_jval *j = br_json_parse(env_json, env_len);
    if (j && j->type == BR_J_OBJ) {
        for (size_t i = 0; i < j->len; i++) {
            if (j->keys && j->keys[i] && j->items[i] && j->items[i]->type == BR_J_STR) {
                br_kv_set(&env, j->keys[i], j->items[i]->sval);
            }
        }
    }
    br_json_free(j);
    char hex[65];
    br_trace_host_env_sha256(&env, hex);
    br_kv_free(&env);
    return br_strdup(hex);
}

char *br_trace_lookup_json(const char *req_json, size_t req_len) {
    br_jval *req = br_json_parse(req_json, req_len);
    if (!req || req->type != BR_J_OBJ) { br_json_free(req); return br_strdup("{\"hit\":false}"); }

    const char *cache_dir  = br_json_str(req, "cache_dir", "");
    const char *key        = br_json_str(req, "key", "");
    const char *check_ws   = br_json_str(req, "check_ws", "");
    const char *restore_ws = br_json_str(req, "restore_ws", "");
    const char *github_sha = br_json_str(req, "github_sha", "");
    const char *event_sha  = br_json_str(req, "event_sha", "");

    if (!*cache_dir || !tr_is_valid_hex64(key) || !*check_ws) {
        br_json_free(req);
        return br_strdup("{\"hit\":false}");
    }

    char mdir[4096], mpath[4096];
    br_path_join(mdir, sizeof(mdir), cache_dir, "traced-steps");
    snprintf(mpath, sizeof(mpath), "%s/%s.json", mdir, key);

    size_t mlen = 0;
    char *mraw = br_read_file_safe_regular(mpath, 32U * 1024U * 1024U, &mlen);
    if (!mraw) { br_json_free(req); return br_strdup("{\"hit\":false}"); }

    br_jval *man = br_json_parse(mraw, mlen);
    free(mraw);
    if (!man || man->type != BR_J_OBJ) {
        br_json_free(man); br_json_free(req);
        return br_strdup("{\"hit\":false}");
    }

    /* 1. Verify GITHUB_SHA if step read a file mentioning GITHUB_SHA */
    if (br_json_bool(man, "needs_sha", false)) {
        const char *stored_sha = br_json_str(man, "github_sha", "");
        if (strcmp(stored_sha, github_sha) != 0) {
            tr_debug_miss(key, "GITHUB_SHA", stored_sha);
            br_json_free(man); br_json_free(req);
            return br_strdup("{\"hit\":false}");
        }
    }
    /* 1b. Verify event payload SHA if step opened GITHUB_EVENT_PATH */
    if (br_json_bool(man, "needs_event_sha", false)) {
        const char *stored_ev = br_json_str(man, "event_sha", "");
        if (strcmp(stored_ev, event_sha) != 0) {
            tr_debug_miss(key, "EVENT_SHA", stored_ev);
            br_json_free(man); br_json_free(req);
            return br_strdup("{\"hit\":false}");
        }
    }

    char check_canon[4096];
    const char *cw = realpath(check_ws, check_canon) ? check_canon : check_ws;

    /* 2. Verify workspace path if captured artifacts embed workspace path */
    if (br_json_bool(man, "arts_contain_ws", false)) {
        const char *stored_ws = br_json_str(man, "stored_ws", "");
        const char *target_ws = (*restore_ws) ? restore_ws : cw;
        char tcanon[4096];
        const char *tw = realpath(target_ws, tcanon) ? tcanon : target_ws;
        if (strcmp(stored_ws, tw) != 0) {
            tr_debug_miss(key, "WS_PATH_EMBED", stored_ws);
            br_json_free(man); br_json_free(req);
            return br_strdup("{\"hit\":false}");
        }
    }

    /* 3. Verify path_delta directories exist */
    const br_jval *pd = br_json_get(man, "path_delta");
    if (pd && pd->type == BR_J_ARR) {
        for (size_t i = 0; i < pd->len; i++) {
            if (!pd->items[i] || pd->items[i]->type != BR_J_STR ||
                !tr_expand_path_delta_ok(cache_dir, pd->items[i]->sval, cw)) {
                tr_debug_miss(key, "PATH_DELTA", pd->items[i] ? pd->items[i]->sval : "");
                br_json_free(man); br_json_free(req);
                return br_strdup("{\"hit\":false}");
            }
        }
    }

    /* 4. Verify all artifact blobs exist */
    const br_jval *arts = br_json_get(man, "artifacts");
    const br_jval *dirs = br_json_get(man, "dirs");
    bool has_outputs = (arts && arts->type == BR_J_ARR && arts->len > 0) ||
                       (dirs && dirs->type == BR_J_ARR && dirs->len > 0);
    if (arts && arts->type == BR_J_ARR) {
        char blobs_dir[4096];
        br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
        for (size_t i = 0; i < arts->len; i++) {
            const br_jval *a = arts->items[i];
            if (!a || a->type != BR_J_OBJ) { br_json_free(man); br_json_free(req); return br_strdup("{\"hit\":false}"); }
            const char *ash = br_json_str(a, "sha256", "");
            if (!tr_is_valid_hex64(ash)) { br_json_free(man); br_json_free(req); return br_strdup("{\"hit\":false}"); }
            char bp[4096];
            br_path_join(bp, sizeof(bp), blobs_dir, ash);
            if (!br_file_exists(bp)) {
                tr_debug_miss(key, "MISSING_BLOB", ash);
                br_json_free(man); br_json_free(req);
                return br_strdup("{\"hit\":false}");
            }
        }
    }

    /* 5. Verify EVERY traced dependency against live disk */
    if (!tr_verify_manifest_deps(key, br_json_get(man, "deps"), cw)) {
        br_json_free(man); br_json_free(req);
        return br_strdup("{\"hit\":false}");
    }

    /* 6. Restore artifacts directly in C if restore_ws provided */
    bool restored_any = false;
    bool needs_restore = false;
    if (has_outputs) {
        if (*restore_ws) {
            if (!tr_restore_manifest_artifacts(cache_dir, man, restore_ws, &restored_any)) {
                br_json_free(man); br_json_free(req);
                return br_strdup("{\"hit\":false,\"restore_error\":true}");
            }
        } else {
            needs_restore = true;
        }
    }

    br_strbuf out; br_sb_init(&out);
    br_sb_append_fmt(&out, "{\"hit\":true,\"needs_restore\":%s,\"restored_any\":%s,\"is_terminal\":%s,\"exit_code\":%d,\"env_delta\":",
                     needs_restore ? "true" : "false",
                     restored_any ? "true" : "false",
                     br_json_bool(man, "is_terminal", false) ? "true" : "false",
                     (int)br_json_num(man, "exit_code", 0));
    const br_jval *ev = br_json_get(man, "env_delta");
    if (ev && ev->type == BR_J_OBJ) br_json_serialize(ev, &out); else br_sb_append_str(&out, "{}");
    br_sb_append_str(&out, ",\"path_delta\":");
    if (pd && pd->type == BR_J_ARR) br_json_serialize(pd, &out); else br_sb_append_str(&out, "[]");
    br_sb_append_str(&out, ",\"outputs\":");
    const br_jval *ov = br_json_get(man, "outputs");
    if (ov && ov->type == BR_J_OBJ) br_json_serialize(ov, &out); else br_sb_append_str(&out, "{}");
    br_sb_append_str(&out, ",\"summary\":");
    const br_jval *sv = br_json_get(man, "summary");
    if (sv && sv->type == BR_J_STR) br_sb_append_json_str(&out, sv->sval, sv->slen); else br_sb_append_str(&out, "\"\"");
    br_sb_append_str(&out, ",\"log\":");
    const br_jval *lv = br_json_get(man, "log");
    if (lv && lv->type == BR_J_STR) br_sb_append_json_str(&out, lv->sval, lv->slen); else br_sb_append_str(&out, "\"\"");
    br_sb_append_char(&out, '}');

    br_json_free(man);
    br_json_free(req);
    return br_sb_take(&out);
}

bool br_trace_restore_manifest(const char *cache_dir, const char *key, const char *restore_ws) {
    if (!cache_dir || !*cache_dir || !tr_is_valid_hex64(key) || !restore_ws || !*restore_ws) return false;
    char mdir[4096], mpath[4096];
    br_path_join(mdir, sizeof(mdir), cache_dir, "traced-steps");
    snprintf(mpath, sizeof(mpath), "%s/%s.json", mdir, key);
    size_t mlen = 0;
    char *mraw = br_read_file_safe_regular(mpath, 32U * 1024U * 1024U, &mlen);
    if (!mraw) return false;
    br_jval *man = br_json_parse(mraw, mlen);
    free(mraw);
    if (!man || man->type != BR_J_OBJ) { br_json_free(man); return false; }
    bool any = false;
    bool ok = tr_restore_manifest_artifacts(cache_dir, man, restore_ws, &any);
    br_json_free(man);
    return ok;
}

static bool tr_is_immutable_ext_path(const char *p, const char *cache_dir) {
    if (!p || p[0] != '/') return false;
    /* Mutable Python site-packages/dist-packages and toolchain bin/ entry-point scripts (modified in-place by
     * `pip install` inside toolchains) must always be content-hashed (SHA-256) rather than using mtime/ino metadata. */
    if (strstr(p, "/site-packages/") != NULL || strstr(p, "/dist-packages/") != NULL ||
        (strstr(p, "/toolchains/python") != NULL && strstr(p, "/bin/") != NULL)) {
        return false;
    }
    if (tr_path_prefix_eq(p, "/usr", 4) || tr_path_prefix_eq(p, "/lib", 4) ||
        tr_path_prefix_eq(p, "/lib64", 6) || tr_path_prefix_eq(p, "/bin", 4) ||
        tr_path_prefix_eq(p, "/sbin", 5) || tr_path_prefix_eq(p, "/opt", 4)) {
        return true;
    }
    if (cache_dir && *cache_dir) {
        char tc[4096];
        br_path_join(tc, sizeof(tc), cache_dir, "toolchains");
        if (tr_path_prefix_eq(p, tc, strlen(tc))) return true;
    }
    if (strstr(p, "/.m2/repository/") != NULL) return true;
    if (strstr(p, "/go/pkg/mod/") != NULL) return true;
    if (strstr(p, "/.local/bin/") != NULL) return true;
    if (strstr(p, "/.local/share/uv/") != NULL) return true;
    if (strstr(p, "/.cache/uv/") != NULL) return true;
    if (strstr(p, "/.rustup/") != NULL) return true;
    if (strstr(p, "/.cargo/registry/") != NULL) return true;
    return false;
}

static void tr_sb_append_bucket(br_strbuf *dst, const br_strbuf *src, size_t *cnt) {
    if (src->len == 0) return;
    if (*cnt > 0) br_sb_append_char(dst, ',');
    br_sb_append(dst, src->data, src->len);
    (*cnt)++;
}

char *br_trace_save_json(const char *req_json, size_t req_len) {
    br_jval *req = br_json_parse(req_json, req_len);
    if (!req || req->type != BR_J_OBJ) { br_json_free(req); return br_strdup("{\"saved\":false}"); }

    const char *cache_dir      = br_json_str(req, "cache_dir", "");
    const char *key            = br_json_str(req, "key", "");
    const char *term_key       = br_json_str(req, "term_key", "");
    bool        is_terminal    = br_json_bool(req, "is_terminal", false);
    const char *trace_dep_file = br_json_str(req, "trace_dep_file", "");
    const char *workspace      = br_json_str(req, "workspace", "");
    const char *github_sha     = br_json_str(req, "github_sha", "");
    const char *event_sha      = br_json_str(req, "event_sha", "");
    bool        force_needs_ev = br_json_bool(req, "force_needs_ev", false);

    if (!*cache_dir || !tr_is_valid_hex64(key) || !*trace_dep_file || !*workspace) {
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    size_t rlen = 0;
    const size_t max_report_bytes = 32U * 1024U * 1024U;
    char *raw = br_read_file_safe_regular(trace_dep_file, max_report_bytes + 1U, &rlen);
    if (!raw || rlen > max_report_bytes) {
        free(raw);
        tr_debug_miss(key, raw ? "SAVE_REPORT_TRUNC" : "SAVE_NO_DEP_FILE", trace_dep_file);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    /* Fast-bail on UNTRACED report (first line is OK\t0) without hashing a single file! */
    if (rlen >= 4 && memcmp(raw, "OK\t0", 4) == 0) {
        char untraced_why[128] = {0};
        const char *u = strstr(raw, "UNTRACED\t");
        if (u) {
            u += 9;
            size_t ui = 0;
            while (u[ui] && u[ui] != '\n' && ui + 1 < sizeof(untraced_why)) { untraced_why[ui] = u[ui]; ui++; }
            untraced_why[ui] = '\0';
        }
        tr_debug_miss(key, "SAVE_UNTRACED", untraced_why);
        free(raw);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    char ws_canon[4096];
    const char *wsc = realpath(workspace, ws_canon) ? ws_canon : workspace;

    bool ok_trace = false;
    bool saw_end = false;
    bool needs_sha = false;
    bool needs_event_sha = force_needs_ev;
    bool del_pre = false;
    bool sym_out = false;
    char untraced_why[128] = {0};

    br_strlist w_paths, t_paths, p_paths, masks;
    br_sl_init(&w_paths); br_sl_init(&t_paths); br_sl_init(&p_paths); br_sl_init(&masks);
    const br_jval *mj = br_json_get(req, "masks");
    if (mj && mj->type == BR_J_ARR) {
        for (size_t i = 0; i < mj->len; i++) {
            if (mj->items[i] && mj->items[i]->type == BR_J_STR) br_sl_push(&masks, mj->items[i]->sval);
        }
    }

    /* 4 priority buckets for fail-fast cache verification on real code changes:
     * 1) workspace source F:, 2) workspace D/L/K/M, 3) node_modules F:, 4) external E/D/L/K/M */
    br_strbuf b_ws_src, b_ws_meta, b_ws_nm, b_ext;
    br_sb_init_cap(&b_ws_src, 2048);
    br_sb_init_cap(&b_ws_meta, 2048);
    br_sb_init_cap(&b_ws_nm, 4096);
    br_sb_init_cap(&b_ext, 4096);
    size_t ws_file_count = 0;

    size_t pos = 0;
    while (pos < rlen) {
        size_t ls = pos;
        while (pos < rlen && raw[pos] != '\n') pos++;
        size_t ll = pos - ls;
        if (pos < rlen) pos++;
        if (ll == 0) continue;

        const char *f[10];
        size_t fl[10];
        int nf = 0;
        size_t p = ls, end = ls + ll;
        while (p <= end && nf < 10) {
            size_t fs = p;
            while (p < end && raw[p] != '\t') p++;
            f[nf] = raw + fs;
            fl[nf] = p - fs;
            nf++;
            if (p < end) p++; else break;
        }
        if (nf < 2) continue;

        if (fl[0] == 2 && memcmp(f[0], "OK", 2) == 0) {
            ok_trace = (fl[1] == 1 && f[1][0] == '1');
        } else if (fl[0] == 3 && memcmp(f[0], "END", 3) == 0) {
            saw_end = (fl[1] == 1 && f[1][0] == '1');
        } else if (fl[0] == 8 && memcmp(f[0], "UNTRACED", 8) == 0) {
            size_t cp = fl[1] < sizeof(untraced_why) - 1 ? fl[1] : sizeof(untraced_why) - 1;
            memcpy(untraced_why, f[1], cp);
            untraced_why[cp] = '\0';
        } else if (fl[0] == 9 && memcmp(f[0], "NEEDS_SHA", 9) == 0) {
            needs_sha = (fl[1] == 1 && f[1][0] == '1');
        } else if (fl[0] == 8 && memcmp(f[0], "NEEDS_EV", 8) == 0) {
            if (fl[1] == 1 && f[1][0] == '1') needs_event_sha = true;
        } else if (fl[0] == 7 && memcmp(f[0], "DEL_PRE", 7) == 0) {
            del_pre = (fl[1] == 1 && f[1][0] == '1');
        } else if (fl[0] == 7 && memcmp(f[0], "SYM_OUT", 7) == 0) {
            sym_out = (fl[1] == 1 && f[1][0] == '1');
        } else if (fl[0] == 1 && f[0][0] == 'F' && nf >= 4) {
            char *up = tr_unescape_field(f[1], fl[1]);
            char *uh = tr_unescape_field(f[2], fl[2]);
            char *um = tr_unescape_field(f[3], fl[3]);
            if (up && uh && um) {
                char hex[65];
                bool have_h = false;
                bool in_nm = tr_rel_in_node_modules(up);
                if (tr_is_valid_hex64(uh)) {
                    memcpy(hex, uh, 65);
                    have_h = true;
                } else if (strcmp(uh, "-") == 0) {
                    char full[4096];
                    if (br_resolve_confined_path(wsc, up, full, sizeof(full))) {
                        bool fsha = false;
                        if (tr_hash_file_and_scan(full, !in_nm, hex, &fsha)) {
                            if (fsha) needs_sha = true;
                            have_h = true;
                        }
                    }
                }
                if (have_h) {
                    unsigned long mode = strtoul(um, NULL, 8);
                    br_strbuf *b = in_nm ? &b_ws_nm : &b_ws_src;
                    if (b->len > 0) br_sb_append_char(b, ',');
                    ws_file_count++;
                    br_sb_append_str(b, "{\"t\":\"F\",\"sc\":\"W\",\"p\":");
                    br_sb_append_json_str(b, up, strlen(up));
                    br_sb_append_str(b, ",\"h\":");
                    br_sb_append_json_str(b, hex, 64);
                    br_sb_append_fmt(b, ",\"m\":%lu}", mode & 0777UL);
                } else {
                    ok_trace = false;
                    snprintf(untraced_why, sizeof(untraced_why), "HASH_FAIL_WS");
                }
            }
            free(up); free(uh); free(um);
        } else if (fl[0] == 1 && f[0][0] == 'D' && nf >= 4) {
            char *up = tr_unescape_field(f[2], fl[2]);
            char *uh = tr_unescape_field(f[3], fl[3]);
            if (up && uh && tr_is_valid_hex64(uh) && fl[1] == 1) {
                br_strbuf *b = (f[1][0] == 'W') ? &b_ws_meta : &b_ext;
                if (b->len > 0) br_sb_append_char(b, ',');
                br_sb_append_fmt(b, "{\"t\":\"D\",\"sc\":\"%c\",\"p\":", f[1][0]);
                br_sb_append_json_str(b, up, strlen(up));
                br_sb_append_str(b, ",\"h\":");
                br_sb_append_json_str(b, uh, 64);
                br_sb_append_char(b, '}');
            } else {
                ok_trace = false;
                snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_D");
            }
            free(up); free(uh);
        } else if (fl[0] == 1 && f[0][0] == 'K' && nf >= 5) {
            char *up = tr_unescape_field(f[2], fl[2]);
            char *um = tr_unescape_field(f[4], fl[4]);
            if (up && um && fl[1] == 1 && fl[3] == 1) {
                unsigned long mode = strtoul(um, NULL, 8);
                br_strbuf *b = (f[1][0] == 'W') ? &b_ws_meta : &b_ext;
                if (b->len > 0) br_sb_append_char(b, ',');
                br_sb_append_fmt(b, "{\"t\":\"K\",\"sc\":\"%c\",\"p\":", f[1][0]);
                br_sb_append_json_str(b, up, strlen(up));
                br_sb_append_fmt(b, ",\"k\":\"%c\",\"m\":%lu}", f[3][0], mode & 0777UL);
            } else {
                ok_trace = false;
                snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_K");
            }
            free(up); free(um);
        } else if (fl[0] == 1 && f[0][0] == 'L' && nf >= 4) {
            char *up = tr_unescape_field(f[2], fl[2]);
            char *ut = tr_unescape_field(f[3], fl[3]);
            if (up && ut && fl[1] == 1) {
                br_strbuf *b = (f[1][0] == 'W') ? &b_ws_meta : &b_ext;
                if (b->len > 0) br_sb_append_char(b, ',');
                br_sb_append_fmt(b, "{\"t\":\"L\",\"sc\":\"%c\",\"p\":", f[1][0]);
                br_sb_append_json_str(b, up, strlen(up));
                br_sb_append_str(b, ",\"tgt\":");
                br_sb_append_json_str(b, ut, strlen(ut));
                br_sb_append_char(b, '}');
            } else {
                ok_trace = false;
                snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_L");
            }
            free(up); free(ut);
        } else if (fl[0] == 1 && f[0][0] == 'M' && nf >= 3) {
            char *up = tr_unescape_field(f[2], fl[2]);
            if (up && fl[1] == 1) {
                br_strbuf *b = (f[1][0] == 'W') ? &b_ws_meta : &b_ext;
                if (b->len > 0) br_sb_append_char(b, ',');
                br_sb_append_fmt(b, "{\"t\":\"M\",\"sc\":\"%c\",\"p\":", f[1][0]);
                br_sb_append_json_str(b, up, strlen(up));
                br_sb_append_char(b, '}');
            } else {
                ok_trace = false;
                snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_M");
            }
            free(up);
        } else if (fl[0] == 1 && f[0][0] == 'E' && nf >= 9) {
            char *up = tr_unescape_field(f[1], fl[1]);
            char *uh = tr_unescape_field(f[8], fl[8]);
            if (up && uh) {
                bool racy = (fl[7] == 1 && f[7][0] == '1');
                char szbuf[32];
                size_t szl = fl[4] < sizeof(szbuf) - 1 ? fl[4] : sizeof(szbuf) - 1;
                memcpy(szbuf, f[4], szl); szbuf[szl] = '\0';
                uint64_t sz = (uint64_t)strtoull(szbuf, NULL, 10);
                char hex[65];
                hex[0] = '\0';
                bool keep_e = false;
                if (tr_is_valid_hex64(uh)) {
                    memcpy(hex, uh, 65);
                    keep_e = true;
                } else if (strcmp(uh, "-") == 0) {
                    if (!racy && (sz > TR_EXT_FAST_MIN_SZ || tr_is_immutable_ext_path(up, cache_dir))) {
                        /* Non-racy immutable system/toolchain/artifact-cache file: verify exact (dev,ino,sz,mt,ct) */
                        hex[0] = '\0';
                        keep_e = true;
                    } else if (br_sha256_file(up, hex)) {
                        keep_e = true;
                    }
                }
                if (keep_e) {
                    if (b_ext.len > 0) br_sb_append_char(&b_ext, ',');
                    br_sb_append_str(&b_ext, "{\"t\":\"E\",\"sc\":\"E\",\"p\":");
                    br_sb_append_json_str(&b_ext, up, strlen(up));
                    br_sb_append_fmt(&b_ext, ",\"dev\":\"%.*s\",\"ino\":\"%.*s\",\"sz\":\"%.*s\",\"mt\":\"%.*s\",\"ct\":\"%.*s\",\"rc\":%s,\"h\":",
                                     (int)fl[2], f[2], (int)fl[3], f[3], (int)fl[4], f[4],
                                     (int)fl[5], f[5], (int)fl[6], f[6],
                                     racy ? "true" : "false");
                    br_sb_append_json_str(&b_ext, hex, strlen(hex));
                    br_sb_append_char(&b_ext, '}');
                } else {
                    ok_trace = false;
                    snprintf(untraced_why, sizeof(untraced_why), "HASH_FAIL_EXT");
                }
            } else {
                ok_trace = false;
                snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_E");
            }
            free(up); free(uh);
        } else if ((fl[0] == 1 && (f[0][0] == 'F' || f[0][0] == 'D' || f[0][0] == 'K' || f[0][0] == 'L' || f[0][0] == 'M' || f[0][0] == 'E'))) {
            ok_trace = false;
            snprintf(untraced_why, sizeof(untraced_why), "BAD_DEP_ARITY");
        } else if (fl[0] == 1 && f[0][0] == 'W' && nf >= 2) {
            char *up = tr_unescape_field(f[1], fl[1]);
            if (up) { br_sl_push(&w_paths, up); free(up); }
        } else if (fl[0] == 1 && f[0][0] == 'T' && nf >= 2) {
            char *up = tr_unescape_field(f[1], fl[1]);
            if (up) { br_sl_push(&t_paths, up); free(up); }
        } else if (fl[0] == 1 && f[0][0] == 'P' && nf >= 2) {
            char *up = tr_unescape_field(f[1], fl[1]);
            if (up) { br_sl_push(&p_paths, up); free(up); }
        }
    }
    free(raw);

    br_strbuf deps_json;
    br_sb_init_cap(&deps_json, b_ws_src.len + b_ws_meta.len + b_ws_nm.len + b_ext.len + 16);
    br_sb_append_char(&deps_json, '[');
    size_t bcnt = 0;
    tr_sb_append_bucket(&deps_json, &b_ws_src, &bcnt);
    tr_sb_append_bucket(&deps_json, &b_ws_meta, &bcnt);
    tr_sb_append_bucket(&deps_json, &b_ws_nm, &bcnt);
    tr_sb_append_bucket(&deps_json, &b_ext, &bcnt);
    br_sb_append_char(&deps_json, ']');
    br_sb_free(&b_ws_src); br_sb_free(&b_ws_meta); br_sb_free(&b_ws_nm); br_sb_free(&b_ext);

    if (!ok_trace || !saw_end || ws_file_count == 0) {
        tr_debug_miss(key, !saw_end ? "SAVE_NO_END" : (!ok_trace ? "SAVE_UNTRACED" : "SAVE_NO_WS_FILES"), !ok_trace ? untraced_why : "");
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }
    if (tr_blob_has_secret((const uint8_t *)deps_json.data, deps_json.len, &masks)) {
        tr_debug_miss(key, "SAVE_SECRET_DEP", "");
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    /* Check pre-existing unlinked workspace files: ONLY refuse if still missing at step exit!
     * Files removed & recreated (e.g. `rm -rf lib && rollup`) are captured in artifacts cleanly. */
    for (size_t i = 0; i < p_paths.len && !del_pre; i++) {
        char pfull[4096];
        struct stat pst;
        if (!br_resolve_confined_path(wsc, p_paths.items[i], pfull, sizeof(pfull)) || lstat(pfull, &pst) != 0) {
            del_pre = true;
            tr_debug_miss(key, "SAVE_DEL_PRE", p_paths.items[i]);
        } else {
            br_sl_push(&w_paths, p_paths.items[i]);
        }
    }
    if (del_pre) {
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    char blobs_dir[4096], steps_dir[4096], lock_path[4096];
    br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
    br_path_join(steps_dir, sizeof(steps_dir), cache_dir, "traced-steps");
    br_path_join(lock_path, sizeof(lock_path), cache_dir, ".cas-put.lock");
    if (!br_mkdir_private(blobs_dir) || !br_mkdir_private(steps_dir)) {
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    int lfd = tr_flock_acquire_local(lock_path, 3000);
    if (lfd < 0) {
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }

    tr_art_bag bag;
    memset(&bag, 0, sizeof(bag));
    bool save_as_terminal = false;
    if (is_terminal && tr_is_valid_hex64(term_key)) {
        /* Terminal step in isolated workspace: domain-separated term_key needs no output blob storage */
        save_as_terminal = true;
    } else if (sym_out) {
        tr_debug_miss(key, "SAVE_SYM_OUT", "");
        close(lfd);
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    } else {
        for (size_t i = 0; i < w_paths.len; i++) {
            tr_art_collect_path(&bag, wsc, cache_dir, w_paths.items[i], &masks, false, 0);
        }
        for (size_t i = 0; i < t_paths.len; i++) {
            tr_art_collect_path(&bag, wsc, cache_dir, t_paths.items[i], &masks, true, 0);
        }
        if (!bag.secret_hit) {
            for (size_t i = 0; i < bag.dlen; i++) {
                if (tr_blob_has_secret((const uint8_t *)bag.dirs[i], strlen(bag.dirs[i]), &masks)) { bag.secret_hit = true; break; }
            }
            for (size_t i = 0; !bag.secret_hit && i < bag.flen; i++) {
                if (tr_blob_has_secret((const uint8_t *)bag.files[i].rel, strlen(bag.files[i].rel), &masks)) { bag.secret_hit = true; break; }
            }
        }
        if (bag.secret_hit) {
            tr_debug_miss(key, "SAVE_SECRET_BLOB", "");
            tr_art_bag_free(&bag); close(lfd);
            br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
            br_json_free(req);
            return br_strdup("{\"saved\":false}");
        }
        if (bag.overflow || bag.symlink_hit) {
            tr_debug_miss(key, bag.overflow ? "SAVE_ART_OVERFLOW" : "SAVE_ART_SYMLINK", "");
            tr_art_bag_free(&bag); close(lfd);
            br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
            br_json_free(req);
            return br_strdup("{\"saved\":false}");
        }
    }

    const char *save_key = save_as_terminal ? term_key : key;

    br_strbuf man; br_sb_init_cap(&man, deps_json.len + 2048);
    br_sb_append_fmt(&man, "{\"v\":1,\"exit_code\":0,\"is_terminal\":%s,\"needs_sha\":%s,\"github_sha\":",
                     save_as_terminal ? "true" : "false", needs_sha ? "true" : "false");
    br_sb_append_json_str(&man, github_sha, strlen(github_sha));
    br_sb_append_fmt(&man, ",\"needs_event_sha\":%s,\"event_sha\":", needs_event_sha ? "true" : "false");
    br_sb_append_json_str(&man, event_sha, strlen(event_sha));
    br_sb_append_fmt(&man, ",\"arts_contain_ws\":%s,\"stored_ws\":", bag.contains_ws ? "true" : "false");
    br_sb_append_json_str(&man, wsc, strlen(wsc));
    br_strbuf delta_chk; br_sb_init(&delta_chk);
    const br_jval *ev = br_json_get(req, "env_delta");
    if (ev && ev->type == BR_J_OBJ) br_json_serialize(ev, &delta_chk); else br_sb_append_str(&delta_chk, "{}");
    size_t pd_off = delta_chk.len;
    const br_jval *pd = br_json_get(req, "path_delta");
    if (pd && pd->type == BR_J_ARR) br_json_serialize(pd, &delta_chk); else br_sb_append_str(&delta_chk, "[]");
    size_t ov_off = delta_chk.len;
    const br_jval *ov = br_json_get(req, "outputs");
    if (ov && ov->type == BR_J_OBJ) br_json_serialize(ov, &delta_chk); else br_sb_append_str(&delta_chk, "{}");
    if (tr_jval_has_secret(ev, &masks) || tr_jval_has_secret(pd, &masks) || tr_jval_has_secret(ov, &masks) ||
        tr_blob_has_secret((const uint8_t *)delta_chk.data, delta_chk.len, &masks)) {
        tr_debug_miss(key, "SAVE_SECRET_DELTA", "");
        br_sb_free(&delta_chk); br_sb_free(&man); close(lfd); tr_art_bag_free(&bag);
        br_sb_free(&deps_json); br_sl_free(&w_paths); br_sl_free(&t_paths); br_sl_free(&p_paths); br_sl_free(&masks);
        br_json_free(req);
        return br_strdup("{\"saved\":false}");
    }
    br_sb_append_str(&man, ",\"env_delta\":");
    br_sb_append(&man, delta_chk.data, pd_off);
    br_sb_append_str(&man, ",\"path_delta\":");
    br_sb_append(&man, delta_chk.data + pd_off, ov_off - pd_off);
    br_sb_append_str(&man, ",\"outputs\":");
    br_sb_append(&man, delta_chk.data + ov_off, delta_chk.len - ov_off);
    br_sb_free(&delta_chk);
    br_sb_append_str(&man, ",\"summary\":");
    const br_jval *sv = br_json_get(req, "summary");
    if (sv && sv->type == BR_J_STR) br_sb_append_json_str(&man, sv->sval, sv->slen); else br_sb_append_str(&man, "\"\"");
    br_sb_append_str(&man, ",\"log\":");
    const br_jval *lv = br_json_get(req, "log");
    if (lv && lv->type == BR_J_STR) br_sb_append_json_str(&man, lv->sval, lv->slen); else br_sb_append_str(&man, "\"\"");
    br_sb_append_str(&man, ",\"dirs\":[");
    for (size_t i = 0; i < bag.dlen; i++) {
        if (i) br_sb_append_char(&man, ',');
        br_sb_append_json_str(&man, bag.dirs[i], strlen(bag.dirs[i]));
    }
    br_sb_append_str(&man, "],\"artifacts\":[");
    for (size_t i = 0; i < bag.flen; i++) {
        if (i) br_sb_append_char(&man, ',');
        br_sb_append_str(&man, "{\"path\":");
        br_sb_append_json_str(&man, bag.files[i].rel, strlen(bag.files[i].rel));
        br_sb_append_str(&man, ",\"sha256\":");
        br_sb_append_json_str(&man, bag.files[i].sha, 64);
        br_sb_append_fmt(&man, ",\"mode\":%u}", bag.files[i].mode);
    }
    br_sb_append_str(&man, "],\"deps\":");
    br_sb_append(&man, deps_json.data, deps_json.len);
    br_sb_append_char(&man, '}');

    char dst[4096], tmp[4096], rnd[16];
    br_random_hex(rnd, 6);
    snprintf(dst, sizeof(dst), "%s/%s.json", steps_dir, save_key);
    snprintf(tmp, sizeof(tmp), "%s.tmp.%s", dst, rnd);
    bool wrote = false;
    if (br_write_file_private(tmp, man.data, man.len)) {
        if (rename(tmp, dst) == 0) wrote = true;
        else (void)unlink(tmp);
    } else {
        (void)unlink(tmp);
    }

    close(lfd);
    tr_art_bag_free(&bag);
    br_sb_free(&man);
    br_sb_free(&deps_json);
    br_sl_free(&w_paths);
    br_sl_free(&t_paths);
    br_sl_free(&p_paths);
    br_sl_free(&masks);
    br_json_free(req);

    if (wrote) {
        char res[128];
        snprintf(res, sizeof(res), "{\"saved\":true,\"terminal\":%s}", save_as_terminal ? "true" : "false");
        return br_strdup(res);
    }
    return br_strdup("{\"saved\":false}");
}

#else /* Non-Linux (Windows / macOS) stubs */

void br_trace_host_env_sha256(const br_kvmap *overlay, char out[65]) {
    (void)overlay;
    memset(out, '0', 64);
    out[64] = '\0';
}

char *br_trace_host_env_sig_json(const char *env_json, size_t env_len) {
    (void)env_json; (void)env_len;
    return br_strdup("");
}

char *br_trace_lookup_json(const char *req_json, size_t req_len) {
    (void)req_json; (void)req_len;
    return br_strdup("{\"hit\":false}");
}

bool br_trace_restore_manifest(const char *cache_dir, const char *key, const char *restore_ws) {
    (void)cache_dir; (void)key; (void)restore_ws;
    return false;
}

char *br_trace_save_json(const char *req_json, size_t req_len) {
    (void)req_json; (void)req_len;
    return br_strdup("{\"saved\":false}");
}

#endif /* __linux__ */
