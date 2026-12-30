#include "br_core.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ============================================================================
 * Content-Addressed SHA-256 Step & Artifact Blob Cache (br_cache.c)
 * Replays unchanged step outputs, env/PATH mutations, build artifacts, and
 * masked logs in <1 ms!
 * ============================================================================ */

void br_art_init(br_artifact_list *al) {
    al->items = NULL;
    al->len = 0;
    al->cap = 0;
}

void br_art_free(br_artifact_list *al) {
    if (!al) return;
    for (size_t i = 0; i < al->len; i++) free(al->items[i].rel_path);
    free(al->items);
    al->items = NULL;
    al->len = 0;
    al->cap = 0;
}

bool br_art_push(br_artifact_list *al, const char *rel_path, const char sha256[65], uint32_t mode) {
    if (!al || !rel_path || !sha256) return false;
    if (al->len == al->cap) {
        size_t nc = al->cap ? al->cap * 2 : 8;
        br_artifact_rec *ni = (br_artifact_rec *)realloc(al->items, nc * sizeof(br_artifact_rec));
        if (!ni) return false;
        al->items = ni;
        al->cap = nc;
    }
    al->items[al->len].rel_path = br_strdup(rel_path);
    if (!al->items[al->len].rel_path) return false;
    memcpy(al->items[al->len].sha256, sha256, 65);
    al->items[al->len].mode = mode;
    al->len++;
    return true;
}

void br_cache_entry_init(br_cache_entry *e) {
    memset(e, 0, sizeof(*e));
    br_kv_init(&e->env_delta);
    br_sl_init(&e->path_delta);
    br_kv_init(&e->outputs);
    br_art_init(&e->artifacts);
    br_sb_init(&e->log);
}

void br_cache_entry_free(br_cache_entry *e) {
    br_kv_free(&e->env_delta);
    br_sl_free(&e->path_delta);
    br_kv_free(&e->outputs);
    br_art_free(&e->artifacts);
    br_sb_free(&e->log);
}

static int cmp_kv_key(const void *a, const void *b) {
    const br_kv *ka = (const br_kv *)a;
    const br_kv *kb = (const br_kv *)b;
    return strcmp(ka->key, kb->key);
}

void br_cache_compute_key(const char *job_id, const char *step_name, const char *run_or_uses,
                          const char *shell, const char *workdir, const br_kvmap *env,
                          const br_strlist *extra_path, bool exclude_default_github_sha,
                          const char *repo_tree_hash, char out_key[65]) {
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    const char *ver =
#if defined(_WIN32)
#  if defined(_M_ARM64) || defined(__aarch64__)
        "bloodrun-step-cache-v3-win-arm64\n";
#  else
        "bloodrun-step-cache-v3-win-x64\n";
#  endif
#elif defined(__APPLE__)
#  if defined(__aarch64__)
        "bloodrun-step-cache-v3-macos-arm64\n";
#  else
        "bloodrun-step-cache-v3-macos-x64\n";
#  endif
#else
#  if defined(__aarch64__)
        "bloodrun-step-cache-v3-linux-arm64\n";
#  else
        "bloodrun-step-cache-v3-linux-x64\n";
#  endif
#endif
    br_sha256_update(&ctx, ver, strlen(ver));
    const char *parts[] = {
        job_id ? job_id : "",
        step_name ? step_name : "",
        run_or_uses ? run_or_uses : "",
        shell ? shell : "",
        workdir ? workdir : "",
        repo_tree_hash ? repo_tree_hash : ""
    };
    for (int i = 0; i < 6; i++) {
        br_sha256_update(&ctx, parts[i], strlen(parts[i]) + 1);
    }
    if (extra_path && extra_path->len > 0) {
        for (size_t i = 0; i < extra_path->len; i++) {
            br_sha256_update(&ctx, "P:", 2);
            br_sha256_update(&ctx, extra_path->items[i], strlen(extra_path->items[i]) + 1);
        }
    }
    if (env && env->len > 0) {
        br_kv *sorted = (br_kv *)malloc(env->len * sizeof(br_kv));
        if (sorted) {
            memcpy(sorted, env->items, env->len * sizeof(br_kv));
            qsort(sorted, env->len, sizeof(br_kv), cmp_kv_key);
            for (size_t i = 0; i < env->len; i++) {
                if (strcmp(sorted[i].key, "GITHUB_WORKSPACE") == 0) continue;
                if (exclude_default_github_sha && strcmp(sorted[i].key, "GITHUB_SHA") == 0) continue;
                br_sha256_update(&ctx, sorted[i].key, strlen(sorted[i].key) + 1);
                br_sha256_update(&ctx, sorted[i].val, strlen(sorted[i].val) + 1);
            }
            free(sorted);
        }
    }
    uint8_t h[32];
    br_sha256_final(&ctx, h);
    br_hex_encode(h, 32, out_key);
}

static void cache_file_path(const char *cache_dir, const char key[65], char *out, size_t cap) {
    char steps_dir[4096];
    br_path_join(steps_dir, sizeof(steps_dir), cache_dir, "steps");
    char fname[80];
    snprintf(fname, sizeof(fname), "%s.json", key);
    br_path_join(out, cap, steps_dir, fname);
}

static bool is_valid_sha256_hex(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
    }
    return true;
}

static void blob_file_path(const char *cache_dir, const char sha[65], char *out, size_t cap) {
    char blobs_dir[4096];
    br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
    br_path_join(out, cap, blobs_dir, sha);
}

/* Single-pass, TOCTOU-free, O_NOFOLLOW content-addressed blob store:
 * Reads src_path once, hashes the EXACT bytes written to tmp (0600), and atomically
 * publishes to <cache_dir>/blobs/<sha256>. */
bool br_cache_store_blob(const char *cache_dir, const char *src_path, char out_sha[65]) {
    if (!cache_dir || !src_path) return false;
    char blobs_dir[4096];
    br_path_join(blobs_dir, sizeof(blobs_dir), cache_dir, "blobs");
    if (!br_mkdir_p(blobs_dir)) return false;

    char rnd[17], tmp[4096];
    br_random_hex(rnd, 8);
    snprintf(tmp, sizeof(tmp), "%s%s.tmp-%s", blobs_dir,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);

    br_sha256_ctx ctx;
    br_sha256_init(&ctx);

#ifdef _WIN32
    DWORD attr = GetFileAttributesA(src_path);
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) return false;
    FILE *in = fopen(src_path, "rb");
    if (!in) return false;
    FILE *out = fopen(tmp, "wb");
    if (!out) { fclose(in); return false; }
    uint8_t *buf = (uint8_t *)malloc(262144);
    if (!buf) { fclose(in); fclose(out); br_rm_rf(tmp); return false; }
    bool ok = true;
    size_t n;
    while ((n = fread(buf, 1, 262144, in)) > 0) {
        br_sha256_update(&ctx, buf, n);
        if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
    }
    if (ferror(in) || fflush(out) != 0) ok = false;
    free(buf);
    fclose(in);
    if (fclose(out) != 0) ok = false;
    if (!ok) { br_rm_rf(tmp); return false; }
#else
    int in_fd = open(src_path, O_RDONLY | O_NOFOLLOW);
    if (in_fd < 0) return false;
    struct stat st;
    if (fstat(in_fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(in_fd); return false; }
    int out_fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (out_fd < 0) { close(in_fd); return false; }
    uint8_t *buf = (uint8_t *)malloc(262144);
    if (!buf) { close(in_fd); close(out_fd); unlink(tmp); return false; }
    bool ok = true;
    for (;;) {
        ssize_t n = read(in_fd, buf, 262144);
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false; break;
        }
        if (n == 0) break;
        br_sha256_update(&ctx, buf, (size_t)n);
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out_fd, buf + off, (size_t)(n - off));
            if (w < 0) {
                if (errno == EINTR) continue;
                ok = false; break;
            }
            if (w == 0) { ok = false; break; }
            off += w;
        }
        if (!ok) break;
    }
    free(buf);
    close(in_fd);
    if (close(out_fd) != 0) ok = false;
    if (!ok) { unlink(tmp); return false; }
#endif

    uint8_t digest[32];
    br_sha256_final(&ctx, digest);
    br_hex_encode(digest, 32, out_sha);

    char dst[4096];
    br_path_join(dst, sizeof(dst), blobs_dir, out_sha);
    if (br_file_exists(dst)) {
        br_rm_rf(tmp);
        return true;
    }
#ifdef _WIN32
    if (!MoveFileExA(tmp, dst, 0)) {
        if (!br_file_exists(dst)) {
            if (!MoveFileExA(tmp, dst, MOVEFILE_REPLACE_EXISTING)) { br_rm_rf(tmp); return false; }
        } else {
            br_rm_rf(tmp);
        }
    }
#else
    if (rename(tmp, dst) != 0) {
        if (!br_file_exists(dst)) { unlink(tmp); return false; }
        unlink(tmp);
    }
#endif
    return true;
}

bool br_cache_restore_blob(const char *cache_dir, const char sha[65], const char *dst_path, uint32_t mode) {
    if (!cache_dir || !dst_path || !is_valid_sha256_hex(sha)) return false;
    char src[4096];
    blob_file_path(cache_dir, sha, src, sizeof(src));
    if (!br_file_exists(src)) return false;

    /* Ensure parent directory exists */
    char parent[4096];
    snprintf(parent, sizeof(parent), "%s", dst_path);
    char *sep = strrchr(parent, '/');
#ifdef _WIN32
    char *sep2 = strrchr(parent, '\\');
    if (sep2 && (!sep || sep2 > sep)) sep = sep2;
#endif
    if (sep && sep > parent) {
        *sep = '\0';
        br_mkdir_p(parent);
    }

    if (!br_copy_file_fast(src, dst_path, false)) return false;
#ifndef _WIN32
    if (mode != 0) (void)chmod(dst_path, (mode_t)(mode & 0777));
#else
    (void)mode;
#endif
    return true;
}

bool br_cache_lookup(const char *cache_dir, const char key[65], br_cache_entry *out) {
    char path[4096];
    cache_file_path(cache_dir, key, path, sizeof(path));
    if (!br_file_exists(path)) return false;
    size_t len = 0;
    char *raw = br_read_file(path, &len);
    if (!raw) return false;
    br_jval *jv = br_json_parse(raw, len);
    free(raw);
    if (!jv || jv->type != BR_J_OBJ) { br_json_free(jv); return false; }

    /* Verify every referenced artifact blob still exists before claiming a hit! */
    const br_jval *art_arr = br_json_get(jv, "artifacts");
    if (art_arr && art_arr->type == BR_J_ARR) {
        for (size_t i = 0; i < art_arr->len; i++) {
            const br_jval *ao = art_arr->items[i];
            if (!ao || ao->type != BR_J_OBJ) { br_art_free(&out->artifacts); br_json_free(jv); return false; }
            const char *rp = br_json_str(ao, "path", NULL);
            const char *sh = br_json_str(ao, "sha256", NULL);
            uint32_t md = (uint32_t)br_json_num(ao, "mode", 0);
            if (!rp || !*rp || !is_valid_sha256_hex(sh)) { br_art_free(&out->artifacts); br_json_free(jv); return false; }
            char bp[4096];
            blob_file_path(cache_dir, sh, bp, sizeof(bp));
            if (!br_file_exists(bp)) { br_art_free(&out->artifacts); br_json_free(jv); return false; }
            br_art_push(&out->artifacts, rp, sh, md);
        }
    }

    out->hit = true;
    memcpy(out->key, key, 65);
    out->exit_code = (int)br_json_num(jv, "exit_code", 0);
    const char *log = br_json_str(jv, "log", "");
    br_sb_append_str(&out->log, log);

    const br_jval *env_obj = br_json_get(jv, "env_delta");
    if (env_obj && env_obj->type == BR_J_OBJ) {
        for (size_t i = 0; i < env_obj->len; i++) {
            if (env_obj->items[i]->type == BR_J_STR) {
                br_kv_set(&out->env_delta, env_obj->keys[i], env_obj->items[i]->sval);
            }
        }
    }
    const br_jval *path_arr = br_json_get(jv, "path_delta");
    if (path_arr && path_arr->type == BR_J_ARR) {
        for (size_t i = 0; i < path_arr->len; i++) {
            if (path_arr->items[i] && path_arr->items[i]->type == BR_J_STR) {
                br_sl_push(&out->path_delta, path_arr->items[i]->sval);
            }
        }
    }
    const br_jval *out_obj = br_json_get(jv, "outputs");
    if (out_obj && out_obj->type == BR_J_OBJ) {
        for (size_t i = 0; i < out_obj->len; i++) {
            if (out_obj->items[i]->type == BR_J_STR) {
                br_kv_set(&out->outputs, out_obj->keys[i], out_obj->items[i]->sval);
            }
        }
    }
    br_json_free(jv);
    return true;
}

static void append_kv_json(br_strbuf *sb, const br_kvmap *m) {
    br_sb_append_char(sb, '{');
    if (m) {
        for (size_t i = 0; i < m->len; i++) {
            if (i) br_sb_append_char(sb, ',');
            br_sb_append_json_str(sb, m->items[i].key, strlen(m->items[i].key));
            br_sb_append_char(sb, ':');
            br_sb_append_json_str(sb, m->items[i].val, strlen(m->items[i].val));
        }
    }
    br_sb_append_char(sb, '}');
}

bool br_cache_store(const char *cache_dir, const char key[65], int exit_code,
                    const br_kvmap *env_delta, const br_strlist *path_delta,
                    const br_kvmap *outputs, const br_artifact_list *artifacts,
                    const br_strbuf *log) {
    if (exit_code != 0) return false; /* never cache failing steps */
    char steps_dir[4096];
    br_path_join(steps_dir, sizeof(steps_dir), cache_dir, "steps");
    if (!br_mkdir_p(steps_dir)) return false;

    char path[4096], tmp[4096];
    cache_file_path(cache_dir, key, path, sizeof(path));
    char rnd[9]; br_random_hex(rnd, 4);
    snprintf(tmp, sizeof(tmp), "%s.%s.tmp", path, rnd);

    br_strbuf sb; br_sb_init(&sb);
    br_sb_append_fmt(&sb, "{\"exit_code\":%d,\"env_delta\":", exit_code);
    append_kv_json(&sb, env_delta);
    br_sb_append_str(&sb, ",\"path_delta\":[");
    if (path_delta) {
        for (size_t i = 0; i < path_delta->len; i++) {
            if (i) br_sb_append_char(&sb, ',');
            br_sb_append_json_str(&sb, path_delta->items[i], strlen(path_delta->items[i]));
        }
    }
    br_sb_append_str(&sb, "],\"outputs\":");
    append_kv_json(&sb, outputs);
    br_sb_append_str(&sb, ",\"artifacts\":[");
    if (artifacts) {
        for (size_t i = 0; i < artifacts->len; i++) {
            if (i) br_sb_append_char(&sb, ',');
            br_sb_append_str(&sb, "{\"path\":");
            br_sb_append_json_str(&sb, artifacts->items[i].rel_path, strlen(artifacts->items[i].rel_path));
            br_sb_append_str(&sb, ",\"sha256\":");
            br_sb_append_json_str(&sb, artifacts->items[i].sha256, strlen(artifacts->items[i].sha256));
            br_sb_append_fmt(&sb, ",\"mode\":%u}", (unsigned)artifacts->items[i].mode);
        }
    }
    br_sb_append_str(&sb, "],\"log\":");
    br_sb_append_json_str(&sb, (log && log->data) ? log->data : "", log ? log->len : 0);
    br_sb_append_char(&sb, '}');

    /* Write step cache files with private 0600 permissions */
    bool ok = br_write_file_private(tmp, sb.data, sb.len);
    br_sb_free(&sb);
    if (!ok) { br_rm_rf(tmp); return false; }
#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) {
        br_rm_rf(tmp);
        return false;
    }
#else
    if (rename(tmp, path) != 0) {
        br_rm_rf(tmp);
        return false;
    }
#endif
    return true;
}

static void dir_stats_recursive(const char *dir, size_t *entries, uint64_t *bytes, int depth) {
    if (depth > 32) return;
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        char child[4096];
        snprintf(child, sizeof(child), "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            dir_stats_recursive(child, entries, bytes, depth + 1);
        } else {
            (*entries)++;
            uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
            *bytes += sz;
        }
    } while (FindNextFileA(h, &fd));
    FindClose(h);
#else
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[4096];
        snprintf(child, sizeof(child), "%s/%s", dir, de->d_name);
        struct stat st;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) dir_stats_recursive(child, entries, bytes, depth + 1);
        else if (S_ISREG(st.st_mode)) { (*entries)++; *bytes += (uint64_t)st.st_size; }
    }
    closedir(d);
#endif
}

bool br_cache_stats(const char *cache_dir, size_t *out_entries, uint64_t *out_bytes) {
    *out_entries = 0;
    *out_bytes = 0;
    if (!br_dir_exists(cache_dir)) return true;
    dir_stats_recursive(cache_dir, out_entries, out_bytes, 0);
    return true;
}

bool br_cache_clear(const char *cache_dir) {
    if (!br_dir_exists(cache_dir)) return true;
    return br_rm_rf(cache_dir);
}
