#include "br_core.h"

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
 * Content-Addressed SHA-256 Step Cache (br_cache.c)
 * Replays unchanged step outputs, env mutations, and masked logs in <0.5 ms!
 * ============================================================================ */

void br_cache_entry_init(br_cache_entry *e) {
    memset(e, 0, sizeof(*e));
    br_kv_init(&e->env_delta);
    br_kv_init(&e->outputs);
    br_sb_init(&e->log);
}

void br_cache_entry_free(br_cache_entry *e) {
    br_kv_free(&e->env_delta);
    br_kv_free(&e->outputs);
    br_sb_free(&e->log);
}

static int cmp_kv_key(const void *a, const void *b) {
    const br_kv *ka = (const br_kv *)a;
    const br_kv *kb = (const br_kv *)b;
    return strcmp(ka->key, kb->key);
}

void br_cache_compute_key(const char *job_id, const char *step_name, const char *run_or_uses,
                          const char *shell, const char *workdir, const br_kvmap *env,
                          const char *repo_tree_hash, char out_key[65]) {
    br_sha256_ctx ctx;
    br_sha256_init(&ctx);
    const char *ver = "bloodrun-step-cache-v1\n";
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
    if (env && env->len > 0) {
        br_kv *sorted = (br_kv *)malloc(env->len * sizeof(br_kv));
        if (sorted) {
            memcpy(sorted, env->items, env->len * sizeof(br_kv));
            qsort(sorted, env->len, sizeof(br_kv), cmp_kv_key);
            for (size_t i = 0; i < env->len; i++) {
                if (strcmp(sorted[i].key, "GITHUB_WORKSPACE") == 0) continue;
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
                    const br_kvmap *env_delta, const br_kvmap *outputs, const br_strbuf *log) {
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
    br_sb_append_str(&sb, ",\"outputs\":");
    append_kv_json(&sb, outputs);
    br_sb_append_str(&sb, ",\"log\":");
    br_sb_append_json_str(&sb, (log && log->data) ? log->data : "", log ? log->len : 0);
    br_sb_append_char(&sb, '}');

    bool ok = br_write_file(tmp, sb.data, sb.len);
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

static void dir_stats_recursive(const char *dir, size_t *entries, uint64_t *bytes) {
#ifdef _WIN32
    char pat[4096];
    snprintf(pat, sizeof(pat), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0) continue;
        char child[4096];
        snprintf(child, sizeof(child), "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            dir_stats_recursive(child, entries, bytes);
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
        if (S_ISDIR(st.st_mode)) dir_stats_recursive(child, entries, bytes);
        else if (S_ISREG(st.st_mode)) { (*entries)++; *bytes += (uint64_t)st.st_size; }
    }
    closedir(d);
#endif
}

bool br_cache_stats(const char *cache_dir, size_t *out_entries, uint64_t *out_bytes) {
    *out_entries = 0;
    *out_bytes = 0;
    if (!br_dir_exists(cache_dir)) return true;
    dir_stats_recursive(cache_dir, out_entries, out_bytes);
    return true;
}

bool br_cache_clear(const char *cache_dir) {
    if (!br_dir_exists(cache_dir)) return true;
    return br_rm_rf(cache_dir);
}
