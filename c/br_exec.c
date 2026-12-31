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
#include <sys/mount.h>
#include <sys/prctl.h>
#endif
extern char **environ;
#endif

static char g_sandbox_mask_dir[4096] = {0};
static char g_sandbox_mask_file[4096] = {0};
static char g_sandbox_cache_dir[4096] = {0};

void br_exec_set_sandbox_mask_dir(const char *dir) {
    if (!dir || !*dir) { g_sandbox_mask_dir[0] = '\0'; return; }
    snprintf(g_sandbox_mask_dir, sizeof(g_sandbox_mask_dir), "%s", dir);
}

void br_exec_set_sandbox_mask_file(const char *path) {
    if (!path || !*path) { g_sandbox_mask_file[0] = '\0'; return; }
    snprintf(g_sandbox_mask_file, sizeof(g_sandbox_mask_file), "%s", path);
}

void br_exec_set_sandbox_cache_dir(const char *dir) {
    if (!dir || !*dir) { g_sandbox_cache_dir[0] = '\0'; return; }
    snprintf(g_sandbox_cache_dir, sizeof(g_sandbox_cache_dir), "%s", dir);
}

void br_exec_set_non_dumpable(void) {
#ifdef __linux__
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
}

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
    size_t i = 0;
    while (i < in_len) {
        size_t best_len = 0;
        for (size_t m = 0; m < masks->len; m++) {
            const char *pat = masks->items[m];
            if (!pat || !*pat) continue;
            size_t pl = strlen(pat);
            if (pl >= 3 && i + pl <= in_len && memcmp(in + i, pat, pl) == 0) {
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
}

/* Parse GitHub Actions key-value file (GITHUB_ENV / GITHUB_OUTPUT / GITHUB_STATE)
 * Supports both `KEY=VALUE` and multiline `KEY<<DELIMITER\n...\nDELIMITER` */
static void parse_gh_kv_file(const char *path, br_kvmap *dst) {
    if (!dst || !br_file_exists(path)) return;
    size_t len = 0;
    char *data = br_read_file(path, &len);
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
    if (!dst || !br_file_exists(path)) return;
    size_t len = 0;
    char *data = br_read_file(path, &len);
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
    char               stop_token[128];
    br_strbuf          line_buf;
} log_processor;

static void register_mask_lines(br_strlist *dst, const char *val, size_t len) {
    if (!dst || !val || len == 0) return;
    if (len >= 3) br_sl_push_n(dst, val, len);
    /* Register substantial lines (>=12 chars) of multiline secrets (e.g. PEM keys) without false-positive masking on 4-char trailing base64 lines */
    size_t pos = 0;
    while (pos < len) {
        size_t s = pos;
        while (pos < len && val[pos] != '\n' && val[pos] != '\r') pos++;
        size_t ln = pos - s;
        if (ln >= 12 && ln < len) br_sl_push_n(dst, val + s, ln);
        while (pos < len && (val[pos] == '\n' || val[pos] == '\r')) pos++;
    }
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
    br_sb_free(&lp->line_buf);
}

static void lp_process_line(log_processor *lp, const char *line, size_t len) {
    if (len > 0 && line[len - 1] == '\r') len--;
    /* Check workflow commands (`::cmd params::value`) */
    if (len >= 4 && line[0] == ':' && line[1] == ':') {
        const char *sep = NULL;
        for (size_t i = 2; i + 1 < len; i++) {
            if (line[i] == ':' && line[i + 1] == ':') { sep = line + i; break; }
        }
        if (sep) {
            const char *hdr = line + 2;
            size_t hlen = (size_t)(sep - hdr);
            const char *val = sep + 2;
            size_t vlen = len - (size_t)(val - line);

            if (lp->stop_token[0]) {
                if (hlen == strlen(lp->stop_token) && memcmp(hdr, lp->stop_token, hlen) == 0) {
                    lp->stop_token[0] = '\0';
                }
                goto emit_line;
            }
            if (hlen == 13 && memcmp(hdr, "stop-commands", 13) == 0) {
                size_t cp = vlen < sizeof(lp->stop_token) - 1 ? vlen : sizeof(lp->stop_token) - 1;
                memcpy(lp->stop_token, val, cp);
                lp->stop_token[cp] = '\0';
                return;
            }
            if (hlen == 8 && memcmp(hdr, "add-mask", 8) == 0) {
                if (vlen > 0) {
                    register_mask_lines(&lp->active_masks, val, vlen);
                    if (lp->req->out_masks) register_mask_lines(lp->req->out_masks, val, vlen);
                }
                return;
            }
            if (hlen >= 10 && memcmp(hdr, "set-output", 10) == 0) {
                const char *np = strstr(hdr, "name=");
                if (np && np < sep && lp->req->out_outputs) {
                    np += 5;
                    const char *ne = np;
                    while (ne < sep && *ne != ',' && *ne != ' ') ne++;
                    char *k = br_strndup(np, (size_t)(ne - np));
                    char *v = br_strndup(val, vlen);
                    br_kv_set(lp->req->out_outputs, k, v);
                    free(k); free(v);
                }
                return;
            }
            if (hlen >= 5 && memcmp(hdr, "error", 5) == 0) lp->res->annotations_err++;
            else if (hlen >= 7 && memcmp(hdr, "warning", 7) == 0) lp->res->annotations_warn++;
        }
    }
emit_line:;
    br_strbuf masked; br_sb_init(&masked);
    br_mask_string(line, len, &lp->active_masks, &masked);
    if (lp->req->out_log) {
        br_sb_append(lp->req->out_log, masked.data ? masked.data : "", masked.len);
        br_sb_append_char(lp->req->out_log, '\n');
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
        } else {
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
static bool is_allowed_host_env(const char *k, const char *v) {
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
        "DISPLAY",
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
                if (is_allowed_host_env(k, eq + 1)) br_kv_set_ci(merged, k, eq + 1);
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
                if (is_allowed_host_env(k, eq + 1)) br_kv_set(merged, k, eq + 1);
                free(k);
            }
        }
    }
#endif
    /* Apply workflow/job/step env overlay */
    if (overlay) {
        for (size_t i = 0; i < overlay->len; i++) {
#ifdef _WIN32
            br_kv_set_ci(merged, overlay->items[i].key, overlay->items[i].val);
#else
            br_kv_set(merged, overlay->items[i].key, overlay->items[i].val);
#endif
        }
    }
    /* Prepend GITHUB_PATH additions */
    if (extra_path && extra_path->len > 0) {
        const char *old_path = br_kv_get_ci(merged, "PATH");
        br_strbuf np; br_sb_init(&np);
#ifdef _WIN32
        char sep = ';';
#else
        char sep = ':';
#endif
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
    /* Standard runner file-command paths */
    br_kv_set_ci(merged, "CI", "true");
    br_kv_set_ci(merged, "GITHUB_ACTIONS", "true");
    br_kv_set_ci(merged, "BLOODRUN", "1");
    br_kv_set_ci(merged, "GITHUB_ENV", env_file);
    br_kv_set_ci(merged, "GITHUB_PATH", path_file);
    br_kv_set_ci(merged, "GITHUB_OUTPUT", out_file);
    br_kv_set_ci(merged, "GITHUB_STATE", state_file);
    br_kv_set_ci(merged, "GITHUB_STEP_SUMMARY", sum_file);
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

bool br_exec_run(const br_exec_req *req, br_exec_res *res, char *err, size_t err_cap) {
    memset(res, 0, sizeof(*res));
    double t0 = br_now_ms();

    /* Create private per-step temp dir (0700 on POSIX) for runner command files + script */
    char tmp_root[2048], step_dir[4096], rnd[17];
    br_temp_dir(tmp_root, sizeof(tmp_root));
    br_random_hex(rnd, 8);
    snprintf(step_dir, sizeof(step_dir), "%s%sbr-step-%s", tmp_root,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);
    if (!br_mkdir_private(step_dir)) {
        snprintf(err, err_cap, "failed to create step temp dir");
        return false;
    }

    char env_file[4096], path_file[4096], out_file[4096], state_file[4096], sum_file[4096];
    br_path_join(env_file, sizeof(env_file), step_dir, "github_env");
    br_path_join(path_file, sizeof(path_file), step_dir, "github_path");
    br_path_join(out_file, sizeof(out_file), step_dir, "github_output");
    br_path_join(state_file, sizeof(state_file), step_dir, "github_state");
    br_path_join(sum_file, sizeof(sum_file), step_dir, "github_summary");
    br_write_file_private(env_file, "", 0);
    br_write_file_private(path_file, "", 0);
    br_write_file_private(out_file, "", 0);
    br_write_file_private(state_file, "", 0);
    br_write_file_private(sum_file, "", 0);

    br_kvmap merged_env;
    br_kv_init(&merged_env);
    build_merged_env(req->env, req->extra_path, env_file, path_file, out_file, state_file, sum_file, &merged_env);

    const char *shell = req->shell;
    if (!shell || !*shell) {
#ifdef _WIN32
        shell = "powershell";
#else
        shell = "bash";
#endif
    }

    bool direct_node = (br_strcasecmp(shell, "node-direct") == 0);

    /* Write script file to avoid quoting hell on multiline commands */
    char script_path[4096] = {0};
    char *ps_encoded = NULL;
    if (!direct_node) {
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
        br_sb_append_char(&script_body, '\n');

#ifdef _WIN32
        if ((br_strcasecmp(shell, "pwsh") == 0 || br_strcasecmp(shell, "powershell") == 0) && script_body.len < 5000) {
            int wchars = MultiByteToWideChar(CP_UTF8, 0, script_body.data, (int)script_body.len, NULL, 0);
            if (wchars > 0) {
                wchar_t *wbuf = (wchar_t *)malloc((size_t)wchars * sizeof(wchar_t));
                if (wbuf) {
                    MultiByteToWideChar(CP_UTF8, 0, script_body.data, (int)script_body.len, wbuf, wchars);
                    size_t b64_cap = ((size_t)wchars * 2 * 4) / 3 + 16;
                    ps_encoded = (char *)malloc(b64_cap);
                    if (ps_encoded) {
                        br_base64_encode((const uint8_t *)wbuf, (size_t)wchars * 2, ps_encoded, b64_cap);
                    }
                    free(wbuf);
                }
            }
        }
        if (!ps_encoded) {
            br_write_file_private(script_path, script_body.data, script_body.len);
        }
#else
        (void)ps_encoded;
        br_write_file_private(script_path, script_body.data, script_body.len);
#endif
        br_sb_free(&script_body);
    }

    log_processor lp;
    lp_init(&lp, req, res);

#ifdef _WIN32
    br_strbuf cmdbuf; br_sb_init(&cmdbuf);
    if (direct_node) {
        br_sb_append_fmt(&cmdbuf, "node \"%s\"", req->command ? req->command : "");
    } else if (br_strcasecmp(shell, "bash") == 0 || br_strcasecmp(shell, "sh") == 0) {
        char bash_exe[2048];
        if (find_bash_win(bash_exe, sizeof(bash_exe))) {
            br_sb_append_fmt(&cmdbuf, "\"%s\" --noprofile --norc \"%s\"", bash_exe, script_path);
        } else {
            br_sb_append_fmt(&cmdbuf, "bash --noprofile --norc \"%s\"", script_path);
        }
    } else if (br_strcasecmp(shell, "pwsh") == 0) {
        if (ps_encoded) br_sb_append_fmt(&cmdbuf, "pwsh -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand %s", ps_encoded);
        else br_sb_append_fmt(&cmdbuf, "pwsh -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -File \"%s\"", script_path);
    } else if (br_strcasecmp(shell, "powershell") == 0) {
        if (ps_encoded) br_sb_append_fmt(&cmdbuf, "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -EncodedCommand %s", ps_encoded);
        else br_sb_append_fmt(&cmdbuf, "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -ExecutionPolicy Bypass -File \"%s\"", script_path);
    } else if (br_strcasecmp(shell, "cmd") == 0) {
        br_sb_append_fmt(&cmdbuf, "cmd.exe /D /E:ON /V:OFF /S /C \"\"%s\"\"", script_path);
    } else if (br_strcasecmp(shell, "python") == 0) {
        br_sb_append_fmt(&cmdbuf, "python \"%s\"", script_path);
    } else {
        br_sb_append_fmt(&cmdbuf, "%s \"%s\"", shell, script_path);
    }
    free(ps_encoded);
    char *cmdline = br_sb_take(&cmdbuf);

    /* Build Windows NUL-terminated environment block */
    br_strbuf env_blk; br_sb_init(&env_blk);
    for (size_t i = 0; i < merged_env.len; i++) {
        br_sb_append_str(&env_blk, merged_env.items[i].key);
        br_sb_append_char(&env_blk, '=');
        br_sb_append_str(&env_blk, merged_env.items[i].val);
        br_sb_append_char(&env_blk, '\0');
    }
    br_sb_append_char(&env_blk, '\0');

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
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    BOOL ok = CreateProcessA(
        NULL, cmdline, NULL, NULL, TRUE,
        CREATE_SUSPENDED | CREATE_NO_WINDOW,
        env_blk.data,
        (req->workdir && *req->workdir) ? req->workdir : NULL,
        &si, &pi
    );
    CloseHandle(wr_pipe);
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

    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    /* Non-blocking drain loop with wall-clock timeout & cancellation polling */
    double deadline = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    double next_cancel_chk = t0 + 50.0;
    bool cancelled = false;
    char buf[8192];
    for (;;) {
        DWORD avail = 0;
        if (PeekNamedPipe(rd_pipe, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD got = 0;
            DWORD to_read = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            if (ReadFile(rd_pipe, buf, to_read, &got, NULL) && got > 0) {
                lp_feed(&lp, buf, got);
            }
            continue;
        }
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
        double now_w = br_now_ms();
        if (req->cancel_file && *req->cancel_file && now_w >= next_cancel_chk) {
            next_cancel_chk = now_w + 50.0;
            if (br_file_exists(req->cancel_file)) {
                cancelled = true;
                if (job) TerminateJobObject(job, 130);
                else TerminateProcess(pi.hProcess, 130);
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
    }

    DWORD exit_code = 0;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    res->exit_code = cancelled ? 130 : (res->timed_out ? 124 : (int)exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(rd_pipe);
    if (job) CloseHandle(job); /* guarantees full process-tree cleanup! */
#else
    /* Build POSIX envp */
    char **envp = (char **)calloc(merged_env.len + 1, sizeof(char *));
    for (size_t i = 0; i < merged_env.len; i++) {
        size_t kl = strlen(merged_env.items[i].key), vl = strlen(merged_env.items[i].val);
        char *entry = (char *)malloc(kl + vl + 2);
        memcpy(entry, merged_env.items[i].key, kl);
        entry[kl] = '=';
        memcpy(entry + kl + 1, merged_env.items[i].val, vl + 1);
        envp[i] = entry;
    }

    int pipefd[2];
    if (pipe2(pipefd, O_CLOEXEC) != 0) {
        snprintf(err, err_cap, "pipe2() failed");
        for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
        free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        snprintf(err, err_cap, "fork() failed");
        close(pipefd[0]); close(pipefd[1]);
        for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
        free(envp); br_kv_free(&merged_env); lp_free(&lp); br_rm_rf(step_dir);
        return false;
    }
    if (pid == 0) {
        setpgid(0, 0);
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);
        if (req->workdir && *req->workdir) {
            if (chdir(req->workdir) != 0) _exit(126);
        }
        if (req->sandbox) {
#ifdef __linux__
            uid_t uid = getuid();
            gid_t gid = getgid();
            if (uid == 0) {
                const char *msg = "bloodrun: --sandbox refuses to run as root (uid 0 retains CAP_SYS_ADMIN in userns); run bloodrun as a non-root user\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            if (unshare(CLONE_NEWUSER | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNS) != 0) {
                const char *msg = "bloodrun: --sandbox failed: unshare(CLONE_NEWUSER|CLONE_NEWUTS|CLONE_NEWIPC|CLONE_NEWNS) denied by kernel/AppArmor\n";
                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                _exit(126);
            }
            char map[128];
            int fd = open("/proc/self/setgroups", O_WRONLY);
            if (fd >= 0) { ssize_t r = write(fd, "deny", 4); (void)r; close(fd); }
            snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)uid, (unsigned)uid);
            fd = open("/proc/self/uid_map", O_WRONLY);
            if (fd >= 0) { ssize_t r = write(fd, map, strlen(map)); (void)r; close(fd); }
            snprintf(map, sizeof(map), "%u %u 1\n", (unsigned)gid, (unsigned)gid);
            fd = open("/proc/self/gid_map", O_WRONLY);
            if (fd >= 0) { ssize_t r = write(fd, map, strlen(map)); (void)r; close(fd); }
            (void)sethostname("bloodrun-sandbox", 16);

            /* Isolate mount propagation and hide server secret/state/mirror directories behind empty read-only tmpfs */
            (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
            if (g_sandbox_mask_dir[0] != '\0') {
                static const char *mask_subs[] = { "app", "ssh", "runs", "outbox", "pushback", "conflicts", "queue", "cancel", "mirrors", NULL };
                for (int mi = 0; mask_subs[mi]; mi++) {
                    char subp[4096];
                    snprintf(subp, sizeof(subp), "%s/%s", g_sandbox_mask_dir, mask_subs[mi]);
                    struct stat st_m;
                    if (stat(subp, &st_m) == 0 && S_ISDIR(st_m.st_mode)) {
                        if (mount("tmpfs", subp, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "size=4k,mode=000") != 0) {
                            const char *msg = "bloodrun: --sandbox failed: unable to mask sensitive server state directory\n";
                            ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                            _exit(126);
                        }
                    }
                }
                if (req->sandbox_strict) {
                    static const char *strict_subs[] = { "bin", "artifacts", NULL };
                    for (int si = 0; strict_subs[si]; si++) {
                        char subp[4096];
                        snprintf(subp, sizeof(subp), "%s/%s", g_sandbox_mask_dir, strict_subs[si]);
                        struct stat st_m;
                        if (stat(subp, &st_m) == 0 && S_ISDIR(st_m.st_mode)) {
                            if (mount("tmpfs", subp, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "size=4k,mode=000") != 0) {
                                const char *msg = "bloodrun: --sandbox strict failed: unable to mask server bin/artifacts\n";
                                ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                                _exit(126);
                            }
                        }
                    }
                }
            }
            if (req->sandbox_strict && g_sandbox_cache_dir[0] != '\0') {
                struct stat st_c;
                if (stat(g_sandbox_cache_dir, &st_c) == 0 && S_ISDIR(st_c.st_mode)) {
                    if (mount("tmpfs", g_sandbox_cache_dir, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV, "size=4k,mode=000") != 0) {
                        const char *msg = "bloodrun: --sandbox strict failed: unable to mask shared cache directory\n";
                        ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                        _exit(126);
                    }
                }
            }
            if (g_sandbox_mask_file[0] != '\0') {
                struct stat st_f;
                if (stat(g_sandbox_mask_file, &st_f) == 0 && S_ISREG(st_f.st_mode)) {
                    if (mount("/dev/null", g_sandbox_mask_file, NULL, MS_BIND, NULL) != 0) {
                        const char *msg = "bloodrun: --sandbox failed: unable to mask external private key file\n";
                        ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
                        _exit(126);
                    }
                }
            }
            (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
#else
            const char *msg = "bloodrun: --sandbox mount/user namespaces are supported on Linux only\n";
            ssize_t r = write(STDERR_FILENO, msg, strlen(msg)); (void)r;
            _exit(126);
#endif
        }
        /* Apply envp via environ for execvp */
        environ = envp;
        if (direct_node) {
            char *argv[] = { "node", (char *)(req->command ? req->command : ""), NULL };
            execvp("node", argv);
        } else if (br_strcasecmp(shell, "bash") == 0) {
            char *argv[] = { "bash", "--noprofile", "--norc", script_path, NULL };
            execvp("bash", argv);
        } else if (br_strcasecmp(shell, "sh") == 0) {
            char *argv[] = { "sh", script_path, NULL };
            execvp("sh", argv);
        } else if (br_strcasecmp(shell, "pwsh") == 0) {
            char *argv[] = { "pwsh", "-NoProfile", "-NonInteractive", "-File", script_path, NULL };
            execvp("pwsh", argv);
        } else if (br_strcasecmp(shell, "python") == 0) {
            char *argv[] = { "python3", script_path, NULL };
            execvp("python3", argv);
        } else {
            char *argv[] = { (char *)shell, script_path, NULL };
            execvp(shell, argv);
        }
        _exit(127);
    }

    close(pipefd[1]);
    fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
    double deadline = (req->timeout_ms > 0) ? (t0 + (double)req->timeout_ms) : 0.0;
    double next_cancel_chk = t0 + 50.0;
    bool cancelled = false;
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
            }
        }
        if (!reaped) {
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid || (r < 0 && errno != EINTR)) {
                reaped = true;
                /* Drain remaining bytes */
                while (pipe_open) {
                    ssize_t n = read(pipefd[0], buf, sizeof(buf));
                    if (n > 0) lp_feed(&lp, buf, (size_t)n);
                    else pipe_open = false;
                }
            } else {
                double now_p = br_now_ms();
                if (req->cancel_file && *req->cancel_file && now_p >= next_cancel_chk) {
                    next_cancel_chk = now_p + 50.0;
                    if (br_file_exists(req->cancel_file)) {
                        cancelled = true;
                        kill(-pid, SIGKILL);
                        kill(pid, SIGKILL);
                        waitpid(pid, &status, 0);
                        reaped = true;
                        pipe_open = false;
                    }
                } else if (deadline > 0.0 && now_p >= deadline) {
                    res->timed_out = true;
                    kill(-pid, SIGKILL);
                    kill(pid, SIGKILL);
                    waitpid(pid, &status, 0);
                    reaped = true;
                    pipe_open = false;
                }
            }
        }
    }
    close(pipefd[0]);
    for (size_t i = 0; i < merged_env.len; i++) free(envp[i]);
    free(envp);

    if (cancelled) res->exit_code = 130;
    else if (res->timed_out) res->exit_code = 124;
    else if (WIFEXITED(status)) res->exit_code = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) res->exit_code = 128 + WTERMSIG(status);
    else res->exit_code = 1;
#endif

    lp_flush(&lp);
    lp_free(&lp);

    /* Harvest GitHub Actions file-command outputs */
    parse_gh_kv_file(env_file, req->out_env);
    parse_gh_path_file(path_file, req->out_path);
    parse_gh_kv_file(out_file, req->out_outputs);
    parse_gh_kv_file(state_file, req->out_state);
    if (req->out_summary && br_file_exists(sum_file)) {
        size_t sl = 0;
        char *sd = br_read_file(sum_file, &sl);
        if (sd && sl > 0) br_sb_append(req->out_summary, sd, sl);
        free(sd);
    }

    br_kv_free(&merged_env);
    br_rm_rf(step_dir);
    res->elapsed_ms = br_now_ms() - t0;
    return true;
}
