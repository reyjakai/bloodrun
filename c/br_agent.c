#include "br_core.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* ============================================================================
 * Native GitHub Actions Self-Hosted Runner Agent (br_agent.c)
 * Replaces 120+ MB .NET `actions/runner` with a single ~1 MB Blood binary
 * capable of running N concurrent runner slots in ONE process!
 *
 * Protocol flow:
 *   1. config: POST {api}/actions/runner-registration  (Authorization: RemoteAuth <tok>)
 *              -> saves runner credentials/endpoints to .bloodrun-agent.json
 *   2. run:    N slot threads:
 *              a) POST {broker}/sessions               -> sessionId
 *              b) GET  {broker}/message?sessionId=...  -> jobMessageId / job payload
 *              c) POST {run_service}/acquirejob        -> steps, env, secrets, timeline URL
 *              d) Execute steps via br_actions.c + br_exec.c (masked logs, outputs, env)
 *              e) PATCH/POST timeline & logs           -> live status reporting
 *              f) POST {run_service}/completejob       -> conclusion + outputs
 *              g) DELETE {broker}/sessions/{id}        -> clean shutdown
 * ============================================================================ */

typedef struct {
    int       status;
    br_strbuf body;
} http_resp;

typedef struct {
    bool is_https;
    char host[256];
    int  port;
    char path[2048];
} parsed_url;

#define BR_MAX_HTTP_RESP_BYTES (64U * 1024U * 1024U)

static bool has_ctl_or_crlf(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static bool is_safe_session_id(const char *s) {
    if (!s || !*s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!(isalnum(*p) || *p == '-' || *p == '_' || *p == '.')) return false;
    }
    return true;
}

static bool parse_url(const char *url, parsed_url *out) {
    memset(out, 0, sizeof(*out));
    if (!url) return false;
    for (const unsigned char *c = (const unsigned char *)url; *c; c++) {
        if (*c <= 0x20 || *c >= 0x7f) return false;
    }
    const char *p = url;
    if (br_strncasecmp(p, "https://", 8) == 0) {
        out->is_https = true;
        out->port = 443;
        p += 8;
    } else if (br_strncasecmp(p, "http://", 7) == 0) {
        out->is_https = false;
        out->port = 80;
        p += 7;
    } else {
        return false;
    }
    const char *slash = strchr(p, '/');
    const char *host_end = slash ? slash : (p + strlen(p));
    const char *colon = NULL;
    for (const char *c = p; c < host_end; c++) {
        if (*c == ':') { colon = c; break; }
    }
    size_t hlen = colon ? (size_t)(colon - p) : (size_t)(host_end - p);
    if (hlen == 0 || hlen >= sizeof(out->host)) return false;
    memcpy(out->host, p, hlen);
    out->host[hlen] = '\0';
    if (colon) {
        char *ep = NULL;
        long prt = strtol(colon + 1, &ep, 10);
        if (!ep || ep != host_end || prt < 1 || prt > 65535) return false;
        out->port = (int)prt;
    }
    if (slash) {
        if (strlen(slash) >= sizeof(out->path)) return false;
        snprintf(out->path, sizeof(out->path), "%s", slash);
    } else {
        snprintf(out->path, sizeof(out->path), "/");
    }
    return true;
}

static bool parse_http_response(const br_strbuf *raw, http_resp *resp, char *err, size_t err_cap) {
    if (!raw || raw->len == 0 || !raw->data) {
        snprintf(err, err_cap, "empty HTTP response");
        return false;
    }
    const char *hdr_end = strstr(raw->data, "\r\n\r\n");
    if (!hdr_end) {
        snprintf(err, err_cap, "malformed HTTP response");
        return false;
    }
    const char *sp = strchr(raw->data, ' ');
    resp->status = sp ? atoi(sp + 1) : 0;

    const char *bstart = hdr_end + 4;
    size_t blen = raw->len - (size_t)(bstart - raw->data);
    bool chunked = false;
    for (const char *h = raw->data; h < hdr_end; h++) {
        if ((h == raw->data || (h[-1] == '\n')) && br_strncasecmp(h, "transfer-encoding:", 18) == 0) {
            const char *eol = strstr(h, "\r\n");
            if (!eol || eol > hdr_end) eol = hdr_end;
            for (const char *q = h + 18; q + 7 <= eol; q++) {
                if (br_strncasecmp(q, "chunked", 7) == 0) { chunked = true; break; }
            }
        }
    }
    if (chunked) {
        const char *cp = bstart;
        const char *cend = bstart + blen;
        while (cp < cend) {
            char *next = NULL;
            unsigned long csz = strtoul(cp, &next, 16);
            if (!next || next == cp) break;
            const char *crlf = strstr(next, "\r\n");
            if (!crlf || crlf >= cend) break;
            cp = crlf + 2;
            if (csz == 0) break;
            if (csz > (size_t)(cend - cp)) {
                snprintf(err, err_cap, "truncated HTTP chunk");
                return false;
            }
            if (!br_sb_append(&resp->body, cp, (size_t)csz)) return false;
            cp += csz;
            if (cp + 2 <= cend && cp[0] == '\r' && cp[1] == '\n') cp += 2;
        }
    } else {
        if (!br_sb_append(&resp->body, bstart, blen)) return false;
    }
    return true;
}

#ifdef _WIN32
static INIT_ONCE g_wsa_once = INIT_ONCE_STATIC_INIT;
static BOOL CALLBACK init_wsa_cb(PINIT_ONCE o, PVOID p, PVOID *c) {
    (void)o; (void)p; (void)c;
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    return TRUE;
}
#endif

/* Direct TCP HTTP/1.1 client for http:// (sub-millisecond local/LAN/mock broker!) */
static bool http_plain_request(const parsed_url *u, const char *method,
                               const char *auth_header, const char *body, size_t body_len,
                               int timeout_ms, http_resp *resp, char *err, size_t err_cap) {
#ifdef _WIN32
    InitOnceExecuteOnce(&g_wsa_once, init_wsa_cb, NULL, NULL);
#endif
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", u->port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(u->host, port_str, &hints, &res) != 0 || !res) {
        snprintf(err, err_cap, "DNS lookup failed for %s", u->host);
        return false;
    }
#ifdef _WIN32
    SOCKET fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd == INVALID_SOCKET) { freeaddrinfo(res); snprintf(err, err_cap, "socket() failed"); return false; }
    DWORD tv = timeout_ms > 0 ? (DWORD)timeout_ms : 30000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
    if (connect(fd, res->ai_addr, (int)res->ai_addrlen) != 0) {
        closesocket(fd); freeaddrinfo(res);
        snprintf(err, err_cap, "connect failed to %s:%d", u->host, u->port);
        return false;
    }
#else
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); snprintf(err, err_cap, "socket() failed"); return false; }
    struct timeval tv;
    int tms = timeout_ms > 0 ? timeout_ms : 30000;
    tv.tv_sec = tms / 1000;
    tv.tv_usec = (tms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res);
        snprintf(err, err_cap, "connect failed to %s:%d", u->host, u->port);
        return false;
    }
#endif
    freeaddrinfo(res);

    br_strbuf req; br_sb_init(&req);
    br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: bloodrun/%s\r\nAccept: application/json\r\nConnection: close\r\n",
                     method, u->path, u->host, u->port, BR_VERSION);
    if (auth_header && *auth_header) br_sb_append_fmt(&req, "Authorization: %s\r\n", auth_header);
    if (body && body_len > 0) {
        br_sb_append_fmt(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", body_len);
        br_sb_append(&req, body, body_len);
    } else {
        br_sb_append_str(&req, "Content-Length: 0\r\n\r\n");
    }

    size_t sent = 0;
    while (sent < req.len) {
#ifdef _WIN32
        int n = send(fd, req.data + sent, (int)(req.len - sent), 0);
#else
        ssize_t n = send(fd, req.data + sent, req.len - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0) {
            br_sb_free(&req);
#ifdef _WIN32
            closesocket(fd);
#else
            close(fd);
#endif
            snprintf(err, err_cap, "HTTP send failed");
            return false;
        }
        sent += (size_t)n;
    }
    br_sb_free(&req);

    br_strbuf raw; br_sb_init(&raw);
    char buf[8192];
    bool too_large = false;
    for (;;) {
#ifdef _WIN32
        int n = recv(fd, buf, sizeof(buf), 0);
#else
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
#endif
        if (n <= 0) break;
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        br_sb_append(&raw, buf, (size_t)n);
    }
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
    if (too_large) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "HTTP response exceeded 64 MiB cap");
        return false;
    }
    bool ok = parse_http_response(&raw, resp, err, err_cap);
    br_sb_free(&raw);
    return ok;
}

#ifndef _WIN32
/* Dynamic OpenSSL loader on Linux — thread-safe via pthread_once, full TLS cert + hostname verification! */
typedef struct {
    void *libssl;
    const void *(*TLS_client_method)(void);
    void *(*SSL_CTX_new)(const void *);
    void  (*SSL_CTX_free)(void *);
    int   (*SSL_CTX_set_default_verify_paths)(void *);
    void  (*SSL_CTX_set_verify)(void *, int, void *);
    void *(*SSL_new)(void *);
    void  (*SSL_free)(void *);
    int   (*SSL_set_fd)(void *, int);
    long  (*SSL_ctrl)(void *, int, long, void *);
    int   (*SSL_set1_host)(void *, const char *);
    long  (*SSL_get_verify_result)(const void *);
    int   (*SSL_connect)(void *);
    int   (*SSL_write)(void *, const void *, int);
    int   (*SSL_read)(void *, void *, int);
    int   (*SSL_shutdown)(void *);
} br_openssl;

static br_openssl g_ssl;
static pthread_once_t g_ssl_once = PTHREAD_ONCE_INIT;

static void init_openssl_linux(void) {
    signal(SIGPIPE, SIG_IGN);
    static const char *names[] = { "libssl.so.3", "libssl.so.1.1", "libssl.so", NULL };
    void *h = NULL;
    for (int i = 0; names[i]; i++) {
        h = dlopen(names[i], RTLD_LAZY);
        if (h) break;
    }
    if (!h) return;
    g_ssl.TLS_client_method = dlsym(h, "TLS_client_method");
    g_ssl.SSL_CTX_new = dlsym(h, "SSL_CTX_new");
    g_ssl.SSL_CTX_free = dlsym(h, "SSL_CTX_free");
    g_ssl.SSL_CTX_set_default_verify_paths = dlsym(h, "SSL_CTX_set_default_verify_paths");
    g_ssl.SSL_CTX_set_verify = dlsym(h, "SSL_CTX_set_verify");
    g_ssl.SSL_new = dlsym(h, "SSL_new");
    g_ssl.SSL_free = dlsym(h, "SSL_free");
    g_ssl.SSL_set_fd = dlsym(h, "SSL_set_fd");
    g_ssl.SSL_ctrl = dlsym(h, "SSL_ctrl");
    g_ssl.SSL_set1_host = dlsym(h, "SSL_set1_host");
    g_ssl.SSL_get_verify_result = dlsym(h, "SSL_get_verify_result");
    g_ssl.SSL_connect = dlsym(h, "SSL_connect");
    g_ssl.SSL_write = dlsym(h, "SSL_write");
    g_ssl.SSL_read = dlsym(h, "SSL_read");
    g_ssl.SSL_shutdown = dlsym(h, "SSL_shutdown");
    if (!g_ssl.TLS_client_method || !g_ssl.SSL_CTX_new || !g_ssl.SSL_CTX_free ||
        !g_ssl.SSL_CTX_set_default_verify_paths || !g_ssl.SSL_CTX_set_verify ||
        !g_ssl.SSL_new || !g_ssl.SSL_free || !g_ssl.SSL_set_fd ||
        !g_ssl.SSL_set1_host || !g_ssl.SSL_get_verify_result ||
        !g_ssl.SSL_connect || !g_ssl.SSL_write || !g_ssl.SSL_read || !g_ssl.SSL_shutdown) {
        return;
    }
    g_ssl.libssl = h;
}

static bool load_openssl_linux(void) {
    pthread_once(&g_ssl_once, init_openssl_linux);
    return g_ssl.libssl != NULL;
}
#endif

static bool http_request(const char *url, const char *method,
                         const char *auth_header, const char *body, size_t body_len,
                         int timeout_ms, http_resp *resp, char *err, size_t err_cap) {
    resp->status = 0;
    br_sb_init(&resp->body);
    if (has_ctl_or_crlf(method) || has_ctl_or_crlf(auth_header)) {
        snprintf(err, err_cap, "invalid control/CRLF characters in HTTP method or Authorization header");
        return false;
    }
    parsed_url u;
    if (!parse_url(url, &u)) {
        snprintf(err, err_cap, "invalid URL: %s", url ? url : "(null)");
        return false;
    }
    if (!u.is_https) {
        return http_plain_request(&u, method, auth_header, body, body_len, timeout_ms, resp, err, err_cap);
    }

#ifdef _WIN32
    /* Native WinHTTP HTTPS client */
    wchar_t whost[256], wpath[2048], wmethod[32];
    MultiByteToWideChar(CP_UTF8, 0, u.host, -1, whost, 256);
    MultiByteToWideChar(CP_UTF8, 0, u.path, -1, wpath, 2048);
    MultiByteToWideChar(CP_UTF8, 0, method, -1, wmethod, 32);

    HINTERNET hSess = WinHttpOpen(L"bloodrun/0.1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSess) { snprintf(err, err_cap, "WinHttpOpen failed"); return false; }
    int tms = timeout_ms > 0 ? timeout_ms : 60000;
    WinHttpSetTimeouts(hSess, 10000, 10000, tms, tms);
    HINTERNET hConn = WinHttpConnect(hSess, whost, (INTERNET_PORT)u.port, 0);
    if (!hConn) { WinHttpCloseHandle(hSess); snprintf(err, err_cap, "WinHttpConnect failed"); return false; }
    HINTERNET hReq = WinHttpOpenRequest(hConn, wmethod, wpath, NULL, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess); snprintf(err, err_cap, "WinHttpOpenRequest failed"); return false; }

    br_strbuf hdrs; br_sb_init(&hdrs);
    br_sb_append_str(&hdrs, "Accept: application/json\r\n");
    if (body && body_len > 0) br_sb_append_str(&hdrs, "Content-Type: application/json\r\n");
    if (auth_header && *auth_header) br_sb_append_fmt(&hdrs, "Authorization: %s\r\n", auth_header);
    int wlen = MultiByteToWideChar(CP_UTF8, 0, hdrs.data, (int)hdrs.len, NULL, 0);
    wchar_t *whdrs = (wchar_t *)calloc((size_t)wlen + 1, sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, hdrs.data, (int)hdrs.len, whdrs, wlen);
    br_sb_free(&hdrs);

    BOOL ok = WinHttpSendRequest(hReq, whdrs, (DWORD)wlen,
                                 (LPVOID)(body ? body : ""), (DWORD)body_len, (DWORD)body_len, 0);
    free(whdrs);
    if (!ok || !WinHttpReceiveResponse(hReq, NULL)) {
        DWORD e = GetLastError();
        WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess);
        snprintf(err, err_cap, "WinHTTP HTTPS request failed (err=%lu)", (unsigned long)e);
        return false;
    }
    DWORD sc = 0, sclen = sizeof(sc);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &sc, &sclen, WINHTTP_NO_HEADER_INDEX);
    resp->status = (int)sc;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
        char *buf = (char *)malloc(avail);
        DWORD got = 0;
        if (WinHttpReadData(hReq, buf, avail, &got) && got > 0) {
            br_sb_append(&resp->body, buf, got);
        }
        free(buf);
        if (got == 0) break;
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    return true;
#else
    if (!load_openssl_linux()) {
        snprintf(err, err_cap, "HTTPS requires libssl.so.3 (or libssl.so.1.1) on Linux");
        return false;
    }
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", u.port);
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(u.host, port_str, &hints, &res) != 0 || !res) {
        snprintf(err, err_cap, "DNS lookup failed for %s", u.host);
        return false;
    }
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); snprintf(err, err_cap, "socket() failed"); return false; }
    struct timeval tv;
    int tms = timeout_ms > 0 ? timeout_ms : 60000;
    tv.tv_sec = tms / 1000; tv.tv_usec = (tms % 1000) * 1000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        close(fd); freeaddrinfo(res);
        snprintf(err, err_cap, "TLS connect failed to %s:%d", u.host, u.port);
        return false;
    }
    freeaddrinfo(res);

    void *sctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    if (!sctx) { close(fd); snprintf(err, err_cap, "SSL_CTX_new failed"); return false; }
    if (g_ssl.SSL_CTX_set_default_verify_paths(sctx) != 1) {
        g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "SSL_CTX_set_default_verify_paths failed");
        return false;
    }
    /* SSL_VERIFY_PEER = 1 */
    g_ssl.SSL_CTX_set_verify(sctx, 1, NULL);
    void *ssl = g_ssl.SSL_new(sctx);
    if (!ssl) { g_ssl.SSL_CTX_free(sctx); close(fd); snprintf(err, err_cap, "SSL_new failed"); return false; }
    g_ssl.SSL_set_fd(ssl, fd);
    /* SSL_CTRL_SET_TLSEXT_HOSTNAME = 55, TLSEXT_NAMETYPE_host_name = 0 */
    if (g_ssl.SSL_ctrl) g_ssl.SSL_ctrl(ssl, 55, 0, (void *)u.host);
    if (g_ssl.SSL_set1_host(ssl, u.host) != 1) {
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "SSL_set1_host failed for %s", u.host);
        return false;
    }
    if (g_ssl.SSL_connect(ssl) != 1 || g_ssl.SSL_get_verify_result(ssl) != 0) {
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "TLS handshake or certificate verification failed for %s", u.host);
        return false;
    }

    br_strbuf req; br_sb_init(&req);
    br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: bloodrun/%s\r\nAccept: application/json\r\nConnection: close\r\n",
                     method, u.path, u.host, BR_VERSION);
    if (auth_header && *auth_header) br_sb_append_fmt(&req, "Authorization: %s\r\n", auth_header);
    if (body && body_len > 0) {
        br_sb_append_fmt(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", body_len);
        br_sb_append(&req, body, body_len);
    } else {
        br_sb_append_str(&req, "Content-Length: 0\r\n\r\n");
    }

    size_t sent = 0;
    bool write_ok = true;
    while (sent < req.len) {
        int n = g_ssl.SSL_write(ssl, req.data + sent, (int)(req.len - sent));
        if (n <= 0) { write_ok = false; break; }
        sent += (size_t)n;
    }
    br_sb_free(&req);
    if (!write_ok) {
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "TLS write failed for %s", u.host);
        return false;
    }

    br_strbuf raw; br_sb_init(&raw);
    char buf[8192];
    bool too_large = false;
    for (;;) {
        int n = g_ssl.SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) break;
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        br_sb_append(&raw, buf, (size_t)n);
    }
    g_ssl.SSL_shutdown(ssl);
    g_ssl.SSL_free(ssl);
    g_ssl.SSL_CTX_free(sctx);
    close(fd);

    if (too_large) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "HTTPS response exceeded 64 MiB cap");
        return false;
    }
    bool ok = parse_http_response(&raw, resp, err, err_cap);
    br_sb_free(&raw);
    return ok;
#endif
}

/* ---- Agent Configuration & Multi-Slot Execution ---- */
typedef struct {
    char name[256];
    char url[1024];
    char broker_url[1024];
    char run_service_url[1024];
    char token[2048];
    char labels[1024];
    char agent_id[128];
} agent_cfg;

static bool load_agent_cfg(const char *path, agent_cfg *cfg, char *err, size_t err_cap) {
    memset(cfg, 0, sizeof(*cfg));
    size_t len = 0;
    char *raw = br_read_file(path, &len);
    if (!raw) {
        snprintf(err, err_cap, "agent config not found: %s (run 'bloodrun agent config ...' first)", path);
        return false;
    }
    br_jval *j = br_json_parse(raw, len);
    free(raw);
    if (!j || j->type != BR_J_OBJ) {
        br_json_free(j);
        snprintf(err, err_cap, "invalid agent config JSON: %s", path);
        return false;
    }
    snprintf(cfg->name, sizeof(cfg->name), "%s", br_json_str(j, "name", "bloodrun-agent"));
    snprintf(cfg->url, sizeof(cfg->url), "%s", br_json_str(j, "url", ""));
    snprintf(cfg->broker_url, sizeof(cfg->broker_url), "%s", br_json_str(j, "broker_url", ""));
    snprintf(cfg->run_service_url, sizeof(cfg->run_service_url), "%s", br_json_str(j, "run_service_url", ""));
    snprintf(cfg->token, sizeof(cfg->token), "%s", br_json_str(j, "token", ""));
    snprintf(cfg->labels, sizeof(cfg->labels), "%s", br_json_str(j, "labels", "self-hosted,bloodrun"));
    snprintf(cfg->agent_id, sizeof(cfg->agent_id), "%s", br_json_str(j, "agent_id", "1"));
    br_json_free(j);
    return true;
}

static bool save_agent_cfg(const char *path, const agent_cfg *cfg) {
    br_strbuf sb; br_sb_init(&sb);
    br_sb_append_str(&sb, "{\n  \"name\": ");
    br_sb_append_json_str(&sb, cfg->name, strlen(cfg->name));
    br_sb_append_str(&sb, ",\n  \"url\": ");
    br_sb_append_json_str(&sb, cfg->url, strlen(cfg->url));
    br_sb_append_str(&sb, ",\n  \"broker_url\": ");
    br_sb_append_json_str(&sb, cfg->broker_url, strlen(cfg->broker_url));
    br_sb_append_str(&sb, ",\n  \"run_service_url\": ");
    br_sb_append_json_str(&sb, cfg->run_service_url, strlen(cfg->run_service_url));
    br_sb_append_str(&sb, ",\n  \"token\": ");
    br_sb_append_json_str(&sb, cfg->token, strlen(cfg->token));
    br_sb_append_str(&sb, ",\n  \"labels\": ");
    br_sb_append_json_str(&sb, cfg->labels, strlen(cfg->labels));
    br_sb_append_str(&sb, ",\n  \"agent_id\": ");
    br_sb_append_json_str(&sb, cfg->agent_id, strlen(cfg->agent_id));
    br_sb_append_str(&sb, "\n}\n");
    bool ok = br_write_file_private(path, sb.data, sb.len);
    br_sb_free(&sb);
    return ok;
}

static int agent_cmd_config(const br_jval *doc, const char *cfg_path) {
    const char *repo_url = br_json_str(doc, "url", NULL);
    const char *token = br_json_str(doc, "token", NULL);
    const char *name = br_json_str(doc, "name", "bloodrun-runner");
    const char *labels = br_json_str(doc, "labels", "self-hosted,bloodrun");
    const char *api_url = br_json_str(doc, "api_url", "https://api.github.com");

    if (!repo_url || !token) {
        fprintf(stderr, "bloodrun agent config: requires --url <repo|org> and --token <reg-token>\n");
        return 2;
    }

    char endpoint[2048];
    snprintf(endpoint, sizeof(endpoint), "%s/actions/runner-registration", api_url);
    char auth[2200];
    snprintf(auth, sizeof(auth), "RemoteAuth %s", token);

    br_strbuf payload; br_sb_init(&payload);
    br_sb_append_str(&payload, "{\"url\":");
    br_sb_append_json_str(&payload, repo_url, strlen(repo_url));
    br_sb_append_str(&payload, ",\"runner_event\":\"register\",\"name\":");
    br_sb_append_json_str(&payload, name, strlen(name));
    br_sb_append_str(&payload, ",\"labels\":");
    br_sb_append_json_str(&payload, labels, strlen(labels));
    br_sb_append_char(&payload, '}');

    http_resp resp;
    char err[512] = {0};
    bool ok = http_request(endpoint, "POST", auth, payload.data, payload.len, 15000, &resp, err, sizeof(err));
    br_sb_free(&payload);
    if (!ok) {
        fprintf(stderr, "bloodrun agent config failed: %s\n", err);
        return 1;
    }
    if (resp.status < 200 || resp.status >= 300) {
        fprintf(stderr, "bloodrun agent config rejected (HTTP %d): %s\n", resp.status, resp.body.data ? resp.body.data : "");
        br_sb_free(&resp.body);
        return 1;
    }

    br_jval *reg = br_json_parse(resp.body.data ? resp.body.data : "", resp.body.len);
    br_sb_free(&resp.body);
    if (!reg || reg->type != BR_J_OBJ) {
        br_json_free(reg);
        fprintf(stderr, "bloodrun agent config: invalid JSON response\n");
        return 1;
    }

    agent_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.name, sizeof(cfg.name), "%s", name);
    snprintf(cfg.url, sizeof(cfg.url), "%s", repo_url);
    snprintf(cfg.labels, sizeof(cfg.labels), "%s", labels);
    const char *svc_url = br_json_str(reg, "url", api_url);
    const char *broker_url = br_json_str(reg, "broker_url", svc_url);
    const char *run_url = br_json_str(reg, "run_service_url", svc_url);
    const char *tok = br_json_str(reg, "token", token);
    const char *aid = br_json_str(reg, "agent_id", NULL);
    snprintf(cfg.broker_url, sizeof(cfg.broker_url), "%s", broker_url);
    snprintf(cfg.run_service_url, sizeof(cfg.run_service_url), "%s", run_url);
    snprintf(cfg.token, sizeof(cfg.token), "%s", tok);
    if (aid) snprintf(cfg.agent_id, sizeof(cfg.agent_id), "%s", aid);
    else br_uuid_v4(cfg.agent_id);
    br_json_free(reg);

    if (!save_agent_cfg(cfg_path, &cfg)) {
        fprintf(stderr, "bloodrun agent config: failed to write %s\n", cfg_path);
        return 1;
    }
    printf("Configured bloodrun agent '%s' (labels=%s) -> %s\n", cfg.name, cfg.labels, cfg_path);
    return 0;
}

typedef struct {
    agent_cfg cfg;
    int       slot_id;
    bool      once;
    bool      sandbox;
    bool      use_cache;
    bool      json_out;
    char      cache_dir[4096];
    int       jobs_completed;
    int       jobs_failed;
    double    last_job_ms;
} slot_ctx;

/* Execute an acquired GitHub Actions job manifest natively */
static bool execute_acquired_job(slot_ctx *sc, const br_jval *job_manifest,
                                 const char *auth, br_strbuf *out_conclusion, br_kvmap *out_job_outputs) {
    double jt0 = br_now_ms();
    char tmp_root[2048], job_ws[4096], art_dir[4096], rnd[17];
    br_temp_dir(tmp_root, sizeof(tmp_root));
    br_random_hex(rnd, 8);
    snprintf(job_ws, sizeof(job_ws), "%s%sbr-agent-ws-%s", tmp_root,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);
    snprintf(art_dir, sizeof(art_dir), "%s%sbr-agent-art-%s", tmp_root,
#ifdef _WIN32
        "\\",
#else
        "/",
#endif
        rnd);
    br_mkdir_private(job_ws);
    br_mkdir_private(art_dir);

    const br_jval *plan = br_json_get(job_manifest, "plan");
    const char *timeline_url = br_json_str(job_manifest, "timeline_url", NULL);
    const char *logs_url = br_json_str(job_manifest, "logs_url", NULL);
    const char *job_name = br_json_str(job_manifest, "job_name", br_json_str(plan, "jobId", "job"));
    /* Never trust remote job_manifest for host repo_root (prevents host filesystem exfiltration) */
    const char *repo_root = job_ws;

    br_expr_ctx ectx;
    br_expr_ctx_init(&ectx);
    ectx.workspace = br_strdup(job_ws);
    br_kv_set(&ectx.github, "workspace", job_ws);
    br_kv_set(&ectx.github, "job", job_name);
    br_kv_set(&ectx.runner, "name", sc->cfg.name);
#ifdef _WIN32
    br_kv_set(&ectx.runner, "os", "Windows");
#else
    br_kv_set(&ectx.runner, "os", "Linux");
#endif

    br_strlist masks; br_sl_init(&masks);
    const br_jval *secrets = br_json_get(job_manifest, "secrets");
    if (secrets && secrets->type == BR_J_OBJ) {
        for (size_t i = 0; i < secrets->len; i++) {
            if (secrets->items[i]->type == BR_J_STR) {
                br_kv_set(&ectx.secrets, secrets->keys[i], secrets->items[i]->sval);
                if (strlen(secrets->items[i]->sval) >= 3) br_sl_push(&masks, secrets->items[i]->sval);
            }
        }
    }
    const br_jval *vars = br_json_get(job_manifest, "variables");
    if (vars && vars->type == BR_J_OBJ) {
        for (size_t i = 0; i < vars->len; i++) {
            if (vars->items[i]->type == BR_J_STR) br_kv_set(&ectx.env, vars->keys[i], vars->items[i]->sval);
        }
    }

    br_strlist extra_path; br_sl_init(&extra_path);
    br_strbuf all_logs; br_sb_init(&all_logs);
    bool all_ok = true;

    const br_jval *steps = br_json_get(job_manifest, "steps");
    if (steps && steps->type == BR_J_ARR) {
        for (size_t i = 0; i < steps->len; i++) {
            const br_jval *st = steps->items[i];
            if (!st || st->type != BR_J_OBJ) continue;
            const char *sname = br_json_str(st, "name", "step");
            const char *sid = br_json_str(st, "id", NULL);
            const char *run = br_json_str(st, "run", NULL);
            const char *uses = br_json_str(st, "uses", NULL);
            const char *shell = br_json_str(st, "shell", NULL);
            const char *cond = br_json_str(st, "if", NULL);

            char err[512] = {0};
            bool should = true;
            br_expr_eval_if(cond, &ectx, &should, err, sizeof(err));
            if (!should) continue;

            /* Report step in_progress to timeline if provided */
            if (timeline_url && *timeline_url) {
                br_strbuf tb; br_sb_init(&tb);
                br_sb_append_str(&tb, "{\"step\":");
                br_sb_append_json_str(&tb, sname, strlen(sname));
                br_sb_append_str(&tb, ",\"state\":\"in_progress\"}");
                http_resp tr;
                if (http_request(timeline_url, "PATCH", auth, tb.data, tb.len, 5000, &tr, err, sizeof(err))) br_sb_free(&tr.body);
                br_sb_free(&tb);
            }

            br_kvmap out_env, out_outputs, out_state;
            br_kv_init(&out_env); br_kv_init(&out_outputs); br_kv_init(&out_state);
            br_strbuf slog; br_sb_init(&slog);
            bool step_ok = true;

            if (uses && *uses) {
                br_kvmap with; br_kv_init(&with);
                const br_jval *wn = br_json_get(st, "with");
                if (wn && wn->type == BR_J_OBJ) {
                    for (size_t k = 0; k < wn->len; k++) {
                        if (wn->items[k]->type == BR_J_STR) br_kv_set(&with, wn->keys[k], wn->items[k]->sval);
                    }
                }
                br_action_req areq;
                memset(&areq, 0, sizeof(areq));
                areq.uses = uses;
                areq.with = &with;
                areq.env = &ectx.env;
                areq.repo_root = repo_root;
                areq.workspace = job_ws;
                areq.cache_dir = sc->cache_dir;
                areq.artifact_dir = art_dir;
                areq.allow_native = true;
                areq.out_env = &out_env;
                areq.out_path = &extra_path;
                areq.out_outputs = &out_outputs;
                areq.out_log = &slog;
                double ams = 0;
                (void)br_action_try_native(&areq, &step_ok, &ams, err, sizeof(err));
                br_kv_free(&with);
            } else if (run && *run) {
                br_strbuf cmd; br_sb_init(&cmd);
                br_expr_interpolate(run, &ectx, &cmd, err, sizeof(err));
                br_exec_req ereq;
                memset(&ereq, 0, sizeof(ereq));
                ereq.command = cmd.data ? cmd.data : "";
                ereq.shell = shell;
                ereq.workdir = job_ws;
                ereq.env = &ectx.env;
                ereq.extra_path = &extra_path;
                ereq.masks = &masks;
                ereq.sandbox = sc->sandbox;
                ereq.stream_live = !sc->json_out;
                ereq.log_prefix = "[agent] ";
                ereq.out_env = &out_env;
                ereq.out_path = &extra_path;
                ereq.out_outputs = &out_outputs;
                ereq.out_state = &out_state;
                ereq.out_masks = &masks;
                ereq.out_log = &slog;
                br_exec_res eres;
                if (!br_exec_run(&ereq, &eres, err, sizeof(err)) || eres.exit_code != 0) step_ok = false;
                br_sb_free(&cmd);
            }

            br_kv_copy(&ectx.env, &out_env);
            if (sid && *sid) {
                for (size_t o = 0; o < out_outputs.len; o++) {
                    char k[512];
                    snprintf(k, sizeof(k), "%s.outputs.%s", sid, out_outputs.items[o].key);
                    br_kv_set(&ectx.steps, k, out_outputs.items[o].val);
                    br_kv_set(out_job_outputs, out_outputs.items[o].key, out_outputs.items[o].val);
                }
            }
            if (slog.len > 0) {
                br_mask_string(slog.data, slog.len, &masks, &all_logs);
            }

            if (timeline_url && *timeline_url) {
                br_strbuf tb; br_sb_init(&tb);
                br_sb_append_str(&tb, "{\"step\":");
                br_sb_append_json_str(&tb, sname, strlen(sname));
                br_sb_append_fmt(&tb, ",\"state\":\"completed\",\"result\":\"%s\"}", step_ok ? "succeeded" : "failed");
                http_resp tr;
                if (http_request(timeline_url, "PATCH", auth, tb.data, tb.len, 5000, &tr, err, sizeof(err))) br_sb_free(&tr.body);
                br_sb_free(&tb);
            }
            if (!step_ok) {
                all_ok = false;
                ectx.job_failed = true;
            }
            br_kv_free(&out_env); br_kv_free(&out_outputs); br_kv_free(&out_state); br_sb_free(&slog);
        }
    }

    /* Upload masked log stream */
    if (logs_url && *logs_url && all_logs.len > 0) {
        br_strbuf lb; br_sb_init(&lb);
        br_sb_append_str(&lb, "{\"log\":");
        br_sb_append_json_str(&lb, all_logs.data, all_logs.len);
        br_sb_append_char(&lb, '}');
        http_resp lr; char err[256];
        if (http_request(logs_url, "POST", auth, lb.data, lb.len, 5000, &lr, err, sizeof(err))) br_sb_free(&lr.body);
        br_sb_free(&lb);
    }

    br_sb_append_str(out_conclusion, all_ok ? "success" : "failure");
    sc->last_job_ms = br_now_ms() - jt0;

    br_sb_free(&all_logs);
    br_sl_free(&extra_path);
    br_sl_free(&masks);
    br_expr_ctx_free(&ectx);
    br_rm_rf(job_ws);
    br_rm_rf(art_dir);
    return all_ok;
}

#ifdef _WIN32
static DWORD WINAPI agent_slot_thread(LPVOID arg)
#else
static void *agent_slot_thread(void *arg)
#endif
{
    slot_ctx *sc = (slot_ctx *)arg;
    char auth[2200];
    snprintf(auth, sizeof(auth), "Bearer %s", sc->cfg.token);

    char sess_id[64];
    br_uuid_v4(sess_id);

    /* 1. Create broker session */
    char sess_url[2048];
    snprintf(sess_url, sizeof(sess_url), "%s/sessions", sc->cfg.broker_url);
    br_strbuf sp; br_sb_init(&sp);
    br_sb_append_fmt(&sp, "{\"sessionId\":\"%s\",\"agent\":{\"name\":", sess_id);
    br_sb_append_json_str(&sp, sc->cfg.name, strlen(sc->cfg.name));
    br_sb_append_fmt(&sp, ",\"slot\":%d,\"version\":\"%s\"}}", sc->slot_id, BR_VERSION);
    http_resp sresp; char err[512] = {0};
    if (!http_request(sess_url, "POST", auth, sp.data, sp.len, 15000, &sresp, err, sizeof(err))) {
        br_sb_free(&sp);
        fprintf(stderr, "[slot %d] session create failed: %s\n", sc->slot_id, err);
        sc->jobs_failed++;
        goto done;
    }
    br_sb_free(&sp);
    if (sresp.body.len > 0) {
        br_jval *sj = br_json_parse(sresp.body.data, sresp.body.len);
        const char *sid = br_json_str(sj, "sessionId", NULL);
        if (sid && is_safe_session_id(sid) && strlen(sid) < sizeof(sess_id)) {
            snprintf(sess_id, sizeof(sess_id), "%s", sid);
        }
        br_json_free(sj);
    }
    br_sb_free(&sresp.body);

    /* 2. Broker long-poll loop */
    for (;;) {
        char poll_url[2048];
        snprintf(poll_url, sizeof(poll_url), "%s/message?sessionId=%s&status=Online&runnerVersion=%s",
                 sc->cfg.broker_url, sess_id, BR_VERSION);
        http_resp presp;
        if (!http_request(poll_url, "GET", auth, NULL, 0, 55000, &presp, err, sizeof(err))) {
            fprintf(stderr, "[slot %d] broker poll error: %s\n", sc->slot_id, err);
            if (sc->once) break;
            continue;
        }
        if (presp.status == 204 || presp.status == 202 || presp.body.len == 0) {
            br_sb_free(&presp.body);
            if (sc->once) break;
            continue;
        }
        br_jval *msg = br_json_parse(presp.body.data, presp.body.len);
        br_sb_free(&presp.body);
        if (!msg || msg->type != BR_J_OBJ) {
            br_json_free(msg);
            if (sc->once) break;
            continue;
        }
        const char *job_msg_id = br_json_str(msg, "jobMessageId", br_json_str(msg, "runnerRequestId", NULL));
        if (!job_msg_id) {
            br_json_free(msg);
            if (sc->once) break;
            continue;
        }

        /* 3. Acquire job */
        char acq_url[2048];
        snprintf(acq_url, sizeof(acq_url), "%s/acquirejob", sc->cfg.run_service_url);
        br_strbuf ap; br_sb_init(&ap);
        br_sb_append_str(&ap, "{\"jobMessageId\":");
        br_sb_append_json_str(&ap, job_msg_id, strlen(job_msg_id));
#ifdef _WIN32
        br_sb_append_str(&ap, ",\"runnerOS\":\"Windows\"}");
#else
        br_sb_append_str(&ap, ",\"runnerOS\":\"Linux\"}");
#endif
        http_resp aresp;
        bool acq_ok = http_request(acq_url, "POST", auth, ap.data, ap.len, 15000, &aresp, err, sizeof(err));
        br_sb_free(&ap);
        br_json_free(msg);

        if (!acq_ok || aresp.status == 409) {
            br_sb_free(&aresp.body);
            if (sc->once) break;
            continue;
        }

        br_jval *manifest = br_json_parse(aresp.body.data ? aresp.body.data : "", aresp.body.len);
        br_sb_free(&aresp.body);
        if (!manifest || manifest->type != BR_J_OBJ) {
            br_json_free(manifest);
            if (sc->once) break;
            continue;
        }

        /* 4. Execute steps natively */
        br_strbuf conclusion; br_sb_init(&conclusion);
        br_kvmap jout; br_kv_init(&jout);
        bool job_ok = execute_acquired_job(sc, manifest, auth, &conclusion, &jout);

        /* 5. Complete job */
        const br_jval *plan = br_json_get(manifest, "plan");
        const char *plan_id = br_json_str(plan, "planId", "");
        const char *job_id = br_json_str(plan, "jobId", "");

        char comp_url[2048];
        snprintf(comp_url, sizeof(comp_url), "%s/completejob", sc->cfg.run_service_url);
        br_strbuf cp; br_sb_init(&cp);
        br_sb_append_str(&cp, "{\"planId\":");
        br_sb_append_json_str(&cp, plan_id, strlen(plan_id));
        br_sb_append_str(&cp, ",\"jobId\":");
        br_sb_append_json_str(&cp, job_id, strlen(job_id));
        br_sb_append_str(&cp, ",\"conclusion\":");
        br_sb_append_json_str(&cp, conclusion.data ? conclusion.data : "failure", conclusion.len);
        br_sb_append_str(&cp, ",\"outputs\":{");
        for (size_t k = 0; k < jout.len; k++) {
            if (k) br_sb_append_char(&cp, ',');
            br_sb_append_json_str(&cp, jout.items[k].key, strlen(jout.items[k].key));
            br_sb_append_char(&cp, ':');
            br_sb_append_json_str(&cp, jout.items[k].val, strlen(jout.items[k].val));
        }
        br_sb_append_fmt(&cp, "},\"elapsed_ms\":%.2f}", sc->last_job_ms);

        http_resp cresp;
        if (http_request(comp_url, "POST", auth, cp.data, cp.len, 15000, &cresp, err, sizeof(err))) {
            br_sb_free(&cresp.body);
        }
        br_sb_free(&cp);
        br_sb_free(&conclusion);
        br_kv_free(&jout);
        br_json_free(manifest);

        if (job_ok) sc->jobs_completed++;
        else sc->jobs_failed++;

        if (sc->once) break;
    }

    /* Cleanly close broker session */
    char del_url[2048];
    snprintf(del_url, sizeof(del_url), "%s/sessions/%s", sc->cfg.broker_url, sess_id);
    http_resp dresp;
    if (http_request(del_url, "DELETE", auth, NULL, 0, 5000, &dresp, err, sizeof(err))) {
        br_sb_free(&dresp.body);
    }

done:
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

/* ---- FFI: br_cli_agent ---- */
int32_t br_cli_agent(const uint8_t *args_json, size_t args_len) {
    br_jval *doc = br_json_parse((const char *)args_json, args_len);
    const char *action = br_json_str(doc, "action", "status");
    const char *cfg_path = br_json_str(doc, "config", ".bloodrun-agent.json");

    int rc = 0;
    if (strcmp(action, "config") == 0) {
        rc = agent_cmd_config(doc, cfg_path);
    } else if (strcmp(action, "remove") == 0) {
        if (br_file_exists(cfg_path)) {
            br_rm_rf(cfg_path);
            printf("Removed agent config: %s\n", cfg_path);
        } else {
            printf("No agent config at %s\n", cfg_path);
        }
    } else if (strcmp(action, "status") == 0) {
        agent_cfg cfg; char err[256];
        if (!load_agent_cfg(cfg_path, &cfg, err, sizeof(err))) {
            fprintf(stderr, "%s\n", err);
            rc = 1;
        } else {
            printf("Agent:       %s\nURL:         %s\nBroker:      %s\nRun Service: %s\nLabels:      %s\n",
                   cfg.name, cfg.url, cfg.broker_url, cfg.run_service_url, cfg.labels);
        }
    } else if (strcmp(action, "run") == 0) {
        agent_cfg cfg; char err[256];
        if (!load_agent_cfg(cfg_path, &cfg, err, sizeof(err))) {
            fprintf(stderr, "%s\n", err);
            br_json_free(doc);
            return 1;
        }
        int slots = (int)br_json_num(doc, "slots", 1);
        if (slots < 1) slots = 1;
        if (slots > 32) slots = 32;
        bool once = br_json_bool(doc, "once", false);
        bool sandbox = br_json_bool(doc, "sandbox", false);
        bool use_cache = br_json_bool(doc, "cache", false);
        bool json_out = br_json_bool(doc, "json", false);

        double t0 = br_now_ms();
        slot_ctx *ctxs = (slot_ctx *)calloc((size_t)slots, sizeof(slot_ctx));
        char cdir[4096]; br_default_cache_dir(cdir, sizeof(cdir));
        for (int i = 0; i < slots; i++) {
            ctxs[i].cfg = cfg;
            ctxs[i].slot_id = i + 1;
            ctxs[i].once = once;
            ctxs[i].sandbox = sandbox;
            ctxs[i].use_cache = use_cache;
            ctxs[i].json_out = json_out;
            snprintf(ctxs[i].cache_dir, sizeof(ctxs[i].cache_dir), "%s", cdir);
        }

        if (!json_out) {
            printf("bloodrun agent %s started (%d concurrent slot%s, broker=%s)\n",
                   BR_VERSION, slots, slots > 1 ? "s" : "", cfg.broker_url);
            fflush(stdout);
        }

#ifdef _WIN32
        HANDLE *th = (HANDLE *)calloc((size_t)slots, sizeof(HANDLE));
        for (int i = 0; i < slots; i++) th[i] = CreateThread(NULL, 0, agent_slot_thread, &ctxs[i], 0, NULL);
        for (int i = 0; i < slots; i++) {
            if (th[i]) { WaitForSingleObject(th[i], INFINITE); CloseHandle(th[i]); }
        }
        free(th);
#else
        signal(SIGPIPE, SIG_IGN);
        pthread_t *th = (pthread_t *)calloc((size_t)slots, sizeof(pthread_t));
        int created = 0;
        for (int i = 0; i < slots; i++) {
            if (pthread_create(&th[created], NULL, agent_slot_thread, &ctxs[i]) == 0) created++;
        }
        for (int i = 0; i < created; i++) pthread_join(th[i], NULL);
        free(th);
#endif
        int total_ok = 0, total_fail = 0;
        for (int i = 0; i < slots; i++) {
            total_ok += ctxs[i].jobs_completed;
            total_fail += ctxs[i].jobs_failed;
        }
        double elapsed = br_now_ms() - t0;
        if (json_out) {
            printf("{\"slots\":%d,\"completed\":%d,\"failed\":%d,\"elapsed_ms\":%.2f,\"ok\":%s}\n",
                   slots, total_ok, total_fail, elapsed, total_fail == 0 ? "true" : "false");
            fflush(stdout);
        } else {
            printf("bloodrun agent stopped: %d completed, %d failed (%.1f ms)\n", total_ok, total_fail, elapsed);
        }
        if (total_fail > 0) rc = 1;
        free(ctxs);
    } else {
        fprintf(stderr, "bloodrun agent: unknown subcommand '%s' (expected config|run|status|remove)\n", action);
        rc = 2;
    }

    br_json_free(doc);
    return rc;
}
