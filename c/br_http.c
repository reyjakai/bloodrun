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
#include <wincrypt.h>
#include <bcrypt.h>
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

/* ============================================================================
 * Minimal Native OS HTTP/HTTPS Transport Shim (br_http.c)
 *   - Plain HTTP/1.1 over TCP sockets (sub-millisecond local/mock brokers)
 *   - HTTPS via WinHTTP (Windows) or dlopen(libssl) with full cert/SNI/host
 *     verification (Linux) — zero compile-time OpenSSL dependency!
 * ============================================================================ */

typedef struct {
    bool is_https;
    char host[256];
    int  port;
    char path[2048];
} parsed_url;

#define BR_MAX_HTTP_RESP_BYTES (64U * 1024U * 1024U)

static bool is_valid_http_method(const char *s) {
    if (!s || !*s || strlen(s) > 24) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (!(isalnum(c) || c == '!' || c == '#' || c == '$' || c == '%' || c == '&' ||
              c == '\'' || c == '*' || c == '+' || c == '-' || c == '.' || c == '^' ||
              c == '_' || c == '`' || c == '|' || c == '~')) {
            return false;
        }
    }
    return true;
}

static bool has_ctl_or_crlf(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return true;
    }
    return false;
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
    if (*p == '[') {
        const char *rb = memchr(p + 1, ']', (size_t)(host_end - (p + 1)));
        if (!rb) return false;
        size_t hlen = (size_t)(rb - (p + 1));
        if (hlen == 0 || hlen >= sizeof(out->host)) return false;
        memcpy(out->host, p + 1, hlen);
        out->host[hlen] = '\0';
        if (rb + 1 < host_end) {
            if (rb[1] != ':') return false;
            colon = rb + 1;
        }
    } else {
        for (const char *c = p; c < host_end; c++) {
            if (*c == ':') { colon = c; break; }
        }
        size_t hlen = colon ? (size_t)(colon - p) : (size_t)(host_end - p);
        if (hlen == 0 || hlen >= sizeof(out->host)) return false;
        memcpy(out->host, p, hlen);
        out->host[hlen] = '\0';
    }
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

static bool parse_http_response(const br_strbuf *raw, br_http_resp *resp, char *err, size_t err_cap) {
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
    bool has_cl = false;
    size_t expected_cl = 0;
    for (const char *h = raw->data; h < hdr_end; h++) {
        if ((h == raw->data || h[-1] == '\n') && br_strncasecmp(h, "transfer-encoding:", 18) == 0) {
            const char *eol = strstr(h, "\r\n");
            if (!eol || eol > hdr_end) eol = hdr_end;
            for (const char *q = h + 18; q + 7 <= eol; q++) {
                if (br_strncasecmp(q, "chunked", 7) == 0) { chunked = true; break; }
            }
        } else if ((h == raw->data || h[-1] == '\n') && br_strncasecmp(h, "content-length:", 15) == 0) {
            const char *p = h + 15;
            while (p < hdr_end && (*p == ' ' || *p == '\t')) p++;
            char *ep = NULL;
            unsigned long clv = strtoul(p, &ep, 10);
            if (ep && ep > p) { has_cl = true; expected_cl = (size_t)clv; }
        }
    }
    if (chunked) {
        const char *cp = bstart;
        const char *cend = bstart + blen;
        bool saw_term = false;
        while (cp < cend) {
            char *next = NULL;
            unsigned long csz = strtoul(cp, &next, 16);
            if (!next || next == cp) break;
            const char *crlf = strstr(next, "\r\n");
            if (!crlf || crlf >= cend) break;
            cp = crlf + 2;
            if (csz == 0) { saw_term = true; break; }
            if (csz > (size_t)(cend - cp)) {
                snprintf(err, err_cap, "truncated HTTP chunk");
                return false;
            }
            if (!br_sb_append(&resp->body, cp, (size_t)csz)) return false;
            cp += csz;
            if (cp + 2 <= cend && cp[0] == '\r' && cp[1] == '\n') cp += 2;
        }
        if (!saw_term) {
            snprintf(err, err_cap, "unterminated chunked HTTP response");
            return false;
        }
    } else {
        if (has_cl && blen < expected_cl) {
            snprintf(err, err_cap, "truncated HTTP response body (%zu < %zu)", blen, expected_cl);
            return false;
        }
        size_t take = (has_cl && blen > expected_cl) ? expected_cl : blen;
        if (!br_sb_append(&resp->body, bstart, take)) return false;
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

static bool http_plain_request(const parsed_url *u, const char *method,
                               const char *auth_header, const char *body, size_t body_len,
                               int timeout_ms, br_http_resp *resp, char *err, size_t err_cap) {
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
    if (strchr(u->host, ':')) {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: [%s]:%d\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u->path, u->host, u->port, BR_VERSION);
    } else {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s:%d\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u->path, u->host, u->port, BR_VERSION);
    }
    if (auth_header && *auth_header) br_sb_append_fmt(&req, "Authorization: %s\r\n", auth_header);
    if (body && body_len > 0) {
        br_sb_append_fmt(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", body_len);
        br_sb_append(&req, body, body_len);
    } else if (br_strncasecmp(method, "GET", 4) == 0 || br_strncasecmp(method, "HEAD", 5) == 0) {
        br_sb_append_str(&req, "\r\n");
    } else {
        br_sb_append_str(&req, "Content-Length: 0\r\n\r\n");
    }

    size_t sent = 0;
    while (sent < req.len) {
#ifdef _WIN32
        int n = send(fd, req.data + sent, (int)(req.len - sent), 0);
#else
        ssize_t n = send(fd, req.data + sent, req.len - sent, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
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
    bool recv_err = false;
    for (;;) {
#ifdef _WIN32
        int n = recv(fd, buf, sizeof(buf), 0);
#else
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n < 0) { recv_err = true; break; }
        if (n == 0) break;
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        br_sb_append(&raw, buf, (size_t)n);
    }
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
    if (recv_err) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "HTTP recv failed");
        return false;
    }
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
    int   (*SSL_get_error)(const void *, int);
    int   (*SSL_shutdown)(void *);
} br_openssl;

static br_openssl g_ssl;
static pthread_once_t g_ssl_once = PTHREAD_ONCE_INIT;

static bool is_ip_literal_host(const char *host) {
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, host, &a4) == 1) return true;
    if (inet_pton(AF_INET6, host, &a6) == 1) return true;
    return false;
}

static void init_openssl_linux(void) {
    signal(SIGPIPE, SIG_IGN);
    static const char *names[] = {
        "libssl.so.3", "libssl.so.1.1", "libssl.so",
        "libssl.3.dylib", "libssl.dylib",
        "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
        "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
        NULL
    };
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
    g_ssl.SSL_get_error = dlsym(h, "SSL_get_error");
    g_ssl.SSL_shutdown = dlsym(h, "SSL_shutdown");
    if (!g_ssl.TLS_client_method || !g_ssl.SSL_CTX_new || !g_ssl.SSL_CTX_free ||
        !g_ssl.SSL_CTX_set_default_verify_paths || !g_ssl.SSL_CTX_set_verify ||
        !g_ssl.SSL_new || !g_ssl.SSL_free || !g_ssl.SSL_set_fd ||
        !g_ssl.SSL_set1_host || !g_ssl.SSL_get_verify_result ||
        !g_ssl.SSL_connect || !g_ssl.SSL_write || !g_ssl.SSL_read || !g_ssl.SSL_shutdown) {
        dlclose(h);
        return;
    }
    g_ssl.libssl = h;
}

static bool load_openssl_linux(void) {
    pthread_once(&g_ssl_once, init_openssl_linux);
    return g_ssl.libssl != NULL;
}
#endif

bool br_http_request(const char *url, const char *method,
                     const char *auth_header, const char *body, size_t body_len,
                     int timeout_ms, br_http_resp *resp, char *err, size_t err_cap) {
    resp->status = 0;
    br_sb_init(&resp->body);
    if (!is_valid_http_method(method) || has_ctl_or_crlf(auth_header)) {
        snprintf(err, err_cap, "invalid HTTP method or Authorization header");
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
    wchar_t whost[256], wpath[2048], wmethod[32], wua[64];
    MultiByteToWideChar(CP_UTF8, 0, u.host, -1, whost, 256);
    MultiByteToWideChar(CP_UTF8, 0, u.path, -1, wpath, 2048);
    MultiByteToWideChar(CP_UTF8, 0, method, -1, wmethod, 32);
    MultiByteToWideChar(CP_UTF8, 0, "bloodrun/" BR_VERSION, -1, wua, 64);

    HINTERNET hSess = WinHttpOpen(wua, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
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
    br_sb_append_str(&hdrs, "Accept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\n");
    if (body && body_len > 0) br_sb_append_str(&hdrs, "Content-Type: application/json\r\n");
    if (auth_header && *auth_header) br_sb_append_fmt(&hdrs, "Authorization: %s\r\n", auth_header);
    int wlen = MultiByteToWideChar(CP_UTF8, 0, hdrs.data, (int)hdrs.len, NULL, 0);
    wchar_t *whdrs = (wchar_t *)calloc((size_t)wlen + 1, sizeof(wchar_t));
    if (!whdrs) {
        br_sb_free(&hdrs);
        WinHttpCloseHandle(hReq); WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess);
        snprintf(err, err_cap, "out of memory");
        return false;
    }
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
    bool win_too_large = false;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail) || avail == 0) break;
        if (resp->body.len + (size_t)avail > BR_MAX_HTTP_RESP_BYTES) { win_too_large = true; break; }
        char *buf = (char *)malloc(avail);
        if (!buf) { win_too_large = true; break; }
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
    if (win_too_large) {
        snprintf(err, err_cap, "HTTPS response exceeded 64 MiB cap");
        return false;
    }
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
    g_ssl.SSL_CTX_set_verify(sctx, 1, NULL);
    void *ssl = g_ssl.SSL_new(sctx);
    if (!ssl) { g_ssl.SSL_CTX_free(sctx); close(fd); snprintf(err, err_cap, "SSL_new failed"); return false; }
    g_ssl.SSL_set_fd(ssl, fd);
    if (g_ssl.SSL_ctrl && !is_ip_literal_host(u.host)) g_ssl.SSL_ctrl(ssl, 55, 0, (void *)u.host);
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
    bool is_v6 = strchr(u.host, ':') != NULL;
    if (u.port != 443) {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s%s%s:%d\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u.path, is_v6 ? "[" : "", u.host, is_v6 ? "]" : "", u.port, BR_VERSION);
    } else {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s%s%s\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u.path, is_v6 ? "[" : "", u.host, is_v6 ? "]" : "", BR_VERSION);
    }
    if (auth_header && *auth_header) br_sb_append_fmt(&req, "Authorization: %s\r\n", auth_header);
    if (body && body_len > 0) {
        br_sb_append_fmt(&req, "Content-Type: application/json\r\nContent-Length: %zu\r\n\r\n", body_len);
        br_sb_append(&req, body, body_len);
    } else if (br_strncasecmp(method, "GET", 4) == 0 || br_strncasecmp(method, "HEAD", 5) == 0) {
        br_sb_append_str(&req, "\r\n");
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
    bool tls_err = false;
    for (;;) {
        int n = g_ssl.SSL_read(ssl, buf, sizeof(buf));
        if (n < 0) {
            int se = g_ssl.SSL_get_error ? g_ssl.SSL_get_error(ssl, n) : -1;
            if (se == 6) break; /* SSL_ERROR_ZERO_RETURN: clean TLS EOF */
            tls_err = true;
            break;
        }
        if (n == 0) break;
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        br_sb_append(&raw, buf, (size_t)n);
    }
    g_ssl.SSL_shutdown(ssl);
    g_ssl.SSL_free(ssl);
    g_ssl.SSL_CTX_free(sctx);
    close(fd);

    if (tls_err) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "TLS read failed for %s", u.host);
        return false;
    }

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

/* ============================================================================
 * Zero-Dep RS256 (RSASSA-PKCS1-v1_5 + SHA-256) PEM Signer for GitHub App JWTs
 *   - Linux/macOS: dlopen(libcrypto.so.3 / libcrypto.so.1.1 / libcrypto.dylib)
 *   - Windows:     CryptStringToBinaryA + CryptDecodeObjectEx + BCryptSignHash
 *   - Supports both PKCS#1 (`BEGIN RSA PRIVATE KEY`) & PKCS#8 (`BEGIN PRIVATE KEY`)
 * ============================================================================ */

#ifndef _WIN32
typedef struct {
    void *libcrypto;
    void *(*BIO_new_mem_buf)(const void *buf, int len);
    int   (*BIO_free)(void *a);
    void *(*PEM_read_bio_PrivateKey)(void *bp, void **x, void *cb, void *u);
    void  (*EVP_PKEY_free)(void *pkey);
    int   (*EVP_PKEY_get_base_id)(const void *pkey);
    void *(*EVP_MD_CTX_new)(void);
    void  (*EVP_MD_CTX_free)(void *ctx);
    const void *(*EVP_sha256)(void);
    int   (*EVP_DigestSignInit)(void *ctx, void **pctx, const void *type, void *e, void *pkey);
    int   (*EVP_DigestSignUpdate)(void *ctx, const void *d, size_t cnt);
    int   (*EVP_DigestSignFinal)(void *ctx, unsigned char *sigret, size_t *siglen);
} br_crypto_api;

static int br_no_pem_pass_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf; (void)size; (void)rwflag; (void)u;
    return -1;
}

static br_crypto_api g_crypto = {0};
static pthread_once_t g_crypto_once = PTHREAD_ONCE_INIT;

static void init_crypto_linux(void) {
    const char *names[] = {
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so",
        "libcrypto.3.dylib", "libcrypto.dylib",
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib"
    };
    void *h = NULL;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        h = dlopen(names[i], RTLD_LAZY);
        if (h) break;
    }
    if (!h) return;
    g_crypto.BIO_new_mem_buf         = dlsym(h, "BIO_new_mem_buf");
    g_crypto.BIO_free                = dlsym(h, "BIO_free");
    g_crypto.PEM_read_bio_PrivateKey = dlsym(h, "PEM_read_bio_PrivateKey");
    g_crypto.EVP_PKEY_free           = dlsym(h, "EVP_PKEY_free");
    g_crypto.EVP_PKEY_get_base_id    = dlsym(h, "EVP_PKEY_get_base_id");
    if (!g_crypto.EVP_PKEY_get_base_id) g_crypto.EVP_PKEY_get_base_id = dlsym(h, "EVP_PKEY_base_id");
    g_crypto.EVP_MD_CTX_new          = dlsym(h, "EVP_MD_CTX_new");
    if (!g_crypto.EVP_MD_CTX_new) g_crypto.EVP_MD_CTX_new = dlsym(h, "EVP_MD_CTX_create");
    g_crypto.EVP_MD_CTX_free         = dlsym(h, "EVP_MD_CTX_free");
    if (!g_crypto.EVP_MD_CTX_free) g_crypto.EVP_MD_CTX_free = dlsym(h, "EVP_MD_CTX_destroy");
    g_crypto.EVP_sha256              = dlsym(h, "EVP_sha256");
    g_crypto.EVP_DigestSignInit      = dlsym(h, "EVP_DigestSignInit");
    g_crypto.EVP_DigestSignUpdate    = dlsym(h, "EVP_DigestSignUpdate");
    if (!g_crypto.EVP_DigestSignUpdate) g_crypto.EVP_DigestSignUpdate = dlsym(h, "EVP_DigestUpdate");
    g_crypto.EVP_DigestSignFinal     = dlsym(h, "EVP_DigestSignFinal");
    if (!g_crypto.BIO_new_mem_buf || !g_crypto.BIO_free || !g_crypto.PEM_read_bio_PrivateKey ||
        !g_crypto.EVP_PKEY_free || !g_crypto.EVP_PKEY_get_base_id || !g_crypto.EVP_MD_CTX_new ||
        !g_crypto.EVP_MD_CTX_free || !g_crypto.EVP_sha256 || !g_crypto.EVP_DigestSignInit ||
        !g_crypto.EVP_DigestSignUpdate || !g_crypto.EVP_DigestSignFinal) {
        dlclose(h);
        memset(&g_crypto, 0, sizeof(g_crypto));
        return;
    }
    g_crypto.libcrypto = h;
}

static bool load_crypto_linux(void) {
    pthread_once(&g_crypto_once, init_crypto_linux);
    return g_crypto.libcrypto != NULL;
}
#endif

bool br_rsa_sha256_sign_pem(const char *pem, size_t pem_len,
                            const uint8_t *msg, size_t msg_len,
                            uint8_t *sig_out, size_t *sig_len_inout) {
    if (!pem || pem_len == 0 || pem_len > 65536 || !msg || msg_len > 1048576 ||
        !sig_out || !sig_len_inout || *sig_len_inout == 0) return false;
#ifdef _WIN32
    char *pem_z = (char *)malloc(pem_len + 1);
    if (!pem_z) return false;
    memcpy(pem_z, pem, pem_len);
    pem_z[pem_len] = '\0';
    bool is_pkcs8 = (strstr(pem_z, "-----BEGIN PRIVATE KEY-----") != NULL);

    DWORD der_len = 0;
    if (!CryptStringToBinaryA(pem_z, (DWORD)pem_len, CRYPT_STRING_BASE64HEADER, NULL, &der_len, NULL, NULL) || der_len == 0) {
        SecureZeroMemory(pem_z, pem_len + 1);
        free(pem_z);
        return false;
    }
    BYTE *der = (BYTE *)malloc(der_len);
    if (!der) {
        SecureZeroMemory(pem_z, pem_len + 1);
        free(pem_z);
        return false;
    }
    BOOL bin_ok = CryptStringToBinaryA(pem_z, (DWORD)pem_len, CRYPT_STRING_BASE64HEADER, der, &der_len, NULL, NULL);
    SecureZeroMemory(pem_z, pem_len + 1);
    free(pem_z);
    if (!bin_ok) {
        SecureZeroMemory(der, der_len);
        free(der);
        return false;
    }

    const BYTE *rsa_der = der;
    DWORD rsa_der_len = der_len;
    CRYPT_PRIVATE_KEY_INFO *pki = NULL;
    DWORD pki_len = 0;
    /* Support PKCS#8 (`-----BEGIN PRIVATE KEY-----`) by unwrapping PrivateKey OCTET STRING first */
    if (is_pkcs8) {
        if (!CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS_PRIVATE_KEY_INFO,
                                 der, der_len, CRYPT_DECODE_ALLOC_FLAG, NULL, &pki, &pki_len) || !pki) {
            SecureZeroMemory(der, der_len);
            free(der);
            return false;
        }
        rsa_der = pki->PrivateKey.pbData;
        rsa_der_len = pki->PrivateKey.cbData;
    }

    BYTE *key_blob = NULL;
    DWORD key_blob_len = 0;
    BOOL dec_ok = CryptDecodeObjectEx(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, PKCS_RSA_PRIVATE_KEY,
                                      rsa_der, rsa_der_len, CRYPT_DECODE_ALLOC_FLAG, NULL, &key_blob, &key_blob_len);
    if (pki) { SecureZeroMemory(pki, pki_len); LocalFree(pki); }
    SecureZeroMemory(der, der_len);
    free(der);
    if (!dec_ok || !key_blob || key_blob_len == 0) return false;

    BCRYPT_ALG_HANDLE hHashAlg = NULL, hRsaAlg = NULL;
    BCRYPT_HASH_HANDLE hHash = NULL;
    BCRYPT_KEY_HANDLE hKey = NULL;
    BYTE digest[32];
    bool ok = false;

    if (BCryptOpenAlgorithmProvider(&hHashAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 &&
        BCryptCreateHash(hHashAlg, &hHash, NULL, 0, NULL, 0, 0) == 0 &&
        BCryptHashData(hHash, (PUCHAR)msg, (ULONG)msg_len, 0) == 0 &&
        BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0 &&
        BCryptOpenAlgorithmProvider(&hRsaAlg, BCRYPT_RSA_ALGORITHM, NULL, 0) == 0 &&
        BCryptImportKeyPair(hRsaAlg, NULL, LEGACY_RSAPRIVATE_BLOB, &hKey, key_blob, key_blob_len, 0) == 0) {
        BCRYPT_PKCS1_PADDING_INFO pad;
        pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        ULONG out_len = 0;
        if (BCryptSignHash(hKey, &pad, digest, sizeof(digest), sig_out, (ULONG)(*sig_len_inout), &out_len, BCRYPT_PAD_PKCS1) == 0) {
            *sig_len_inout = (size_t)out_len;
            ok = true;
        }
    }
    SecureZeroMemory(key_blob, key_blob_len);
    LocalFree(key_blob);
    if (hKey) BCryptDestroyKey(hKey);
    if (hRsaAlg) BCryptCloseAlgorithmProvider(hRsaAlg, 0);
    if (hHash) BCryptDestroyHash(hHash);
    if (hHashAlg) BCryptCloseAlgorithmProvider(hHashAlg, 0);
    return ok;
#else
    if (!load_crypto_linux()) return false;
    void *bio = g_crypto.BIO_new_mem_buf(pem, (int)pem_len);
    if (!bio) return false;
    void *pkey = g_crypto.PEM_read_bio_PrivateKey(bio, NULL, (void *)br_no_pem_pass_cb, NULL);
    g_crypto.BIO_free(bio);
    if (!pkey) return false;
    /* Strictly require RSA (EVP_PKEY_RSA == 6) so EC/Ed25519 keys never emit invalid RS256 JWTs */
    if (g_crypto.EVP_PKEY_get_base_id(pkey) != 6) {
        g_crypto.EVP_PKEY_free(pkey);
        return false;
    }

    void *mctx = g_crypto.EVP_MD_CTX_new();
    if (!mctx) { g_crypto.EVP_PKEY_free(pkey); return false; }

    bool ok = false;
    size_t sig_len = *sig_len_inout;
    if (g_crypto.EVP_DigestSignInit(mctx, NULL, g_crypto.EVP_sha256(), NULL, pkey) == 1 &&
        g_crypto.EVP_DigestSignUpdate(mctx, msg, msg_len) == 1 &&
        g_crypto.EVP_DigestSignFinal(mctx, sig_out, &sig_len) == 1) {
        *sig_len_inout = sig_len;
        ok = true;
    }
    g_crypto.EVP_MD_CTX_free(mctx);
    g_crypto.EVP_PKEY_free(pkey);
    return ok;
#endif
}
