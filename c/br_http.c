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
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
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
    const char *qmark = strchr(p, '?');
    const char *hash = strchr(p, '#');
    const char *path_start = slash;
    if (qmark && (!path_start || qmark < path_start)) path_start = qmark;
    if (hash && (!path_start || hash < path_start)) path_start = hash;
    const char *host_end = path_start ? path_start : (p + strlen(p));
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
    if (path_start && *path_start != '#') {
        size_t plen = hash && hash >= path_start ? (size_t)(hash - path_start) : strlen(path_start);
        if (*path_start == '?') {
            if (plen + 1 >= sizeof(out->path)) return false;
            out->path[0] = '/';
            memcpy(out->path + 1, path_start, plen);
            out->path[plen + 1] = '\0';
        } else {
            if (plen >= sizeof(out->path)) return false;
            memcpy(out->path, path_start, plen);
            out->path[plen] = '\0';
        }
    } else {
        snprintf(out->path, sizeof(out->path), "/");
    }
    return true;
}

static bool parse_strict_u64_dec(const char *s, size_t n, uint64_t *out) {
    while (n > 0 && (*s == ' ' || *s == '\t')) { s++; n--; }
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r')) n--;
    if (n == 0) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        if (v > (UINT64_MAX - 9) / 10) return false;
        v = v * 10 + (uint64_t)(s[i] - '0');
    }
    *out = v;
    return true;
}

static bool parse_http_response(const br_strbuf *raw, const char *method, bool clean_eof,
                                br_http_resp *resp, char *err, size_t err_cap) {
    if (!raw || raw->len == 0 || !raw->data) {
        snprintf(err, err_cap, "empty HTTP response");
        return false;
    }
    const char *base = raw->data;
    size_t rem = raw->len;
    const char *hdr_end = NULL;
    /* Skip any 1xx interim responses (e.g., 100 Continue) */
    for (;;) {
        hdr_end = NULL;
        for (size_t i = 0; i + 3 < rem; i++) {
            if (base[i] == '\r' && base[i + 1] == '\n' && base[i + 2] == '\r' && base[i + 3] == '\n') {
                hdr_end = base + i;
                break;
            }
        }
        if (!hdr_end) {
            snprintf(err, err_cap, "malformed HTTP response");
            return false;
        }
        /* Validate HTTP/1.0 or HTTP/1.1 status line strictly (RFC 9112) */
        const char *eol0 = hdr_end;
        for (const char *q = base; q + 1 < hdr_end; q++) {
            if (q[0] == '\r' && q[1] == '\n') { eol0 = q; break; }
        }
        size_t sll = (size_t)(eol0 - base);
        if (sll < 12 || memcmp(base, "HTTP/1.", 7) != 0 || (base[7] != '0' && base[7] != '1') || base[8] != ' ') {
            snprintf(err, err_cap, "malformed HTTP status line");
            return false;
        }
        const char *sc_p = base + 9;
        if (sc_p[0] < '1' || sc_p[0] > '5' || sc_p[1] < '0' || sc_p[1] > '9' || sc_p[2] < '0' || sc_p[2] > '9') {
            snprintf(err, err_cap, "invalid HTTP status code");
            return false;
        }
        if (sll > 12 && base[12] != ' ') {
            snprintf(err, err_cap, "malformed HTTP status code delimiter");
            return false;
        }
        resp->status = (sc_p[0] - '0') * 100 + (sc_p[1] - '0') * 10 + (sc_p[2] - '0');
        if (resp->status >= 100 && resp->status < 200 && resp->status != 101) {
            size_t adv = (size_t)((hdr_end + 4) - base);
            base += adv;
            rem -= adv;
            if (rem == 0) { snprintf(err, err_cap, "truncated 1xx HTTP response"); return false; }
            continue;
        }
        break;
    }

    const char *bstart = hdr_end + 4;
    size_t blen = rem - (size_t)(bstart - base);
    bool chunked = false;
    bool saw_te = false;
    bool has_cl = false;
    size_t expected_cl = 0;
    for (const char *h = base; h < hdr_end; ) {
        const char *eol = hdr_end;
        for (const char *q = h; q + 1 < hdr_end; q++) {
            if (q[0] == '\r' && q[1] == '\n') { eol = q; break; }
        }
        size_t hlen = (size_t)(eol - h);
        if (hlen >= 18 && br_strncasecmp(h, "transfer-encoding:", 18) == 0) {
            if (saw_te) {
                snprintf(err, err_cap, "duplicate Transfer-Encoding header");
                return false;
            }
            saw_te = true;
            const char *v = h + 18;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            const char *ve = eol;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            if ((size_t)(ve - v) == 7 && br_strncasecmp(v, "chunked", 7) == 0) {
                chunked = true;
            } else {
                snprintf(err, err_cap, "unsupported HTTP Transfer-Encoding");
                return false;
            }
        } else if (hlen >= 15 && br_strncasecmp(h, "content-length:", 15) == 0) {
            uint64_t clv = 0;
            if (!parse_strict_u64_dec(h + 15, hlen - 15, &clv) || clv > BR_MAX_HTTP_RESP_BYTES) {
                snprintf(err, err_cap, "invalid HTTP Content-Length header");
                return false;
            }
            if (has_cl && expected_cl != (size_t)clv) {
                snprintf(err, err_cap, "conflicting duplicate HTTP Content-Length headers");
                return false;
            }
            has_cl = true;
            expected_cl = (size_t)clv;
        } else if (hlen >= 12 && br_strncasecmp(h, "retry-after:", 12) == 0) {
            uint64_t rav = 0;
            if (parse_strict_u64_dec(h + 12, hlen - 12, &rav) && rav <= 86400) {
                resp->retry_after_s = (int)rav;
            }
        }
        h = (eol + 2 <= hdr_end) ? (eol + 2) : hdr_end;
    }

    if ((method && br_strcasecmp(method, "HEAD") == 0) || resp->status == 204 || resp->status == 304) {
        return true;
    }
    if (chunked) {
        const char *cp = bstart;
        const char *cend = bstart + blen;
        bool saw_term = false;
        while (cp < cend) {
            const char *crlf = NULL;
            for (const char *q = cp; q + 1 < cend; q++) {
                if (q[0] == '\r' && q[1] == '\n') { crlf = q; break; }
            }
            if (!crlf) break;
            size_t csz = 0;
            const char *p = cp;
            size_t digits = 0;
            while (p < crlf && *p != ';' && *p != ' ' && *p != '\t') {
                unsigned d = 0;
                if (*p >= '0' && *p <= '9') d = (unsigned)(*p - '0');
                else if (*p >= 'a' && *p <= 'f') d = (unsigned)(*p - 'a' + 10);
                else if (*p >= 'A' && *p <= 'F') d = (unsigned)(*p - 'A' + 10);
                else { snprintf(err, err_cap, "invalid HTTP chunk size"); return false; }
                if (csz > (BR_MAX_HTTP_RESP_BYTES - d) / 16) { snprintf(err, err_cap, "HTTP chunk too large"); return false; }
                csz = csz * 16 + d;
                digits++;
                p++;
            }
            if (digits == 0) { snprintf(err, err_cap, "empty HTTP chunk size"); return false; }
            cp = crlf + 2;
            if (csz == 0) {
                /* Verify final CRLF (or trailer lines ending in empty CRLF) */
                while (cp + 1 < cend) {
                    if (cp[0] == '\r' && cp[1] == '\n') { saw_term = true; break; }
                    const char *teol = NULL;
                    for (const char *q = cp; q + 1 < cend; q++) {
                        if (q[0] == '\r' && q[1] == '\n') { teol = q; break; }
                    }
                    if (!teol) break;
                    cp = teol + 2;
                }
                break;
            }
            if (csz + 2 > (size_t)(cend - cp)) {
                snprintf(err, err_cap, "truncated HTTP chunk");
                return false;
            }
            if (!br_sb_append(&resp->body, cp, csz)) return false;
            cp += csz;
            if (cp[0] != '\r' || cp[1] != '\n') {
                snprintf(err, err_cap, "malformed HTTP chunk terminator");
                return false;
            }
            cp += 2;
        }
        if (!saw_term) {
            snprintf(err, err_cap, "unterminated chunked HTTP response");
            return false;
        }
    } else {
        if (!has_cl && !clean_eof) {
            snprintf(err, err_cap, "truncated close-delimited TLS response (missing close_notify)");
            return false;
        }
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
    int tms = timeout_ms > 0 ? timeout_ms : 30000;
    double deadline = br_now_ms() + (double)tms;
#ifdef _WIN32
    SOCKET fd = INVALID_SOCKET;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        double rem_ms = deadline - br_now_ms();
        if (rem_ms <= 0.0) break;
        SOCKET cand = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (cand == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(cand, FIONBIO, &nb);
        int rc = connect(cand, ai->ai_addr, (int)ai->ai_addrlen);
        bool connected = (rc == 0);
        if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(cand, &wfds); FD_SET(cand, &efds);
            int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
            struct timeval stv = { rt / 1000, (rt % 1000) * 1000 };
            if (select(0, NULL, &wfds, &efds, &stv) > 0 && FD_ISSET(cand, &wfds)) {
                int so_err = 0; int so_len = sizeof(so_err);
                if (getsockopt(cand, SOL_SOCKET, SO_ERROR, (char *)&so_err, &so_len) == 0 && so_err == 0) {
                    connected = true;
                }
            }
        }
        if (connected) {
            nb = 0;
            ioctlsocket(cand, FIONBIO, &nb);
            DWORD tv = (DWORD)(rem_ms > 1.0 ? rem_ms : 1.0);
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
            fd = cand;
            break;
        }
        closesocket(cand);
    }
    freeaddrinfo(res);
    if (fd == INVALID_SOCKET) {
        snprintf(err, err_cap, "connect failed to %s:%d", u->host, u->port);
        return false;
    }
#else
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        double rem_ms = deadline - br_now_ms();
        if (rem_ms <= 0.0) break;
        int stype = ai->ai_socktype;
#ifdef SOCK_CLOEXEC
        stype |= SOCK_CLOEXEC;
#endif
        int cand = socket(ai->ai_family, stype, ai->ai_protocol);
        if (cand < 0) continue;
#ifndef SOCK_CLOEXEC
        (void)fcntl(cand, F_SETFD, FD_CLOEXEC);
#endif
        int fl = fcntl(cand, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(cand, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(cand, ai->ai_addr, ai->ai_addrlen);
        bool connected = (rc == 0);
        if (!connected && errno == EINPROGRESS) {
            struct pollfd pfd = { cand, POLLOUT, 0 };
            int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
            int pr;
            do { pr = poll(&pfd, 1, rt); } while (pr < 0 && errno == EINTR && (rem_ms = deadline - br_now_ms()) > 0.0 && (rt = (int)rem_ms) > 0);
            if (pr > 0) {
                int so_err = 0; socklen_t so_len = sizeof(so_err);
                if (getsockopt(cand, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
                    connected = true;
                }
            }
        }
        if (connected) {
            if (fl >= 0) (void)fcntl(cand, F_SETFL, fl);
            int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
            struct timeval tv = { rt / 1000, (rt % 1000) * 1000 };
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
            { int nosig = 1; setsockopt(cand, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig)); }
#endif
            fd = cand;
            break;
        }
        close(cand);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        snprintf(err, err_cap, "connect failed to %s:%d", u->host, u->port);
        return false;
    }
#endif

    br_strbuf req; br_sb_init(&req);
    bool is_v6 = strchr(u->host, ':') != NULL;
    if (u->port != 80) {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s%s%s:%d\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u->path, is_v6 ? "[" : "", u->host, is_v6 ? "]" : "", u->port, BR_VERSION);
    } else {
        br_sb_append_fmt(&req, "%s %s HTTP/1.1\r\nHost: %s%s%s\r\nUser-Agent: bloodrun/%s\r\nAccept: application/vnd.github+json, application/json\r\nX-GitHub-Api-Version: 2022-11-28\r\nConnection: close\r\n",
                         method, u->path, is_v6 ? "[" : "", u->host, is_v6 ? "]" : "", BR_VERSION);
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
        double rem_ms = deadline - br_now_ms();
        if (rem_ms <= 0.0) {
            br_sb_free(&req);
#ifdef _WIN32
            closesocket(fd);
#else
            close(fd);
#endif
            snprintf(err, err_cap, "HTTP send timed out");
            return false;
        }
#ifdef _WIN32
        DWORD stv = (DWORD)(rem_ms > 1.0 ? rem_ms : 1.0);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&stv, sizeof(stv));
        int n = send(fd, req.data + sent, (int)(req.len - sent), 0);
#else
        int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
        struct timeval stv = { rt / 1000, (rt % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof(stv));
#ifdef MSG_NOSIGNAL
        int sflags = MSG_NOSIGNAL;
#else
        int sflags = 0;
#endif
        ssize_t n = send(fd, req.data + sent, req.len - sent, sflags);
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
    bool timed_out = false;
    for (;;) {
        double rem_ms = deadline - br_now_ms();
        if (rem_ms <= 0.0) { timed_out = true; break; }
#ifdef _WIN32
        DWORD rtv = (DWORD)(rem_ms > 1.0 ? rem_ms : 1.0);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rtv, sizeof(rtv));
        int n = recv(fd, buf, sizeof(buf), 0);
#else
        int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
        struct timeval rtv = { rt / 1000, (rt % 1000) * 1000 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof(rtv));
        ssize_t n = recv(fd, buf, sizeof(buf), 0);
        if (n < 0 && errno == EINTR) continue;
#endif
        if (n < 0) { recv_err = true; break; }
        if (n == 0) break;
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        if (!br_sb_append(&raw, buf, (size_t)n)) { recv_err = true; break; }
    }
#ifdef _WIN32
    closesocket(fd);
#else
    close(fd);
#endif
    if (timed_out) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "HTTP request timed out");
        return false;
    }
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
    bool ok = parse_http_response(&raw, method, true, resp, err, err_cap);
    br_sb_free(&raw);
    return ok;
}

#ifndef _WIN32
typedef struct {
    void *libssl;
    const void *(*TLS_client_method)(void);
    void *(*SSL_CTX_new)(const void *);
    void  (*SSL_CTX_free)(void *);
    long  (*SSL_CTX_ctrl)(void *, int, long, void *);
    int   (*SSL_CTX_set_default_verify_paths)(void *);
    void  (*SSL_CTX_set_verify)(void *, int, void *);
    void *(*SSL_new)(void *);
    void  (*SSL_free)(void *);
    int   (*SSL_set_fd)(void *, int);
    long  (*SSL_ctrl)(void *, int, long, void *);
    int   (*SSL_set1_host)(void *, const char *);
    void *(*SSL_get0_param)(void *);
    int   (*X509_VERIFY_PARAM_set1_ip_asc)(void *, const char *);
    void *(*SSL_get1_peer_certificate)(const void *);
    void  (*X509_free)(void *);
    long  (*SSL_get_verify_result)(const void *);
    int   (*SSL_connect)(void *);
    int   (*SSL_write)(void *, const void *, int);
    int   (*SSL_read)(void *, void *, int);
    int   (*SSL_get_error)(const void *, int);
    int   (*SSL_shutdown)(void *);
    void  (*ERR_clear_error)(void);
    unsigned long (*ERR_peek_error)(void);
    const char *(*ERR_reason_error_string)(unsigned long);
} br_openssl;

static br_openssl g_ssl;
static pthread_once_t g_ssl_once = PTHREAD_ONCE_INIT;
static void (*br_load_crypto_err_clear(void))(void);
static unsigned long (*br_load_crypto_err_peek(void))(void);
static const char *(*br_load_crypto_err_reason(void))(unsigned long);

static void br_ssl_clear_err(void) {
    if (g_ssl.ERR_clear_error) g_ssl.ERR_clear_error();
}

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
#ifdef __APPLE__
        "/opt/homebrew/opt/openssl@3/lib/libssl.3.dylib",
        "/usr/local/opt/openssl@3/lib/libssl.3.dylib",
        "libssl.3.dylib",
        "libssl.1.1.dylib",
#else
        "libssl.so.3", "libssl.so.1.1", "libssl.so",
#endif
        NULL
    };
    for (int i = 0; names[i]; i++) {
        void *h = dlopen(names[i], RTLD_LAZY);
        if (!h) continue;
        memset(&g_ssl, 0, sizeof(g_ssl));
        g_ssl.TLS_client_method = dlsym(h, "TLS_client_method");
        g_ssl.SSL_CTX_new = dlsym(h, "SSL_CTX_new");
        g_ssl.SSL_CTX_free = dlsym(h, "SSL_CTX_free");
        g_ssl.SSL_CTX_ctrl = dlsym(h, "SSL_CTX_ctrl");
        g_ssl.SSL_CTX_set_default_verify_paths = dlsym(h, "SSL_CTX_set_default_verify_paths");
        g_ssl.SSL_CTX_set_verify = dlsym(h, "SSL_CTX_set_verify");
        g_ssl.SSL_new = dlsym(h, "SSL_new");
        g_ssl.SSL_free = dlsym(h, "SSL_free");
        g_ssl.SSL_set_fd = dlsym(h, "SSL_set_fd");
        g_ssl.SSL_ctrl = dlsym(h, "SSL_ctrl");
        g_ssl.SSL_set1_host = dlsym(h, "SSL_set1_host");
        g_ssl.SSL_get0_param = dlsym(h, "SSL_get0_param");
        g_ssl.X509_VERIFY_PARAM_set1_ip_asc = dlsym(h, "X509_VERIFY_PARAM_set1_ip_asc");
        g_ssl.SSL_get1_peer_certificate = dlsym(h, "SSL_get1_peer_certificate");
        if (!g_ssl.SSL_get1_peer_certificate) g_ssl.SSL_get1_peer_certificate = dlsym(h, "SSL_get_peer_certificate");
        g_ssl.X509_free = dlsym(h, "X509_free");
        g_ssl.SSL_get_verify_result = dlsym(h, "SSL_get_verify_result");
        g_ssl.SSL_connect = dlsym(h, "SSL_connect");
        g_ssl.SSL_write = dlsym(h, "SSL_write");
        g_ssl.SSL_read = dlsym(h, "SSL_read");
        g_ssl.SSL_get_error = dlsym(h, "SSL_get_error");
        g_ssl.SSL_shutdown = dlsym(h, "SSL_shutdown");
        g_ssl.ERR_clear_error = dlsym(h, "ERR_clear_error");
        if (!g_ssl.ERR_clear_error) g_ssl.ERR_clear_error = dlsym(RTLD_DEFAULT, "ERR_clear_error");
        if (!g_ssl.ERR_clear_error) g_ssl.ERR_clear_error = br_load_crypto_err_clear();
        g_ssl.ERR_peek_error = dlsym(h, "ERR_peek_error");
        if (!g_ssl.ERR_peek_error) g_ssl.ERR_peek_error = dlsym(RTLD_DEFAULT, "ERR_peek_error");
        if (!g_ssl.ERR_peek_error) g_ssl.ERR_peek_error = br_load_crypto_err_peek();
        g_ssl.ERR_reason_error_string = dlsym(h, "ERR_reason_error_string");
        if (!g_ssl.ERR_reason_error_string) g_ssl.ERR_reason_error_string = dlsym(RTLD_DEFAULT, "ERR_reason_error_string");
        if (!g_ssl.ERR_reason_error_string) g_ssl.ERR_reason_error_string = br_load_crypto_err_reason();
        if (g_ssl.TLS_client_method && g_ssl.SSL_CTX_new && g_ssl.SSL_CTX_free &&
            g_ssl.SSL_CTX_ctrl && g_ssl.SSL_CTX_set_default_verify_paths && g_ssl.SSL_CTX_set_verify &&
            g_ssl.SSL_new && g_ssl.SSL_free && g_ssl.SSL_set_fd && g_ssl.SSL_ctrl &&
            g_ssl.SSL_set1_host && g_ssl.SSL_get_verify_result &&
            g_ssl.SSL_get1_peer_certificate && g_ssl.X509_free &&
            g_ssl.SSL_connect && g_ssl.SSL_write && g_ssl.SSL_read && g_ssl.SSL_get_error && g_ssl.SSL_shutdown &&
            g_ssl.ERR_clear_error) {
            g_ssl.libssl = h;
            return;
        }
        dlclose(h);
        memset(&g_ssl, 0, sizeof(g_ssl));
    }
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
    resp->retry_after_s = -1;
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
    int conn_tms = tms < 10000 ? tms : 10000;
    WinHttpSetTimeouts(hSess, conn_tms, conn_tms, tms, tms);
    /* Enforce TLS 1.2+ on Windows WinHTTP (try TLS 1.2|1.3 first, fall back explicitly to TLS 1.2, fail closed!) */
    DWORD sec_protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | 0x00002000; /* TLS 1.2 | TLS 1.3 */
    if (!WinHttpSetOption(hSess, WINHTTP_OPTION_SECURE_PROTOCOLS, &sec_protos, sizeof(sec_protos))) {
        sec_protos = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if (!WinHttpSetOption(hSess, WINHTTP_OPTION_SECURE_PROTOCOLS, &sec_protos, sizeof(sec_protos))) {
            WinHttpCloseHandle(hSess);
            snprintf(err, err_cap, "WinHTTP failed to enforce TLS 1.2+");
            return false;
        }
    }
    HINTERNET hConn = WinHttpConnect(hSess, whost, (INTERNET_PORT)u.port, 0);
    if (!hConn) { WinHttpCloseHandle(hSess); snprintf(err, err_cap, "WinHttpConnect failed"); return false; }
    HINTERNET hReq = WinHttpOpenRequest(hConn, wmethod, wpath, NULL, WINHTTP_NO_REFERER,
                                        WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!hReq) { WinHttpCloseHandle(hConn); WinHttpCloseHandle(hSess); snprintf(err, err_cap, "WinHttpOpenRequest failed"); return false; }
    /* Disable auto-redirects (matches Linux & prevents forwarding Authorization headers across hosts) */
    DWORD dis_redir = WINHTTP_DISABLE_REDIRECTS;
    WinHttpSetOption(hReq, WINHTTP_OPTION_DISABLE_FEATURE, &dis_redir, sizeof(dis_redir));
    double win_deadline = br_now_ms() + (double)tms;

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
    wchar_t ra_w[64] = {0};
    DWORD ra_len = sizeof(ra_w);
    if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_RETRY_AFTER, WINHTTP_HEADER_NAME_BY_INDEX, ra_w, &ra_len, WINHTTP_NO_HEADER_INDEX)) {
        char ra_a[64] = {0};
        int rn = WideCharToMultiByte(CP_UTF8, 0, ra_w, -1, ra_a, (int)sizeof(ra_a), NULL, NULL);
        uint64_t rav = 0;
        if (rn > 1 && parse_strict_u64_dec(ra_a, (size_t)(rn - 1), &rav) && rav <= 86400) resp->retry_after_s = (int)rav;
    }
    bool win_too_large = false;
    bool win_io_err = false;
    bool win_timed_out = false;
    for (;;) {
        if (br_now_ms() >= win_deadline) { win_timed_out = true; break; }
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(hReq, &avail)) { win_io_err = true; break; }
        if (avail == 0) break;
        if (resp->body.len + (size_t)avail > BR_MAX_HTTP_RESP_BYTES) { win_too_large = true; break; }
        char *buf = (char *)malloc(avail);
        if (!buf) { win_io_err = true; break; }
        DWORD got = 0;
        if (!WinHttpReadData(hReq, buf, avail, &got)) { free(buf); win_io_err = true; break; }
        if (got > 0 && !br_sb_append(&resp->body, buf, got)) { free(buf); win_io_err = true; break; }
        free(buf);
        if (got == 0) break;
    }
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    if (win_timed_out || win_too_large || win_io_err) {
        br_sb_free(&resp->body);
        br_sb_init(&resp->body);
        if (win_timed_out) snprintf(err, err_cap, "HTTPS request timed out");
        else if (win_too_large) snprintf(err, err_cap, "HTTPS response exceeded 64 MiB cap");
        else snprintf(err, err_cap, "WinHTTP HTTPS body read failed");
        return false;
    }
    return true;
#else
    if (!load_openssl_linux()) {
        snprintf(err, err_cap, "HTTPS requires libssl.so.3 (or libssl.so.1.1) on Linux");
        return false;
    }
    int tms = timeout_ms > 0 ? timeout_ms : 60000;
    double tls_deadline = br_now_ms() + (double)tms;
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
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        double rem_ms = tls_deadline - br_now_ms();
        if (rem_ms <= 0.0) break;
        int stype = ai->ai_socktype;
#ifdef SOCK_CLOEXEC
        stype |= SOCK_CLOEXEC;
#endif
        int cand = socket(ai->ai_family, stype, ai->ai_protocol);
        if (cand < 0) continue;
#ifndef SOCK_CLOEXEC
        (void)fcntl(cand, F_SETFD, FD_CLOEXEC);
#endif
        int fl = fcntl(cand, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(cand, F_SETFL, fl | O_NONBLOCK);
        int rc = connect(cand, ai->ai_addr, ai->ai_addrlen);
        bool connected = (rc == 0);
        if (!connected && errno == EINPROGRESS) {
            struct pollfd pfd = { cand, POLLOUT, 0 };
            int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
            int pr;
            do { pr = poll(&pfd, 1, rt); } while (pr < 0 && errno == EINTR && (rem_ms = tls_deadline - br_now_ms()) > 0.0 && (rt = (int)rem_ms) > 0);
            if (pr > 0) {
                int so_err = 0; socklen_t so_len = sizeof(so_err);
                if (getsockopt(cand, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
                    connected = true;
                }
            }
        }
        if (connected) {
            if (fl >= 0) (void)fcntl(cand, F_SETFL, fl);
            int rt = rem_ms > 1.0 ? (int)rem_ms : 1;
            struct timeval tv = { rt / 1000, (rt % 1000) * 1000 };
            setsockopt(cand, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            setsockopt(cand, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#ifdef SO_NOSIGPIPE
            { int nosig = 1; setsockopt(cand, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig)); }
#endif
            fd = cand;
            break;
        }
        close(cand);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        snprintf(err, err_cap, "TLS connect failed to %s:%d", u.host, u.port);
        return false;
    }

    br_ssl_clear_err();
    void *sctx = g_ssl.SSL_CTX_new(g_ssl.TLS_client_method());
    if (!sctx) { br_ssl_clear_err(); close(fd); snprintf(err, err_cap, "SSL_CTX_new failed"); return false; }
    /* Enforce TLS 1.2 minimum fail-closed (SSL_CTRL_SET_MIN_PROTO_VERSION = 123, TLS1_2_VERSION = 0x0303) */
    if (g_ssl.SSL_CTX_ctrl(sctx, 123, 0x0303L, NULL) != 1) {
        br_ssl_clear_err();
        g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "SSL_CTX_set_min_proto_version(TLS1.2) failed");
        return false;
    }
    if (g_ssl.SSL_CTX_set_default_verify_paths(sctx) != 1) {
        br_ssl_clear_err();
        g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "SSL_CTX_set_default_verify_paths failed");
        return false;
    }
    g_ssl.SSL_CTX_set_verify(sctx, 1, NULL);
    void *ssl = g_ssl.SSL_new(sctx);
    if (!ssl) { br_ssl_clear_err(); g_ssl.SSL_CTX_free(sctx); close(fd); snprintf(err, err_cap, "SSL_new failed"); return false; }
    g_ssl.SSL_set_fd(ssl, fd);
    bool is_ip = is_ip_literal_host(u.host);
    if (!is_ip) {
        g_ssl.SSL_ctrl(ssl, 55, 0, (void *)u.host);
        if (g_ssl.SSL_set1_host(ssl, u.host) != 1) {
            br_ssl_clear_err();
            g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
            snprintf(err, err_cap, "SSL_set1_host failed for %s", u.host);
            return false;
        }
    } else if (g_ssl.SSL_get0_param && g_ssl.X509_VERIFY_PARAM_set1_ip_asc) {
        void *param = g_ssl.SSL_get0_param(ssl);
        if (!param || g_ssl.X509_VERIFY_PARAM_set1_ip_asc(param, u.host) != 1) {
            br_ssl_clear_err();
            g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
            snprintf(err, err_cap, "X509_VERIFY_PARAM_set1_ip_asc failed for %s", u.host);
            return false;
        }
    } else if (g_ssl.SSL_set1_host(ssl, u.host) != 1) {
        br_ssl_clear_err();
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "SSL_set1_host failed for %s", u.host);
        return false;
    }
    /* Keep socket non-blocking across handshake, SSL_write, AND SSL_read so total tls_deadline is strictly enforced! */
    int hs_orig_fl = fcntl(fd, F_GETFL, 0);
    if (hs_orig_fl >= 0) (void)fcntl(fd, F_SETFL, hs_orig_fl | O_NONBLOCK);
    bool hs_ok = false;
    for (;;) {
        br_ssl_clear_err();
        int rc = g_ssl.SSL_connect(ssl);
        if (rc == 1) { hs_ok = true; break; }
        int se = g_ssl.SSL_get_error(ssl, rc);
        br_ssl_clear_err();
        if (se != 2 && se != 3) break; /* SSL_ERROR_WANT_READ=2, SSL_ERROR_WANT_WRITE=3 */
        double hs_rem = tls_deadline - br_now_ms();
        if (hs_rem <= 0.0) break;
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = (se == 3) ? POLLOUT : POLLIN;
        pfd.revents = 0;
        int pr = poll(&pfd, 1, hs_rem > 1.0 ? (int)hs_rem : 1);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
    }
    if (!hs_ok || g_ssl.SSL_get_verify_result(ssl) != 0) {
        br_ssl_clear_err();
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "TLS handshake or certificate verification failed for %s", u.host);
        return false;
    }
    /* Assert a peer certificate was actually presented (blocks anonymous ciphers) */
    if (g_ssl.SSL_get1_peer_certificate && g_ssl.X509_free) {
        void *cert = g_ssl.SSL_get1_peer_certificate(ssl);
        if (!cert) {
            br_ssl_clear_err();
            g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
            snprintf(err, err_cap, "TLS peer presented no certificate for %s", u.host);
            return false;
        }
        g_ssl.X509_free(cert);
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
        double rem_ms = tls_deadline - br_now_ms();
        if (rem_ms <= 0.0) { write_ok = false; break; }
        errno = 0;
        br_ssl_clear_err();
        int n = g_ssl.SSL_write(ssl, req.data + sent, (int)(req.len - sent));
        if (n <= 0) {
            int se = g_ssl.SSL_get_error(ssl, n);
            br_ssl_clear_err();
            if (se == 2 || se == 3) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = (se == 3) ? POLLOUT : POLLIN;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, rem_ms > 1.0 ? (int)rem_ms : 1);
                if (pr < 0 && errno == EINTR) continue;
                if (pr <= 0) { write_ok = false; break; }
                continue;
            }
            if (se == 5 && errno == EINTR) continue;
            write_ok = false;
            break;
        }
        sent += (size_t)n;
    }
    br_sb_free(&req);
    if (!write_ok) {
        br_ssl_clear_err();
        g_ssl.SSL_free(ssl); g_ssl.SSL_CTX_free(sctx); close(fd);
        snprintf(err, err_cap, "TLS write failed for %s", u.host);
        return false;
    }

    br_strbuf raw; br_sb_init(&raw);
    char buf[8192];
    bool too_large = false;
    bool tls_err = false;
    bool tls_timed_out = false;
    bool tls_clean_eof = false;
    for (;;) {
        double rem_ms = tls_deadline - br_now_ms();
        if (rem_ms <= 0.0) { tls_timed_out = true; break; }
        errno = 0;
        br_ssl_clear_err();
        int n = g_ssl.SSL_read(ssl, buf, sizeof(buf));
        if (n <= 0) {
            int se = g_ssl.SSL_get_error(ssl, n);
            unsigned long ssl_ec = (se == 1 && g_ssl.ERR_peek_error) ? g_ssl.ERR_peek_error() : 0UL;
            const char *ssl_rs = (ssl_ec != 0UL && g_ssl.ERR_reason_error_string) ? g_ssl.ERR_reason_error_string(ssl_ec) : NULL;
            br_ssl_clear_err();
            if (se == 6) { tls_clean_eof = true; break; } /* SSL_ERROR_ZERO_RETURN: clean TLS close_notify */
            if (se == 2 || se == 3) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = (se == 3) ? POLLOUT : POLLIN;
                pfd.revents = 0;
                int pr = poll(&pfd, 1, rem_ms > 1.0 ? (int)rem_ms : 1);
                if (pr < 0 && errno == EINTR) continue;
                if (pr == 0) { tls_timed_out = true; break; }
                if (pr < 0) { tls_err = true; break; }
                continue;
            }
            if (se == 5 && errno == EINTR) continue;
            if (n == 0 && se == 5 && errno == 0) break; /* OpenSSL 1.1.1 peer TCP FIN without close_notify: valid only if Content-Length/chunked is complete! */
            if (se == 1 && ssl_rs && br_strncasecmp(ssl_rs, "unexpected eof", 14) == 0) break; /* OpenSSL 3.0+ SSL_R_UNEXPECTED_EOF_WHILE_READING: valid only if Content-Length/chunked is complete! */
            tls_err = true;
            break;
        }
        if (raw.len + (size_t)n > BR_MAX_HTTP_RESP_BYTES) { too_large = true; break; }
        if (!br_sb_append(&raw, buf, (size_t)n)) { tls_err = true; break; }
    }
    if (!tls_timed_out && !tls_err) {
        br_ssl_clear_err();
        (void)g_ssl.SSL_shutdown(ssl);
    }
    br_ssl_clear_err();
    g_ssl.SSL_free(ssl);
    g_ssl.SSL_CTX_free(sctx);
    close(fd);

    if (tls_timed_out) {
        br_sb_free(&raw);
        snprintf(err, err_cap, "HTTPS request timed out for %s", u.host);
        return false;
    }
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
    bool ok = parse_http_response(&raw, method, tls_clean_eof, resp, err, err_cap);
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
    void  (*ERR_clear_error)(void);
    unsigned long (*ERR_peek_error)(void);
    const char *(*ERR_reason_error_string)(unsigned long);
} br_crypto_api;

static int br_no_pem_pass_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf; (void)size; (void)rwflag; (void)u;
    return -1;
}

static br_crypto_api g_crypto = {0};
static pthread_once_t g_crypto_once = PTHREAD_ONCE_INIT;

static void init_crypto_linux(void) {
    const char *names[] = {
#ifdef __APPLE__
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "libcrypto.3.dylib",
        "libcrypto.1.1.dylib"
#else
        "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so"
#endif
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        void *h = dlopen(names[i], RTLD_LAZY);
        if (!h) continue;
        memset(&g_crypto, 0, sizeof(g_crypto));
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
        g_crypto.ERR_clear_error         = dlsym(h, "ERR_clear_error");
        g_crypto.ERR_peek_error          = dlsym(h, "ERR_peek_error");
        g_crypto.ERR_reason_error_string = dlsym(h, "ERR_reason_error_string");
        if (g_crypto.BIO_new_mem_buf && g_crypto.BIO_free && g_crypto.PEM_read_bio_PrivateKey &&
            g_crypto.EVP_PKEY_free && g_crypto.EVP_PKEY_get_base_id && g_crypto.EVP_MD_CTX_new &&
            g_crypto.EVP_MD_CTX_free && g_crypto.EVP_sha256 && g_crypto.EVP_DigestSignInit &&
            g_crypto.EVP_DigestSignUpdate && g_crypto.EVP_DigestSignFinal && g_crypto.ERR_clear_error) {
            g_crypto.libcrypto = h;
            return;
        }
        dlclose(h);
        memset(&g_crypto, 0, sizeof(g_crypto));
    }
}

static bool load_crypto_linux(void) {
    pthread_once(&g_crypto_once, init_crypto_linux);
    return g_crypto.libcrypto != NULL;
}

static void (*br_load_crypto_err_clear(void))(void) {
    if (load_crypto_linux()) return g_crypto.ERR_clear_error;
    return NULL;
}

static unsigned long (*br_load_crypto_err_peek(void))(void) {
    if (load_crypto_linux()) return g_crypto.ERR_peek_error;
    return NULL;
}

static const char *(*br_load_crypto_err_reason(void))(unsigned long) {
    if (load_crypto_linux()) return g_crypto.ERR_reason_error_string;
    return NULL;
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
    g_crypto.ERR_clear_error();
    void *bio = g_crypto.BIO_new_mem_buf(pem, (int)pem_len);
    if (!bio) { g_crypto.ERR_clear_error(); return false; }
    void *pkey = g_crypto.PEM_read_bio_PrivateKey(bio, NULL, (void *)br_no_pem_pass_cb, NULL);
    g_crypto.BIO_free(bio);
    if (!pkey) { g_crypto.ERR_clear_error(); return false; }
    /* Strictly require RSA (EVP_PKEY_RSA == 6) so EC/Ed25519 keys never emit invalid RS256 JWTs */
    if (g_crypto.EVP_PKEY_get_base_id(pkey) != 6) {
        g_crypto.EVP_PKEY_free(pkey);
        g_crypto.ERR_clear_error();
        return false;
    }

    void *mctx = g_crypto.EVP_MD_CTX_new();
    if (!mctx) { g_crypto.EVP_PKEY_free(pkey); g_crypto.ERR_clear_error(); return false; }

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
    g_crypto.ERR_clear_error();
    return ok;
#endif
}
