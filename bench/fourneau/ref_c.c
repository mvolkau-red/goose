// Minimal Native C (clang -O2) WSAPoll + SQLite WAL reference server for apples-to-apples Fourneau comparison.
// Build (Windows): clang -O2 -I packages/sqlite bench/fourneau/ref_c.c packages/sqlite/sqlite3.c -lws2_32 -o build_win/fourneau_ref_c.exe
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "sqlite3.h"

#define MAX_CONNS 512
#define RBUF_CAP  16384
#define WBUF_CAP  65536

typedef struct {
    SOCKET fd;
    int rlen;
    char rbuf[RBUF_CAP];
} Conn;

static Conn conns[MAX_CONNS];
static WSAPOLLFD pfds[MAX_CONNS + 1];
static char wbuf[WBUF_CAP];
static char scratch[32768];
static sqlite3 *g_db = NULL;
static sqlite3_stmt *g_list_stmt = NULL;
static sqlite3_stmt *g_ins_stmt = NULL;
static int g_art_seq = 1000;

static int append_esc_html(char *dst, int pos, const char *s) {
    for (; *s; s++) {
        switch (*s) {
            case '&': memcpy(dst + pos, "&amp;", 5); pos += 5; break;
            case '<': memcpy(dst + pos, "&lt;", 4); pos += 4; break;
            case '>': memcpy(dst + pos, "&gt;", 4); pos += 4; break;
            case '"': memcpy(dst + pos, "&quot;", 6); pos += 6; break;
            case '\'': memcpy(dst + pos, "&#39;", 5); pos += 5; break;
            default: dst[pos++] = *s; break;
        }
    }
    return pos;
}

static int render_catalog(char *dst) {
    int p = sprintf(dst, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Fourneau 96-Item Catalog</title></head><body><main id=\"catalog\"><h1>Fourneau 96-Item Catalog</h1><table><thead><tr><th>#</th><th>SKU</th><th>Title</th><th>Description</th><th>Price</th></tr></thead><tbody>");
    char sku[32], title[64], desc[160];
    for (int i = 1; i <= 96; i++) {
        sprintf(sku, "SKU-%d", 1000 + i);
        sprintf(title, "Fourneau Widget #%d <A&B>", i);
        sprintf(desc, "High-throughput mechanical-sympathy item #%d with SWAR HTML escaping & zero-alloc streaming.", i);
        p += sprintf(dst + p, "<tr data-id=\"%d\"><td>%d</td><td>%s</td><td><a href=\"/items/%s\">", i, i, sku, sku);
        p = append_esc_html(dst, p, title);
        p += sprintf(dst + p, "</a></td><td>");
        p = append_esc_html(dst, p, desc);
        p += sprintf(dst + p, "</td><td>%d</td></tr>", 100 + i * 7);
    }
    p += sprintf(dst + p, "</tbody></table></main></body></html>");
    return p;
}

static int send_all(SOCKET fd, const char *buf, int len) {
    int off = 0;
    while (off < len) {
        int n = send(fd, buf + off, len - off, 0);
        if (n > 0) { off += n; continue; }
        if (WSAGetLastError() == WSAEWOULDBLOCK) continue;
        return 0;
    }
    return 1;
}

static int write_resp(char *dst, int status, const char *reason, const char *ctype, const char *body, int blen, int keep) {
    int h = sprintf(dst, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n",
                    status, reason, ctype, blen, keep ? "keep-alive" : "close");
    if (blen > 0) memcpy(dst + h, body, blen);
    return h + blen;
}

static int find_header_end(const char *b, int n) {
    for (int i = 0; i + 3 < n; i++) {
        if (b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n') return i + 4;
    }
    return -1;
}

static int parse_cl(const char *b, int hlen) {
    for (int i = 0; i + 15 < hlen; i++) {
        if (_strnicmp(b + i, "Content-Length:", 15) == 0) {
            return atoi(b + i + 15);
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int req_port = 8083;
    int allow_quit = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) req_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--allow-quit") == 0) allow_quit = 1;
    }

    char tmp[MAX_PATH], dbp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dbp, MAX_PATH, "%sfourneau_ref_c_%lu.sqlite", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileA(dbp);

    sqlite3_open(dbp, &g_db);
    sqlite3_exec(g_db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;", NULL, NULL, NULL);
    sqlite3_exec(g_db, "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;", NULL, NULL, NULL);
    sqlite3_exec(g_db, "BEGIN;", NULL, NULL, NULL);
    for (int k = 1; k <= 20; k++) {
        char q[256];
        sprintf(q, "INSERT INTO articles(slug, title, body) VALUES ('article-%d', 'Goose Fourneau #%d', 'Zero-alloc HTML & SQLite WAL article body #%d');", k, k, k);
        sqlite3_exec(g_db, q, NULL, NULL, NULL);
    }
    sqlite3_exec(g_db, "COMMIT;", NULL, NULL, NULL);
    sqlite3_prepare_v2(g_db, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20", -1, &g_list_stmt, NULL);
    sqlite3_prepare_v2(g_db, "INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)", -1, &g_ins_stmt, NULL);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    SOCKET lfd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int opt = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)req_port);
    bind(lfd, (struct sockaddr*)&addr, sizeof(addr));
    listen(lfd, 512);
    u_long nb = 1;
    ioctlsocket(lfd, FIONBIO, &nb);
    int alen = sizeof(addr);
    getsockname(lfd, (struct sockaddr*)&addr, &alen);
    printf("READY %d backend=c-clang-wsapoll\n", ntohs(addr.sin_port));
    fflush(stdout);

    for (int i = 0; i < MAX_CONNS; i++) { conns[i].fd = INVALID_SOCKET; conns[i].rlen = 0; }

    int running = 1;
    while (running) {
        int nfds = 0;
        pfds[nfds].fd = lfd; pfds[nfds].events = POLLRDNORM; pfds[nfds].revents = 0; nfds++;
        int map[MAX_CONNS + 1];
        map[0] = -1;
        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].fd != INVALID_SOCKET) {
                map[nfds] = i;
                pfds[nfds].fd = conns[i].fd;
                pfds[nfds].events = POLLRDNORM;
                pfds[nfds].revents = 0;
                nfds++;
            }
        }
        int r = WSAPoll(pfds, nfds, 100);
        if (r <= 0) continue;
        if (pfds[0].revents & POLLRDNORM) {
            for (;;) {
                SOCKET cfd = accept(lfd, NULL, NULL);
                if (cfd == INVALID_SOCKET) break;
                int nd = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char*)&nd, sizeof(nd));
                ioctlsocket(cfd, FIONBIO, &nb);
                int placed = 0;
                for (int i = 0; i < MAX_CONNS; i++) {
                    if (conns[i].fd == INVALID_SOCKET) { conns[i].fd = cfd; conns[i].rlen = 0; placed = 1; break; }
                }
                if (!placed) closesocket(cfd);
            }
        }
        for (int pi = 1; pi < nfds; pi++) {
            if (!pfds[pi].revents) continue;
            int idx = map[pi];
            Conn *c = &conns[idx];
            if (pfds[pi].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                closesocket(c->fd); c->fd = INVALID_SOCKET; c->rlen = 0; continue;
            }
            int nr = recv(c->fd, c->rbuf + c->rlen, RBUF_CAP - c->rlen, 0);
            if (nr <= 0) {
                if (nr == 0 || WSAGetLastError() != WSAEWOULDBLOCK) {
                    closesocket(c->fd); c->fd = INVALID_SOCKET; c->rlen = 0;
                }
                continue;
            }
            c->rlen += nr;
            int off = 0, wlen = 0, do_close = 0;
            while (off < c->rlen) {
                int hend = find_header_end(c->rbuf + off, c->rlen - off);
                if (hend < 0) break;
                int cl = parse_cl(c->rbuf + off, hend);
                int total = hend + cl;
                if (off + total > c->rlen) break;
                const char *req = c->rbuf + off;
                int is_post = (req[0] == 'P');
                const char *sp1 = memchr(req, ' ', hend);
                const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', hend - (int)(sp1 + 1 - req)) : NULL;
                int plen = (sp1 && sp2) ? (int)(sp2 - (sp1 + 1)) : 0;
                const char *path = sp1 ? sp1 + 1 : "/";
                if (plen == 10 && memcmp(path, "/plaintext", 10) == 0) {
                    wlen += write_resp(wbuf + wlen, 200, "OK", "text/plain", "Hello, World!", 13, 1);
                } else if (plen == 5 && memcmp(path, "/echo", 5) == 0) {
                    wlen += write_resp(wbuf + wlen, 200, "OK", "application/octet-stream", req + hend, cl, 1);
                } else if (plen == 10 && memcmp(path, "/templates", 10) == 0) {
                    int bl = render_catalog(scratch);
                    wlen += write_resp(wbuf + wlen, 200, "OK", "text/html; charset=utf-8", scratch, bl, 1);
                } else if (plen == 4 && memcmp(path, "/sse", 4) == 0) {
                    wlen += sprintf(wbuf + wlen, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n");
                    for (int s = 1; s <= 10; s++) {
                        int el = sprintf(scratch, "id: %d\nevent: tick\ndata: {\"seq\":%d,\"msg\":\"fourneau\"}\n\n", s, s);
                        wlen += sprintf(wbuf + wlen, "%x\r\n", el);
                        memcpy(wbuf + wlen, scratch, el); wlen += el;
                        wbuf[wlen++] = '\r'; wbuf[wlen++] = '\n';
                    }
                    memcpy(wbuf + wlen, "0\r\n\r\n", 5); wlen += 5;
                } else if (plen == 6 && memcmp(path, "/churn", 6) == 0) {
                    wlen += write_resp(wbuf + wlen, 200, "OK", "text/plain", "ok", 2, 0);
                    do_close = 1;
                } else if (plen == 13 && memcmp(path, "/api/articles", 13) == 0 && !is_post) {
                    int sp = sprintf(scratch, "{\"articles\":[");
                    sqlite3_reset(g_list_stmt);
                    int first = 1;
                    while (sqlite3_step(g_list_stmt) == SQLITE_ROW) {
                        if (!first) scratch[sp++] = ',';
                        first = 0;
                        sp += sprintf(scratch + sp, "{\"id\":%lld,\"slug\":\"%s\",\"title\":\"%s\"}",
                                      (long long)sqlite3_column_int64(g_list_stmt, 0),
                                      (const char*)sqlite3_column_text(g_list_stmt, 1),
                                      (const char*)sqlite3_column_text(g_list_stmt, 2));
                    }
                    sp += sprintf(scratch + sp, "]}");
                    wlen += write_resp(wbuf + wlen, 200, "OK", "application/json", scratch, sp, 1);
                } else if (plen == 13 && memcmp(path, "/api/articles", 13) == 0 && is_post) {
                    g_art_seq++;
                    char sl[32]; sprintf(sl, "post-%d", g_art_seq);
                    sqlite3_reset(g_ins_stmt);
                    sqlite3_bind_text(g_ins_stmt, 1, sl, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(g_ins_stmt, 2, "Benchmark Article", -1, SQLITE_STATIC);
                    sqlite3_bind_text(g_ins_stmt, 3, "WAL write", -1, SQLITE_STATIC);
                    sqlite3_step(g_ins_stmt);
                    int sp = sprintf(scratch, "{\"ok\":true,\"id\":%d}", g_art_seq);
                    wlen += write_resp(wbuf + wlen, 201, "Created", "application/json", scratch, sp, 1);
                } else if (allow_quit && plen == 5 && memcmp(path, "/quit", 5) == 0) {
                    wlen += write_resp(wbuf + wlen, 200, "OK", "text/plain", "bye", 3, 0);
                    do_close = 1; running = 0;
                } else {
                    wlen += write_resp(wbuf + wlen, 404, "Not Found", "text/plain", "not found", 9, 1);
                }
                off += total;
                if (do_close) break;
            }
            if (wlen > 0 && !send_all(c->fd, wbuf, wlen)) do_close = 1;
            if (do_close) {
                closesocket(c->fd); c->fd = INVALID_SOCKET; c->rlen = 0;
            } else if (off > 0) {
                int rem = c->rlen - off;
                if (rem > 0) memmove(c->rbuf, c->rbuf + off, rem);
                c->rlen = rem;
            }
        }
    }
    closesocket(lfd);
    sqlite3_finalize(g_list_stmt);
    sqlite3_finalize(g_ins_stmt);
    sqlite3_close(g_db);
    DeleteFileA(dbp);
    WSACleanup();
    return 0;
}
