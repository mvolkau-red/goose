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
#define SCRATCH_CAP 32768

typedef struct {
    int id;
    int price;
    char sku[32];
    char title[64];
    char desc[160];
} CatalogItem;

typedef struct {
    SOCKET fd;
    int rlen;
    char rbuf[RBUF_CAP];
} Conn;

static Conn conns[MAX_CONNS];
static WSAPOLLFD pfds[MAX_CONNS + 1];
static char wbuf[WBUF_CAP];
static char scratch[SCRATCH_CAP];
static CatalogItem g_catalog[96];
static sqlite3 *g_db = NULL;
static sqlite3_stmt *g_list_stmt = NULL;
static sqlite3_stmt *g_ins_stmt = NULL;
static int g_art_seq = 1000;

static void init_catalog(void) {
    for (int i = 0; i < 96; i++) {
        int id = i + 1;
        g_catalog[i].id = id;
        g_catalog[i].price = 100 + id * 7;
        snprintf(g_catalog[i].sku, sizeof(g_catalog[i].sku), "SKU-%d", 1000 + id);
        snprintf(g_catalog[i].title, sizeof(g_catalog[i].title), "Fourneau Widget #%d <A&B>", id);
        snprintf(g_catalog[i].desc, sizeof(g_catalog[i].desc),
                 "High-throughput mechanical-sympathy item #%d with SWAR HTML escaping & zero-alloc streaming.", id);
    }
}

static int append_esc_html(char *dst, int pos, int cap, const char *s) {
    for (; *s; s++) {
        const char *rep = NULL;
        int rlen = 0;
        switch (*s) {
            case '&':  rep = "&amp;";  rlen = 5; break;
            case '<':  rep = "&lt;";   rlen = 4; break;
            case '>':  rep = "&gt;";   rlen = 4; break;
            case '"':  rep = "&quot;"; rlen = 6; break;
            case '\'': rep = "&#39;";  rlen = 5; break;
            default: break;
        }
        if (rep) {
            if (pos + rlen >= cap) return pos;
            memcpy(dst + pos, rep, (size_t)rlen);
            pos += rlen;
        } else {
            if (pos + 1 >= cap) return pos;
            dst[pos++] = *s;
        }
    }
    return pos;
}

static int render_catalog(char *dst, int cap) {
    int p = snprintf(dst, (size_t)cap, "<!doctype html><html><head><meta charset=\"utf-8\"><title>Fourneau 96-Item Catalog</title></head><body><main id=\"catalog\"><h1>Fourneau 96-Item Catalog</h1><table><thead><tr><th>#</th><th>SKU</th><th>Title</th><th>Description</th><th>Price</th></tr></thead><tbody>");
    for (int i = 0; i < 96 && p < cap - 256; i++) {
        const CatalogItem *it = &g_catalog[i];
        p += snprintf(dst + p, (size_t)(cap - p), "<tr data-id=\"%d\"><td>%d</td><td>%s</td><td><a href=\"/items/%s\">",
                      it->id, it->id, it->sku, it->sku);
        p = append_esc_html(dst, p, cap, it->title);
        p += snprintf(dst + p, (size_t)(cap - p), "</a></td><td>");
        p = append_esc_html(dst, p, cap, it->desc);
        p += snprintf(dst + p, (size_t)(cap - p), "</td><td>%d</td></tr>", it->price);
    }
    if (p < cap - 64) {
        p += snprintf(dst + p, (size_t)(cap - p), "</tbody></table></main></body></html>");
    }
    return p;
}

static int send_all(SOCKET fd, const char *buf, int len) {
    int off = 0;
    int spins = 0;
    while (off < len) {
        int n = send(fd, buf + off, len - off, 0);
        if (n > 0) { off += n; spins = 0; continue; }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            if (++spins > 100000) return 0;
            continue;
        }
        return 0;
    }
    return 1;
}

static int write_resp(char *dst, int cap, int status, const char *reason, const char *ctype, const char *body, int blen, int keep) {
    if (cap < 128) return 0;
    int h = snprintf(dst, (size_t)cap, "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n",
                     status, reason, ctype, blen, keep ? "keep-alive" : "close");
    if (h < 0 || h + blen > cap) return 0;
    if (blen > 0) memcpy(dst + h, body, (size_t)blen);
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
            char *end = NULL;
            long long v = strtoll(b + i + 15, &end, 10);
            if (end == b + i + 15 || v < 0 || v > 67108864) return -1;
            return (int)v;
        }
    }
    return 0;
}

static void cleanup_db_files(const char *dbp) {
    char side[MAX_PATH + 8];
    DeleteFileA(dbp);
    snprintf(side, sizeof(side), "%s-wal", dbp); DeleteFileA(side);
    snprintf(side, sizeof(side), "%s-shm", dbp); DeleteFileA(side);
}

int main(int argc, char **argv) {
    int req_port = 8083;
    int allow_quit = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) req_port = atoi(argv[++i]);
        else if (strcmp(argv[i], "--allow-quit") == 0) allow_quit = 1;
    }

    init_catalog();
    char tmp[MAX_PATH], dbp[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dbp, MAX_PATH, "%sfourneau_ref_c_%lu.sqlite", tmp, (unsigned long)GetCurrentProcessId());
    cleanup_db_files(dbp);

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
            if ((pfds[pi].revents & (POLLERR | POLLHUP | POLLNVAL)) && !(pfds[pi].revents & POLLRDNORM)) {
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
                if (cl < 0) { do_close = 1; break; }
                int total = hend + cl;
                if (off + total > c->rlen) break;
                const char *req = c->rbuf + off;
                int is_post = (req[0] == 'P');
                const char *sp1 = memchr(req, ' ', hend);
                const char *sp2 = sp1 ? memchr(sp1 + 1, ' ', hend - (int)(sp1 + 1 - req)) : NULL;
                int plen = (sp1 && sp2) ? (int)(sp2 - (sp1 + 1)) : 0;
                const char *path = sp1 ? sp1 + 1 : "/";
                if (wlen > WBUF_CAP / 2) {
                    if (!send_all(c->fd, wbuf, wlen)) { do_close = 1; break; }
                    wlen = 0;
                }
                int rem_w = WBUF_CAP - wlen;
                int wrote = 0;
                if (plen == 10 && memcmp(path, "/plaintext", 10) == 0) {
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "text/plain", "Hello, World!", 13, 1);
                } else if (plen == 5 && memcmp(path, "/echo", 5) == 0) {
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "application/octet-stream", req + hend, cl, 1);
                } else if (plen == 10 && memcmp(path, "/templates", 10) == 0) {
                    int bl = render_catalog(scratch, SCRATCH_CAP);
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "text/html; charset=utf-8", scratch, bl, 1);
                } else if (plen == 4 && memcmp(path, "/sse", 4) == 0) {
                    if (rem_w > 1200) {
                        int s0 = wlen;
                        wlen += snprintf(wbuf + wlen, (size_t)(WBUF_CAP - wlen), "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nTransfer-Encoding: chunked\r\n\r\n");
                        for (int s = 1; s <= 10; s++) {
                            int el = snprintf(scratch, SCRATCH_CAP, "id: %d\nevent: tick\ndata: {\"seq\":%d,\"msg\":\"fourneau\"}\n\n", s, s);
                            wlen += snprintf(wbuf + wlen, (size_t)(WBUF_CAP - wlen), "%x\r\n", el);
                            memcpy(wbuf + wlen, scratch, (size_t)el); wlen += el;
                            wbuf[wlen++] = '\r'; wbuf[wlen++] = '\n';
                        }
                        memcpy(wbuf + wlen, "0\r\n\r\n", 5); wlen += 5;
                        wrote = wlen - s0;
                        wlen = s0;
                    }
                } else if (plen == 6 && memcmp(path, "/churn", 6) == 0) {
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "text/plain", "ok", 2, 0);
                    do_close = 1;
                } else if (plen == 13 && memcmp(path, "/api/articles", 13) == 0 && !is_post) {
                    int sp = snprintf(scratch, SCRATCH_CAP, "{\"articles\":[");
                    sqlite3_reset(g_list_stmt);
                    int first = 1;
                    while (sqlite3_step(g_list_stmt) == SQLITE_ROW && sp < SCRATCH_CAP - 256) {
                        if (!first) scratch[sp++] = ',';
                        first = 0;
                        sp += snprintf(scratch + sp, (size_t)(SCRATCH_CAP - sp), "{\"id\":%lld,\"slug\":\"%s\",\"title\":\"%s\"}",
                                       (long long)sqlite3_column_int64(g_list_stmt, 0),
                                       (const char*)sqlite3_column_text(g_list_stmt, 1),
                                       (const char*)sqlite3_column_text(g_list_stmt, 2));
                    }
                    sp += snprintf(scratch + sp, (size_t)(SCRATCH_CAP - sp), "]}");
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "application/json", scratch, sp, 1);
                } else if (plen == 13 && memcmp(path, "/api/articles", 13) == 0 && is_post) {
                    g_art_seq++;
                    char sl[32]; snprintf(sl, sizeof(sl), "post-%d", g_art_seq);
                    sqlite3_reset(g_ins_stmt);
                    sqlite3_bind_text(g_ins_stmt, 1, sl, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(g_ins_stmt, 2, "Benchmark Article", -1, SQLITE_STATIC);
                    sqlite3_bind_text(g_ins_stmt, 3, "WAL write", -1, SQLITE_STATIC);
                    int src = sqlite3_step(g_ins_stmt);
                    int sp = snprintf(scratch, SCRATCH_CAP, "{\"ok\":%s,\"id\":%d}", src == SQLITE_DONE ? "true" : "false", g_art_seq);
                    wrote = write_resp(wbuf + wlen, rem_w, 201, "Created", "application/json", scratch, sp, 1);
                } else if (allow_quit && plen == 5 && memcmp(path, "/quit", 5) == 0) {
                    wrote = write_resp(wbuf + wlen, rem_w, 200, "OK", "text/plain", "bye", 3, 0);
                    do_close = 1; running = 0;
                } else {
                    wrote = write_resp(wbuf + wlen, rem_w, 404, "Not Found", "text/plain", "not found", 9, 1);
                }
                if (wrote <= 0) { do_close = 1; break; }
                wlen += wrote;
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
    cleanup_db_files(dbp);
    WSACleanup();
    return 0;
}
