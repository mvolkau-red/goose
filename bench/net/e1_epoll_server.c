/* E1 server (a): one thread, epoll. Linux only.
   usage: e1_epoll_server port [interval_ms]
   Accepts SSE requests ("GET /stream"), answers the head, and every interval_ms writes one event
   to every stream: "event: datastar-patch-elements\ndata: elements <div id=\"s\">SEQ T0 xxxx</div>\n\n".
   T0 is CLOCK_MONOTONIC in ns when the update began; a late tick publishes at once and the missed
   ones are skipped, so an overloaded server shows up as a lower rate. Prints "READY" when listening. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <netinet/tcp.h>

static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static const char HEAD[] = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n";
#define PAD "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 8080;
    int64_t interval = (argc > 2 ? atoll(argv[2]) : 100) * 1000000LL;
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = rl.rlim_max;
    setrlimit(RLIMIT_NOFILE, &rl);

    int ls = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) || listen(ls, 4096)) { perror("listen"); return 1; }

    int ep = epoll_create1(0);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = ls };
    epoll_ctl(ep, EPOLL_CTL_ADD, ls, &ev);
    uint8_t *state = calloc(rl.rlim_cur, 1);   /* by fd: 1 once its head is answered */
    int cap = 1024, n = 0;
    int *streams = malloc(sizeof(int) * (size_t)cap);   /* fds in streaming state, in no order */
    char frame[512];
    int64_t seq = 0, next = now_ns() + interval;
    printf("READY\n");
    fflush(stdout);
    struct epoll_event evs[256];
    for (;;) {
        int64_t t = now_ns();
        int timeout = next > t ? (int)((next - t + 999999) / 1000000) : 0;
        int k = epoll_wait(ep, evs, 256, timeout);
        for (int i = 0; i < k; i++) {
            int fd = evs[i].data.fd;
            if (fd == ls) {
                for (;;) {
                    int c = accept4(ls, NULL, NULL, SOCK_NONBLOCK);
                    if (c < 0) break;
                    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                    struct epoll_event ce = { .events = EPOLLIN, .data.fd = c };
                    epoll_ctl(ep, EPOLL_CTL_ADD, c, &ce);
                }
                continue;
            }
            char buf[1024];
            ssize_t r = recv(fd, buf, sizeof buf, 0);
            if (r > 0 && !state[fd]) {   /* the first read is the request head, one small write from the client */
                if (send(fd, HEAD, sizeof HEAD - 1, MSG_NOSIGNAL) < 0) { close(fd); continue; }
                state[fd] = 1;
                if (n == cap) streams = realloc(streams, sizeof(int) * (size_t)(cap *= 2));
                streams[n++] = fd;
            } else if (r == 0 || (r < 0 && errno != EAGAIN)) {
                if (state[fd]) {   /* shortcut: O(n) removal, disconnects are rare in this bench */
                    for (int j = 0; j < n; j++) if (streams[j] == fd) { streams[j] = streams[--n]; break; }
                }
                state[fd] = 0;
                close(fd);
            }
        }
        t = now_ns();
        if (t < next) continue;
        int64_t t0 = t;
        int len = snprintf(frame, sizeof frame,
                           "event: datastar-patch-elements\ndata: elements <div id=\"s\">%lld %lld " PAD "</div>\n\n",
                           (long long)seq++, (long long)t0);
        for (int j = 0; j < n;) {
            if (send(streams[j], frame, (size_t)len, MSG_NOSIGNAL) == len) { j++; continue; }
            state[streams[j]] = 0;
            close(streams[j]);   /* slow or gone: drop it, the client reconnects */
            streams[j] = streams[--n];
        }
        next += interval;
        t = now_ns();
        if (next < t) next = t;
    }
}
