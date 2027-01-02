/* E1 load client: opens N SSE streams, then measures the updates a server publishes.

   usage: e1_client host port N updates [server_pid]

   Every event is "event: datastar-patch-elements\ndata: elements <div id=\"s\">SEQ T0 ...</div>\n\n"
   where T0 is the server's monotonic clock (ns) when it began publishing SEQ. The client counts the
   copies of each SEQ; at the Nth copy the latency of that update is now - T0, "publish to the last
   byte at the last client". It keeps the first `updates` such events. The server's CPU time and RSS
   come from /proc/<pid> (Linux only; other systems print -1). One line of output, see main.
   Linux and Windows (WSAPoll); poll over N sockets is fine for a client. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <psapi.h>   /* link ws2_32 and psapi */
typedef SOCKET sock_t;
#define poll WSAPoll
static int64_t now_ns(void) {   /* as gs_os_clock_ns, so a Goose server's T0 compares */
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (int64_t)((double)c.QuadPart * (1000000000.0 / (double)f.QuadPart));
}
static void *memmem(const void *h, size_t hl, const void *n, size_t nl) {
    for (size_t i = 0; i + nl <= hl; i++)
        if (!memcmp((const char *)h + i, n, nl)) return (void *)((const char *)h + i);
    return NULL;
}
#define sleep_ms(ms) Sleep(ms)
#else
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
typedef int sock_t;
static int64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
#define sleep_ms(ms) usleep((ms) * 1000)
#endif

#define REQ "GET /stream HTTP/1.1\r\nHost: bench\r\nAccept: text/event-stream\r\n\r\n"
#define TAIL 512   /* carry-over of a partial event per connection; events are ~200 bytes */
#define RING (1 << 16)

typedef struct {
    sock_t fd;
    uint16_t len;          /* bytes carried over in buf */
    uint8_t head;          /* response head fully read */
    char buf[TAIL];
} conn;

static int cmp64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return x < y ? -1 : x > y;
}

#if defined(__linux__)
/* utime+stime of the server process in ms; VmRSS and VmHWM in MB; kernel TCP memory in pages. */
static double cpu_ms(int pid) {
    char path[64], line[1024];
    snprintf(path, sizeof path, "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char *ok = fgets(line, sizeof line, f);
    fclose(f);
    char *p = ok ? strrchr(line, ')') : NULL;
    unsigned long ut = 0, st = 0;
    /* fields after the comm: state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime */
    if (!p || sscanf(p + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu", &ut, &st) != 2) return -1;
    return (double)(ut + st) * 1000.0 / (double)sysconf(_SC_CLK_TCK);
}
static double status_mb(int pid, const char *key) {
    char path[64], line[256];
    snprintf(path, sizeof path, "/proc/%d/status", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    double v = -1;
    while (fgets(line, sizeof line, f))
        if (!strncmp(line, key, strlen(key))) { v = atof(line + strlen(key)) / 1024.0; break; }
    fclose(f);
    return v;
}
static long tcp_mem_pages(void) {
    char line[256];
    FILE *f = fopen("/proc/net/sockstat", "r");
    if (!f) return -1;
    long v = -1;
    while (fgets(line, sizeof line, f)) {
        char *m = strncmp(line, "TCP:", 4) ? NULL : strstr(line, " mem ");
        if (m) { v = atol(m + 5); break; }
    }
    fclose(f);
    return v;
}
#elif defined(_WIN32)
/* Same three numbers from the process handle: CPU (user + kernel), working set and its peak. */
static double cpu_ms(int pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    FILETIME c, e, k, u;
    double v = -1;
    if (h && GetProcessTimes(h, &c, &e, &k, &u))
        v = (double)(((ULONGLONG)k.dwHighDateTime << 32 | k.dwLowDateTime) +
                     ((ULONGLONG)u.dwHighDateTime << 32 | u.dwLowDateTime)) / 10000.0;
    if (h) CloseHandle(h);
    return v;
}
static double status_mb(int pid, const char *key) {   /* key "VmRSS:" or "VmHWM:" as on Linux */
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
    PROCESS_MEMORY_COUNTERS m;
    double v = -1;
    if (h && GetProcessMemoryInfo(h, &m, sizeof m))
        v = (double)(key[2] == 'R' ? m.WorkingSetSize : m.PeakWorkingSetSize) / 1048576.0;
    if (h) CloseHandle(h);
    return v;
}
static long tcp_mem_pages(void) { return -1; }
#else
static double cpu_ms(int pid) { (void)pid; return -1; }
static double status_mb(int pid, const char *key) { (void)pid; (void)key; return -1; }
static long tcp_mem_pages(void) { return -1; }
#endif

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "usage: e1_client host port N updates [server_pid]\n"); return 2; }
    const char *host = argv[1];
    int port = atoi(argv[2]);
    int64_t N = atoll(argv[3]), WANT = atoll(argv[4]);
    int pid = argc > 5 ? atoi(argv[5]) : 0;
#ifdef _WIN32
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
#else
    struct rlimit rl;
    getrlimit(RLIMIT_NOFILE, &rl);
    rl.rlim_cur = rl.rlim_max;
    setrlimit(RLIMIT_NOFILE, &rl);
#endif
    struct sockaddr_in sa = {0};
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &sa.sin_addr);

    conn *cs = calloc((size_t)N, sizeof(conn));
    struct pollfd *pf = calloc((size_t)N, sizeof *pf);
    int64_t *lat = calloc((size_t)WANT + 1, sizeof *lat);
    /* Copies seen per SEQ, in a ring: SEQ grows by at most one per update. */
    int32_t *cnt = calloc(RING, sizeof *cnt);
    int64_t *ringseq = calloc(RING, sizeof *ringseq);
    if (!cs || !pf || !lat || !cnt || !ringseq) { perror("alloc"); return 1; }
    for (int64_t i = 0; i < RING; i++) ringseq[i] = -1;

    int64_t opened = 0, heads = 0, complete = 0;
    int64_t deadline = now_ns() + 60000000000LL + N * 2000000LL;   /* setup: 60 s + 2 ms each */

    /* Connect in batches and read each batch's heads before the next, so the server's backlog never overflows. */
    while (heads < N) {
        for (int64_t k = 0; k < 128 && opened < N; k++, opened++) {
            conn *c = &cs[opened];
            c->fd = socket(AF_INET, SOCK_STREAM, 0);
            if (c->fd == (sock_t)-1 || connect(c->fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
                fprintf(stderr, "connect %lld failed\n", (long long)opened);
                return 1;
            }
            int one = 1;
            setsockopt(c->fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
            if (send(c->fd, REQ, (int)(sizeof REQ - 1), 0) != (int)(sizeof REQ - 1)) { perror("send"); return 1; }
        }
        while (heads < opened) {
            for (int64_t i = 0; i < opened; i++) {
                pf[i].fd = cs[i].fd;
                pf[i].events = POLLIN;
                pf[i].revents = 0;
            }
            if (poll(pf, (unsigned)opened, 1000) < 0) { perror("poll"); return 1; }
            for (int64_t i = 0; i < opened; i++) {
                if (!(pf[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
                conn *c = &cs[i];
                if (c->head) {   /* an event during setup: drop it, only updates every stream saw count */
                    char junk[512];
                    if (recv(c->fd, junk, sizeof junk, 0) <= 0) { fprintf(stderr, "closed during setup\n"); return 1; }
                    continue;
                }
                int r = recv(c->fd, c->buf + c->len, TAIL - c->len, 0);
                if (r <= 0) { fprintf(stderr, "closed before head\n"); return 1; }
                c->len += (uint16_t)r;
                char *e = (char *)memmem(c->buf, c->len, "\r\n\r\n", 4);
                if (e) { c->head = 1; c->len = 0; heads++; }   /* an event glued to the head is dropped too */
            }
            if (now_ns() > deadline) { fprintf(stderr, "setup timeout: %lld/%lld heads\n", (long long)heads, (long long)N); return 1; }
        }
    }
    sleep_ms(300 + (int)(N / 20));   /* the server registers the last streams */

    int64_t start_ns = now_ns(), first_ns = 0, last_ns = 0, t_progress = start_ns;
    double cpu0 = -1;
    int closed = 0;
    while (complete < WANT && !closed) {
        for (int64_t i = 0; i < N; i++) {
            pf[i].fd = cs[i].fd;
            pf[i].events = POLLIN;
            pf[i].revents = 0;
        }
        if (poll(pf, (unsigned)N, 1000) < 0) { perror("poll"); return 1; }
        int64_t tnow = now_ns();
        for (int64_t i = 0; i < N && !closed; i++) {
            if (!(pf[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            conn *c = &cs[i];
            int n = recv(c->fd, c->buf + c->len, TAIL - c->len, 0);
            if (n <= 0) { fprintf(stderr, "stream %lld closed by the server\n", (long long)i); closed = 1; break; }
            c->len += (uint16_t)n;
            char *start = c->buf, *end = c->buf + c->len;
            for (;;) {
                char *e = (char *)memmem(start, (size_t)(end - start), "\n\n", 2);
                if (!e) break;
                char *d = (char *)memmem(start, (size_t)(e - start), "\">", 2);
                long long seq, t0;
                if (d && sscanf(d + 2, "%lld %lld", &seq, &t0) == 2 && t0 >= start_ns) {   /* older ones were published before every stream was in */
                    int64_t slot = seq & (RING - 1);
                    if (ringseq[slot] != seq) { ringseq[slot] = seq; cnt[slot] = 0; }
                    if (++cnt[slot] == N && complete < WANT) {
                        lat[complete++] = tnow - t0;
                        if (complete == 1) { first_ns = tnow; cpu0 = cpu_ms(pid); }
                        last_ns = tnow;
                        t_progress = tnow;
                    }
                }
                start = e + 2;
            }
            memmove(c->buf, start, (size_t)(end - start));
            c->len = (uint16_t)(end - start);
        }
        if (tnow - t_progress > 20000000000LL) { fprintf(stderr, "stalled: no complete update for 20 s\n"); break; }
    }
    double cpu1 = cpu_ms(pid);
    int64_t span = complete > 1 ? complete - 1 : 0;   /* updates between the first and the last complete one */
    qsort(lat, (size_t)complete, sizeof *lat, cmp64);
    int64_t i99 = complete ? (complete * 99 + 99) / 100 - 1 : 0;   /* ceil(0.99 n) - 1 */
    printf("n=%lld complete=%lld p50_ms=%.2f p99_ms=%.2f max_ms=%.2f cpu_ms_per_update=%.2f rate_per_s=%.1f rss_mb=%.1f hwm_mb=%.1f tcp_mem_pages=%ld\n",
           (long long)N, (long long)complete,
           complete ? (double)lat[complete / 2] / 1e6 : -1.0, complete ? (double)lat[i99] / 1e6 : -1.0,
           complete ? (double)lat[complete - 1] / 1e6 : -1.0,
           span && cpu0 >= 0 && cpu1 >= 0 ? (cpu1 - cpu0) / (double)span : -1.0,
           span ? (double)span * 1e9 / (double)(last_ns - first_ns) : 0.0,
           pid ? status_mb(pid, "VmRSS:") : -1.0, pid ? status_mb(pid, "VmHWM:") : -1.0, tcp_mem_pages());
    return complete == WANT ? 0 : 1;
}
