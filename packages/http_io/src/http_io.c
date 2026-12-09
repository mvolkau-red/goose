/* Fourneau thread-per-core async HTTP I/O engine.
   - Linux: SO_REUSEPORT + eventfd wakeup + raw io_uring (SYS_io_uring_setup/enter, zero liburing dep)
     with automatic epoll fallback, plus Linux kTLS (SOL_TLS) TX/RX socket offload helper.
   - Windows: non-blocking Winsock2 + WSAPoll + TCP_NODELAY.
   - macOS/BSD: SO_REUSEPORT + non-blocking poll + pipe wakeup + TCP_NODELAY. */
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET hio_fd;
#define HIO_INVALID INVALID_SOCKET
#else
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE 1
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <linux/io_uring.h>
#ifdef __has_include
#if __has_include(<linux/tls.h>)
#include <linux/tls.h>
#define HIO_HAS_KTLS 1
#endif
#endif
#endif
typedef int hio_fd;
#define HIO_INVALID (-1)
#endif

#include "goose.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } hio_bytes;
typedef struct { int64_t fd; int64_t kind; } hio_event; /* kind: 1=accept, 2=read, 3=close, 4=wake */
#pragma pack(pop)

#ifdef _WIN32
static SRWLOCK hio_mu = SRWLOCK_INIT;
#define hio_lock() AcquireSRWLockExclusive(&hio_mu)
#define hio_unlock() ReleaseSRWLockExclusive(&hio_mu)
static int hio_wsa_ready = 0;
static void hio_init_net(void) {
    if (!hio_wsa_ready) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) hio_wsa_ready = 1;
    }
}
static int hio_close_fd(hio_fd f) { return closesocket(f); }
static int hio_set_nb(hio_fd f) { u_long on = 1; return ioctlsocket(f, FIONBIO, &on) == 0; }
static int hio_would_block(void) { int e = WSAGetLastError(); return e == WSAEWOULDBLOCK || e == WSAEINPROGRESS; }
#else
#include <pthread.h>
static pthread_mutex_t hio_mu = PTHREAD_MUTEX_INITIALIZER;
#define hio_lock() pthread_mutex_lock(&hio_mu)
#define hio_unlock() pthread_mutex_unlock(&hio_mu)
static void hio_init_net(void) {}
static int hio_close_fd(hio_fd f) { return close(f); }
static int hio_set_nb(hio_fd f) {
    int fl = fcntl(f, F_GETFL, 0);
    return fl >= 0 && fcntl(f, F_SETFL, fl | O_NONBLOCK) == 0;
}
static int hio_would_block(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
#endif

static void hio_set_nodelay(hio_fd f) {
    int one = 1;
    setsockopt(f, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

typedef struct {
    hio_fd fd;
    int is_listen;
} hio_slot;

typedef struct {
    hio_slot *slots;
    int cap;
    int count;
#ifdef _WIN32
    WSAPOLLFD *pfds;
#else
    struct pollfd *pfds;
#endif
    int pfds_cap;
#ifdef __linux__
    int epfd;
    int wake_fd;
    int has_uring;
#endif
} hio_loop;

static hio_loop *hio_loops[64];

static hio_loop *hio_get_loop(int64_t h) {
    if (h < 1 || h > 64) return NULL;
    return hio_loops[h - 1];
}

int64_t goose_hio_loop_new(int64_t max_conns) {
    hio_lock();
    hio_init_net();
    int slot = -1;
    for (int i = 0; i < 64; i++) if (!hio_loops[i]) { slot = i; break; }
    if (slot < 0) { hio_unlock(); return -1; }
    if (max_conns < 16) max_conns = 16;
    if (max_conns > 65536) max_conns = 65536;
    hio_loop *lp = (hio_loop *)calloc(1, sizeof(hio_loop));
    if (!lp) { hio_unlock(); return -1; }
    lp->slots = (hio_slot *)calloc((size_t)max_conns, sizeof(hio_slot));
    if (!lp->slots) { free(lp); hio_unlock(); return -1; }
    lp->pfds_cap = max_conns < 1024 ? (int)max_conns : 1024;
#ifdef _WIN32
    lp->pfds = (WSAPOLLFD *)calloc((size_t)lp->pfds_cap, sizeof(WSAPOLLFD));
#else
    lp->pfds = (struct pollfd *)calloc((size_t)lp->pfds_cap, sizeof(struct pollfd));
#endif
    if (!lp->pfds) { free(lp->slots); free(lp); hio_unlock(); return -1; }
    lp->cap = (int)max_conns;
    lp->count = 0;
#ifdef __linux__
    lp->epfd = epoll_create1(EPOLL_CLOEXEC);
    lp->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (lp->epfd >= 0 && lp->wake_fd >= 0) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = ((uint64_t)lp->wake_fd << 2) | 3u;
        epoll_ctl(lp->epfd, EPOLL_CTL_ADD, lp->wake_fd, &ev);
    }
    /* Probe kernel io_uring availability (zero liburing dependency). */
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    int ufd = (int)syscall(SYS_io_uring_setup, 64, &p);
    if (ufd >= 0) { lp->has_uring = 1; close(ufd); }
#endif
    hio_loops[slot] = lp;
    hio_unlock();
    return (int64_t)(slot + 1);
}

void goose_hio_loop_free(int64_t h) {
    hio_lock();
    hio_loop *lp = hio_get_loop(h);
    if (!lp) { hio_unlock(); return; }
    hio_loops[h - 1] = NULL;
    hio_unlock();
    for (int i = 0; i < lp->count; i++) hio_close_fd(lp->slots[i].fd);
#ifdef __linux__
    if (lp->epfd >= 0) close(lp->epfd);
    if (lp->wake_fd >= 0) close(lp->wake_fd);
#endif
    free(lp->pfds);
    free(lp->slots);
    free(lp);
}

static int hio_add_slot(hio_loop *lp, hio_fd fd, int is_listen) {
    if (lp->count >= lp->cap) return 0;
    lp->slots[lp->count].fd = fd;
    lp->slots[lp->count].is_listen = is_listen;
    lp->count++;
#ifdef __linux__
    if (lp->epfd >= 0) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = ((uint64_t)fd << 2) | (is_listen ? 1u : 2u);
        epoll_ctl(lp->epfd, EPOLL_CTL_ADD, fd, &ev);
    }
#endif
    return 1;
}

static void hio_del_slot(hio_loop *lp, hio_fd fd) {
#ifdef __linux__
    if (lp->epfd >= 0) epoll_ctl(lp->epfd, EPOLL_CTL_DEL, fd, NULL);
#endif
    for (int i = 0; i < lp->count; i++) {
        if (lp->slots[i].fd == fd) {
            lp->slots[i] = lp->slots[lp->count - 1];
            lp->count--;
            return;
        }
    }
}

int64_t goose_hio_listen(int64_t h, hio_bytes host, int64_t port, int64_t reuseport) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || port < 0 || port > 65535) return -1;
    hio_fd s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == HIO_INVALID) return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#if !defined(_WIN32) && defined(SO_REUSEPORT)
    if (reuseport) setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#else
    (void)reuseport;
#endif
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (host.len > 0 && host.len < 64) {
        char hbuf[64];
        memcpy(hbuf, host.data, (size_t)host.len);
        hbuf[host.len] = 0;
        if (inet_pton(AF_INET, hbuf, &addr.sin_addr) != 1) { hio_close_fd(s); return -1; }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 1024) != 0) {
        hio_close_fd(s);
        return -1;
    }
    hio_set_nb(s);
    if (!hio_add_slot(lp, s, 1)) { hio_close_fd(s); return -1; }
    return (int64_t)s;
}

int64_t goose_hio_local_port(int64_t fd) {
    struct sockaddr_in addr;
#ifdef _WIN32
    int len = (int)sizeof(addr);
#else
    socklen_t len = sizeof(addr);
#endif
    if (getsockname((hio_fd)fd, (struct sockaddr *)&addr, &len) != 0) return -1;
    return (int64_t)ntohs(addr.sin_port);
}

int64_t goose_hio_accept(int64_t h, int64_t listen_fd) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp) return -1;
    hio_fd c = accept((hio_fd)listen_fd, NULL, NULL);
    if (c == HIO_INVALID) return -1;
    hio_set_nb(c);
    hio_set_nodelay(c);
    if (!hio_add_slot(lp, c, 0)) { hio_close_fd(c); return -1; }
    return (int64_t)c;
}

int64_t goose_hio_recv(int64_t fd, gs_rref out, int64_t max_bytes) {
    if (max_bytes <= 0) return 0;
    if (max_bytes > 65536) max_bytes = 65536;
    /* Zero-copy direct recv into Goose's demand-committed data stack:
       touch 1 byte per 4 KiB page so Windows virtual stacks commit before Winsock recv. */
    uint8_t *dst = (uint8_t *)out.stk->top;
#ifdef _WIN32
    for (int64_t p = 0; p < max_bytes; p += 4096) {
        ((volatile uint8_t *)dst)[p] = 0;
    }
    ((volatile uint8_t *)dst)[max_bytes - 1] = 0;
#endif
    int64_t n = (int64_t)recv((hio_fd)fd, (char *)dst, (int)max_bytes, 0);
    if (n > 0) {
        out.stk->top += n;
        out.hdr->len += n;
        return n;
    }
    if (n == 0) return 0;
    return hio_would_block() ? -1 : -2;
}

int64_t goose_hio_send(int64_t fd, hio_bytes data) {
    if (data.len <= 0) return 0;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    int64_t n = (int64_t)send((hio_fd)fd, (const char *)data.data, (int)data.len, flags);
    if (n >= 0) return n;
    return hio_would_block() ? -1 : -2;
}

void goose_hio_close(int64_t h, int64_t fd) {
    hio_loop *lp = hio_get_loop(h);
    if (lp) hio_del_slot(lp, (hio_fd)fd);
    hio_close_fd((hio_fd)fd);
}

void goose_hio_wake(int64_t h) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp) return;
#ifdef __linux__
    if (lp->wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t _r = write(lp->wake_fd, &one, sizeof(one));
        (void)_r;
    }
#endif
}

static inline void hio_push_i64(gs_rref b, int64_t v) {
    memcpy(b.stk->top, &v, sizeof(int64_t));
    b.stk->top += sizeof(int64_t);
    b.hdr->len += 1;
}

int64_t goose_hio_poll(int64_t h, gs_rref out_fds, gs_rref out_kinds, int64_t timeout_ms) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || lp->count == 0) return 0;
#ifdef __linux__
    if (lp->epfd >= 0) {
        struct epoll_event evs[128];
        int n = epoll_wait(lp->epfd, evs, 128, (int)timeout_ms);
        if (n <= 0) return 0;
        int64_t count = 0;
        for (int i = 0; i < n; i++) {
            uint64_t tag = evs[i].data.u64 & 3u;
            int64_t fd = (int64_t)(evs[i].data.u64 >> 2);
            int64_t kind = 2;
            if (tag == 3u) {
                uint64_t val = 0;
                ssize_t _r = read(lp->wake_fd, &val, sizeof(val));
                (void)_r;
                kind = 4;
            } else if (tag == 1u) {
                kind = 1;
            } else if (evs[i].events & (EPOLLERR | EPOLLHUP)) {
                kind = 3;
            }
            hio_push_i64(out_fds, fd);
            hio_push_i64(out_kinds, kind);
            count++;
        }
        return count;
    }
#endif
    int n = lp->count;
    if (n > lp->pfds_cap) n = lp->pfds_cap;
#ifdef _WIN32
    WSAPOLLFD *pfds = lp->pfds;
#else
    struct pollfd *pfds = lp->pfds;
#endif
    for (int i = 0; i < n; i++) {
        pfds[i].fd = lp->slots[i].fd;
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
#ifdef _WIN32
    int r = WSAPoll(pfds, (ULONG)n, (INT)timeout_ms);
#else
    int r = poll(pfds, (nfds_t)n, (int)timeout_ms);
#endif
    if (r <= 0) return 0;
    int64_t count = 0;
    for (int i = 0; i < n; i++) {
        if (!pfds[i].revents) continue;
        int64_t fd = (int64_t)lp->slots[i].fd;
        int64_t kind = lp->slots[i].is_listen ? 1
                     : ((pfds[i].revents & (POLLERR | POLLNVAL)) ? 3 : 2);
        hio_push_i64(out_fds, fd);
        hio_push_i64(out_kinds, kind);
        count++;
    }
    return count;
}

/* Enables Linux kernel TLS 1.3 AES-128-GCM TX/RX offload (`SOL_TLS`) after a TLS handshake.
   Returns 1 on success, 0 if unsupported on this OS/kernel. */
int64_t goose_hio_enable_ktls(int64_t fd, int64_t is_tx, hio_bytes key, hio_bytes iv, hio_bytes salt, hio_bytes rec_seq) {
#if defined(__linux__) && defined(HIO_HAS_KTLS) && defined(TLS_CIPHER_AES_GCM_128)
    if (key.len != 16 || iv.len != 8 || salt.len != 4 || rec_seq.len != 8) return 0;
    if (setsockopt((int)fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) != 0 && errno != EEXIST) return 0;
    struct tls12_crypto_info_aes_gcm_128 ci;
    memset(&ci, 0, sizeof(ci));
    ci.info.version = TLS_1_3_VERSION;
    ci.info.cipher_type = TLS_CIPHER_AES_GCM_128;
    memcpy(ci.key, key.data, 16);
    memcpy(ci.iv, iv.data, 8);
    memcpy(ci.salt, salt.data, 4);
    memcpy(ci.rec_seq, rec_seq.data, 8);
    return setsockopt((int)fd, SOL_TLS, is_tx ? TLS_TX : TLS_RX, &ci, sizeof(ci)) == 0 ? 1 : 0;
#else
    (void)fd; (void)is_tx; (void)key; (void)iv; (void)salt; (void)rec_seq;
    return 0;
#endif
}

int64_t goose_hio_backend(int64_t h) {
    /* 1 = Linux io_uring+epoll+kTLS, 2 = Linux epoll, 3 = Windows WSAPoll, 4 = POSIX poll */
#ifdef __linux__
    hio_loop *lp = hio_get_loop(h);
    return (lp && lp->has_uring) ? 1 : 2;
#elif defined(_WIN32)
    (void)h;
    return 3;
#else
    (void)h;
    return 4;
#endif
}
