/* Fourneau thread-per-core async HTTP I/O engine:
   - Linux: raw `io_uring` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN` + multishot
     `IORING_OP_POLL_ADD`, automatic `epoll` fallback), `accept4(SOCK_NONBLOCK | SOCK_CLOEXEC)`,
     `SO_REUSEPORT`, `eventfd` wakeup, O(1) slot-direct event dispatch, non-blocking TX `EV_WRITE`,
     and TLS 1.3 handshake -> Linux kTLS (`SOL_TLS`) offload via runtime `dlopen("libssl.so.3")`.
   - Windows: non-blocking Winsock2 + `WSAPoll` + parallel `slots[]` + `TCP_NODELAY` + `EV_WRITE`.
   - macOS/BSD: `SO_REUSEPORT` + non-blocking `poll` + parallel `slots[]` + `TCP_NODELAY`. */
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET hio_fd;
#define HIO_INVALID INVALID_SOCKET
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif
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
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef __linux__
#include <dlfcn.h>
#include <stdatomic.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#ifdef __has_include
#if __has_include(<linux/tls.h>)
#include <linux/tls.h>
#define HIO_HAS_KTLS 1
#endif
#if __has_include(<linux/io_uring.h>)
#include <linux/io_uring.h>
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && defined(IORING_POLL_ADD_MULTI)
#define HIO_HAS_IOURING 1
#endif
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
static void hio_init_net(void) {
    /* Ignore SIGPIPE process-wide so OpenSSL socket BIO writes on closed peers never kill the server. */
    signal(SIGPIPE, SIG_IGN);
}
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

/* 64-bit kernel user_data packing (Linux epoll + io_uring):
   bits  0..2  (3b):  tag (1=accept, 2=read, 3=wake, 5=write)
   bits  3..26 (24b): fd
   bits 27..50 (24b): slot_id (0xFFFFFF = unassigned / legacy)
   bits 51..63 (13b): fd_gen (ABA guard against stale io_uring CQEs after close+reuse) */
#define HIO_UD_TAG_MASK  7ULL
#define HIO_UD_FD_SHIFT  3
#define HIO_UD_FD_MASK   0xFFFFFFULL
#define HIO_UD_SL_SHIFT  27
#define HIO_UD_SL_MASK   0xFFFFFFULL
#define HIO_UD_GEN_SHIFT 51
#define HIO_UD_GEN_MASK  0x1FFFULL
#define HIO_SLOT_NONE    0xFFFFFFu

static inline uint64_t hio_pack_ud(uint32_t tag, uint32_t fd, uint32_t slot, uint32_t gen) {
    return ((uint64_t)(tag & 7u)) |
           (((uint64_t)(fd & HIO_UD_FD_MASK)) << HIO_UD_FD_SHIFT) |
           (((uint64_t)(slot & HIO_UD_SL_MASK)) << HIO_UD_SL_SHIFT) |
           (((uint64_t)(gen & HIO_UD_GEN_MASK)) << HIO_UD_GEN_SHIFT);
}

#ifdef __linux__
#define HIO_FD_TAB_INIT 1024

typedef struct {
    uint64_t ud;        /* active io_uring read/accept user_data for IORING_OP_POLL_REMOVE */
    uint64_t write_ud;  /* active io_uring one-shot POLLOUT user_data (0 = unarmed) */
    uint8_t  live;
    uint8_t  is_listen;
    uint16_t gen;       /* 13-bit ABA generation for read/accept/wake */
    uint16_t wgen;      /* 13-bit ABA generation for one-shot write POLLOUT */
    uint32_t slot;
} hio_fd_meta;

#ifdef HIO_HAS_IOURING
typedef struct {
    int ring_fd;
    void *sq_ptr;
    size_t sq_sz;
    void *cq_ptr;
    size_t cq_sz;
    struct io_uring_sqe *sqes;
    size_t sqes_sz;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;
    uint32_t sq_entries;
} hio_uring;

static int hio_uring_setup_raw(uint32_t entries, struct io_uring_params *p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}

static int hio_uring_enter_raw(int fd, uint32_t to_submit, uint32_t min_complete,
                               uint32_t flags, const void *arg, size_t argsz) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, arg, argsz);
}

static int hio_uring_init(hio_uring *u, uint32_t entries) {
    memset(u, 0, sizeof(*u));
    u->ring_fd = -1;
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN)
    p.flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN;
#endif
    int fd = hio_uring_setup_raw(entries, &p);
    if (fd < 0) {
        memset(&p, 0, sizeof(p));
        fd = hio_uring_setup_raw(entries, &p);
    }
    if (fd < 0) return 0;
    /* Require Linux >= 5.13 features (IORING_FEAT_EXT_ARG for timed waits + IORING_FEAT_RSRC_TAGS
       which landed alongside multishot IORING_POLL_ADD_MULTI); older kernels fall back to epoll. */
#if defined(IORING_FEAT_EXT_ARG) && defined(IORING_FEAT_RSRC_TAGS)
    if ((p.features & (IORING_FEAT_EXT_ARG | IORING_FEAT_RSRC_TAGS)) !=
        (IORING_FEAT_EXT_ARG | IORING_FEAT_RSRC_TAGS)) {
        close(fd);
        return 0;
    }
#else
    close(fd);
    return 0;
#endif
    size_t sring_sz = p.sq_off.array + (size_t)p.sq_entries * sizeof(uint32_t);
    size_t cring_sz = p.cq_off.cqes + (size_t)p.cq_entries * sizeof(struct io_uring_cqe);
    if (p.features & IORING_FEAT_SINGLE_MMAP) {
        if (cring_sz > sring_sz) sring_sz = cring_sz;
        cring_sz = sring_sz;
    }
    void *sq_ptr = mmap(NULL, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) { close(fd); return 0; }
    void *cq_ptr = sq_ptr;
    if (!(p.features & IORING_FEAT_SINGLE_MMAP)) {
        cq_ptr = mmap(NULL, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) { munmap(sq_ptr, sring_sz); close(fd); return 0; }
    }
    size_t sqes_sz = (size_t)p.sq_entries * sizeof(struct io_uring_sqe);
    struct io_uring_sqe *sqes = (struct io_uring_sqe *)mmap(NULL, sqes_sz, PROT_READ | PROT_WRITE,
                                                            MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQES);
    if (sqes == MAP_FAILED) {
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(fd);
        return 0;
    }
    u->ring_fd = fd;
    u->sq_ptr = sq_ptr; u->sq_sz = sring_sz;
    u->cq_ptr = cq_ptr; u->cq_sz = cring_sz;
    u->sqes = sqes; u->sqes_sz = sqes_sz;
    u->sq_head  = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.head);
    u->sq_tail  = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.tail);
    u->sq_mask  = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.ring_mask);
    u->sq_array = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.array);
    u->cq_head  = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.head);
    u->cq_tail  = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.tail);
    u->cq_mask  = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.ring_mask);
    u->cqes     = (struct io_uring_cqe *)((uint8_t *)cq_ptr + p.cq_off.cqes);
    u->sq_entries = p.sq_entries;
    return 1;
}

static void hio_uring_free(hio_uring *u) {
    if (u->ring_fd < 0) return;
    munmap(u->sqes, u->sqes_sz);
    if (u->cq_ptr != u->sq_ptr) munmap(u->cq_ptr, u->cq_sz);
    munmap(u->sq_ptr, u->sq_sz);
    close(u->ring_fd);
    u->ring_fd = -1;
}

static inline uint32_t hio_uring_pending(hio_uring *u) {
    uint32_t head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
    return *u->sq_tail - head;
}

static void hio_uring_flush(hio_uring *u) {
    for (;;) {
        uint32_t n = hio_uring_pending(u);
        if (n == 0) return;
        int r = hio_uring_enter_raw(u->ring_fd, n, 0, 0, NULL, 0);
        if (r >= 0 || errno != EINTR) return;
    }
}

static struct io_uring_sqe *hio_uring_get_sqe(hio_uring *u, uint32_t *out_tail) {
    uint32_t head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
    uint32_t tail = *u->sq_tail;
    if (tail - head >= u->sq_entries - 2) {
        hio_uring_flush(u);
        head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
        if (tail - head >= u->sq_entries) return NULL;
    }
    uint32_t idx = tail & *u->sq_mask;
    struct io_uring_sqe *sqe = &u->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    u->sq_array[idx] = idx;
    *out_tail = tail;
    return sqe;
}

static void hio_uring_commit_sqe(hio_uring *u, uint32_t tail) {
    atomic_store_explicit((_Atomic uint32_t *)u->sq_tail, tail + 1, memory_order_release);
    if (hio_uring_pending(u) >= u->sq_entries / 2) hio_uring_flush(u);
}

static int hio_uring_prep_poll(hio_uring *u, int fd, uint32_t events, int multi, uint64_t ud) {
    uint32_t tail = 0;
    struct io_uring_sqe *sqe = hio_uring_get_sqe(u, &tail);
    if (!sqe) return 0;
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = fd;
    sqe->poll32_events = events;
    sqe->len = multi ? IORING_POLL_ADD_MULTI : 0;
    sqe->user_data = ud;
    hio_uring_commit_sqe(u, tail);
    return 1;
}

static void hio_uring_prep_poll_remove(hio_uring *u, uint64_t target_ud) {
    uint32_t tail = 0;
    struct io_uring_sqe *sqe = hio_uring_get_sqe(u, &tail);
    if (!sqe) return;
    sqe->opcode = IORING_OP_POLL_REMOVE;
    sqe->addr = target_ud;
    sqe->user_data = 0; /* tag 0: skipped cleanly in CQE loop */
    hio_uring_commit_sqe(u, tail);
}
#endif /* HIO_HAS_IOURING */
#endif /* __linux__ */

typedef struct {
#ifdef __linux__
    hio_fd_meta *fdtab;
    int fdtab_cap;
    int epfd;
    int wake_fd;
    int use_uring;
#ifdef HIO_HAS_IOURING
    hio_uring ring;
#endif
#else
#ifdef _WIN32
    WSAPOLLFD *pfds;
#else
    struct pollfd *pfds;
#endif
    uint8_t  *is_listen;
    int32_t  *slots;
#endif
    int cap;
    int count;
} hio_loop;

static hio_loop *hio_loops[64];

static hio_loop *hio_get_loop(int64_t h) {
    if (h < 1 || h > 64) return NULL;
    return hio_loops[h - 1];
}

#ifdef __linux__
static int hio_ensure_fdtab(hio_loop *lp, int fd) {
    if (fd < 0 || fd > (int)HIO_UD_FD_MASK) return 0;
    if (fd < lp->fdtab_cap) return 1;
    int ncap = lp->fdtab_cap ? lp->fdtab_cap : HIO_FD_TAB_INIT;
    while (ncap <= fd) ncap *= 2;
    hio_fd_meta *nt = (hio_fd_meta *)realloc(lp->fdtab, (size_t)ncap * sizeof(hio_fd_meta));
    if (!nt) return 0;
    memset(nt + lp->fdtab_cap, 0, (size_t)(ncap - lp->fdtab_cap) * sizeof(hio_fd_meta));
    lp->fdtab = nt;
    lp->fdtab_cap = ncap;
    return 1;
}
#endif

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
#ifdef __linux__
    lp->epfd = -1;
    lp->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    lp->fdtab = (hio_fd_meta *)calloc(HIO_FD_TAB_INIT, sizeof(hio_fd_meta));
    lp->fdtab_cap = lp->fdtab ? HIO_FD_TAB_INIT : 0;
    if (!lp->fdtab) {
        if (lp->wake_fd >= 0) close(lp->wake_fd);
        free(lp); hio_unlock(); return -1;
    }
    const char *force_ep = getenv("GOOSE_HIO_EPOLL");
#ifdef HIO_HAS_IOURING
    if ((!force_ep || force_ep[0] != '1') && hio_uring_init(&lp->ring, 2048)) {
        lp->use_uring = 1;
        if (lp->wake_fd >= 0 && hio_ensure_fdtab(lp, lp->wake_fd)) {
            lp->fdtab[lp->wake_fd].live = 1;
            uint32_t g = (uint32_t)(++lp->fdtab[lp->wake_fd].gen & HIO_UD_GEN_MASK);
            uint64_t wud = hio_pack_ud(3u, (uint32_t)lp->wake_fd, HIO_SLOT_NONE, g);
            lp->fdtab[lp->wake_fd].ud = wud;
            hio_uring_prep_poll(&lp->ring, lp->wake_fd, POLLIN, 1, wud);
        }
    }
#else
    (void)force_ep;
#endif
    if (!lp->use_uring) {
        lp->epfd = epoll_create1(EPOLL_CLOEXEC);
        if (lp->epfd < 0) {
            if (lp->wake_fd >= 0) close(lp->wake_fd);
            free(lp->fdtab); free(lp); hio_unlock(); return -1;
        }
        if (lp->wake_fd >= 0) {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN;
            ev.data.u64 = hio_pack_ud(3u, (uint32_t)lp->wake_fd, HIO_SLOT_NONE, 0);
            epoll_ctl(lp->epfd, EPOLL_CTL_ADD, lp->wake_fd, &ev);
        }
    }
#else
#ifdef _WIN32
    lp->pfds = (WSAPOLLFD *)calloc((size_t)max_conns, sizeof(WSAPOLLFD));
#else
    lp->pfds = (struct pollfd *)calloc((size_t)max_conns, sizeof(struct pollfd));
#endif
    lp->is_listen = (uint8_t *)calloc((size_t)max_conns, sizeof(uint8_t));
    lp->slots = (int32_t *)calloc((size_t)max_conns, sizeof(int32_t));
    if (!lp->pfds || !lp->is_listen || !lp->slots) {
        free(lp->pfds); free(lp->is_listen); free(lp->slots); free(lp);
        hio_unlock(); return -1;
    }
#endif
    lp->cap = (int)max_conns;
    lp->count = 0;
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
#ifdef __linux__
    for (int fd = 0; fd < lp->fdtab_cap; fd++) {
        if (lp->fdtab[fd].live && fd != lp->wake_fd) hio_close_fd(fd);
    }
#ifdef HIO_HAS_IOURING
    if (lp->use_uring) hio_uring_free(&lp->ring);
#endif
    if (lp->epfd >= 0) close(lp->epfd);
    if (lp->wake_fd >= 0) close(lp->wake_fd);
    free(lp->fdtab);
#else
    for (int i = 0; i < lp->count; i++) hio_close_fd(lp->pfds[i].fd);
    free(lp->pfds);
    free(lp->is_listen);
    free(lp->slots);
#endif
    free(lp);
}

static int hio_add_slot(hio_loop *lp, hio_fd fd, int is_listen, int32_t slot_id) {
    if (lp->count >= lp->cap) return 0;
    uint32_t s = slot_id >= 0 ? (uint32_t)slot_id : HIO_SLOT_NONE;
#ifdef __linux__
    if (!hio_ensure_fdtab(lp, fd)) return 0;
    uint32_t g = (uint32_t)(++lp->fdtab[fd].gen & HIO_UD_GEN_MASK);
    lp->fdtab[fd].gen = (uint16_t)g;
    lp->fdtab[fd].live = 1;
    lp->fdtab[fd].is_listen = (uint8_t)(is_listen ? 1 : 0);
    lp->fdtab[fd].slot = s;
    uint64_t ud = hio_pack_ud(is_listen ? 1u : 2u, (uint32_t)fd, s, g);
    lp->fdtab[fd].ud = ud;
    lp->fdtab[fd].write_ud = 0;
#ifdef HIO_HAS_IOURING
    if (lp->use_uring) {
        if (!hio_uring_prep_poll(&lp->ring, fd, POLLIN | POLLRDHUP, 1, ud)) {
            lp->fdtab[fd].live = 0;
            return 0;
        }
        lp->count++;
        return 1;
    }
#endif
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP;
    ev.data.u64 = ud;
    if (epoll_ctl(lp->epfd, EPOLL_CTL_ADD, fd, &ev) != 0) {
        lp->fdtab[fd].live = 0;
        return 0;
    }
    lp->count++;
#else
    lp->pfds[lp->count].fd = fd;
    lp->pfds[lp->count].events = POLLIN;
    lp->pfds[lp->count].revents = 0;
    lp->is_listen[lp->count] = (uint8_t)(is_listen ? 1 : 0);
    lp->slots[lp->count] = slot_id;
    lp->count++;
    (void)s;
#endif
    return 1;
}

static void hio_del_slot(hio_loop *lp, hio_fd fd) {
#ifdef __linux__
    if (fd >= 0 && fd < lp->fdtab_cap && lp->fdtab[fd].live) {
        uint64_t old_ud = lp->fdtab[fd].ud;
        uint64_t old_wud = lp->fdtab[fd].write_ud;
        lp->fdtab[fd].live = 0;
        lp->fdtab[fd].ud = 0;
        lp->fdtab[fd].write_ud = 0;
        lp->fdtab[fd].gen = (uint16_t)((lp->fdtab[fd].gen + 1) & HIO_UD_GEN_MASK);
        if (lp->count > 0) lp->count--;
#ifdef HIO_HAS_IOURING
        /* io_uring holds a struct file ref for every active POLL_ADD (read + write) until removed;
           cancel both so close(fd) sends TCP FIN immediately without leaking kernel refs. */
        if (lp->use_uring) {
            if (old_ud != 0) hio_uring_prep_poll_remove(&lp->ring, old_ud);
            if (old_wud != 0) hio_uring_prep_poll_remove(&lp->ring, old_wud);
        }
#else
        (void)old_ud; (void)old_wud;
#endif
    }
    /* For epoll, kernel removes fd automatically on close(fd); no redundant EPOLL_CTL_DEL. */
#else
    for (int i = 0; i < lp->count; i++) {
        if (lp->pfds[i].fd == fd) {
            int last = --lp->count;
            lp->pfds[i] = lp->pfds[last];
            lp->is_listen[i] = lp->is_listen[last];
            lp->slots[i] = lp->slots[last];
            return;
        }
    }
#endif
}

int64_t goose_hio_listen(int64_t h, hio_bytes host, int64_t port, uint8_t reuseport) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || port < 0 || port > 65535 || host.len < 0 || host.len >= 64) return -1;
    hio_fd s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == HIO_INVALID) return -1;
#ifndef _WIN32
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuseport) setsockopt(s, SOL_SOCKET, SO_REUSEPORT, (const char *)&one, sizeof(one));
#else
    (void)reuseport;
#endif
#else
    (void)reuseport;
#endif
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (host.len > 0) {
        char hbuf[64];
        memcpy(hbuf, host.data, (size_t)host.len);
        hbuf[host.len] = 0;
        if (inet_pton(AF_INET, hbuf, &addr.sin_addr) != 1) { hio_close_fd(s); return -1; }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 4096) != 0) {
        hio_close_fd(s);
        return -1;
    }
    if (!hio_set_nb(s)) { hio_close_fd(s); return -1; }
    if (!hio_add_slot(lp, s, 1, -1)) { hio_close_fd(s); return -1; }
    return (int64_t)s;
}

/* Adopts an inherited listening socket fd (e.g. from `goose dev` Tier-1 socket handoff). */
uint8_t goose_hio_adopt_listen(int64_t h, int64_t listen_fd) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || listen_fd < 0) return 0;
    if (!hio_set_nb((hio_fd)listen_fd)) return 0;
    return hio_add_slot(lp, (hio_fd)listen_fd, 1, -1) ? 1 : 0;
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

static hio_fd hio_accept_one(hio_fd listen_fd) {
#ifdef __linux__
    hio_fd c = accept4(listen_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (c == HIO_INVALID) return HIO_INVALID;
#else
    hio_fd c = accept(listen_fd, NULL, NULL);
    if (c == HIO_INVALID) return HIO_INVALID;
    if (!hio_set_nb(c)) { hio_close_fd(c); return HIO_INVALID; }
#endif
    hio_set_nodelay(c);
#ifdef SO_NOSIGPIPE
    { int one = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof(one)); }
#endif
    return c;
}

int64_t goose_hio_accept(int64_t h, int64_t listen_fd) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp) return -1;
    hio_fd c = hio_accept_one((hio_fd)listen_fd);
    if (c == HIO_INVALID) return -1;
    if (!hio_add_slot(lp, c, 0, -1)) { hio_close_fd(c); return -1; }
    return (int64_t)c;
}

/* Accepts a non-blocking client socket without yet registering it on the loop;
   caller allocates its ConnSlot and calls `attach_slot(h, cfd, slot_id)` in 1 op. */
int64_t goose_hio_accept_nb(int64_t listen_fd) {
    hio_fd c = hio_accept_one((hio_fd)listen_fd);
    return c == HIO_INVALID ? -1 : (int64_t)c;
}

uint8_t goose_hio_attach_slot(int64_t h, int64_t fd, int64_t slot_id) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || fd < 0) return 0;
    return hio_add_slot(lp, (hio_fd)fd, 0, (int32_t)slot_id) ? 1 : 0;
}

/* Enables/disables write-readiness (`EV_WRITE` = 5) notification for non-blocking TX queues. */
uint8_t goose_hio_set_write(int64_t h, int64_t fd, int64_t slot_id, uint8_t want_write) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp || fd < 0) return 0;
    uint32_t s = slot_id >= 0 ? (uint32_t)slot_id : HIO_SLOT_NONE;
#ifdef __linux__
    if (fd >= lp->fdtab_cap || !lp->fdtab[fd].live) return 0;
    uint32_t g = (uint32_t)(lp->fdtab[fd].gen & HIO_UD_GEN_MASK);
#ifdef HIO_HAS_IOURING
    if (lp->use_uring) {
        if (!want_write) {
            if (lp->fdtab[fd].write_ud != 0) {
                hio_uring_prep_poll_remove(&lp->ring, lp->fdtab[fd].write_ud);
                lp->fdtab[fd].write_ud = 0;
            }
            return 1;
        }
        if (lp->fdtab[fd].write_ud != 0) return 1; /* already armed */
        uint32_t wg = (uint32_t)(++lp->fdtab[fd].wgen & HIO_UD_GEN_MASK);
        lp->fdtab[fd].wgen = (uint16_t)wg;
        uint64_t wud = hio_pack_ud(5u, (uint32_t)fd, s, wg);
        if (!hio_uring_prep_poll(&lp->ring, (int)fd, POLLOUT, 0, wud)) return 0;
        lp->fdtab[fd].write_ud = wud;
        return 1;
    }
#endif
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP | (want_write ? EPOLLOUT : 0);
    ev.data.u64 = hio_pack_ud(2u, (uint32_t)fd, s, g);
    return epoll_ctl(lp->epfd, EPOLL_CTL_MOD, (int)fd, &ev) == 0 ? 1 : 0;
#else
    (void)s;
    for (int i = 0; i < lp->count; i++) {
        if (lp->pfds[i].fd == (hio_fd)fd) {
            lp->pfds[i].events = want_write ? (POLLIN | POLLOUT) : POLLIN;
            return 1;
        }
    }
    return 0;
#endif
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
    int64_t chunk = data.len > (1LL << 30) ? (1LL << 30) : data.len;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    int64_t n = (int64_t)send((hio_fd)fd, (const char *)data.data, (int)chunk, flags);
    if (n >= 0) return n;
    return hio_would_block() ? -1 : -2;
}

uint8_t goose_hio_send_all(int64_t fd, hio_bytes data) {
    int64_t off = 0;
    while (off < data.len) {
        hio_bytes rem = { data.data + off, data.len - off };
        int64_t n = goose_hio_send(fd, rem);
        if (n > 0) { off += n; continue; }
        if (n != -1) return 0;
#ifdef _WIN32
        WSAPOLLFD pfd = { (hio_fd)fd, POLLOUT, 0 };
        if (WSAPoll(&pfd, 1, 5000) <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return 0;
#else
        struct pollfd pfd = { (hio_fd)fd, POLLOUT, 0 };
        int r = poll(&pfd, 1, 5000);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) return 0;
#endif
    }
    return 1;
}

void goose_hio_close(int64_t h, int64_t fd) {
    hio_loop *lp = hio_get_loop(h);
    if (lp) hio_del_slot(lp, (hio_fd)fd);
    hio_close_fd((hio_fd)fd);
}

int64_t goose_hio_wake_fd(int64_t h) {
    hio_loop *lp = hio_get_loop(h);
#ifdef __linux__
    return lp ? (int64_t)lp->wake_fd : -1;
#else
    (void)lp;
    return -1;
#endif
}

void goose_hio_wake(int64_t h) {
    hio_lock();
    hio_loop *lp = hio_get_loop(h);
#ifdef __linux__
    if (lp && lp->wake_fd >= 0) {
        uint64_t one = 1;
        ssize_t _r = write(lp->wake_fd, &one, sizeof(one));
        (void)_r;
    }
#else
    (void)lp;
#endif
    hio_unlock();
}

static inline void hio_push_i64(gs_rref b, int64_t v) {
    memcpy(b.stk->top, &v, sizeof(int64_t));
    b.stk->top += sizeof(int64_t);
    b.hdr->len += 1;
}

static int64_t hio_poll_impl(hio_loop *lp, gs_rref out_fds, gs_rref *out_slots, gs_rref out_kinds, int64_t timeout_ms) {
    int tmo = timeout_ms < -1 ? -1 : (timeout_ms > 2147483647LL ? 2147483647 : (int)timeout_ms);
#ifdef __linux__
#ifdef HIO_HAS_IOURING
    if (lp->use_uring) {
        hio_uring *u = &lp->ring;
        uint32_t cq_head = *u->cq_head;
        uint32_t cq_tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail, memory_order_acquire);
        uint32_t to_sub = hio_uring_pending(u);
        if (cq_head == cq_tail || to_sub > 0) {
            uint32_t min_c = (cq_head == cq_tail && tmo != 0) ? 1u : 0u;
            uint32_t flags = IORING_ENTER_GETEVENTS;
            if (min_c > 0 && tmo > 0) {
                struct __kernel_timespec ts;
                ts.tv_sec = tmo / 1000;
                ts.tv_nsec = (long long)(tmo % 1000) * 1000000LL;
                struct io_uring_getevents_arg arg;
                memset(&arg, 0, sizeof(arg));
                arg.ts = (uint64_t)(uintptr_t)&ts;
                int r = hio_uring_enter_raw(u->ring_fd, to_sub, min_c, flags | IORING_ENTER_EXT_ARG, &arg, sizeof(arg));
                (void)r;
            } else {
                int r = hio_uring_enter_raw(u->ring_fd, to_sub, min_c, flags, NULL, 0);
                (void)r;
            }
            cq_tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail, memory_order_acquire);
        }
        uint32_t mask = *u->cq_mask;
        int64_t count = 0;
        while (cq_head != cq_tail && count < 256) {
            struct io_uring_cqe *cqe = &u->cqes[cq_head & mask];
            uint64_t ud = cqe->user_data;
            int32_t res = cqe->res;
            uint32_t cflags = cqe->flags;
            cq_head++;
            uint32_t tag = (uint32_t)(ud & HIO_UD_TAG_MASK);
            if (tag == 0u) continue;
            int fd = (int)((ud >> HIO_UD_FD_SHIFT) & HIO_UD_FD_MASK);
            uint32_t sraw = (uint32_t)((ud >> HIO_UD_SL_SHIFT) & HIO_UD_SL_MASK);
            int64_t sl = (sraw == HIO_SLOT_NONE) ? -1 : (int64_t)sraw;
            uint32_t gen = (uint32_t)((ud >> HIO_UD_GEN_SHIFT) & HIO_UD_GEN_MASK);
            /* Drop stale CQEs from closed/reused fds (ABA guard). */
            if (fd < 0 || fd >= lp->fdtab_cap || !lp->fdtab[fd].live) {
                continue;
            }
            if (tag == 5u) {
                if (lp->fdtab[fd].write_ud != ud) continue; /* stale/canceled POLLOUT */
                lp->fdtab[fd].write_ud = 0;
                if (res >= 0) {
                    hio_push_i64(out_fds, fd);
                    if (out_slots) hio_push_i64(*out_slots, sl);
                    hio_push_i64(out_kinds, (res & (POLLERR | POLLHUP | POLLNVAL)) ? 3 : 5);
                    count++;
                }
                continue;
            }
            if ((uint32_t)(lp->fdtab[fd].gen & HIO_UD_GEN_MASK) != gen) {
                continue;
            }
            /* Re-arm multishot poll if kernel stopped it while fd is still live. */
            if (!(cflags & IORING_CQE_F_MORE) && res >= 0 && !(res & (POLLERR | POLLNVAL))) {
                uint32_t evm = (tag == 3u) ? POLLIN : (POLLIN | POLLRDHUP);
                hio_uring_prep_poll(u, fd, evm, 1, ud);
            }
            if (res < 0) continue;
            int64_t kind = 2;
            if (tag == 3u) {
                uint64_t val = 0;
                ssize_t _r = read(lp->wake_fd, &val, sizeof(val));
                (void)_r;
                kind = 4;
            } else if (tag == 1u) {
                kind = 1;
            } else if ((res & (POLLERR | POLLHUP | POLLNVAL)) && !(res & POLLIN)) {
                kind = 3;
            }
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, kind);
            count++;
        }
        atomic_store_explicit((_Atomic uint32_t *)u->cq_head, cq_head, memory_order_release);
        return count;
    }
#endif
    if (lp->count == 0 && lp->wake_fd < 0) return 0;
    struct epoll_event evs[256];
    int n = epoll_wait(lp->epfd, evs, 256, tmo);
    if (n <= 0) return 0;
    int64_t count = 0;
    for (int i = 0; i < n && count + 2 <= 256; i++) {
        uint64_t ud = evs[i].data.u64;
        uint32_t tag = (uint32_t)(ud & HIO_UD_TAG_MASK);
        int64_t fd = (int64_t)((ud >> HIO_UD_FD_SHIFT) & HIO_UD_FD_MASK);
        uint32_t sraw = (uint32_t)((ud >> HIO_UD_SL_SHIFT) & HIO_UD_SL_MASK);
        int64_t sl = (sraw == HIO_SLOT_NONE) ? -1 : (int64_t)sraw;
        if (tag == 3u) {
            uint64_t val = 0;
            ssize_t _r = read(lp->wake_fd, &val, sizeof(val));
            (void)_r;
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, 4);
            count++;
            continue;
        }
        if (tag == 1u) {
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, 1);
            count++;
            continue;
        }
        uint32_t ev = evs[i].events;
        /* Emit EV_READ before EV_WRITE/EV_CLOSE so final data + FIN is drained before closing. */
        if ((ev & EPOLLIN) || ((ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) && !(ev & EPOLLOUT))) {
            int64_t kind = ((ev & (EPOLLERR | EPOLLHUP)) && !(ev & EPOLLIN)) ? 3 : 2;
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, kind);
            count++;
        }
        if (ev & EPOLLOUT) {
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, ((ev & (EPOLLERR | EPOLLHUP)) && !(ev & EPOLLIN)) ? 3 : 5);
            count++;
        }
    }
    return count;
#else
    int n = lp->count;
    if (n == 0) return 0;
#ifdef _WIN32
    WSAPOLLFD *pfds = lp->pfds;
    int r = WSAPoll(pfds, (ULONG)n, (INT)tmo);
#else
    struct pollfd *pfds = lp->pfds;
    int r = poll(pfds, (nfds_t)n, tmo);
#endif
    if (r <= 0) return 0;
    int64_t count = 0;
    int seen = 0;
    for (int i = 0; i < n && count + 2 <= 256; i++) {
        short rev = pfds[i].revents;
        if (!rev) continue;
        seen++;
        int64_t fd = (int64_t)pfds[i].fd;
        int64_t sl = (int64_t)lp->slots[i];
        if (lp->is_listen[i]) {
            hio_push_i64(out_fds, fd);
            if (out_slots) hio_push_i64(*out_slots, sl);
            hio_push_i64(out_kinds, 1);
            count++;
        } else {
            if ((rev & POLLIN) || ((rev & (POLLERR | POLLNVAL | POLLHUP)) && !(rev & POLLOUT))) {
                int64_t kind = ((rev & (POLLERR | POLLNVAL | POLLHUP)) && !(rev & POLLIN)) ? 3 : 2;
                hio_push_i64(out_fds, fd);
                if (out_slots) hio_push_i64(*out_slots, sl);
                hio_push_i64(out_kinds, kind);
                count++;
            }
            if (rev & POLLOUT) {
                hio_push_i64(out_fds, fd);
                if (out_slots) hio_push_i64(*out_slots, sl);
                hio_push_i64(out_kinds, ((rev & (POLLERR | POLLNVAL | POLLHUP)) && !(rev & POLLIN)) ? 3 : 5);
                count++;
            }
        }
        if (seen == r) break;
    }
    return count;
#endif
}

int64_t goose_hio_poll(int64_t h, gs_rref out_fds, gs_rref out_kinds, int64_t timeout_ms) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp) return 0;
    return hio_poll_impl(lp, out_fds, NULL, out_kinds, timeout_ms);
}

int64_t goose_hio_poll_slots(int64_t h, gs_rref out_fds, gs_rref out_slots, gs_rref out_kinds, int64_t timeout_ms) {
    hio_loop *lp = hio_get_loop(h);
    if (!lp) return 0;
    return hio_poll_impl(lp, out_fds, &out_slots, out_kinds, timeout_ms);
}

/* Enables Linux kernel TLS 1.3 AES-128-GCM TX/RX offload (`SOL_TLS`) after a TLS handshake. */
uint8_t goose_hio_enable_ktls(int64_t fd, uint8_t is_tx, hio_bytes key, hio_bytes iv, hio_bytes salt, hio_bytes rec_seq) {
#if defined(__linux__) && defined(HIO_HAS_KTLS) && defined(TLS_CIPHER_AES_GCM_128) && defined(SOL_TLS) && defined(TCP_ULP) && defined(TLS_1_3_VERSION)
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

/* Optional runtime OpenSSL 3 TLS 1.3 + ALPN (h2 / http/1.1) + kTLS (`SSL_OP_ENABLE_KTLS`) bridge on Linux.
   Uses `dlopen("libssl.so.3")` so non-TLS builds & Windows require zero extra link libraries. */
#ifdef __linux__
typedef void *(*fn_ssl_meth)(void);
typedef void *(*fn_ssl_ctx_new)(void *);
typedef void  (*fn_ssl_ctx_free)(void *);
typedef uint64_t (*fn_ssl_ctx_set_opts)(void *, uint64_t);
typedef long  (*fn_ssl_ctx_ctrl)(void *, int, long, void *);
typedef int   (*fn_ssl_ctx_use_chain)(void *, const char *);
typedef int   (*fn_ssl_ctx_use_key)(void *, const char *, int);
typedef void  (*fn_ssl_ctx_set_alpn_cb)(void *, int (*)(void *, const unsigned char **, unsigned char *,
                                                        const unsigned char *, unsigned int, void *), void *);
typedef void *(*fn_ssl_new)(void *);
typedef void  (*fn_ssl_free)(void *);
typedef int   (*fn_ssl_set_fd)(void *, int);
typedef int   (*fn_ssl_accept)(void *);
typedef int   (*fn_ssl_read)(void *, void *, int);
typedef int   (*fn_ssl_write)(void *, const void *, int);
typedef int   (*fn_ssl_get_err)(void *, int);
typedef void  (*fn_ssl_get0_alpn)(void *, const unsigned char **, unsigned int *);

static struct {
    int tried, ready;
    fn_ssl_meth TLS_server_method;
    fn_ssl_ctx_new SSL_CTX_new;
    fn_ssl_ctx_free SSL_CTX_free;
    fn_ssl_ctx_set_opts SSL_CTX_set_options;
    fn_ssl_ctx_ctrl SSL_CTX_ctrl;
    fn_ssl_ctx_use_chain SSL_CTX_use_certificate_chain_file;
    fn_ssl_ctx_use_key SSL_CTX_use_PrivateKey_file;
    fn_ssl_ctx_set_alpn_cb SSL_CTX_set_alpn_select_cb;
    fn_ssl_new SSL_new;
    fn_ssl_free SSL_free;
    fn_ssl_set_fd SSL_set_fd;
    fn_ssl_accept SSL_accept;
    fn_ssl_read SSL_read;
    fn_ssl_write SSL_write;
    fn_ssl_get_err SSL_get_error;
    fn_ssl_get0_alpn SSL_get0_alpn_selected;
} hio_ssl;

static int hio_ssl_load(void) {
    hio_lock();
    if (hio_ssl.tried) { int r = hio_ssl.ready; hio_unlock(); return r; }
    hio_ssl.tried = 1;
    void *h = dlopen("libssl.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libssl.so", RTLD_LAZY | RTLD_LOCAL);
    if (!h) { hio_unlock(); return 0; }
#define LOAD_SYM(n) hio_ssl.n = dlsym(h, #n); if (!hio_ssl.n) { dlclose(h); hio_unlock(); return 0; }
    LOAD_SYM(TLS_server_method);
    LOAD_SYM(SSL_CTX_new);
    LOAD_SYM(SSL_CTX_free);
    LOAD_SYM(SSL_CTX_set_options);
    LOAD_SYM(SSL_CTX_ctrl);
    LOAD_SYM(SSL_CTX_use_certificate_chain_file);
    LOAD_SYM(SSL_CTX_use_PrivateKey_file);
    LOAD_SYM(SSL_CTX_set_alpn_select_cb);
    LOAD_SYM(SSL_new);
    LOAD_SYM(SSL_free);
    LOAD_SYM(SSL_set_fd);
    LOAD_SYM(SSL_accept);
    LOAD_SYM(SSL_read);
    LOAD_SYM(SSL_write);
    LOAD_SYM(SSL_get_error);
    LOAD_SYM(SSL_get0_alpn_selected);
#undef LOAD_SYM
    hio_ssl.ready = 1;
    hio_unlock();
    return 1;
}

static int hio_alpn_select(void *ssl, const unsigned char **out, unsigned char *outlen,
                           const unsigned char *in, unsigned int inlen, void *arg) {
    (void)ssl; (void)arg;
    /* Prefer "h2", fall back to "http/1.1". */
    const unsigned char *h1 = NULL;
    for (unsigned int i = 0; i < inlen; ) {
        unsigned char len = in[i++];
        if (i + len > inlen) break;
        if (len == 2 && in[i] == 'h' && in[i + 1] == '2') { *out = in + i; *outlen = 2; return 0; }
        if (len == 8 && memcmp(in + i, "http/1.1", 8) == 0) h1 = in + i;
        i += len;
    }
    if (h1) { *out = h1; *outlen = 8; return 0; }
    return 3; /* SSL_TLSEXT_ERR_NOACK */
}
#endif

int64_t goose_hio_tls_ctx_new(hio_bytes cert_path, hio_bytes key_path) {
#ifdef __linux__
    if (!hio_ssl_load() || cert_path.len <= 0 || cert_path.len >= 512 || key_path.len <= 0 || key_path.len >= 512) return 0;
    char cbuf[512], kbuf[512];
    memcpy(cbuf, cert_path.data, (size_t)cert_path.len); cbuf[cert_path.len] = 0;
    memcpy(kbuf, key_path.data, (size_t)key_path.len); kbuf[key_path.len] = 0;
    void *ctx = hio_ssl.SSL_CTX_new(hio_ssl.TLS_server_method());
    if (!ctx) return 0;
    /* SSL_OP_ENABLE_KTLS = 0x00000008ULL; SSL_CTRL_MODE = 33, PARTIAL_WRITE(1) | ACCEPT_MOVING_WRITE_BUFFER(2) = 3L */
    hio_ssl.SSL_CTX_set_options(ctx, 0x00000008ULL);
    hio_ssl.SSL_CTX_ctrl(ctx, 33, 3L, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (hio_ssl.SSL_CTX_use_certificate_chain_file(ctx, cbuf) != 1 ||
        hio_ssl.SSL_CTX_use_PrivateKey_file(ctx, kbuf, 1) != 1) {
        hio_ssl.SSL_CTX_free(ctx);
        return 0;
    }
    hio_ssl.SSL_CTX_set_alpn_select_cb(ctx, hio_alpn_select, NULL);
    return (int64_t)(uintptr_t)ctx;
#else
    (void)cert_path; (void)key_path;
    return 0;
#endif
}

void goose_hio_tls_ctx_free(int64_t ctx) {
#ifdef __linux__
    if (ctx && hio_ssl.ready) hio_ssl.SSL_CTX_free((void *)(uintptr_t)ctx);
#else
    (void)ctx;
#endif
}

int64_t goose_hio_tls_new(int64_t ctx, int64_t fd) {
#ifdef __linux__
    if (!ctx || !hio_ssl.ready) return 0;
    void *ssl = hio_ssl.SSL_new((void *)(uintptr_t)ctx);
    if (!ssl) return 0;
    if (hio_ssl.SSL_set_fd(ssl, (int)fd) != 1) {
        hio_ssl.SSL_free(ssl);
        return 0;
    }
    return (int64_t)(uintptr_t)ssl;
#else
    (void)ctx; (void)fd;
    return 0;
#endif
}

/* Returns 1 = handshake done, 0 = want read, 2 = want write (arm EV_WRITE), -1 = fatal error. */
int64_t goose_hio_tls_accept_step(int64_t ssl) {
#ifdef __linux__
    if (!ssl || !hio_ssl.ready) return -1;
    int rc = hio_ssl.SSL_accept((void *)(uintptr_t)ssl);
    if (rc == 1) return 1;
    int err = hio_ssl.SSL_get_error((void *)(uintptr_t)ssl, rc);
    if (err == 2) return 0; /* SSL_ERROR_WANT_READ */
    if (err == 3) return 2; /* SSL_ERROR_WANT_WRITE */
    return -1;
#else
    (void)ssl;
    return -1;
#endif
}

/* Returns 1 if ALPN negotiated "h2", 0 otherwise. */
int64_t goose_hio_tls_alpn_is_h2(int64_t ssl) {
#ifdef __linux__
    if (!ssl || !hio_ssl.ready) return 0;
    const unsigned char *p = NULL;
    unsigned int len = 0;
    hio_ssl.SSL_get0_alpn_selected((void *)(uintptr_t)ssl, &p, &len);
    return (p && len == 2 && p[0] == 'h' && p[1] == '2') ? 1 : 0;
#else
    (void)ssl;
    return 0;
#endif
}

int64_t goose_hio_tls_recv(int64_t ssl, gs_rref out, int64_t max_bytes) {
#ifdef __linux__
    if (!ssl || !hio_ssl.ready || max_bytes <= 0) return -2;
    if (max_bytes > 65536) max_bytes = 65536;
    /* Drain available TLS records while keeping >= 16 KiB (max TLS 1.3 record, RFC 8446 §5.1)
       free before starting another SSL_read, so plaintext is never split into SSL_pending(). */
    int64_t total = 0;
    while (total == 0 || max_bytes - total >= 16384) {
        uint8_t *dst = (uint8_t *)out.stk->top;
        int n = hio_ssl.SSL_read((void *)(uintptr_t)ssl, dst, (int)(max_bytes - total));
        if (n > 0) {
            out.stk->top += n;
            out.hdr->len += n;
            total += n;
            continue;
        }
        if (total > 0) return total;
        int err = hio_ssl.SSL_get_error((void *)(uintptr_t)ssl, n);
        if (err == 2 || err == 3) return -1;
        return (err == 6 || n == 0) ? 0 : -2; /* SSL_ERROR_ZERO_RETURN */
    }
    return total;
#else
    (void)ssl; (void)out; (void)max_bytes;
    return -2;
#endif
}

int64_t goose_hio_tls_send(int64_t ssl, hio_bytes data) {
#ifdef __linux__
    if (!ssl || !hio_ssl.ready) return -2;
    if (data.len <= 0) return 0;
    int chunk = data.len > 65536 ? 65536 : (int)data.len;
    int n = hio_ssl.SSL_write((void *)(uintptr_t)ssl, data.data, chunk);
    if (n > 0) return n;
    int err = hio_ssl.SSL_get_error((void *)(uintptr_t)ssl, n);
    if (err == 2 || err == 3) return -1;
    return -2;
#else
    (void)ssl; (void)data;
    return -2;
#endif
}

void goose_hio_tls_free(int64_t ssl) {
#ifdef __linux__
    if (ssl && hio_ssl.ready) hio_ssl.SSL_free((void *)(uintptr_t)ssl);
#else
    (void)ssl;
#endif
}

int64_t goose_hio_backend(int64_t h) {
    /* 5 = Linux io_uring+kTLS, 4 = Linux io_uring, 1 = Linux epoll+kTLS,
       2 = Linux epoll, 3 = Windows WSAPoll, 0 = POSIX poll */
    hio_loop *lp = hio_get_loop(h);
#ifdef __linux__
    if (lp && lp->use_uring) {
#ifdef HIO_HAS_KTLS
        return 5;
#else
        return 4;
#endif
    }
#ifdef HIO_HAS_KTLS
    return 1;
#else
    return 2;
#endif
#elif defined(_WIN32)
    (void)lp;
    return 3;
#else
    (void)lp;
    return 0;
#endif
}
