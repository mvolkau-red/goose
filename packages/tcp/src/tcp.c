/* Native half of the opt-in TCP package. */
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#elif !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE 1
#endif

#include "goose.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } tcp_bytes;
#pragma pack(pop)

#define TCP_STRIPES 64u

#include <stddef.h>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef __has_include
#if __has_include(<afunix.h>)
#include <afunix.h>
#define TCP_HAS_AFUNIX 1
#endif
#elif defined(_MSC_VER)
#include <afunix.h>
#define TCP_HAS_AFUNIX 1
#endif
#ifndef TCP_HAS_AFUNIX
#ifndef AF_UNIX
#define AF_UNIX 1
#endif
struct sockaddr_un {
    ADDRESS_FAMILY sun_family;
    char sun_path[108];
};
#endif

typedef SRWLOCK tcp_lock_t;
static SRWLOCK tcp_init_mu = SRWLOCK_INIT;
#define tcp_stripe_lock(st) AcquireSRWLockExclusive(&(st)->lock)
#define tcp_stripe_unlock(st) ReleaseSRWLockExclusive(&(st)->lock)
static volatile LONG tcp_rr_counter = 0;
static inline uint32_t tcp_next_stripe(void) {
    return (uint32_t)InterlockedIncrement(&tcp_rr_counter) & (TCP_STRIPES - 1u);
}
static inline void tcp_stripes_ensure_init(void) {}
#ifndef WSA_FLAG_NO_HANDLE_INHERIT
#define WSA_FLAG_NO_HANDLE_INHERIT 0x80
#endif
typedef SOCKET tcp_fd;
typedef int tcp_socklen;
#define TCP_INVALID_FD INVALID_SOCKET
#define TCP_EINTR WSAEINTR
#define TCP_WOULD_BLOCK WSAEWOULDBLOCK
#define TCP_CONNECTING WSAEWOULDBLOCK
#else
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <time.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif

typedef pthread_mutex_t tcp_lock_t;
#define tcp_stripe_lock(st) pthread_mutex_lock(&(st)->lock)
#define tcp_stripe_unlock(st) pthread_mutex_unlock(&(st)->lock)
static uint32_t tcp_rr_counter = 0;
static inline uint32_t tcp_next_stripe(void) {
    return __atomic_fetch_add(&tcp_rr_counter, 1u, __ATOMIC_RELAXED) & (TCP_STRIPES - 1u);
}
static pthread_once_t tcp_stripes_once = PTHREAD_ONCE_INIT;
static void tcp_stripes_init_fn(void);
static inline void tcp_stripes_ensure_init(void) {
    pthread_once(&tcp_stripes_once, tcp_stripes_init_fn);
}
typedef int tcp_fd;
typedef socklen_t tcp_socklen;
#define TCP_INVALID_FD (-1)
#define TCP_EINTR EINTR
#define TCP_WOULD_BLOCK EWOULDBLOCK
#define TCP_CONNECTING EINPROGRESS
#endif

static int tcp_close_fd(tcp_fd f) {
#ifdef _WIN32
    return closesocket(f);
#else
    return close(f);
#endif
}

static int tcp_err(void) {
#ifdef _WIN32
    return WSAGetLastError();
#else
    return errno;
#endif
}

/* Use atomic non-inheritance where the socket API offers it. On platforms
   with separate calls, set the flag before publishing the socket. */
static tcp_fd tcp_noinherit(tcp_fd f) {
    if (f == TCP_INVALID_FD) return f;
#ifdef _WIN32
    if (SetHandleInformation((HANDLE)f, HANDLE_FLAG_INHERIT, 0)) return f;
#else
    int result;
    do {
        result = fcntl(f, F_SETFD, FD_CLOEXEC);
    } while (result == -1 && errno == EINTR);
    if (result == 0) return f;
#endif
    tcp_close_fd(f);
    return TCP_INVALID_FD;
}

static int tcp_nonblocking(tcp_fd f) {
#ifdef _WIN32
    u_long on = 1;
    return ioctlsocket(f, FIONBIO, &on) == 0;
#else
    int flags = fcntl(f, F_GETFL);
    return flags >= 0 && fcntl(f, F_SETFL, flags | O_NONBLOCK) == 0;
#endif
}

static tcp_fd tcp_prepare(tcp_fd f) {
    if (f == TCP_INVALID_FD || tcp_nonblocking(f)) return f;
    tcp_close_fd(f);
    return TCP_INVALID_FD;
}

static tcp_fd tcp_socket(const struct addrinfo *addr) {
#ifdef _WIN32
    tcp_fd f = WSASocketW(addr->ai_family, addr->ai_socktype, addr->ai_protocol,
                             NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    /* Older Winsock versions reject WSA_FLAG_NO_HANDLE_INHERIT. */
    if (f != TCP_INVALID_FD || tcp_err() != WSAEINVAL) return tcp_prepare(f);
#elif defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    tcp_fd f = socket(addr->ai_family, addr->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK,
                      addr->ai_protocol);
    if (f != TCP_INVALID_FD || errno != EINVAL) return f;
#endif
    return tcp_prepare(tcp_noinherit(socket(addr->ai_family, addr->ai_socktype, addr->ai_protocol)));
}

static tcp_fd tcp_accept_fd(tcp_fd f, int *error) {
    tcp_fd c;
#if defined(__linux__) && defined(SYS_accept4)
    /* glibc declares accept4 only with _GNU_SOURCE. */
    c = (tcp_fd)syscall(SYS_accept4, f, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    if (c != TCP_INVALID_FD) return c;
    *error = errno;
    if (*error != ENOSYS) return c;
#endif
    c = accept(f, NULL, NULL);
    if (c == TCP_INVALID_FD) {
        *error = tcp_err();
        return c;
    }
    *error = 0;
    return tcp_prepare(tcp_noinherit(c));
}

/* A handle holds a 31-bit generation and a one-based slot index. Pins keep
   the OS descriptor alive across syscalls without holding the table lock
   during blocking I/O. Slot pointers stay under the lock: the table can move. */
typedef struct {
    tcp_fd fd;
    size_t pins;
    uint32_t generation, next_free;
    uint8_t closing;
    uint8_t is_unix;
} tcp_slot;

/* 64-way striped socket table (`CP-145`): 64-byte aligned per stripe to eliminate false sharing. */
#if defined(_MSC_VER)
__declspec(align(64))
#endif
typedef struct {
    tcp_lock_t lock;
    tcp_slot *slots;
    size_t capacity;
    uint32_t count, free_head;
}
#if defined(__GNUC__) || defined(__clang__)
__attribute__((aligned(64)))
#endif
tcp_stripe;

static tcp_stripe tcp_stripes[TCP_STRIPES];

#ifndef _WIN32
static void tcp_stripes_init_fn(void) {
    for (uint32_t i = 0; i < TCP_STRIPES; i++) {
        pthread_mutex_init(&tcp_stripes[i].lock, NULL);
    }
}
#endif

static inline uint32_t tcp_handle_stripe(int64_t handle) {
    uint32_t idx = (uint32_t)handle;
    return (idx - 1u) & (TCP_STRIPES - 1u);
}

static inline uint32_t tcp_handle_local_idx(int64_t handle) {
    uint32_t idx = (uint32_t)handle;
    return ((idx - 1u) >> 6) + 1u;
}

static int tcp_grow(tcp_stripe *st) {
    size_t limit = SIZE_MAX / sizeof *st->slots;
    size_t max_lidx = (size_t)(UINT32_MAX >> 6);
    if (limit > max_lidx) limit = max_lidx;
    if (st->capacity == limit) return 0;
    size_t capacity = st->capacity ? st->capacity * 2 : 16;
    if (capacity > limit) capacity = limit;
    tcp_slot *slots = realloc(st->slots, capacity * sizeof *slots);
    if (!slots) return 0;
    st->slots = slots;
    st->capacity = capacity;
    return 1;
}

/* Takes ownership of f, including where a slot cannot be allocated. */
static int64_t tcp_register_ex(tcp_fd f, uint8_t is_unix) {
    if (f == TCP_INVALID_FD) return -1;
    tcp_stripes_ensure_init();
    uint32_t sidx = tcp_next_stripe();
    tcp_stripe *st = &tcp_stripes[sidx];
    tcp_stripe_lock(st);
    uint32_t lidx = st->free_head;
    if (lidx) {
        st->free_head = st->slots[lidx - 1].next_free;
    } else {
        if (st->count == st->capacity && !tcp_grow(st)) {
            tcp_stripe_unlock(st);
            tcp_close_fd(f);
            return -1;
        }
        lidx = ++st->count;
        st->slots[lidx - 1].generation = 0;
    }
    tcp_slot *slot = &st->slots[lidx - 1];
    slot->fd = f;
    slot->pins = 0;
    slot->closing = 0;
    slot->is_unix = is_unix;
    uint32_t gidx = (((lidx - 1u) << 6) | sidx) + 1u;
    int64_t handle = ((int64_t)++slot->generation << 32) | gidx;
    tcp_stripe_unlock(st);
    return handle;
}

static int64_t tcp_register(tcp_fd f) { return tcp_register_ex(f, 0); }

/* The caller holds st->lock. */
static tcp_slot *tcp_lookup(tcp_stripe *st, int64_t handle) {
    uint32_t gidx = (uint32_t)handle;
    if (handle <= 0 || gidx == 0) return NULL;
    uint32_t lidx = tcp_handle_local_idx(handle);
    if (lidx == 0 || lidx > st->count) return NULL;
    tcp_slot *slot = &st->slots[lidx - 1];
    if (slot->closing || slot->fd == TCP_INVALID_FD ||
        slot->generation != ((uint64_t)handle >> 32)) return NULL;
    return slot;
}

static tcp_fd tcp_acquire_ex(int64_t handle, uint8_t *is_unix_out) {
    if (handle <= 0 || (uint32_t)handle == 0) return TCP_INVALID_FD;
    tcp_stripes_ensure_init();
    tcp_stripe *st = &tcp_stripes[tcp_handle_stripe(handle)];
    tcp_stripe_lock(st);
    tcp_slot *slot = tcp_lookup(st, handle);
    tcp_fd f = TCP_INVALID_FD;
    if (slot) {
        ++slot->pins;
        f = slot->fd;
        if (is_unix_out) *is_unix_out = slot->is_unix;
    }
    tcp_stripe_unlock(st);
    return f;
}

static tcp_fd tcp_acquire(int64_t handle) { return tcp_acquire_ex(handle, NULL); }

/* The caller holds st->lock and the slot has no pins. */
static tcp_fd tcp_retire(tcp_stripe *st, tcp_slot *slot, uint32_t lidx) {
    tcp_fd f = slot->fd;
    slot->fd = TCP_INVALID_FD;
    /* Retire the slot instead of reissuing a handle after wraparound. */
    if (slot->generation < INT32_MAX) {
        slot->next_free = st->free_head;
        st->free_head = lidx;
    }
    return f;
}

/* A successful acquire keeps this slot occupied until the matching release.
   Report whether the operation finished before another thread closed it. */
static int tcp_release(int64_t handle) {
    uint32_t lidx = tcp_handle_local_idx(handle);
    tcp_stripe *st = &tcp_stripes[tcp_handle_stripe(handle)];
    tcp_stripe_lock(st);
    tcp_slot *slot = &st->slots[lidx - 1];
    int closing = slot->closing;
    tcp_fd f = --slot->pins == 0 && closing ? tcp_retire(st, slot, lidx) : TCP_INVALID_FD;
    tcp_stripe_unlock(st);
    if (f != TCP_INVALID_FD) tcp_close_fd(f);
    return !closing;
}

static int tcp_is_open(int64_t handle) {
    if (handle <= 0 || (uint32_t)handle == 0) return 0;
    tcp_stripes_ensure_init();
    tcp_stripe *st = &tcp_stripes[tcp_handle_stripe(handle)];
    tcp_stripe_lock(st);
    int open = tcp_lookup(st, handle) != NULL;
    tcp_stripe_unlock(st);
    return open;
}

static int tcp_startup(void) {
#ifdef _WIN32
    /* Keep Winsock initialized for the lifetime of sockets handed to C. */
    static int state;
    AcquireSRWLockExclusive(&tcp_init_mu);
    if (state == 0) {
        WSADATA d;
        state = WSAStartup(MAKEWORD(2, 2), &d) == 0 ? 1 : -1;
    }
    int ok = state > 0;
    ReleaseSRWLockExclusive(&tcp_init_mu);
    return ok;
#else
    return 1;
#endif
}

static int tcp_retry(int error) {
#ifndef _WIN32
    if (error == EAGAIN) return 1;
#endif
    return error == TCP_EINTR || error == TCP_WOULD_BLOCK;
}

static uint64_t tcp_now_ms(void) {
#ifdef _WIN32
    return GetTickCount64();
#else
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return UINT64_MAX;
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
#endif
}

static uint64_t tcp_deadline(int64_t timeout_ms) {
    uint64_t now = tcp_now_ms();
    if (timeout_ms < 0 || (uint64_t)timeout_ms > UINT64_MAX - now) return UINT64_MAX;
    return now + (uint64_t)timeout_ms;
}

/* The descriptor tcp::watch registered for this thread (a worker's mail_fd()), or -1.
   An idle read wait (recv, accept) also watches it and gives way when it is readable. */
#ifndef _WIN32
static __thread int tcp_wake = -1;
#endif
int64_t goose_tcp_watch(int64_t fd) {
#ifdef _WIN32
    return fd < 0 ? 1 : 0;   /* no wake descriptor on Windows yet, see docs/design/addressed_queues.md */
#else
    tcp_wake = fd < 0 || fd > INT_MAX ? -1 : (int)fd;
    return 1;
#endif
}

/* 1 ready, 0 timeout, -1 error, -2 the watched descriptor is readable (reads only). */
static int tcp_poll(tcp_fd f, int writing, int timeout_ms) {
#ifdef _WIN32
    fd_set ready, errors;
    FD_ZERO(&ready);
    FD_SET(f, &ready);
    FD_ZERO(&errors);
    FD_SET(f, &errors);
    struct timeval timeout = { timeout_ms / 1000, (timeout_ms % 1000) * 1000 };
    /* A failed nonblocking connect is reported in the exception set. */
    return select(0, writing ? NULL : &ready, writing ? &ready : NULL,
                  writing ? &errors : NULL, &timeout);
#else
    struct pollfd p[2] = { { f, writing ? POLLOUT : POLLIN, 0 }, { tcp_wake, POLLIN, 0 } };
    int watching = !writing && tcp_wake >= 0;
    int r = poll(p, watching ? 2 : 1, timeout_ms);
    return r > 0 && watching && (p[1].revents & POLLIN) ? -2 : r;
#endif
}

/* A registered socket checks for cancellation between short readiness waits.
   A connecting socket has no handle yet and only uses its deadline. */
static int tcp_wait(int64_t handle, tcp_fd f, int writing, uint64_t deadline) {
    for (;;) {
        if (handle && !tcp_is_open(handle)) return -1;
        uint64_t now = tcp_now_ms();
        if (now >= deadline) return 0;
        uint64_t left = deadline - now;
        int cap = handle ? 50 : INT_MAX;
        int ready = tcp_poll(f, writing, left < (uint64_t)cap ? (int)left : cap);
        if (ready > 0) return 1;
        if (ready == -2) return -2;
        if (ready < 0 && tcp_err() != TCP_EINTR) return -1;
    }
}

/* A host for getaddrinfo, NUL-terminated in buf (TCP_HOST_MAX bytes):
   its length, or -1 where it is refused. Narrow on every platform --
   hostnames and numeric literals are ASCII. Refused empty, over the cap
   or holding a NUL, as gs_os_native refuses paths. */
#define TCP_HOST_MAX 256
static int tcp_host(tcp_bytes s, char *buf) {
    if (s.len <= 0 || s.len >= TCP_HOST_MAX || memchr(s.data, 0, (size_t)s.len))
        return -1;
    int n = (int)s.len;
    memcpy(buf, s.data, (size_t)n);
    buf[n] = 0;
    return n;
}

/* The connection deadline starts after the synchronous DNS lookup. */
int64_t goose_tcp_connect(tcp_bytes host, int64_t port, int64_t timeout_ms) {
    if (timeout_ms < -1 || !tcp_startup()) return -1;
    char h[TCP_HOST_MAX];
    if (port < 1 || port > 65535 || tcp_host(host, h) < 0) return -1;
    char ps[16];
    snprintf(ps, sizeof ps, "%d", (int)port);
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (getaddrinfo(h, ps, &hints, &list) != 0) return -1;
    uint64_t deadline = tcp_deadline(timeout_ms);
    tcp_fd connected = TCP_INVALID_FD;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        tcp_fd f = tcp_socket(a);
        if (f == TCP_INVALID_FD) continue;
        {
            int one = 1;
            setsockopt(f, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
#ifdef SO_NOSIGPIPE
            setsockopt(f, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
        }
        int ok = connect(f, a->ai_addr, (tcp_socklen)a->ai_addrlen) == 0;
        if (!ok) {
            int error = tcp_err();
            if (error == TCP_CONNECTING) {
                int ready = timeout_ms == 0 ? tcp_poll(f, 1, 0) : tcp_wait(0, f, 1, deadline);
                if (ready > 0) {
                    tcp_socklen size = sizeof error;
                    ok = getsockopt(f, SOL_SOCKET, SO_ERROR, (char *)&error, &size) == 0 && error == 0;
                }
            }
        }
        if (ok) {
            connected = f;
            break;
        }
        tcp_close_fd(f);
        if (timeout_ms > 0 && tcp_now_ms() >= deadline) break;
    }
    freeaddrinfo(list);
    return tcp_register(connected);
}

static tcp_fd tcp_bind(const char *node, const char *service, int family) {
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(node, service, &hints, &list) != 0) return TCP_INVALID_FD;
    tcp_fd listener = TCP_INVALID_FD;
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        tcp_fd f = tcp_socket(a);
        if (f == TCP_INVALID_FD) continue;
        if (a->ai_family == AF_INET6) {
            int off = 0;
            if (setsockopt(f, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&off, sizeof off) != 0 &&
                !node) {
                tcp_close_fd(f);
                continue;
            }
        }
#ifndef _WIN32
        /* Fixed-port restarts. Not on Windows, where SO_REUSEADDR lets
           another socket hijack the port. */
        int one = 1;
        setsockopt(f, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
        if (bind(f, a->ai_addr, (tcp_socklen)a->ai_addrlen) == 0 &&
            listen(f, SOMAXCONN) == 0) {
            listener = f;
            break;
        }
        tcp_close_fd(f);
    }
    freeaddrinfo(list);
    return listener;
}

/* listen(host, port): binds and listens. An empty host is the wildcard
   address -- IPv6 dual-stack where the OS allows it, else IPv4. Port
   0..65535; 0 picks an ephemeral port (tcp_local_port reports it). */
int64_t goose_tcp_listen(tcp_bytes host, int64_t port) {
    if (!tcp_startup() || port < 0 || port > 65535) return -1;
    char h[TCP_HOST_MAX];
    const char *node = NULL;
    if (host.len != 0) {
        if (tcp_host(host, h) < 0) return -1;
        node = h;
    }
    char ps[16];
    snprintf(ps, sizeof ps, "%d", (int)port);
    tcp_fd f = TCP_INVALID_FD;
    if (!node) f = tcp_bind(NULL, ps, AF_INET6);
    if (f == TCP_INVALID_FD) f = tcp_bind(node, ps, node ? AF_UNSPEC : AF_INET);
    return tcp_register(f);
}

/* accept(s): one pending connection on a listening socket. */
int64_t goose_tcp_accept(int64_t s, int64_t timeout_ms) {
    if (timeout_ms < -1) return -1;
    uint8_t is_unix = 0;
    tcp_fd f = tcp_acquire_ex(s, &is_unix);
    if (f == TCP_INVALID_FD) return -1;
    uint64_t deadline = tcp_deadline(timeout_ms);
    tcp_fd c;
    int error;
    do {
        c = tcp_accept_fd(f, &error);
    } while (c == TCP_INVALID_FD && tcp_retry(error) && tcp_wait(s, f, 0, deadline) > 0);
    if (!tcp_release(s)) {
        if (c != TCP_INVALID_FD) tcp_close_fd(c);
        return -1;
    }
    if (c == TCP_INVALID_FD) return -1;
    {
        int one = 1;
        if (!is_unix) setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
#ifdef SO_NOSIGPIPE
        /* The accepted socket does not inherit the listener's. */
        setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
    }
    return tcp_register_ex(c, is_unix);
}

/* send(s, data): all the bytes or false. On false some may already be
   sent -- there is no rollback. An empty slice is true, without a call. */
uint8_t goose_tcp_send(int64_t s, tcp_bytes data, int64_t timeout_ms) {
    if (timeout_ms < -1) return 0;
    tcp_fd f = tcp_acquire(s);
    if (f == TCP_INVALID_FD) return 0;
    uint64_t deadline = tcp_deadline(timeout_ms);
    const char *d = (const char *)data.data;
    int64_t left = data.len;
    int flags = 0;
#ifdef MSG_NOSIGNAL
    flags = MSG_NOSIGNAL;
#endif
    while (left > 0) {
        /* int lengths on Windows, and write's chunk limit elsewhere. */
        int n = left > (1 << 30) ? (1 << 30) : (int)left;
        int64_t w = send(f, d, n, flags);
        if (w < 0 && tcp_retry(tcp_err()) && tcp_wait(s, f, 1, deadline) > 0) continue;
        if (w <= 0) break;
        d += w;
        left -= w;
        if (left > 0 && (tcp_now_ms() >= deadline || !tcp_is_open(s))) break;
    }
    return tcp_release(s) && left == 0;
}

/* recv appends one read's bytes, 0 at EOF, -1 for error or cancellation,
   -2 for timeout, -3 when the descriptor of tcp::watch is readable. Only a
   positive result appends bytes. */
int64_t goose_tcp_recv(int64_t s, gs_rref out, int64_t timeout_ms) {
    if (timeout_ms < -1) return -1;
    tcp_fd f = tcp_acquire(s);
    if (f == TCP_INVALID_FD) return -1;
    uint64_t deadline = tcp_deadline(timeout_ms);
    uint8_t buf[65536];
    int64_t n;
    for (;;) {
        n = recv(f, (char *)buf, (int)sizeof buf, 0);
        if (n >= 0 || !tcp_retry(tcp_err())) break;
        int ready = tcp_wait(s, f, 0, deadline);
        if (ready > 0) continue;
        n = ready == 0 ? -2 : ready == -2 ? -3 : -1;   /* -3: a message woke the worker */
        break;
    }
    if (!tcp_release(s)) return -1;
    if (n > 0) gs_bld_append(out, buf, n);
    return n;
}

/* 5% unblock: explicitly toggle TCP_NODELAY on AF_INET/AF_INET6 sockets (skips AF_UNIX cleanly). */
uint8_t goose_tcp_set_nodelay(int64_t s, uint8_t enabled) {
    uint8_t is_unix = 0;
    tcp_fd f = tcp_acquire_ex(s, &is_unix);
    if (f == TCP_INVALID_FD) return 0;
    int v = enabled ? 1 : 0;
    int ok = !is_unix && setsockopt(f, IPPROTO_TCP, TCP_NODELAY, (const char *)&v, sizeof v) == 0;
    return (uint8_t)(tcp_release(s) && ok);
}

/* Invalidate the handle now. The last pinned operation closes the descriptor. */
uint8_t goose_tcp_close(int64_t s) {
    if (s <= 0 || (uint32_t)s == 0) return 0;
    tcp_stripes_ensure_init();
    tcp_stripe *st = &tcp_stripes[tcp_handle_stripe(s)];
    tcp_stripe_lock(st);
    tcp_slot *slot = tcp_lookup(st, s);
    if (!slot) {
        tcp_stripe_unlock(st);
        return 0;
    }
    slot->closing = 1;
    tcp_fd f = slot->pins == 0 ? tcp_retire(st, slot, tcp_handle_local_idx(s)) : TCP_INVALID_FD;
    tcp_stripe_unlock(st);
    if (f != TCP_INVALID_FD) tcp_close_fd(f);
    return 1;
}

/* Transfer an idle socket into the caller's native ownership. */
uint64_t goose_tcp_take_native(int64_t s) {
    if (s <= 0 || (uint32_t)s == 0) return UINT64_MAX;
    tcp_stripes_ensure_init();
    tcp_stripe *st = &tcp_stripes[tcp_handle_stripe(s)];
    tcp_stripe_lock(st);
    tcp_slot *slot = tcp_lookup(st, s);
    tcp_fd f = slot && slot->pins == 0 ? tcp_retire(st, slot, tcp_handle_local_idx(s)) : TCP_INVALID_FD;
    tcp_stripe_unlock(st);
    return f == TCP_INVALID_FD ? UINT64_MAX : (uint64_t)f;
}

/* local_port(s): the port the socket is bound to, or -1. */
int64_t goose_tcp_local_port(int64_t s) {
    tcp_fd f = tcp_acquire(s);
    if (f == TCP_INVALID_FD) return -1;
    struct sockaddr_storage addr;
    tcp_socklen alen = (tcp_socklen)sizeof addr;
    int result = getsockname(f, (struct sockaddr *)&addr, &alen);
    if (!tcp_release(s) || result != 0) return -1;
    if (addr.ss_family == AF_INET)
        return ntohs(((struct sockaddr_in *)&addr)->sin_port);
    if (addr.ss_family == AF_INET6)
        return ntohs(((struct sockaddr_in6 *)&addr)->sin6_port);
    return -1;
}

/* resolve(host, out_ips): resolves host via getaddrinfo and appends newline-separated
   IPv4/IPv6 text addresses to out_ips. Returns 1 if at least one IP was resolved, else 0. */
uint8_t goose_tcp_resolve(tcp_bytes host, gs_rref out_ips) {
    if (!tcp_startup()) return 0;
    char h[TCP_HOST_MAX];
    if (tcp_host(host, h) < 0) return 0;
    struct addrinfo hints, *list = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    if (getaddrinfo(h, NULL, &hints, &list) != 0) return 0;
    int count = 0;
    char seen[32][INET6_ADDRSTRLEN];
    for (struct addrinfo *a = list; a; a = a->ai_next) {
        char buf[INET6_ADDRSTRLEN];
        const void *src = NULL;
        if (!a->ai_addr) continue;
        if (a->ai_family == AF_INET && a->ai_addrlen >= (tcp_socklen)sizeof(struct sockaddr_in))
            src = &((const struct sockaddr_in *)a->ai_addr)->sin_addr;
        else if (a->ai_family == AF_INET6 && a->ai_addrlen >= (tcp_socklen)sizeof(struct sockaddr_in6))
            src = &((const struct sockaddr_in6 *)a->ai_addr)->sin6_addr;
        else
            continue;
#ifdef _WIN32
        if (inet_ntop(a->ai_family, (void *)src, buf, sizeof buf)) {
#else
        if (inet_ntop(a->ai_family, src, buf, (socklen_t)sizeof buf)) {
#endif
            int dup = 0;
            int nchk = count < 32 ? count : 32;
            for (int k = 0; k < nchk; k++) {
                if (strcmp(seen[k], buf) == 0) { dup = 1; break; }
            }
            if (dup) continue;
            size_t len = strlen(buf);
            gs_bld_append(out_ips, buf, (int64_t)len);
            gs_bld_append(out_ips, "\n", 1);
            if (count < 32) memcpy(seen[count], buf, len + 1);
            count++;
        }
    }
    freeaddrinfo(list);
    return count > 0 ? 1 : 0;
}

/* Stage 47B: Local AF_UNIX Domain Sockets (Windows 10/11 `<afunix.h>` + POSIX `<sys/un.h>`). */
static tcp_fd tcp_unix_socket(void) {
#ifdef _WIN32
    tcp_fd f = WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (f != TCP_INVALID_FD || tcp_err() != WSAEINVAL) return tcp_prepare(f);
#elif defined(SOCK_CLOEXEC) && defined(SOCK_NONBLOCK)
    tcp_fd f = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (f != TCP_INVALID_FD || errno != EINVAL) return f;
#endif
    return tcp_prepare(tcp_noinherit(socket(AF_UNIX, SOCK_STREAM, 0)));
}

static int tcp_fill_sockaddr_un(tcp_bytes path, struct sockaddr_un *su, tcp_socklen *out_len) {
    memset(su, 0, sizeof(*su));
    size_t cap = sizeof(su->sun_path);
    if (path.len <= 0 || (size_t)path.len >= cap || !path.data || memchr(path.data, 0, (size_t)path.len))
        return 0;
    su->sun_family = AF_UNIX;
    memcpy(su->sun_path, path.data, (size_t)path.len);
    su->sun_path[path.len] = '\0';
    *out_len = (tcp_socklen)(offsetof(struct sockaddr_un, sun_path) + (size_t)path.len + 1u);
    return 1;
}

/* Removes an existing stale AF_UNIX socket file ONLY; refuses to delete regular files or dirs! */
static int tcp_unlink_if_socket(const char *path) {
#ifdef _WIN32
    int wlen = MultiByteToWideChar(CP_UTF8, 0, path, -1, NULL, 0);
    if (wlen <= 0 || wlen > 512) return 0;
    WCHAR wpath[512];
    if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, wlen) <= 0) return 0;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(wpath, &fd);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD e = GetLastError();
        return (e == ERROR_FILE_NOT_FOUND || e == ERROR_PATH_NOT_FOUND) ? 1 : 0;
    }
    FindClose(h);
    /* IO_REPARSE_TAG_AF_UNIX == 0x80000023UL */
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && fd.dwReserved0 == 0x80000023UL) {
        return DeleteFileW(wpath) ? 1 : 0;
    }
    return 0;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return errno == ENOENT ? 1 : 0;
    if (!S_ISSOCK(st.st_mode)) return 0;
    return unlink(path) == 0 ? 1 : 0;
#endif
}

int64_t goose_tcp_listen_unix(tcp_bytes path) {
    if (!tcp_startup()) return -1;
    struct sockaddr_un su;
    tcp_socklen slen = 0;
    if (!tcp_fill_sockaddr_un(path, &su, &slen)) return -1;
    if (!tcp_unlink_if_socket(su.sun_path)) return -1;
    tcp_fd f = tcp_unix_socket();
    if (f == TCP_INVALID_FD) return -1;
    if (bind(f, (const struct sockaddr *)&su, slen) != 0) {
        tcp_close_fd(f);
        return -1;
    }
    if (listen(f, SOMAXCONN) != 0) {
        tcp_close_fd(f);
        (void)tcp_unlink_if_socket(su.sun_path);
        return -1;
    }
    int64_t h = tcp_register_ex(f, 1);
    if (h < 0) (void)tcp_unlink_if_socket(su.sun_path);
    return h;
}

int64_t goose_tcp_connect_unix(tcp_bytes path, int64_t timeout_ms) {
    if (timeout_ms < -1 || !tcp_startup()) return -1;
    struct sockaddr_un su;
    tcp_socklen slen = 0;
    if (!tcp_fill_sockaddr_un(path, &su, &slen)) return -1;
    tcp_fd f = tcp_unix_socket();
    if (f == TCP_INVALID_FD) return -1;
#ifdef SO_NOSIGPIPE
    int one = 1;
    setsockopt(f, SOL_SOCKET, SO_NOSIGPIPE, (const char *)&one, sizeof one);
#endif
    uint64_t deadline = tcp_deadline(timeout_ms);
    int ok = connect(f, (const struct sockaddr *)&su, slen) == 0;
    if (!ok) {
        int error = tcp_err();
#ifndef _WIN32
        int pending = (error == TCP_CONNECTING || error == TCP_EINTR);
#else
        int pending = (error == TCP_CONNECTING);
#endif
        if (pending) {
            int ready = timeout_ms == 0 ? tcp_poll(f, 1, 0) : tcp_wait(0, f, 1, deadline);
            if (ready > 0) {
                tcp_socklen size = sizeof error;
                ok = getsockopt(f, SOL_SOCKET, SO_ERROR, (char *)&error, &size) == 0 && error == 0;
            }
        }
    }
    if (!ok) {
        tcp_close_fd(f);
        return -1;
    }
    return tcp_register_ex(f, 1);
}
