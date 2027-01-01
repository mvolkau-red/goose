/* General completion-based proactor I/O engine (`stdlib/io_ring.goose`):
   - Linux: true completion `io_uring` (`IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN`,
     `IORING_REGISTER_FILES` direct file table, multishot `IORING_OP_ACCEPT` with
     `IORING_FILE_INDEX_ALLOC`, `IORING_REGISTER_PBUF_RING` provided buffer ring, linked
     `IOSQE_IO_LINK` `SEND->RECV` & `SEND->CLOSE` chains, `IORING_OP_READ`, `IORING_OP_TIMEOUT`,
     `eventfd` wakeup), with automatic `epoll` fallback on older kernels or `GOOSE_IOR_FALLBACK=1`.
   - Windows: multi-worker IOCP (`CreateIoCompletionPort` + `AcceptEx` round-robin handoff +
     `WSARecv` / `WSASend` + batched `GetQueuedCompletionStatusEx` + `PostQueuedCompletionStatus`).
   - macOS / BSD / POSIX: `poll` + non-blocking self-pipe proactor fallback. */
#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <malloc.h>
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
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <stdatomic.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#ifdef __has_include
#if __has_include(<linux/filter.h>)
#include <linux/filter.h>
#define IOR_HAS_CBPF 1
#endif
#if __has_include(<linux/tls.h>)
#include <linux/tls.h>
#define IOR_HAS_KTLS 1
#endif
#if __has_include(<linux/io_uring.h>)
#include <linux/io_uring.h>
#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && defined(__NR_io_uring_register) && \
    defined(IORING_FILE_INDEX_ALLOC) && defined(IOSQE_FIXED_FILE) && defined(IOSQE_IO_LINK) && \
    defined(IORING_ACCEPT_MULTISHOT) && defined(IORING_CQE_F_BUFFER)
#define IOR_HAS_URING_PROACTOR 1
#endif
#endif
#endif
#endif
#endif

#include "goose.h"
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if (defined(__x86_64__) || defined(_M_X64)) && !defined(__TINYC__)
#include <immintrin.h>
#if defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#define IOR_HAS_X86_INTRIN 1
#define IOR_TARGET_SSE42       __attribute__((target("sse4.2")))
#define IOR_TARGET_CRC_PCLMUL  __attribute__((target("sse4.2,pclmul")))
#define IOR_TARGET_AVX2        __attribute__((target("avx2")))
#define IOR_TARGET_AVX2_CRC    __attribute__((target("avx2,sse4.2,pclmul")))
#elif defined(_MSC_VER)
#include <intrin.h>
#define IOR_HAS_X86_INTRIN 1
#define IOR_TARGET_SSE42
#define IOR_TARGET_CRC_PCLMUL
#define IOR_TARGET_AVX2
#define IOR_TARGET_AVX2_CRC
#endif
#endif

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } ior_bytes;
typedef struct { uint8_t *data; int64_t len; } ior_bytes_mut;
#pragma pack(pop)

/* Event kinds delivered to Goose `io_ring::wait`. */
#define IOR_EV_ACCEPT    1
#define IOR_EV_RECV      2
#define IOR_EV_SEND_DONE 3
#define IOR_EV_CLOSE     4
#define IOR_EV_WAKE      5
#define IOR_EV_FILE_READ  6
#define IOR_EV_TIMEOUT    7
#define IOR_EV_FILE_WRITE 8
#define IOR_EV_FILE_FSYNC 9
#define IOR_EV_TLS_CTRL   10

static void *ior_aligned_alloc(size_t align, size_t size) {
    if (size == 0) size = align;
#ifdef _WIN32
    return _aligned_malloc(size, align);
#else
    void *p = NULL;
    if (posix_memalign(&p, align, size) != 0) return NULL;
    return p;
#endif
}

static void ior_aligned_free(void *p) {
    if (!p) return;
#ifdef _WIN32
    _aligned_free(p);
#else
    free(p);
#endif
}

/* Stage 53B (`53B-NT3`): 2 MiB THP fslab allocator, >=256 KiB 64B-aligned NT staging
   (with mandatory sfence BEFORE ior_u_commit / WriteFile), and adaptive fused 3-way
   `copy_nt_crc32c` (<256 KiB temporal-3w / >=256 KiB NT-3w, strictly <=3 WC streams!). */
#define IOR_NT_THRESHOLD   262144u
#define IOR_CAP_NT         (1u << 0)
#define IOR_CAP_AVX2       (1u << 1)
#define IOR_CAP_SSE42      (1u << 2)
#define IOR_CAP_PCLMUL     (1u << 3)
#define IOR_CAP_READY      (1u << 31)

static volatile uint32_t ior_nt_caps_cache = 0;

/* Deduplicate CPUID / GOOSE_NO_HW against Goose runtime's single-source-of-truth
   `gs_hw_caps_rt()` (ELF weak symbol, Mach-O dlsym, Win32 GetProcAddress). */
#if defined(__APPLE__)
#include <dlfcn.h>
#elif (defined(__GNUC__) || defined(__clang__)) && !defined(_WIN32)
__attribute__((weak)) extern uint64_t gs_hw_caps_rt(void);
#endif

static int ior_try_runtime_caps(uint64_t *out) {
#if defined(_WIN32)
    typedef uint64_t (*caps_fn_t)(void);
    HMODULE hm = GetModuleHandleA(NULL);
    if (hm) {
        union { FARPROC fp; caps_fn_t fn; } u;
        u.fp = GetProcAddress(hm, "gs_hw_caps_rt");
        if (u.fn) { *out = u.fn(); return 1; }
    }
    return 0;
#elif defined(__APPLE__)
    typedef uint64_t (*caps_fn_t)(void);
    union { void *vp; caps_fn_t fn; } u;
    u.vp = dlsym(RTLD_DEFAULT, "gs_hw_caps_rt");
    if (u.fn) { *out = u.fn(); return 1; }
    return 0;
#elif defined(__GNUC__) || defined(__clang__)
    if (gs_hw_caps_rt) { *out = gs_hw_caps_rt(); return 1; }
    return 0;
#else
    (void)out;
    return 0;
#endif
}

static int ior_nohw_has(const char *env, const char *tok) {
    if (!env || !*env) return 0;
    size_t tl = strlen(tok);
    const char *p = env;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t' || *p == ';' || *p == '|') p++;
        const char *s = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t' && *p != ';' && *p != '|') p++;
        size_t len = (size_t)(p - s);
        if ((len == 3 && memcmp(s, "all", 3) == 0) || (len == tl && memcmp(s, tok, tl) == 0))
            return 1;
    }
    return 0;
}

static uint32_t ior_nt_caps(void) {
    uint32_t v;
#if defined(__GNUC__) || defined(__clang__)
    v = __atomic_load_n(&ior_nt_caps_cache, __ATOMIC_ACQUIRE);
#else
    v = ior_nt_caps_cache;
#endif
    if (v & IOR_CAP_READY) return v;
    uint32_t c = 0;
    uint64_t rt_caps = 0;
    if (ior_try_runtime_caps(&rt_caps)) {
        if (rt_caps & (1ull << 12)) c |= IOR_CAP_NT;
        if (rt_caps & (1ull << 5))  c |= IOR_CAP_AVX2;
        if (rt_caps & (1ull << 1))  c |= IOR_CAP_SSE42;
        if (rt_caps & (1ull << 2))  c |= IOR_CAP_PCLMUL;
    } else {
        const char *nohw = getenv("GOOSE_NO_HW");
#if defined(IOR_HAS_X86_INTRIN)
#if defined(__GNUC__) || defined(__clang__)
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
            if (edx & (1u << 26)) c |= IOR_CAP_NT;
            if (ecx & (1u << 20)) c |= IOR_CAP_SSE42;
            if (ecx & (1u << 1))  c |= IOR_CAP_PCLMUL;
            if ((ecx & (1u << 27)) && (ecx & (1u << 28))) {
                uint32_t xlo = 0, xhi = 0;
                __asm__ __volatile__("xgetbv" : "=a"(xlo), "=d"(xhi) : "c"(0));
                if ((xlo & 0x6u) == 0x6u) {
                    unsigned int a7 = 0, b7 = 0, c7 = 0, d7 = 0;
                    if (__get_cpuid_count(7, 0, &a7, &b7, &c7, &d7) && (b7 & (1u << 5)))
                        c |= IOR_CAP_AVX2;
                }
            }
        }
#elif defined(_MSC_VER)
        int r0[4] = {0}, r1[4] = {0}, r7[4] = {0};
        __cpuid(r0, 0);
        if (r0[0] >= 1) {
            __cpuid(r1, 1);
            if (r1[3] & (1 << 26)) c |= IOR_CAP_NT;
            if (r1[2] & (1 << 20)) c |= IOR_CAP_SSE42;
            if (r1[2] & (1 << 1))  c |= IOR_CAP_PCLMUL;
            if (r0[0] >= 7 && (r1[2] & (1 << 27)) && (r1[2] & (1 << 28)) && ((_xgetbv(0) & 0x6ULL) == 0x6ULL)) {
                __cpuidex(r7, 7, 0);
                if (r7[1] & (1 << 5)) c |= IOR_CAP_AVX2;
            }
        }
#endif
#elif defined(__aarch64__) && !defined(__TINYC__) && !defined(_MSC_VER)
        c |= IOR_CAP_NT;
#endif
        if (ior_nohw_has(nohw, "nt"))     c &= ~(IOR_CAP_NT);
        if (ior_nohw_has(nohw, "avx2") || ior_nohw_has(nohw, "ssse3")) c &= ~(IOR_CAP_AVX2);
        if (ior_nohw_has(nohw, "sse42"))  c &= ~(IOR_CAP_SSE42);
        if (ior_nohw_has(nohw, "pclmul")) c &= ~(IOR_CAP_PCLMUL);
        if (ior_nohw_has(nohw, "crc32") || ior_nohw_has(nohw, "crc")) c &= ~(IOR_CAP_SSE42 | IOR_CAP_PCLMUL);
    }
    c |= IOR_CAP_READY;
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&ior_nt_caps_cache, c, __ATOMIC_RELEASE);
#else
    ior_nt_caps_cache = c;
#endif
    return c;
}

uint32_t goose_ior_nt_caps(void) {
    return ior_nt_caps() & ~IOR_CAP_READY;
}

#if defined(__linux__) && defined(MADV_HUGEPAGE)
static int ior_no_thp(void) {
    static int cached = -1;
#if defined(__GNUC__) || defined(__clang__)
    int v = __atomic_load_n(&cached, __ATOMIC_ACQUIRE);
#else
    int v = cached;
#endif
    if (v < 0) {
        const char *e = getenv("GOOSE_NO_THP");
        v = (e && e[0] && !(e[0] == '0' && e[1] == 0)) ? 1 : 0;
#if defined(__GNUC__) || defined(__clang__)
        __atomic_store_n(&cached, v, __ATOMIC_RELEASE);
#else
        cached = v;
#endif
    }
    return v;
}
#endif

/* Allocates 2 MiB-aligned THP-backed fslab when >= 2 MiB (`1024 -> 2` pinned pages in `IORING_REGISTER_BUFFERS`),
   with `MADV_DONTFORK` (closes Linux fork()+O_DIRECT DMA CoW corruption) and `GOOSE_NO_THP` gate. */
static uint8_t *ior_alloc_fslab(size_t fslab_bytes) {
    size_t align = (fslab_bytes >= (2u << 20)) ? (2u << 20) : 4096u;
    uint8_t *p = (uint8_t *)ior_aligned_alloc(align, fslab_bytes);
#ifdef __linux__
    if (p && fslab_bytes > 0) {
#ifdef MADV_DONTFORK
        (void)madvise(p, fslab_bytes, MADV_DONTFORK);
#endif
#ifdef MADV_HUGEPAGE
        if (fslab_bytes >= (2u << 20) && !ior_no_thp()) (void)madvise(p, fslab_bytes, MADV_HUGEPAGE);
#endif
    }
#endif
    return p;
}

#if defined(IOR_HAS_X86_INTRIN)
static IOR_TARGET_AVX2 void ior_stage_nt_avx2(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t mis = (size_t)((-(uintptr_t)dst) & 63u);
    if (mis > n) mis = n;
    if (mis) { memcpy(dst, src, mis); dst += mis; src += mis; n -= mis; }
    while (n >= 128) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(src + 0));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(src + 32));
        __m256i v2 = _mm256_loadu_si256((const __m256i *)(src + 64));
        __m256i v3 = _mm256_loadu_si256((const __m256i *)(src + 96));
        _mm256_stream_si256((__m256i *)(dst + 0), v0);
        _mm256_stream_si256((__m256i *)(dst + 32), v1);
        _mm256_stream_si256((__m256i *)(dst + 64), v2);
        _mm256_stream_si256((__m256i *)(dst + 96), v3);
        dst += 128; src += 128; n -= 128;
    }
    while (n >= 64) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(src + 0));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(src + 32));
        _mm256_stream_si256((__m256i *)(dst + 0), v0);
        _mm256_stream_si256((__m256i *)(dst + 32), v1);
        dst += 64; src += 64; n -= 64;
    }
    if (n > 0) memcpy(dst, src, n);
    _mm_sfence();
}

static void ior_stage_nt_sse2(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t mis = (size_t)((-(uintptr_t)dst) & 63u);
    if (mis > n) mis = n;
    if (mis) { memcpy(dst, src, mis); dst += mis; src += mis; n -= mis; }
    while (n >= 64) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(src + 0));
        __m128i v1 = _mm_loadu_si128((const __m128i *)(src + 16));
        __m128i v2 = _mm_loadu_si128((const __m128i *)(src + 32));
        __m128i v3 = _mm_loadu_si128((const __m128i *)(src + 48));
        _mm_stream_si128((__m128i *)(dst + 0), v0);
        _mm_stream_si128((__m128i *)(dst + 16), v1);
        _mm_stream_si128((__m128i *)(dst + 32), v2);
        _mm_stream_si128((__m128i *)(dst + 48), v3);
        dst += 64; src += 64; n -= 64;
    }
    if (n > 0) memcpy(dst, src, n);
    _mm_sfence();
}
#elif defined(__aarch64__) && !defined(__TINYC__) && !defined(_MSC_VER)
static void ior_stage_nt_arm64(uint8_t *dst, const uint8_t *src, size_t n) {
    size_t mis = (size_t)((-(uintptr_t)dst) & 63u);
    if (mis > n) mis = n;
    if (mis) { memcpy(dst, src, mis); dst += mis; src += mis; n -= mis; }
    while (n >= 64) {
        uint64_t w0, w1, w2, w3, w4, w5, w6, w7;
        memcpy(&w0, src + 0, 8);  memcpy(&w1, src + 8, 8);
        memcpy(&w2, src + 16, 8); memcpy(&w3, src + 24, 8);
        memcpy(&w4, src + 32, 8); memcpy(&w5, src + 40, 8);
        memcpy(&w6, src + 48, 8); memcpy(&w7, src + 56, 8);
        __asm__ __volatile__(
            "stnp %0, %1, [%8]\n\t"
            "stnp %2, %3, [%8, #16]\n\t"
            "stnp %4, %5, [%8, #32]\n\t"
            "stnp %6, %7, [%8, #48]\n\t"
            :: "r"(w0), "r"(w1), "r"(w2), "r"(w3), "r"(w4), "r"(w5), "r"(w6), "r"(w7), "r"(dst)
            : "memory");
        dst += 64; src += 64; n -= 64;
    }
    if (n > 0) memcpy(dst, src, n);
    __asm__ __volatile__("dmb ishst" ::: "memory");
}
#endif

/* Write-only DMA staging helper: `< 256 KiB` WAL stays temporal for DDIO; `>= 256 KiB` Cold/OOB-blob
   uses 64B-aligned NT stores + mandatory sfence BEFORE `ior_u_commit` / `WriteFile` / `pwrite`! */
static void ior_stage_write_buf(uint8_t *dst, const uint8_t *src, size_t n) {
    if (n == 0) return;
    uintptr_t du = (uintptr_t)dst, su = (uintptr_t)src;
    if (n < IOR_NT_THRESHOLD || (du >= su && du - su < n) || (su > du && su - du < n)) {
        memmove(dst, src, n);
        return;
    }
    uint32_t caps = ior_nt_caps();
    if (!(caps & IOR_CAP_NT)) {
        memcpy(dst, src, n);
        return;
    }
#if defined(IOR_HAS_X86_INTRIN)
    if (caps & IOR_CAP_AVX2) { ior_stage_nt_avx2(dst, src, n); return; }
    ior_stage_nt_sse2(dst, src, n);
#elif defined(__aarch64__) && !defined(__TINYC__) && !defined(_MSC_VER)
    ior_stage_nt_arm64(dst, src, n);
#else
    memcpy(dst, src, n);
#endif
}

/* Portable race-free Castagnoli CRC32C (0x82F63B78) nibble table for non-SSE4.2 / TinyCC / GOOSE_NO_HW=crc32. */
static uint32_t ior_crc32c_sw(uint32_t crc, const uint8_t *src, size_t n) {
    static const uint32_t tbl[16] = {
        0x00000000u, 0x105EC76Fu, 0x20BD8EDEu, 0x30E349B1u,
        0x417B1DBCu, 0x5125DAD3u, 0x61C69362u, 0x7198540Du,
        0x82F63B78u, 0x92A8FC17u, 0xA24BB5A6u, 0xB21572C9u,
        0xC38D26C4u, 0xD3D3E1ABu, 0xE330A81Au, 0xF36E6F75u,
    };
    for (size_t i = 0; i < n; i++) {
        crc ^= src[i];
        crc = tbl[crc & 0xFu] ^ (crc >> 4);
        crc = tbl[crc & 0xFu] ^ (crc >> 4);
    }
    return crc;
}

#if defined(IOR_HAS_X86_INTRIN)
static IOR_TARGET_SSE42 uint64_t ior_copy_crc32c_1way(uint64_t c, uint8_t *dst, const uint8_t *src, size_t n) {
    while (n >= 8) {
        uint64_t w;
        memcpy(&w, src, 8);
        c = _mm_crc32_u64(c, w);
        memcpy(dst, &w, 8);
        src += 8; dst += 8; n -= 8;
    }
    while (n > 0) {
        uint8_t b = *src++;
        c = _mm_crc32_u8((uint32_t)c, b);
        *dst++ = b;
        n--;
    }
    return c;
}

static IOR_TARGET_CRC_PCLMUL uint64_t ior_crc32c_combine3(
    uint64_t c0, uint64_t c1, uint64_t c2, uint64_t k_long, uint64_t k_short) {
    uint64_t m0 = (uint64_t)_mm_cvtsi128_si64(
        _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)c0), _mm_cvtsi64_si128((long long)k_long), 0x00));
    uint64_t m1 = (uint64_t)_mm_cvtsi128_si64(
        _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)c1), _mm_cvtsi64_si128((long long)k_short), 0x00));
    return _mm_crc32_u64(0, m0) ^ _mm_crc32_u64(0, m1) ^ c2;
}

static IOR_TARGET_CRC_PCLMUL uint64_t ior_copy_crc32c_temp_3way_blk(
    uint64_t c0, uint8_t *dst, const uint8_t *src, size_t blk, uint64_t k_long, uint64_t k_short) {
    uint64_t c1 = 0, c2 = 0;
    const uint8_t *p1 = src + blk, *p2 = src + 2 * blk;
    uint8_t *d1 = dst + blk, *d2 = dst + 2 * blk;
    for (size_t i = 0; i < blk; i += 8) {
        uint64_t w0, w1, w2;
        memcpy(&w0, src + i, 8); memcpy(&w1, p1 + i, 8); memcpy(&w2, p2 + i, 8);
        c0 = _mm_crc32_u64(c0, w0);
        c1 = _mm_crc32_u64(c1, w1);
        c2 = _mm_crc32_u64(c2, w2);
        memcpy(dst + i, &w0, 8); memcpy(d1 + i, &w1, 8); memcpy(d2 + i, &w2, 8);
    }
    return ior_crc32c_combine3(c0, c1, c2, k_long, k_short);
}

static IOR_TARGET_CRC_PCLMUL uint32_t ior_copy_crc32c_temp_3way(uint32_t crc, uint8_t *dst, const uint8_t *src, size_t n) {
    uint64_t c = crc;
    while (n >= 3072) {
        c = ior_copy_crc32c_temp_3way_blk(c, dst, src, 1024, 0x1a0f717c4ULL, 0x170076faULL);
        dst += 3072; src += 3072; n -= 3072;
    }
    while (n >= 768) {
        c = ior_copy_crc32c_temp_3way_blk(c, dst, src, 256, 0xdd7e3b0cULL, 0xb9e02b86ULL);
        dst += 768; src += 768; n -= 768;
    }
    return (uint32_t)ior_copy_crc32c_1way(c, dst, src, n);
}

/* Fused 1-pass 3-way crc32q + 64B-aligned SSE2 movntdq (strictly 3 WC streams <= Zen 2 limit!). */
static IOR_TARGET_CRC_PCLMUL uint64_t ior_copy_nt_crc32c_sse2_blk(
    uint64_t c0, uint8_t *dst, const uint8_t *src, size_t blk, uint64_t k_long, uint64_t k_short) {
    uint64_t c1 = 0, c2 = 0;
    const uint8_t *p1 = src + blk, *p2 = src + 2 * blk;
    uint8_t *d1 = dst + blk, *d2 = dst + 2 * blk;
    for (size_t i = 0; i < blk; i += 16) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(src + i));
        __m128i v1 = _mm_loadu_si128((const __m128i *)(p1 + i));
        __m128i v2 = _mm_loadu_si128((const __m128i *)(p2 + i));
        for (size_t k = 0; k < 16; k += 8) {
            uint64_t w0, w1, w2;
            memcpy(&w0, src + i + k, 8); memcpy(&w1, p1 + i + k, 8); memcpy(&w2, p2 + i + k, 8);
            c0 = _mm_crc32_u64(c0, w0); c1 = _mm_crc32_u64(c1, w1); c2 = _mm_crc32_u64(c2, w2);
        }
        _mm_stream_si128((__m128i *)(dst + i), v0);
        _mm_stream_si128((__m128i *)(d1 + i), v1);
        _mm_stream_si128((__m128i *)(d2 + i), v2);
    }
    return ior_crc32c_combine3(c0, c1, c2, k_long, k_short);
}

static IOR_TARGET_CRC_PCLMUL uint32_t ior_copy_nt_crc32c_sse2(uint32_t crc, uint8_t *dst, const uint8_t *src, size_t n) {
    uint64_t c = crc;
    size_t mis = (size_t)((-(uintptr_t)dst) & 63u);
    if (mis && mis <= n) {
        c = ior_copy_crc32c_1way(c, dst, src, mis);
        dst += mis; src += mis; n -= mis;
    }
    while (n >= 3072) {
        c = ior_copy_nt_crc32c_sse2_blk(c, dst, src, 1024, 0x1a0f717c4ULL, 0x170076faULL);
        dst += 3072; src += 3072; n -= 3072;
    }
    while (n >= 768) {
        c = ior_copy_nt_crc32c_sse2_blk(c, dst, src, 256, 0xdd7e3b0cULL, 0xb9e02b86ULL);
        dst += 768; src += 768; n -= 768;
    }
    c = ior_copy_crc32c_1way(c, dst, src, n);
    _mm_sfence();
    return (uint32_t)c;
}

/* Fused 1-pass 3-way crc32q + 64B-aligned AVX2 vmovntdq (strictly 3 WC streams <= Zen 2 limit!). */
static IOR_TARGET_AVX2_CRC uint64_t ior_copy_nt_crc32c_avx2_blk(
    uint64_t c0, uint8_t *dst, const uint8_t *src, size_t blk, uint64_t k_long, uint64_t k_short) {
    uint64_t c1 = 0, c2 = 0;
    const uint8_t *p1 = src + blk, *p2 = src + 2 * blk;
    uint8_t *d1 = dst + blk, *d2 = dst + 2 * blk;
    for (size_t i = 0; i < blk; i += 32) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(src + i));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(p1 + i));
        __m256i v2 = _mm256_loadu_si256((const __m256i *)(p2 + i));
        for (size_t k = 0; k < 32; k += 8) {
            uint64_t w0, w1, w2;
            memcpy(&w0, src + i + k, 8); memcpy(&w1, p1 + i + k, 8); memcpy(&w2, p2 + i + k, 8);
            c0 = _mm_crc32_u64(c0, w0); c1 = _mm_crc32_u64(c1, w1); c2 = _mm_crc32_u64(c2, w2);
        }
        _mm256_stream_si256((__m256i *)(dst + i), v0);
        _mm256_stream_si256((__m256i *)(d1 + i), v1);
        _mm256_stream_si256((__m256i *)(d2 + i), v2);
    }
    return ior_crc32c_combine3(c0, c1, c2, k_long, k_short);
}

static IOR_TARGET_AVX2_CRC uint32_t ior_copy_nt_crc32c_avx2(uint32_t crc, uint8_t *dst, const uint8_t *src, size_t n) {
    uint64_t c = crc;
    size_t mis = (size_t)((-(uintptr_t)dst) & 63u);
    if (mis && mis <= n) {
        c = ior_copy_crc32c_1way(c, dst, src, mis);
        dst += mis; src += mis; n -= mis;
    }
    while (n >= 3072) {
        c = ior_copy_nt_crc32c_avx2_blk(c, dst, src, 1024, 0x1a0f717c4ULL, 0x170076faULL);
        dst += 3072; src += 3072; n -= 3072;
    }
    while (n >= 768) {
        c = ior_copy_nt_crc32c_avx2_blk(c, dst, src, 256, 0xdd7e3b0cULL, 0xb9e02b86ULL);
        dst += 768; src += 768; n -= 768;
    }
    c = ior_copy_crc32c_1way(c, dst, src, n);
    _mm_sfence();
    return (uint32_t)c;
}
#endif

/* Adaptive fused 1-pass copy + Castagnoli CRC32C (`< 256 KiB` temp-3w / `>= 256 KiB` NT-3w, `<= 3` WC streams). */
uint32_t goose_ior_copy_nt_crc32c(uint32_t init_crc, ior_bytes_mut dst, ior_bytes src) {
    if (!dst.data || !src.data || dst.len <= 0 || src.len <= 0) return init_crc;
    size_t n = (size_t)(dst.len < src.len ? dst.len : src.len);
    uintptr_t du = (uintptr_t)dst.data, su = (uintptr_t)src.data;
    int overlap = (du >= su && du - su < n) || (su > du && su - du < n);
    uint32_t c = ~init_crc;
#if defined(IOR_HAS_X86_INTRIN)
    uint32_t caps = ior_nt_caps();
    if (!overlap && (caps & (IOR_CAP_SSE42 | IOR_CAP_PCLMUL)) == (IOR_CAP_SSE42 | IOR_CAP_PCLMUL)) {
        if (n >= IOR_NT_THRESHOLD && (caps & IOR_CAP_NT)) {
            if (caps & IOR_CAP_AVX2) return ~ior_copy_nt_crc32c_avx2(c, dst.data, src.data, n);
            return ~ior_copy_nt_crc32c_sse2(c, dst.data, src.data, n);
        }
        if (n >= 768) {
            return ~ior_copy_crc32c_temp_3way(c, dst.data, src.data, n);
        }
        return ~(uint32_t)ior_copy_crc32c_1way((uint64_t)c, dst.data, src.data, n);
    }
    if (!overlap && (caps & IOR_CAP_SSE42)) {
        return ~(uint32_t)ior_copy_crc32c_1way((uint64_t)c, dst.data, src.data, n);
    }
#endif
    c = ior_crc32c_sw(c, src.data, n);
    if (overlap) memmove(dst.data, src.data, n);
    else ior_stage_write_buf(dst.data, src.data, n);
    return ~c;
}

/* Backend IDs reported by `goose_ior_backend`. */
#define IOR_BE_URING   1
#define IOR_BE_IOCP    2
#define IOR_BE_EPOLL   3
#define IOR_BE_POLL    4

/* Post-send continuation state. */
#define IOR_AFTER_NONE  0
#define IOR_AFTER_RECV  1
#define IOR_AFTER_CLOSE 2

#define IOR_SLOT_FREE    0
#define IOR_SLOT_ACTIVE  1
#define IOR_SLOT_CLOSING 2

#define IOR_MAX_RINGS      256
#define IOR_MAX_LISTENERS  8
#define IOR_MAX_TIMERS     64
#define IOR_MAX_FILEOPS    256
#define IOR_MAX_SLOTS      65536
/* 2-tier lazy TX pool: 512 x 4352 B small (fits 4 KiB Echo + HTTP/1.1 hdrs with 0 spill!)
   + lazy 128 x 16 KiB large -> eliminates /catalog & 4 KiB Echo mallocs while saving RSS! */
#define IOR_TX_S_SLOTS     512
#define IOR_TX_S_BLK       4352
#define IOR_TX_L_SLOTS     128
#define IOR_TX_L_BLK       16384
#define IOR_FSLAB_BID_BASE  1000000
#define IOR_TX_MAX_BYTES    (64 * 1024 * 1024)
#define IOR_DEFAULT_TX_CAP  (256 * 1024)
#define IOR_EVQ_MAX_CAP     (1024 * 1024)

typedef struct { int64_t k, s, g, a, l; } ior_ev_item;

static void ior_evq_push(ior_ev_item **q, int32_t *cnt, int32_t *cap,
                         int64_t k, int64_t s, int64_t g, int64_t a, int64_t l) {
    if (*cnt >= *cap) {
        if (*cap >= IOR_EVQ_MAX_CAP) return;
        int32_t ncap = *cap ? (*cap * 2) : 64;
        if (ncap > IOR_EVQ_MAX_CAP) ncap = IOR_EVQ_MAX_CAP;
        ior_ev_item *nq = (ior_ev_item *)realloc(*q, (size_t)ncap * sizeof(ior_ev_item));
        if (!nq) return;
        *q = nq;
        *cap = ncap;
    }
    ior_ev_item *it = &(*q)[(*cnt)++];
    it->k = k; it->s = s; it->g = g; it->a = a; it->l = l;
}

static inline void ior_push_i64(gs_rref b, int64_t v) {
    memcpy(b.stk->top, &v, sizeof(int64_t));
    b.stk->top += sizeof(int64_t);
    b.hdr->len += 1;
}

static uint64_t ior_now_ms(void) {
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
#endif
}

static int ior_buf_append(uint8_t **buf, int32_t *cap, int32_t *len, const uint8_t *src, int64_t n, int32_t max_bytes) {
    if (n <= 0) return 1;
    if (max_bytes <= 0) return 0;
    if (max_bytes > IOR_TX_MAX_BYTES) max_bytes = IOR_TX_MAX_BYTES;
    if (n > max_bytes || *len > max_bytes - (int32_t)n) return 0;
    int32_t need = *len + (int32_t)n;
    if (need > *cap) {
        int32_t ncap = *cap ? *cap : 512;
        if (ncap > max_bytes) ncap = max_bytes;
        while (ncap < need && ncap < max_bytes) ncap = ncap <= max_bytes / 2 ? ncap * 2 : max_bytes;
        if (ncap < need) return 0;
        uint8_t *nb = (uint8_t *)realloc(*buf, (size_t)ncap);
        if (!nb) return 0;
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, (size_t)n);
    *len = need;
    return 1;
}

#define IOR_TX_SP_QCAP 8

typedef struct {
    uint64_t handle;
    void   (*rel)(uint64_t);
    uint8_t *ptr;
    int32_t  len;
    uint8_t  after;
} ior_sp_entry;

static void ior_sp_q_clear(ior_sp_entry *q, uint8_t *qh, uint8_t *qn, int32_t *qbytes) {
    if (q) {
        while (*qn > 0) {
            ior_sp_entry e = q[*qh];
            *qh = (uint8_t)((*qh + 1u) % IOR_TX_SP_QCAP);
            (*qn)--;
            if (e.handle && e.rel) e.rel(e.handle);
        }
    }
    *qh = 0;
    *qn = 0;
    *qbytes = 0;
}

typedef struct {
    uint8_t *tx_slab;
    int32_t *tx_free;
    int32_t  tx_free_top;
    uint8_t *tx_l_slab;
    int32_t *tx_l_free;
    int32_t  tx_l_free_top;
} ior_tx_pool;

static void ior_tx_pool_free(ior_tx_pool *p) {
    ior_aligned_free(p->tx_slab);   p->tx_slab = NULL;
    free(p->tx_free);               p->tx_free = NULL;   p->tx_free_top = 0;
    ior_aligned_free(p->tx_l_slab); p->tx_l_slab = NULL;
    free(p->tx_l_free);             p->tx_l_free = NULL; p->tx_l_free_top = 0;
}

static int ior_tx_sp_release(uint64_t *sp_handle, void (**sp_rel)(uint64_t),
                             int32_t *pool_id, uint8_t **buf,
                             int32_t *cap, int32_t *len, int32_t *off) {
    if (!*sp_handle) return 0;
    void (*rel)(uint64_t) = *sp_rel;
    uint64_t sph = *sp_handle;
    *sp_handle = 0;
    *sp_rel = NULL;
    *pool_id = -1;
    *buf = NULL;
    *cap = 0;
    *len = 0;
    *off = 0;
    if (rel) rel(sph);
    return 1;
}

static void ior_tx_pool_release(ior_tx_pool *p, int32_t *pool_id, uint8_t **buf,
                                int32_t *cap, int32_t *len, int32_t *off) {
    if (*pool_id >= 0) {
        if (*pool_id < IOR_TX_S_SLOTS) {
            if (p->tx_free && p->tx_free_top < IOR_TX_S_SLOTS)
                p->tx_free[p->tx_free_top++] = *pool_id;
        } else {
            int32_t lid = *pool_id - IOR_TX_S_SLOTS;
            if (p->tx_l_free && lid >= 0 && lid < IOR_TX_L_SLOTS && p->tx_l_free_top < IOR_TX_L_SLOTS)
                p->tx_l_free[p->tx_l_free_top++] = lid;
        }
        *pool_id = -1;
        *buf = NULL;
    } else if (*buf) {
        free(*buf);
        *buf = NULL;
    }
    *cap = 0;
    *len = 0;
    *off = 0;
}

static int ior_tx_pool_try_tier(uint8_t **slab, int32_t **free_st, int32_t *free_top,
                                int32_t slots, int32_t blk, int32_t id_base,
                                const uint8_t *src, int64_t len, int64_t *hits,
                                int32_t *pool_id, uint8_t **buf, int32_t *cap, int32_t *out_len, int32_t *off) {
    if (!*slab) {
        *slab = (uint8_t *)ior_aligned_alloc(4096, (size_t)slots * (size_t)blk);
        *free_st = (int32_t *)malloc((size_t)slots * sizeof(int32_t));
        if (*slab && *free_st) {
            for (int32_t i = 0; i < slots; i++) (*free_st)[i] = slots - 1 - i;
            *free_top = slots;
        } else {
            ior_aligned_free(*slab); *slab = NULL;
            free(*free_st); *free_st = NULL;
            *free_top = 0;
        }
    }
    if (*slab && *free_top > 0) {
        int32_t pid = (*free_st)[--(*free_top)];
        (*hits)++;
        *pool_id = id_base + pid;
        *buf = *slab + (size_t)pid * (size_t)blk;
        *cap = blk;
        memcpy(*buf, src, (size_t)len);
        *out_len = (int32_t)len;
        *off = 0;
        return 1;
    }
    return 0;
}

static int ior_tx_pool_load(ior_tx_pool *p, int64_t *hits, int64_t *fallbacks,
                            int32_t *pool_id, uint8_t **buf, int32_t *cap, int32_t *out_len, int32_t *off,
                            const uint8_t *src, int64_t len) {
    ior_tx_pool_release(p, pool_id, buf, cap, out_len, off);
    if (len <= 0) return 1;
    if (len <= IOR_TX_S_BLK && ior_tx_pool_try_tier(&p->tx_slab, &p->tx_free, &p->tx_free_top,
            IOR_TX_S_SLOTS, IOR_TX_S_BLK, 0, src, len, hits, pool_id, buf, cap, out_len, off))
        return 1;
    if (len <= IOR_TX_L_BLK && ior_tx_pool_try_tier(&p->tx_l_slab, &p->tx_l_free, &p->tx_l_free_top,
            IOR_TX_L_SLOTS, IOR_TX_L_BLK, IOR_TX_S_SLOTS, src, len, hits, pool_id, buf, cap, out_len, off))
        return 1;
    uint8_t *hb = (uint8_t *)malloc((size_t)len);
    if (!hb) return 0;
    (*fallbacks)++;
    memcpy(hb, src, (size_t)len);
    *pool_id = -1;
    *buf = hb;
    *cap = (int32_t)len;
    *out_len = (int32_t)len;
    *off = 0;
    return 1;
}

/* ============================================================================
   WINDOWS MULTI-WORKER IOCP PROACTOR
   ============================================================================ */
#ifdef _WIN32

#define IOR_WIN_OP_RECV    2
#define IOR_WIN_OP_SEND    3

#define IOR_WIN_KEY_SOCKET   1
#define IOR_WIN_KEY_ACCEPT   2
#define IOR_WIN_KEY_HANDOFF  3
#define IOR_WIN_KEY_WAKE     4
#define IOR_WIN_KEY_FILE     5
#define IOR_WIN_KEY_FILE_IO  6

#define IOR_WIN_ACCEPT_POOL  64
#define IOR_WIN_MAX_BOUND_FH 64
#define IOR_WIN_ADDR_SZ      (sizeof(struct sockaddr_in) + 16)

typedef struct ior_ring_s ior_ring;
typedef struct ior_win_listener_s ior_win_listener;

typedef struct {
    OVERLAPPED ov;
    int        op;
    int32_t    slot;
    uint32_t   gen;
    int32_t    buf_id;
} ior_win_ov;

typedef struct {
    OVERLAPPED        ov;
    ior_win_listener *lst;
    SOCKET            accept_sock;
    uint8_t           in_flight;
    uint8_t           addr_buf[IOR_WIN_ADDR_SZ * 2];
} ior_win_accept_ctx;

typedef struct {
    SOCKET   sock;
    uint8_t  state;
    uint8_t  skip_sync;
    uint8_t  rx_in_flight;
    uint8_t  tx_in_flight;
    uint8_t  tx_after;
    uint8_t  tx_q_after;
    uint8_t  tx_q_has_after;
    uint32_t gen;
    int32_t  tx_pool_id;
    uint8_t *tx_buf;
    int32_t  tx_cap;
    int32_t  tx_len;
    int32_t  tx_off;
    uint64_t tx_sp_handle;
    void   (*tx_sp_rel)(uint64_t);
    ior_sp_entry *tx_sp_q;   /* lazily allocated out-of-line: saves ~20+ MiB RSS at 65k slots */
    uint8_t  tx_sp_qh;
    uint8_t  tx_sp_qn;
    int32_t  tx_sp_q_bytes;
    uint8_t *tx_q;
    int32_t  tx_q_cap;
    int32_t  tx_q_len;
    ior_win_ov rx_ov;
    ior_win_ov tx_ov;
} ior_win_slot;

typedef struct {
    int64_t  tag;
    uint64_t deadline_ms;
    uint8_t  active;
} ior_timer;

typedef struct {
    int64_t ev_kind;
    int64_t tag;
    int32_t buf_id;
    int32_t res;
} ior_win_file_res;

typedef struct {
    OVERLAPPED ov;
    HANDLE     fh;
    uint8_t   *buf;
    int64_t    tag;
    int64_t    fsync_tag;
    int64_t    offset;
    int64_t    total;
    int64_t    done;
    int32_t    buf_id;
    uint8_t    is_read;
    uint8_t    own_buf;
    uint8_t    do_fsync;
} ior_win_file_io;

struct ior_win_listener_s {
    SOCKET         listen_sock;
    uint32_t       host_ip;
    uint16_t       port;
    LPFN_ACCEPTEX  fn_acceptex;
    ior_ring      *owner;
    ior_ring      *workers[IOR_MAX_RINGS];
    LONG           n_workers;
    volatile LONG  rr;
    ior_win_accept_ctx accepts[IOR_WIN_ACCEPT_POOL];
    int            active;
    int            stopped;
};

struct ior_ring_s {
    HANDLE            iocp;
    int32_t           max_slots;
    int32_t           rx_bufs;
    int32_t           rx_buf_size;
    uint8_t          *rx_slab;
    int32_t          *rx_free;
    int32_t           rx_free_top;
    ior_win_slot     *slots;
    int32_t          *slot_free;
    int32_t           slot_free_top;
    int32_t           active_slots;
    int32_t           tx_q_max;
    uint32_t          next_gen;
    ior_tx_pool       tx_pool;
    uint8_t          *fslab;
    int32_t          *fslab_free;
    int32_t           fslab_free_top;
    int32_t           fslab_bufs;
    int32_t           fslab_blk;
    int               fslab_registered;
    HANDLE            bound_fhs[IOR_WIN_MAX_BOUND_FH];
    int32_t           bound_fhs_n;
    int32_t           file_io_in_flight;
    ior_win_listener *listener;
    int               owns_listener;
    ior_win_listener *extra_listeners[IOR_MAX_LISTENERS - 1];
    int               n_extra_listeners;
    uint8_t           owns_extra_mask;
    ior_timer         timers[IOR_MAX_TIMERS];
    ior_ev_item      *q;
    int32_t           q_count;
    int32_t           q_cap;
    int64_t           st_sqes;
    int64_t           st_cqes;
    int64_t           st_syscalls;
    int64_t           st_tx_pool_hits;
    int64_t           st_tx_heap_fallbacks;
    int64_t           st_enobufs;
    int64_t           st_tx_sp_queued;
    int64_t           st_tx_sp_fallbacks;
};

#define IOR_MAX_WIN_LISTENERS 64
static SRWLOCK ior_mu = SRWLOCK_INIT;
static int ior_wsa_ready = 0;
static ior_ring *ior_rings[IOR_MAX_RINGS];
static ior_win_listener ior_win_listeners[IOR_MAX_WIN_LISTENERS];

static void ior_win_q_push(ior_ring *r, int64_t k, int64_t s, int64_t g, int64_t a, int64_t l) {
    ior_evq_push(&r->q, &r->q_count, &r->q_cap, k, s, g, a, l);
}

static void ior_win_init_wsa(void) {
    if (!ior_wsa_ready) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) ior_wsa_ready = 1;
    }
}

static int32_t ior_win_rx_alloc(ior_ring *r) {
    if (r->rx_free_top <= 0) return -1;
    return r->rx_free[--r->rx_free_top];
}

static void ior_win_rx_free(ior_ring *r, int64_t bid) {
    if (bid >= IOR_FSLAB_BID_BASE) {
        int64_t fid = bid - IOR_FSLAB_BID_BASE;
        if (r->fslab && fid >= 0 && fid < (int64_t)r->fslab_bufs && r->fslab_free_top < r->fslab_bufs)
            r->fslab_free[r->fslab_free_top++] = (int32_t)fid;
        return;
    }
    if (bid < 0 || bid >= (int64_t)r->rx_bufs || r->rx_free_top >= r->rx_bufs) return;
    r->rx_free[r->rx_free_top++] = (int32_t)bid;
}

static void ior_win_tx_release(ior_ring *r, ior_win_slot *sl) {
    if (ior_tx_sp_release(&sl->tx_sp_handle, &sl->tx_sp_rel, &sl->tx_pool_id,
                          &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off)) return;
    ior_tx_pool_release(&r->tx_pool, &sl->tx_pool_id, &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off);
}

static int ior_win_tx_load(ior_ring *r, ior_win_slot *sl, const uint8_t *src, int64_t len) {
    return ior_tx_pool_load(&r->tx_pool, &r->st_tx_pool_hits, &r->st_tx_heap_fallbacks,
                            &sl->tx_pool_id, &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off, src, len);
}

static int32_t ior_win_slot_alloc(ior_ring *r) {
    if (r->slot_free_top <= 0) return -1;
    return r->slot_free[--r->slot_free_top];
}

static void ior_win_slot_free(ior_ring *r, int32_t s) {
    if (s < 0 || s >= r->max_slots || r->slot_free_top >= r->max_slots) return;
    ior_win_slot *sl = &r->slots[s];
    if (sl->state != IOR_SLOT_FREE && r->active_slots > 0) r->active_slots--;
    ior_win_tx_release(r, sl);
    ior_sp_q_clear(sl->tx_sp_q, &sl->tx_sp_qh, &sl->tx_sp_qn, &sl->tx_sp_q_bytes);
    if (sl->tx_q) { free(sl->tx_q); sl->tx_q = NULL; sl->tx_q_cap = 0; }
    sl->state = IOR_SLOT_FREE;
    sl->sock = INVALID_SOCKET;
    sl->rx_in_flight = 0;
    sl->tx_in_flight = 0;
    sl->tx_after = IOR_AFTER_NONE;
    sl->tx_q_len = 0;
    sl->tx_q_after = IOR_AFTER_NONE;
    sl->tx_q_has_after = 0;
    r->slot_free[r->slot_free_top++] = s;
}

static int ior_win_post_accept(ior_win_listener *lst, ior_win_accept_ctx *ac) {
    if (ac->in_flight || lst->stopped || lst->listen_sock == INVALID_SOCKET) return 0;
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) return 0;
    memset(&ac->ov, 0, sizeof(ac->ov));
    ac->accept_sock = s;
    DWORD bytes = 0;
    BOOL ok = lst->fn_acceptex(lst->listen_sock, s, ac->addr_buf, 0,
                               IOR_WIN_ADDR_SZ, IOR_WIN_ADDR_SZ, &bytes, &ac->ov);
    if (!ok && WSAGetLastError() != ERROR_IO_PENDING) {
        closesocket(s);
        ac->accept_sock = INVALID_SOCKET;
        return 0;
    }
    ac->in_flight = 1;
    return 1;
}

static void ior_win_begin_close(ior_ring *r, int32_t sidx);

static int ior_win_post_recv(ior_ring *r, int32_t sidx) {
    ior_win_slot *sl = &r->slots[sidx];
    if (sl->state != IOR_SLOT_ACTIVE || sl->rx_in_flight) return 0;
    int32_t bid = ior_win_rx_alloc(r);
    if (bid < 0) return 0;
    memset(&sl->rx_ov.ov, 0, sizeof(OVERLAPPED));
    sl->rx_ov.op = IOR_WIN_OP_RECV;
    sl->rx_ov.slot = sidx;
    sl->rx_ov.gen = sl->gen;
    sl->rx_ov.buf_id = bid;
    WSABUF wb;
    wb.buf = (CHAR *)(r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size);
    wb.len = (ULONG)r->rx_buf_size;
    DWORD flags = 0;
    DWORD got = 0;
    int rc = WSARecv(sl->sock, &wb, 1, sl->skip_sync ? &got : NULL, &flags, &sl->rx_ov.ov, NULL);
    if (rc == SOCKET_ERROR) {
        int werr = WSAGetLastError();
        if (werr != WSA_IO_PENDING) {
            if (werr == WSAENOBUFS) r->st_enobufs++;
            ior_win_rx_free(r, bid);
            return 0;
        }
    } else if (sl->skip_sync) {
        /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: completed synchronously, no IOCP packet queued! */
        r->st_sqes++;
        r->st_cqes++;
        if (got == 0) {
            ior_win_rx_free(r, bid);
            return 0;
        }
        ior_win_q_push(r, IOR_EV_RECV, sidx, sl->gen, bid, (int64_t)got);
        return 1;
    }
    r->st_sqes++;
    sl->rx_in_flight = 1;
    return 1;
}

static int ior_win_post_send(ior_ring *r, int32_t sidx) {
    ior_win_slot *sl = &r->slots[sidx];
    if (sl->state != IOR_SLOT_ACTIVE || sl->tx_in_flight) return 0;
    for (;;) {
        memset(&sl->tx_ov.ov, 0, sizeof(OVERLAPPED));
        sl->tx_ov.op = IOR_WIN_OP_SEND;
        sl->tx_ov.slot = sidx;
        sl->tx_ov.gen = sl->gen;
        sl->tx_ov.buf_id = -1;
        WSABUF wb;
        wb.buf = (CHAR *)(sl->tx_buf + sl->tx_off);
        wb.len = (ULONG)(sl->tx_len - sl->tx_off);
        DWORD sent = 0;
        int rc = WSASend(sl->sock, &wb, 1, sl->skip_sync ? &sent : NULL, 0, &sl->tx_ov.ov, NULL);
        if (rc == SOCKET_ERROR) {
            int werr = WSAGetLastError();
            if (werr != WSA_IO_PENDING) {
                if (werr == WSAENOBUFS) r->st_enobufs++;
                return 0;
            }
            r->st_sqes++;
            sl->tx_in_flight = 1;
            return 1;
        }
        if (!sl->skip_sync) {
            r->st_sqes++;
            sl->tx_in_flight = 1;
            return 1;
        }
        /* FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: completed synchronously, zero IOCP round-trip! */
        r->st_sqes++;
        r->st_cqes++;
        if (sent == 0) return 0;
        sl->tx_off += (int32_t)sent;
        if (sl->tx_off < sl->tx_len) continue;
        int32_t sent_bytes = sl->tx_len;
        ior_win_tx_release(r, sl);
        if (sl->tx_sp_qn > 0) {
            ior_sp_entry e = sl->tx_sp_q[sl->tx_sp_qh];
            sl->tx_sp_qh = (uint8_t)((sl->tx_sp_qh + 1u) % IOR_TX_SP_QCAP);
            sl->tx_sp_qn--;
            sl->tx_sp_q_bytes -= e.len;
            sl->tx_pool_id = -1;
            sl->tx_buf = e.ptr; sl->tx_cap = 0; sl->tx_len = e.len; sl->tx_off = 0;
            sl->tx_sp_handle = e.handle; sl->tx_sp_rel = e.rel;
            if (e.after > sl->tx_after) sl->tx_after = e.after;
            continue;
        }
        if (sl->tx_q_len > 0) {
            sl->tx_buf = sl->tx_q; sl->tx_cap = sl->tx_q_cap; sl->tx_len = sl->tx_q_len; sl->tx_off = 0;
            sl->tx_pool_id = -1;
            sl->tx_q = NULL; sl->tx_q_cap = 0; sl->tx_q_len = 0;
            if (sl->tx_q_has_after) {
                if (sl->tx_q_after > sl->tx_after) sl->tx_after = sl->tx_q_after;
                sl->tx_q_has_after = 0;
            }
            continue;
        }
        uint8_t after = (sl->tx_q_has_after && sl->tx_q_after > sl->tx_after) ? sl->tx_q_after : sl->tx_after;
        sl->tx_after = IOR_AFTER_NONE;
        sl->tx_q_has_after = 0;
        if (after == IOR_AFTER_RECV) {
            if (!sl->rx_in_flight && !ior_win_post_recv(r, sidx)) return 0;
        } else if (after == IOR_AFTER_CLOSE) {
            uint32_t g = sl->gen;
            ior_win_begin_close(r, sidx);
            ior_win_q_push(r, IOR_EV_CLOSE, sidx, g, 0, 0);
        } else {
            ior_win_q_push(r, IOR_EV_SEND_DONE, sidx, sl->gen, 0, sent_bytes);
        }
        return 1;
    }
}

static void ior_win_begin_close(ior_ring *r, int32_t sidx) {
    ior_win_slot *sl = &r->slots[sidx];
    if (sl->state == IOR_SLOT_FREE) return;
    ior_sp_q_clear(sl->tx_sp_q, &sl->tx_sp_qh, &sl->tx_sp_qn, &sl->tx_sp_q_bytes);
    if (sl->tx_q) { free(sl->tx_q); sl->tx_q = NULL; sl->tx_q_cap = 0; }
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    if (sl->sock != INVALID_SOCKET) {
        CancelIoEx((HANDLE)sl->sock, NULL);
        closesocket(sl->sock);
        sl->sock = INVALID_SOCKET;
    }
    sl->state = IOR_SLOT_CLOSING;
    if (!sl->rx_in_flight && !sl->tx_in_flight) {
        ior_win_slot_free(r, sidx);
    }
}

static ior_ring *ior_get(int64_t h) {
    if (h < 1 || h > IOR_MAX_RINGS) return NULL;
    return ior_rings[h - 1];
}

int64_t goose_ior_ring_new(int64_t max_slots, int64_t rx_bufs, int64_t rx_buf_size) {
    const char *cf = getenv("GOOSE_IOR_CONFINE");
    if (cf && cf[0] == '1') return -1;
    AcquireSRWLockExclusive(&ior_mu);
    ior_win_init_wsa();
    int ridx = -1;
    for (int i = 0; i < IOR_MAX_RINGS; i++) if (!ior_rings[i]) { ridx = i; break; }
    if (ridx < 0) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    if (max_slots < 16) max_slots = 16;
    if (max_slots > IOR_MAX_SLOTS) max_slots = IOR_MAX_SLOTS;
    if (rx_bufs < 32) rx_bufs = 32;
    if (rx_bufs > 32768) rx_bufs = 32768;
    if (rx_buf_size < 2048) rx_buf_size = 2048;
    if (rx_buf_size > 262144) rx_buf_size = 262144;
    rx_buf_size = (rx_buf_size + 2047) & ~(int64_t)2047;
    ior_ring *r = (ior_ring *)calloc(1, sizeof(ior_ring));
    if (!r) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    r->iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    r->max_slots = (int32_t)max_slots;
    r->tx_q_max = IOR_DEFAULT_TX_CAP;
    r->rx_bufs = (int32_t)rx_bufs;
    r->rx_buf_size = (int32_t)rx_buf_size;
    r->rx_slab = (uint8_t *)ior_aligned_alloc(4096, (size_t)rx_bufs * (size_t)rx_buf_size);
    r->rx_free = (int32_t *)malloc((size_t)rx_bufs * sizeof(int32_t));
    r->slots = (ior_win_slot *)calloc((size_t)max_slots, sizeof(ior_win_slot));
    r->slot_free = (int32_t *)malloc((size_t)max_slots * sizeof(int32_t));
    if (!r->iocp || !r->rx_slab || !r->rx_free || !r->slots || !r->slot_free) {
        if (r->iocp) CloseHandle(r->iocp);
        ior_aligned_free(r->rx_slab); free(r->rx_free); free(r->slots); free(r->slot_free); free(r);
        ReleaseSRWLockExclusive(&ior_mu);
        return -1;
    }
    for (int32_t i = 0; i < r->rx_bufs; i++) r->rx_free[i] = r->rx_bufs - 1 - i;
    r->rx_free_top = r->rx_bufs;
    for (int32_t i = 0; i < r->max_slots; i++) {
        r->slots[i].sock = INVALID_SOCKET;
        r->slots[i].tx_pool_id = -1;
        r->slot_free[i] = r->max_slots - 1 - i;
    }
    r->slot_free_top = r->max_slots;
    r->next_gen = 1;
    ior_rings[ridx] = r;
    ReleaseSRWLockExclusive(&ior_mu);
    return (int64_t)(ridx + 1);
}

int64_t goose_ior_ring_new_confined(int64_t max_slots, int64_t rx_bufs, int64_t rx_buf_size, uint8_t require_confined) {
    if (require_confined) return -1;
    return goose_ior_ring_new(max_slots, rx_bufs, rx_buf_size);
}

uint8_t goose_ior_ring_is_confined(int64_t h) { (void)h; return 0; }
int64_t goose_ior_probe_openat_denied(int64_t h) { (void)h; return -1; }

static int ior_win_has_pending_io(ior_ring *r, ior_win_listener **owned_lsts, int n_owned) {
    if (r->file_io_in_flight > 0) return 1;
    for (int32_t i = 0; i < r->max_slots; i++) {
        if (r->slots[i].rx_in_flight || r->slots[i].tx_in_flight) return 1;
    }
    for (int k = 0; k < n_owned; k++) {
        ior_win_listener *lst = owned_lsts[k];
        if (!lst) continue;
        for (int i = 0; i < IOR_WIN_ACCEPT_POOL; i++) {
            if (lst->accepts[i].in_flight) return 1;
        }
    }
    return 0;
}

static void ior_win_detach_owned_listener(ior_win_listener *lst, ior_win_listener **owned_lsts, int *n_owned) {
    owned_lsts[(*n_owned)++] = lst;
    for (LONG i = 0; i < lst->n_workers; i++) {
        ior_ring *wr = lst->workers[i];
        if (!wr) continue;
        if (wr->listener == lst) wr->listener = NULL;
        for (int j = 0; j < wr->n_extra_listeners; j++) {
            if (wr->extra_listeners[j] == lst) wr->extra_listeners[j] = NULL;
        }
    }
    lst->n_workers = 0;
    if (lst->listen_sock != INVALID_SOCKET) {
        CancelIoEx((HANDLE)lst->listen_sock, NULL);
        closesocket(lst->listen_sock);
        lst->listen_sock = INVALID_SOCKET;
    }
}

void goose_ior_ring_free(int64_t h) {
    ior_win_listener *owned_lsts[IOR_MAX_LISTENERS];
    int n_owned = 0;
    AcquireSRWLockExclusive(&ior_mu);
    ior_ring *r = ior_get(h);
    if (!r) { ReleaseSRWLockExclusive(&ior_mu); return; }
    for (int32_t i = 0; i < r->bound_fhs_n; i++) {
        if (r->bound_fhs[i] && r->bound_fhs[i] != INVALID_HANDLE_VALUE)
            CancelIoEx(r->bound_fhs[i], NULL);
    }
    r->bound_fhs_n = 0;
    ior_rings[h - 1] = NULL;
    if (r->listener) {
        ior_win_listener *lst = r->listener;
        if (r->owns_listener) {
            ior_win_detach_owned_listener(lst, owned_lsts, &n_owned);
        } else {
            for (LONG i = 0; i < lst->n_workers; i++) {
                if (lst->workers[i] == r) {
                    lst->workers[i] = lst->workers[--lst->n_workers];
                    break;
                }
            }
            r->listener = NULL;
        }
    }
    for (int k = 0; k < r->n_extra_listeners; k++) {
        ior_win_listener *lst = r->extra_listeners[k];
        if (!lst) continue;
        if (r->owns_extra_mask & (uint8_t)(1u << k)) {
            ior_win_detach_owned_listener(lst, owned_lsts, &n_owned);
        } else {
            for (LONG i = 0; i < lst->n_workers; i++) {
                if (lst->workers[i] == r) {
                    lst->workers[i] = lst->workers[--lst->n_workers];
                    break;
                }
            }
        }
        r->extra_listeners[k] = NULL;
    }
    r->n_extra_listeners = 0;
    r->owns_extra_mask = 0;
    ReleaseSRWLockExclusive(&ior_mu);

    /* Cancel and close all active sockets, then drain all in-flight OVERLAPPEDs before freeing memory. */
    for (int32_t i = 0; i < r->max_slots; i++) {
        if (r->slots[i].sock != INVALID_SOCKET) {
            CancelIoEx((HANDLE)r->slots[i].sock, NULL);
            closesocket(r->slots[i].sock);
            r->slots[i].sock = INVALID_SOCKET;
        }
    }
    for (int attempt = 0; attempt < 256; attempt++) {
        int pending = ior_win_has_pending_io(r, owned_lsts, n_owned);
        OVERLAPPED_ENTRY entries[64];
        ULONG removed = 0;
        BOOL ok = GetQueuedCompletionStatusEx(r->iocp, entries, 64, &removed, pending ? 20 : 0, FALSE);
        if (!ok || removed == 0) {
            if (!pending) break;
            continue;
        }
        for (ULONG i = 0; i < removed; i++) {
            ULONG_PTR key = entries[i].lpCompletionKey;
            LPOVERLAPPED ov = entries[i].lpOverlapped;
            if (key == IOR_WIN_KEY_HANDOFF) {
                SOCKET cfd = (SOCKET)(uintptr_t)ov;
                if (cfd != INVALID_SOCKET) closesocket(cfd);
            } else if (key == IOR_WIN_KEY_FILE && ov) {
                free((ior_win_file_res *)ov);
            } else if (key == IOR_WIN_KEY_FILE_IO && ov) {
                ior_win_file_io *fio = (ior_win_file_io *)ov;
                if (r->file_io_in_flight > 0) r->file_io_in_flight--;
                if (fio->own_buf && fio->buf) ior_aligned_free(fio->buf);
                free(fio);
            } else if (key == IOR_WIN_KEY_ACCEPT && ov && n_owned > 0) {
                ior_win_accept_ctx *ac = (ior_win_accept_ctx *)ov;
                ac->in_flight = 0;
                if (ac->accept_sock != INVALID_SOCKET) {
                    closesocket(ac->accept_sock);
                    ac->accept_sock = INVALID_SOCKET;
                }
            } else if (key == IOR_WIN_KEY_SOCKET && ov) {
                ior_win_ov *wov = (ior_win_ov *)ov;
                if (wov->slot >= 0 && wov->slot < r->max_slots) {
                    if (wov->op == IOR_WIN_OP_RECV) r->slots[wov->slot].rx_in_flight = 0;
                    else if (wov->op == IOR_WIN_OP_SEND) r->slots[wov->slot].tx_in_flight = 0;
                }
            }
        }
    }
    if (n_owned > 0) {
        AcquireSRWLockExclusive(&ior_mu);
        for (int k = 0; k < n_owned; k++) {
            ior_win_listener *ol = owned_lsts[k];
            for (int i = 0; i < IOR_WIN_ACCEPT_POOL; i++) {
                if (ol->accepts[i].accept_sock != INVALID_SOCKET) {
                    closesocket(ol->accepts[i].accept_sock);
                    ol->accepts[i].accept_sock = INVALID_SOCKET;
                }
            }
            ol->active = 0;
        }
        ReleaseSRWLockExclusive(&ior_mu);
    }
    for (int32_t i = 0; i < r->max_slots; i++) {
        ior_win_tx_release(r, &r->slots[i]);
        ior_sp_q_clear(r->slots[i].tx_sp_q, &r->slots[i].tx_sp_qh, &r->slots[i].tx_sp_qn, &r->slots[i].tx_sp_q_bytes);
        free(r->slots[i].tx_sp_q);
        free(r->slots[i].tx_q);
    }
    if (r->iocp) CloseHandle(r->iocp);
    free(r->q);
    ior_tx_pool_free(&r->tx_pool);
    ior_aligned_free(r->fslab);
    free(r->fslab_free);
    ior_aligned_free(r->rx_slab);
    free(r->rx_free);
    free(r->slots);
    free(r->slot_free);
    free(r);
}

static int64_t ior_win_listen_impl(int64_t h, ior_bytes host, int64_t port, uint8_t reuseport, int is_extra) {
    if (port < 0 || port > 65535 || host.len < 0 || host.len >= 64 || (host.len > 0 && !host.data)) return -1;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (host.len > 0) {
        char hbuf[64];
        memcpy(hbuf, host.data, (size_t)host.len);
        hbuf[host.len] = 0;
        if (inet_pton(AF_INET, hbuf, &addr.sin_addr) != 1) return -1;
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    AcquireSRWLockExclusive(&ior_mu);
    ior_ring *r = ior_get(h);
    if (!r) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    if (is_extra < 0) is_extra = (r->listener != NULL) ? 1 : 0;
    if (!is_extra && r->listener) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    if (is_extra && r->n_extra_listeners >= IOR_MAX_LISTENERS - 1) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    if (reuseport && port > 0) {
        for (int i = 0; i < IOR_MAX_WIN_LISTENERS; i++) {
            ior_win_listener *lst = &ior_win_listeners[i];
            if (lst->active && !lst->stopped && lst->listen_sock != INVALID_SOCKET &&
                lst->port == (uint16_t)port && lst->host_ip == addr.sin_addr.s_addr) {
                if (lst->n_workers >= IOR_MAX_RINGS) {
                    ReleaseSRWLockExclusive(&ior_mu);
                    return -1;
                }
                lst->workers[lst->n_workers++] = r;
                if (is_extra) {
                    r->extra_listeners[r->n_extra_listeners++] = lst;
                } else {
                    r->listener = lst;
                    r->owns_listener = 0;
                }
                SOCKET ls = lst->listen_sock;
                ReleaseSRWLockExclusive(&ior_mu);
                return (int64_t)ls;
            }
        }
    }
    int lslot = -1;
    for (int i = 0; i < IOR_MAX_WIN_LISTENERS; i++) if (!ior_win_listeners[i].active) { lslot = i; break; }
    if (lslot < 0) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) { ReleaseSRWLockExclusive(&ior_mu); return -1; }
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, SOMAXCONN) != 0) {
        closesocket(s);
        ReleaseSRWLockExclusive(&ior_mu);
        return -1;
    }
    GUID guid_acceptex = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX fn_acceptex = NULL;
    DWORD bytes = 0;
    if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_acceptex, sizeof(guid_acceptex),
                 &fn_acceptex, sizeof(fn_acceptex), &bytes, NULL, NULL) != 0 || !fn_acceptex) {
        closesocket(s);
        ReleaseSRWLockExclusive(&ior_mu);
        return -1;
    }
    if (!CreateIoCompletionPort((HANDLE)s, r->iocp, (ULONG_PTR)IOR_WIN_KEY_ACCEPT, 0)) {
        closesocket(s);
        ReleaseSRWLockExclusive(&ior_mu);
        return -1;
    }
    struct sockaddr_in bound;
    int blen = (int)sizeof(bound);
    uint16_t bound_port = (uint16_t)port;
    if (getsockname(s, (struct sockaddr *)&bound, &blen) == 0) bound_port = ntohs(bound.sin_port);

    ior_win_listener *lst = &ior_win_listeners[lslot];
    memset(lst, 0, sizeof(*lst));
    lst->listen_sock = s;
    lst->host_ip = addr.sin_addr.s_addr;
    lst->port = bound_port;
    lst->fn_acceptex = fn_acceptex;
    lst->owner = r;
    lst->workers[0] = r;
    lst->n_workers = 1;
    lst->active = 1;
    for (int i = 0; i < IOR_WIN_ACCEPT_POOL; i++) {
        lst->accepts[i].lst = lst;
        lst->accepts[i].accept_sock = INVALID_SOCKET;
        ior_win_post_accept(lst, &lst->accepts[i]);
    }
    if (is_extra) {
        int idx = r->n_extra_listeners++;
        r->extra_listeners[idx] = lst;
        r->owns_extra_mask |= (uint8_t)(1u << idx);
    } else {
        r->listener = lst;
        r->owns_listener = 1;
    }
    ReleaseSRWLockExclusive(&ior_mu);
    return (int64_t)s;
}

int64_t goose_ior_listen(int64_t h, ior_bytes host, int64_t port, uint8_t reuseport) {
    return ior_win_listen_impl(h, host, port, reuseport, 0);
}

uint8_t goose_ior_adopt_listen(int64_t h, int64_t listen_fd) {
    (void)h; (void)listen_fd;
    return 0;
}

int64_t goose_ior_add_listen(int64_t h, ior_bytes host, int64_t port, uint8_t reuseport) {
    return ior_win_listen_impl(h, host, port, reuseport, -1);
}

uint8_t goose_ior_attach_reuseport_cbpf(int64_t fd, int64_t n_workers) {
    (void)fd; (void)n_workers;
    return 0;
}

uint8_t goose_ior_stop_accept(int64_t h) {
    AcquireSRWLockExclusive(&ior_mu);
    ior_ring *r = ior_get(h);
    if (!r || (!r->listener && r->n_extra_listeners == 0)) {
        ReleaseSRWLockExclusive(&ior_mu);
        return 0;
    }
    if (r->listener) {
        ior_win_listener *lst = r->listener;
        /* Keep lst->active = 1 until goose_ior_ring_free drains all in-flight AcceptEx OVERLAPPEDs! */
        lst->stopped = 1;
        if (r->owns_listener && lst->listen_sock != INVALID_SOCKET) {
            CancelIoEx((HANDLE)lst->listen_sock, NULL);
            closesocket(lst->listen_sock);
            lst->listen_sock = INVALID_SOCKET;
        }
    }
    for (int k = 0; k < r->n_extra_listeners; k++) {
        ior_win_listener *lst = r->extra_listeners[k];
        if (!lst) continue;
        lst->stopped = 1;
        if ((r->owns_extra_mask & (uint8_t)(1u << k)) && lst->listen_sock != INVALID_SOCKET) {
            CancelIoEx((HANDLE)lst->listen_sock, NULL);
            closesocket(lst->listen_sock);
            lst->listen_sock = INVALID_SOCKET;
        }
    }
    ReleaseSRWLockExclusive(&ior_mu);
    return 1;
}

int64_t goose_ior_local_port(int64_t h) {
    AcquireSRWLockShared(&ior_mu);
    ior_ring *r = ior_get(h);
    int64_t port = (r && r->listener) ? (int64_t)r->listener->port : -1;
    ReleaseSRWLockShared(&ior_mu);
    return port;
}

static const uint8_t *ior_win_rx_resolve(ior_ring *r, int64_t buf_id, int32_t *max_len_out) {
    if (buf_id >= IOR_FSLAB_BID_BASE) {
        int64_t fid = buf_id - IOR_FSLAB_BID_BASE;
        if (!r->fslab || fid < 0 || fid >= (int64_t)r->fslab_bufs) return NULL;
        *max_len_out = r->fslab_blk;
        return r->fslab + (size_t)fid * (size_t)r->fslab_blk;
    }
    if (buf_id < 0 || buf_id >= (int64_t)r->rx_bufs) return NULL;
    *max_len_out = r->rx_buf_size;
    return r->rx_slab + (size_t)buf_id * (size_t)r->rx_buf_size;
}

uint64_t goose_ior_rx_ptr(int64_t h, int64_t buf_id, int64_t len) {
    ior_ring *r = ior_get(h);
    if (!r || len <= 0) return 0;
    int32_t max_len = 0;
    const uint8_t *src = ior_win_rx_resolve(r, buf_id, &max_len);
    if (!src || len > (int64_t)max_len) return 0;
    return (uint64_t)(uintptr_t)src;
}

int64_t goose_ior_rx_into(int64_t h, int64_t buf_id, int64_t len, gs_rref out) {
    ior_ring *r = ior_get(h);
    if (!r || len <= 0) return 0;
    int32_t max_len = 0;
    const uint8_t *src = ior_win_rx_resolve(r, buf_id, &max_len);
    if (!src) return 0;
    if (len > max_len) len = max_len;
    uint8_t *dst = (uint8_t *)out.stk->top;
    for (int64_t p = 0; p < len; p += 4096) ((volatile uint8_t *)dst)[p] = 0;
    ((volatile uint8_t *)dst)[len - 1] = 0;
    memcpy(dst, src, (size_t)len);
    out.stk->top += len;
    out.hdr->len += len;
    return len;
}

void goose_ior_rx_release(int64_t h, int64_t buf_id) {
    ior_ring *r = ior_get(h);
    if (r) ior_win_rx_free(r, buf_id);
}

int64_t goose_ior_rx_consume(int64_t h, int64_t buf_id, int64_t len, gs_rref out) {
    ior_ring *r = ior_get(h);
    if (!r) return 0;
    int64_t copied = 0;
    if (len > 0) {
        copied = goose_ior_rx_into(h, buf_id, len, out);
    }
    ior_win_rx_free(r, buf_id);
    return copied;
}

uint8_t goose_ior_register_file_slab(int64_t h, int64_t n_bufs, int64_t buf_bytes) {
    ior_ring *r = ior_get(h);
    if (!r || n_bufs <= 0 || n_bufs > IOR_MAX_FILEOPS || buf_bytes <= 0 || buf_bytes > 1048576) return 0;
    int64_t blk = (buf_bytes + 4095) & ~(int64_t)4095;
    if (blk > 1048576 || n_bufs * blk > IOR_TX_MAX_BYTES) return 0;
    if (r->fslab) return 1;
    r->fslab = ior_alloc_fslab((size_t)n_bufs * (size_t)blk);
    r->fslab_free = (int32_t *)malloc((size_t)n_bufs * sizeof(int32_t));
    if (!r->fslab || !r->fslab_free) {
        ior_aligned_free(r->fslab); r->fslab = NULL;
        free(r->fslab_free); r->fslab_free = NULL;
        return 0;
    }
    r->fslab_bufs = (int32_t)n_bufs;
    r->fslab_blk = (int32_t)blk;
    for (int32_t i = 0; i < r->fslab_bufs; i++) r->fslab_free[i] = r->fslab_bufs - 1 - i;
    r->fslab_free_top = r->fslab_bufs;
    r->fslab_registered = 1;
    return 1;
}

uint8_t goose_ior_set_skb_clamp(int64_t h, int64_t rcvbuf, int64_t sndbuf) {
    ior_ring *r = ior_get(h);
    if (!r) return 0;
    AcquireSRWLockShared(&ior_mu);
    SOCKET ls = (r->listener && r->listener->active) ? r->listener->listen_sock : INVALID_SOCKET;
    int ok = (ls != INVALID_SOCKET) ? 1 : 0;
    if (ok && rcvbuf > 0) {
        int v = (int)(rcvbuf > 16777216 ? 16777216 : rcvbuf);
        if (setsockopt(ls, SOL_SOCKET, SO_RCVBUF, (const char *)&v, sizeof(v)) != 0) ok = 0;
    }
    if (ok && sndbuf > 0) {
        int v = (int)(sndbuf > 16777216 ? 16777216 : sndbuf);
        if (setsockopt(ls, SOL_SOCKET, SO_SNDBUF, (const char *)&v, sizeof(v)) != 0) ok = 0;
    }
    ReleaseSRWLockShared(&ior_mu);
    return (uint8_t)ok;
}

int64_t goose_ior_active_slots(int64_t h) {
    ior_ring *r = ior_get(h);
    return r ? (int64_t)r->active_slots : 0;
}

uint8_t goose_ior_stats(int64_t h, ior_bytes_mut out48) {
    ior_ring *r = ior_get(h);
    if (!r || !out48.data || out48.len < 48) return 0;
    int64_t vals[6] = { r->st_sqes, r->st_cqes, r->st_syscalls,
                        r->st_tx_pool_hits, r->st_tx_heap_fallbacks, r->st_enobufs };
    memcpy(out48.data, vals, 48);
    return 1;
}

uint8_t goose_ior_set_tx_cap(int64_t h, int64_t max_bytes) {
    ior_ring *r = ior_get(h);
    if (!r || max_bytes < 4096 || max_bytes > IOR_TX_MAX_BYTES) return 0;
    r->tx_q_max = (int32_t)max_bytes;
    return 1;
}

int64_t goose_ior_tx_pending(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return -1;
    ior_win_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return -1;
    int64_t infl = sl->tx_in_flight ? (int64_t)(sl->tx_len - sl->tx_off) : 0;
    return infl + (int64_t)sl->tx_sp_q_bytes + (int64_t)sl->tx_q_len;
}

int64_t goose_ior_tx_sp_stats(int64_t h, int64_t which) {
    ior_ring *r = ior_get(h);
    if (!r) return -1;
    return which == 0 ? r->st_tx_sp_queued : r->st_tx_sp_fallbacks;
}

uint8_t goose_ior_submit_recv(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return 0;
    ior_win_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return 0;
    if (sl->rx_in_flight) return 1;
    if (!ior_win_post_recv(r, (int32_t)slot)) {
        uint32_t g = sl->gen;
        ior_win_begin_close(r, (int32_t)slot);
        ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    return 1;
}

static uint8_t ior_win_submit_send_common(int64_t h, int64_t slot, int64_t gen, ior_bytes data, uint8_t after) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || data.len < 0 || data.len > IOR_TX_MAX_BYTES || (data.len > 0 && !data.data)) return 0;
    ior_win_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return 0;
    if (sl->tx_in_flight) {
        int64_t infl = (int64_t)(sl->tx_len - sl->tx_off) + (int64_t)sl->tx_sp_q_bytes;
        int32_t q_cap = r->tx_q_max > infl ? (int32_t)(r->tx_q_max - infl) : 0;
        if (data.len > 0 && !ior_buf_append(&sl->tx_q, &sl->tx_q_cap, &sl->tx_q_len, data.data, data.len, q_cap)) {
            uint32_t g = sl->gen;
            ior_win_begin_close(r, (int32_t)slot);
            ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
            return 0;
        }
        if (!sl->tx_q_has_after || after >= sl->tx_q_after) {
            sl->tx_q_after = after;
            sl->tx_q_has_after = 1;
        }
        return 1;
    }
    if (data.len == 0) {
        if (after == IOR_AFTER_CLOSE) {
            uint32_t g = sl->gen;
            ior_win_begin_close(r, (int32_t)slot);
            ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        } else if (after == IOR_AFTER_RECV) {
            if (!sl->rx_in_flight && !ior_win_post_recv(r, (int32_t)slot)) {
                uint32_t g = sl->gen;
                ior_win_begin_close(r, (int32_t)slot);
                ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
                return 0;
            }
        } else {
            ior_win_q_push(r, IOR_EV_SEND_DONE, slot, sl->gen, 0, 0);
        }
        return 1;
    }
    if (data.len > r->tx_q_max || !ior_win_tx_load(r, sl, data.data, data.len)) {
        uint32_t g = sl->gen;
        ior_win_begin_close(r, (int32_t)slot);
        ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    sl->tx_after = after;
    if (!ior_win_post_send(r, (int32_t)slot)) {
        ior_win_tx_release(r, sl);
        uint32_t g = sl->gen;
        ior_win_begin_close(r, (int32_t)slot);
        ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    return 1;
}

uint8_t goose_ior_submit_send(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    return ior_win_submit_send_common(h, slot, gen, data, IOR_AFTER_NONE);
}

uint8_t goose_ior_submit_send_recv(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    return ior_win_submit_send_common(h, slot, gen, data, IOR_AFTER_RECV);
}

uint8_t goose_ior_submit_send_close(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    return ior_win_submit_send_common(h, slot, gen, data, IOR_AFTER_CLOSE);
}

/* Takes ownership of one refcount on `sp_handle` and releases it via `rel_fn` on EVERY path. */
uint8_t goose_ior_submit_send_shared(int64_t h, int64_t slot, int64_t gen,
                                     uint64_t sp_handle, uint64_t ptr, int64_t len,
                                     uint64_t rel_fn_u64, int64_t after_i64) {
    void (*rel_fn)(uint64_t) = (void (*)(uint64_t))(uintptr_t)rel_fn_u64;
    uint8_t after = (after_i64 == IOR_AFTER_CLOSE) ? IOR_AFTER_CLOSE
                  : (after_i64 == IOR_AFTER_RECV)  ? IOR_AFTER_RECV : IOR_AFTER_NONE;
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || len < 0 || len > IOR_TX_MAX_BYTES || (len > 0 && !ptr)) {
        if (sp_handle && rel_fn) rel_fn(sp_handle);
        return 0;
    }
    ior_win_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) {
        if (sp_handle && rel_fn) rel_fn(sp_handle);
        return 0;
    }
    if (sl->tx_in_flight && len > 0 && sp_handle && rel_fn && sl->tx_q_len == 0 && sl->tx_sp_qn < IOR_TX_SP_QCAP) {
        int64_t pend = (int64_t)(sl->tx_len - sl->tx_off) + (int64_t)sl->tx_sp_q_bytes;
        if (pend + len > r->tx_q_max) {
            rel_fn(sp_handle);
            uint32_t g = sl->gen;
            ior_win_begin_close(r, (int32_t)slot);
            ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
            return 0;
        }
        if (!sl->tx_sp_q) {
            sl->tx_sp_q = (ior_sp_entry *)malloc(sizeof(ior_sp_entry) * IOR_TX_SP_QCAP);
            if (!sl->tx_sp_q) goto ior_sp_fallback;
        }
        uint8_t idx = (uint8_t)((sl->tx_sp_qh + sl->tx_sp_qn) % IOR_TX_SP_QCAP);
        sl->tx_sp_q[idx].handle = sp_handle;
        sl->tx_sp_q[idx].rel = rel_fn;
        sl->tx_sp_q[idx].ptr = (uint8_t *)(uintptr_t)ptr;
        sl->tx_sp_q[idx].len = (int32_t)len;
        sl->tx_sp_q[idx].after = after;
        sl->tx_sp_qn++;
        sl->tx_sp_q_bytes += (int32_t)len;
        r->st_tx_sp_queued++;
        return 1;
    }
ior_sp_fallback:
    if (sl->tx_in_flight || len == 0 || !sp_handle || !rel_fn) {
        if (sl->tx_in_flight && len > 0 && sp_handle && rel_fn) r->st_tx_sp_fallbacks++;
        ior_bytes b = { (const uint8_t *)(uintptr_t)ptr, len };
        uint8_t ok = ior_win_submit_send_common(h, slot, gen, b, after);
        if (sp_handle && rel_fn) rel_fn(sp_handle);
        return ok;
    }
    if (len > r->tx_q_max) {
        if (rel_fn) rel_fn(sp_handle);
        uint32_t g = sl->gen;
        ior_win_begin_close(r, (int32_t)slot);
        ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    sl->tx_pool_id = -1;
    sl->tx_buf = (uint8_t *)(uintptr_t)ptr;
    sl->tx_cap = 0;
    sl->tx_len = (int32_t)len;
    sl->tx_off = 0;
    sl->tx_sp_handle = sp_handle;
    sl->tx_sp_rel = rel_fn;
    sl->tx_after = after;
    if (!ior_win_post_send(r, (int32_t)slot)) {
        ior_win_tx_release(r, sl);
        uint32_t g = sl->gen;
        ior_win_begin_close(r, (int32_t)slot);
        ior_win_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    return 1;
}

void goose_ior_submit_close(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return;
    if (r->slots[slot].gen != (uint32_t)gen) return;
    ior_win_begin_close(r, (int32_t)slot);
}

static int ior_win_utf8_to_wide(ior_bytes path, wchar_t **out_w) {
    *out_w = NULL;
    if (!path.data || path.len <= 0 || path.len > 32767) return 0;
    for (int64_t i = 0; i < path.len; i++) if (path.data[i] == 0) return 0;
    int need = MultiByteToWideChar(CP_UTF8, 0, (const char *)path.data, (int)path.len, NULL, 0);
    if (need <= 0) return 0;
    wchar_t *w = (wchar_t *)malloc((size_t)(need + 1) * sizeof(wchar_t));
    if (!w) return 0;
    MultiByteToWideChar(CP_UTF8, 0, (const char *)path.data, (int)path.len, w, need);
    w[need] = 0;
    *out_w = w;
    return 1;
}

int64_t goose_ior_file_open_ex(ior_bytes path, uint8_t direct, uint8_t create) {
    wchar_t *w = NULL;
    if (!ior_win_utf8_to_wide(path, &w)) return -1;
    DWORD disp = create ? OPEN_ALWAYS : OPEN_EXISTING;
    uint8_t actual_direct = direct ? 1u : 0u;
    DWORD flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | (direct ? FILE_FLAG_NO_BUFFERING : 0);
    HANDLE fh = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, disp, flags, NULL);
    if (fh == INVALID_HANDLE_VALUE && direct && GetLastError() == ERROR_INVALID_PARAMETER) {
        actual_direct = 0u;
        fh = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         NULL, disp, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, NULL);
    }
    free(w);
    if (fh == INVALID_HANDLE_VALUE) return -1;
    int fd = _open_osfhandle((intptr_t)fh, _O_RDWR | _O_BINARY);
    if (fd < 0) { CloseHandle(fh); return -1; }
    return (int64_t)(((uint64_t)(uint32_t)fd) | (actual_direct ? (1ULL << 48) : 0ULL));
}

int64_t goose_ior_file_open(ior_bytes path, uint8_t direct, uint8_t create) {
    int64_t ex = goose_ior_file_open_ex(path, direct, create);
    return ex < 0 ? -1 : (int64_t)(uint32_t)ex;
}

uint8_t goose_ior_submit_now(int64_t h) {
    return ior_get(h) ? 1 : 0;
}

uint8_t goose_ior_register_file_fd(int64_t h, int64_t fd) {
    (void)h; (void)fd;
    return 0;
}

void goose_ior_file_close(int64_t fd) {
    if (fd >= 0 && fd <= INT_MAX) {
        HANDLE fh = (HANDLE)_get_osfhandle((int)fd);
        if (fh != INVALID_HANDLE_VALUE) {
            CancelIoEx(fh, NULL);
            AcquireSRWLockExclusive(&ior_mu);
            for (int ri = 0; ri < IOR_MAX_RINGS; ri++) {
                ior_ring *r = ior_rings[ri];
                if (!r) continue;
                for (int32_t i = 0; i < r->bound_fhs_n; i++) {
                    if (r->bound_fhs[i] == fh) {
                        r->bound_fhs[i] = r->bound_fhs[--r->bound_fhs_n];
                        break;
                    }
                }
            }
            ReleaseSRWLockExclusive(&ior_mu);
        }
        _close((int)fd);
    }
}

static int ior_win_bind_file(ior_ring *r, HANDLE fh) {
    AcquireSRWLockExclusive(&ior_mu);
    for (int32_t i = 0; i < r->bound_fhs_n; i++) {
        if (r->bound_fhs[i] == fh) {
            ReleaseSRWLockExclusive(&ior_mu);
            return 1;
        }
    }
    if (r->bound_fhs_n >= IOR_WIN_MAX_BOUND_FH) {
        ReleaseSRWLockExclusive(&ior_mu);
        return 0;
    }
    if (!CreateIoCompletionPort(fh, r->iocp, (ULONG_PTR)IOR_WIN_KEY_FILE_IO, 0)) {
        ReleaseSRWLockExclusive(&ior_mu);
        return 0;
    }
    r->bound_fhs[r->bound_fhs_n++] = fh;
    ReleaseSRWLockExclusive(&ior_mu);
    return 1;
}

static uint8_t ior_win_post_file_res(ior_ring *r, int64_t ev_kind, int64_t tag, int32_t bid, int32_t res) {
    ior_win_file_res *fr = (ior_win_file_res *)malloc(sizeof(ior_win_file_res));
    if (!fr) {
        if (bid >= 0) ior_win_rx_free(r, bid);
        return 0;
    }
    fr->ev_kind = ev_kind;
    fr->tag = tag;
    fr->buf_id = (ev_kind == IOR_EV_FILE_READ && res > 0) ? bid : -1;
    fr->res = res;
    if (ev_kind == IOR_EV_FILE_READ && res <= 0 && bid >= 0) ior_win_rx_free(r, bid);
    if (!PostQueuedCompletionStatus(r->iocp, 0, (ULONG_PTR)IOR_WIN_KEY_FILE, (LPOVERLAPPED)fr)) {
        if (fr->buf_id >= 0) ior_win_rx_free(r, fr->buf_id);
        free(fr);
        return 0;
    }
    return 1;
}

uint8_t goose_ior_dir_fsync(ior_bytes dir_path) {
    wchar_t *w = NULL;
    if (!ior_win_utf8_to_wide(dir_path, &w)) return 0;
    HANDLE dh = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(w);
    if (dh == INVALID_HANDLE_VALUE) return 0;
    BOOL ok = FlushFileBuffers(dh);
    DWORD err = ok ? 0 : GetLastError();
    CloseHandle(dh);
    return (ok || err == ERROR_ACCESS_DENIED) ? 1 : 0;
}

uint8_t goose_ior_submit_file_read(int64_t h, int64_t fd, int64_t offset, int64_t len, int64_t tag) {
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX || offset < 0 || len <= 0 || offset > INT64_MAX - len) return 0;
    int32_t bid = -1;
    uint8_t *dst = NULL;
    if (r->fslab && len <= r->fslab_blk && r->fslab_free_top > 0) {
        int32_t fid = r->fslab_free[--r->fslab_free_top];
        bid = IOR_FSLAB_BID_BASE + fid;
        dst = r->fslab + (size_t)fid * (size_t)r->fslab_blk;
    } else {
        if (len > r->rx_buf_size) len = r->rx_buf_size;
        bid = ior_win_rx_alloc(r);
        if (bid < 0) return 0;
        dst = r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size;
    }
    HANDLE fh = (HANDLE)_get_osfhandle((int)fd);
    if (fh != INVALID_HANDLE_VALUE && ior_win_bind_file(r, fh)) {
        ior_win_file_io *fio = (ior_win_file_io *)calloc(1, sizeof(ior_win_file_io));
        if (fio) {
            fio->fh = fh;
            fio->buf = dst;
            fio->tag = tag;
            fio->offset = offset;
            fio->total = len;
            fio->done = 0;
            fio->buf_id = bid;
            fio->is_read = 1;
            uint64_t cur = (uint64_t)offset;
            fio->ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
            fio->ov.OffsetHigh = (DWORD)(cur >> 32);
            BOOL ok = ReadFile(fh, dst, (DWORD)len, NULL, &fio->ov);
            DWORD err = ok ? 0 : GetLastError();
            if (ok || err == ERROR_IO_PENDING) {
                r->file_io_in_flight++;
                r->st_sqes++;
                return 1;
            }
            free(fio);
            int32_t res = (err == ERROR_HANDLE_EOF) ? 0 : -1;
            return ior_win_post_file_res(r, IOR_EV_FILE_READ, tag, bid, res);
        }
    }
    int32_t res = -1;
    if (fh != INVALID_HANDLE_VALUE) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) {
            int64_t total = 0;
            res = 0;
            while (total < len) {
                ResetEvent(ev);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                uint64_t cur = (uint64_t)(offset + total);
                ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
                ov.OffsetHigh = (DWORD)(cur >> 32);
                /* Low bit suppresses IOCP packet delivery if `fh` is bound to any completion port! */
                ov.hEvent = (HANDLE)((uintptr_t)ev | (uintptr_t)1);
                DWORD got = 0;
                BOOL ok = ReadFile(fh, dst + total, (DWORD)(len - total), &got, &ov);
                if (!ok) {
                    DWORD err = GetLastError();
                    if (err == ERROR_HANDLE_EOF) break;
                    if (err == ERROR_IO_PENDING) {
                        if (!GetOverlappedResult(fh, &ov, &got, TRUE)) {
                            if (GetLastError() == ERROR_HANDLE_EOF) break;
                            res = -1;
                            break;
                        }
                    } else {
                        res = -1;
                        break;
                    }
                }
                if (got == 0) break;
                total += (int64_t)got;
                if ((total & 4095) != 0) break;
            }
            if (res == 0) res = (int32_t)total;
            CloseHandle(ev);
        }
    }
    return ior_win_post_file_res(r, IOR_EV_FILE_READ, tag, bid, res);
}

static uint8_t ior_win_submit_file_write_impl(int64_t h, int64_t fd, int64_t offset, ior_bytes data,
                                              uint8_t do_fsync, int64_t tag, int64_t fsync_tag) {
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX || offset < 0 || data.len <= 0 || !data.data ||
        data.len > IOR_TX_MAX_BYTES || offset > INT64_MAX - data.len) return 0;
    HANDLE fh = (HANDLE)_get_osfhandle((int)fd);
    int32_t res = -1;
    if (fh != INVALID_HANDLE_VALUE) {
        int32_t fid = -1;
        uint8_t *wbuf = NULL;
        if (r->fslab && data.len <= r->fslab_blk && r->fslab_free_top > 0) {
            fid = r->fslab_free[--r->fslab_free_top];
            wbuf = r->fslab + (size_t)fid * (size_t)r->fslab_blk;
        } else {
            size_t alloc_sz = ((size_t)data.len + 4095u) & ~(size_t)4095u;
            wbuf = (uint8_t *)ior_aligned_alloc(4096, alloc_sz);
        }
        if (wbuf && ior_win_bind_file(r, fh)) {
            ior_win_file_io *fio = (ior_win_file_io *)calloc(1, sizeof(ior_win_file_io));
            if (fio) {
                ior_stage_write_buf(wbuf, data.data, (size_t)data.len);
                fio->fh = fh;
                fio->buf = wbuf;
                fio->tag = tag;
                fio->fsync_tag = fsync_tag;
                fio->offset = offset;
                fio->total = data.len;
                fio->done = 0;
                fio->buf_id = fid >= 0 ? (IOR_FSLAB_BID_BASE + fid) : -1;
                fio->is_read = 0;
                fio->own_buf = fid < 0 ? 1 : 0;
                fio->do_fsync = do_fsync;
                uint64_t cur = (uint64_t)offset;
                fio->ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
                fio->ov.OffsetHigh = (DWORD)(cur >> 32);
                BOOL ok = WriteFile(fh, wbuf, (DWORD)data.len, NULL, &fio->ov);
                DWORD err = ok ? 0 : GetLastError();
                if (ok || err == ERROR_IO_PENDING) {
                    r->file_io_in_flight++;
                    r->st_sqes += do_fsync ? 2 : 1;
                    return 1;
                }
                free(fio);
                if (fid >= 0) r->fslab_free[r->fslab_free_top++] = fid;
                else ior_aligned_free(wbuf);
                uint8_t w_ok = ior_win_post_file_res(r, IOR_EV_FILE_WRITE, tag, -1, -1);
                if (do_fsync && !ior_win_post_file_res(r, IOR_EV_FILE_FSYNC, fsync_tag, -1, -1)) w_ok = 0;
                return w_ok;
            }
        }
        HANDLE ev = wbuf ? CreateEventW(NULL, TRUE, FALSE, NULL) : NULL;
        if (wbuf && ev) {
            ior_stage_write_buf(wbuf, data.data, (size_t)data.len);
            int64_t total = 0;
            res = 0;
            while (total < data.len) {
                ResetEvent(ev);
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                uint64_t cur = (uint64_t)(offset + total);
                ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
                ov.OffsetHigh = (DWORD)(cur >> 32);
                ov.hEvent = (HANDLE)((uintptr_t)ev | (uintptr_t)1);
                DWORD wrote = 0;
                BOOL ok = WriteFile(fh, wbuf + total, (DWORD)(data.len - total), &wrote, &ov);
                if (!ok) {
                    if (GetLastError() == ERROR_IO_PENDING) {
                        if (!GetOverlappedResult(fh, &ov, &wrote, TRUE)) { res = -1; break; }
                    } else {
                        res = -1;
                        break;
                    }
                }
                if (wrote == 0) { res = -1; break; }
                total += (int64_t)wrote;
            }
            if (res == 0) res = (int32_t)total;
        }
        if (ev) CloseHandle(ev);
        if (fid >= 0) r->fslab_free[r->fslab_free_top++] = fid;
        else ior_aligned_free(wbuf);
    }
    uint8_t w_ok = ior_win_post_file_res(r, IOR_EV_FILE_WRITE, tag, -1, res);
    if (do_fsync) {
        int32_t fres = (res == data.len && fh != INVALID_HANDLE_VALUE && FlushFileBuffers(fh)) ? 0 : -1;
        if (!ior_win_post_file_res(r, IOR_EV_FILE_FSYNC, fsync_tag, -1, fres)) w_ok = 0;
    }
    return w_ok;
}

uint8_t goose_ior_submit_file_write(int64_t h, int64_t fd, int64_t offset, ior_bytes data, int64_t tag) {
    return ior_win_submit_file_write_impl(h, fd, offset, data, 0, tag, 0);
}

uint8_t goose_ior_submit_file_write_sync(int64_t h, int64_t fd, int64_t offset, ior_bytes data,
                                         uint8_t datasync, int64_t write_tag, int64_t fsync_tag) {
    (void)datasync;
    return ior_win_submit_file_write_impl(h, fd, offset, data, 1, write_tag, fsync_tag);
}

uint8_t goose_ior_submit_file_fsync(int64_t h, int64_t fd, uint8_t datasync, int64_t tag) {
    (void)datasync;
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX) return 0;
    HANDLE fh = (HANDLE)_get_osfhandle((int)fd);
    int32_t res = (fh != INVALID_HANDLE_VALUE && FlushFileBuffers(fh)) ? 0 : -1;
    return ior_win_post_file_res(r, IOR_EV_FILE_FSYNC, tag, -1, res);
}

uint8_t goose_ior_submit_timeout(int64_t h, int64_t timeout_ms, int64_t tag) {
    ior_ring *r = ior_get(h);
    if (!r || timeout_ms < 0) return 0;
    for (int i = 0; i < IOR_MAX_TIMERS; i++) {
        if (!r->timers[i].active) {
            r->timers[i].active = 1;
            r->timers[i].tag = tag;
            r->timers[i].deadline_ms = ior_now_ms() + (uint64_t)timeout_ms;
            return 1;
        }
    }
    return 0;
}

int64_t goose_ior_wake_fd(int64_t h) { (void)h; return -1; }

void goose_ior_wake(int64_t h) {
    AcquireSRWLockShared(&ior_mu);
    ior_ring *r = ior_get(h);
    if (r && r->iocp) PostQueuedCompletionStatus(r->iocp, 0, (ULONG_PTR)IOR_WIN_KEY_WAKE, NULL);
    ReleaseSRWLockShared(&ior_mu);
}

int64_t goose_ior_backend(int64_t h) {
    return ior_get(h) ? IOR_BE_IOCP : 0;
}

static void ior_win_drain_q(ior_ring *r,
                            gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                            gs_rref ev_aux, gs_rref ev_lens, int64_t *nev) {
    if (r->q_count <= 0) return;
    for (int32_t i = 0; i < r->q_count; i++) {
        ior_push_i64(ev_kinds, r->q[i].k);
        ior_push_i64(ev_slots, r->q[i].s);
        ior_push_i64(ev_gens, r->q[i].g);
        ior_push_i64(ev_aux, r->q[i].a);
        ior_push_i64(ev_lens, r->q[i].l);
        (*nev)++;
    }
    r->q_count = 0;
}

static void ior_win_adopt_client(ior_ring *r, SOCKET cfd,
                                 gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                                 gs_rref ev_aux, gs_rref ev_lens, int64_t *nev) {
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    int32_t sidx = ior_win_slot_alloc(r);
    if (sidx < 0) { closesocket(cfd); return; }
    if (!CreateIoCompletionPort((HANDLE)cfd, r->iocp, (ULONG_PTR)IOR_WIN_KEY_SOCKET, 0)) {
        ior_win_slot_free(r, sidx);
        closesocket(cfd);
        return;
    }
    ior_win_slot *sl = &r->slots[sidx];
    sl->sock = cfd;
    sl->state = IOR_SLOT_ACTIVE;
    /* Guard `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` with `XP1_IFS_HANDLES` (KB2568167) to prevent LSP double-completion! */
    WSAPROTOCOL_INFOW pi;
    int plen = (int)sizeof(pi);
    sl->skip_sync = (getsockopt(cfd, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &plen) == 0 &&
                     (pi.dwServiceFlags1 & XP1_IFS_HANDLES) != 0 &&
                     SetFileCompletionNotificationModes(
                         (HANDLE)cfd, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE)) ? 1 : 0;
    r->active_slots++;
    sl->gen = ++r->next_gen;
    sl->rx_in_flight = 0;
    sl->tx_in_flight = 0;
    sl->tx_after = IOR_AFTER_NONE;
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    if (!ior_win_post_recv(r, sidx)) {
        ior_win_begin_close(r, sidx);
        return;
    }
    ior_push_i64(ev_kinds, IOR_EV_ACCEPT);
    ior_push_i64(ev_slots, sidx);
    ior_push_i64(ev_gens, sl->gen);
    ior_push_i64(ev_aux, (int64_t)cfd);
    ior_push_i64(ev_lens, 0);
    (*nev)++;
    /* Drain any synchronous RECV queued by `ior_win_post_recv` strictly AFTER `IOR_EV_ACCEPT`! */
    ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, nev);
}

int64_t goose_ior_wait(int64_t h, gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                       gs_rref ev_aux, gs_rref ev_lens, int64_t timeout_ms) {
    ior_ring *r = ior_get(h);
    if (!r) return -1;
    int64_t nev = 0;
    ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
    AcquireSRWLockShared(&ior_mu);
    if (r->owns_listener && r->listener && r->listener->active && !r->listener->stopped) {
        for (int i = 0; i < IOR_WIN_ACCEPT_POOL; i++) {
            if (!r->listener->accepts[i].in_flight) ior_win_post_accept(r->listener, &r->listener->accepts[i]);
        }
    }
    for (int k = 0; k < r->n_extra_listeners; k++) {
        ior_win_listener *el = r->extra_listeners[k];
        if ((r->owns_extra_mask & (uint8_t)(1u << k)) && el && el->active && !el->stopped) {
            for (int i = 0; i < IOR_WIN_ACCEPT_POOL; i++) {
                if (!el->accepts[i].in_flight) ior_win_post_accept(el, &el->accepts[i]);
            }
        }
    }
    ReleaseSRWLockShared(&ior_mu);

    uint64_t now = ior_now_ms();
    DWORD wait_ms = timeout_ms < 0 ? INFINITE : (DWORD)(timeout_ms > 60000 ? 60000 : timeout_ms);
    for (int i = 0; i < IOR_MAX_TIMERS; i++) {
        if (!r->timers[i].active) continue;
        if (r->timers[i].deadline_ms <= now) {
            r->timers[i].active = 0;
            ior_push_i64(ev_kinds, IOR_EV_TIMEOUT);
            ior_push_i64(ev_slots, r->timers[i].tag);
            ior_push_i64(ev_gens, 0);
            ior_push_i64(ev_aux, 0);
            ior_push_i64(ev_lens, 0);
            nev++;
        } else {
            uint64_t rem = r->timers[i].deadline_ms - now;
            if (rem > 60000ULL) rem = 60000ULL;
            if (wait_ms == INFINITE || rem < (uint64_t)wait_ms) wait_ms = (DWORD)rem;
        }
    }
    if (nev > 0) wait_ms = 0;

    OVERLAPPED_ENTRY entries[256];
    ULONG removed = 0;
    r->st_syscalls++;
    BOOL ok = GetQueuedCompletionStatusEx(r->iocp, entries, 256, &removed, wait_ms, FALSE);
    if (!ok) {
        if (GetLastError() == WAIT_TIMEOUT) {
            uint64_t now2 = ior_now_ms();
            for (int i = 0; i < IOR_MAX_TIMERS; i++) {
                if (r->timers[i].active && r->timers[i].deadline_ms <= now2) {
                    r->timers[i].active = 0;
                    ior_push_i64(ev_kinds, IOR_EV_TIMEOUT);
                    ior_push_i64(ev_slots, r->timers[i].tag);
                    ior_push_i64(ev_gens, 0);
                    ior_push_i64(ev_aux, 0);
                    ior_push_i64(ev_lens, 0);
                    nev++;
                }
            }
        }
        return nev;
    }
    r->st_cqes += (int64_t)removed;

    for (ULONG i = 0; i < removed; i++) {
        ULONG_PTR key = entries[i].lpCompletionKey;
        LPOVERLAPPED ov = entries[i].lpOverlapped;
        DWORD nbytes = entries[i].dwNumberOfBytesTransferred;
        if (key == IOR_WIN_KEY_WAKE) {
            ior_push_i64(ev_kinds, IOR_EV_WAKE);
            ior_push_i64(ev_slots, -1);
            ior_push_i64(ev_gens, 0);
            ior_push_i64(ev_aux, 0);
            ior_push_i64(ev_lens, 0);
            nev++;
            continue;
        }
        if (key == IOR_WIN_KEY_FILE_IO && ov) {
            ior_win_file_io *fio = (ior_win_file_io *)ov;
            if (r->file_io_in_flight > 0) r->file_io_in_flight--;
            ULONG_PTR st = entries[i].Internal;
            int is_eof = ((uint32_t)st == 0xC0000011u); /* STATUS_END_OF_FILE */
            int ok_st = (st == 0);
            if (ok_st && nbytes > 0) {
                fio->done += (int64_t)nbytes;
                int more = (fio->done < fio->total) && (!fio->is_read || (fio->done & 4095) == 0);
                if (more) {
                    memset(&fio->ov, 0, sizeof(OVERLAPPED));
                    uint64_t cur = (uint64_t)(fio->offset + fio->done);
                    fio->ov.Offset = (DWORD)(cur & 0xFFFFFFFFULL);
                    fio->ov.OffsetHigh = (DWORD)(cur >> 32);
                    BOOL rok = fio->is_read
                        ? ReadFile(fio->fh, fio->buf + fio->done, (DWORD)(fio->total - fio->done), NULL, &fio->ov)
                        : WriteFile(fio->fh, fio->buf + fio->done, (DWORD)(fio->total - fio->done), NULL, &fio->ov);
                    DWORD rerr = rok ? 0 : GetLastError();
                    if (rok || rerr == ERROR_IO_PENDING) {
                        r->file_io_in_flight++;
                        continue;
                    }
                    if (!(fio->is_read && rerr == ERROR_HANDLE_EOF)) ok_st = 0;
                }
            }
            if (fio->is_read) {
                int64_t res = (ok_st || is_eof) ? fio->done : -1;
                int64_t bid_out = (res > 0) ? fio->buf_id : -1;
                if (res <= 0 && fio->buf_id >= 0) ior_win_rx_free(r, fio->buf_id);
                ior_push_i64(ev_kinds, IOR_EV_FILE_READ);
                ior_push_i64(ev_slots, fio->tag);
                ior_push_i64(ev_gens, 0);
                ior_push_i64(ev_aux, bid_out);
                ior_push_i64(ev_lens, res);
                nev++;
            } else {
                int64_t res = (ok_st && fio->done == fio->total) ? fio->done : -1;
                if (fio->buf_id >= 0) ior_win_rx_free(r, fio->buf_id);
                else if (fio->own_buf && fio->buf) ior_aligned_free(fio->buf);
                ior_push_i64(ev_kinds, IOR_EV_FILE_WRITE);
                ior_push_i64(ev_slots, fio->tag);
                ior_push_i64(ev_gens, 0);
                ior_push_i64(ev_aux, -1);
                ior_push_i64(ev_lens, res);
                nev++;
                if (fio->do_fsync) {
                    int64_t fres = (res == fio->total && FlushFileBuffers(fio->fh)) ? 0 : -1;
                    ior_push_i64(ev_kinds, IOR_EV_FILE_FSYNC);
                    ior_push_i64(ev_slots, fio->fsync_tag);
                    ior_push_i64(ev_gens, 0);
                    ior_push_i64(ev_aux, -1);
                    ior_push_i64(ev_lens, fres);
                    nev++;
                }
            }
            free(fio);
            continue;
        }
        if (key == IOR_WIN_KEY_FILE && ov) {
            ior_win_file_res *fr = (ior_win_file_res *)ov;
            ior_push_i64(ev_kinds, fr->ev_kind);
            ior_push_i64(ev_slots, fr->tag);
            ior_push_i64(ev_gens, 0);
            ior_push_i64(ev_aux, fr->buf_id);
            ior_push_i64(ev_lens, fr->res);
            free(fr);
            nev++;
            continue;
        }
        if (key == IOR_WIN_KEY_HANDOFF) {
            SOCKET cfd = (SOCKET)(uintptr_t)ov;
            ior_win_adopt_client(r, cfd, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
            continue;
        }
        if (key == IOR_WIN_KEY_ACCEPT && ov) {
            ior_win_accept_ctx *ac = (ior_win_accept_ctx *)ov;
            ior_win_listener *lst = ac->lst ? ac->lst : r->listener;
            if (!lst) { continue; }
            ac->in_flight = 0;
            SOCKET cfd = ac->accept_sock;
            ac->accept_sock = INVALID_SOCKET;
            AcquireSRWLockShared(&ior_mu);
            SOCKET lsock = lst->listen_sock;
            int can_accept = (lst->active && !lst->stopped && lsock != INVALID_SOCKET);
            BOOL aok = (can_accept && entries[i].Internal == 0 && cfd != INVALID_SOCKET);
            if (can_accept) ior_win_post_accept(lst, ac);
            if (!aok) {
                ReleaseSRWLockShared(&ior_mu);
                if (cfd != INVALID_SOCKET) closesocket(cfd);
                continue;
            }
            setsockopt(cfd, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT,
                       (const char *)&lsock, sizeof(lsock));
            int adopt_local = 0;
            LONG nw = lst->n_workers;
            ior_ring *target = r;
            if (nw > 1) {
                ULONG idx = ((ULONG)InterlockedIncrement(&lst->rr) - 1u) % (ULONG)nw;
                target = lst->workers[idx];
            }
            if (!target || target == r) {
                adopt_local = 1;
            } else {
                if (!PostQueuedCompletionStatus(target->iocp, 0, (ULONG_PTR)IOR_WIN_KEY_HANDOFF,
                                                (LPOVERLAPPED)(uintptr_t)cfd)) {
                    closesocket(cfd);
                }
            }
            ReleaseSRWLockShared(&ior_mu);
            if (adopt_local) {
                ior_win_adopt_client(r, cfd, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
            }
            continue;
        }
        if (key == IOR_WIN_KEY_SOCKET && ov) {
            ior_win_ov *wov = (ior_win_ov *)ov;
            int32_t sidx = wov->slot;
            if (sidx < 0 || sidx >= r->max_slots) continue;
            ior_win_slot *sl = &r->slots[sidx];
            if (wov->op == IOR_WIN_OP_RECV) {
                sl->rx_in_flight = 0;
                int32_t bid = wov->buf_id;
                if (sl->state != IOR_SLOT_ACTIVE || sl->gen != wov->gen ||
                    entries[i].Internal != 0 || nbytes == 0) {
                    ior_win_rx_free(r, bid);
                    if (sl->state == IOR_SLOT_ACTIVE && sl->gen == wov->gen) {
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else if (sl->state == IOR_SLOT_CLOSING && !sl->rx_in_flight && !sl->tx_in_flight) {
                        ior_win_slot_free(r, sidx);
                    }
                    continue;
                }
                ior_push_i64(ev_kinds, IOR_EV_RECV);
                ior_push_i64(ev_slots, sidx);
                ior_push_i64(ev_gens, sl->gen);
                ior_push_i64(ev_aux, bid);
                ior_push_i64(ev_lens, (int64_t)nbytes);
                nev++;
            } else if (wov->op == IOR_WIN_OP_SEND) {
                sl->tx_in_flight = 0;
                if (sl->state != IOR_SLOT_ACTIVE || sl->gen != wov->gen ||
                    entries[i].Internal != 0 || nbytes == 0) {
                    ior_win_tx_release(r, sl);
                    if (sl->state == IOR_SLOT_ACTIVE && sl->gen == wov->gen) {
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else if (sl->state == IOR_SLOT_CLOSING && !sl->rx_in_flight && !sl->tx_in_flight) {
                        ior_win_slot_free(r, sidx);
                    }
                    continue;
                }
                sl->tx_off += (int32_t)nbytes;
                if (sl->tx_off < sl->tx_len) {
                    if (!ior_win_post_send(r, sidx)) {
                        ior_win_tx_release(r, sl);
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else {
                        ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                    }
                    continue;
                }
                /* If more data was queued while this send was in flight, release old buf & send queued next! */
                int32_t sent_bytes = sl->tx_len;
                ior_win_tx_release(r, sl);
                if (sl->tx_sp_qn > 0 && sl->tx_sp_q) {
                    ior_sp_entry e = sl->tx_sp_q[sl->tx_sp_qh];
                    sl->tx_sp_qh = (uint8_t)((sl->tx_sp_qh + 1u) % IOR_TX_SP_QCAP);
                    sl->tx_sp_qn--;
                    sl->tx_sp_q_bytes -= e.len;
                    sl->tx_pool_id = -1;
                    sl->tx_buf = e.ptr; sl->tx_cap = 0; sl->tx_len = e.len; sl->tx_off = 0;
                    sl->tx_sp_handle = e.handle; sl->tx_sp_rel = e.rel;
                    if (e.after > sl->tx_after) sl->tx_after = e.after;
                    if (!ior_win_post_send(r, sidx)) {
                        ior_win_tx_release(r, sl);
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else {
                        ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                    }
                    continue;
                }
                if (sl->tx_q_len > 0) {
                    sl->tx_buf = sl->tx_q; sl->tx_cap = sl->tx_q_cap; sl->tx_len = sl->tx_q_len; sl->tx_off = 0;
                    sl->tx_pool_id = -1;
                    sl->tx_q = NULL; sl->tx_q_cap = 0; sl->tx_q_len = 0;
                    if (sl->tx_q_has_after) {
                        if (sl->tx_q_after > sl->tx_after) sl->tx_after = sl->tx_q_after;
                        sl->tx_q_has_after = 0;
                    }
                    if (!ior_win_post_send(r, sidx)) {
                        ior_win_tx_release(r, sl);
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else {
                        ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                    }
                    continue;
                }
                uint8_t after = (sl->tx_q_has_after && sl->tx_q_after > sl->tx_after) ? sl->tx_q_after : sl->tx_after;
                sl->tx_after = IOR_AFTER_NONE;
                sl->tx_q_has_after = 0;
                if (after == IOR_AFTER_RECV) {
                    if (!sl->rx_in_flight && !ior_win_post_recv(r, sidx)) {
                        uint32_t g = sl->gen;
                        ior_win_begin_close(r, sidx);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, sidx);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    } else {
                        ior_win_drain_q(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                    }
                } else if (after == IOR_AFTER_CLOSE) {
                    uint32_t g = sl->gen;
                    ior_win_begin_close(r, sidx);
                    ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                    ior_push_i64(ev_slots, sidx);
                    ior_push_i64(ev_gens, g);
                    ior_push_i64(ev_aux, 0);
                    ior_push_i64(ev_lens, 0);
                    nev++;
                } else {
                    ior_push_i64(ev_kinds, IOR_EV_SEND_DONE);
                    ior_push_i64(ev_slots, sidx);
                    ior_push_i64(ev_gens, sl->gen);
                    ior_push_i64(ev_aux, 0);
                    ior_push_i64(ev_lens, sent_bytes);
                    nev++;
                }
            }
        }
    }
    return nev;
}

/* Stage 45B (`CP-030`): Outbound non-blocking connect adopting socket directly into IOCP ring.
   Returns packed `((int64_t)gen << 32) | (uint32_t)slot`, or `-1` on failure. */
int64_t goose_ior_connect(int64_t h, ior_bytes host, int64_t port, int64_t timeout_ms) {
    ior_ring *r = ior_get(h);
    if (!r || !host.data || host.len <= 0 || host.len >= 256 || port <= 0 || port > 65535) return -1;
    if (memchr(host.data, 0, (size_t)host.len) != NULL) return -1;
    char hbuf[256];
    memcpy(hbuf, host.data, (size_t)host.len);
    hbuf[host.len] = '\0';
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;

    SOCKET cfd = INVALID_SOCKET;
    int64_t ms_clamped = timeout_ms > 0 ? (timeout_ms > 60000 ? 60000 : timeout_ms) : 5000;
    ULONGLONG deadline = GetTickCount64() + (ULONGLONG)ms_clamped;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        ULONGLONG now_ms = GetTickCount64();
        if (now_ms >= deadline) break;
        ULONGLONG rem_ms = deadline - now_ms;
        SOCKET s = WSASocketW(ai->ai_family, ai->ai_socktype, ai->ai_protocol, NULL, 0, WSA_FLAG_OVERLAPPED);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, ai->ai_addr, (int)ai->ai_addrlen);
        if (rc == 0) { cfd = s; break; }
        int err = WSAGetLastError();
        if (err == WSAEWOULDBLOCK || err == WSAEINPROGRESS) {
            fd_set wfds, efds;
            FD_ZERO(&wfds); FD_ZERO(&efds);
            FD_SET(s, &wfds); FD_SET(s, &efds);
            struct timeval tv;
            tv.tv_sec = (long)(rem_ms / 1000ULL);
            tv.tv_usec = (long)((rem_ms % 1000ULL) * 1000ULL);
            int sel = select(0, NULL, &wfds, &efds, &tv);
            int soerr = 0; int slen = (int)sizeof(soerr);
            if (sel > 0 && FD_ISSET(s, &wfds) && getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&soerr, &slen) == 0 && soerr == 0) {
                cfd = s; break;
            }
        }
        closesocket(s);
    }
    freeaddrinfo(res);
    if (cfd == INVALID_SOCKET) return -1;

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    int32_t sidx = ior_win_slot_alloc(r);
    if (sidx < 0) { closesocket(cfd); return -1; }
    if (!CreateIoCompletionPort((HANDLE)cfd, r->iocp, (ULONG_PTR)IOR_WIN_KEY_SOCKET, 0)) {
        ior_win_slot_free(r, sidx);
        closesocket(cfd);
        return -1;
    }
    ior_win_slot *sl = &r->slots[sidx];
    sl->sock = cfd;
    sl->state = IOR_SLOT_ACTIVE;
    WSAPROTOCOL_INFOW pi;
    int plen = (int)sizeof(pi);
    sl->skip_sync = (getsockopt(cfd, SOL_SOCKET, SO_PROTOCOL_INFOW, (char *)&pi, &plen) == 0 &&
                     (pi.dwServiceFlags1 & XP1_IFS_HANDLES) != 0 &&
                     SetFileCompletionNotificationModes(
                         (HANDLE)cfd, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE)) ? 1 : 0;
    r->active_slots++;
    r->next_gen = (r->next_gen >= 0x7FFFFFFEu) ? 1u : (r->next_gen + 1u);
    sl->gen = r->next_gen;
    sl->rx_in_flight = 0;
    sl->tx_in_flight = 0;
    sl->tx_after = IOR_AFTER_NONE;
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    return (int64_t)((((uint64_t)sl->gen) << 32) | (uint64_t)(uint32_t)sidx);
}

uint8_t goose_ior_set_keep_fd(int64_t h, uint8_t on) { (void)h; (void)on; return 0; }
uint8_t goose_ior_promote_recv(int64_t h, int64_t slot, int64_t gen) { (void)h; (void)slot; (void)gen; return 1; }

int64_t goose_ior_enable_ktls_ex(int64_t h, int64_t slot, int64_t gen, uint8_t is_tx,
                                 ior_bytes key, ior_bytes iv, ior_bytes salt, ior_bytes rec_seq) {
    (void)h; (void)slot; (void)gen; (void)is_tx;
    (void)key; (void)iv; (void)salt; (void)rec_seq;
    return -1;
}

uint8_t goose_ior_enable_ktls(int64_t h, int64_t slot, int64_t gen, uint8_t is_tx,
                              ior_bytes key, ior_bytes iv, ior_bytes salt, ior_bytes rec_seq) {
    return goose_ior_enable_ktls_ex(h, slot, gen, is_tx, key, iv, salt, rec_seq) == 0 ? 1 : 0;
}

uint8_t goose_ior_send_tls_ctrl(int64_t h, int64_t slot, int64_t gen, int64_t rec_type, ior_bytes data) {
    (void)h; (void)slot; (void)gen; (void)rec_type; (void)data;
    return 0;
}

/* ============================================================================
   LINUX TRUE COMPLETION IO_URING PROACTOR (+ EPOLL & POSIX POLL FALLBACKS)
   ============================================================================ */
#else

#include <pthread.h>
static pthread_mutex_t ior_mu = PTHREAD_MUTEX_INITIALIZER;

/* 64-bit user_data encoding for io_uring SQEs:
   bits  0..3  (4b): op tag
   bits  4..27 (24b): slot / op index
   bits 28..63 (36b): generation / tag */
#define IOR_UD_NONE    0u
#define IOR_UD_ACCEPT  1u
#define IOR_UD_RECV    2u
#define IOR_UD_SEND    3u
#define IOR_UD_CLOSE   4u
#define IOR_UD_WAKE    5u
#define IOR_UD_FILE    6u
#define IOR_UD_TIMEOUT 7u

static inline uint64_t ior_pack_ud(uint32_t op, uint32_t slot, uint64_t gen) {
    return ((uint64_t)(op & 0xFu)) |
           (((uint64_t)(slot & 0xFFFFFFu)) << 4) |
           ((gen & 0xFFFFFFFFFULL) << 28);
}

static inline int32_t ior_net_buf_count(int32_t rx_bufs) {
    int32_t fbufs = rx_bufs / 4;
    if (fbufs > IOR_MAX_FILEOPS) fbufs = IOR_MAX_FILEOPS;
    if (fbufs < 4) fbufs = 4;
    return rx_bufs - fbufs;
}

#ifdef IOR_HAS_URING_PROACTOR
typedef struct {
    int ring_fd;
    int enter_fd;
    uint32_t enter_flags;
    uint8_t  ring_fd_reg;
    void *sq_ptr; size_t sq_sz;
    void *cq_ptr; size_t cq_sz;
    struct io_uring_sqe *sqes; size_t sqes_sz;
    uint32_t *sq_head;
    uint32_t *sq_tail;
    uint32_t *sq_mask;
    uint32_t *sq_array;
    uint32_t *cq_head;
    uint32_t *cq_tail;
    uint32_t *cq_mask;
    struct io_uring_cqe *cqes;
    uint32_t sq_entries;
    /* Provided buffer ring (bgid 0). */
    struct io_uring_buf_ring *pbuf;
    size_t pbuf_sz;
    uint32_t pbuf_mask;
    uint16_t pbuf_tail;
    uint16_t pbuf_dirty;
    uint8_t  no_sqarray;
    uint8_t  multishot_recv;
    uint8_t  poll_first;
    uint8_t  confined;
} ior_uring_hw;
#endif

typedef struct {
    int      fd;          /* non-direct fd (epoll/poll fallback, connect, or keep_fd TLS slot) */
    uint8_t  state;
    uint8_t  rx_in_flight;
    uint8_t  rx_multishot;
    uint8_t  rx_promoted; /* 0 = oneshot RECV (2-SQE Churn / TLS hs), 1 = RECV_MULTISHOT keep-alive */
    uint8_t  from_keep_fd;
    uint8_t  ktls_rx;
    uint8_t  ktls_tx;
    uint8_t  tx_in_flight;
    uint8_t  tx_linked;   /* 1 when active SEND was linked via IOSQE_IO_LINK */
    uint8_t  tx_after;
    uint8_t  tx_q_after;
    uint8_t  tx_q_has_after;
    uint8_t  close_pending;
    uint8_t  emit_close;
    uint8_t  recv_rearm;
    uint8_t  want_write;  /* epoll/poll fallback */
    uint32_t gen;
    int32_t  tx_pool_id;
    uint8_t *tx_buf;
    int32_t  tx_cap;
    int32_t  tx_len;
    int32_t  tx_off;
    uint64_t tx_sp_handle;
    void   (*tx_sp_rel)(uint64_t);
    ior_sp_entry *tx_sp_q;   /* lazily allocated out-of-line: saves ~20+ MiB RSS at 65k slots */
    uint8_t  tx_sp_qh;
    uint8_t  tx_sp_qn;
    int32_t  tx_sp_q_bytes;
    uint8_t *tx_q;
    int32_t  tx_q_cap;
    int32_t  tx_q_len;
} ior_posix_slot;

#define IOR_FOP_READ  0u
#define IOR_FOP_WRITE 1u
#define IOR_FOP_FSYNC 2u

typedef struct {
    int64_t  tag;
    int64_t  off;
    int32_t  buf_id;
    int      fd;
    void    *wbuf;
    uint8_t  kind;
    uint8_t  active;
} ior_file_slot;

typedef struct {
    int64_t  tag;
    uint64_t deadline_ms;
    uint8_t  active;
#ifdef IOR_HAS_URING_PROACTOR
    struct __kernel_timespec ts;
#endif
} ior_timer_slot;

typedef struct {
    int             backend;
    int             listen_fd;
    int             extra_listen_fds[IOR_MAX_LISTENERS - 1];
    int             n_extra_listeners;
    int             wake_fd;
    int             wake_wfd;     /* POSIX self-pipe write end (non-Linux) */
    uint64_t        wake_buf;
    int32_t         max_slots;
    int32_t         rx_bufs;
    int32_t         rx_buf_size;
    uint8_t        *rx_slab;
    int32_t        *rx_free;
    int32_t         rx_free_top;
    ior_posix_slot *slots;
    int32_t        *slot_free;    /* fallback only */
    int32_t         slot_free_top;
    int32_t         active_slots;
    int32_t         tx_q_max;
    uint32_t        next_gen;
    ior_tx_pool     tx_pool;
    uint8_t        *fslab;
    int32_t        *fslab_free;
    int32_t         fslab_free_top;
    int32_t         fslab_bufs;
    int32_t         fslab_blk;
    int             fslab_registered;
    ior_file_slot   file_ops[IOR_MAX_FILEOPS];
    ior_timer_slot  timers[IOR_MAX_TIMERS];
    ior_ev_item    *q;
    int32_t         q_count;
    int32_t         q_cap;
    struct pollfd  *poll_fds;
    int32_t        *poll_map;
    int32_t         poll_cap;
#ifdef IOR_HAS_URING_PROACTOR
    ior_uring_hw    u;
    uint8_t         accept_armed_mask;
    uint8_t         accept_rearm_mask;
    int             any_recv_rearm;
    int             any_close_rearm;
    int32_t         recv_rearm_q[1024];
    int32_t         recv_rearm_n;
    int             recv_rearm_ovf;
    int32_t         close_rearm_q[1024];
    int32_t         close_rearm_n;
    int             close_rearm_ovf;
    int32_t         connect_slot_base;
    int             alloc_range_set;
    int             fixed_disk_fd;
    int32_t         fixed_disk_slot;
    uint8_t         keep_fd;
#endif
#ifdef __linux__
    int             epfd;
#endif
    int64_t         st_sqes;
    int64_t         st_cqes;
    int64_t         st_syscalls;
    int64_t         st_tx_pool_hits;
    int64_t         st_tx_heap_fallbacks;
    int64_t         st_enobufs;
    int64_t         st_tx_sp_queued;
    int64_t         st_tx_sp_fallbacks;
} ior_ring;

static ior_ring *ior_rings[IOR_MAX_RINGS];

static ior_ring *ior_get(int64_t h) {
    if (h < 1 || h > IOR_MAX_RINGS) return NULL;
    return ior_rings[h - 1];
}

static void ior_q_push(ior_ring *r, int64_t k, int64_t s, int64_t g, int64_t a, int64_t l) {
    ior_evq_push(&r->q, &r->q_count, &r->q_cap, k, s, g, a, l);
}

static int32_t ior_rx_alloc(ior_ring *r) {
    if (r->rx_free_top <= 0) return -1;
    return r->rx_free[--r->rx_free_top];
}

static void ior_rx_free_local(ior_ring *r, int64_t bid) {
    if (bid >= IOR_FSLAB_BID_BASE) {
        int64_t fid = bid - IOR_FSLAB_BID_BASE;
        if (r->fslab && fid >= 0 && fid < (int64_t)r->fslab_bufs && r->fslab_free_top < r->fslab_bufs)
            r->fslab_free[r->fslab_free_top++] = (int32_t)fid;
        return;
    }
    if (bid < 0 || bid >= (int64_t)r->rx_bufs || r->rx_free_top >= r->rx_bufs) return;
    r->rx_free[r->rx_free_top++] = (int32_t)bid;
}

static void ior_posix_tx_release(ior_ring *r, ior_posix_slot *sl) {
    if (ior_tx_sp_release(&sl->tx_sp_handle, &sl->tx_sp_rel, &sl->tx_pool_id,
                          &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off)) return;
    ior_tx_pool_release(&r->tx_pool, &sl->tx_pool_id, &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off);
}

static int ior_posix_tx_load(ior_ring *r, ior_posix_slot *sl, const uint8_t *src, int64_t len) {
    return ior_tx_pool_load(&r->tx_pool, &r->st_tx_pool_hits, &r->st_tx_heap_fallbacks,
                            &sl->tx_pool_id, &sl->tx_buf, &sl->tx_cap, &sl->tx_len, &sl->tx_off, src, len);
}

static int ior_set_nb(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    return fl >= 0 && fcntl(fd, F_SETFL, fl | O_NONBLOCK) == 0;
}

#ifdef IOR_HAS_URING_PROACTOR
static inline uint32_t ior_u_pending(ior_uring_hw *u) {
    uint32_t head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
    return *u->sq_tail - head;
}

static inline void ior_u_pbuf_flush(ior_uring_hw *u) {
    if (u->pbuf_dirty) {
        atomic_store_explicit((_Atomic uint16_t *)&u->pbuf->tail, u->pbuf_tail, memory_order_release);
        u->pbuf_dirty = 0;
    }
}

static inline void ior_u_pbuf_push(ior_ring *r, uint16_t bid) {
    ior_uring_hw *u = &r->u;
    struct io_uring_buf *b = &u->pbuf->bufs[u->pbuf_tail & u->pbuf_mask];
    b->addr = (uint64_t)(uintptr_t)(r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size);
    b->len = (uint32_t)r->rx_buf_size;
    b->bid = bid;
    u->pbuf_tail++;
    u->pbuf_dirty = 1;
}

static void ior_u_flush(ior_uring_hw *u) {
    ior_u_pbuf_flush(u);
    for (;;) {
        uint32_t n = ior_u_pending(u);
        if (n == 0) return;
        int rc = (int)syscall(__NR_io_uring_enter, u->enter_fd, n, 0,
                              u->enter_flags | IORING_ENTER_GETEVENTS, NULL, 0);
        if (rc >= 0 || errno != EINTR) return;
    }
}

static int ior_u_reserve_sqes(ior_uring_hw *u, uint32_t count, uint32_t *out_tail) {
    uint32_t head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
    uint32_t tail = *u->sq_tail;
    if (u->sq_entries - (tail - head) < count + 2u) {
        ior_u_flush(u);
        head = atomic_load_explicit((_Atomic uint32_t *)u->sq_head, memory_order_acquire);
        if (u->sq_entries - (tail - head) < count) return 0;
    }
    *out_tail = tail;
    return 1;
}

static inline struct io_uring_sqe *ior_u_at(ior_uring_hw *u, uint32_t tail_pos) {
    uint32_t idx = tail_pos & *u->sq_mask;
    struct io_uring_sqe *sqe = &u->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    if (!u->no_sqarray) u->sq_array[idx] = idx;
    return sqe;
}

static inline void ior_u_commit(ior_uring_hw *u, uint32_t new_tail) {
    atomic_store_explicit((_Atomic uint32_t *)u->sq_tail, new_tail, memory_order_release);
}

static int ior_u_arm_accept_idx(ior_ring *r, int li) {
    int lfd = (li == 0) ? r->listen_fd
              : (li > 0 && li < IOR_MAX_LISTENERS ? r->extra_listen_fds[li - 1] : -1);
    if (lfd < 0) return 0;
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, 1, &t)) return 0;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
    sqe->opcode = IORING_OP_ACCEPT;
    sqe->fd = lfd;
    sqe->ioprio = IORING_ACCEPT_MULTISHOT;
    sqe->file_index = r->keep_fd ? 0u : IORING_FILE_INDEX_ALLOC;
    sqe->user_data = ior_pack_ud(IOR_UD_ACCEPT, (uint32_t)li, 0);
    ior_u_commit(&r->u, t + 1);
    uint8_t bit = (uint8_t)(1u << li);
    r->accept_armed_mask |= bit;
    r->accept_rearm_mask &= (uint8_t)(~bit);
    return 1;
}

static int ior_u_arm_accept(ior_ring *r) {
    return ior_u_arm_accept_idx(r, 0);
}

static int ior_u_arm_wake(ior_ring *r) {
    if (r->wake_fd < 0) return 0;
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, 1, &t)) return 0;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = r->wake_fd;
    sqe->poll32_events = POLLIN;
    sqe->user_data = ior_pack_ud(IOR_UD_WAKE, 0, 0);
    ior_u_commit(&r->u, t + 1);
    return 1;
}

static inline void ior_u_fill_recv_sqe(ior_ring *r, struct io_uring_sqe *sqe, int32_t slot, uint32_t gen) {
    ior_posix_slot *sl = &r->slots[slot];
    sqe->opcode = IORING_OP_RECV;
    sqe->flags = IOSQE_FIXED_FILE | IOSQE_BUFFER_SELECT;
    sqe->fd = slot;
    sqe->buf_group = 0;
    uint16_t prio = 0;
#ifdef IORING_RECVSEND_POLL_FIRST
    if (r->u.poll_first) prio |= IORING_RECVSEND_POLL_FIRST;
#endif
#ifdef IORING_RECV_MULTISHOT
    if (r->u.multishot_recv && sl->rx_promoted) {
        sqe->ioprio = (uint16_t)(prio | IORING_RECV_MULTISHOT);
        sqe->len = 0;
        sl->rx_multishot = 1;
    } else
#endif
    {
        sqe->ioprio = prio;
        sqe->len = (uint32_t)r->rx_buf_size;
        sl->rx_multishot = 0;
    }
    sqe->user_data = ior_pack_ud(IOR_UD_RECV, (uint32_t)slot, gen);
}

static int ior_u_arm_recv(ior_ring *r, int32_t slot, uint32_t gen) {
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->rx_in_flight) return 1;
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, 1, &t)) return 0;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
    ior_u_fill_recv_sqe(r, sqe, slot, gen);
    ior_u_commit(&r->u, t + 1);
    sl->rx_in_flight = 1;
    sl->recv_rearm = 0;
    return 1;
}

static void ior_push_close_rearm(ior_ring *r, int32_t slot) {
    r->any_close_rearm = 1;
    if (r->close_rearm_n < 1024) r->close_rearm_q[r->close_rearm_n++] = slot;
    else r->close_rearm_ovf = 1;
}

static void ior_push_recv_rearm(ior_ring *r, int32_t slot) {
    r->any_recv_rearm = 1;
    if (r->recv_rearm_n < 1024) r->recv_rearm_q[r->recv_rearm_n++] = slot;
    else r->recv_rearm_ovf = 1;
}

static int ior_u_arm_close(ior_ring *r, int32_t slot, uint32_t gen, uint8_t emit_ev) {
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state == IOR_SLOT_FREE || (sl->state == IOR_SLOT_CLOSING && !sl->close_pending)) return 1;
    ior_sp_q_clear(sl->tx_sp_q, &sl->tx_sp_qh, &sl->tx_sp_qn, &sl->tx_sp_q_bytes);
    if (sl->tx_q) { free(sl->tx_q); sl->tx_q = NULL; sl->tx_q_cap = 0; }
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    sl->emit_close |= emit_ev;
    if (sl->tx_in_flight) {
        /* close_pending: 1 = needs cancel SQE retry, 2 = cancel already armed awaiting IOR_UD_SEND CQE. */
        sl->state = IOR_SLOT_CLOSING;
        if (sl->close_pending == 2) return 1;
        uint32_t t = 0;
        if (!ior_u_reserve_sqes(&r->u, 1u, &t)) {
            sl->close_pending = 1;
            ior_push_close_rearm(r, slot);
            return 0;
        }
        struct io_uring_sqe *c_sqe = ior_u_at(&r->u, t);
        c_sqe->opcode = IORING_OP_ASYNC_CANCEL;
        c_sqe->addr = ior_pack_ud(IOR_UD_SEND, (uint32_t)slot, gen);
#ifdef IOSQE_CQE_SKIP_SUCCESS
        c_sqe->flags = IOSQE_CQE_SKIP_SUCCESS;
#endif
        c_sqe->user_data = ior_pack_ud(IOR_UD_NONE, 0, 0);
        ior_u_commit(&r->u, t + 1);
        sl->close_pending = 2;
        return 1;
    }
    uint32_t need = sl->rx_in_flight ? 2u : 1u;
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, need, &t)) {
        sl->state = IOR_SLOT_CLOSING;
        sl->close_pending = 1;
        ior_push_close_rearm(r, slot);
        return 0;
    }
    sl->state = IOR_SLOT_CLOSING;
    sl->close_pending = 0;
    if (sl->fd >= 0) {
        close(sl->fd);
        sl->fd = -1;
    }
    if (need == 2u) {
        /* Cancel any in-flight RECV so kernel releases its file ref and sends TCP FIN immediately. */
        struct io_uring_sqe *c_sqe = ior_u_at(&r->u, t);
        c_sqe->opcode = IORING_OP_ASYNC_CANCEL;
        c_sqe->addr = ior_pack_ud(IOR_UD_RECV, (uint32_t)slot, gen);
        c_sqe->flags = IOSQE_IO_HARDLINK
#ifdef IOSQE_CQE_SKIP_SUCCESS
                     | IOSQE_CQE_SKIP_SUCCESS
#endif
                     ;
        c_sqe->user_data = ior_pack_ud(IOR_UD_NONE, 0, 0);
        struct io_uring_sqe *sqe = ior_u_at(&r->u, t + 1);
        sqe->opcode = IORING_OP_CLOSE;
        sqe->fd = 0;
        sqe->file_index = (uint32_t)slot + 1u;
        sqe->user_data = ior_pack_ud(IOR_UD_CLOSE, (uint32_t)slot, gen);
        ior_u_commit(&r->u, t + 2);
    } else {
        struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
        sqe->opcode = IORING_OP_CLOSE;
        sqe->fd = 0;
        sqe->file_index = (uint32_t)slot + 1u;
        sqe->user_data = ior_pack_ud(IOR_UD_CLOSE, (uint32_t)slot, gen);
        ior_u_commit(&r->u, t + 1);
    }
    return 1;
}

static int ior_u_submit_tx_now(ior_ring *r, int32_t slot) {
    ior_posix_slot *sl = &r->slots[slot];
    uint8_t after = sl->tx_after;
    /* RECV_MULTISHOT-safe 3-SQE linked SEND -> ASYNC_CANCEL(HARDLINK|CQE_SKIP) -> CLOSE (verified by io_ring.tla!).
       kTLS sockets (`sl->ktls_tx`) take the standalone `MSG_NOSIGNAL` path (no `MSG_WAITALL` on `tls_sw_sendmsg`). */
    if (!sl->ktls_tx && sl->tx_off == 0 && sl->tx_len <= 16384 && sl->tx_sp_qn == 0 && sl->tx_q_len == 0 &&
        after == IOR_AFTER_CLOSE && sl->rx_in_flight) {
        uint32_t t = 0;
        if (!ior_u_reserve_sqes(&r->u, 3, &t)) return 0;
        struct io_uring_sqe *s1 = ior_u_at(&r->u, t);
        s1->opcode = IORING_OP_SEND;
        s1->flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK;
        s1->fd = slot;
        s1->addr = (uint64_t)(uintptr_t)sl->tx_buf;
        s1->len = (uint32_t)sl->tx_len;
        s1->msg_flags = MSG_NOSIGNAL | MSG_WAITALL;
        s1->user_data = ior_pack_ud(IOR_UD_SEND, (uint32_t)slot, sl->gen);

        struct io_uring_sqe *s2 = ior_u_at(&r->u, t + 1);
        s2->opcode = IORING_OP_ASYNC_CANCEL;
        s2->addr = ior_pack_ud(IOR_UD_RECV, (uint32_t)slot, sl->gen);
        s2->flags = IOSQE_IO_HARDLINK
#ifdef IOSQE_CQE_SKIP_SUCCESS
                  | IOSQE_CQE_SKIP_SUCCESS
#endif
                  ;
        s2->user_data = ior_pack_ud(IOR_UD_NONE, 0, 0);

        struct io_uring_sqe *s3 = ior_u_at(&r->u, t + 2);
        sl->state = IOR_SLOT_CLOSING;
        sl->emit_close = 1;
        if (sl->fd >= 0) { close(sl->fd); sl->fd = -1; }
        s3->opcode = IORING_OP_CLOSE;
        s3->fd = 0;
        s3->file_index = (uint32_t)slot + 1u;
        s3->user_data = ior_pack_ud(IOR_UD_CLOSE, (uint32_t)slot, sl->gen);

        sl->tx_in_flight = 1;
        sl->tx_linked = 1;
        ior_u_commit(&r->u, t + 3);
        return 1;
    }
    int can_link = (!sl->ktls_tx && sl->tx_off == 0 && sl->tx_len <= 16384 && sl->tx_sp_qn == 0 && sl->tx_q_len == 0 &&
                    !sl->rx_in_flight && (after == IOR_AFTER_RECV || after == IOR_AFTER_CLOSE));
    if (can_link) {
        uint32_t t = 0;
        if (!ior_u_reserve_sqes(&r->u, 2, &t)) return 0;
        struct io_uring_sqe *s1 = ior_u_at(&r->u, t);
        s1->opcode = IORING_OP_SEND;
        s1->flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK;
        s1->fd = slot;
        s1->addr = (uint64_t)(uintptr_t)sl->tx_buf;
        s1->len = (uint32_t)sl->tx_len;
        s1->msg_flags = MSG_NOSIGNAL | MSG_WAITALL;
        s1->user_data = ior_pack_ud(IOR_UD_SEND, (uint32_t)slot, sl->gen);

        struct io_uring_sqe *s2 = ior_u_at(&r->u, t + 1);
        if (after == IOR_AFTER_RECV) {
            ior_u_fill_recv_sqe(r, s2, slot, sl->gen);
            sl->rx_in_flight = 1;
        } else {
            sl->state = IOR_SLOT_CLOSING;
            sl->emit_close = 1;
            if (sl->fd >= 0) { close(sl->fd); sl->fd = -1; }
            s2->opcode = IORING_OP_CLOSE;
            s2->fd = 0;
            s2->file_index = (uint32_t)slot + 1u;
            s2->user_data = ior_pack_ud(IOR_UD_CLOSE, (uint32_t)slot, sl->gen);
        }
        sl->tx_in_flight = 1;
        sl->tx_linked = 1;
        ior_u_commit(&r->u, t + 2);
        return 1;
    }
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, 1, &t)) return 0;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
    sqe->opcode = IORING_OP_SEND;
    sqe->flags = IOSQE_FIXED_FILE;
    sqe->fd = slot;
    sqe->addr = (uint64_t)(uintptr_t)(sl->tx_buf + sl->tx_off);
    sqe->len = (uint32_t)(sl->tx_len - sl->tx_off);
    sqe->msg_flags = MSG_NOSIGNAL;
    sqe->user_data = ior_pack_ud(IOR_UD_SEND, (uint32_t)slot, sl->gen);
    sl->tx_in_flight = 1;
    sl->tx_linked = 0;
    ior_u_commit(&r->u, t + 1);
    return 1;
}

static int ior_u_setup_try(uint32_t sq_req, uint32_t extra_flags, struct io_uring_params *p, uint8_t *used_no_sqarray) {
    int fd = -1;
    *used_no_sqarray = 0;
#ifdef IORING_SETUP_SUBMIT_ALL
    uint32_t submit_all_flag = IORING_SETUP_SUBMIT_ALL;
#else
    uint32_t submit_all_flag = 0u;
#endif
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN) && defined(IORING_SETUP_CQSIZE) && defined(IORING_SETUP_NO_SQARRAY)
    memset(p, 0, sizeof(*p));
    p->flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQSIZE | IORING_SETUP_NO_SQARRAY | submit_all_flag | extra_flags;
    p->cq_entries = sq_req * 4u;
    fd = (int)syscall(__NR_io_uring_setup, sq_req, p);
    if (fd >= 0) *used_no_sqarray = 1;
#endif
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN) && defined(IORING_SETUP_CQSIZE)
    if (fd < 0) {
        memset(p, 0, sizeof(*p));
        p->flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_CQSIZE | submit_all_flag | extra_flags;
        p->cq_entries = sq_req * 4u;
        fd = (int)syscall(__NR_io_uring_setup, sq_req, p);
    }
#endif
#if defined(IORING_SETUP_SINGLE_ISSUER) && defined(IORING_SETUP_DEFER_TASKRUN)
    if (fd < 0) {
        memset(p, 0, sizeof(*p));
        p->flags = IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | submit_all_flag | extra_flags;
        fd = (int)syscall(__NR_io_uring_setup, 1024u, p);
    }
#endif
#if defined(IORING_SETUP_COOP_TASKRUN)
    if (fd < 0) {
        memset(p, 0, sizeof(*p));
        p->flags = IORING_SETUP_COOP_TASKRUN | submit_all_flag | extra_flags;
        fd = (int)syscall(__NR_io_uring_setup, 1024u, p);
    }
#endif
    if (fd < 0) {
        memset(p, 0, sizeof(*p));
        p->flags = extra_flags;
        fd = (int)syscall(__NR_io_uring_setup, 1024u, p);
    }
    return fd;
}

/* 54A-CAP-CONFINEMENT-STACK: 0%-tax kernel io_uring opcode allowlist via IORING_REGISTER_RESTRICTIONS.
   Allows ONLY the 13 SQE opcodes + register ops used by io_ring.c; permanently blocks OPENAT/OPENAT2/
   UNLINKAT/RENAMEAT/SYMLINKAT/LINKAT/MKDIRAT/STATX/URING_CMD/SOCKET/CONNECT with -EACCES! */
static int ior_u_apply_restrictions(int fd) {
#ifdef IORING_SETUP_R_DISABLED
    struct io_uring_restriction res[28];
    unsigned n = 0;
    static const uint8_t sqe_ops[] = {
        IORING_OP_NOP, IORING_OP_ACCEPT, IORING_OP_POLL_ADD, IORING_OP_RECV, IORING_OP_SEND,
        IORING_OP_CLOSE, IORING_OP_ASYNC_CANCEL, IORING_OP_READ, IORING_OP_READ_FIXED,
        IORING_OP_WRITE, IORING_OP_WRITE_FIXED, IORING_OP_FSYNC, IORING_OP_TIMEOUT
    };
    memset(res, 0, sizeof(res));
    for (unsigned i = 0; i < (unsigned)(sizeof(sqe_ops) / sizeof(sqe_ops[0])); i++) {
        res[n].opcode = IORING_RESTRICTION_SQE_OP;
        res[n].sqe_op = sqe_ops[i];
        n++;
    }
    static const uint8_t reg_ops[] = {
        IORING_REGISTER_FILES, IORING_REGISTER_FILES_UPDATE, IORING_REGISTER_PBUF_RING,
        IORING_REGISTER_BUFFERS, IORING_UNREGISTER_BUFFERS
#ifdef IORING_REGISTER_FILE_ALLOC_RANGE
        , IORING_REGISTER_FILE_ALLOC_RANGE
#endif
#ifdef IORING_REGISTER_RING_FD
        , IORING_REGISTER_RING_FD
#endif
#ifdef IORING_UNREGISTER_RING_FD
        , IORING_UNREGISTER_RING_FD
#endif
    };
    for (unsigned i = 0; i < (unsigned)(sizeof(reg_ops) / sizeof(reg_ops[0])); i++) {
        res[n].opcode = IORING_RESTRICTION_REGISTER_OP;
        res[n].register_op = reg_ops[i];
        n++;
    }
    uint8_t allowed_flags = (uint8_t)(IOSQE_FIXED_FILE | IOSQE_IO_LINK | IOSQE_IO_HARDLINK | IOSQE_BUFFER_SELECT);
#ifdef IOSQE_CQE_SKIP_SUCCESS
    allowed_flags |= (uint8_t)IOSQE_CQE_SKIP_SUCCESS;
#endif
    res[n].opcode = IORING_RESTRICTION_SQE_FLAGS_ALLOWED;
    res[n].sqe_flags = allowed_flags;
    n++;
    if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_RESTRICTIONS, res, n) != 0) return 0;
    if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_ENABLE_RINGS, NULL, 0u) != 0) return 0;
    return 1;
#else
    (void)fd;
    return 0;
#endif
}

static int ior_u_init(ior_ring *r, int32_t max_slots, int32_t rx_bufs, int want_confine, int require_confine) {
    ior_uring_hw *u = &r->u;
    memset(u, 0, sizeof(*u));
    u->ring_fd = -1;
    struct io_uring_params p;
    uint32_t sq_req = max_slots >= 4096 ? 4096u : 2048u;
    int fd = -1;
    uint8_t used_no_sqarray = 0;
    uint8_t did_confine = 0;
#ifdef IORING_SETUP_R_DISABLED
    if (want_confine) {
        fd = ior_u_setup_try(sq_req, IORING_SETUP_R_DISABLED, &p, &used_no_sqarray);
        if (fd >= 0) {
            if (ior_u_apply_restrictions(fd)) {
                did_confine = 1;
            } else {
                close(fd);
                fd = -1;
            }
        }
    }
#else
    (void)want_confine;
#endif
    if (fd < 0) {
        if (require_confine) return 0;
        fd = ior_u_setup_try(sq_req, 0u, &p, &used_no_sqarray);
    }
    if (fd < 0) return 0;
#ifdef IORING_FEAT_EXT_ARG
    if (!(p.features & IORING_FEAT_EXT_ARG)) { close(fd); return 0; }
#else
    close(fd); return 0;
#endif
    size_t sring_sz = 0;
    if (used_no_sqarray) {
        uint32_t moff = p.sq_off.head;
        if (p.sq_off.tail > moff) moff = p.sq_off.tail;
        if (p.sq_off.ring_mask > moff) moff = p.sq_off.ring_mask;
        if (p.sq_off.ring_entries > moff) moff = p.sq_off.ring_entries;
        if (p.sq_off.flags > moff) moff = p.sq_off.flags;
        if (p.sq_off.dropped > moff) moff = p.sq_off.dropped;
        sring_sz = (size_t)moff + sizeof(uint32_t);
    } else {
        sring_sz = p.sq_off.array + (size_t)p.sq_entries * sizeof(uint32_t);
    }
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
    /* `ior_raise_nofile` already raised soft RLIMIT_NOFILE before `ior_u_init`; clamp local
       `max_slots` if the hard limit still caps `IORING_REGISTER_FILES` (deferring `r->max_slots`
       update until `ior_u_init` succeeds so epoll fallback keeps original slot capacity!). */
    int32_t clamped_slots = 0;
    {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && (rlim_t)max_slots >= rl.rlim_cur) {
            if (rl.rlim_cur <= 16u) {
                munmap(sqes, sqes_sz);
                if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
                munmap(sq_ptr, sring_sz);
                close(fd);
                return 0;
            }
            int32_t clamped = (rl.rlim_cur > 64u) ? (int32_t)(rl.rlim_cur - 64u) : (int32_t)(rl.rlim_cur - 1u);
            if (clamped < 16) clamped = (int32_t)(rl.rlim_cur - 1u);
            if (clamped < max_slots) {
                fprintf(stderr, "io_ring: RLIMIT_NOFILE soft=%llu caps IORING_REGISTER_FILES %d->%d (raise ulimit -n)\n",
                        (unsigned long long)rl.rlim_cur, max_slots, clamped);
                max_slots = clamped;
                clamped_slots = clamped;
            }
        }
    }
    int *ftab = (int *)malloc((size_t)max_slots * sizeof(int));
    if (!ftab) {
        munmap(sqes, sqes_sz);
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(fd);
        return 0;
    }
    for (int32_t i = 0; i < max_slots; i++) ftab[i] = -1;
    int rrc = (int)syscall(__NR_io_uring_register, fd, IORING_REGISTER_FILES, ftab, (unsigned)max_slots);
    free(ftab);
    if (rrc != 0) {
        munmap(sqes, sqes_sz);
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(fd);
        return 0;
    }
    r->connect_slot_base = 0;
    r->alloc_range_set = 0;
#ifdef IORING_REGISTER_FILE_ALLOC_RANGE
    if (max_slots >= 4) {
        int32_t cres = (max_slots >= 256) ? 24 : (max_slots / 4);
        if (cres < 1) cres = 1;
        struct io_uring_file_index_range rng;
        memset(&rng, 0, sizeof(rng));
        rng.off = 0;
        rng.len = (uint32_t)(max_slots - cres);
        if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_FILE_ALLOC_RANGE, &rng, 0u) == 0) {
            r->connect_slot_base = max_slots - cres;
            r->alloc_range_set = 1;
        }
    }
#endif
    size_t pbuf_sz = (size_t)rx_bufs * sizeof(struct io_uring_buf);
    if (pbuf_sz < 4096) pbuf_sz = 4096;
    void *pbuf_mem = NULL;
    if (posix_memalign(&pbuf_mem, 4096, pbuf_sz) != 0 || !pbuf_mem) {
        munmap(sqes, sqes_sz);
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(fd);
        return 0;
    }
    memset(pbuf_mem, 0, pbuf_sz);
    struct io_uring_buf_reg reg;
    memset(&reg, 0, sizeof(reg));
    reg.ring_addr = (uint64_t)(uintptr_t)pbuf_mem;
    reg.ring_entries = (uint32_t)rx_bufs;
    reg.bgid = 0;
    if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_PBUF_RING, &reg, 1u) != 0) {
        free(pbuf_mem);
        munmap(sqes, sqes_sz);
        if (cq_ptr != sq_ptr) munmap(cq_ptr, cring_sz);
        munmap(sq_ptr, sring_sz);
        close(fd);
        return 0;
    }
    u->ring_fd = fd;
    if (clamped_slots > 0 && clamped_slots < r->max_slots) {
        r->max_slots = clamped_slots;
        for (int32_t i = 0; i < clamped_slots; i++) r->slot_free[i] = clamped_slots - 1 - i;
        r->slot_free_top = clamped_slots;
    }
    u->enter_fd = fd;
    u->enter_flags = 0;
    u->ring_fd_reg = 0;
#if defined(IORING_REGISTER_RING_FD) && defined(IORING_ENTER_REGISTERED_RING)
    {
        struct io_uring_rsrc_update up;
        memset(&up, 0, sizeof(up));
        up.offset = (uint32_t)-1;
        up.data = (uint64_t)(uint32_t)fd;
        if (syscall(__NR_io_uring_register, fd, IORING_REGISTER_RING_FD, &up, 1u) == 1) {
            u->enter_fd = (int)up.offset;
            u->enter_flags = IORING_ENTER_REGISTERED_RING;
            u->ring_fd_reg = 1;
        }
    }
#endif
    u->sq_ptr = sq_ptr; u->sq_sz = sring_sz;
    u->cq_ptr = cq_ptr; u->cq_sz = cring_sz;
    u->sqes = sqes; u->sqes_sz = sqes_sz;
    u->sq_head = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.head);
    u->sq_tail = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.tail);
    u->sq_mask = (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.ring_mask);
    u->sq_array = used_no_sqarray ? NULL : (uint32_t *)((uint8_t *)sq_ptr + p.sq_off.array);
    u->no_sqarray = used_no_sqarray;
    u->confined = did_confine;
#ifdef IORING_RECV_MULTISHOT
    u->multishot_recv = 1;
#else
    u->multishot_recv = 0;
#endif
#ifdef IORING_RECVSEND_POLL_FIRST
    u->poll_first = 1;
#else
    u->poll_first = 0;
#endif
    u->cq_head = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.head);
    u->cq_tail = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.tail);
    u->cq_mask = (uint32_t *)((uint8_t *)cq_ptr + p.cq_off.ring_mask);
    u->cqes = (struct io_uring_cqe *)((uint8_t *)cq_ptr + p.cq_off.cqes);
    u->sq_entries = p.sq_entries;
    u->pbuf = (struct io_uring_buf_ring *)pbuf_mem;
    u->pbuf_sz = pbuf_sz;
    u->pbuf_mask = (uint32_t)rx_bufs - 1u;
    u->pbuf_tail = 0;
    u->pbuf_dirty = 0;
    int32_t net_bufs = ior_net_buf_count(rx_bufs);
    for (int32_t i = 0; i < net_bufs; i++) ior_u_pbuf_push(r, (uint16_t)i);
    ior_u_pbuf_flush(u);
    r->rx_free_top = 0;
    for (int32_t i = net_bufs; i < rx_bufs; i++) r->rx_free[r->rx_free_top++] = i;
    return 1;
}

static void ior_u_free(ior_uring_hw *u) {
    if (u->ring_fd < 0) return;
#if defined(IORING_UNREGISTER_RING_FD)
    if (u->ring_fd_reg) {
        struct io_uring_rsrc_update up;
        memset(&up, 0, sizeof(up));
        up.offset = (uint32_t)u->enter_fd;
        syscall(__NR_io_uring_register, u->ring_fd, IORING_UNREGISTER_RING_FD, &up, 1u);
        u->ring_fd_reg = 0;
    }
#endif
    munmap(u->sqes, u->sqes_sz);
    if (u->cq_ptr != u->sq_ptr) munmap(u->cq_ptr, u->cq_sz);
    munmap(u->sq_ptr, u->sq_sz);
    close(u->ring_fd);
    free(u->pbuf);
    u->ring_fd = -1;
}
#endif

static int32_t ior_round_pow2(int64_t n) {
    int32_t p = 64;
    while (p < n && p < 32768) p <<= 1;
    return p;
}

#ifdef __linux__
static void ior_raise_nofile(int32_t max_slots) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    rlim_t want = (rlim_t)max_slots + 2048u;
    if (rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < want &&
        (rl.rlim_max == RLIM_INFINITY || rl.rlim_cur < rl.rlim_max)) {
        rlim_t target = (rl.rlim_max == RLIM_INFINITY || want <= rl.rlim_max) ? want : rl.rlim_max;
        struct rlimit nrl;
        nrl.rlim_cur = target;
        nrl.rlim_max = rl.rlim_max;
        (void)setrlimit(RLIMIT_NOFILE, &nrl);
    }
}
#endif

static int64_t goose_ior_ring_new_ex(int64_t max_slots, int64_t rx_bufs, int64_t rx_buf_size,
                                     int want_confine, int require_confine) {
    pthread_mutex_lock(&ior_mu);
    signal(SIGPIPE, SIG_IGN);
    int ridx = -1;
    for (int i = 0; i < IOR_MAX_RINGS; i++) if (!ior_rings[i]) { ridx = i; break; }
    if (ridx < 0) { pthread_mutex_unlock(&ior_mu); return -1; }
    if (max_slots < 16) max_slots = 16;
    if (max_slots > IOR_MAX_SLOTS) max_slots = IOR_MAX_SLOTS;
#ifdef __linux__
    ior_raise_nofile((int32_t)max_slots);
#endif
    int32_t p2_bufs = ior_round_pow2(rx_bufs < 64 ? 64 : rx_bufs);
    if (rx_buf_size < 2048) rx_buf_size = 2048;
    if (rx_buf_size > 262144) rx_buf_size = 262144;
    rx_buf_size = (rx_buf_size + 2047) & ~(int64_t)2047;

    ior_ring *r = (ior_ring *)calloc(1, sizeof(ior_ring));
    if (!r) { pthread_mutex_unlock(&ior_mu); return -1; }
    r->listen_fd = -1;
    for (int li = 0; li < IOR_MAX_LISTENERS - 1; li++) r->extra_listen_fds[li] = -1;
    r->n_extra_listeners = 0;
    r->tx_q_max = IOR_DEFAULT_TX_CAP;
    r->wake_fd = -1;
    r->wake_wfd = -1;
#ifdef __linux__
    r->epfd = -1;
    r->wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
#else
    {
        int pfds[2];
        if (pipe(pfds) == 0) {
            ior_set_nb(pfds[0]); ior_set_nb(pfds[1]);
            r->wake_fd = pfds[0]; r->wake_wfd = pfds[1];
        }
    }
#endif
    r->max_slots = (int32_t)max_slots;
    r->rx_bufs = p2_bufs;
    r->rx_buf_size = (int32_t)rx_buf_size;
    r->rx_slab = (uint8_t *)ior_aligned_alloc(4096, (size_t)p2_bufs * (size_t)rx_buf_size);
    r->rx_free = (int32_t *)malloc((size_t)p2_bufs * sizeof(int32_t));
    r->slots = (ior_posix_slot *)calloc((size_t)max_slots, sizeof(ior_posix_slot));
    r->slot_free = (int32_t *)malloc((size_t)max_slots * sizeof(int32_t));
    if (!r->rx_slab || !r->rx_free || !r->slots || !r->slot_free) goto fail;
    for (int32_t i = 0; i < r->max_slots; i++) {
        r->slots[i].fd = -1;
        r->slots[i].tx_pool_id = -1;
        r->slot_free[i] = r->max_slots - 1 - i;
    }
    r->slot_free_top = r->max_slots;
    r->next_gen = 1;
#ifdef IOR_HAS_URING_PROACTOR
    r->fixed_disk_fd = -1;
    r->fixed_disk_slot = -1;
#endif

    const char *fb = getenv("GOOSE_IOR_FALLBACK");
#ifdef IOR_HAS_URING_PROACTOR
    if ((!fb || fb[0] != '1') && ior_u_init(r, r->max_slots, r->rx_bufs, want_confine, require_confine)) {
        r->backend = IOR_BE_URING;
        ior_u_arm_wake(r);
    }
#else
    (void)fb; (void)want_confine;
#endif
    if (r->backend == 0) {
        if (require_confine) goto fail;
        for (int32_t i = 0; i < r->rx_bufs; i++) r->rx_free[i] = r->rx_bufs - 1 - i;
        r->rx_free_top = r->rx_bufs;
#ifdef __linux__
        r->epfd = epoll_create1(EPOLL_CLOEXEC);
        if (r->epfd < 0) goto fail;
        if (r->wake_fd >= 0) {
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN;
            ev.data.u64 = ior_pack_ud(IOR_UD_WAKE, 0, 0);
            epoll_ctl(r->epfd, EPOLL_CTL_ADD, r->wake_fd, &ev);
        }
        r->backend = IOR_BE_EPOLL;
#else
        r->backend = IOR_BE_POLL;
#endif
    }
    ior_rings[ridx] = r;
    pthread_mutex_unlock(&ior_mu);
    return (int64_t)(ridx + 1);
fail:
    if (r->wake_fd >= 0) close(r->wake_fd);
    if (r->wake_wfd >= 0) close(r->wake_wfd);
    ior_aligned_free(r->rx_slab); free(r->rx_free); free(r->slots); free(r->slot_free); free(r);
    pthread_mutex_unlock(&ior_mu);
    return -1;
}

int64_t goose_ior_ring_new(int64_t max_slots, int64_t rx_bufs, int64_t rx_buf_size) {
    const char *cf = getenv("GOOSE_IOR_CONFINE");
    int want = (!cf || cf[0] != '0') ? 1 : 0;
    int req = (cf && cf[0] == '1') ? 1 : 0;
    return goose_ior_ring_new_ex(max_slots, rx_bufs, rx_buf_size, want, req);
}

int64_t goose_ior_ring_new_confined(int64_t max_slots, int64_t rx_bufs, int64_t rx_buf_size, uint8_t require_confined) {
    return goose_ior_ring_new_ex(max_slots, rx_bufs, rx_buf_size, 1, require_confined ? 1 : 0);
}

uint8_t goose_ior_ring_is_confined(int64_t h) {
    ior_ring *r = ior_get(h);
#ifdef IOR_HAS_URING_PROACTOR
    return (r && r->backend == IOR_BE_URING && r->u.confined) ? 1 : 0;
#else
    (void)r;
    return 0;
#endif
}

/* Submits a disallowed IORING_OP_OPENAT SQE on an idle ring to verify kernel IORING_REGISTER_RESTRICTIONS returns -EACCES. */
int64_t goose_ior_probe_openat_denied(int64_t h) {
    ior_ring *r = ior_get(h);
#ifdef IOR_HAS_URING_PROACTOR
    if (!r || r->backend != IOR_BE_URING) return -1;
    /* Fail closed on busy/non-idle rings so we never drop live completions or leak fds/pbufs. */
    if (r->active_slots > 0 || r->listen_fd >= 0 || r->n_extra_listeners > 0) return -EBUSY;
    for (int i = 0; i < IOR_MAX_FILEOPS; i++) if (r->file_ops[i].active) return -EBUSY;
    for (int i = 0; i < IOR_MAX_TIMERS; i++) if (r->timers[i].active) return -EBUSY;
    if (*r->u.cq_head != atomic_load_explicit((_Atomic uint32_t *)r->u.cq_tail, memory_order_acquire)) return -EBUSY;
    uint32_t t = 0;
    if (!ior_u_reserve_sqes(&r->u, 1, &t)) return -1;
    static const char probe_path[] = "/etc/hosts";
    const uint64_t probe_ud = 0x54A0CAFEULL;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
    sqe->opcode = IORING_OP_OPENAT;
    sqe->fd = AT_FDCWD;
    sqe->addr = (uint64_t)(uintptr_t)probe_path;
    sqe->open_flags = O_RDONLY;
    sqe->len = 0;
    sqe->user_data = probe_ud;
    ior_u_commit(&r->u, t + 1);
    int64_t res = -1;
    int got_probe = 0;
    while (!got_probe) {
        uint32_t to_sub = ior_u_pending(&r->u);
        int erc = (int)syscall(__NR_io_uring_enter, r->u.enter_fd, to_sub, 1u,
                               r->u.enter_flags | IORING_ENTER_GETEVENTS, NULL, 0);
        if (erc < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        uint32_t head = *r->u.cq_head;
        uint32_t tail = atomic_load_explicit((_Atomic uint32_t *)r->u.cq_tail, memory_order_acquire);
        int rearm_wake = 0;
        while (head != tail) {
            struct io_uring_cqe *cqe = &r->u.cqes[head & *r->u.cq_mask];
            uint64_t ud = cqe->user_data;
            int32_t cres = cqe->res;
            head++;
            if (ud == probe_ud) {
                res = (int64_t)cres;
                if (res >= 0) close((int)res);
                got_probe = 1;
            } else if ((ud & 0xFu) == IOR_UD_WAKE) {
                if (cres >= 0 && r->wake_fd >= 0) {
                    uint64_t v = 0;
                    while (read(r->wake_fd, &v, sizeof(v)) > 0) {}
                }
                if (cres != -ECANCELED && cres != -EBADF) rearm_wake = 1;
            }
        }
        atomic_store_explicit((_Atomic uint32_t *)r->u.cq_head, head, memory_order_release);
        if (rearm_wake) ior_u_arm_wake(r);
    }
    return res;
#else
    (void)r;
    return -1;
#endif
}

void goose_ior_ring_free(int64_t h) {
    pthread_mutex_lock(&ior_mu);
    ior_ring *r = ior_get(h);
    if (!r) { pthread_mutex_unlock(&ior_mu); return; }
    ior_rings[h - 1] = NULL;
    pthread_mutex_unlock(&ior_mu);
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (r->fslab_registered && r->u.ring_fd >= 0) {
            syscall(__NR_io_uring_register, r->u.ring_fd, IORING_UNREGISTER_BUFFERS, NULL, 0);
            r->fslab_registered = 0;
        }
        ior_u_free(&r->u);
    }
#endif
#ifdef __linux__
    if (r->epfd >= 0) close(r->epfd);
#endif
    if (r->listen_fd >= 0) close(r->listen_fd);
    for (int li = 0; li < r->n_extra_listeners; li++) {
        if (r->extra_listen_fds[li] >= 0) close(r->extra_listen_fds[li]);
    }
    if (r->wake_fd >= 0) close(r->wake_fd);
    if (r->wake_wfd >= 0) close(r->wake_wfd);
    for (int32_t i = 0; i < r->max_slots; i++) {
        if (r->slots[i].fd >= 0) close(r->slots[i].fd);
        ior_posix_tx_release(r, &r->slots[i]);
        ior_sp_q_clear(r->slots[i].tx_sp_q, &r->slots[i].tx_sp_qh, &r->slots[i].tx_sp_qn, &r->slots[i].tx_sp_q_bytes);
        free(r->slots[i].tx_sp_q);
        free(r->slots[i].tx_q);
    }
    for (int i = 0; i < IOR_MAX_FILEOPS; i++) {
        if (r->file_ops[i].wbuf) { ior_aligned_free(r->file_ops[i].wbuf); r->file_ops[i].wbuf = NULL; }
    }
    free(r->q);
    free(r->poll_fds);
    free(r->poll_map);
    ior_tx_pool_free(&r->tx_pool);
    ior_aligned_free(r->fslab);
    free(r->fslab_free);
    ior_aligned_free(r->rx_slab);
    free(r->rx_free);
    free(r->slots);
    free(r->slot_free);
    free(r);
}

static void ior_tune_tcp_sock(int s) {
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if (defined(__linux__) || defined(__APPLE__)) && defined(TCP_NOTSENT_LOWAT)
    int lowat = 65536;
    setsockopt(s, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat, sizeof(lowat));
#endif
}

static int ior_register_listen_idx(ior_ring *r, int s, int li) {
    if (li == 0) r->listen_fd = s;
    else if (li > 0 && li < IOR_MAX_LISTENERS) r->extra_listen_fds[li - 1] = s;
    else return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (!ior_u_arm_accept_idx(r, li)) {
            if (li == 0) r->listen_fd = -1; else r->extra_listen_fds[li - 1] = -1;
            return 0;
        }
        return 1;
    }
#endif
#ifdef __linux__
    if (r->backend == IOR_BE_EPOLL) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.u64 = ior_pack_ud(IOR_UD_ACCEPT, (uint32_t)li, 0);
        if (epoll_ctl(r->epfd, EPOLL_CTL_ADD, s, &ev) != 0) {
            if (li == 0) r->listen_fd = -1; else r->extra_listen_fds[li - 1] = -1;
            return 0;
        }
        return 1;
    }
#endif
    return 1;
}

static int ior_register_listen(ior_ring *r, int s) {
    return ior_register_listen_idx(r, s, 0);
}

static int ior_bind_tcp_listener(ior_bytes host, int64_t port, uint8_t reuseport) {
    if (port < 0 || port > 65535 || host.len < 0 || host.len >= 64 || (host.len > 0 && !host.data)) return -1;
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    if (reuseport) setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#else
    (void)reuseport;
#endif
    ior_tune_tcp_sock(s);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (host.len > 0) {
        char hbuf[64];
        memcpy(hbuf, host.data, (size_t)host.len);
        hbuf[host.len] = 0;
        if (inet_pton(AF_INET, hbuf, &addr.sin_addr) != 1) { close(s); return -1; }
    } else {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(s, 4096) != 0) {
        close(s);
        return -1;
    }
    return s;
}

int64_t goose_ior_listen(int64_t h, ior_bytes host, int64_t port, uint8_t reuseport) {
    ior_ring *r = ior_get(h);
    if (!r || r->listen_fd >= 0) return -1;
    int s = ior_bind_tcp_listener(host, port, reuseport);
    if (s < 0) return -1;
    if ((r->backend != IOR_BE_URING && !ior_set_nb(s)) || !ior_register_listen(r, s)) {
        close(s);
        r->listen_fd = -1;
        return -1;
    }
    return (int64_t)s;
}

/* Multi-Listener Single Worker Ring (up to 8 listeners on 1 io_ring per worker). */
int64_t goose_ior_add_listen(int64_t h, ior_bytes host, int64_t port, uint8_t reuseport) {
    ior_ring *r = ior_get(h);
    if (!r) return -1;
    if (r->listen_fd < 0) return goose_ior_listen(h, host, port, reuseport);
    if (r->n_extra_listeners >= IOR_MAX_LISTENERS - 1) return -1;
    int s = ior_bind_tcp_listener(host, port, reuseport);
    if (s < 0) return -1;
    int li = 1 + r->n_extra_listeners;
    if ((r->backend != IOR_BE_URING && !ior_set_nb(s)) || !ior_register_listen_idx(r, s, li)) {
        close(s);
        return -1;
    }
    r->n_extra_listeners++;
    return (int64_t)s;
}

/* Opt-in 3-insn SO_ATTACH_REUSEPORT_CBPF (SKF_AD_CPU % n_workers) for bare-metal multi-core locality. */
uint8_t goose_ior_attach_reuseport_cbpf(int64_t fd, int64_t n_workers) {
#if defined(__linux__) && defined(SO_ATTACH_REUSEPORT_CBPF) && defined(IOR_HAS_CBPF) && defined(SKF_AD_OFF) && defined(SKF_AD_CPU)
    if (fd < 0 || n_workers <= 1 || n_workers > 65535) return 0;
    struct sock_filter code[3] = {
        { (uint16_t)(BPF_LD | BPF_W | BPF_ABS), 0, 0, (uint32_t)(SKF_AD_OFF + SKF_AD_CPU) },
        { (uint16_t)(BPF_ALU | BPF_MOD | BPF_K), 0, 0, (uint32_t)n_workers },
        { (uint16_t)(BPF_RET | BPF_A), 0, 0, 0 },
    };
    struct sock_fprog prog;
    prog.len = 3;
    prog.filter = code;
    return setsockopt((int)fd, SOL_SOCKET, SO_ATTACH_REUSEPORT_CBPF, &prog, sizeof(prog)) == 0 ? 1 : 0;
#else
    (void)fd; (void)n_workers;
    return 0;
#endif
}

uint8_t goose_ior_adopt_listen(int64_t h, int64_t listen_fd) {
    ior_ring *r = ior_get(h);
    if (!r || r->listen_fd >= 0 || listen_fd < 0) return 0;
    if (r->backend != IOR_BE_URING && !ior_set_nb((int)listen_fd)) return 0;
    ior_tune_tcp_sock((int)listen_fd);
    return ior_register_listen(r, (int)listen_fd) ? 1 : 0;
}

uint8_t goose_ior_stop_accept(int64_t h) {
    ior_ring *r = ior_get(h);
    if (!r || (r->listen_fd < 0 && r->n_extra_listeners == 0)) return 0;
    int fds[IOR_MAX_LISTENERS];
    fds[0] = r->listen_fd;
    r->listen_fd = -1;
    for (int k = 0; k < IOR_MAX_LISTENERS - 1; k++) {
        fds[1 + k] = r->extra_listen_fds[k];
        r->extra_listen_fds[k] = -1;
    }
    r->n_extra_listeners = 0;
#ifdef IOR_HAS_URING_PROACTOR
    r->accept_rearm_mask = 0;
    r->accept_armed_mask = 0;
#endif
    for (int li = 0; li < IOR_MAX_LISTENERS; li++) {
        int fd = fds[li];
        if (fd < 0) continue;
#ifdef IOR_HAS_URING_PROACTOR
        if (r->backend == IOR_BE_URING) {
            uint32_t t = 0;
            if (ior_u_reserve_sqes(&r->u, 1, &t)) {
                struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
                sqe->opcode = IORING_OP_ASYNC_CANCEL;
                sqe->addr = ior_pack_ud(IOR_UD_ACCEPT, (uint32_t)li, 0);
                sqe->user_data = ior_pack_ud(IOR_UD_NONE, 0, 0);
                ior_u_commit(&r->u, t + 1);
            }
        }
#endif
#ifdef __linux__
        if (r->backend == IOR_BE_EPOLL && r->epfd >= 0) {
            epoll_ctl(r->epfd, EPOLL_CTL_DEL, fd, NULL);
        }
#endif
        close(fd);
    }
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) ior_u_flush(&r->u);
#endif
    return 1;
}

int64_t goose_ior_local_port(int64_t h) {
    ior_ring *r = ior_get(h);
    if (!r || r->listen_fd < 0) return -1;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    if (getsockname(r->listen_fd, (struct sockaddr *)&addr, &len) != 0) return -1;
    return (int64_t)ntohs(addr.sin_port);
}

static const uint8_t *ior_posix_rx_resolve(ior_ring *r, int64_t buf_id, int32_t *max_len_out) {
    if (buf_id >= IOR_FSLAB_BID_BASE) {
        int64_t fid = buf_id - IOR_FSLAB_BID_BASE;
        if (!r->fslab || fid < 0 || fid >= (int64_t)r->fslab_bufs) return NULL;
        *max_len_out = r->fslab_blk;
        return r->fslab + (size_t)fid * (size_t)r->fslab_blk;
    }
    if (buf_id < 0 || buf_id >= (int64_t)r->rx_bufs) return NULL;
    *max_len_out = r->rx_buf_size;
    return r->rx_slab + (size_t)buf_id * (size_t)r->rx_buf_size;
}

uint64_t goose_ior_rx_ptr(int64_t h, int64_t buf_id, int64_t len) {
    ior_ring *r = ior_get(h);
    if (!r || len <= 0) return 0;
    int32_t max_len = 0;
    const uint8_t *src = ior_posix_rx_resolve(r, buf_id, &max_len);
    if (!src || len > (int64_t)max_len) return 0;
    return (uint64_t)(uintptr_t)src;
}

int64_t goose_ior_rx_into(int64_t h, int64_t buf_id, int64_t len, gs_rref out) {
    ior_ring *r = ior_get(h);
    if (!r || len <= 0) return 0;
    int32_t max_len = 0;
    const uint8_t *src = ior_posix_rx_resolve(r, buf_id, &max_len);
    if (!src) return 0;
    if (len > max_len) len = max_len;
    memcpy((uint8_t *)out.stk->top, src, (size_t)len);
    out.stk->top += len;
    out.hdr->len += len;
    return len;
}

void goose_ior_rx_release(int64_t h, int64_t buf_id) {
    ior_ring *r = ior_get(h);
    if (!r) return;
    if (buf_id >= IOR_FSLAB_BID_BASE) {
        ior_rx_free_local(r, buf_id);
        return;
    }
    if (buf_id < 0 || buf_id >= (int64_t)r->rx_bufs) return;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (buf_id < ior_net_buf_count(r->rx_bufs)) ior_u_pbuf_push(r, (uint16_t)buf_id);
        else ior_rx_free_local(r, buf_id);
        return;
    }
#endif
    ior_rx_free_local(r, buf_id);
}

int64_t goose_ior_rx_consume(int64_t h, int64_t buf_id, int64_t len, gs_rref out) {
    ior_ring *r = ior_get(h);
    if (!r) return 0;
    int64_t copied = 0;
    if (len > 0) copied = goose_ior_rx_into(h, buf_id, len, out);
    goose_ior_rx_release(h, buf_id);
    return copied;
}

uint8_t goose_ior_register_file_slab(int64_t h, int64_t n_bufs, int64_t buf_bytes) {
    ior_ring *r = ior_get(h);
    if (!r || n_bufs <= 0 || n_bufs > IOR_MAX_FILEOPS || buf_bytes <= 0 || buf_bytes > 1048576) return 0;
    int64_t blk = (buf_bytes + 4095) & ~(int64_t)4095;
    if (blk > 1048576 || n_bufs * blk > IOR_TX_MAX_BYTES) return 0;
    if (r->fslab) return 1;
    r->fslab = ior_alloc_fslab((size_t)n_bufs * (size_t)blk);
    r->fslab_free = (int32_t *)malloc((size_t)n_bufs * sizeof(int32_t));
    if (!r->fslab || !r->fslab_free) {
        ior_aligned_free(r->fslab); r->fslab = NULL;
        free(r->fslab_free); r->fslab_free = NULL;
        return 0;
    }
    r->fslab_bufs = (int32_t)n_bufs;
    r->fslab_blk = (int32_t)blk;
    for (int32_t i = 0; i < r->fslab_bufs; i++) r->fslab_free[i] = r->fslab_bufs - 1 - i;
    r->fslab_free_top = r->fslab_bufs;
    r->fslab_registered = 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        struct iovec iovs[IOR_MAX_FILEOPS];
        for (int32_t i = 0; i < r->fslab_bufs; i++) {
            iovs[i].iov_base = r->fslab + (size_t)i * (size_t)r->fslab_blk;
            iovs[i].iov_len = (size_t)r->fslab_blk;
        }
        if (syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_BUFFERS, iovs, (unsigned)r->fslab_bufs) == 0) {
            r->fslab_registered = 1;
        }
    }
#endif
    return 1;
}

uint8_t goose_ior_set_skb_clamp(int64_t h, int64_t rcvbuf, int64_t sndbuf) {
    ior_ring *r = ior_get(h);
    if (!r || r->listen_fd < 0) return 0;
    int ok = 1;
    if (rcvbuf > 0) {
        int v = (int)(rcvbuf > 16777216 ? 16777216 : rcvbuf);
        if (setsockopt(r->listen_fd, SOL_SOCKET, SO_RCVBUF, &v, sizeof(v)) != 0) ok = 0;
    }
    if (sndbuf > 0) {
        int v = (int)(sndbuf > 16777216 ? 16777216 : sndbuf);
        if (setsockopt(r->listen_fd, SOL_SOCKET, SO_SNDBUF, &v, sizeof(v)) != 0) ok = 0;
    }
    return (uint8_t)ok;
}

int64_t goose_ior_active_slots(int64_t h) {
    ior_ring *r = ior_get(h);
    return r ? (int64_t)r->active_slots : 0;
}

uint8_t goose_ior_stats(int64_t h, ior_bytes_mut out48) {
    ior_ring *r = ior_get(h);
    if (!r || !out48.data || out48.len < 48) return 0;
    int64_t vals[6] = { r->st_sqes, r->st_cqes, r->st_syscalls,
                        r->st_tx_pool_hits, r->st_tx_heap_fallbacks, r->st_enobufs };
    memcpy(out48.data, vals, 48);
    return 1;
}

uint8_t goose_ior_set_tx_cap(int64_t h, int64_t max_bytes) {
    ior_ring *r = ior_get(h);
    if (!r || max_bytes < 4096 || max_bytes > IOR_TX_MAX_BYTES) return 0;
    r->tx_q_max = (int32_t)max_bytes;
    return 1;
}

int64_t goose_ior_tx_pending(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return -1;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return -1;
    int64_t infl = sl->tx_in_flight ? (int64_t)(sl->tx_len - sl->tx_off) : 0;
    return infl + (int64_t)sl->tx_sp_q_bytes + (int64_t)sl->tx_q_len;
}

int64_t goose_ior_tx_sp_stats(int64_t h, int64_t which) {
    ior_ring *r = ior_get(h);
    if (!r) return -1;
    return which == 0 ? r->st_tx_sp_queued : r->st_tx_sp_fallbacks;
}

static void ior_fb_close_slot(ior_ring *r, int32_t sidx) {
    ior_posix_slot *sl = &r->slots[sidx];
    if (sl->state == IOR_SLOT_FREE) return;
    if (r->active_slots > 0) r->active_slots--;
    if (sl->fd >= 0) {
        close(sl->fd);
        sl->fd = -1;
    }
    ior_posix_tx_release(r, sl);
    ior_sp_q_clear(sl->tx_sp_q, &sl->tx_sp_qh, &sl->tx_sp_qn, &sl->tx_sp_q_bytes);
    if (sl->tx_q) { free(sl->tx_q); sl->tx_q = NULL; sl->tx_q_cap = 0; }
    sl->state = IOR_SLOT_FREE;
    sl->rx_in_flight = 0;
    sl->rx_multishot = 0;
    sl->rx_promoted = 0;
    sl->from_keep_fd = 0;
    sl->ktls_rx = 0;
    sl->ktls_tx = 0;
    sl->tx_in_flight = 0;
    sl->tx_after = IOR_AFTER_NONE;
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    sl->want_write = 0;
    if (r->slot_free_top < r->max_slots) r->slot_free[r->slot_free_top++] = sidx;
}

static void ior_fb_mod_epoll(ior_ring *r, int32_t sidx, int want_wr) {
#ifdef __linux__
    if (r->backend != IOR_BE_EPOLL) return;
    ior_posix_slot *sl = &r->slots[sidx];
    if (sl->fd < 0 || sl->want_write == (uint8_t)want_wr) return;
    sl->want_write = (uint8_t)want_wr;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLRDHUP | (want_wr ? EPOLLOUT : 0);
    ev.data.u64 = ior_pack_ud(IOR_UD_RECV, (uint32_t)sidx, sl->gen);
    epoll_ctl(r->epfd, EPOLL_CTL_MOD, sl->fd, &ev);
#else
    ior_posix_slot *sl = &r->slots[sidx];
    sl->want_write = (uint8_t)want_wr;
#endif
}

uint8_t goose_ior_set_keep_fd(int64_t h, uint8_t on) {
    ior_ring *r = ior_get(h);
    if (!r || r->listen_fd >= 0) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    r->keep_fd = on ? 1u : 0u;
    return 1;
#else
    (void)on;
    return 1;
#endif
}

uint8_t goose_ior_promote_recv(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return 0;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return 0;
    sl->rx_promoted = 1;
    return 1;
}

uint8_t goose_ior_submit_recv(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return 0;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (!r->keep_fd || sl->ktls_rx) sl->rx_promoted = 1;
        return ior_u_arm_recv(r, (int32_t)slot, sl->gen) ? 1 : 0;
    }
#endif
    return 1;
}

static uint8_t ior_submit_send_common(int64_t h, int64_t slot, int64_t gen, ior_bytes data, uint8_t after) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || data.len < 0 || data.len > IOR_TX_MAX_BYTES || (data.len > 0 && !data.data)) return 0;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (sl->tx_in_flight) {
            int64_t infl = (int64_t)(sl->tx_len - sl->tx_off) + (int64_t)sl->tx_sp_q_bytes;
            int32_t q_cap = r->tx_q_max > infl ? (int32_t)(r->tx_q_max - infl) : 0;
            if (data.len > 0 && !ior_buf_append(&sl->tx_q, &sl->tx_q_cap, &sl->tx_q_len, data.data, data.len, q_cap)) {
                ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
                return 0;
            }
            if (!sl->tx_q_has_after || after >= sl->tx_q_after) {
                sl->tx_q_after = after;
                sl->tx_q_has_after = 1;
            }
            return 1;
        }
        if (data.len == 0) {
            if (after == IOR_AFTER_CLOSE) ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            else if (after == IOR_AFTER_RECV) {
                if (!ior_u_arm_recv(r, (int32_t)slot, sl->gen)) {
                    ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
                    return 0;
                }
            } else {
                ior_q_push(r, IOR_EV_SEND_DONE, slot, sl->gen, 0, 0);
            }
            return 1;
        }
        if (data.len > r->tx_q_max || !ior_posix_tx_load(r, sl, data.data, data.len)) {
            ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            return 0;
        }
        sl->tx_after = after;
        if (!ior_u_submit_tx_now(r, (int32_t)slot)) {
            ior_posix_tx_release(r, sl);
            ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            return 0;
        }
        return 1;
    }
#endif
    /* epoll / poll fallback: enforce identical tx_q_max contract, try non-blocking send, queue unsent tail. */
    if (!sl->tx_in_flight && data.len > r->tx_q_max) {
        uint32_t g = sl->gen;
        ior_fb_close_slot(r, (int32_t)slot);
        ior_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    int64_t off = 0;
    if (!sl->tx_in_flight) {
        while (off < data.len) {
            int flags = 0;
#ifdef MSG_NOSIGNAL
            flags = MSG_NOSIGNAL;
#endif
            ssize_t n = send(sl->fd, data.data + off, (size_t)(data.len - off), flags);
            if (n > 0) { off += n; continue; }
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
            uint32_t g = sl->gen;
            ior_fb_close_slot(r, (int32_t)slot);
            ior_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
            return 0;
        }
        if (off >= data.len) {
            if (after == IOR_AFTER_CLOSE) {
                uint32_t g = sl->gen;
                ior_fb_close_slot(r, (int32_t)slot);
                ior_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
            } else if (after == IOR_AFTER_NONE) {
                ior_q_push(r, IOR_EV_SEND_DONE, slot, sl->gen, 0, data.len);
            }
            return 1;
        }
    }
    int32_t exist = sl->tx_in_flight ? (sl->tx_len - sl->tx_off) : 0;
    if (exist > 0 && sl->tx_off > 0) memmove(sl->tx_buf, sl->tx_buf + sl->tx_off, (size_t)exist);
    sl->tx_off = 0;
    sl->tx_len = exist;
    if (!ior_buf_append(&sl->tx_buf, &sl->tx_cap, &sl->tx_len, data.data + off, data.len - off, r->tx_q_max)) {
        uint32_t g = sl->gen;
        ior_fb_close_slot(r, (int32_t)slot);
        ior_q_push(r, IOR_EV_CLOSE, slot, g, 0, 0);
        return 0;
    }
    uint8_t was_tx = sl->tx_in_flight;
    sl->tx_in_flight = 1;
    if (!was_tx || after > sl->tx_after) sl->tx_after = after;
    ior_fb_mod_epoll(r, (int32_t)slot, 1);
    return 1;
}

uint8_t goose_ior_submit_send(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    return ior_submit_send_common(h, slot, gen, data, IOR_AFTER_NONE);
}

uint8_t goose_ior_submit_send_recv(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    ior_ring *r = ior_get(h);
    if (r && slot >= 0 && slot < r->max_slots &&
        r->slots[slot].state == IOR_SLOT_ACTIVE && r->slots[slot].gen == (uint32_t)gen) {
#ifdef IOR_HAS_URING_PROACTOR
        if (!r->keep_fd || r->slots[slot].ktls_rx) r->slots[slot].rx_promoted = 1;
#endif
    }
    return ior_submit_send_common(h, slot, gen, data, IOR_AFTER_RECV);
}

uint8_t goose_ior_submit_send_close(int64_t h, int64_t slot, int64_t gen, ior_bytes data) {
    return ior_submit_send_common(h, slot, gen, data, IOR_AFTER_CLOSE);
}

/* Takes ownership of one refcount on `sp_handle` and releases it via `rel_fn` on EVERY path. */
uint8_t goose_ior_submit_send_shared(int64_t h, int64_t slot, int64_t gen,
                                     uint64_t sp_handle, uint64_t ptr, int64_t len,
                                     uint64_t rel_fn_u64, int64_t after_i64) {
    void (*rel_fn)(uint64_t) = (void (*)(uint64_t))(uintptr_t)rel_fn_u64;
    uint8_t after = (after_i64 == IOR_AFTER_CLOSE) ? IOR_AFTER_CLOSE
                  : (after_i64 == IOR_AFTER_RECV)  ? IOR_AFTER_RECV : IOR_AFTER_NONE;
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || len < 0 || len > IOR_TX_MAX_BYTES || (len > 0 && !ptr)) {
        if (sp_handle && rel_fn) rel_fn(sp_handle);
        return 0;
    }
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) {
        if (sp_handle && rel_fn) rel_fn(sp_handle);
        return 0;
    }
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING && sl->tx_in_flight && len > 0 && sp_handle && rel_fn && sl->tx_q_len == 0 && sl->tx_sp_qn < IOR_TX_SP_QCAP) {
        int64_t pend = (int64_t)(sl->tx_len - sl->tx_off) + (int64_t)sl->tx_sp_q_bytes;
        if (pend + len > r->tx_q_max) {
            rel_fn(sp_handle);
            ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            return 0;
        }
        if (!sl->tx_sp_q) {
            sl->tx_sp_q = (ior_sp_entry *)malloc(sizeof(ior_sp_entry) * IOR_TX_SP_QCAP);
            if (!sl->tx_sp_q) goto ior_sp_fallback;
        }
        uint8_t idx = (uint8_t)((sl->tx_sp_qh + sl->tx_sp_qn) % IOR_TX_SP_QCAP);
        sl->tx_sp_q[idx].handle = sp_handle;
        sl->tx_sp_q[idx].rel = rel_fn;
        sl->tx_sp_q[idx].ptr = (uint8_t *)(uintptr_t)ptr;
        sl->tx_sp_q[idx].len = (int32_t)len;
        sl->tx_sp_q[idx].after = after;
        sl->tx_sp_qn++;
        sl->tx_sp_q_bytes += (int32_t)len;
        r->st_tx_sp_queued++;
        return 1;
    }
ior_sp_fallback:
    if (r->backend == IOR_BE_URING && !sl->tx_in_flight && len > 0 && sp_handle && rel_fn) {
        if (len > r->tx_q_max) {
            rel_fn(sp_handle);
            ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            return 0;
        }
        sl->tx_pool_id = -1;
        sl->tx_buf = (uint8_t *)(uintptr_t)ptr;
        sl->tx_cap = 0;
        sl->tx_len = (int32_t)len;
        sl->tx_off = 0;
        sl->tx_sp_handle = sp_handle;
        sl->tx_sp_rel = rel_fn;
        sl->tx_after = after;
        if (!ior_u_submit_tx_now(r, (int32_t)slot)) {
            ior_posix_tx_release(r, sl);
            ior_u_arm_close(r, (int32_t)slot, sl->gen, 1);
            return 0;
        }
        return 1;
    }
#endif
    if (sl->tx_in_flight && len > 0 && sp_handle && rel_fn) r->st_tx_sp_fallbacks++;
    ior_bytes b = { (const uint8_t *)(uintptr_t)ptr, len };
    uint8_t ok = ior_submit_send_common(h, slot, gen, b, after);
    if (sp_handle && rel_fn) rel_fn(sp_handle);
    return ok;
}

void goose_ior_submit_close(int64_t h, int64_t slot, int64_t gen) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots) return;
    if (r->slots[slot].state != IOR_SLOT_ACTIVE || r->slots[slot].gen != (uint32_t)gen) return;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        ior_u_arm_close(r, (int32_t)slot, (uint32_t)gen, 0);
        return;
    }
#endif
    ior_fb_close_slot(r, (int32_t)slot);
}

static char *ior_posix_cstr(ior_bytes b) {
    if (!b.data || b.len <= 0 || b.len > 32767) return NULL;
    for (int64_t i = 0; i < b.len; i++) if (b.data[i] == 0) return NULL;
    char *s = (char *)malloc((size_t)b.len + 1u);
    if (!s) return NULL;
    memcpy(s, b.data, (size_t)b.len);
    s[b.len] = 0;
    return s;
}

#if defined(POSIX_FADV_DONTNEED)
#define IOR_FADV_SLOTS 32
#define IOR_FADV_WINDOW (4LL * 1024LL * 1024LL)
typedef struct {
    int fd;
    int64_t r_off;
    int64_t r_bytes;
    int64_t w_bytes;
} ior_fadv_entry;
static ior_fadv_entry g_ior_fadv[IOR_FADV_SLOTS];

static void ior_fadv_track(int fd) {
    if (fd <= 0) return;
    pthread_mutex_lock(&ior_mu);
    int free_i = -1;
    for (int i = 0; i < IOR_FADV_SLOTS; i++) {
        if (g_ior_fadv[i].fd == fd) { g_ior_fadv[i].r_off = 0; g_ior_fadv[i].r_bytes = 0; g_ior_fadv[i].w_bytes = 0; pthread_mutex_unlock(&ior_mu); return; }
        if (free_i < 0 && g_ior_fadv[i].fd <= 0) free_i = i;
    }
    if (free_i >= 0) { g_ior_fadv[free_i].fd = fd; g_ior_fadv[free_i].r_off = 0; g_ior_fadv[free_i].r_bytes = 0; g_ior_fadv[free_i].w_bytes = 0; }
    pthread_mutex_unlock(&ior_mu);
}

static void ior_fadv_untrack(int fd) {
    if (fd <= 0) return;
    pthread_mutex_lock(&ior_mu);
    for (int i = 0; i < IOR_FADV_SLOTS; i++)
        if (g_ior_fadv[i].fd == fd) { g_ior_fadv[i].fd = 0; g_ior_fadv[i].r_off = 0; g_ior_fadv[i].r_bytes = 0; g_ior_fadv[i].w_bytes = 0; }
    pthread_mutex_unlock(&ior_mu);
}

static void ior_fadv_note_read(int fd, int64_t off, int64_t n) {
    if (fd <= 0 || n <= 0) return;
    int64_t ev_off = 0, ev_len = 0;
    pthread_mutex_lock(&ior_mu);
    for (int i = 0; i < IOR_FADV_SLOTS; i++) {
        if (g_ior_fadv[i].fd != fd) continue;
        if (g_ior_fadv[i].r_bytes == 0) g_ior_fadv[i].r_off = off;
        else if (g_ior_fadv[i].r_off >= 0 && off != g_ior_fadv[i].r_off + g_ior_fadv[i].r_bytes) g_ior_fadv[i].r_off = -1;
        g_ior_fadv[i].r_bytes += n;
        if (g_ior_fadv[i].r_bytes >= IOR_FADV_WINDOW) {
            ev_off = g_ior_fadv[i].r_off;
            ev_len = g_ior_fadv[i].r_bytes;
            g_ior_fadv[i].r_off = 0;
            g_ior_fadv[i].r_bytes = 0;
        }
        break;
    }
    pthread_mutex_unlock(&ior_mu);
    if (ev_len > 0) (void)posix_fadvise(fd, ev_off < 0 ? (off_t)0 : (off_t)ev_off, ev_off < 0 ? (off_t)0 : (off_t)ev_len, POSIX_FADV_DONTNEED);
}

static void ior_fadv_note_write(int fd, int64_t n) {
    if (fd <= 0 || n <= 0) return;
    pthread_mutex_lock(&ior_mu);
    for (int i = 0; i < IOR_FADV_SLOTS; i++)
        if (g_ior_fadv[i].fd == fd) { g_ior_fadv[i].w_bytes += n; break; }
    pthread_mutex_unlock(&ior_mu);
}

static void ior_fadv_after_fsync(int fd) {
    if (fd <= 0) return;
    int do_drop = 0;
    pthread_mutex_lock(&ior_mu);
    for (int i = 0; i < IOR_FADV_SLOTS; i++) {
        if (g_ior_fadv[i].fd == fd) {
            if (g_ior_fadv[i].w_bytes >= IOR_FADV_WINDOW) { g_ior_fadv[i].w_bytes = 0; do_drop = 1; }
            break;
        }
    }
    pthread_mutex_unlock(&ior_mu);
    if (do_drop) (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
}
#endif

int64_t goose_ior_file_open_ex(ior_bytes path, uint8_t direct, uint8_t create) {
    char *p = ior_posix_cstr(path);
    if (!p) return -1;
    int base = O_RDWR | (create ? O_CREAT : 0);
#ifdef O_CLOEXEC
    base |= O_CLOEXEC;
#endif
    int flags = base;
    uint8_t actual_direct = 0u;
#ifdef O_DIRECT
    if (direct) { flags |= O_DIRECT; actual_direct = 1u; }
#endif
    int fd = open(p, flags, 0644);
#ifdef O_DIRECT
    if (fd < 0 && direct && errno == EINVAL) {
        actual_direct = 0u;
        fd = open(p, base, 0644);
    }
#elif defined(__APPLE__) && defined(F_NOCACHE)
    if (fd >= 0 && direct) {
        if (fcntl(fd, F_NOCACHE, 1) == 0) actual_direct = 1u;
    }
#endif
    free(p);
    if (fd < 0) return -1;
#if defined(POSIX_FADV_DONTNEED)
    if (direct && !actual_direct) ior_fadv_track(fd);
#endif
    return (int64_t)(((uint64_t)(uint32_t)fd) | (actual_direct ? (1ULL << 48) : 0ULL));
}

int64_t goose_ior_file_open(ior_bytes path, uint8_t direct, uint8_t create) {
    int64_t ex = goose_ior_file_open_ex(path, direct, create);
    return ex < 0 ? -1 : (int64_t)(uint32_t)ex;
}

uint8_t goose_ior_submit_now(int64_t h) {
    ior_ring *r = ior_get(h);
    if (!r) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        for (;;) {
            uint32_t to_submit = ior_u_pending(&r->u);
            if (to_submit == 0) break;
            r->st_syscalls++;
            r->st_sqes += (int64_t)to_submit;
            int rc = (int)syscall(__NR_io_uring_enter, r->u.enter_fd, to_submit, 0u,
                                  r->u.enter_flags, NULL, 0);
            if (rc >= 0) break;
            if (errno == EINTR) continue;
            return 0;
        }
    }
#endif
    return 1;
}

uint8_t goose_ior_register_file_fd(int64_t h, int64_t fd) {
    ior_ring *r = ior_get(h);
    if (!r || fd > INT_MAX) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (r->fixed_disk_slot >= 0) {
            int minus1 = -1;
            struct io_uring_files_update up;
            memset(&up, 0, sizeof(up));
            up.offset = (uint32_t)r->fixed_disk_slot;
            up.fds = (uint64_t)(uintptr_t)&minus1;
            (void)syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_FILES_UPDATE, &up, 1);
            r->fixed_disk_fd = -1;
            r->fixed_disk_slot = -1;
        }
        if (fd < 0) return 1;
        if (r->listen_fd >= 0 && !r->alloc_range_set) return 0;
        int32_t slot = r->max_slots - 1;
        if (slot < 0 || r->slots[slot].state != IOR_SLOT_FREE) return 0;
        int fdi = (int)fd;
        struct io_uring_files_update up;
        memset(&up, 0, sizeof(up));
        up.offset = (uint32_t)slot;
        up.fds = (uint64_t)(uintptr_t)&fdi;
        if (syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_FILES_UPDATE, &up, 1) < 0) {
            return 0;
        }
        r->fixed_disk_fd = fdi;
        r->fixed_disk_slot = slot;
        return 1;
    }
#endif
    (void)fd;
    return 0;
}

void goose_ior_file_close(int64_t fd) {
    if (fd >= 0 && fd <= INT_MAX) {
#if defined(POSIX_FADV_DONTNEED)
        ior_fadv_untrack((int)fd);
#endif
#ifdef IOR_HAS_URING_PROACTOR
        pthread_mutex_lock(&ior_mu);
        for (int ri = 0; ri < IOR_MAX_RINGS; ri++) {
            ior_ring *r = ior_rings[ri];
            if (r && r->backend == IOR_BE_URING && r->fixed_disk_slot >= 0 && r->fixed_disk_fd == (int)fd) {
                int minus1 = -1;
                struct io_uring_files_update up;
                memset(&up, 0, sizeof(up));
                up.offset = (uint32_t)r->fixed_disk_slot;
                up.fds = (uint64_t)(uintptr_t)&minus1;
                (void)syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_FILES_UPDATE, &up, 1);
                r->fixed_disk_fd = -1;
                r->fixed_disk_slot = -1;
            }
        }
        pthread_mutex_unlock(&ior_mu);
#endif
        close((int)fd);
    }
}

uint8_t goose_ior_dir_fsync(ior_bytes dir_path) {
    char *p = ior_posix_cstr(dir_path);
    if (!p) return 0;
    int flags = O_RDONLY;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int dfd = open(p, flags);
    free(p);
    if (dfd < 0) return 0;
    int rc;
    do { rc = fsync(dfd); } while (rc < 0 && errno == EINTR);
    close(dfd);
    return rc == 0 ? 1 : 0;
}

#ifdef IOR_HAS_URING_PROACTOR
static struct io_uring_sqe *ior_u_alloc_fop(ior_ring *r, uint8_t kind, int64_t tag,
                                            int fd, int64_t off,
                                            int32_t bid, void *wbuf, uint32_t *out_t) {
    int fslot = -1;
    for (int i = 0; i < IOR_MAX_FILEOPS; i++) if (!r->file_ops[i].active) { fslot = i; break; }
    if (fslot < 0) return NULL;
    if (!ior_u_reserve_sqes(&r->u, 1, out_t)) return NULL;
    r->file_ops[fslot].active = 1;
    r->file_ops[fslot].kind = kind;
    r->file_ops[fslot].tag = tag;
    r->file_ops[fslot].fd = fd;
    r->file_ops[fslot].off = off;
    r->file_ops[fslot].buf_id = bid;
    r->file_ops[fslot].wbuf = wbuf;
    struct io_uring_sqe *sqe = ior_u_at(&r->u, *out_t);
    sqe->user_data = ior_pack_ud(IOR_UD_FILE, (uint32_t)fslot, (uint64_t)tag);
    return sqe;
}
#endif

uint8_t goose_ior_submit_file_read(int64_t h, int64_t fd, int64_t offset, int64_t len, int64_t tag) {
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX || offset < 0 || len <= 0 || offset > INT64_MAX - len) return 0;
    int32_t bid = -1;
    int32_t fid = -1;
    uint8_t *dst = NULL;
    if (r->fslab && len <= r->fslab_blk && r->fslab_free_top > 0) {
        fid = r->fslab_free[--r->fslab_free_top];
        bid = IOR_FSLAB_BID_BASE + fid;
        dst = r->fslab + (size_t)fid * (size_t)r->fslab_blk;
    } else {
        if (len > r->rx_buf_size) len = r->rx_buf_size;
        bid = ior_rx_alloc(r);
        if (bid < 0) return 0;
        dst = r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size;
    }
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        uint32_t t = 0;
        struct io_uring_sqe *sqe = ior_u_alloc_fop(r, IOR_FOP_READ, tag, (int)fd, offset, bid, NULL, &t);
        if (!sqe) { ior_rx_free_local(r, bid); return 0; }
        if (fid >= 0 && r->fslab_registered) {
            sqe->opcode = IORING_OP_READ_FIXED;
            sqe->buf_index = (uint16_t)fid;
        } else {
            sqe->opcode = IORING_OP_READ;
        }
        if (r->fixed_disk_slot >= 0 && (int)fd == r->fixed_disk_fd) {
            sqe->flags |= IOSQE_FIXED_FILE;
            sqe->fd = r->fixed_disk_slot;
        } else {
            sqe->fd = (int)fd;
        }
        sqe->off = (uint64_t)offset;
        sqe->addr = (uint64_t)(uintptr_t)dst;
        sqe->len = (uint32_t)len;
        ior_u_commit(&r->u, t + 1);
        return 1;
    }
#endif
    int64_t total = 0;
    int64_t err_res = 0;
    while (total < len) {
        ssize_t nr = pread((int)fd, dst + total, (size_t)(len - total), (off_t)(offset + total));
        if (nr < 0) {
            if (errno == EINTR) continue;
            err_res = -(int64_t)errno;
            break;
        }
        if (nr == 0) break;
        total += (int64_t)nr;
        if ((total & 4095) != 0) break;
    }
    int64_t res = err_res < 0 ? err_res : total;
    if (res <= 0) {
        ior_rx_free_local(r, bid);
        ior_q_push(r, IOR_EV_FILE_READ, tag, 0, -1, res);
    } else {
#if defined(POSIX_FADV_DONTNEED)
        ior_fadv_note_read((int)fd, offset, res);
#endif
        ior_q_push(r, IOR_EV_FILE_READ, tag, 0, bid, res);
    }
    return 1;
}

static uint8_t ior_posix_submit_file_write_impl(int64_t h, int64_t fd, int64_t offset, ior_bytes data,
                                                uint8_t do_fsync, uint8_t datasync,
                                                int64_t write_tag, int64_t fsync_tag) {
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX || offset < 0 || data.len <= 0 || !data.data ||
        data.len > IOR_TX_MAX_BYTES || offset > INT64_MAX - data.len) return 0;
    int32_t fid = -1;
    int32_t bid = -1;
    uint8_t *wbuf = NULL;
    void *owned_wbuf = NULL;
    if (r->fslab && data.len <= r->fslab_blk && r->fslab_free_top > 0) {
        fid = r->fslab_free[--r->fslab_free_top];
        bid = IOR_FSLAB_BID_BASE + fid;
        wbuf = r->fslab + (size_t)fid * (size_t)r->fslab_blk;
    } else {
        size_t alloc_sz = ((size_t)data.len + 4095u) & ~(size_t)4095u;
        wbuf = (uint8_t *)ior_aligned_alloc(4096, alloc_sz);
        if (!wbuf) return 0;
        owned_wbuf = wbuf;
    }
    ior_stage_write_buf(wbuf, data.data, (size_t)data.len);
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        uint32_t t = 0;
        if (!do_fsync) {
            struct io_uring_sqe *sqe = ior_u_alloc_fop(r, IOR_FOP_WRITE, write_tag, (int)fd, offset, bid, owned_wbuf, &t);
            if (!sqe) {
                if (bid >= 0) ior_rx_free_local(r, bid);
                else ior_aligned_free(owned_wbuf);
                return 0;
            }
            if (fid >= 0 && r->fslab_registered) {
                sqe->opcode = IORING_OP_WRITE_FIXED;
                sqe->buf_index = (uint16_t)fid;
            } else {
                sqe->opcode = IORING_OP_WRITE;
            }
            if (r->fixed_disk_slot >= 0 && (int)fd == r->fixed_disk_fd) {
                sqe->flags |= IOSQE_FIXED_FILE;
                sqe->fd = r->fixed_disk_slot;
            } else {
                sqe->fd = (int)fd;
            }
            sqe->off = (uint64_t)offset;
            sqe->addr = (uint64_t)(uintptr_t)wbuf;
            sqe->len = (uint32_t)data.len;
            ior_u_commit(&r->u, t + 1);
            return 1;
        }
        int f0 = -1, f1 = -1;
        for (int i = 0; i < IOR_MAX_FILEOPS; i++) {
            if (!r->file_ops[i].active) {
                if (f0 < 0) f0 = i;
                else { f1 = i; break; }
            }
        }
        if (f0 < 0 || f1 < 0 || !ior_u_reserve_sqes(&r->u, 2, &t)) {
            if (bid >= 0) ior_rx_free_local(r, bid);
            else ior_aligned_free(owned_wbuf);
            return 0;
        }
        r->file_ops[f0].active = 1;
        r->file_ops[f0].kind = IOR_FOP_WRITE;
        r->file_ops[f0].tag = write_tag;
        r->file_ops[f0].fd = (int)fd;
        r->file_ops[f0].off = offset;
        r->file_ops[f0].buf_id = bid;
        r->file_ops[f0].wbuf = owned_wbuf;
        r->file_ops[f1].active = 1;
        r->file_ops[f1].kind = IOR_FOP_FSYNC;
        r->file_ops[f1].tag = fsync_tag;
        r->file_ops[f1].fd = (int)fd;
        r->file_ops[f1].off = 0;
        r->file_ops[f1].buf_id = -1;
        r->file_ops[f1].wbuf = NULL;

        struct io_uring_sqe *s0 = ior_u_at(&r->u, t);
        if (fid >= 0 && r->fslab_registered) {
            s0->opcode = IORING_OP_WRITE_FIXED;
            s0->buf_index = (uint16_t)fid;
        } else {
            s0->opcode = IORING_OP_WRITE;
        }
        s0->flags = IOSQE_IO_LINK;
        if (r->fixed_disk_slot >= 0 && (int)fd == r->fixed_disk_fd) {
            s0->flags |= IOSQE_FIXED_FILE;
            s0->fd = r->fixed_disk_slot;
        } else {
            s0->fd = (int)fd;
        }
        s0->off = (uint64_t)offset;
        s0->addr = (uint64_t)(uintptr_t)wbuf;
        s0->len = (uint32_t)data.len;
        s0->user_data = ior_pack_ud(IOR_UD_FILE, (uint32_t)f0, (uint64_t)write_tag);

        struct io_uring_sqe *s1 = ior_u_at(&r->u, t + 1);
        s1->opcode = IORING_OP_FSYNC;
        if (r->fixed_disk_slot >= 0 && (int)fd == r->fixed_disk_fd) {
            s1->flags |= IOSQE_FIXED_FILE;
            s1->fd = r->fixed_disk_slot;
        } else {
            s1->fd = (int)fd;
        }
        s1->fsync_flags = datasync ? IORING_FSYNC_DATASYNC : 0u;
        s1->user_data = ior_pack_ud(IOR_UD_FILE, (uint32_t)f1, (uint64_t)fsync_tag);

        ior_u_commit(&r->u, t + 2);
        return 1;
    }
#endif
    int64_t total = 0;
    int64_t err_res = 0;
    while (total < data.len) {
        ssize_t nw = pwrite((int)fd, wbuf + total, (size_t)(data.len - total), (off_t)(offset + total));
        if (nw < 0) {
            if (errno == EINTR) continue;
            err_res = -(int64_t)errno;
            break;
        }
        if (nw == 0) { err_res = -EIO; break; }
        total += (int64_t)nw;
    }
    int64_t wres = err_res < 0 ? err_res : total;
#if defined(POSIX_FADV_DONTNEED)
    if (wres > 0) ior_fadv_note_write((int)fd, wres);
#endif
    if (bid >= 0) ior_rx_free_local(r, bid);
    else ior_aligned_free(owned_wbuf);
    ior_q_push(r, IOR_EV_FILE_WRITE, write_tag, 0, -1, wres);
    if (do_fsync) {
        int64_t fres = -ECANCELED;
        if (wres == data.len) {
            int rc;
#ifdef __linux__
            do { rc = datasync ? fdatasync((int)fd) : fsync((int)fd); } while (rc < 0 && errno == EINTR);
#else
            (void)datasync;
            do { rc = fsync((int)fd); } while (rc < 0 && errno == EINTR);
#endif
            fres = rc < 0 ? -(int64_t)errno : 0;
#if defined(POSIX_FADV_DONTNEED)
            if (rc == 0) ior_fadv_after_fsync((int)fd);
#endif
        }
        ior_q_push(r, IOR_EV_FILE_FSYNC, fsync_tag, 0, -1, fres);
    }
    return 1;
}

uint8_t goose_ior_submit_file_write(int64_t h, int64_t fd, int64_t offset, ior_bytes data, int64_t tag) {
    return ior_posix_submit_file_write_impl(h, fd, offset, data, 0, 0, tag, 0);
}

uint8_t goose_ior_submit_file_write_sync(int64_t h, int64_t fd, int64_t offset, ior_bytes data,
                                         uint8_t datasync, int64_t write_tag, int64_t fsync_tag) {
    return ior_posix_submit_file_write_impl(h, fd, offset, data, 1, datasync, write_tag, fsync_tag);
}

uint8_t goose_ior_submit_file_fsync(int64_t h, int64_t fd, uint8_t datasync, int64_t tag) {
    ior_ring *r = ior_get(h);
    if (!r || fd < 0 || fd > INT_MAX) return 0;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        uint32_t t = 0;
        struct io_uring_sqe *sqe = ior_u_alloc_fop(r, IOR_FOP_FSYNC, tag, (int)fd, 0, -1, NULL, &t);
        if (!sqe) return 0;
        sqe->opcode = IORING_OP_FSYNC;
        if (r->fixed_disk_slot >= 0 && (int)fd == r->fixed_disk_fd) {
            sqe->flags |= IOSQE_FIXED_FILE;
            sqe->fd = r->fixed_disk_slot;
        } else {
            sqe->fd = (int)fd;
        }
        sqe->fsync_flags = datasync ? IORING_FSYNC_DATASYNC : 0u;
        ior_u_commit(&r->u, t + 1);
        return 1;
    }
#endif
    int rc;
#ifdef __linux__
    do { rc = datasync ? fdatasync((int)fd) : fsync((int)fd); } while (rc < 0 && errno == EINTR);
#else
    (void)datasync;
    do { rc = fsync((int)fd); } while (rc < 0 && errno == EINTR);
#endif
#if defined(POSIX_FADV_DONTNEED)
    if (rc == 0) ior_fadv_after_fsync((int)fd);
#endif
    ior_q_push(r, IOR_EV_FILE_FSYNC, tag, 0, -1, rc < 0 ? -(int64_t)errno : 0);
    return 1;
}

uint8_t goose_ior_submit_timeout(int64_t h, int64_t timeout_ms, int64_t tag) {
    ior_ring *r = ior_get(h);
    if (!r || timeout_ms < 0) return 0;
    int tslot = -1;
    for (int i = 0; i < IOR_MAX_TIMERS; i++) if (!r->timers[i].active) { tslot = i; break; }
    if (tslot < 0) return 0;
    r->timers[tslot].active = 1;
    r->timers[tslot].tag = tag;
    r->timers[tslot].deadline_ms = ior_now_ms() + (uint64_t)timeout_ms;
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        r->timers[tslot].ts.tv_sec = timeout_ms / 1000;
        r->timers[tslot].ts.tv_nsec = (timeout_ms % 1000) * 1000000LL;
        uint32_t t = 0;
        if (!ior_u_reserve_sqes(&r->u, 1, &t)) { r->timers[tslot].active = 0; return 0; }
        struct io_uring_sqe *sqe = ior_u_at(&r->u, t);
        sqe->opcode = IORING_OP_TIMEOUT;
        sqe->addr = (uint64_t)(uintptr_t)&r->timers[tslot].ts;
        sqe->len = 1;
        sqe->user_data = ior_pack_ud(IOR_UD_TIMEOUT, (uint32_t)tslot, (uint64_t)tag);
        ior_u_commit(&r->u, t + 1);
        return 1;
    }
#endif
    return 1;
}

int64_t goose_ior_wake_fd(int64_t h) {
    ior_ring *r = ior_get(h);
    return r ? (int64_t)r->wake_fd : -1;
}

void goose_ior_wake(int64_t h) {
    pthread_mutex_lock(&ior_mu);
    ior_ring *r = ior_get(h);
    if (r) {
        int wfd = r->wake_wfd >= 0 ? r->wake_wfd : r->wake_fd;
        if (wfd >= 0) {
            uint64_t one = 1;
            ssize_t _w = write(wfd, &one, sizeof(one));
            (void)_w;
        }
    }
    pthread_mutex_unlock(&ior_mu);
}

int64_t goose_ior_backend(int64_t h) {
    ior_ring *r = ior_get(h);
    return r ? r->backend : 0;
}

/* Handles `-EIO` on a kTLS-RX socket by inspecting `TLS_GET_RECORD_TYPE` via `recvmsg`.
   Returns: 1 = benign record consumed (re-arm recv), 2 = `IOR_EV_TLS_CTRL` emitted (caller handles rekey/GOAWAY), 0 = close. */
static int ior_handle_ktls_eio(ior_ring *r, int32_t slot, ior_posix_slot *sl,
                               gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                               gs_rref ev_aux, gs_rref ev_lens, int64_t *nev) {
    (void)r;
#if defined(__linux__) && defined(IOR_HAS_KTLS) && defined(SOL_TLS) && defined(TLS_GET_RECORD_TYPE)
    if (!sl->ktls_rx || sl->fd < 0) return 0;
    uint8_t buf[256];
    char cbuf[CMSG_SPACE(sizeof(uint8_t))];
    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = sizeof(buf);
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    ssize_t n = recvmsg(sl->fd, &msg, MSG_DONTWAIT);
    if (n <= 0) return 0;
    uint8_t rec_type = 0;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == SOL_TLS && cm->cmsg_type == TLS_GET_RECORD_TYPE &&
            cm->cmsg_len >= CMSG_LEN(sizeof(uint8_t))) {
            rec_type = *(const uint8_t *)CMSG_DATA(cm);
            break;
        }
    }
    if (rec_type == 21u) {
        /* TLS Alert (e.g. close_notify 01 00): clean EOF close. */
        return 0;
    }
    if (rec_type == 22u && n >= 1) {
        /* TLS Handshake post-handshake control message: 0x04 NewSessionTicket (benign), 0x18 KeyUpdate. */
        if (buf[0] == 0x04u) return 1;
        /* Strict RFC 8446 §4.6.3 KeyUpdate framing: type=0x18, length=0x000001, update_requested in {0, 1}. */
        if (buf[0] == 0x18u && n == 5 && buf[1] == 0u && buf[2] == 0u && buf[3] == 1u &&
            (buf[4] == 0u || buf[4] == 1u)) {
            int64_t req_upd = (int64_t)buf[4];
            ior_push_i64(ev_kinds, IOR_EV_TLS_CTRL);
            ior_push_i64(ev_slots, slot);
            ior_push_i64(ev_gens, sl->gen);
            ior_push_i64(ev_aux, 22);
            ior_push_i64(ev_lens, (0x18 << 8) | req_upd);
            (*nev)++;
            return 2;
        }
    }
#else
    (void)slot; (void)sl; (void)ev_kinds; (void)ev_slots; (void)ev_gens; (void)ev_aux; (void)ev_lens; (void)nev;
#endif
    return 0;
}

static void ior_fire_expired_timers(ior_ring *r, gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                                    gs_rref ev_aux, gs_rref ev_lens, int64_t *nev, int *tmo) {
    uint64_t now = ior_now_ms();
    for (int i = 0; i < IOR_MAX_TIMERS; i++) {
        if (!r->timers[i].active) continue;
        if (r->timers[i].deadline_ms <= now) {
            r->timers[i].active = 0;
            ior_push_i64(ev_kinds, IOR_EV_TIMEOUT);
            ior_push_i64(ev_slots, r->timers[i].tag);
            ior_push_i64(ev_gens, 0);
            ior_push_i64(ev_aux, 0);
            ior_push_i64(ev_lens, 0);
            (*nev)++;
        } else if (tmo) {
            uint64_t rem = r->timers[i].deadline_ms - now;
            if (rem > 60000ULL) rem = 60000ULL;
            if (*tmo < 0 || (int)rem < *tmo) *tmo = (int)rem;
        }
    }
}

int64_t goose_ior_wait(int64_t h, gs_rref ev_kinds, gs_rref ev_slots, gs_rref ev_gens,
                       gs_rref ev_aux, gs_rref ev_lens, int64_t timeout_ms) {
    ior_ring *r = ior_get(h);
    if (!r) return -1;
    int64_t nev = 0;
    if (r->q_count > 0) {
        for (int32_t i = 0; i < r->q_count; i++) {
            ior_push_i64(ev_kinds, r->q[i].k);
            ior_push_i64(ev_slots, r->q[i].s);
            ior_push_i64(ev_gens, r->q[i].g);
            ior_push_i64(ev_aux, r->q[i].a);
            ior_push_i64(ev_lens, r->q[i].l);
            nev++;
        }
        r->q_count = 0;
        timeout_ms = 0;
    }

#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        ior_uring_hw *u = &r->u;
        ior_u_pbuf_flush(u);
        uint8_t need_rearm = (uint8_t)(r->accept_rearm_mask & (uint8_t)(~r->accept_armed_mask));
        for (int li = 0; need_rearm && li < IOR_MAX_LISTENERS; li++) {
            if (need_rearm & (uint8_t)(1u << li)) (void)ior_u_arm_accept_idx(r, li);
        }
        int32_t tmp_rearm[1024];
        if (r->any_close_rearm) {
            int ovf = r->close_rearm_ovf;
            int32_t n_cr = r->close_rearm_n;
            if (!ovf && n_cr > 0) memcpy(tmp_rearm, r->close_rearm_q, (size_t)n_cr * sizeof(int32_t));
            r->any_close_rearm = 0;
            r->close_rearm_ovf = 0;
            r->close_rearm_n = 0;
            if (!ovf) {
                for (int32_t k = 0; k < n_cr; k++) {
                    int32_t s = tmp_rearm[k];
                    if (s >= 0 && s < r->max_slots && r->slots[s].close_pending == 1 && r->slots[s].state != IOR_SLOT_FREE) {
                        if (!ior_u_arm_close(r, s, r->slots[s].gen, 0)) {
                            for (int32_t j = k + 1; j < n_cr; j++) ior_push_close_rearm(r, tmp_rearm[j]);
                            break;
                        }
                    }
                }
            } else {
                for (int32_t s = 0; s < r->max_slots; s++) {
                    if (r->slots[s].close_pending == 1 && r->slots[s].state != IOR_SLOT_FREE) {
                        if (!ior_u_arm_close(r, s, r->slots[s].gen, 0)) { r->any_close_rearm = 1; r->close_rearm_ovf = 1; }
                    }
                }
            }
        }
        if (r->any_recv_rearm) {
            int ovf = r->recv_rearm_ovf;
            int32_t n_rr = r->recv_rearm_n;
            if (!ovf && n_rr > 0) memcpy(tmp_rearm, r->recv_rearm_q, (size_t)n_rr * sizeof(int32_t));
            r->any_recv_rearm = 0;
            r->recv_rearm_ovf = 0;
            r->recv_rearm_n = 0;
            if (!ovf) {
                for (int32_t k = 0; k < n_rr; k++) {
                    int32_t s = tmp_rearm[k];
                    if (s >= 0 && s < r->max_slots && r->slots[s].recv_rearm && r->slots[s].state == IOR_SLOT_ACTIVE) {
                        if (!ior_u_arm_recv(r, s, r->slots[s].gen)) ior_push_recv_rearm(r, s);
                    }
                }
            } else {
                for (int32_t s = 0; s < r->max_slots; s++) {
                    if (r->slots[s].recv_rearm && r->slots[s].state == IOR_SLOT_ACTIVE) {
                        if (!ior_u_arm_recv(r, s, r->slots[s].gen)) { r->any_recv_rearm = 1; r->recv_rearm_ovf = 1; }
                    }
                }
            }
        }
        uint32_t to_submit = ior_u_pending(u);
        uint32_t cq_head = *u->cq_head;
        uint32_t cq_tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail, memory_order_acquire);
        if (cq_head == cq_tail && nev == 0) {
            r->st_syscalls++;
            r->st_sqes += (int64_t)to_submit;
            if (timeout_ms >= 0) {
                struct __kernel_timespec ts;
                ts.tv_sec = timeout_ms / 1000;
                ts.tv_nsec = (timeout_ms % 1000) * 1000000LL;
                struct io_uring_getevents_arg arg;
                memset(&arg, 0, sizeof(arg));
                arg.ts = (uint64_t)(uintptr_t)&ts;
                int rc = (int)syscall(__NR_io_uring_enter, u->enter_fd, to_submit,
                                      timeout_ms > 0 ? 1u : 0u,
                                      u->enter_flags | IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG,
                                      &arg, sizeof(arg));
                if (rc < 0 && errno != ETIME && errno != EINTR) return nev;
            } else {
                int rc = (int)syscall(__NR_io_uring_enter, u->enter_fd, to_submit, 1u,
                                      u->enter_flags | IORING_ENTER_GETEVENTS, NULL, 0);
                if (rc < 0 && errno != EINTR) return nev;
            }
            cq_tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail, memory_order_acquire);
        } else if (to_submit > 0) {
            /* Passing IORING_ENTER_GETEVENTS runs DEFER_TASKRUN completions in the same syscall. */
            r->st_syscalls++;
            r->st_sqes += (int64_t)to_submit;
            int rc = (int)syscall(__NR_io_uring_enter, u->enter_fd, to_submit, 0u,
                                  u->enter_flags | IORING_ENTER_GETEVENTS, NULL, 0);
            (void)rc;
            cq_tail = atomic_load_explicit((_Atomic uint32_t *)u->cq_tail, memory_order_acquire);
        }

        uint32_t mask = *u->cq_mask;
        int reaped = 0;
        while (cq_head != cq_tail && reaped < 1024) {
            struct io_uring_cqe cqe = u->cqes[cq_head & mask];
            cq_head++;
            reaped++;
            uint32_t op = (uint32_t)(cqe.user_data & 0xFu);
            int32_t slot = (int32_t)((cqe.user_data >> 4) & 0xFFFFFFu);
            uint64_t gen = cqe.user_data >> 28;
            if (op == IOR_UD_ACCEPT) {
                int li = (slot >= 0 && slot < IOR_MAX_LISTENERS) ? slot : 0;
                uint8_t lbit = (uint8_t)(1u << li);
                if (!(cqe.flags & IORING_CQE_F_MORE)) {
                    r->accept_armed_mask &= (uint8_t)(~lbit);
                    if (cqe.res == -EBADF || cqe.res == -EINVAL || cqe.res == -ECANCELED) {
                        r->accept_rearm_mask &= (uint8_t)(~lbit); /* fatal listener error; do not spin */
                    } else if (cqe.res == -ENFILE || cqe.res == -EMFILE || cqe.res == -ENOSPC || cqe.res == -EAGAIN) {
                        r->accept_rearm_mask |= lbit; /* defer until next close/wait instead of spinning */
                    } else {
                        ior_u_arm_accept_idx(r, li);
                    }
                }
                if (r->keep_fd && cqe.res >= 0) {
                    int cfd = cqe.res;
                    int32_t didx = -1;
                    while (r->slot_free_top > 0) {
                        int32_t cand = r->slot_free[--r->slot_free_top];
                        if (cand >= 0 && cand < r->max_slots && cand != r->fixed_disk_slot &&
                            r->slots[cand].state == IOR_SLOT_FREE) {
                            didx = cand;
                            break;
                        }
                    }
                    if (didx < 0) {
                        int32_t lim = r->alloc_range_set ? r->connect_slot_base : r->max_slots;
                        for (int32_t si = 0; si < lim; si++) {
                            if (si != r->fixed_disk_slot && r->slots[si].state == IOR_SLOT_FREE) {
                                didx = si;
                                break;
                            }
                        }
                    }
                    if (didx < 0) { close(cfd); continue; }
                    (void)ior_set_nb(cfd);
                    struct io_uring_files_update up;
                    memset(&up, 0, sizeof(up));
                    up.offset = (uint32_t)didx;
                    up.fds = (uint64_t)(uintptr_t)&cfd;
                    if (syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_FILES_UPDATE, &up, 1) < 0) {
                        close(cfd);
                        if (r->slot_free_top < r->max_slots) r->slot_free[r->slot_free_top++] = didx;
                        continue;
                    }
                    ior_posix_slot *sl = &r->slots[didx];
                    if (sl->state == IOR_SLOT_FREE) r->active_slots++;
                    sl->fd = cfd;
                    sl->state = IOR_SLOT_ACTIVE;
                    r->next_gen = (r->next_gen >= 0x7FFFFFFEu) ? 1u : (r->next_gen + 1u);
                    sl->gen = r->next_gen;
                    sl->rx_in_flight = 0;
                    sl->rx_multishot = 0;
                    sl->rx_promoted = 0;
                    sl->from_keep_fd = 1;
                    sl->ktls_rx = 0;
                    sl->ktls_tx = 0;
                    sl->tx_in_flight = 0;
                    sl->tx_linked = 0;
                    sl->tx_after = IOR_AFTER_NONE;
                    sl->tx_q_len = 0;
                    sl->tx_q_has_after = 0;
                    sl->close_pending = 0;
                    sl->emit_close = 0;
                    sl->recv_rearm = 0;
                    if (!ior_u_arm_recv(r, didx, sl->gen)) {
                        ior_u_arm_close(r, didx, sl->gen, 0);
                        continue;
                    }
                    ior_push_i64(ev_kinds, IOR_EV_ACCEPT);
                    ior_push_i64(ev_slots, didx);
                    ior_push_i64(ev_gens, sl->gen);
                    ior_push_i64(ev_aux, didx);
                    ior_push_i64(ev_lens, (int64_t)li);
                    nev++;
                } else if (!r->keep_fd && cqe.res >= 0 && cqe.res < r->max_slots) {
                    int32_t didx = cqe.res;
                    ior_posix_slot *sl = &r->slots[didx];
                    if (sl->state == IOR_SLOT_FREE) r->active_slots++;
                    sl->fd = -1;
                    sl->state = IOR_SLOT_ACTIVE;
                    r->next_gen = (r->next_gen >= 0x7FFFFFFEu) ? 1u : (r->next_gen + 1u);
                    sl->gen = r->next_gen;
                    sl->rx_in_flight = 0;
                    sl->rx_multishot = 0;
                    sl->rx_promoted = 0;
                    sl->from_keep_fd = 0;
                    sl->ktls_rx = 0;
                    sl->ktls_tx = 0;
                    sl->tx_in_flight = 0;
                    sl->tx_linked = 0;
                    sl->tx_after = IOR_AFTER_NONE;
                    sl->tx_q_len = 0;
                    sl->tx_q_has_after = 0;
                    sl->close_pending = 0;
                    sl->emit_close = 0;
                    sl->recv_rearm = 0;
                    if (!ior_u_arm_recv(r, didx, sl->gen)) {
                        ior_u_arm_close(r, didx, sl->gen, 0);
                        continue;
                    }
                    ior_push_i64(ev_kinds, IOR_EV_ACCEPT);
                    ior_push_i64(ev_slots, didx);
                    ior_push_i64(ev_gens, sl->gen);
                    ior_push_i64(ev_aux, didx);
                    ior_push_i64(ev_lens, (int64_t)li);
                    nev++;
                }
            } else if (op == IOR_UD_RECV) {
                int has_buf = (cqe.flags & IORING_CQE_F_BUFFER) != 0;
                int has_more = (cqe.flags & IORING_CQE_F_MORE) != 0;
                int32_t bid = has_buf ? (int32_t)(cqe.flags >> IORING_CQE_BUFFER_SHIFT) : -1;
                if (slot < 0 || slot >= r->max_slots) {
                    if (has_buf) ior_u_pbuf_push(r, (uint16_t)bid);
                    continue;
                }
                ior_posix_slot *sl = &r->slots[slot];
                if (sl->gen == (uint32_t)gen && !has_more) sl->rx_in_flight = 0;
                if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen) {
                    if (has_buf) ior_u_pbuf_push(r, (uint16_t)bid);
                    continue;
                }
                if (cqe.res > 0 && has_buf) {
                    ior_push_i64(ev_kinds, IOR_EV_RECV);
                    ior_push_i64(ev_slots, slot);
                    ior_push_i64(ev_gens, sl->gen);
                    ior_push_i64(ev_aux, bid);
                    ior_push_i64(ev_lens, cqe.res);
                    nev++;
                } else {
                    if (has_buf) ior_u_pbuf_push(r, (uint16_t)bid);
                    if (cqe.res == -EINVAL && (sl->rx_multishot || r->u.poll_first)) {
                        if (r->u.poll_first) r->u.poll_first = 0;
                        else { r->u.multishot_recv = 0; sl->rx_multishot = 0; }
                        sl->recv_rearm = 1;
                        ior_push_recv_rearm(r, slot);
                    } else if (cqe.res == -ENOBUFS) {
                        r->st_enobufs++;
                        sl->recv_rearm = 1;
                        ior_push_recv_rearm(r, slot);
                    } else if (cqe.res == -EIO && sl->ktls_rx) {
                        int krc = ior_handle_ktls_eio(r, slot, sl, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                        if (krc == 1) {
                            sl->recv_rearm = 1;
                            ior_push_recv_rearm(r, slot);
                        } else if (krc == 0) {
                            ior_u_arm_close(r, slot, sl->gen, 1);
                        }
                    } else if (cqe.res != -ECANCELED) {
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    }
                }
            } else if (op == IOR_UD_SEND) {
                if (slot < 0 || slot >= r->max_slots) continue;
                ior_posix_slot *sl = &r->slots[slot];
                if ((sl->state != IOR_SLOT_ACTIVE && sl->state != IOR_SLOT_CLOSING) ||
                    sl->gen != (uint32_t)gen) continue;
                int was_linked = sl->tx_linked;
                sl->tx_in_flight = 0;
                sl->tx_linked = 0;
                if (cqe.res <= 0 || sl->close_pending) {
                    ior_posix_tx_release(r, sl);
                    if (was_linked && sl->state == IOR_SLOT_CLOSING) sl->close_pending = 1;
                    ior_u_arm_close(r, slot, sl->gen, cqe.res <= 0 ? 1 : 0);
                    continue;
                }
                sl->tx_off += cqe.res;
                if (sl->tx_off < sl->tx_len) {
                    if (was_linked) {
                        ior_posix_tx_release(r, sl);
                        /* MSG_WAITALL short send canceled linked CLOSE via IOSQE_IO_LINK; re-arm close cleanly. */
                        if (sl->state == IOR_SLOT_CLOSING) sl->close_pending = 1;
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    } else if (!ior_u_submit_tx_now(r, slot)) {
                        ior_posix_tx_release(r, sl);
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    }
                    continue;
                }
                /* Full send completed. Release pooled/heap TX slab immediately & flush queued TX if any. */
                int32_t sent_bytes = sl->tx_len;
                ior_posix_tx_release(r, sl);
                if (sl->tx_sp_qn > 0 && sl->tx_sp_q) {
                    ior_sp_entry e = sl->tx_sp_q[sl->tx_sp_qh];
                    sl->tx_sp_qh = (uint8_t)((sl->tx_sp_qh + 1u) % IOR_TX_SP_QCAP);
                    sl->tx_sp_qn--;
                    sl->tx_sp_q_bytes -= e.len;
                    sl->tx_pool_id = -1;
                    sl->tx_buf = e.ptr; sl->tx_cap = 0; sl->tx_len = e.len; sl->tx_off = 0;
                    sl->tx_sp_handle = e.handle; sl->tx_sp_rel = e.rel;
                    if (e.after > sl->tx_after) sl->tx_after = e.after;
                    if (!ior_u_submit_tx_now(r, slot)) {
                        ior_posix_tx_release(r, sl);
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    }
                    continue;
                }
                if (sl->tx_q_len > 0) {
                    sl->tx_buf = sl->tx_q; sl->tx_cap = sl->tx_q_cap; sl->tx_len = sl->tx_q_len; sl->tx_off = 0;
                    sl->tx_pool_id = -1;
                    sl->tx_q = NULL; sl->tx_q_cap = 0; sl->tx_q_len = 0;
                    if (sl->tx_q_has_after) {
                        if (sl->tx_q_after > sl->tx_after) sl->tx_after = sl->tx_q_after;
                        sl->tx_q_has_after = 0;
                    }
                    if (!ior_u_submit_tx_now(r, slot)) {
                        ior_posix_tx_release(r, sl);
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    }
                    continue;
                }
                if (!was_linked) {
                    uint8_t after = (sl->tx_q_has_after && sl->tx_q_after > sl->tx_after) ? sl->tx_q_after : sl->tx_after;
                    sl->tx_after = IOR_AFTER_NONE;
                    sl->tx_q_has_after = 0;
                    if (after == IOR_AFTER_RECV) {
                        if (!ior_u_arm_recv(r, slot, sl->gen)) ior_u_arm_close(r, slot, sl->gen, 1);
                    } else if (after == IOR_AFTER_CLOSE) {
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    } else {
                        ior_push_i64(ev_kinds, IOR_EV_SEND_DONE);
                        ior_push_i64(ev_slots, slot);
                        ior_push_i64(ev_gens, sl->gen);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, sent_bytes);
                        nev++;
                    }
                } else {
                    uint8_t prev_after = sl->tx_after;
                    uint8_t q_after = sl->tx_q_has_after ? sl->tx_q_after : IOR_AFTER_NONE;
                    sl->tx_after = IOR_AFTER_NONE;
                    sl->tx_q_has_after = 0;
                    if (q_after == IOR_AFTER_CLOSE && prev_after != IOR_AFTER_CLOSE) {
                        ior_u_arm_close(r, slot, sl->gen, 1);
                    }
                }
            } else if (op == IOR_UD_CLOSE) {
                if (cqe.res != -ECANCELED && slot >= 0 && slot < r->max_slots &&
                    r->slots[slot].state == IOR_SLOT_CLOSING &&
                    r->slots[slot].gen == (uint32_t)gen) {
                    uint8_t emit_ev = r->slots[slot].emit_close;
                    if (r->slots[slot].fd >= 0) { close(r->slots[slot].fd); r->slots[slot].fd = -1; }
                    if (r->active_slots > 0) r->active_slots--;
                    ior_posix_tx_release(r, &r->slots[slot]);
                    ior_sp_q_clear(r->slots[slot].tx_sp_q, &r->slots[slot].tx_sp_qh, &r->slots[slot].tx_sp_qn, &r->slots[slot].tx_sp_q_bytes);
                    if (r->slots[slot].tx_q) { free(r->slots[slot].tx_q); r->slots[slot].tx_q = NULL; r->slots[slot].tx_q_cap = 0; r->slots[slot].tx_q_len = 0; }
                    uint8_t was_kfd = r->slots[slot].from_keep_fd;
                    r->slots[slot].state = IOR_SLOT_FREE;
                    r->slots[slot].rx_in_flight = 0;
                    r->slots[slot].rx_multishot = 0;
                    r->slots[slot].rx_promoted = 0;
                    r->slots[slot].from_keep_fd = 0;
                    r->slots[slot].ktls_rx = 0;
                    r->slots[slot].ktls_tx = 0;
                    r->slots[slot].tx_in_flight = 0;
                    r->slots[slot].close_pending = 0;
                    r->slots[slot].emit_close = 0;
                    if (was_kfd && r->slot_free_top < r->max_slots) {
                        r->slot_free[r->slot_free_top++] = slot;
                    }
                    if (emit_ev) {
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, slot);
                        ior_push_i64(ev_gens, (int64_t)gen);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                    }
                }
            } else if (op == IOR_UD_WAKE) {
                if (cqe.res >= 0) {
                    uint64_t v = 0;
                    while (read(r->wake_fd, &v, sizeof(v)) > 0) {}
                    ior_u_arm_wake(r);
                    ior_push_i64(ev_kinds, IOR_EV_WAKE);
                    ior_push_i64(ev_slots, -1);
                    ior_push_i64(ev_gens, 0);
                    ior_push_i64(ev_aux, 0);
                    ior_push_i64(ev_lens, 0);
                    nev++;
                } else if (cqe.res != -ECANCELED && cqe.res != -EBADF) {
                    ior_u_arm_wake(r);
                }
            } else if (op == IOR_UD_FILE) {
                if (slot >= 0 && slot < IOR_MAX_FILEOPS && r->file_ops[slot].active) {
                    int64_t ftag = r->file_ops[slot].tag;
                    int64_t foff = r->file_ops[slot].off;
                    int ffd = r->file_ops[slot].fd;
                    int32_t bid = r->file_ops[slot].buf_id;
                    uint8_t fkind = r->file_ops[slot].kind;
                    void *wbuf = r->file_ops[slot].wbuf;
                    r->file_ops[slot].active = 0;
                    r->file_ops[slot].wbuf = NULL;
                    if (wbuf) ior_aligned_free(wbuf);
#if defined(POSIX_FADV_DONTNEED)
                    if (fkind == IOR_FOP_READ && cqe.res > 0) ior_fadv_note_read(ffd, foff, (int64_t)cqe.res);
                    else if (fkind == IOR_FOP_WRITE && cqe.res > 0) ior_fadv_note_write(ffd, (int64_t)cqe.res);
                    else if (fkind == IOR_FOP_FSYNC && cqe.res == 0) ior_fadv_after_fsync(ffd);
#else
                    (void)foff; (void)ffd;
#endif
                    if (fkind == IOR_FOP_WRITE && bid >= IOR_FSLAB_BID_BASE) {
                        ior_rx_free_local(r, bid);
                        bid = -1;
                    }
                    if (fkind == IOR_FOP_READ && cqe.res <= 0 && bid >= 0) {
                        ior_rx_free_local(r, bid);
                        bid = -1;
                    }
                    int64_t evk = fkind == IOR_FOP_WRITE ? IOR_EV_FILE_WRITE
                                : (fkind == IOR_FOP_FSYNC ? IOR_EV_FILE_FSYNC : IOR_EV_FILE_READ);
                    ior_push_i64(ev_kinds, evk);
                    ior_push_i64(ev_slots, ftag);
                    ior_push_i64(ev_gens, 0);
                    ior_push_i64(ev_aux, bid);
                    ior_push_i64(ev_lens, cqe.res);
                    nev++;
                }
            } else if (op == IOR_UD_TIMEOUT) {
                if (slot >= 0 && slot < IOR_MAX_TIMERS && r->timers[slot].active) {
                    int64_t ttag = r->timers[slot].tag;
                    r->timers[slot].active = 0;
                    ior_push_i64(ev_kinds, IOR_EV_TIMEOUT);
                    ior_push_i64(ev_slots, ttag);
                    ior_push_i64(ev_gens, 0);
                    ior_push_i64(ev_aux, 0);
                    ior_push_i64(ev_lens, 0);
                    nev++;
                }
            }
        }
        r->st_cqes += (int64_t)reaped;
        atomic_store_explicit((_Atomic uint32_t *)u->cq_head, cq_head, memory_order_release);
        return nev;
    }
#endif

    /* Fallback epoll / POSIX poll proactor emulation. */
    int tmo = timeout_ms < 0 ? -1 : (timeout_ms > 60000 ? 60000 : (int)timeout_ms);
    ior_fire_expired_timers(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev, &tmo);
    if (nev > 0) tmo = 0;

#ifdef __linux__
    if (r->backend == IOR_BE_EPOLL) {
        struct epoll_event evs[256];
        r->st_syscalls++;
        int n = epoll_wait(r->epfd, evs, 256, tmo);
        if (n <= 0) {
            ior_fire_expired_timers(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev, NULL);
            return nev;
        }
        r->st_cqes += (int64_t)n;
        for (int i = 0; i < n; i++) {
            uint64_t ud = evs[i].data.u64;
            uint32_t op = (uint32_t)(ud & 0xFu);
            int32_t slot = (int32_t)((ud >> 4) & 0xFFFFFFu);
            uint32_t gen = (uint32_t)(ud >> 28);
            if (op == IOR_UD_WAKE) {
                uint64_t v = 0;
                ssize_t _r = read(r->wake_fd, &v, sizeof(v));
                (void)_r;
                ior_push_i64(ev_kinds, IOR_EV_WAKE);
                ior_push_i64(ev_slots, -1);
                ior_push_i64(ev_gens, 0);
                ior_push_i64(ev_aux, 0);
                ior_push_i64(ev_lens, 0);
                nev++;
            } else if (op == IOR_UD_ACCEPT) {
                int li = (slot >= 0 && slot < IOR_MAX_LISTENERS) ? slot : 0;
                int lfd = (li == 0) ? r->listen_fd
                          : (li <= r->n_extra_listeners ? r->extra_listen_fds[li - 1] : -1);
                if (lfd < 0) continue;
                for (;;) {
                    int cfd = accept4(lfd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (cfd < 0) break;
                    if (r->slot_free_top <= 0) { close(cfd); break; }
                    int32_t sidx = r->slot_free[--r->slot_free_top];
                    ior_posix_slot *sl = &r->slots[sidx];
                    r->active_slots++;
                    sl->fd = cfd;
                    sl->state = IOR_SLOT_ACTIVE;
                    sl->gen = ++r->next_gen;
                    sl->rx_in_flight = 0; sl->rx_multishot = 0; sl->rx_promoted = 0;
                    sl->from_keep_fd = 0; sl->ktls_rx = 0; sl->ktls_tx = 0;
                    sl->tx_in_flight = 0;
                    sl->tx_after = IOR_AFTER_NONE;
                    sl->want_write = 0;
                    struct epoll_event cev;
                    memset(&cev, 0, sizeof(cev));
                    cev.events = EPOLLIN | EPOLLRDHUP;
                    cev.data.u64 = ior_pack_ud(IOR_UD_RECV, (uint32_t)sidx, sl->gen);
                    if (epoll_ctl(r->epfd, EPOLL_CTL_ADD, cfd, &cev) != 0) {
                        ior_fb_close_slot(r, sidx);
                        continue;
                    }
                    ior_push_i64(ev_kinds, IOR_EV_ACCEPT);
                    ior_push_i64(ev_slots, sidx);
                    ior_push_i64(ev_gens, sl->gen);
                    ior_push_i64(ev_aux, cfd);
                    ior_push_i64(ev_lens, (int64_t)li);
                    nev++;
                }
            } else if (op == IOR_UD_RECV && slot >= 0 && slot < r->max_slots) {
                ior_posix_slot *sl = &r->slots[slot];
                if (sl->state != IOR_SLOT_ACTIVE || sl->gen != gen) continue;
                if ((evs[i].events & EPOLLOUT) && sl->tx_in_flight) {
                    while (sl->tx_off < sl->tx_len) {
                        ssize_t wn = send(sl->fd, sl->tx_buf + sl->tx_off,
                                          (size_t)(sl->tx_len - sl->tx_off), MSG_NOSIGNAL);
                        if (wn > 0) { sl->tx_off += (int32_t)wn; continue; }
                        if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
                        uint32_t g = sl->gen;
                        ior_fb_close_slot(r, slot);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                        ior_push_i64(ev_slots, slot);
                        ior_push_i64(ev_gens, g);
                        ior_push_i64(ev_aux, 0);
                        ior_push_i64(ev_lens, 0);
                        nev++;
                        goto next_ep;
                    }
                    if (sl->tx_off >= sl->tx_len) {
                        int32_t sent_bytes = sl->tx_len;
                        sl->tx_in_flight = 0;
                        uint8_t after = sl->tx_after;
                        sl->tx_after = IOR_AFTER_NONE;
                        ior_posix_tx_release(r, sl);
                        ior_fb_mod_epoll(r, slot, 0);
                        if (after == IOR_AFTER_CLOSE) {
                            uint32_t g = sl->gen;
                            ior_fb_close_slot(r, slot);
                            ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                            ior_push_i64(ev_slots, slot);
                            ior_push_i64(ev_gens, g);
                            ior_push_i64(ev_aux, 0);
                            ior_push_i64(ev_lens, 0);
                            nev++;
                            goto next_ep;
                        } else if (after == IOR_AFTER_NONE) {
                            ior_push_i64(ev_kinds, IOR_EV_SEND_DONE);
                            ior_push_i64(ev_slots, slot);
                            ior_push_i64(ev_gens, sl->gen);
                            ior_push_i64(ev_aux, 0);
                            ior_push_i64(ev_lens, sent_bytes);
                            nev++;
                        }
                    }
                }
                if (evs[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                    int32_t bid = ior_rx_alloc(r);
                    if (bid < 0) continue;
                    ssize_t nr = recv(sl->fd, r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size,
                                      (size_t)r->rx_buf_size, 0);
                    if (nr > 0) {
                        ior_push_i64(ev_kinds, IOR_EV_RECV);
                        ior_push_i64(ev_slots, slot);
                        ior_push_i64(ev_gens, sl->gen);
                        ior_push_i64(ev_aux, bid);
                        ior_push_i64(ev_lens, (int64_t)nr);
                        nev++;
                    } else {
                        ior_rx_free_local(r, bid);
                        if (nr < 0 && errno == EIO && sl->ktls_rx) {
                            int krc = ior_handle_ktls_eio(r, slot, sl, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev);
                            if (krc == 0) {
                                uint32_t g = sl->gen;
                                ior_fb_close_slot(r, slot);
                                ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                                ior_push_i64(ev_slots, slot);
                                ior_push_i64(ev_gens, g);
                                ior_push_i64(ev_aux, 0);
                                ior_push_i64(ev_lens, 0);
                                nev++;
                            }
                        } else if (nr == 0 || !(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                            uint32_t g = sl->gen;
                            ior_fb_close_slot(r, slot);
                            ior_push_i64(ev_kinds, IOR_EV_CLOSE);
                            ior_push_i64(ev_slots, slot);
                            ior_push_i64(ev_gens, g);
                            ior_push_i64(ev_aux, 0);
                            ior_push_i64(ev_lens, 0);
                            nev++;
                        }
                    }
                }
            next_ep:;
            }
        }
        return nev;
    }
#endif

    /* Generic POSIX `poll()` fallback (macOS / BSD) with cached pollfd/map arrays. */
    int32_t cap_p = r->max_slots + 1 + IOR_MAX_LISTENERS;
    if (r->poll_cap < cap_p) {
        struct pollfd *npf = (struct pollfd *)realloc(r->poll_fds, (size_t)cap_p * sizeof(struct pollfd));
        int32_t *npm = (int32_t *)realloc(r->poll_map, (size_t)cap_p * sizeof(int32_t));
        if (!npf || !npm) {
            if (npf) r->poll_fds = npf;
            if (npm) r->poll_map = npm;
            return nev;
        }
        r->poll_fds = npf;
        r->poll_map = npm;
        r->poll_cap = cap_p;
    }
    struct pollfd *pfds = r->poll_fds;
    int32_t *pmap = r->poll_map;
    int np = 0;
    if (r->wake_fd >= 0) { pfds[np].fd = r->wake_fd; pfds[np].events = POLLIN; pfds[np].revents = 0; pmap[np++] = -2; }
    if (r->listen_fd >= 0) { pfds[np].fd = r->listen_fd; pfds[np].events = POLLIN; pfds[np].revents = 0; pmap[np++] = -10; }
    for (int li = 0; li < r->n_extra_listeners; li++) {
        if (r->extra_listen_fds[li] >= 0) {
            pfds[np].fd = r->extra_listen_fds[li]; pfds[np].events = POLLIN; pfds[np].revents = 0;
            pmap[np++] = -11 - li;
        }
    }
    for (int32_t s = 0; s < r->max_slots; s++) {
        if (r->slots[s].state == IOR_SLOT_ACTIVE && r->slots[s].fd >= 0) {
            pfds[np].fd = r->slots[s].fd;
            pfds[np].events = POLLIN | (r->slots[s].tx_in_flight ? POLLOUT : 0);
            pfds[np].revents = 0;
            pmap[np++] = s;
        }
    }
    r->st_syscalls++;
    int pr = poll(pfds, (nfds_t)np, tmo);
    if (pr <= 0) {
        ior_fire_expired_timers(r, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, &nev, NULL);
        return nev;
    }
    r->st_cqes += (int64_t)pr;
    for (int i = 0; i < np; i++) {
        if (!pfds[i].revents) continue;
        int32_t tag = pmap[i];
        if (tag == -2) {
            uint64_t v = 0;
            while (read(r->wake_fd, &v, sizeof(v)) > 0) {}
            ior_push_i64(ev_kinds, IOR_EV_WAKE);
            ior_push_i64(ev_slots, -1); ior_push_i64(ev_gens, 0); ior_push_i64(ev_aux, 0); ior_push_i64(ev_lens, 0);
            nev++;
        } else if (tag <= -10) {
            int li = -10 - tag;
            int lfd = (li == 0) ? r->listen_fd
                      : (li > 0 && li <= r->n_extra_listeners ? r->extra_listen_fds[li - 1] : -1);
            if (lfd < 0) continue;
            for (;;) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) break;
                if (!ior_set_nb(cfd) || r->slot_free_top <= 0) { close(cfd); break; }
                ior_tune_tcp_sock(cfd);
                int32_t sidx = r->slot_free[--r->slot_free_top];
                ior_posix_slot *sl = &r->slots[sidx];
                r->active_slots++;
                sl->fd = cfd; sl->state = IOR_SLOT_ACTIVE; sl->gen = ++r->next_gen;
                sl->rx_in_flight = 0; sl->rx_multishot = 0; sl->rx_promoted = 0;
                sl->from_keep_fd = 0; sl->ktls_rx = 0; sl->ktls_tx = 0;
                sl->tx_in_flight = 0; sl->tx_after = IOR_AFTER_NONE; sl->want_write = 0;
                ior_push_i64(ev_kinds, IOR_EV_ACCEPT);
                ior_push_i64(ev_slots, sidx); ior_push_i64(ev_gens, sl->gen);
                ior_push_i64(ev_aux, cfd); ior_push_i64(ev_lens, (int64_t)li);
                nev++;
            }
        } else {
            ior_posix_slot *sl = &r->slots[tag];
            if (sl->state != IOR_SLOT_ACTIVE) continue;
            if ((pfds[i].revents & POLLOUT) && sl->tx_in_flight) {
                while (sl->tx_off < sl->tx_len) {
                    ssize_t wn = send(sl->fd, sl->tx_buf + sl->tx_off, (size_t)(sl->tx_len - sl->tx_off), 0);
                    if (wn > 0) { sl->tx_off += (int32_t)wn; continue; }
                    if (wn < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) break;
                    uint32_t g = sl->gen; ior_fb_close_slot(r, tag);
                    ior_push_i64(ev_kinds, IOR_EV_CLOSE); ior_push_i64(ev_slots, tag);
                    ior_push_i64(ev_gens, g); ior_push_i64(ev_aux, 0); ior_push_i64(ev_lens, 0);
                    nev++; goto next_poll;
                }
                if (sl->tx_off >= sl->tx_len) {
                    int32_t sent_bytes = sl->tx_len;
                    sl->tx_in_flight = 0;
                    uint8_t after = sl->tx_after; sl->tx_after = IOR_AFTER_NONE;
                    ior_posix_tx_release(r, sl);
                    if (after == IOR_AFTER_CLOSE) {
                        uint32_t g = sl->gen; ior_fb_close_slot(r, tag);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE); ior_push_i64(ev_slots, tag);
                        ior_push_i64(ev_gens, g); ior_push_i64(ev_aux, 0); ior_push_i64(ev_lens, 0);
                        nev++; goto next_poll;
                    } else if (after == IOR_AFTER_NONE) {
                        ior_push_i64(ev_kinds, IOR_EV_SEND_DONE); ior_push_i64(ev_slots, tag);
                        ior_push_i64(ev_gens, sl->gen); ior_push_i64(ev_aux, 0); ior_push_i64(ev_lens, sent_bytes);
                        nev++;
                    }
                }
            }
            if (pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) {
                int32_t bid = ior_rx_alloc(r);
                if (bid < 0) continue;
                ssize_t nr = recv(sl->fd, r->rx_slab + (size_t)bid * (size_t)r->rx_buf_size, (size_t)r->rx_buf_size, 0);
                if (nr > 0) {
                    ior_push_i64(ev_kinds, IOR_EV_RECV); ior_push_i64(ev_slots, tag);
                    ior_push_i64(ev_gens, sl->gen); ior_push_i64(ev_aux, bid); ior_push_i64(ev_lens, (int64_t)nr);
                    nev++;
                } else {
                    ior_rx_free_local(r, bid);
                    if (nr == 0 || !(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                        uint32_t g = sl->gen; ior_fb_close_slot(r, tag);
                        ior_push_i64(ev_kinds, IOR_EV_CLOSE); ior_push_i64(ev_slots, tag);
                        ior_push_i64(ev_gens, g); ior_push_i64(ev_aux, 0); ior_push_i64(ev_lens, 0);
                        nev++;
                    }
                }
            }
        next_poll:;
        }
    }
    return nev;
}

/* Stage 45B (`CP-030`): Outbound non-blocking connect adopting socket directly into io_uring / epoll / poll ring.
   Returns packed `((int64_t)gen << 32) | (uint32_t)slot`, or `-1` on failure. */
int64_t goose_ior_connect(int64_t h, ior_bytes host, int64_t port, int64_t timeout_ms) {
    ior_ring *r = ior_get(h);
    if (!r || !host.data || host.len <= 0 || host.len >= 256 || port <= 0 || port > 65535) return -1;
    if (memchr(host.data, 0, (size_t)host.len) != NULL) return -1;
    char hbuf[256];
    memcpy(hbuf, host.data, (size_t)host.len);
    hbuf[host.len] = '\0';
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    char pbuf[16];
    snprintf(pbuf, sizeof(pbuf), "%lld", (long long)port);
    if (getaddrinfo(hbuf, pbuf, &hints, &res) != 0 || !res) return -1;

    int cfd = -1;
    uint64_t ms_clamped = (uint64_t)(timeout_ms > 0 ? (timeout_ms > 60000 ? 60000 : timeout_ms) : 5000);
    uint64_t deadline = ior_now_ms() + ms_clamped;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        uint64_t now_ms = ior_now_ms();
        if (now_ms >= deadline) break;
#if defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
        int s = socket(ai->ai_family, ai->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, ai->ai_protocol);
#else
        int s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s >= 0) {
            int fl = fcntl(s, F_GETFL, 0);
            if (fl >= 0) fcntl(s, F_SETFL, fl | O_NONBLOCK);
            fcntl(s, F_SETFD, FD_CLOEXEC);
        }
#endif
        if (s < 0) continue;
        int rc = connect(s, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) { cfd = s; break; }
        if (errno == EINPROGRESS) {
            int pr = 0;
            for (;;) {
                uint64_t cur_ms = ior_now_ms();
                if (cur_ms >= deadline) { pr = 0; break; }
                struct pollfd pfd;
                pfd.fd = s; pfd.events = POLLOUT; pfd.revents = 0;
                pr = poll(&pfd, 1, (int)(deadline - cur_ms));
                if (pr < 0 && errno == EINTR) continue;
                if (pr > 0 && !(pfd.revents & POLLOUT)) pr = 0;
                break;
            }
            int soerr = 0; socklen_t slen = sizeof(soerr);
            if (pr > 0 && getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 && soerr == 0) {
                cfd = s; break;
            }
        }
        close(s);
    }
    freeaddrinfo(res);
    if (cfd < 0) return -1;

    ior_tune_tcp_sock(cfd);
#ifdef IOR_HAS_URING_PROACTOR
    if (r->backend == IOR_BE_URING) {
        if (r->listen_fd >= 0 && !r->alloc_range_set) { close(cfd); return -1; }
        int32_t sidx = -1;
        int32_t scan_base = (r->listen_fd < 0) ? 0 : r->connect_slot_base;
        for (int32_t i = scan_base; i < r->max_slots; i++) {
            if (i != r->fixed_disk_slot && r->slots[i].state == IOR_SLOT_FREE) { sidx = i; break; }
        }
        if (sidx < 0) { close(cfd); return -1; }
        struct io_uring_files_update up;
        memset(&up, 0, sizeof(up));
        up.offset = (uint32_t)sidx;
        up.fds = (uint64_t)(uintptr_t)&cfd;
        if (syscall(__NR_io_uring_register, r->u.ring_fd, IORING_REGISTER_FILES_UPDATE, &up, 1) < 0) {
            close(cfd);
            return -1;
        }
        ior_posix_slot *sl = &r->slots[sidx];
        sl->fd = cfd; /* kept alongside fixed file for kTLS setsockopt; closed in ior_u_arm_close/linked close */
        sl->state = IOR_SLOT_ACTIVE;
        r->next_gen = (r->next_gen >= 0x7FFFFFFEu) ? 1u : (r->next_gen + 1u);
        sl->gen = r->next_gen;
        sl->rx_in_flight = 0;
        sl->rx_multishot = 0;
        sl->rx_promoted = 0;
        sl->from_keep_fd = 0;
        sl->ktls_rx = 0;
        sl->ktls_tx = 0;
        sl->tx_in_flight = 0;
        sl->tx_linked = 0;
        sl->tx_after = IOR_AFTER_NONE;
        sl->tx_q_len = 0;
        sl->tx_q_has_after = 0;
        sl->close_pending = 0;
        sl->emit_close = 0;
        sl->recv_rearm = 0;
        r->active_slots++;
        return (int64_t)((((uint64_t)sl->gen) << 32) | (uint64_t)(uint32_t)sidx);
    }
#endif
    if (r->slot_free_top <= 0) { close(cfd); return -1; }
    int32_t sidx = r->slot_free[--r->slot_free_top];
    ior_posix_slot *sl = &r->slots[sidx];
    sl->fd = cfd;
    sl->state = IOR_SLOT_ACTIVE;
    r->next_gen = (r->next_gen >= 0x7FFFFFFEu) ? 1u : (r->next_gen + 1u);
    sl->gen = r->next_gen;
    sl->rx_in_flight = 0;
    sl->rx_multishot = 0;
    sl->rx_promoted = 0;
    sl->from_keep_fd = 0;
    sl->ktls_rx = 0;
    sl->ktls_tx = 0;
    sl->tx_in_flight = 0;
    sl->tx_linked = 0;
    sl->tx_after = IOR_AFTER_NONE;
    sl->tx_q_len = 0;
    sl->tx_q_has_after = 0;
    sl->close_pending = 0;
    sl->want_write = 0;
    r->active_slots++;
#ifdef __linux__
    if (r->backend == IOR_BE_EPOLL && r->epfd >= 0) {
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.u64 = ior_pack_ud(IOR_UD_RECV, (uint32_t)sidx, sl->gen);
        if (epoll_ctl(r->epfd, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            ior_fb_close_slot(r, sidx);
            return -1;
        }
    }
#endif
    return (int64_t)((((uint64_t)sl->gen) << 32) | (uint64_t)(uint32_t)sidx);
}

/* Returns 0 on success, -2 on -EBUSY (Linux < 6.14 in-place rekey), -1 on error/unsupported. */
int64_t goose_ior_enable_ktls_ex(int64_t h, int64_t slot, int64_t gen, uint8_t is_tx,
                                 ior_bytes key, ior_bytes iv, ior_bytes salt, ior_bytes rec_seq) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || gen <= 0 || gen > (int64_t)UINT32_MAX) return -1;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen || sl->fd < 0) return -1;
#if defined(__linux__) && defined(IOR_HAS_KTLS) && defined(TCP_ULP) && defined(SOL_TLS) && \
    defined(TLS_TX) && defined(TLS_RX) && defined(TLS_1_3_VERSION) && defined(TLS_CIPHER_AES_GCM_128)
    if (!key.data || !iv.data || !salt.data || !rec_seq.data) return -1;
    if (iv.len != 8 || salt.len != 4 || rec_seq.len != 8) return -1;
    int valid_klen = (key.len == 16);
#ifdef TLS_CIPHER_AES_GCM_256
    if (key.len == 32) valid_klen = 1;
#endif
    if (!valid_klen) return -1;
    if (setsockopt(sl->fd, SOL_TCP, TCP_ULP, "tls", sizeof("tls")) != 0 && errno != EEXIST) return -1;
    int rc = -1;
    int saved_err = 0;
    if (key.len == 16) {
        struct tls12_crypto_info_aes_gcm_128 ci;
        memset(&ci, 0, sizeof(ci));
        ci.info.version = TLS_1_3_VERSION;
        ci.info.cipher_type = TLS_CIPHER_AES_GCM_128;
        memcpy(ci.key, key.data, 16);
        memcpy(ci.iv, iv.data, 8);
        memcpy(ci.salt, salt.data, 4);
        memcpy(ci.rec_seq, rec_seq.data, 8);
        rc = setsockopt(sl->fd, SOL_TLS, is_tx ? TLS_TX : TLS_RX, &ci, sizeof(ci));
        saved_err = errno;
        volatile uint8_t *vp = (volatile uint8_t *)&ci;
        for (size_t i = 0; i < sizeof(ci); i++) vp[i] = 0;
    }
#ifdef TLS_CIPHER_AES_GCM_256
    else if (key.len == 32) {
        struct tls12_crypto_info_aes_gcm_256 ci;
        memset(&ci, 0, sizeof(ci));
        ci.info.version = TLS_1_3_VERSION;
        ci.info.cipher_type = TLS_CIPHER_AES_GCM_256;
        memcpy(ci.key, key.data, 32);
        memcpy(ci.iv, iv.data, 8);
        memcpy(ci.salt, salt.data, 4);
        memcpy(ci.rec_seq, rec_seq.data, 8);
        rc = setsockopt(sl->fd, SOL_TLS, is_tx ? TLS_TX : TLS_RX, &ci, sizeof(ci));
        saved_err = errno;
        volatile uint8_t *vp = (volatile uint8_t *)&ci;
        for (size_t i = 0; i < sizeof(ci); i++) vp[i] = 0;
    }
#endif
    if (rc == 0) {
        if (is_tx) sl->ktls_tx = 1;
        else { sl->ktls_rx = 1; sl->rx_promoted = 1; }
        return 0;
    }
    if (saved_err == EBUSY) return -2;
    return -1;
#else
    (void)is_tx; (void)key; (void)iv; (void)salt; (void)rec_seq;
    return -1;
#endif
}

uint8_t goose_ior_enable_ktls(int64_t h, int64_t slot, int64_t gen, uint8_t is_tx,
                              ior_bytes key, ior_bytes iv, ior_bytes salt, ior_bytes rec_seq) {
    return goose_ior_enable_ktls_ex(h, slot, gen, is_tx, key, iv, salt, rec_seq) == 0 ? 1 : 0;
}

uint8_t goose_ior_send_tls_ctrl(int64_t h, int64_t slot, int64_t gen, int64_t rec_type, ior_bytes data) {
    ior_ring *r = ior_get(h);
    if (!r || slot < 0 || slot >= r->max_slots || gen <= 0 || gen > (int64_t)UINT32_MAX) return 0;
    if (rec_type < 20 || rec_type > 23 || data.len <= 0 || data.len > 256 || !data.data) return 0;
    ior_posix_slot *sl = &r->slots[slot];
    if (sl->state != IOR_SLOT_ACTIVE || sl->gen != (uint32_t)gen || sl->fd < 0 || !sl->ktls_tx) return 0;
#if defined(__linux__) && defined(IOR_HAS_KTLS) && defined(SOL_TLS) && defined(TLS_SET_RECORD_TYPE)
    uint8_t rt = (uint8_t)rec_type;
    char cbuf[CMSG_SPACE(sizeof(uint8_t))];
    memset(cbuf, 0, sizeof(cbuf));
    struct iovec iov;
    iov.iov_base = (void *)data.data;
    iov.iov_len = (size_t)data.len;
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_TLS;
    cm->cmsg_type = TLS_SET_RECORD_TYPE;
    cm->cmsg_len = CMSG_LEN(sizeof(uint8_t));
    *(uint8_t *)CMSG_DATA(cm) = rt;
    ssize_t wn = sendmsg(sl->fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT);
    return wn == (ssize_t)data.len ? 1 : 0;
#else
    return 0;
#endif
}

#endif
