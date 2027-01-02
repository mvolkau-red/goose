/* Zero-SDK NVIDIA CUDA Driver API bridge for Goose (`packages/cuda_rt`).
   Loads `nvcuda.dll` (Windows) or `libcuda.so.1` / `/usr/lib/wsl/lib/libcuda.so.1`
   (Linux/WSL2) at runtime via LoadLibraryA/dlopen — zero CUDA Toolkit required. */
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#define CUDAAPI __stdcall
#else
#include <dlfcn.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#define CUDAAPI
#endif

#include "goose.h"
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)
typedef struct { const uint8_t *data; int64_t len; } cuda_bytes;
typedef struct { uint8_t *data; int64_t len; } cuda_mut_u8s;
typedef struct { const uint64_t *data; int64_t len; } cuda_u64s;
typedef struct { float *data; int64_t len; } cuda_mut_f32s;
typedef struct { uint32_t *data; int64_t len; } cuda_mut_u32s;
typedef struct { int32_t *data; int64_t len; } cuda_mut_i32s;
typedef struct { uint64_t *data; int64_t len; } cuda_mut_u64s;
#pragma pack(pop)

typedef int CUresult;
typedef int CUdevice;
typedef uint64_t CUdeviceptr;
typedef void *CUcontext;
typedef void *CUmodule;
typedef void *CUfunction;
typedef void *CUstream;
typedef void *CUevent;

enum {
    CU_SUCCESS_CODE = 0,
    CU_MEM_ATTACH_GLOBAL = 1,
    CU_JIT_ERROR_LOG_BUFFER = 5,
    CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES = 6,
    CU_STREAM_NON_BLOCKING = 1,
    CU_MEMHOSTREGISTER_DEVICEMAP = 2,
    CU_MEMHOSTREGISTER_READ_ONLY = 8
};

typedef CUresult (CUDAAPI *pfn_cuInit)(unsigned int);
typedef CUresult (CUDAAPI *pfn_cuDeviceGetCount)(int *);
typedef CUresult (CUDAAPI *pfn_cuDeviceGet)(CUdevice *, int);
typedef CUresult (CUDAAPI *pfn_cuDeviceGetName)(char *, int, CUdevice);
typedef CUresult (CUDAAPI *pfn_cuDeviceGetAttribute)(int *, int, CUdevice);
typedef CUresult (CUDAAPI *pfn_cuDevicePrimaryCtxRetain)(CUcontext *, CUdevice);
typedef CUresult (CUDAAPI *pfn_cuDevicePrimaryCtxRelease)(CUdevice);
typedef CUresult (CUDAAPI *pfn_cuCtxSetCurrent)(CUcontext);
typedef CUresult (CUDAAPI *pfn_cuMemAlloc_v2)(CUdeviceptr *, size_t);
typedef CUresult (CUDAAPI *pfn_cuMemAllocManaged)(CUdeviceptr *, size_t, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuMemFree_v2)(CUdeviceptr);
typedef CUresult (CUDAAPI *pfn_cuMemAllocHost_v2)(void **, size_t);
typedef CUresult (CUDAAPI *pfn_cuMemFreeHost)(void *);
typedef CUresult (CUDAAPI *pfn_cuMemHostRegister_v2)(void *, size_t, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuMemHostUnregister)(void *);
typedef CUresult (CUDAAPI *pfn_cuMemHostGetDevicePointer_v2)(CUdeviceptr *, void *, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuFuncGetAttribute)(int *, int, CUfunction);
typedef CUresult (CUDAAPI *pfn_cuMemcpyHtoDAsync_v2)(CUdeviceptr, const void *, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuMemcpyDtoHAsync_v2)(void *, CUdeviceptr, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuMemcpyDtoH_v2)(void *, CUdeviceptr, size_t);
typedef CUresult (CUDAAPI *pfn_cuMemsetD32Async)(CUdeviceptr, unsigned int, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuStreamCreate)(CUstream *, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuStreamSynchronize)(CUstream);
typedef CUresult (CUDAAPI *pfn_cuStreamDestroy_v2)(CUstream);
typedef CUresult (CUDAAPI *pfn_cuStreamWaitEvent)(CUstream, CUevent, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuMemcpyDtoDAsync_v2)(CUdeviceptr, CUdeviceptr, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuDeviceCanAccessPeer)(int *, CUdevice, CUdevice);
typedef CUresult (CUDAAPI *pfn_cuCtxEnablePeerAccess)(CUcontext, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuMemcpyPeerAsync)(CUdeviceptr, CUcontext, CUdeviceptr, CUcontext, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuEventCreate)(CUevent *, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuEventRecord)(CUevent, CUstream);
typedef CUresult (CUDAAPI *pfn_cuEventSynchronize)(CUevent);
typedef CUresult (CUDAAPI *pfn_cuEventQuery)(CUevent);
typedef CUresult (CUDAAPI *pfn_cuEventElapsedTime)(float *, CUevent, CUevent);
typedef CUresult (CUDAAPI *pfn_cuEventDestroy_v2)(CUevent);
typedef void *CUlinkState;
#define CU_JIT_INPUT_PTX 1
typedef CUresult (CUDAAPI *pfn_cuDriverGetVersion)(int *);
typedef CUresult (CUDAAPI *pfn_cuLinkCreate_v2)(unsigned int, int *, void **, CUlinkState *);
typedef CUresult (CUDAAPI *pfn_cuLinkAddData_v2)(CUlinkState, int, void *, size_t, const char *, unsigned int, int *, void **);
typedef CUresult (CUDAAPI *pfn_cuLinkComplete)(CUlinkState, void **, size_t *);
typedef CUresult (CUDAAPI *pfn_cuLinkDestroy)(CUlinkState);
typedef CUresult (CUDAAPI *pfn_cuModuleLoadDataEx)(CUmodule *, const void *, unsigned int, int *, void **);
typedef CUresult (CUDAAPI *pfn_cuModuleUnload)(CUmodule);
typedef CUresult (CUDAAPI *pfn_cuModuleGetFunction)(CUfunction *, CUmodule, const char *);
typedef CUresult (CUDAAPI *pfn_cuLaunchKernel)(
    CUfunction, unsigned int, unsigned int, unsigned int,
    unsigned int, unsigned int, unsigned int,
    unsigned int, CUstream, void **, void **);

static struct {
    volatile long loaded; /* 0 = untried, 1 = ok, -1 = failed (release/acquire published) */
    pfn_cuInit cuInit;
    pfn_cuDeviceGetCount cuDeviceGetCount;
    pfn_cuDeviceGet cuDeviceGet;
    pfn_cuDeviceGetName cuDeviceGetName;
    pfn_cuDeviceGetAttribute cuDeviceGetAttribute;
    pfn_cuDevicePrimaryCtxRetain cuDevicePrimaryCtxRetain;
    pfn_cuDevicePrimaryCtxRelease cuDevicePrimaryCtxRelease;
    pfn_cuCtxSetCurrent cuCtxSetCurrent;
    pfn_cuMemAlloc_v2 cuMemAlloc_v2;
    pfn_cuMemAllocManaged cuMemAllocManaged;
    pfn_cuMemFree_v2 cuMemFree_v2;
    pfn_cuMemAllocHost_v2 cuMemAllocHost_v2;
    pfn_cuMemFreeHost cuMemFreeHost;
    pfn_cuMemHostRegister_v2 cuMemHostRegister_v2;
    pfn_cuMemHostUnregister cuMemHostUnregister;
    pfn_cuMemHostGetDevicePointer_v2 cuMemHostGetDevicePointer_v2;
    pfn_cuFuncGetAttribute cuFuncGetAttribute;
    pfn_cuMemcpyHtoDAsync_v2 cuMemcpyHtoDAsync_v2;
    pfn_cuMemcpyDtoHAsync_v2 cuMemcpyDtoHAsync_v2;
    pfn_cuMemcpyDtoH_v2 cuMemcpyDtoH_v2;
    pfn_cuMemsetD32Async cuMemsetD32Async;
    pfn_cuStreamCreate cuStreamCreate;
    pfn_cuStreamSynchronize cuStreamSynchronize;
    pfn_cuStreamDestroy_v2 cuStreamDestroy_v2;
    pfn_cuStreamWaitEvent cuStreamWaitEvent;
    pfn_cuMemcpyDtoDAsync_v2 cuMemcpyDtoDAsync_v2;
    pfn_cuDeviceCanAccessPeer cuDeviceCanAccessPeer;
    pfn_cuCtxEnablePeerAccess cuCtxEnablePeerAccess;
    pfn_cuMemcpyPeerAsync cuMemcpyPeerAsync;
    pfn_cuEventCreate cuEventCreate;
    pfn_cuEventRecord cuEventRecord;
    pfn_cuEventSynchronize cuEventSynchronize;
    pfn_cuEventQuery cuEventQuery;
    pfn_cuEventElapsedTime cuEventElapsedTime;
    pfn_cuEventDestroy_v2 cuEventDestroy_v2;
    pfn_cuModuleLoadDataEx cuModuleLoadDataEx;
    pfn_cuModuleUnload cuModuleUnload;
    pfn_cuModuleGetFunction cuModuleGetFunction;
    pfn_cuLaunchKernel cuLaunchKernel;
    pfn_cuDriverGetVersion cuDriverGetVersion;
    pfn_cuLinkCreate_v2 cuLinkCreate_v2;
    pfn_cuLinkAddData_v2 cuLinkAddData_v2;
    pfn_cuLinkComplete cuLinkComplete;
    pfn_cuLinkDestroy cuLinkDestroy;
} g_cu;

static char g_last_err[2048];

#ifdef _WIN32
static __declspec(thread) CUcontext g_tls_ctx = NULL;
static __declspec(thread) uint64_t g_tls_epoch = 0;
static volatile LONG64 g_ctx_epoch = 1;
static SRWLOCK g_cu_mu = SRWLOCK_INIT;
#define cu_lock() AcquireSRWLockExclusive(&g_cu_mu)
#define cu_unlock() ReleaseSRWLockExclusive(&g_cu_mu)
static void *cu_sym(HMODULE h, const char *name) { return (void *)GetProcAddress(h, name); }
static void cu_close_lib(HMODULE h) { if (h) FreeLibrary(h); }
static long cu_load_loaded(void) { return InterlockedCompareExchange(&g_cu.loaded, 0, 0); }
static void cu_store_loaded(long v) { InterlockedExchange(&g_cu.loaded, v); }
static uint64_t cu_load_epoch(void) { return (uint64_t)InterlockedCompareExchange64(&g_ctx_epoch, 0, 0); }
static void cu_bump_epoch(void) { InterlockedIncrement64(&g_ctx_epoch); }
#else
static __thread CUcontext g_tls_ctx = NULL;
static __thread uint64_t g_tls_epoch = 0;
static uint64_t g_ctx_epoch = 1;
static pthread_mutex_t g_cu_mu = PTHREAD_MUTEX_INITIALIZER;
#define cu_lock() pthread_mutex_lock(&g_cu_mu)
#define cu_unlock() pthread_mutex_unlock(&g_cu_mu)
static void *cu_sym(void *h, const char *name) { return dlsym(h, name); }
static void cu_close_lib(void *h) { if (h) dlclose(h); }
static long cu_load_loaded(void) { return __atomic_load_n(&g_cu.loaded, __ATOMIC_ACQUIRE); }
static void cu_store_loaded(long v) { __atomic_store_n(&g_cu.loaded, v, __ATOMIC_RELEASE); }
static uint64_t cu_load_epoch(void) { return __atomic_load_n(&g_ctx_epoch, __ATOMIC_ACQUIRE); }
static void cu_bump_epoch(void) { __atomic_add_fetch(&g_ctx_epoch, 1, __ATOMIC_RELEASE); }
#endif

/* Bounded reusable pinned host staging pool (64 MiB hard cap, context-scoped LRU eviction). */
#define STAGE_POOL_MAX_SLOTS 32
#define STAGE_POOL_MAX_BYTES ((size_t)64 * 1024 * 1024)
/* Bounded context-scoped 32-slot VRAM sub-pool (64 MiB hard cap, LRU eviction) + CUevent pool. */
#define VRAM_POOL_MAX_SLOTS 32
#define VRAM_POOL_MAX_BYTES ((size_t)64 * 1024 * 1024)
#define EVENT_POOL_MAX_SLOTS 32
#define DIRECT_STAGE_MAX 64
#define LIVE_CTX_MAX 64

typedef struct {
    void *ptr;
    CUcontext ctx;
    size_t cap;
    int in_use;
    uint64_t lru;
} StageSlot;

typedef struct {
    CUdeviceptr ptr;
    CUcontext ctx;
    size_t cap;
    int in_use;
    uint64_t lru;
} VramSlot;

typedef struct {
    CUevent ev;
    CUcontext ctx;
    int in_use;
} EventSlot;

typedef struct {
    void *ptr;
    CUcontext ctx;
    size_t cap;
} DirectStageEntry;

typedef struct {
    CUcontext ctx;
    int refs;
    int timed_out;
} LiveCtxEntry;

static StageSlot g_stage_pool[STAGE_POOL_MAX_SLOTS];
static VramSlot g_vram_pool[VRAM_POOL_MAX_SLOTS];
static EventSlot g_ev_pool[EVENT_POOL_MAX_SLOTS];
static DirectStageEntry g_direct_stage[DIRECT_STAGE_MAX];
static LiveCtxEntry g_live_ctxs[LIVE_CTX_MAX];
static size_t g_stage_pool_bytes = 0;
static uint64_t g_stage_lru_clock = 0;
static size_t g_vram_pool_bytes = 0;
static uint64_t g_vram_lru_clock = 0;
#ifdef _WIN32
typedef HANDLE (WINAPI *pfn_CreateWaitableTimerExW)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
static pfn_CreateWaitableTimerExW g_create_waitable_timer_ex = NULL;
#endif
static int g_active_ctxs = 0;

static void set_errf(const char *fmt, ...);

static int ctx_is_live_locked(CUcontext ctx) {
    if (!ctx) return 0;
    for (int i = 0; i < LIVE_CTX_MAX; i++) {
        if (g_live_ctxs[i].ctx == ctx && g_live_ctxs[i].refs > 0) return 1;
    }
    return 0;
}

static int ctx_is_timed_out_locked(CUcontext ctx) {
    if (!ctx) return 0;
    for (int i = 0; i < LIVE_CTX_MAX; i++) {
        if (g_live_ctxs[i].ctx == ctx && g_live_ctxs[i].refs > 0) return g_live_ctxs[i].timed_out;
    }
    return 0;
}

static void ctx_mark_timed_out(CUcontext ctx) {
    if (!ctx) return;
    cu_lock();
    for (int i = 0; i < LIVE_CTX_MAX; i++) {
        if (g_live_ctxs[i].ctx == ctx && g_live_ctxs[i].refs > 0) {
            g_live_ctxs[i].timed_out = 1;
            break;
        }
    }
    cu_unlock();
}

static void ctx_register_locked(CUcontext ctx) {
    int free_i = -1;
    for (int i = 0; i < LIVE_CTX_MAX; i++) {
        if (g_live_ctxs[i].ctx == ctx) {
            g_live_ctxs[i].refs++;
            return;
        }
        if (g_live_ctxs[i].refs == 0 && free_i < 0) free_i = i;
    }
    if (free_i >= 0) {
        g_live_ctxs[free_i].ctx = ctx;
        g_live_ctxs[free_i].refs = 1;
        g_live_ctxs[free_i].timed_out = 0;
    }
}

static int ctx_unregister_locked(CUcontext ctx) {
    for (int i = 0; i < LIVE_CTX_MAX; i++) {
        if (g_live_ctxs[i].ctx == ctx && g_live_ctxs[i].refs > 0) {
            g_live_ctxs[i].refs--;
            if (g_live_ctxs[i].refs == 0) {
                g_live_ctxs[i].ctx = NULL;
                g_live_ctxs[i].timed_out = 0;
                return 1; /* last reference to this context */
            }
            return 0;
        }
    }
    return 1;
}

static void direct_stage_record_locked(void *ptr, CUcontext ctx, size_t cap) {
    if (!ptr || !ctx) return;
    for (int i = 0; i < DIRECT_STAGE_MAX; i++) {
        if (!g_direct_stage[i].ptr) {
            g_direct_stage[i].ptr = ptr;
            g_direct_stage[i].ctx = ctx;
            g_direct_stage[i].cap = cap;
            return;
        }
    }
}

static CUcontext direct_stage_take_locked(void *ptr) {
    for (int i = 0; i < DIRECT_STAGE_MAX; i++) {
        if (g_direct_stage[i].ptr == ptr) {
            CUcontext c = g_direct_stage[i].ctx;
            g_direct_stage[i].ptr = NULL;
            g_direct_stage[i].ctx = NULL;
            g_direct_stage[i].cap = 0;
            return c;
        }
    }
    return NULL;
}

static int stage_lookup_cap(void *ptr, size_t *cap_out) {
    if (!ptr || !cap_out) return 0;
    cu_lock();
    for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
        if (g_stage_pool[i].ptr == ptr) {
            int ok = g_stage_pool[i].in_use != 0;
            if (ok) *cap_out = g_stage_pool[i].cap;
            cu_unlock();
            return ok;
        }
    }
    for (int i = 0; i < DIRECT_STAGE_MAX; i++) {
        if (g_direct_stage[i].ptr == ptr) {
            *cap_out = g_direct_stage[i].cap;
            cu_unlock();
            return 1;
        }
    }
    cu_unlock();
    return 0;
}

static int evict_one_idle_locked(CUcontext cur_ctx, void **evicted, CUcontext *evicted_ctx, int *nev) {
    int vic = -1;
    /* First prefer an idle slot belonging to cur_ctx; fall back to oldest idle slot on any STILL-LIVE ctx. */
    for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
        if (g_stage_pool[i].ptr && !g_stage_pool[i].in_use && g_stage_pool[i].ctx == cur_ctx) {
            if (vic < 0 || g_stage_pool[i].lru < g_stage_pool[vic].lru) vic = i;
        }
    }
    if (vic < 0) {
        for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
            if (g_stage_pool[i].ptr && !g_stage_pool[i].in_use && ctx_is_live_locked(g_stage_pool[i].ctx)) {
                if (vic < 0 || g_stage_pool[i].lru < g_stage_pool[vic].lru) vic = i;
            }
        }
    }
    if (vic < 0) return 0;
    evicted[*nev] = g_stage_pool[vic].ptr;
    evicted_ctx[*nev] = g_stage_pool[vic].ctx;
    (*nev)++;
    g_stage_pool_bytes -= g_stage_pool[vic].cap;
    g_stage_pool[vic].ptr = NULL;
    g_stage_pool[vic].ctx = NULL;
    g_stage_pool[vic].cap = 0;
    g_stage_pool[vic].lru = 0;
    return 1;
}

/* Must be called while holding g_cu_mu so ctxs[i] cannot be concurrently closed by goose_cuda_ctx_close! */
static void free_evicted_host_ptrs_locked(CUcontext restore_ctx, void **ptrs, CUcontext *ctxs, int n) {
    if (n <= 0) return;
    CUcontext bound = restore_ctx;
    for (int i = 0; i < n; i++) {
        if (!ptrs[i] || !ctxs[i]) continue;
        if (ctxs[i] != restore_ctx && !ctx_is_live_locked(ctxs[i])) continue;
        if (ctxs[i] != bound) {
            if (g_cu.cuCtxSetCurrent(ctxs[i]) != CU_SUCCESS_CODE) continue;
            bound = ctxs[i];
        }
        g_cu.cuMemFreeHost(ptrs[i]);
    }
    if (restore_ctx && bound != restore_ctx) {
        if (g_cu.cuCtxSetCurrent(restore_ctx) != CU_SUCCESS_CODE) {
            g_tls_ctx = NULL;
            g_tls_epoch = 0;
        }
    }
}

static void *stage_acquire(size_t nbytes) {
    if (nbytes == 0 || nbytes > SIZE_MAX - 4096u) return NULL;
    CUcontext cur_ctx = g_tls_ctx;
    size_t want = (nbytes + 4095u) & ~(size_t)4095u;
    if (!cur_ctx || want > STAGE_POOL_MAX_BYTES) {
        void *direct = NULL;
        CUresult rc = g_cu.cuMemAllocHost_v2(&direct, nbytes);
        if (rc != CU_SUCCESS_CODE || !direct) {
            set_errf("cuMemAllocHost_v2(%llu) failed (rc=%d)", (unsigned long long)nbytes, rc);
            return NULL;
        }
        if (cur_ctx) {
            cu_lock();
            direct_stage_record_locked(direct, cur_ctx, nbytes);
            cu_unlock();
        }
        return direct;
    }

    void *evicted[STAGE_POOL_MAX_SLOTS];
    CUcontext evicted_ctx[STAGE_POOL_MAX_SLOTS];
    int nev = 0;

    cu_lock();
    int best = -1;
    size_t in_use_bytes = 0;
    int empty_slots = 0;
    for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
        if (!g_stage_pool[i].ptr) {
            empty_slots++;
            continue;
        }
        if (g_stage_pool[i].in_use) {
            in_use_bytes += g_stage_pool[i].cap;
            continue;
        }
        if (g_stage_pool[i].ctx == cur_ctx &&
            g_stage_pool[i].cap >= nbytes && g_stage_pool[i].cap <= want * 2u) {
            if (best < 0 || g_stage_pool[i].cap < g_stage_pool[best].cap) best = i;
        }
    }
    if (best >= 0) {
        g_stage_pool[best].in_use = 1;
        g_stage_pool[best].lru = ++g_stage_lru_clock;
        void *p = g_stage_pool[best].ptr;
        cu_unlock();
        return p;
    }

    if (in_use_bytes + want <= STAGE_POOL_MAX_BYTES) {
        while (g_stage_pool_bytes + want > STAGE_POOL_MAX_BYTES) {
            if (!evict_one_idle_locked(cur_ctx, evicted, evicted_ctx, &nev)) break;
        }
        if (empty_slots == 0 && nev == 0) {
            (void)evict_one_idle_locked(cur_ctx, evicted, evicted_ctx, &nev);
        }
    }
    free_evicted_host_ptrs_locked(cur_ctx, evicted, evicted_ctx, nev);
    cu_unlock();

    void *fresh = NULL;
    CUresult rc = g_cu.cuMemAllocHost_v2(&fresh, want);
    if (rc != CU_SUCCESS_CODE || !fresh) {
        set_errf("cuMemAllocHost_v2(%llu) failed (rc=%d)", (unsigned long long)want, rc);
        return NULL;
    }

    cu_lock();
    int stored = 0;
    if (g_stage_pool_bytes + want <= STAGE_POOL_MAX_BYTES) {
        for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
            if (!g_stage_pool[i].ptr) {
                g_stage_pool[i].ptr = fresh;
                g_stage_pool[i].ctx = cur_ctx;
                g_stage_pool[i].cap = want;
                g_stage_pool[i].in_use = 1;
                g_stage_pool[i].lru = ++g_stage_lru_clock;
                g_stage_pool_bytes += want;
                stored = 1;
                break;
            }
        }
    }
    if (!stored) direct_stage_record_locked(fresh, cur_ctx, want);
    cu_unlock();
    return fresh;
}

static void stage_release(void *ptr) {
    if (!ptr) return;
    cu_lock();
    for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
        if (g_stage_pool[i].ptr == ptr) {
            g_stage_pool[i].in_use = 0;
            g_stage_pool[i].lru = ++g_stage_lru_clock;
            cu_unlock();
            return;
        }
    }
    CUcontext owner = direct_stage_take_locked(ptr);
    if (!owner) owner = g_tls_ctx;
    if (owner && ctx_is_live_locked(owner)) {
        void *one_p[1] = { ptr };
        CUcontext one_c[1] = { owner };
        free_evicted_host_ptrs_locked(g_tls_ctx, one_p, one_c, 1);
    }
    cu_unlock();
}

/* Caller holds g_cu_mu. Only frees slots belonging to `ctx` (still bound) or other STILL-LIVE contexts. */
static void stage_pool_drain_ctx_locked(CUcontext ctx, int clear_all_orphans, int can_free) {
    void *to_free[STAGE_POOL_MAX_SLOTS];
    CUcontext to_free_ctx[STAGE_POOL_MAX_SLOTS];
    int nf = 0;
    for (int i = 0; i < STAGE_POOL_MAX_SLOTS; i++) {
        if (!g_stage_pool[i].ptr) continue;
        if (!g_stage_pool[i].in_use && (clear_all_orphans || g_stage_pool[i].ctx == ctx)) {
            if (can_free && g_stage_pool[i].ctx == ctx) {
                to_free[nf] = g_stage_pool[i].ptr;
                to_free_ctx[nf] = ctx;
                nf++;
            } else if (clear_all_orphans && g_stage_pool[i].ctx && g_stage_pool[i].ctx != ctx &&
                       ctx_is_live_locked(g_stage_pool[i].ctx)) {
                to_free[nf] = g_stage_pool[i].ptr;
                to_free_ctx[nf] = g_stage_pool[i].ctx;
                nf++;
            }
            g_stage_pool_bytes -= g_stage_pool[i].cap;
            g_stage_pool[i].ptr = NULL;
            g_stage_pool[i].ctx = NULL;
            g_stage_pool[i].cap = 0;
            g_stage_pool[i].lru = 0;
        } else if (clear_all_orphans) {
            g_stage_pool_bytes -= g_stage_pool[i].cap;
            g_stage_pool[i].ptr = NULL;
            g_stage_pool[i].ctx = NULL;
            g_stage_pool[i].cap = 0;
            g_stage_pool[i].in_use = 0;
            g_stage_pool[i].lru = 0;
        }
    }
    if (clear_all_orphans) g_stage_pool_bytes = 0;
    free_evicted_host_ptrs_locked(can_free ? ctx : NULL, to_free, to_free_ctx, nf);
}

static void set_err_locked(const char *msg) {
    if (!msg) { g_last_err[0] = '\0'; return; }
    size_t n = strlen(msg);
    if (n >= sizeof(g_last_err)) n = sizeof(g_last_err) - 1;
    memcpy(g_last_err, msg, n);
    g_last_err[n] = '\0';
}

static void set_errf(const char *fmt, ...) {
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    cu_lock();
    set_err_locked(buf);
    cu_unlock();
}

static int ensure_cuda_loaded(void) {
    long state = cu_load_loaded();
    if (state != 0) return state == 1;
    cu_lock();
    state = cu_load_loaded();
    if (state != 0) {
        cu_unlock();
        return state == 1;
    }
#ifdef _WIN32
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
    {
        HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
        if (k32) g_create_waitable_timer_ex = (pfn_CreateWaitableTimerExW)(void *)GetProcAddress(k32, "CreateWaitableTimerExW");
    }
    HMODULE lib = LoadLibraryExA("nvcuda.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
#else
    void *lib = dlopen("libcuda.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("/usr/lib/wsl/lib/libcuda.so.1", RTLD_LAZY | RTLD_LOCAL);
    if (!lib) lib = dlopen("libcuda.so", RTLD_LAZY | RTLD_LOCAL);
#endif
    if (!lib) {
        set_err_locked("CUDA driver library (nvcuda.dll / libcuda.so.1) not found");
        cu_store_loaded(-1);
        cu_unlock();
        return 0;
    }
#define LOAD_SYM(field, sym) \
    do { \
        g_cu.field = (pfn_##field)cu_sym(lib, sym); \
        if (!g_cu.field) { \
            set_err_locked("missing CUDA driver symbol: " sym); \
            cu_close_lib(lib); \
            cu_store_loaded(-1); \
            cu_unlock(); \
            return 0; \
        } \
    } while (0)
    LOAD_SYM(cuInit, "cuInit");
    LOAD_SYM(cuDeviceGetCount, "cuDeviceGetCount");
    LOAD_SYM(cuDeviceGet, "cuDeviceGet");
    LOAD_SYM(cuDeviceGetName, "cuDeviceGetName");
    LOAD_SYM(cuDeviceGetAttribute, "cuDeviceGetAttribute");
    LOAD_SYM(cuDevicePrimaryCtxRetain, "cuDevicePrimaryCtxRetain");
    LOAD_SYM(cuDevicePrimaryCtxRelease, "cuDevicePrimaryCtxRelease");
    LOAD_SYM(cuCtxSetCurrent, "cuCtxSetCurrent");
    LOAD_SYM(cuMemAlloc_v2, "cuMemAlloc_v2");
    LOAD_SYM(cuMemFree_v2, "cuMemFree_v2");
    LOAD_SYM(cuMemAllocHost_v2, "cuMemAllocHost_v2");
    LOAD_SYM(cuMemFreeHost, "cuMemFreeHost");
    LOAD_SYM(cuMemcpyHtoDAsync_v2, "cuMemcpyHtoDAsync_v2");
    LOAD_SYM(cuMemcpyDtoHAsync_v2, "cuMemcpyDtoHAsync_v2");
    LOAD_SYM(cuMemcpyDtoH_v2, "cuMemcpyDtoH_v2");
    LOAD_SYM(cuMemsetD32Async, "cuMemsetD32Async");
    LOAD_SYM(cuStreamCreate, "cuStreamCreate");
    LOAD_SYM(cuStreamSynchronize, "cuStreamSynchronize");
    LOAD_SYM(cuStreamDestroy_v2, "cuStreamDestroy_v2");
    LOAD_SYM(cuEventCreate, "cuEventCreate");
    LOAD_SYM(cuEventRecord, "cuEventRecord");
    LOAD_SYM(cuEventSynchronize, "cuEventSynchronize");
    g_cu.cuEventQuery = (pfn_cuEventQuery)cu_sym(lib, "cuEventQuery");
    LOAD_SYM(cuEventElapsedTime, "cuEventElapsedTime");
    LOAD_SYM(cuEventDestroy_v2, "cuEventDestroy_v2");
    LOAD_SYM(cuModuleLoadDataEx, "cuModuleLoadDataEx");
    LOAD_SYM(cuModuleUnload, "cuModuleUnload");
    LOAD_SYM(cuModuleGetFunction, "cuModuleGetFunction");
    LOAD_SYM(cuLaunchKernel, "cuLaunchKernel");
#undef LOAD_SYM
    /* Optional managed/host-register/occupancy symbols for UMA, zero-copy SharedPage, and telemetry. */
    g_cu.cuMemAllocManaged = (pfn_cuMemAllocManaged)cu_sym(lib, "cuMemAllocManaged");
    g_cu.cuMemHostRegister_v2 = (pfn_cuMemHostRegister_v2)cu_sym(lib, "cuMemHostRegister_v2");
    g_cu.cuMemHostUnregister = (pfn_cuMemHostUnregister)cu_sym(lib, "cuMemHostUnregister");
    g_cu.cuMemHostGetDevicePointer_v2 = (pfn_cuMemHostGetDevicePointer_v2)cu_sym(lib, "cuMemHostGetDevicePointer_v2");
    g_cu.cuFuncGetAttribute = (pfn_cuFuncGetAttribute)cu_sym(lib, "cuFuncGetAttribute");
    /* CP-147a: Optional multi-stream & P2P DMA symbols. */
    g_cu.cuStreamWaitEvent = (pfn_cuStreamWaitEvent)cu_sym(lib, "cuStreamWaitEvent");
    g_cu.cuMemcpyDtoDAsync_v2 = (pfn_cuMemcpyDtoDAsync_v2)cu_sym(lib, "cuMemcpyDtoDAsync_v2");
    g_cu.cuDeviceCanAccessPeer = (pfn_cuDeviceCanAccessPeer)cu_sym(lib, "cuDeviceCanAccessPeer");
    g_cu.cuCtxEnablePeerAccess = (pfn_cuCtxEnablePeerAccess)cu_sym(lib, "cuCtxEnablePeerAccess");
    g_cu.cuMemcpyPeerAsync = (pfn_cuMemcpyPeerAsync)cu_sym(lib, "cuMemcpyPeerAsync");
    /* Stage 50B: Optional driver version & PTX->CUBIN linker for tla_cubin1 L2 CAS. */
    g_cu.cuDriverGetVersion = (pfn_cuDriverGetVersion)cu_sym(lib, "cuDriverGetVersion");
    g_cu.cuLinkCreate_v2 = (pfn_cuLinkCreate_v2)cu_sym(lib, "cuLinkCreate_v2");
    g_cu.cuLinkAddData_v2 = (pfn_cuLinkAddData_v2)cu_sym(lib, "cuLinkAddData_v2");
    g_cu.cuLinkComplete = (pfn_cuLinkComplete)cu_sym(lib, "cuLinkComplete");
    g_cu.cuLinkDestroy = (pfn_cuLinkDestroy)cu_sym(lib, "cuLinkDestroy");

    CUresult rc = g_cu.cuInit(0);
    if (rc != CU_SUCCESS_CODE) {
        char buf[128];
        snprintf(buf, sizeof(buf), "cuInit failed (rc=%d)", rc);
        set_err_locked(buf);
        cu_close_lib(lib);
        cu_store_loaded(-1);
        cu_unlock();
        return 0;
    }
    cu_store_loaded(1);
    cu_unlock();
    return 1;
}

static void append_uleb(gs_rref out, uint64_t v) {
    uint8_t buf[10];
    int n = 0;
    do {
        uint8_t b = (uint8_t)(v & 0x7fu);
        v >>= 7;
        if (v) b |= 0x80u;
        buf[n++] = b;
    } while (v);
    gs_bld_append(out, buf, n);
}

int64_t goose_cuda_available(void) {
    if (!ensure_cuda_loaded()) return 0;
    int cnt = 0;
    if (g_cu.cuDeviceGetCount(&cnt) != CU_SUCCESS_CODE || cnt <= 0) return 0;
    return (int64_t)cnt;
}

void goose_cuda_last_error(gs_rref out) {
    cu_lock();
    size_t n = strlen(g_last_err);
    if (n > 0) gs_bld_append(out, g_last_err, (int64_t)n);
    cu_unlock();
}

int64_t goose_cuda_device_name(int32_t dev_idx, gs_rref out) {
    if (!ensure_cuda_loaded()) return -1;
    CUdevice dev = 0;
    if (g_cu.cuDeviceGet(&dev, dev_idx) != CU_SUCCESS_CODE) return -1;
    char name[256];
    memset(name, 0, sizeof(name));
    if (g_cu.cuDeviceGetName(name, (int)sizeof(name) - 1, dev) != CU_SUCCESS_CODE) return -1;
    gs_bld_append(out, name, (int64_t)strlen(name));
    return 0;
}

int32_t goose_cuda_device_attr(int32_t dev_idx, int32_t attr) {
    if (!ensure_cuda_loaded()) return -1;
    CUdevice dev = 0;
    if (g_cu.cuDeviceGet(&dev, dev_idx) != CU_SUCCESS_CODE) return -1;
    int val = 0;
    if (g_cu.cuDeviceGetAttribute(&val, attr, dev) != CU_SUCCESS_CODE) return -1;
    return (int32_t)val;
}

uint64_t goose_cuda_ctx_open(int32_t dev_idx) {
    if (!ensure_cuda_loaded()) return 0;
    CUdevice dev = 0;
    if (g_cu.cuDeviceGet(&dev, dev_idx) != CU_SUCCESS_CODE) return 0;
    CUcontext ctx = NULL;
    CUresult rc = g_cu.cuDevicePrimaryCtxRetain(&ctx, dev);
    if (rc != CU_SUCCESS_CODE || !ctx) {
        set_errf("cuDevicePrimaryCtxRetain failed (rc=%d)", rc);
        return 0;
    }
    rc = g_cu.cuCtxSetCurrent(ctx);
    if (rc != CU_SUCCESS_CODE) {
        g_cu.cuDevicePrimaryCtxRelease(dev);
        set_errf("cuCtxSetCurrent failed (rc=%d)", rc);
        return 0;
    }
    g_tls_ctx = ctx;
    g_tls_epoch = cu_load_epoch();
    cu_lock();
    ctx_register_locked(ctx);
    g_active_ctxs++;
    cu_unlock();
    return (uint64_t)(uintptr_t)ctx;
}

int32_t goose_cuda_ctx_bind(uint64_t ctx_h) {
    if (!ensure_cuda_loaded() || !ctx_h) return -1;
    CUcontext c = (CUcontext)(uintptr_t)ctx_h;
    uint64_t ep = cu_load_epoch();
    if (g_tls_ctx == c && g_tls_epoch == ep) return 0;
    CUresult rc = g_cu.cuCtxSetCurrent(c);
    if (rc == CU_SUCCESS_CODE) {
        g_tls_ctx = c;
        g_tls_epoch = ep;
    } else {
        set_errf("cuCtxSetCurrent failed (rc=%d)", rc);
    }
    return (int32_t)rc;
}

void goose_cuda_ctx_close(int32_t dev_idx, uint64_t ctx_h) {
    if (!ensure_cuda_loaded() || !ctx_h) return;
    CUcontext c = (CUcontext)(uintptr_t)ctx_h;
    CUcontext prev_ctx = g_tls_ctx;
    cu_lock();
    int bound = (g_cu.cuCtxSetCurrent(c) == CU_SUCCESS_CODE);
    int timed_out = ctx_is_timed_out_locked(c);
    int last_for_ctx = ctx_unregister_locked(c);
    int last_global = 0;
    if (g_active_ctxs > 0) g_active_ctxs--;
    if (g_active_ctxs == 0) last_global = 1;
    if (last_for_ctx || last_global) {
        stage_pool_drain_ctx_locked(c, last_global, bound);
        /* Drain context-scoped 32-slot VRAM sub-pool & CUevent pool. */
        int can_free = bound && !timed_out;
        for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
            if (!g_vram_pool[i].ptr) continue;
            if (g_vram_pool[i].ctx == c) {
                if (can_free && !g_vram_pool[i].in_use) {
                    g_cu.cuMemFree_v2(g_vram_pool[i].ptr);
                }
                g_vram_pool_bytes -= g_vram_pool[i].cap;
                g_vram_pool[i].ptr = 0;
                g_vram_pool[i].ctx = NULL;
                g_vram_pool[i].cap = 0;
                g_vram_pool[i].in_use = 0;
                g_vram_pool[i].lru = 0;
            } else if (last_global) {
                g_vram_pool_bytes -= g_vram_pool[i].cap;
                g_vram_pool[i].ptr = 0;
                g_vram_pool[i].ctx = NULL;
                g_vram_pool[i].cap = 0;
                g_vram_pool[i].in_use = 0;
                g_vram_pool[i].lru = 0;
            }
        }
        for (int i = 0; i < EVENT_POOL_MAX_SLOTS; i++) {
            if (!g_ev_pool[i].ev) continue;
            if (g_ev_pool[i].ctx == c) {
                if (can_free && !g_ev_pool[i].in_use) {
                    g_cu.cuEventDestroy_v2(g_ev_pool[i].ev);
                }
                g_ev_pool[i].ev = NULL;
                g_ev_pool[i].ctx = NULL;
                g_ev_pool[i].in_use = 0;
            } else if (last_global) {
                g_ev_pool[i].ev = NULL;
                g_ev_pool[i].ctx = NULL;
                g_ev_pool[i].in_use = 0;
            }
        }
    }
    cu_bump_epoch();
    CUdevice dev = 0;
    if (g_cu.cuDeviceGet(&dev, dev_idx) == CU_SUCCESS_CODE) {
        g_cu.cuDevicePrimaryCtxRelease(dev);
    }
    /* Fix g_tls_ctx desync: cuCtxSetCurrent(c) overwrote the thread's current context! */
    if (prev_ctx && prev_ctx != c && ctx_is_live_locked(prev_ctx) &&
        g_cu.cuCtxSetCurrent(prev_ctx) == CU_SUCCESS_CODE) {
        g_tls_ctx = prev_ctx;
        g_tls_epoch = cu_load_epoch();
    } else {
        g_tls_ctx = NULL;
        g_tls_epoch = 0;
    }
    cu_unlock();
}

int64_t goose_cuda_staging_pool_bytes(void) {
    cu_lock();
    int64_t b = (int64_t)g_stage_pool_bytes;
    cu_unlock();
    return b;
}

uint64_t goose_cuda_stream_create(void) {
    if (!ensure_cuda_loaded()) return 0;
    CUstream s = NULL;
    CUresult rc = g_cu.cuStreamCreate(&s, CU_STREAM_NON_BLOCKING);
    if (rc != CU_SUCCESS_CODE) { set_errf("cuStreamCreate failed (rc=%d)", rc); return 0; }
    return (uint64_t)(uintptr_t)s;
}

int32_t goose_cuda_stream_sync(uint64_t stream_h) {
    if (!ensure_cuda_loaded()) return -1;
    return (int32_t)g_cu.cuStreamSynchronize((CUstream)(uintptr_t)stream_h);
}

void goose_cuda_stream_destroy(uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !stream_h) return;
    g_cu.cuStreamDestroy_v2((CUstream)(uintptr_t)stream_h);
}

int32_t goose_cuda_stream_wait_event(uint64_t stream_h, uint64_t ev_h) {
    if (!ensure_cuda_loaded() || !ev_h || !g_cu.cuStreamWaitEvent) return -1;
    return (int32_t)g_cu.cuStreamWaitEvent((CUstream)(uintptr_t)stream_h, (CUevent)(uintptr_t)ev_h, 0);
}

int32_t goose_cuda_dtod_async(uint64_t dst_dptr, uint64_t src_dptr, int64_t nbytes, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !g_cu.cuMemcpyDtoDAsync_v2 || nbytes < 0) return -1;
    if (nbytes == 0) return 0;
    if (!dst_dptr || !src_dptr) return -1;
    return (int32_t)g_cu.cuMemcpyDtoDAsync_v2((CUdeviceptr)dst_dptr, (CUdeviceptr)src_dptr,
                                              (size_t)nbytes, (CUstream)(uintptr_t)stream_h);
}

int32_t goose_cuda_can_access_peer(int32_t dev_a, int32_t dev_b) {
    if (!ensure_cuda_loaded() || !g_cu.cuDeviceCanAccessPeer) return 0;
    CUdevice da = 0, db = 0;
    if (g_cu.cuDeviceGet(&da, dev_a) != CU_SUCCESS_CODE || g_cu.cuDeviceGet(&db, dev_b) != CU_SUCCESS_CODE) return 0;
    int ok = 0;
    if (g_cu.cuDeviceCanAccessPeer(&ok, da, db) != CU_SUCCESS_CODE) return 0;
    return ok ? 1 : 0;
}

int32_t goose_cuda_enable_peer_access(uint64_t peer_ctx_h) {
    if (!ensure_cuda_loaded() || !peer_ctx_h || !g_cu.cuCtxEnablePeerAccess) return -1;
    CUresult rc = g_cu.cuCtxEnablePeerAccess((CUcontext)(uintptr_t)peer_ctx_h, 0);
    if (rc == CU_SUCCESS_CODE || rc == 704) return 0; /* CUDA_ERROR_PEER_ACCESS_ALREADY_ENABLED */
    return (int32_t)rc;
}

int32_t goose_cuda_peer_copy_async(uint64_t dst_dptr, uint64_t dst_ctx_h,
                                   uint64_t src_dptr, uint64_t src_ctx_h,
                                   int64_t nbytes, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !g_cu.cuMemcpyPeerAsync || nbytes < 0) return -1;
    if (nbytes == 0) return 0;
    if (!dst_dptr || !src_dptr || !dst_ctx_h || !src_ctx_h) return -1;
    return (int32_t)g_cu.cuMemcpyPeerAsync((CUdeviceptr)dst_dptr, (CUcontext)(uintptr_t)dst_ctx_h,
                                           (CUdeviceptr)src_dptr, (CUcontext)(uintptr_t)src_ctx_h,
                                           (size_t)nbytes, (CUstream)(uintptr_t)stream_h);
}

uint64_t goose_cuda_event_create(void) {
    if (!ensure_cuda_loaded()) return 0;
    CUcontext cur_ctx = g_tls_ctx;
    if (cur_ctx) {
        cu_lock();
        if (ctx_is_live_locked(cur_ctx) && !ctx_is_timed_out_locked(cur_ctx)) {
            for (int i = 0; i < EVENT_POOL_MAX_SLOTS; i++) {
                if (g_ev_pool[i].ev && !g_ev_pool[i].in_use && g_ev_pool[i].ctx == cur_ctx) {
                    g_ev_pool[i].in_use = 1;
                    CUevent ev = g_ev_pool[i].ev;
                    cu_unlock();
                    return (uint64_t)(uintptr_t)ev;
                }
            }
        }
        cu_unlock();
    }
    CUevent ev = NULL;
    CUresult rc = g_cu.cuEventCreate(&ev, 0);
    if (rc != CU_SUCCESS_CODE) { set_errf("cuEventCreate failed (rc=%d)", rc); return 0; }
    if (cur_ctx) {
        cu_lock();
        if (ctx_is_live_locked(cur_ctx) && !ctx_is_timed_out_locked(cur_ctx)) {
            for (int i = 0; i < EVENT_POOL_MAX_SLOTS; i++) {
                if (!g_ev_pool[i].ev) {
                    g_ev_pool[i].ev = ev;
                    g_ev_pool[i].ctx = cur_ctx;
                    g_ev_pool[i].in_use = 1;
                    break;
                }
            }
        }
        cu_unlock();
    }
    return (uint64_t)(uintptr_t)ev;
}

int32_t goose_cuda_event_record(uint64_t ev_h, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !ev_h) return -1;
    return (int32_t)g_cu.cuEventRecord((CUevent)(uintptr_t)ev_h, (CUstream)(uintptr_t)stream_h);
}

int32_t goose_cuda_event_sync(uint64_t ev_h) {
    if (!ensure_cuda_loaded() || !ev_h) return -1;
    return (int32_t)g_cu.cuEventSynchronize((CUevent)(uintptr_t)ev_h);
}

int32_t goose_cuda_event_query(uint64_t ev_h) {
    if (!ensure_cuda_loaded() || !ev_h || !g_cu.cuEventQuery) return -1;
    CUresult rc = g_cu.cuEventQuery((CUevent)(uintptr_t)ev_h);
    if (rc == CU_SUCCESS_CODE) return 1;
    if (rc == 600) return 0; /* CUDA_ERROR_NOT_READY */
    return -1;
}

float goose_cuda_event_elapsed(uint64_t start_ev, uint64_t end_ev) {
    if (!ensure_cuda_loaded() || !start_ev || !end_ev) return 0.0f;
    float ms = 0.0f;
    if (g_cu.cuEventElapsedTime(&ms, (CUevent)(uintptr_t)start_ev, (CUevent)(uintptr_t)end_ev) != CU_SUCCESS_CODE)
        return 0.0f;
    return ms;
}

static double cu_now_ms(void) {
#ifdef _WIN32
    LARGE_INTEGER f, c;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&c);
    return (double)c.QuadPart * 1000.0 / (double)f.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec * 1e-6;
#endif
}

static int cu_is_device_lost_rc(CUresult rc) {
    return rc == 702 /* LAUNCH_TIMEOUT */ || rc == 700 /* ILLEGAL_ADDRESS */ ||
           rc == 719 /* LAUNCH_FAILED */  || rc == 709 /* CONTEXT_IS_DESTROYED */ ||
           rc == 999 /* UNKNOWN */        || rc == 100 /* NO_DEVICE */;
}

/* Bounded event wait returning 0=Ok, 1=Timeout, 2=DeviceLost, -1=Error (never hangs indefinitely on TDR). */
int32_t goose_cuda_event_wait_ms(uint64_t ev_h, int64_t timeout_ms) {
    if (!ensure_cuda_loaded() || !ev_h) return -1;
    CUevent ev = (CUevent)(uintptr_t)ev_h;
    if (!g_cu.cuEventQuery) {
        CUresult rc = g_cu.cuEventSynchronize(ev);
        if (rc == CU_SUCCESS_CODE) return 0;
        if (cu_is_device_lost_rc(rc)) { ctx_mark_timed_out(g_tls_ctx); return 2; }
        return -1;
    }
    double t0 = cu_now_ms();
    double limit = (timeout_ms > 0) ? (double)timeout_ms : 1500.0;
    int spins = 0;
    int32_t status = -1;
#ifdef _WIN32
    HANDLE htimer = NULL;
#endif
    for (;;) {
        CUresult rc = g_cu.cuEventQuery(ev);
        if (rc == CU_SUCCESS_CODE) { status = 0; break; }
        if (rc != 600) { /* not CUDA_ERROR_NOT_READY */
            set_errf("cuEventQuery failed (rc=%d)", rc);
            if (cu_is_device_lost_rc(rc)) { ctx_mark_timed_out(g_tls_ctx); status = 2; break; }
            status = -1;
            break;
        }
        double elapsed = cu_now_ms() - t0;
        if (elapsed >= limit) {
            ctx_mark_timed_out(g_tls_ctx);
            set_errf("CUDA event wait timed out after %.1f ms", limit);
            status = 1;
            break;
        }
        if (spins <= 64) spins++;
        if (spins > 64) {
#ifdef _WIN32
            if (elapsed < 4.0) {
                SwitchToThread();
            } else {
                if (!htimer && g_create_waitable_timer_ex) {
                    /* CREATE_WAITABLE_TIMER_MANUAL_RESET (0x1) | HIGH_RESOLUTION (0x2) */
                    htimer = g_create_waitable_timer_ex(NULL, NULL, 0x00000003u, TIMER_ALL_ACCESS);
                }
                if (htimer) {
                    LARGE_INTEGER due;
                    due.QuadPart = -(500LL * 10LL);
                    if (SetWaitableTimer(htimer, &due, 0, NULL, NULL, FALSE))
                        WaitForSingleObject(htimer, INFINITE);
                    else
                        Sleep(1);
                } else {
                    Sleep(1);
                }
            }
#else
            usleep(elapsed < 4.0 ? 20 : 500);
#endif
        }
    }
#ifdef _WIN32
    if (htimer) CloseHandle(htimer);
#endif
    return status;
}

void goose_cuda_event_destroy(uint64_t ev_h) {
    if (!ensure_cuda_loaded() || !ev_h) return;
    CUevent ev = (CUevent)(uintptr_t)ev_h;
    int do_destroy = 1;
    int found = 0;
    cu_lock();
    for (int i = 0; i < EVENT_POOL_MAX_SLOTS; i++) {
        if (g_ev_pool[i].ev == ev) {
            found = 1;
            int ok_recycle = ctx_is_live_locked(g_ev_pool[i].ctx) &&
                             !ctx_is_timed_out_locked(g_ev_pool[i].ctx) &&
                             g_ev_pool[i].ctx == g_tls_ctx &&
                             g_cu.cuEventQuery &&
                             g_cu.cuEventQuery(ev) == CU_SUCCESS_CODE;
            if (ok_recycle) {
                g_ev_pool[i].in_use = 0;
                do_destroy = 0;
            } else {
                if (ctx_is_timed_out_locked(g_ev_pool[i].ctx)) do_destroy = 0;
                g_ev_pool[i].ev = NULL;
                g_ev_pool[i].ctx = NULL;
                g_ev_pool[i].in_use = 0;
            }
            break;
        }
    }
    if (!found && ctx_is_timed_out_locked(g_tls_ctx)) do_destroy = 0;
    cu_unlock();
    if (do_destroy) g_cu.cuEventDestroy_v2(ev);
}

static int vram_evict_one_idle_locked(CUcontext cur_ctx, CUdeviceptr *evicted, CUcontext *evicted_ctx, int *nev) {
    int vic = -1;
    for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
        if (g_vram_pool[i].ptr && !g_vram_pool[i].in_use && g_vram_pool[i].ctx == cur_ctx) {
            if (vic < 0 || g_vram_pool[i].lru < g_vram_pool[vic].lru) vic = i;
        }
    }
    if (vic < 0) {
        for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
            if (g_vram_pool[i].ptr && !g_vram_pool[i].in_use &&
                ctx_is_live_locked(g_vram_pool[i].ctx) && !ctx_is_timed_out_locked(g_vram_pool[i].ctx)) {
                if (vic < 0 || g_vram_pool[i].lru < g_vram_pool[vic].lru) vic = i;
            }
        }
    }
    if (vic < 0) return 0;
    evicted[*nev] = g_vram_pool[vic].ptr;
    evicted_ctx[*nev] = g_vram_pool[vic].ctx;
    (*nev)++;
    g_vram_pool_bytes -= g_vram_pool[vic].cap;
    g_vram_pool[vic].ptr = 0;
    g_vram_pool[vic].ctx = NULL;
    g_vram_pool[vic].cap = 0;
    g_vram_pool[vic].lru = 0;
    return 1;
}

static void free_evicted_vram_locked(CUcontext restore_ctx, CUdeviceptr *ptrs, CUcontext *ctxs, int n) {
    if (n <= 0) return;
    CUcontext bound = restore_ctx;
    for (int i = 0; i < n; i++) {
        if (!ptrs[i] || !ctxs[i]) continue;
        if (!ctx_is_live_locked(ctxs[i]) || ctx_is_timed_out_locked(ctxs[i])) continue;
        if (ctxs[i] != bound) {
            if (g_cu.cuCtxSetCurrent(ctxs[i]) != CU_SUCCESS_CODE) continue;
            bound = ctxs[i];
        }
        g_cu.cuMemFree_v2(ptrs[i]);
    }
    if (restore_ctx && bound != restore_ctx) {
        if (g_cu.cuCtxSetCurrent(restore_ctx) != CU_SUCCESS_CODE) {
            g_tls_ctx = NULL;
            g_tls_epoch = 0;
        }
    }
}

uint64_t goose_cuda_alloc(int64_t nbytes) {
    if (!ensure_cuda_loaded() || nbytes <= 0 || (uint64_t)nbytes > (uint64_t)(SIZE_MAX - 4096u)) return 0;
    CUcontext cur_ctx = g_tls_ctx;
    size_t req = (size_t)nbytes;
    size_t want = (req + 4095u) & ~(size_t)4095u;
    if (!cur_ctx || want > VRAM_POOL_MAX_BYTES) {
        CUdeviceptr p = 0;
        CUresult rc = g_cu.cuMemAlloc_v2(&p, req);
        if (rc != CU_SUCCESS_CODE) {
            set_errf("cuMemAlloc_v2(%lld) failed (rc=%d)", (long long)nbytes, rc);
            return 0;
        }
        return (uint64_t)p;
    }

    CUdeviceptr evicted[VRAM_POOL_MAX_SLOTS];
    CUcontext evicted_ctx[VRAM_POOL_MAX_SLOTS];
    int nev = 0;

    cu_lock();
    if (ctx_is_live_locked(cur_ctx) && !ctx_is_timed_out_locked(cur_ctx)) {
        int best = -1;
        size_t in_use_bytes = 0;
        int empty_slots = 0;
        for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
            if (!g_vram_pool[i].ptr) { empty_slots++; continue; }
            if (g_vram_pool[i].in_use) { in_use_bytes += g_vram_pool[i].cap; continue; }
            if (g_vram_pool[i].ctx == cur_ctx &&
                g_vram_pool[i].cap >= req && g_vram_pool[i].cap <= want * 2u) {
                if (best < 0 || g_vram_pool[i].cap < g_vram_pool[best].cap) best = i;
            }
        }
        if (best >= 0) {
            g_vram_pool[best].in_use = 1;
            g_vram_pool[best].lru = ++g_vram_lru_clock;
            CUdeviceptr p = g_vram_pool[best].ptr;
            cu_unlock();
            return (uint64_t)p;
        }
        if (in_use_bytes + want <= VRAM_POOL_MAX_BYTES) {
            while (g_vram_pool_bytes + want > VRAM_POOL_MAX_BYTES) {
                if (!vram_evict_one_idle_locked(cur_ctx, evicted, evicted_ctx, &nev)) break;
            }
            if (empty_slots == 0 && nev == 0) {
                (void)vram_evict_one_idle_locked(cur_ctx, evicted, evicted_ctx, &nev);
            }
        }
        free_evicted_vram_locked(cur_ctx, evicted, evicted_ctx, nev);
    }
    int ctx_ok = (g_tls_ctx == cur_ctx);
    cu_unlock();
    if (!ctx_ok) return 0;

    CUdeviceptr fresh = 0;
    CUresult rc = g_cu.cuMemAlloc_v2(&fresh, want);
    if (rc != CU_SUCCESS_CODE || !fresh) {
        set_errf("cuMemAlloc_v2(%llu) failed (rc=%d)", (unsigned long long)want, rc);
        return 0;
    }

    cu_lock();
    if (ctx_is_live_locked(cur_ctx) && !ctx_is_timed_out_locked(cur_ctx) &&
        g_vram_pool_bytes + want <= VRAM_POOL_MAX_BYTES) {
        for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
            if (!g_vram_pool[i].ptr) {
                g_vram_pool[i].ptr = fresh;
                g_vram_pool[i].ctx = cur_ctx;
                g_vram_pool[i].cap = want;
                g_vram_pool[i].in_use = 1;
                g_vram_pool[i].lru = ++g_vram_lru_clock;
                g_vram_pool_bytes += want;
                break;
            }
        }
    }
    cu_unlock();
    return (uint64_t)fresh;
}

uint64_t goose_cuda_alloc_managed(int64_t nbytes) {
    if (!ensure_cuda_loaded() || nbytes <= 0 || (uint64_t)nbytes > (uint64_t)SIZE_MAX) return 0;
    if (!g_cu.cuMemAllocManaged) {
        set_errf("cuMemAllocManaged unavailable");
        return 0;
    }
    CUdeviceptr p = 0;
    CUresult rc = g_cu.cuMemAllocManaged(&p, (size_t)nbytes, CU_MEM_ATTACH_GLOBAL);
    if (rc != CU_SUCCESS_CODE) {
        set_errf("cuMemAllocManaged(%lld) failed (rc=%d)", (long long)nbytes, rc);
        return 0;
    }
    return (uint64_t)p;
}

static int managed_range_ok(uint64_t dptr, int64_t off, int64_t len) {
    if (!dptr || off < 0 || len < 0) return 0;
    if ((uint64_t)off > (uint64_t)UINTPTR_MAX || (uint64_t)len > (uint64_t)SIZE_MAX) return 0;
    uintptr_t base = (uintptr_t)dptr;
    uintptr_t uoff = (uintptr_t)off;
    size_t ulen = (size_t)len;
    if (base > UINTPTR_MAX - uoff) return 0;
    if (base + uoff > UINTPTR_MAX - (uintptr_t)ulen) return 0;
    return 1;
}

int32_t goose_cuda_managed_read(uint64_t dptr, int64_t off, cuda_mut_u8s dst) {
    if (!ensure_cuda_loaded() || !managed_range_ok(dptr, off, dst.len) || (dst.len > 0 && !dst.data)) return -1;
    if (dst.len > 0) memmove(dst.data, (const uint8_t *)(uintptr_t)dptr + (uintptr_t)off, (size_t)dst.len);
    return 0;
}

int32_t goose_cuda_managed_write(uint64_t dptr, int64_t off, cuda_bytes src) {
    if (!ensure_cuda_loaded() || !managed_range_ok(dptr, off, src.len) || (src.len > 0 && !src.data)) return -1;
    if (src.len > 0) memmove((uint8_t *)(uintptr_t)dptr + (uintptr_t)off, src.data, (size_t)src.len);
    return 0;
}

int32_t goose_cuda_managed_read_u32(uint64_t dptr, cuda_mut_u32s dst) {
    if (!ensure_cuda_loaded() || dst.len < 0 || dst.len > INT64_MAX / 4 ||
        (uint64_t)dst.len > (uint64_t)(SIZE_MAX / 4u)) return -1;
    int64_t nb = dst.len * 4;
    if (!managed_range_ok(dptr, 0, nb) || (nb > 0 && !dst.data)) return -1;
    if (nb > 0) memmove(dst.data, (const void *)(uintptr_t)dptr, (size_t)nb);
    return 0;
}

int32_t goose_cuda_managed_read_f32(uint64_t dptr, cuda_mut_f32s dst) {
    if (!ensure_cuda_loaded() || dst.len < 0 || dst.len > INT64_MAX / 4 ||
        (uint64_t)dst.len > (uint64_t)(SIZE_MAX / 4u)) return -1;
    int64_t nb = dst.len * 4;
    if (!managed_range_ok(dptr, 0, nb) || (nb > 0 && !dst.data)) return -1;
    if (nb > 0) memmove(dst.data, (const void *)(uintptr_t)dptr, (size_t)nb);
    return 0;
}

/* Zero-copy read-only host page registration for Axiom A1 `GpuSharedRo<T>`. */
uint64_t goose_cuda_host_register(uint64_t host_ptr, int64_t nbytes) {
    if (!ensure_cuda_loaded() || !host_ptr || nbytes <= 0 || (uint64_t)nbytes > (uint64_t)SIZE_MAX) return 0;
    if (!g_cu.cuMemHostRegister_v2 || !g_cu.cuMemHostGetDevicePointer_v2) return 0;
    void *p = (void *)(uintptr_t)host_ptr;
    CUresult rc = g_cu.cuMemHostRegister_v2(p, (size_t)nbytes,
                                            CU_MEMHOSTREGISTER_DEVICEMAP | CU_MEMHOSTREGISTER_READ_ONLY);
    /* Windows WDDM drivers may reject READ_ONLY (CUDA_ERROR_NOT_SUPPORTED=801); retry with DEVICEMAP alone. */
    if (rc != CU_SUCCESS_CODE) {
        rc = g_cu.cuMemHostRegister_v2(p, (size_t)nbytes, CU_MEMHOSTREGISTER_DEVICEMAP);
    }
    if (rc != CU_SUCCESS_CODE) return 0;
    CUdeviceptr dptr = 0;
    rc = g_cu.cuMemHostGetDevicePointer_v2(&dptr, p, 0);
    if (rc != CU_SUCCESS_CODE || !dptr) {
        if (g_cu.cuMemHostUnregister) g_cu.cuMemHostUnregister(p);
        return 0;
    }
    return (uint64_t)dptr;
}

void goose_cuda_host_unregister(uint64_t host_ptr) {
    if (!ensure_cuda_loaded() || !host_ptr || !g_cu.cuMemHostUnregister) return;
    (void)g_cu.cuMemHostUnregister((void *)(uintptr_t)host_ptr);
}

int32_t goose_cuda_func_attr(uint64_t fn_h, int32_t attr) {
    if (!ensure_cuda_loaded() || !fn_h || !g_cu.cuFuncGetAttribute) return -1;
    int val = 0;
    if (g_cu.cuFuncGetAttribute(&val, attr, (CUfunction)(uintptr_t)fn_h) != CU_SUCCESS_CODE) return -1;
    return (int32_t)val;
}

void goose_cuda_free(uint64_t dptr) {
    if (!ensure_cuda_loaded() || !dptr) return;
    /* Do not block indefinitely in cuMemFree_v2 on a context that already hit a GPU TDR timeout. */
    cu_lock();
    int to = ctx_is_timed_out_locked(g_tls_ctx);
    for (int i = 0; i < VRAM_POOL_MAX_SLOTS; i++) {
        if (g_vram_pool[i].ptr == (CUdeviceptr)dptr) {
            if (ctx_is_live_locked(g_vram_pool[i].ctx) && !ctx_is_timed_out_locked(g_vram_pool[i].ctx)) {
                g_vram_pool[i].in_use = 0;
                g_vram_pool[i].lru = ++g_vram_lru_clock;
                cu_unlock();
                return;
            }
            /* Timed-out or closed context: drop from pool without calling cuMemFree_v2. */
            g_vram_pool_bytes -= g_vram_pool[i].cap;
            g_vram_pool[i].ptr = 0;
            g_vram_pool[i].ctx = NULL;
            g_vram_pool[i].cap = 0;
            g_vram_pool[i].in_use = 0;
            g_vram_pool[i].lru = 0;
            cu_unlock();
            return;
        }
    }
    cu_unlock();
    if (to) return;
    g_cu.cuMemFree_v2((CUdeviceptr)dptr);
}

int32_t goose_cuda_memset_u32(uint64_t dptr, uint32_t val, int64_t count, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || count < 0 ||
        (uint64_t)count > (uint64_t)(SIZE_MAX / sizeof(uint32_t))) return -1;
    if (count == 0) return 0;
    CUresult rc = g_cu.cuMemsetD32Async((CUdeviceptr)dptr, (unsigned int)val, (size_t)count,
                                        (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) set_errf("cuMemsetD32Async failed (rc=%d)", rc);
    return (int32_t)rc;
}

/* Acquires bounded pooled pinned host staging, copies `src` into it, and issues async H2D DMA.
   Returns the pinned staging handle (returned to pool once the associated event completes). */
uint64_t goose_cuda_htod_async_staged(uint64_t dptr, cuda_bytes src, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || src.len <= 0 || !src.data ||
        (uint64_t)src.len > (uint64_t)SIZE_MAX) return 0;
    void *stage = stage_acquire((size_t)src.len);
    if (!stage) return 0;
    memcpy(stage, src.data, (size_t)src.len);
    CUresult rc = g_cu.cuMemcpyHtoDAsync_v2((CUdeviceptr)dptr, stage, (size_t)src.len, (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) {
        stage_release(stage);
        set_errf("cuMemcpyHtoDAsync_v2 failed (rc=%d)", rc);
        return 0;
    }
    return (uint64_t)(uintptr_t)stage;
}

/* Acquires bounded pooled pinned host staging and issues async D2H DMA. */
uint64_t goose_cuda_dtoh_async_staged(uint64_t dptr, int64_t nbytes, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || nbytes <= 0 ||
        (uint64_t)nbytes > (uint64_t)SIZE_MAX) return 0;
    void *stage = stage_acquire((size_t)nbytes);
    if (!stage) return 0;
    CUresult rc = g_cu.cuMemcpyDtoHAsync_v2(stage, (CUdeviceptr)dptr, (size_t)nbytes, (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) {
        stage_release(stage);
        set_errf("cuMemcpyDtoHAsync_v2 failed (rc=%d)", rc);
        return 0;
    }
    return (uint64_t)(uintptr_t)stage;
}

void goose_cuda_staging_free(uint64_t stage_h) {
    if (!ensure_cuda_loaded() || !stage_h) return;
    stage_release((void *)(uintptr_t)stage_h);
}

/* CP-174 (GI-04): Bounds- and liveness-checked read/write/H2D on pinned staging handle (0 intermediate copies). */
static int32_t staging_read_raw(uint64_t stage_h, int64_t off, void *dst, int64_t nbytes) {
    if (!ensure_cuda_loaded() || !stage_h || off < 0 || nbytes < 0 || (nbytes > 0 && !dst)) return -1;
    size_t cap = 0;
    void *ptr = (void *)(uintptr_t)stage_h;
    if (!stage_lookup_cap(ptr, &cap)) return -1;
    if ((uint64_t)off > (uint64_t)cap || (uint64_t)nbytes > (uint64_t)cap - (uint64_t)off) return -1;
    if (nbytes > 0) memcpy(dst, (const uint8_t *)ptr + (size_t)off, (size_t)nbytes);
    return 0;
}

int32_t goose_cuda_staging_read_bytes(uint64_t stage_h, int64_t off, cuda_mut_u8s dst) {
    return staging_read_raw(stage_h, off, dst.data, dst.len);
}

int32_t goose_cuda_staging_read_u32(uint64_t stage_h, cuda_mut_u32s dst) {
    if (dst.len < 0 || (uint64_t)dst.len > (uint64_t)(INT64_MAX / (int64_t)sizeof(uint32_t))) return -1;
    return staging_read_raw(stage_h, 0, dst.data, dst.len * (int64_t)sizeof(uint32_t));
}

int32_t goose_cuda_staging_read_f32(uint64_t stage_h, cuda_mut_f32s dst) {
    if (dst.len < 0 || (uint64_t)dst.len > (uint64_t)(INT64_MAX / (int64_t)sizeof(float))) return -1;
    return staging_read_raw(stage_h, 0, dst.data, dst.len * (int64_t)sizeof(float));
}

int32_t goose_cuda_staging_write_bytes(uint64_t stage_h, int64_t off, cuda_bytes src) {
    if (!ensure_cuda_loaded() || !stage_h || off < 0 || src.len < 0 || (src.len > 0 && !src.data)) return -1;
    size_t cap = 0;
    void *ptr = (void *)(uintptr_t)stage_h;
    if (!stage_lookup_cap(ptr, &cap)) return -1;
    if ((uint64_t)off > (uint64_t)cap || (uint64_t)src.len > (uint64_t)cap - (uint64_t)off) return -1;
    if (src.len > 0) memcpy((uint8_t *)ptr + (size_t)off, src.data, (size_t)src.len);
    return 0;
}

int32_t goose_cuda_staging_htod_async(uint64_t dptr, uint64_t stage_h, int64_t nbytes, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || !stage_h || nbytes <= 0 ||
        (uint64_t)nbytes > (uint64_t)SIZE_MAX) return -1;
    size_t cap = 0;
    void *ptr = (void *)(uintptr_t)stage_h;
    if (!stage_lookup_cap(ptr, &cap) || (uint64_t)nbytes > (uint64_t)cap) return -1;
    CUresult rc = g_cu.cuMemcpyHtoDAsync_v2((CUdeviceptr)dptr, (const void *)ptr,
                                            (size_t)nbytes, (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) set_errf("cuMemcpyHtoDAsync_v2(staged) failed (rc=%d)", rc);
    return (int32_t)rc;
}

/* Writes ULEB128(nbytes) + staged bytes into `out` (compatible with `from_bytes<T[>..]>`), then releases staging. */
void goose_cuda_staging_finish_image(uint64_t stage_h, int64_t nbytes, gs_rref out) {
    if (!ensure_cuda_loaded()) return;
    if (!stage_h || nbytes <= 0) {
        if (stage_h) stage_release((void *)(uintptr_t)stage_h);
        append_uleb(out, 0);
        return;
    }
    append_uleb(out, (uint64_t)nbytes);
    gs_bld_append(out, (const void *)(uintptr_t)stage_h, nbytes);
    stage_release((void *)(uintptr_t)stage_h);
}

/* Zero-overhead typed readback into pre-allocated mutable slices (avoids from_bytes copy). */
static int32_t staging_finish_copy(uint64_t stage_h, int64_t nbytes, void *dst, int64_t elem_len, int64_t elem_sz) {
    if (!ensure_cuda_loaded() || !stage_h) return -1;
    int ok = (nbytes >= 0 && elem_len >= 0 && elem_sz > 0 &&
              elem_len <= INT64_MAX / elem_sz && nbytes <= elem_len * elem_sz &&
              (nbytes == 0 || dst != NULL));
    if (ok && nbytes > 0) memcpy(dst, (const void *)(uintptr_t)stage_h, (size_t)nbytes);
    stage_release((void *)(uintptr_t)stage_h);
    return ok ? 0 : -1;
}

int32_t goose_cuda_staging_finish_f32(uint64_t stage_h, int64_t nbytes, cuda_mut_f32s dst) {
    return staging_finish_copy(stage_h, nbytes, dst.data, dst.len, (int64_t)sizeof(float));
}

int32_t goose_cuda_staging_finish_u32(uint64_t stage_h, int64_t nbytes, cuda_mut_u32s dst) {
    return staging_finish_copy(stage_h, nbytes, dst.data, dst.len, (int64_t)sizeof(uint32_t));
}

int32_t goose_cuda_staging_finish_i32(uint64_t stage_h, int64_t nbytes, cuda_mut_i32s dst) {
    return staging_finish_copy(stage_h, nbytes, dst.data, dst.len, (int64_t)sizeof(int32_t));
}

int32_t goose_cuda_staging_finish_u64(uint64_t stage_h, int64_t nbytes, cuda_mut_u64s dst) {
    return staging_finish_copy(stage_h, nbytes, dst.data, dst.len, (int64_t)sizeof(uint64_t));
}

/* Synchronous typed readback: routes >=64 KiB transfers through persistent pinned stage pool (GI-11 fix!). */
int32_t goose_cuda_dtoh_sync_u32(uint64_t dptr, cuda_mut_u32s dst, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || dst.len < 0 ||
        (uint64_t)dst.len > (uint64_t)(SIZE_MAX / sizeof(uint32_t)) ||
        (dst.len > 0 && !dst.data)) return -1;
    if (dst.len == 0) return 0;
    size_t nbytes = (size_t)dst.len * sizeof(uint32_t);
    if (nbytes >= 65536u) {
        void *stage = stage_acquire(nbytes);
        if (stage) {
            CUresult rc = g_cu.cuMemcpyDtoHAsync_v2(stage, (CUdeviceptr)dptr, nbytes, (CUstream)(uintptr_t)stream_h);
            if (rc == CU_SUCCESS_CODE) rc = g_cu.cuStreamSynchronize((CUstream)(uintptr_t)stream_h);
            if (rc == CU_SUCCESS_CODE) memcpy(dst.data, stage, nbytes);
            else set_errf("cuMemcpyDtoHAsync_v2/sync failed (rc=%d)", rc);
            stage_release(stage);
            return (int32_t)rc;
        }
    }
    CUresult rc = g_cu.cuStreamSynchronize((CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) { set_errf("cuStreamSynchronize failed (rc=%d)", rc); return (int32_t)rc; }
    rc = g_cu.cuMemcpyDtoH_v2(dst.data, (CUdeviceptr)dptr, nbytes);
    if (rc != CU_SUCCESS_CODE) set_errf("cuMemcpyDtoH_v2 failed (rc=%d)", rc);
    return (int32_t)rc;
}

uint64_t goose_cuda_module_load_ptx(cuda_bytes ptx) {
    if (!ensure_cuda_loaded() || ptx.len <= 0 || !ptx.data) return 0;
    char *zptx = (char *)malloc((size_t)ptx.len + 1);
    if (!zptx) return 0;
    memcpy(zptx, ptx.data, (size_t)ptx.len);
    zptx[ptx.len] = '\0';

    char errlog[1536];
    memset(errlog, 0, sizeof(errlog));
    int opts[2] = { CU_JIT_ERROR_LOG_BUFFER, CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES };
    void *vals[2] = { (void *)errlog, (void *)(uintptr_t)(sizeof(errlog) - 1) };

    CUmodule mod = NULL;
    CUresult rc = g_cu.cuModuleLoadDataEx(&mod, zptx, 2, opts, vals);
    free(zptx);
    if (rc != CU_SUCCESS_CODE || !mod) {
        errlog[sizeof(errlog) - 1] = '\0';
        set_errf("cuModuleLoadDataEx failed (rc=%d): %s", rc, errlog);
        return 0;
    }
    return (uint64_t)(uintptr_t)mod;
}

int32_t goose_cuda_driver_version(void) {
    if (!ensure_cuda_loaded() || !g_cu.cuDriverGetVersion) return 0;
    int ver = 0;
    if (g_cu.cuDriverGetVersion(&ver) != CU_SUCCESS_CODE) return 0;
    return (int32_t)ver;
}

int64_t goose_cuda_ptx_to_cubin(cuda_bytes ptx, gs_rref out) {
    if (!ensure_cuda_loaded() || ptx.len <= 0 || ptx.len >= INT64_MAX || !ptx.data) return -1;
    if (!g_cu.cuLinkCreate_v2 || !g_cu.cuLinkAddData_v2 || !g_cu.cuLinkComplete || !g_cu.cuLinkDestroy) return -1;
    char *zptx = (char *)malloc((size_t)ptx.len + 1);
    if (!zptx) return -1;
    memcpy(zptx, ptx.data, (size_t)ptx.len);
    zptx[ptx.len] = '\0';
    char errlog[1536];
    memset(errlog, 0, sizeof(errlog));
    int opts[2] = { CU_JIT_ERROR_LOG_BUFFER, CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES };
    void *vals[2] = { (void *)errlog, (void *)(uintptr_t)(sizeof(errlog) - 1) };
    CUlinkState ls = NULL;
    CUresult rc = g_cu.cuLinkCreate_v2(2, opts, vals, &ls);
    if (rc != CU_SUCCESS_CODE || !ls) {
        if (ls) g_cu.cuLinkDestroy(ls);
        free(zptx);
        errlog[sizeof(errlog) - 1] = '\0';
        set_errf("cuLinkCreate_v2 failed (rc=%d): %s", rc, errlog);
        return -1;
    }
    rc = g_cu.cuLinkAddData_v2(ls, CU_JIT_INPUT_PTX, (void *)zptx, (size_t)ptx.len + 1, "gfork.ptx", 0, NULL, NULL);
    free(zptx);
    if (rc != CU_SUCCESS_CODE) {
        g_cu.cuLinkDestroy(ls);
        errlog[sizeof(errlog) - 1] = '\0';
        set_errf("cuLinkAddData_v2 failed (rc=%d): %s", rc, errlog);
        return -1;
    }
    void *cubin = NULL;
    size_t csz = 0;
    rc = g_cu.cuLinkComplete(ls, &cubin, &csz);
    if (rc != CU_SUCCESS_CODE || !cubin || csz == 0 || csz > (size_t)INT64_MAX) {
        g_cu.cuLinkDestroy(ls);
        errlog[sizeof(errlog) - 1] = '\0';
        set_errf("cuLinkComplete failed (rc=%d): %s", rc, errlog);
        return -1;
    }
    gs_bld_append(out, cubin, (int64_t)csz);
    g_cu.cuLinkDestroy(ls);
    return (int64_t)csz;
}

uint64_t goose_cuda_module_load_cubin(cuda_bytes cubin) {
    if (!ensure_cuda_loaded() || cubin.len < 64 || !cubin.data) return 0;
    /* Validate ELF magic before calling cuModuleLoadDataEx (which takes no length and falls back to NUL-terminated PTX). */
    if (memcmp(cubin.data, "\x7f""ELF", 4) != 0) {
        set_errf("goose_cuda_module_load_cubin: invalid CUBIN ELF header (len=%lld)", (long long)cubin.len);
        return 0;
    }
    char errlog[1536];
    memset(errlog, 0, sizeof(errlog));
    int opts[2] = { CU_JIT_ERROR_LOG_BUFFER, CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES };
    void *vals[2] = { (void *)errlog, (void *)(uintptr_t)(sizeof(errlog) - 1) };
    CUmodule mod = NULL;
    CUresult rc = g_cu.cuModuleLoadDataEx(&mod, cubin.data, 2, opts, vals);
    if (rc != CU_SUCCESS_CODE || !mod) {
        errlog[sizeof(errlog) - 1] = '\0';
        set_errf("cuModuleLoadDataEx(cubin) failed (rc=%d): %s", rc, errlog);
        return 0;
    }
    return (uint64_t)(uintptr_t)mod;
}

void goose_cuda_module_unload(uint64_t mod_h) {
    if (!ensure_cuda_loaded() || !mod_h) return;
    g_cu.cuModuleUnload((CUmodule)(uintptr_t)mod_h);
}

uint64_t goose_cuda_module_get_fn(uint64_t mod_h, cuda_bytes name) {
    if (!ensure_cuda_loaded() || !mod_h || name.len <= 0 || name.len >= 256 || !name.data) return 0;
    char zname[256];
    memcpy(zname, name.data, (size_t)name.len);
    zname[name.len] = '\0';
    CUfunction fn = NULL;
    CUresult rc = g_cu.cuModuleGetFunction(&fn, (CUmodule)(uintptr_t)mod_h, zname);
    if (rc != CU_SUCCESS_CODE || !fn) {
        set_errf("cuModuleGetFunction(%s) failed (rc=%d)", zname, rc);
        return 0;
    }
    return (uint64_t)(uintptr_t)fn;
}

int32_t goose_cuda_launch(uint64_t fn_h,
                          uint32_t gx, uint32_t gy, uint32_t gz,
                          uint32_t bx, uint32_t by, uint32_t bz,
                          uint32_t smem_bytes, uint64_t stream_h,
                          cuda_u64s args) {
    if (!ensure_cuda_loaded() || !fn_h || args.len < 0 || args.len > 1024 || (args.len > 0 && !args.data)) return -1;
    uint64_t stack_slots[32];
    void *stack_ptrs[32];
    uint64_t *slots = stack_slots;
    void **ptrs = stack_ptrs;
    if (args.len > 32) {
        slots = (uint64_t *)malloc((size_t)args.len * (sizeof(uint64_t) + sizeof(void *)));
        if (!slots) {
            set_errf("goose_cuda_launch: OOM for %lld args", (long long)args.len);
            return -1;
        }
        ptrs = (void **)(slots + args.len);
    }
    for (int64_t i = 0; i < args.len; i++) {
        slots[i] = args.data[i];
        ptrs[i] = &slots[i];
    }
    CUresult rc = g_cu.cuLaunchKernel(
        (CUfunction)(uintptr_t)fn_h,
        gx, gy, gz, bx, by, bz,
        smem_bytes, (CUstream)(uintptr_t)stream_h,
        args.len > 0 ? ptrs : NULL, NULL);
    if (slots != stack_slots) free(slots);
    if (rc != CU_SUCCESS_CODE) set_errf("cuLaunchKernel failed (rc=%d)", rc);
    return (int32_t)rc;
}
