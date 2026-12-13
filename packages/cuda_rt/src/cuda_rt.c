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
    CU_ATTR_MAX_THREADS_PER_BLOCK = 1,
    CU_ATTR_MAX_SHARED_MEMORY_PER_BLOCK = 8,
    CU_ATTR_MULTIPROCESSOR_COUNT = 16,
    CU_ATTR_COMPUTE_CAPABILITY_MAJOR = 75,
    CU_ATTR_COMPUTE_CAPABILITY_MINOR = 76,
    CU_JIT_ERROR_LOG_BUFFER = 5,
    CU_JIT_ERROR_LOG_BUFFER_SIZE_BYTES = 6,
    CU_STREAM_NON_BLOCKING = 1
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
typedef CUresult (CUDAAPI *pfn_cuMemFree_v2)(CUdeviceptr);
typedef CUresult (CUDAAPI *pfn_cuMemAllocHost_v2)(void **, size_t);
typedef CUresult (CUDAAPI *pfn_cuMemFreeHost)(void *);
typedef CUresult (CUDAAPI *pfn_cuMemcpyHtoDAsync_v2)(CUdeviceptr, const void *, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuMemcpyDtoHAsync_v2)(void *, CUdeviceptr, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuMemcpyDtoH_v2)(void *, CUdeviceptr, size_t);
typedef CUresult (CUDAAPI *pfn_cuMemsetD32Async)(CUdeviceptr, unsigned int, size_t, CUstream);
typedef CUresult (CUDAAPI *pfn_cuStreamCreate)(CUstream *, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuStreamSynchronize)(CUstream);
typedef CUresult (CUDAAPI *pfn_cuStreamDestroy_v2)(CUstream);
typedef CUresult (CUDAAPI *pfn_cuEventCreate)(CUevent *, unsigned int);
typedef CUresult (CUDAAPI *pfn_cuEventRecord)(CUevent, CUstream);
typedef CUresult (CUDAAPI *pfn_cuEventSynchronize)(CUevent);
typedef CUresult (CUDAAPI *pfn_cuEventElapsedTime)(float *, CUevent, CUevent);
typedef CUresult (CUDAAPI *pfn_cuEventDestroy_v2)(CUevent);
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
    pfn_cuMemFree_v2 cuMemFree_v2;
    pfn_cuMemAllocHost_v2 cuMemAllocHost_v2;
    pfn_cuMemFreeHost cuMemFreeHost;
    pfn_cuMemcpyHtoDAsync_v2 cuMemcpyHtoDAsync_v2;
    pfn_cuMemcpyDtoHAsync_v2 cuMemcpyDtoHAsync_v2;
    pfn_cuMemcpyDtoH_v2 cuMemcpyDtoH_v2;
    pfn_cuMemsetD32Async cuMemsetD32Async;
    pfn_cuStreamCreate cuStreamCreate;
    pfn_cuStreamSynchronize cuStreamSynchronize;
    pfn_cuStreamDestroy_v2 cuStreamDestroy_v2;
    pfn_cuEventCreate cuEventCreate;
    pfn_cuEventRecord cuEventRecord;
    pfn_cuEventSynchronize cuEventSynchronize;
    pfn_cuEventElapsedTime cuEventElapsedTime;
    pfn_cuEventDestroy_v2 cuEventDestroy_v2;
    pfn_cuModuleLoadDataEx cuModuleLoadDataEx;
    pfn_cuModuleUnload cuModuleUnload;
    pfn_cuModuleGetFunction cuModuleGetFunction;
    pfn_cuLaunchKernel cuLaunchKernel;
} g_cu;

static char g_last_err[2048];

#ifdef _WIN32
static SRWLOCK g_cu_mu = SRWLOCK_INIT;
#define cu_lock() AcquireSRWLockExclusive(&g_cu_mu)
#define cu_unlock() ReleaseSRWLockExclusive(&g_cu_mu)
static void *cu_sym(HMODULE h, const char *name) { return (void *)GetProcAddress(h, name); }
static void cu_close_lib(HMODULE h) { if (h) FreeLibrary(h); }
static long cu_load_loaded(void) { return InterlockedCompareExchange(&g_cu.loaded, 0, 0); }
static void cu_store_loaded(long v) { InterlockedExchange(&g_cu.loaded, v); }
#else
static pthread_mutex_t g_cu_mu = PTHREAD_MUTEX_INITIALIZER;
#define cu_lock() pthread_mutex_lock(&g_cu_mu)
#define cu_unlock() pthread_mutex_unlock(&g_cu_mu)
static void *cu_sym(void *h, const char *name) { return dlsym(h, name); }
static void cu_close_lib(void *h) { if (h) dlclose(h); }
static long cu_load_loaded(void) { return __atomic_load_n(&g_cu.loaded, __ATOMIC_ACQUIRE); }
static void cu_store_loaded(long v) { __atomic_store_n(&g_cu.loaded, v, __ATOMIC_RELEASE); }
#endif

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
    HMODULE lib = LoadLibraryA("nvcuda.dll");
#else
    void *lib = dlopen("libcuda.so.1", RTLD_LAZY);
    if (!lib) lib = dlopen("/usr/lib/wsl/lib/libcuda.so.1", RTLD_LAZY);
    if (!lib) lib = dlopen("libcuda.so", RTLD_LAZY);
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
    LOAD_SYM(cuEventElapsedTime, "cuEventElapsedTime");
    LOAD_SYM(cuEventDestroy_v2, "cuEventDestroy_v2");
    LOAD_SYM(cuModuleLoadDataEx, "cuModuleLoadDataEx");
    LOAD_SYM(cuModuleUnload, "cuModuleUnload");
    LOAD_SYM(cuModuleGetFunction, "cuModuleGetFunction");
    LOAD_SYM(cuLaunchKernel, "cuLaunchKernel");
#undef LOAD_SYM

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
    return (uint64_t)(uintptr_t)ctx;
}

void goose_cuda_ctx_close(int32_t dev_idx, uint64_t ctx_h) {
    if (!ensure_cuda_loaded() || !ctx_h) return;
    CUdevice dev = 0;
    if (g_cu.cuDeviceGet(&dev, dev_idx) == CU_SUCCESS_CODE) {
        g_cu.cuDevicePrimaryCtxRelease(dev);
    }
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

uint64_t goose_cuda_event_create(void) {
    if (!ensure_cuda_loaded()) return 0;
    CUevent ev = NULL;
    CUresult rc = g_cu.cuEventCreate(&ev, 0);
    if (rc != CU_SUCCESS_CODE) { set_errf("cuEventCreate failed (rc=%d)", rc); return 0; }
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

float goose_cuda_event_elapsed(uint64_t start_ev, uint64_t end_ev) {
    if (!ensure_cuda_loaded() || !start_ev || !end_ev) return 0.0f;
    float ms = 0.0f;
    if (g_cu.cuEventElapsedTime(&ms, (CUevent)(uintptr_t)start_ev, (CUevent)(uintptr_t)end_ev) != CU_SUCCESS_CODE)
        return 0.0f;
    return ms;
}

void goose_cuda_event_destroy(uint64_t ev_h) {
    if (!ensure_cuda_loaded() || !ev_h) return;
    g_cu.cuEventDestroy_v2((CUevent)(uintptr_t)ev_h);
}

uint64_t goose_cuda_alloc(int64_t nbytes) {
    if (!ensure_cuda_loaded() || nbytes <= 0) return 0;
    CUdeviceptr p = 0;
    CUresult rc = g_cu.cuMemAlloc_v2(&p, (size_t)nbytes);
    if (rc != CU_SUCCESS_CODE) {
        set_errf("cuMemAlloc_v2(%lld) failed (rc=%d)", (long long)nbytes, rc);
        return 0;
    }
    return (uint64_t)p;
}

void goose_cuda_free(uint64_t dptr) {
    if (!ensure_cuda_loaded() || !dptr) return;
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

/* Allocates pinned host staging, copies `src` into it, and issues async H2D DMA.
   Returns the pinned staging handle (to free once the associated event completes). */
uint64_t goose_cuda_htod_async_staged(uint64_t dptr, cuda_bytes src, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || src.len <= 0 || !src.data) return 0;
    void *stage = NULL;
    CUresult rc = g_cu.cuMemAllocHost_v2(&stage, (size_t)src.len);
    if (rc != CU_SUCCESS_CODE || !stage) {
        set_errf("cuMemAllocHost_v2(%lld) failed (rc=%d)", (long long)src.len, rc);
        return 0;
    }
    memcpy(stage, src.data, (size_t)src.len);
    rc = g_cu.cuMemcpyHtoDAsync_v2((CUdeviceptr)dptr, stage, (size_t)src.len, (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) {
        g_cu.cuMemFreeHost(stage);
        set_errf("cuMemcpyHtoDAsync_v2 failed (rc=%d)", rc);
        return 0;
    }
    return (uint64_t)(uintptr_t)stage;
}

/* Allocates pinned host staging and issues async D2H DMA. */
uint64_t goose_cuda_dtoh_async_staged(uint64_t dptr, int64_t nbytes, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || nbytes <= 0) return 0;
    void *stage = NULL;
    CUresult rc = g_cu.cuMemAllocHost_v2(&stage, (size_t)nbytes);
    if (rc != CU_SUCCESS_CODE || !stage) {
        set_errf("cuMemAllocHost_v2(%lld) failed (rc=%d)", (long long)nbytes, rc);
        return 0;
    }
    rc = g_cu.cuMemcpyDtoHAsync_v2(stage, (CUdeviceptr)dptr, (size_t)nbytes, (CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) {
        g_cu.cuMemFreeHost(stage);
        set_errf("cuMemcpyDtoHAsync_v2 failed (rc=%d)", rc);
        return 0;
    }
    return (uint64_t)(uintptr_t)stage;
}

void goose_cuda_staging_free(uint64_t stage_h) {
    if (!ensure_cuda_loaded() || !stage_h) return;
    g_cu.cuMemFreeHost((void *)(uintptr_t)stage_h);
}

/* Writes ULEB128(nbytes) + staged bytes into `out` (compatible with `from_bytes<T[>..]>`), then frees staging. */
void goose_cuda_staging_finish_image(uint64_t stage_h, int64_t nbytes, gs_rref out) {
    if (!ensure_cuda_loaded()) return;
    if (!stage_h || nbytes <= 0) {
        if (stage_h) g_cu.cuMemFreeHost((void *)(uintptr_t)stage_h);
        append_uleb(out, 0);
        return;
    }
    append_uleb(out, (uint64_t)nbytes);
    gs_bld_append(out, (const void *)(uintptr_t)stage_h, nbytes);
    g_cu.cuMemFreeHost((void *)(uintptr_t)stage_h);
}

/* Zero-overhead typed readback into pre-allocated mutable slices (avoids from_bytes copy). */
static int32_t staging_finish_copy(uint64_t stage_h, int64_t nbytes, void *dst, int64_t elem_len, int64_t elem_sz) {
    if (!ensure_cuda_loaded() || !stage_h) return -1;
    int ok = (nbytes >= 0 && elem_len >= 0 && elem_sz > 0 &&
              elem_len <= INT64_MAX / elem_sz && nbytes <= elem_len * elem_sz &&
              (nbytes == 0 || dst != NULL));
    if (ok && nbytes > 0) memcpy(dst, (const void *)(uintptr_t)stage_h, (size_t)nbytes);
    g_cu.cuMemFreeHost((void *)(uintptr_t)stage_h);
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

/* Zero-allocation small synchronous readback (e.g. 16-byte GPU BFS level status). */
int32_t goose_cuda_dtoh_sync_u32(uint64_t dptr, cuda_mut_u32s dst, uint64_t stream_h) {
    if (!ensure_cuda_loaded() || !dptr || dst.len < 0 ||
        (uint64_t)dst.len > (uint64_t)(SIZE_MAX / sizeof(uint32_t)) ||
        (dst.len > 0 && !dst.data)) return -1;
    if (dst.len == 0) return 0;
    CUresult rc = g_cu.cuStreamSynchronize((CUstream)(uintptr_t)stream_h);
    if (rc != CU_SUCCESS_CODE) { set_errf("cuStreamSynchronize failed (rc=%d)", rc); return (int32_t)rc; }
    rc = g_cu.cuMemcpyDtoH_v2(dst.data, (CUdeviceptr)dptr, (size_t)dst.len * sizeof(uint32_t));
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
    if (!ensure_cuda_loaded() || !fn_h || args.len < 0 || args.len > 32 || (args.len > 0 && !args.data)) return -1;
    uint64_t slots[32];
    void *ptrs[32];
    for (int64_t i = 0; i < args.len; i++) {
        slots[i] = args.data[i];
        ptrs[i] = &slots[i];
    }
    CUresult rc = g_cu.cuLaunchKernel(
        (CUfunction)(uintptr_t)fn_h,
        gx, gy, gz, bx, by, bz,
        smem_bytes, (CUstream)(uintptr_t)stream_h,
        args.len > 0 ? ptrs : NULL, NULL);
    if (rc != CU_SUCCESS_CODE) set_errf("cuLaunchKernel failed (rc=%d)", rc);
    return (int32_t)rc;
}
