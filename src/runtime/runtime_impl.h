/* Goose runtime — what runtime.h declares and leaves to the runtime: aborts,
   the data stack regions and the faults that reach them, slice pool
   freelists, byte search, text forms and printing. Follows runtime.h, in a
   standalone program's unit or in the runtime object (runtime.h has the
   two); this, runtime_threads.h and runtime_os.h are the only parts of
   either that include the platform's headers. */

static const char *gs_errmsgs[] = {
    "limited array capacity exceeded",
    "slice bounds out of range",
    "relative reference offset overflow",
    "assert failed",
    "invalid capacity",
    "resize growth requires a fill value",
    "resize to a negative length",
    "pop on empty array",
    "thread_wait on an unknown thread id",
    "thread_wait on the current thread",
    "corrupt ADT tag",
    "serialization needs a little-endian host (not supported yet)",
    "invalid slice length",
    "slice not from this pool",
    "non-null relative reference encodes as null",
    "pop_n count negative or beyond the array's length",
    "queue limit of zero or less",
    "invalid array length",
    "slice not within this array",
    "slice pool span tree is corrupt",
    "resume of a coroutine that has finished",
    "resume of a corrupt coroutine frame",
    "a coroutine was resumed with an answer its yield does not accept",
    "chunk index out of range",
    "chunk_at bounds are not non-decreasing within the array",
    "requires clause not met",
};

/* Ends the process with `code`, its streams flushed: exit() and every
   runtime error but a contained worker's abort come here. The first thread
   to call it ends the process without the C library's teardown, which two
   threads running at once crash in on Windows, and which nothing of the
   program needs; any later caller waits for that. Under TinyCC the program
   runs inside the compiler, where exit() on the main thread returns to it
   instead. */
static GS_NORETURN void gs_end(int code);
static GS_NORETURN void gs_end_fail(void);
static int gs_abort_on_fail = 0;

#include <stdarg.h>
#if !defined(__wasi__) && !defined(__wasm__)
#include <setjmp.h>
/* No abort is raised in a signal handler, so the jump leaves the signal
   state alone. */
#ifdef _WIN32
#define gs_setjmp(b)  setjmp(b)
#define gs_longjmp    longjmp
#else
#define gs_setjmp(b)  _setjmp(b)
#define gs_longjmp    _longjmp
#endif
#endif

#if !defined(__wasi__) && !defined(__wasm__)
typedef struct {
    jmp_buf jump;
    uint8_t *msg;
    int64_t len;
} gs_contained;
static GS_TLS gs_contained *gs_contain;
#endif

#ifdef GS_HOSTED_LIB
/* H1: Hosted dylib TLS error slot so panics/OOBs return structured errors instead of killing the host. */
static GS_TLS char gs_last_err_buf[1024];
static GS_TLS int64_t gs_last_err_len = 0;

GS_HOSTED_API const char *gs_last_error_get(int64_t *out_len) {
    if (out_len) *out_len = gs_last_err_len;
    return gs_last_err_len > 0 ? gs_last_err_buf : NULL;
}

GS_HOSTED_API void gs_last_error_clear(void) {
    gs_last_err_len = 0;
    gs_last_err_buf[0] = '\0';
}

GS_HOSTED_API void gs_last_error_set(const void *msg, int64_t len) {
    if (!msg || len <= 0) { gs_last_error_clear(); return; }
    int64_t n = len < (int64_t)sizeof(gs_last_err_buf) - 1 ? len : (int64_t)sizeof(gs_last_err_buf) - 1;
    memcpy(gs_last_err_buf, msg, (size_t)n);
    gs_last_err_buf[n] = '\0';
    gs_last_err_len = n;
}
#endif

static GS_NORETURN void gs_fail(const void *msg, int64_t len, const char *file, int line);

GS_API GS_NORETURN void gs_panic(const char *msg) {
#if defined(GS_HOSTED_LIB) && !defined(__wasi__) && !defined(__wasm__)
    if (gs_contain) {
        const char *m = msg ? msg : "goose runtime error";
        gs_fail(m, (int64_t)strlen(m), NULL, 0);
    }
#endif
    fprintf(stderr, "goose runtime error: %s\n", msg);
    gs_end_fail();
}

/* The end of a failed check or abort(msg) (§9.3), whose message is `len`
   bytes at `msg` and the location after it. A contained worker's keeps the
   message, without the "goose runtime error: " every printed one starts
   with, and ends that worker; anything else's prints it and ends the
   process, under goose run -g with the Goose frames that led to it
   after the message (gs_jit_trace, src/jit_runtime.c). A NULL file is a
   check the runtime makes on its own, which has no Goose location to
   print. */
static GS_NORETURN void gs_fail(const void *msg, int64_t len, const char *file, int line) {
#ifdef GS_HOSTED_JIT
    if (gs_jit_hooks.fail) {
        gs_jit_hooks.fail(msg, len, file, line);
        gs_end(1);
    }
#endif
    static const char lead[] = "goose runtime error: ";
    int64_t pre = sizeof lead - 1;
    int64_t loc = file ? snprintf(NULL, 0, " (%s:%d)\n", file, line) : 1;
    uint8_t *text = (uint8_t *)malloc((size_t)(pre + len + loc + 1));
    if (!text) {
#if !defined(__wasi__) && !defined(__wasm__)
        if (gs_contain) gs_panic("out of memory recording an aborted thread");
#endif
        fputs(lead, stderr);
        fwrite(msg, 1, (size_t)len, stderr);
        if (file) fprintf(stderr, " (%s:%d)\n", file, line);
        else fputc('\n', stderr);
        gs_end_fail();
    }
    memcpy(text, lead, (size_t)pre);
    if (len) memcpy(text + pre, msg, (size_t)len);
    if (file) snprintf((char *)text + pre + len, (size_t)loc + 1, " (%s:%d)\n", file, line);
    else memcpy(text + pre + len, "\n", 2);
#if !defined(__wasi__) && !defined(__wasm__)
    if (gs_contain) {
        memmove(text, text + pre, (size_t)(len + loc - 1));
        gs_contain->msg = text;
        gs_contain->len = len + loc - 1;
        gs_longjmp(gs_contain->jump, 1);
    }
#endif
    fwrite(text, 1, (size_t)(pre + len + loc), stderr);
    free(text);
#ifdef GS_HOSTED_JIT
    gs_jit_trace();
#endif
    gs_end_fail();
}

/* gs_fail with the message printf formats. */
static GS_NORETURN void gs_failf(const char *file, int line, const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    gs_fail(buf, n < 0 ? 0 : n < (int)sizeof buf ? n : (int)sizeof buf - 1, file, line);
}

GS_API GS_NORETURN void gs_abort(int err, const char *file, int line) {
    gs_fail(gs_errmsgs[err], (int64_t)strlen(gs_errmsgs[err]), file, line);
}

GS_API GS_NORETURN void gs_abort_loc(const gs_trap *t) {
    gs_abort(t->err, t->file, t->line);
}

GS_API GS_NORETURN void gs_abort_msg(const uint8_t *msg, int64_t len, const char *file,
                                     int line) {
    gs_fail(msg, len, file, line);
}

GS_API GS_NORETURN void gs_exit(int64_t code) {
    gs_end((int)code);
}

GS_API GS_NORETURN void gs_idxfail(int64_t i, int64_t n, const char *file, int line) {
    gs_failf(file, line, "index %lld out of bounds (length %lld)", (long long)i, (long long)n);
}

GS_API GS_NORETURN void gs_idxfail_at(int64_t i, int64_t n, const gs_loc *at) {
    gs_idxfail(i, n, at->file, at->line);
}

GS_API void gs_chunk(int64_t len, int64_t k, int64_t n, int64_t *lo, int64_t *hi,
                     const char *file, int line) {
    if (n <= 0 || k < 0 || k >= n) gs_abort(GS_E_CHUNK, file, line);
    /* Run k starts after k runs of base elements and the first min(k, rem)
       of the longer ones; no product of len and k, which could overflow. */
    int64_t base = len / n, rem = len % n;
    *lo = k * base + (k < rem ? k : rem);
    *hi = *lo + base + (k < rem ? 1 : 0);
}

GS_API void gs_chunk_bounds(int64_t len, const gs_i64 *bounds, int64_t nbounds,
                            const char *file, int line) {
    if (nbounds < 2) return;  /* No valid k: the call itself checks that. */
    if (bounds[0] < 0 || bounds[nbounds - 1] > len) gs_abort(GS_E_CHUNKBOUNDS, file, line);
    for (int64_t i = 1; i < nbounds; i++)
        if (bounds[i] < bounds[i - 1]) gs_abort(GS_E_CHUNKBOUNDS, file, line);
}

GS_API void gs_chunk_at(int64_t len, const gs_i64 *bounds, int64_t nbounds, int64_t k,
                        int checked, int64_t *lo, int64_t *hi, const char *file, int line) {
    if (k < 0 || k >= nbounds - 1) gs_abort(GS_E_CHUNK, file, line);
    if (!checked) gs_chunk_bounds(len, bounds, nbounds, file, line);
    *lo = bounds[k];
    *hi = bounds[k + 1];
}

GS_API GS_NORETURN void gs_divfail(const char *file, int line) {
    gs_failf(file, line, "division by zero");
}

GS_API GS_NORETURN void gs_divovf(const char *file, int line) {
    gs_failf(file, line, "integer overflow in division");
}

GS_API GS_NORETURN void gs_ovf(int64_t a, const char *op, int64_t b, const char *type,
                               const char *file, int line) {
    gs_failf(file, line, "integer overflow (debug): %lld %s %lld at %s", (long long)a, op,
             (long long)b, type);
}

GS_API GS_NORETURN void gs_ovf_neg(int64_t a, const char *type, const char *file, int line) {
    gs_failf(file, line, "integer overflow (debug): -(%lld) at %s", (long long)a, type);
}

/* The message of a failing `as` check, with the source value as text. */
static GS_NORETURN void gs_asfail(const char *why, const char *num, const char *type,
                                  const char *file, int line) {
    gs_failf(file, line, "as conversion %s (debug): %s as %s", why, num, type);
}

GS_API GS_NORETURN void gs_asfail_i(const char *why, int64_t v, const char *type,
                                    const char *file, int line) {
    char num[24];
    snprintf(num, sizeof(num), "%lld", (long long)v);
    gs_asfail(why, num, type, file, line);
}

GS_API GS_NORETURN void gs_asfail_u(const char *why, uint64_t v, const char *type,
                                    const char *file, int line) {
    char num[24];
    snprintf(num, sizeof(num), "%llu", (unsigned long long)v);
    gs_asfail(why, num, type, file, line);
}

GS_API GS_NORETURN void gs_asfail_f(const char *why, double d, int f32, const char *type,
                                    const char *file, int line) {
    uint8_t num[32];
    num[f32 ? gs_fmt_f32(num, (float)d) : gs_fmt_f64(num, d)] = 0;
    gs_asfail(why, (const char *)num, type, file, line);
}

/* ---------------------------------------------------------------------------
   Data stack regions (runtime.h): the program's configuration, handed over
   by gs_rt_start, and every region owned by the current thread program, so
   the fault handler can tell "commit more" from a genuine crash and
   guard-gap overruns abort with a message. Goose workers cannot access
   another thread's storage. Keeping this registry thread-local avoids both
   races with fault handlers and signal-unsafe locks when a different worker
   allocates or exits. */

/* The program's arguments, for stdlib/os.goose (runtime_os.h). */
static int gs_argc;
static char **gs_argv;

/* What a new region reserves: the usable part, which halves whenever the
   platform refuses one (gs_reserve_region), and the guard gap behind it;
   the usable part as configured, for the reports; and the page size, a
   whole number of which the usable part always is (gs_rt_start). */
static size_t gs_region_usable, gs_region_gap, gs_region_reserve, gs_region_page;
/* The worker running on this thread, main's being -1 (runtime_threads.h). */
static GS_TLS int64_t gs_current_thread_id = -1;
/* The program's address space budget for regions and the most regions its
   main program and any one worker can hold, as gs_rt_start was told, and
   the workers that leaves room for: what hardware_threads() reports at
   most. */
static uint64_t gs_stack_budget;
static int64_t gs_mainregions, gs_workerregions;
static int64_t gs_thread_cap = INT64_MAX;

/* A region's own sizes travel with it: those reserved before a refusal
   halved the size are larger than those after. */
typedef struct {
    uint8_t *base;
    size_t usable, size;    /* size: with the guard gap */
    gs_stack *stack;       /* Stable descriptor of the owning data stack. */
    /* Windows: one past the highest page the fault handler has
       committed, so gs_trim_memory releases only what was ever committed
       rather than walking the whole reservation. Pages below it can still
       be uncommitted: skipped by growth or decommitted by slice_pool's
       trim. Unused on POSIX, where the kernel supplies pages on touch. */
    uint8_t *committed;
    /* Holds the columns of an array of an soa struct, whose pages lie above
       the stack's top (gs_cols_place): where it was placed, its base, its
       column count and sizes, for gs_trim_memory to trim each column. */
    uint8_t *colsat, *colsbase;
    int64_t colsn;
    const int64_t *colssz;
} gs_region;
static GS_TLS gs_region *gs_regions;
static GS_TLS volatile long gs_nregions;
/* The registry's size: the thread program's region count, as the compiler
   worked it out, so a reservation past it is a compiler bug. */
static GS_TLS long gs_regions_cap;

/* Text without stdio, which a fault handler may not call (nor malloc):
   decimal digits, a size in the largest unit that holds it exactly, and a
   string. Each returns the end of what it wrote. */
static char *gs_dec(char *p, uint64_t v) {
    char d[24];
    int n = 0;
    do {
        d[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) *p++ = d[--n];
    return p;
}
static char *gs_size(char *p, uint64_t bytes) {
    static const char *const units[] = { " bytes", " KB", " MB", " GB", " TB" };
    int u = 0;
    while (u < 4 && bytes && bytes % 1024 == 0) {
        bytes /= 1024;
        u++;
    }
    p = gs_dec(p, bytes);
    for (const char *s = units[u]; *s; s++) *p++ = *s;
    return p;
}
static char *gs_text(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

/* The report of a data stack overrunning its region into the guard gap,
   for one write from the fault handler: whose stacks, past how much, and
   what raises it. Fits GS_OVERFLOW_TEXT. */
#define GS_OVERFLOW_TEXT 320
static size_t gs_overflow_text(char *buf, const gs_region *r) {
    char *p = gs_text(buf, "goose runtime error: data stack overflow: a value on ");
    if (gs_current_thread_id < 0) {
        p = gs_text(p, "main's");
    } else {
        p = gs_text(p, "worker ");
        p = gs_dec(p, (uint64_t)gs_current_thread_id);
        p = gs_text(p, "'s");
    }
    p = gs_text(p, " data stacks grew past the ");
    p = gs_size(p, r->usable);
    p = gs_text(p, " reserved for it");
    if (r->usable < gs_region_reserve) {
        p = gs_text(p, " (halved from ");
        p = gs_size(p, gs_region_reserve);
        p = gs_text(p, " when the platform ran out of address space)");
    }
    p = gs_text(p, "; --stack-reserve or -DGS_STACK_RESERVE raises the reservation, "
                   "up to 256 TB\n");
    return (size_t)(p - buf);
}

GS_API GS_NORETURN void gs_stack_overflow(const void *at) {
    for (long i = 0; i < gs_nregions; i++) {
        const gs_region *r = &gs_regions[i];
        if ((uintptr_t)at - (uintptr_t)r->base <= r->size) {
            char msg[GS_OVERFLOW_TEXT];
            size_t n = gs_overflow_text(msg, r);
#if defined(GS_HOSTED_LIB) && !defined(__wasi__) && !defined(__wasm__)
            if (gs_contain) gs_fail(msg, (int64_t)n, NULL, 0);
#endif
            fwrite(msg, 1, n, stderr);
            gs_end_fail();
        }
    }
    gs_panic("data stack overflow");
}

/* The calling thread program's registry, empty, as it starts. */
static void gs_regions_begin(int64_t capacity) {
    gs_regions_cap = (long)capacity;
    gs_regions = (gs_region *)calloc((size_t)(capacity > 0 ? capacity : 1), sizeof(gs_region));
    if (!gs_regions) gs_panic("out of memory allocating the data stack registry");
    gs_nregions = 0;
}

static void gs_release_region(const gs_region *r);
static void gs_native_stack_free(void);

/* Unregister before unmapping, then drop the registry. */
GS_API void gs_release_regions(void) {
    while (gs_nregions) {
        long i = gs_nregions - 1;
        gs_region r = gs_regions[i];
        gs_nregions = i;
        gs_regions[i].base = NULL;
        gs_release_region(&r);
    }
    free(gs_regions);
    gs_regions = NULL;
    gs_native_stack_free();
}

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <io.h>
#include <fcntl.h>

static size_t gs_page_size = 0;
/* The vectored handler gs_regions_init registered, for gs_fault_uninstall. */
static void *gs_fault_handle;
/* Adaptive 64 KiB Win32 commit granularity (`54A-HW-CRYPTO-AEAD`: 16x smaller idle RSS). */
#define GS_COMMIT_CHUNK (64u << 10)
/* What each thread program keeps of its native stack for reporting that
   stack's overflow (gs_native_stack_init). */
#define GS_STACK_GUARANTEE (64u << 10)

static LONG WINAPI gs_fault_filter(EXCEPTION_POINTERS *ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_STACK_OVERFLOW) {
        /* On the little stack the guarantee kept: WriteFile rather than
           stdio, which could want more. */
        static const char msg[] = "goose runtime error: native call stack overflow\n";
        DWORD written;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), msg, sizeof(msg) - 1, &written, NULL);
        if (gs_abort_on_fail) return EXCEPTION_CONTINUE_SEARCH;
        ExitProcess(1);
    }
    if (code != STATUS_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    uint8_t *hit = (uint8_t *)ep->ExceptionRecord->ExceptionInformation[1];
    for (long i = 0; i < gs_nregions; i++) {
        gs_region *r = &gs_regions[i];
        if ((uintptr_t)hit - (uintptr_t)r->base < r->size) {
            /* Within the usable part: commit another chunk (clamped to the
               region) and resume, or where the system has no more memory to
               commit, say so. A read below the commit mark (a page that was
               skipped or decommitted by slice_pool's trim) commits only its
               page, so a stale view does not take back the pages around it;
               a write there still takes a chunk, as reuse writes on. Within
               the gap: a data stack overran. */
            if (hit < r->base + r->usable) {
                uint8_t *page = (uint8_t *)((size_t)hit & ~(gs_page_size - 1));
                size_t n = page < r->committed && ep->ExceptionRecord->ExceptionInformation[0] == 0
                               ? gs_page_size : GS_COMMIT_CHUNK;
                if (page + n > r->base + r->usable)
                    n = (size_t)(r->base + r->usable - page);
                if (VirtualAlloc(page, n, MEM_COMMIT, PAGE_READWRITE)) {
                    if (page + n > r->committed) r->committed = page + n;
                    return EXCEPTION_CONTINUE_EXECUTION;
                }
                static const char nomem[] =
                    "goose runtime error: out of memory committing a data stack\n";
                DWORD written;
                WriteFile(GetStdHandle(STD_ERROR_HANDLE), nomem, sizeof(nomem) - 1, &written,
                          NULL);
                if (gs_abort_on_fail) return EXCEPTION_CONTINUE_SEARCH;
                ExitProcess(1);
            }
            char msg[GS_OVERFLOW_TEXT];
            DWORD written;
            WriteFile(GetStdHandle(STD_ERROR_HANDLE), msg, (DWORD)gs_overflow_text(msg, r),
                      &written, NULL);
            if (gs_abort_on_fail) return EXCEPTION_CONTINUE_SEARCH;
            ExitProcess(1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* The unit memory is committed and protected in. */
static size_t gs_os_page_size(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwPageSize;
}

/* Installed by main as the runtime starts, before any worker can. */
static void gs_regions_init(void) {
    gs_page_size = gs_os_page_size();
#ifndef GS_HOSTED_LIB
    gs_fault_handle = AddVectoredExceptionHandler(1, gs_fault_filter);
    if (!gs_fault_handle)
        gs_panic("cannot install data stack fault handler");
#endif
}

/* Run by each thread program's thread as it starts. TinyCC's kernel32.def
   does not list SetThreadStackGuarantee, so a program it builds looks it up. */
static void gs_native_stack_init(void) {
#ifndef GS_HOSTED_LIB
    ULONG room = GS_STACK_GUARANTEE;
    #ifdef __TINYC__
        BOOL (WINAPI *guarantee)(PULONG) = (BOOL (WINAPI *)(PULONG))GetProcAddress(
            GetModuleHandleA("kernel32.dll"), "SetThreadStackGuarantee");
        if (guarantee) guarantee(&room);
    #else
        SetThreadStackGuarantee(&room);
    #endif
#endif
}

static void gs_native_stack_free(void) {}

/* Address space for one region, or NULL where the platform has none left
   to give: nothing is committed until the fault handler is asked. */
static uint8_t *gs_os_reserve(size_t usable, size_t size) {
    (void)usable;
    return (uint8_t *)VirtualAlloc(0, size, MEM_RESERVE, PAGE_READWRITE);
}

static void gs_release_region(const gs_region *r) {
    if (!VirtualFree(r->base, 0, MEM_RELEASE))
        gs_panic("cannot release data stack address space");
}

/* Faults are handled as before gs_regions_init (gs_rt_stop). TinyCC's
   kernel32.def does not list RemoveVectoredExceptionHandler, so a program
   it builds looks it up, as gs_native_stack_init does. */
static void gs_fault_uninstall(void) {
    if (gs_fault_handle) {
        #ifdef __TINYC__
            ULONG (WINAPI *remove)(PVOID) = (ULONG (WINAPI *)(PVOID))GetProcAddress(
                GetModuleHandleA("kernel32.dll"), "RemoveVectoredExceptionHandler");
            if (remove) remove(gs_fault_handle);
        #else
            RemoveVectoredExceptionHandler(gs_fault_handle);
        #endif
    }
    gs_fault_handle = NULL;
}

#ifdef GS_HOSTED_LIB
static SRWLOCK gs_hosted_mu = SRWLOCK_INIT;
static DWORD gs_fls_idx = FLS_OUT_OF_INDEXES;
static void (*gs_fls_detach_fn)(void);
static VOID WINAPI gs_fls_cb(PVOID p) {
    if (p && gs_fls_detach_fn) gs_fls_detach_fn();
}
GS_HOSTED_API void gs_hosted_init_lock(void) { AcquireSRWLockExclusive(&gs_hosted_mu); }
GS_HOSTED_API void gs_hosted_init_unlock(void) { ReleaseSRWLockExclusive(&gs_hosted_mu); }
GS_HOSTED_API void gs_hosted_reg_detach(void (*fn)(void)) {
    gs_fls_detach_fn = fn;
    if (gs_fls_idx == FLS_OUT_OF_INDEXES) gs_fls_idx = FlsAlloc(gs_fls_cb);
}
GS_HOSTED_API void gs_hosted_mark_thread(void) {
    if (gs_fls_idx != FLS_OUT_OF_INDEXES) FlsSetValue(gs_fls_idx, (PVOID)1);
}
GS_HOSTED_API void gs_hosted_unmark_thread(void) {
    if (gs_fls_idx != FLS_OUT_OF_INDEXES) FlsSetValue(gs_fls_idx, NULL);
}
static void gs_hosted_free_detach_key(void) {
    if (gs_fls_idx != FLS_OUT_OF_INDEXES) {
        FlsFree(gs_fls_idx);
        gs_fls_idx = FLS_OUT_OF_INDEXES;
    }
    gs_fls_detach_fn = NULL;
}
#endif

/* Whether this is the first call of gs_end; and where the later ones wait. */
static int gs_end_first(void) {
    static volatile LONG ended;
    return !InterlockedExchange(&ended, 1);
}
static GS_NORETURN void gs_park(void) {
    for (;;) Sleep(INFINITE);
}

#elif defined(__wasi__) || defined(__wasm__)

static size_t gs_page_size = 65536;

typedef struct { uint8_t *base; size_t size; } gs_wasm_free_reg;
static gs_wasm_free_reg gs_wasm_freelist[128];
static int gs_wasm_nfree = 0;

static size_t gs_os_page_size(void) { return 65536; }
static void gs_regions_init(void) { gs_page_size = 65536; }
static void gs_native_stack_init(void) {}
static void gs_native_stack_free(void) {}
static void gs_fault_uninstall(void) {}

/* Contiguous zero-copy linear-memory allocation via WASM `memory.grow`:
   WASM spec guarantees fresh pages are zero-initialized with zero startup fill loop! */
static uint8_t *gs_os_reserve(size_t usable, size_t size) {
    (void)usable;
    if (size > SIZE_MAX - 65535u) return NULL;
    size_t pages = (size + 65535u) / 65536u;
    if (pages == 0) pages = 1;
    size_t bytes = pages * 65536u;
    for (int i = 0; i < gs_wasm_nfree; i++) {
        if (gs_wasm_freelist[i].size >= bytes) {
            uint8_t *p = gs_wasm_freelist[i].base;
            if (gs_wasm_freelist[i].size > bytes) {
                gs_wasm_freelist[i].base += bytes;
                gs_wasm_freelist[i].size -= bytes;
            } else {
                gs_wasm_freelist[i] = gs_wasm_freelist[--gs_wasm_nfree];
            }
            memset(p, 0, bytes);
            return p;
        }
    }
    size_t cur_pages = (size_t)__builtin_wasm_memory_size(0);
    if (sizeof(uintptr_t) == 4 && (pages >= 65536u || cur_pages + pages >= 65536u)) return NULL;
    size_t prev = (size_t)__builtin_wasm_memory_grow(0, pages);
    if (prev == (size_t)-1) return NULL;
    return (uint8_t *)(prev * 65536u);
}

static void gs_release_region(const gs_region *r) {
    if (!r->base || r->size == 0) return;
    uint8_t *base = r->base;
    size_t size = r->size;
    /* Coalesce adjacent freed regions so repeated reserve/release never exhausts the 128-slot freelist. */
    int merged = 1;
    while (merged) {
        merged = 0;
        for (int i = 0; i < gs_wasm_nfree; i++) {
            uint8_t *fb = gs_wasm_freelist[i].base;
            size_t fs = gs_wasm_freelist[i].size;
            if (fb + fs == base) {
                base = fb;
                size += fs;
                gs_wasm_freelist[i] = gs_wasm_freelist[--gs_wasm_nfree];
                merged = 1;
                break;
            }
            if (base + size == fb) {
                size += fs;
                gs_wasm_freelist[i] = gs_wasm_freelist[--gs_wasm_nfree];
                merged = 1;
                break;
            }
        }
    }
    if (gs_wasm_nfree < 128) {
        gs_wasm_freelist[gs_wasm_nfree].base = base;
        gs_wasm_freelist[gs_wasm_nfree].size = size;
        gs_wasm_nfree++;
    }
}

static int gs_end_first(void) {
    static int ended;
    if (ended) return 0;
    ended = 1;
    return 1;
}

static GS_NORETURN void gs_park(void) {
    _Exit(1);
}
#ifdef GS_HOSTED_LIB
static void gs_hosted_init_lock(void) {}
static void gs_hosted_init_unlock(void) {}
static void gs_hosted_reg_detach(void (*fn)(void)) { (void)fn; }
static void gs_hosted_mark_thread(void) {}
static void gs_hosted_unmark_thread(void) {}
#endif

#else  /* posix */

#include <sys/mman.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#ifdef __linux__
#include <sys/resource.h>
#endif

/* The calling thread's native stack, from GS_NATIVE_SLOP below its lowest
   usable address up to its top: a fault in there is that stack overflowing,
   whether on the guard below it or at a limit the kernel would not grow it
   past. The slop covers a frame larger than the guard reaching over it.
   Empty where the platform cannot tell. */
#define GS_NATIVE_SLOP (64u << 10)
static GS_TLS uintptr_t gs_native_lo, gs_native_hi;
/* The alternate signal stack gs_native_stack_init allocated, if it did. */
static GS_TLS void *gs_sigstack;
#define GS_SIGSTACK_MIN (64u << 10)
/* What the fault handler replaced, for the faults that are not its own,
   and which of them it did (1: SIGSEGV, 2: SIGBUS), for gs_fault_uninstall. */
static struct sigaction gs_prev_segv, gs_prev_bus;
static int gs_fault_installed;

/* For gs_trim_memory, which discards whole pages only. */
static size_t gs_page_size = 0;

static void gs_fault_handler(int sig, siginfo_t *info, void *ctx) {
    (void)ctx;
    uint8_t *hit = (uint8_t *)info->si_addr;
    for (long i = 0; i < gs_nregions; i++) {
        gs_region *r = &gs_regions[i];
        if ((uintptr_t)hit - (uintptr_t)r->base < r->size) {
            char msg[GS_OVERFLOW_TEXT];
            ssize_t w = write(2, msg, gs_overflow_text(msg, r));
            (void)w;
            if (gs_abort_on_fail) abort();
            _exit(1);
        }
    }
    if ((uintptr_t)hit - gs_native_lo < gs_native_hi - gs_native_lo) {
        static const char msg[] = "goose runtime error: native call stack overflow\n";
        ssize_t w = write(2, msg, sizeof(msg) - 1);
        (void)w;
        if (gs_abort_on_fail) abort();
        _exit(1);
    }
    /* Not ours: the access faults again under what handled it before, the
       default action or a sanitizer's report. */
    sigaction(sig, sig == SIGSEGV ? &gs_prev_segv : &gs_prev_bus, NULL);
}

/* The unit memory is mapped and protected in. */
static size_t gs_os_page_size(void) {
    long n = sysconf(_SC_PAGESIZE);
    return n > 0 ? (size_t)n : 4096;
}

static void gs_regions_init(void) {
    gs_page_size = gs_os_page_size();
#ifndef GS_HOSTED_LIB
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = gs_fault_handler;
    /* A native stack overflow leaves the handler no room on the thread's own. */
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaction(SIGSEGV, &sa, &gs_prev_segv))
        gs_panic("cannot install data stack fault handler");
    gs_fault_installed = 1;
    #ifdef SIGBUS
        if (sigaction(SIGBUS, &sa, &gs_prev_bus))
            gs_panic("cannot install data stack fault handler");
        gs_fault_installed |= 2;
    #endif
#endif
}

#if defined(__linux__) || defined(__FTLC__)
/* pthread.h declares it only under _GNU_SOURCE, which would have to come
   before every system header a file includes. */
int pthread_getattr_np(pthread_t, pthread_attr_t *);
#endif

static size_t gs_sigstack_size(void) {
    return SIGSTKSZ > GS_SIGSTACK_MIN ? (size_t)SIGSTKSZ : (size_t)GS_SIGSTACK_MIN;
}

/* Run by each thread program's thread as it starts: an alternate stack for
   the fault handler, unless the thread has one (ASan gives every thread its
   own), and the bounds of the thread's stack. */
static void gs_native_stack_init(void) {
#ifndef GS_HOSTED_LIB
    stack_t ss;
    uintptr_t lo = 0, hi = 0;
    if (!sigaltstack(NULL, &ss) && (ss.ss_flags & SS_DISABLE)) {
        ss.ss_size = gs_sigstack_size();
        ss.ss_sp = malloc(ss.ss_size);
        ss.ss_flags = 0;
        if (ss.ss_sp && !sigaltstack(&ss, NULL)) gs_sigstack = ss.ss_sp;
        else free(ss.ss_sp);
    }
    #if defined(__APPLE__)
        hi = (uintptr_t)pthread_get_stackaddr_np(pthread_self());
        lo = hi - pthread_get_stacksize_np(pthread_self());
    #elif defined(__linux__) || defined(__FTLC__)
        pthread_attr_t attr;
        void *base;
        size_t size;
        if (!pthread_getattr_np(pthread_self(), &attr)) {
            if (!pthread_attr_getstack(&attr, &base, &size)) {
                lo = (uintptr_t)base;
                hi = lo + size;
            }
            pthread_attr_destroy(&attr);
        }
    #endif
    if (lo > GS_NATIVE_SLOP) {
        gs_native_lo = lo - GS_NATIVE_SLOP;
        gs_native_hi = hi;
    }
#endif
}

/* At a thread program's end, the alternate stack gs_native_stack_init gave
   it. */
static void gs_native_stack_free(void) {
    stack_t ss;
    if (!gs_sigstack) return;
    memset(&ss, 0, sizeof(ss));
    ss.ss_flags = SS_DISABLE;
    ss.ss_size = gs_sigstack_size();
    sigaltstack(&ss, NULL);
    free(gs_sigstack);
    gs_sigstack = NULL;
}

/* Address space for one region, or NULL where the platform has none left
   to give: its address space or an address-space limit exhausted, or
   strict overcommit accounting, which counts even a MAP_NORESERVE mapping.
   Commit-on-touch via overcommit; the gap at the end stays PROT_NONE. */
static uint8_t *gs_os_reserve(size_t usable, size_t size) {
    void *p = mmap(NULL, size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS
                   #ifdef MAP_NORESERVE
                       | MAP_NORESERVE
                   #endif
                   , -1, 0);
    if (p == MAP_FAILED) return NULL;
    if (size > usable && mprotect((uint8_t *)p + usable, size - usable, PROT_NONE)) {
        munmap(p, size);
        gs_panic("cannot protect data stack guard gap");
    }
    /* Most stacks hold a few bytes, which a transparent huge page at the
       start would commit 2 MB for. Above the first 2 MiB (bottom half),
       advise THP so large arenas eliminate 4 KiB STLB walks with +0 B tiny RSS. */
    #ifdef MADV_NOHUGEPAGE
        madvise(p, usable < (2u << 20) ? usable : (2u << 20), MADV_NOHUGEPAGE);
    #endif
    #ifdef MADV_HUGEPAGE
        if (usable >= (8u << 20) && !getenv("GOOSE_NO_THP")) {
            uintptr_t lo = ((uintptr_t)p + (4u << 20) - 1u) & ~(uintptr_t)((2u << 20) - 1u);
            uintptr_t hi = ((uintptr_t)p + (usable / 2u)) & ~(uintptr_t)((2u << 20) - 1u);
            if (hi > lo) madvise((void *)lo, (size_t)(hi - lo), MADV_HUGEPAGE);
        }
    #endif
    return (uint8_t *)p;
}

static void gs_release_region(const gs_region *r) {
    if (munmap(r->base, r->size)) gs_panic("cannot release data stack address space");
}

/* Faults are handled as before gs_regions_init (gs_rt_stop). */
static void gs_fault_uninstall(void) {
    if (gs_fault_installed & 1) sigaction(SIGSEGV, &gs_prev_segv, NULL);
    #ifdef SIGBUS
        if (gs_fault_installed & 2) sigaction(SIGBUS, &gs_prev_bus, NULL);
    #endif
    gs_fault_installed = 0;
}

#ifdef GS_HOSTED_LIB
static pthread_mutex_t gs_hosted_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_key_t gs_tls_detach_key;
static int gs_tls_detach_key_ok = 0;
static void (*gs_tls_detach_fn)(void);
static void gs_pthread_detach_cb(void *p) {
    if (p && gs_tls_detach_fn) gs_tls_detach_fn();
}
GS_HOSTED_API void gs_hosted_init_lock(void) { pthread_mutex_lock(&gs_hosted_mu); }
GS_HOSTED_API void gs_hosted_init_unlock(void) { pthread_mutex_unlock(&gs_hosted_mu); }
GS_HOSTED_API void gs_hosted_reg_detach(void (*fn)(void)) {
    gs_tls_detach_fn = fn;
    if (!gs_tls_detach_key_ok) {
        if (pthread_key_create(&gs_tls_detach_key, gs_pthread_detach_cb) == 0)
            gs_tls_detach_key_ok = 1;
    }
}
GS_HOSTED_API void gs_hosted_mark_thread(void) {
    if (gs_tls_detach_key_ok) pthread_setspecific(gs_tls_detach_key, (void *)1);
}
GS_HOSTED_API void gs_hosted_unmark_thread(void) {
    if (gs_tls_detach_key_ok) pthread_setspecific(gs_tls_detach_key, NULL);
}
static void gs_hosted_free_detach_key(void) {
    if (gs_tls_detach_key_ok) {
        pthread_key_delete(gs_tls_detach_key);
        gs_tls_detach_key_ok = 0;
    }
    gs_tls_detach_fn = NULL;
}
#endif

/* Whether this is the first call of gs_end; and where the later ones wait.
   TinyCC names the memory orders in its stdatomic.h alone. */
#ifndef __ATOMIC_SEQ_CST
#define __ATOMIC_SEQ_CST 5
#endif
static int gs_end_first(void) {
    static int ended;
    return !__atomic_fetch_add(&ended, 1, __ATOMIC_SEQ_CST);
}
static GS_NORETURN void gs_park(void) {
    for (;;) pause();
}

#endif

static GS_NORETURN void gs_end(int code) {
#ifdef GS_HOSTED_JIT
    gs_jit_exit(code);
#else
    if (!gs_end_first()) gs_park();
    fflush(NULL);
    #ifdef __TINYC__
        if (gs_current_thread_id < 0) exit(code);
    #endif
    _Exit(code);
#endif
}

/* gs_end(1) for a runtime error, by abort() under GS_ABORT_ON_FAIL. */
static GS_NORETURN void gs_end_fail(void) {
    if (gs_abort_on_fail) {
        if (!gs_end_first()) gs_park();
        fflush(NULL);
        abort();
    }
    gs_end(1);
}

/* The smallest a region gets before a refusal is fatal. */
#if GS_GROW_CHECK
#define GS_REGION_MIN (64u << 10)
#else
#define GS_REGION_MIN (1u << 20)
#endif

#if GS_GROW_CHECK
/* Open-end in-place tail growth on WebAssembly (`memory.grow` with 0 copying/relocation);
   middle partitions and native torture builds fail closed via `gs_stack_overflow`. */
#if (defined(GS_HOSTED_LIB) || GS_GROW_CHECK) && !defined(GS_SEPARATE_RUNTIME)
extern GS_COLD void gs_grow_or_overflow(gs_stack *stk, const uint8_t *top, uint64_t need) {
#else
GS_API GS_COLD void gs_grow_or_overflow(gs_stack *stk, const uint8_t *top, uint64_t need) {
#endif
#if defined(__wasm__) || defined(__wasi__)
    size_t cur_pages = (size_t)__builtin_wasm_memory_size(0);
    uint64_t mem_end = (uint64_t)cur_pages * 65536ull;
    uintptr_t t_addr = (uintptr_t)top;
    uintptr_t l_addr = (uintptr_t)stk->lim;
    if ((uint64_t)l_addr == mem_end && t_addr <= l_addr) {
        uint64_t avail = (uint64_t)(l_addr - t_addr);
        if (need <= avail) return;
        uint64_t deficit = need - avail;
        uint64_t cur_span = 0;
        gs_region *reg = NULL;
        for (long i = 0; i < gs_nregions; i++) {
            if (gs_regions[i].stack == stk) {
                reg = &gs_regions[i];
                cur_span = (uint64_t)reg->usable;
                break;
            }
        }
        /* Amortize growth (at least +256 KiB or doubling current span, capped at +64 MiB step). */
        uint64_t extra = deficit;
        uint64_t min_step = cur_span > (256ull << 10) ? cur_span : (256ull << 10);
        if (min_step > (64ull << 20)) min_step = (64ull << 20);
        if (extra < min_step) extra = min_step;
        uint64_t max_add = (uint64_t)UINTPTR_MAX - (uint64_t)l_addr;
        if (deficit > max_add) gs_stack_overflow(top);
        if (extra > max_add) extra = deficit;
        size_t pages = (size_t)((extra + 65535ull) / 65536ull);
        if ((uint64_t)pages * 65536ull > max_add) pages = (size_t)(max_add / 65536ull);
        if (sizeof(uintptr_t) == 4 && (pages >= 65536u || cur_pages + pages >= 65536u)) {
            pages = cur_pages < 65535u ? (65535u - cur_pages) : 0u;
        }
        if (pages == 0 || (uint64_t)pages * 65536ull < deficit) gs_stack_overflow(top);
        size_t prev = (size_t)__builtin_wasm_memory_grow(0, pages);
        if (prev == (size_t)-1) {
            /* Retry with exact minimum pages needed before giving up. */
            pages = (size_t)((deficit + 65535ull) / 65536ull);
            if ((uint64_t)pages * 65536ull > max_add ||
                (sizeof(uintptr_t) == 4 && (pages >= 65536u || cur_pages + pages >= 65536u)))
                gs_stack_overflow(top);
            prev = (size_t)__builtin_wasm_memory_grow(0, pages);
            if (prev == (size_t)-1) gs_stack_overflow(top);
        }
        size_t added = pages * 65536u;
        stk->lim += added;
        if (reg) {
            reg->usable += added;
            reg->size += added;
        }
        return;
    }
#elif defined(GS_HOSTED_LIB) && defined(_WIN32)
    /* H2: Zero-VEH explicit chunk VirtualAlloc(MEM_COMMIT) stack growth on hosted Win32 dylibs. */
    gs_region *reg = NULL;
    for (long i = 0; i < gs_nregions; i++) {
        if (gs_regions[i].stack == stk) { reg = &gs_regions[i]; break; }
    }
    if (reg) {
        uintptr_t t_addr = (uintptr_t)top;
        uintptr_t end_addr = (uintptr_t)(reg->base + reg->usable);
        if (t_addr >= (uintptr_t)reg->base && t_addr <= end_addr && need <= (uint64_t)(end_addr - t_addr)) {
            uint8_t *want = (uint8_t *)(t_addr + (size_t)need);
            if (want <= reg->committed) {
                stk->lim = reg->committed;
                return;
            }
            size_t deficit = (size_t)(want - reg->committed);
            size_t add = deficit < GS_COMMIT_CHUNK ? GS_COMMIT_CHUNK : deficit;
            size_t pg = gs_page_size ? gs_page_size : 4096u;
            add = (add + pg - 1u) & ~(pg - 1u);
            size_t avail = (size_t)(reg->base + reg->usable - reg->committed);
            if (add > avail) add = avail;
            if (add >= deficit && VirtualAlloc(reg->committed, add, MEM_COMMIT, PAGE_READWRITE)) {
                reg->committed += add;
                stk->lim = reg->committed;
                return;
            }
        }
    }
#else
    (void)stk;
    (void)need;
#endif
    gs_stack_overflow(top);
}
#else
/* Exported for jit_symbols.inc scanner and mixed-TU `-DGS_GROW_CHECK=1` builds. */
#if (defined(GS_HOSTED_LIB) || GS_GROW_CHECK) && !defined(GS_SEPARATE_RUNTIME)
extern GS_COLD void gs_grow_or_overflow(gs_stack *stk, const uint8_t *top, uint64_t need) {
#else
GS_API GS_COLD void gs_grow_or_overflow(gs_stack *stk, const uint8_t *top, uint64_t need) {
#endif
    (void)stk;
    (void)need;
    gs_stack_overflow(top);
}
#endif

/* On WASM, if `gs_init_globals` allocated global stacks after `GS(0)` and `GS(0)` is
   still empty, relocate `GS(0)`'s empty region to `mem_end` so `GS(0)` keeps open-end
   in-place growth while recycling its initial partition onto `gs_wasm_freelist`. */
GS_API void gs_wasm_promote_tail(gs_stack *stack) {
#if GS_GROW_CHECK && (defined(__wasm__) || defined(__wasi__))
    if (!stack) return;
    /* CP-193a: Pre-warm dlmalloc below GS(0) before promoting GS(0) to mem_end so libc/stdio/PageBuf
       allocations reuse dlmalloc's arena instead of advancing mem_end via sbrk and capping GS(0). */
    static int gs_wasm_heap_warmed = 0;
    if (!gs_wasm_heap_warmed) {
        gs_wasm_heap_warmed = 1;
        void * volatile warm = malloc(262144u);
        if (warm) {
            ((volatile uint8_t *)warm)[0] = 0;
            free((void *)warm);
        }
    }
    size_t cur_pages = (size_t)__builtin_wasm_memory_size(0);
    uint64_t mem_end = (uint64_t)cur_pages * 65536ull;
    if ((uint64_t)(uintptr_t)stack->lim == mem_end) return;
    for (long i = 0; i < gs_nregions; i++) {
        gs_region *r = &gs_regions[i];
        if (r->stack != stack) continue;
        size_t pad = (size_t)(i % (4096 / 64)) * 64u;
        if (stack->top != r->base + pad) return;
        size_t usable = r->usable;
        size_t pages = (usable + 65535u) / 65536u;
        if (pages == 0) pages = 1;
        if (sizeof(uintptr_t) == 4 && (pages >= 65536u || cur_pages + pages >= 65536u)) return;
        size_t prev = (size_t)__builtin_wasm_memory_grow(0, pages);
        if (prev == (size_t)-1) return;
        gs_release_region(r);
        uint8_t *p = (uint8_t *)(prev * 65536u);
        size_t bytes = pages * 65536u;
        r->base = p;
        r->usable = bytes;
        r->size = bytes;
        r->committed = p;
        r->colsn = 0;
        stack->lim = p + bytes;
        stack->top = p + pad;
        return;
    }
#else
    (void)stack;
#endif
}

static size_t gs_region_limit(size_t cap);  /* runtime_threads.h */

/* A region of the size new ones currently get. Where the platform refuses
   one, every region from then on is half as large, in whole pages, down to
   GS_REGION_MIN: a smaller region is always safe, since the checks the
   compiler leaves out assume no more than GS_STACK_RESERVE bytes in a
   stack, and the guard gap behind a smaller one aborts growth that much
   sooner. A worker retrying a reservation observes any smaller limit
   another worker has found in the meantime. */
GS_API uint8_t *gs_reserve_region(gs_stack *stack) {
    if (gs_nregions >= gs_regions_cap)
        gs_panic("too many data stack regions");
    size_t usable = gs_region_limit(gs_region_reserve);
    uint8_t *p;
    for (;;) {
        p = gs_os_reserve(usable, usable + gs_region_gap);
        if (p) break;
        if (usable <= GS_REGION_MIN) gs_panic("cannot reserve data stack address space");
        usable /= 2;
        usable -= usable % gs_region_page;
        usable = gs_region_limit(usable);
    }
    long i = gs_nregions;
    gs_regions[i].base = p;
    gs_regions[i].usable = usable;
    gs_regions[i].size = usable + gs_region_gap;
    gs_regions[i].stack = stack;
    gs_regions[i].committed = p;
    gs_regions[i].colsn = 0;
#if GS_GROW_CHECK
#if defined(GS_HOSTED_LIB) && defined(_WIN32)
    /* H2: Commit initial 64 KiB chunk without VEH; subsequent growth commits via gs_grow_or_overflow. */
    size_t init_c = usable < (64u << 10) ? usable : (64u << 10);
    if (!VirtualAlloc(p, init_c, MEM_COMMIT, PAGE_READWRITE))
        gs_panic("out of memory committing initial data stack chunk");
    gs_regions[i].committed = p + init_c;
    stack->lim = p + init_c;
#else
    stack->lim = p + usable;
#endif
#endif
    gs_nregions = i + 1;  /* Publish only the initialized entry. */

    /* Region bases agree in their low 16 or more address bits (Windows
       reserves on 64 KB boundaries; mmap'd regions lie 2 GB + 1 MB apart),
       so the same offset in two stacks does too. A loop storing to several
       stacks in step then runs up to 2x slower (Zen 5, six f32 arrays),
       though sharing a page offset alone costs nothing: bases 4 KB apart
       run at full speed. A different 64-byte step per region within the
       smallest page breaks the match. */
    long colors = 4096 / 64;
    size_t pad = (size_t)(i % colors) * 64;
    return p + pad;
}

/* Column arrays (docs/design/soa_structs.md): the n columns of an array of an
   soa struct, with element sizes sz[0..n), share the rest of the region
   the data stack top `at` lies in. Each takes the same number of rows, the
   most the region holds, and the last column ends where the region does, so
   running past the rows faults in the guard gap, as any growth does, before
   it can touch another column. The columns below it start at addresses that
   differ in their low 12 bits by a multiple of 4096 / n, so a loop storing to
   one column and loading from another does not run into 4K aliasing. Column
   0's address is the array's base; column k's lies in the word at base - 8k.
   Returns the base and writes the words when `write` is set. The stack's top
   stays where it is: an soa array that is dead when the stack is used again
   is overwritten as any array is, and one that is live has nothing built over
   it (the checker keeps a resizable topmost), but its pages lie above the top,
   so the region is marked for gs_trim_memory to leave alone. The result
   depends on `at` and the sizes alone, so the code that builds an array in a
   place another call filled in finds its base again. */
#define GS_MAX_COLS 32
GS_API uint8_t *gs_cols_place(uint8_t *at, int64_t n, const int64_t *sz, int write) {
    gs_region *reg = NULL;
    uint8_t *e = NULL;
    for (long i = 0; i < gs_nregions; i++) {
        gs_region *r = &gs_regions[i];
        /* Strict `<` so adjacent GS_STACK_GAP==0 regions (e.g. GS_HOSTED_LIB/WASM region 64 with pad==0)
           match their own start `r_next->base` rather than `r_prev->base + r_prev->usable`! */
        if (at >= r->base && at < r->base + r->usable) {
            reg = r;
            e = r->base + r->usable;
            if (write) { r->colsat = at; r->colsn = n; r->colssz = sz; }
            break;
        }
    }
    if (!e) {
        for (long i = 0; i < gs_nregions; i++) {
            if (at == gs_regions[i].base + gs_regions[i].usable) gs_stack_overflow(at);
        }
    }
    if (!e || n < 1 || n > GS_MAX_COLS) gs_panic("column array on a stack outside any region");
    int64_t total = 0;
    for (int64_t k = 0; k < n; k++) total += sz[k];
#if defined(__wasm__) || defined(__wasi__)
    /* Compact 128B column alignment on WASM (no 4K cache-aliasing gap needed). */
    int64_t slack = n * (128 + 8) + 8;
#else
    int64_t slack = n * (4096 + 8) + 8;
#endif
    if (e - at <= slack + total) gs_stack_overflow(at);
    /* A multiple of 128 rows, so every column starts 128-byte aligned
       (even 1-byte columns; the region's end is page-aligned and step is a
       multiple of 128 for all 1..32 columns), matching GS_ASSUME_ALIGNED(p, 128). */
    int64_t rows = (int64_t)((e - at) - slack) / total & ~(int64_t)127;
    if (!rows) gs_stack_overflow(at);
    uint8_t *c[GS_MAX_COLS];
    uint8_t *pos = (uint8_t *)((uintptr_t)e & ~(uintptr_t)127);
#if defined(__wasm__) || defined(__wasi__)
    for (int64_t k = n - 1; k >= 0; k--) {
        pos -= rows * sz[k];
        pos = (uint8_t *)((uintptr_t)pos & ~(uintptr_t)127);
        c[k] = pos;
    }
#else
    uintptr_t step = (uintptr_t)(4096 / n) & ~(uintptr_t)127, rlast = 0;
    for (int64_t k = n - 1; k >= 0; k--) {
        pos -= rows * sz[k];
        if (k == n - 1) {
            rlast = (uintptr_t)pos & 4095;
        } else {
            uintptr_t want = (rlast + 4096 - (uintptr_t)(n - 1 - k) * step) & 4095;
            pos -= ((uintptr_t)pos - want) & 4095;
        }
        c[k] = pos;
    }
#endif
    if (write) {
#if defined(GS_HOSTED_LIB) && defined(_WIN32)
        /* Zero-VEH hosted DLL: commit [committed, e) eagerly so backward SoA column writes never AV. */
        if (reg->committed < e) {
            if (!VirtualAlloc(reg->committed, (size_t)(e - reg->committed), MEM_COMMIT, PAGE_READWRITE))
                gs_stack_overflow(at);
            reg->committed = e;
            reg->stack->lim = e;
        }
#endif
        for (int64_t k = 1; k < n; k++) memcpy(c[0] - 8 * k, &c[k], sizeof(uint8_t *));
        memcpy(c[0] - 8 * n, &rows, sizeof(int64_t));
        reg->colsbase = c[0];
    }
    return c[0];
}

/* The soa arrays live while a call that can reach gs_trim_memory runs:
   each frame on the way notes its arrays' headers before the call and
   releases them after it (gs_cols_mark returns what to release to), so the
   trim finds how many rows each array has. A header it reads is checked
   against the region it claims to be placed in, and the longest of those
   that agree counts, so a note left by a frame that unwound is harmless. */
#pragma pack(push, 1)
typedef struct { uint8_t *base; int64_t len; } gs_colhdr; /* Matches packed gs_rhdr on 32- & 64-bit targets. */
#pragma pack(pop)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__TINYC__)
_Static_assert(sizeof(gs_colhdr) == sizeof(uint8_t *) + sizeof(int64_t), "gs_colhdr must match packed gs_rhdr");
#endif
typedef struct { const gs_colhdr *h; } gs_colnote;
#define GS_MAX_COLNOTES 256
static GS_TLS gs_colnote gs_colnotes[GS_MAX_COLNOTES];
static GS_TLS int gs_ncolnotes;
GS_API int gs_cols_mark(void) { return gs_ncolnotes; }
GS_API void gs_cols_note(const void *h) {
    if (gs_ncolnotes < GS_MAX_COLNOTES) gs_colnotes[gs_ncolnotes++].h = (const gs_colhdr *)h;
}
GS_API void gs_cols_release(int mark) { gs_ncolnotes = mark; }

/* Returns the pages [start, start + len) of one region to the OS, which
   reads them back as zeros; start and len are page-aligned. Windows
   decommits, and the access-fault handler commits the pages again on the
   next touch, anywhere in a region's usable part. Linux drops them from the
   resident set at once. macOS replaces them with fresh anonymous memory
   (gs_trim_memory says why). gs_trim_memory and slice_pool's trim
   (gs_slice_pool_trim) share it. 0 means the OS refused. */
static int gs_discard_pages(uintptr_t start, size_t len) {
#ifdef _WIN32
    return VirtualFree((void *)start, len, MEM_DECOMMIT) != 0;
#elif defined(__wasi__) || defined(__wasm__)
    (void)start;
    (void)len;
    return 1;
#elif defined(__APPLE__)
    return mmap((void *)start, len, PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != MAP_FAILED;
#else
    /* Linux walks only the page tables that were ever populated, so the
       untouched rest of a reservation costs it little. */
    return madvise((void *)start, len, MADV_DONTNEED) == 0;
#endif
}

/* Explicit rather than on every rewind: short-lived scratch can reuse its
   pages cheaply, while a long-running application can give them back after
   replacing a large document. Keep the virtual reservation and the partly
   used final page; limited-array capacity and live borrowed values are below
   the synchronized top and remain intact. Each worker has its own registry.

   Eager on purpose: Windows decommits, which returns the commit charge as
   well as the physical pages (DiscardVirtualMemory and MEM_RESET keep the
   charge), and Linux's MADV_DONTNEED drops the pages from RSS at once,
   where MADV_FREE leaves them counted until the kernel is short of memory.
   On macOS MADV_DONTNEED reclaims nothing reliably, so replace the unused
   suffix with fresh anonymous memory. MAP_FIXED replaces it atomically,
   without making the address range available to another thread. Trimming
   covers the full unused reservation; ordinary growth needs no tracking
   or signal handler, and neither does growth into the replacement mapping.

   Only generated code may call this, through os.trim_memory, whose callers
   publish their cached tops first (SFunction::readsalltops). C reached
   from Goose through another extern must not: tops cached by the Goose
   frames above it would still be stale, and live pages above them lost. */
GS_API uint8_t gs_trim_memory(void) {
    uintptr_t page = (uintptr_t)gs_page_size;
    int ok = 1;
    for (long i = 0; i < gs_nregions; i++) {
        gs_region *r = &gs_regions[i];
        uintptr_t base = (uintptr_t)r->base, top = (uintptr_t)r->stack->top;
        if (r->colsn > 0 && (uint8_t *)top == r->colsat) {
#if defined(GS_HOSTED_LIB) && defined(_WIN32)
            /* Zero-VEH hosted DLL: do not MEM_DECOMMIT SoA column pages (no VEH to recommit on push). */
            continue;
#endif
            /* An soa array may be live here: each column keeps the pages of
               its rows, and the rest of its run is discarded. Without a note
               to say how many rows there are, the region is left alone. */
            int64_t rows = -1;
            for (int j = 0; j < gs_ncolnotes; j++) {
                gs_colhdr h; memcpy(&h, gs_colnotes[j].h, sizeof h); /* the note may sit unaligned in a packed frame */
                if (h.base == r->colsbase && h.len >= 0 && h.len > rows) rows = h.len;
            }
            if (rows < 0) continue;
            for (int64_t k = 0; k < r->colsn; k++) {
                uint8_t *ck = k ? *(uint8_t **)(r->colsbase - 8 * k) : r->colsbase;
                uint8_t *next = k + 1 < r->colsn ? *(uint8_t **)(r->colsbase - 8 * (k + 1))
                                                 : r->base + r->usable;
                uintptr_t s = ((uintptr_t)ck + (uintptr_t)rows * (uintptr_t)r->colssz[k] + page - 1) / page * page;
                uintptr_t e = (uintptr_t)next / page * page;
                if (s < e && !gs_discard_pages(s, (size_t)(e - s))) ok = 0;
            }
            continue;
        }
        /* A top outside its own region is a compiler or runtime bug, not
           something the OS refused: carrying on could discard live data. */
        if (top < base || top - base > r->usable)
            gs_panic("data stack top outside its region in trim_memory");
        uintptr_t start = (top + page - 1) / page * page;
        uintptr_t end = (base + r->usable) / page * page;
#ifdef _WIN32
        /* Nothing above the commit mark was ever committed (base is
           allocation-aligned and the mark page-aligned). */
        if ((uintptr_t)r->committed < end) end = (uintptr_t)r->committed;
#endif
        if (start >= end) continue;
        if (!gs_discard_pages(start, (size_t)(end - start))) {
            ok = 0;
            continue;
        }
#ifdef _WIN32
        /* Everything from start up is decommitted now. */
        r->committed = (uint8_t *)start;
#if GS_GROW_CHECK && defined(GS_HOSTED_LIB)
        r->stack->lim = r->committed;
#endif
#endif
    }
    return (uint8_t)ok;
}

/* ---------------------------------------------------------------------------
   Slice pools (§5.4, `reusable[]`). The freelist holds the free (index,
   count) spans, no two of them touching, in a B+ tree ordered by index:
   leaves hold spans, and every inner entry holds the first index and the
   largest count in the subtree under it, which is what lets first fit, the
   span at or before an index, and the last span each be found by one
   descent. Nodes are GS_SPAN_NODE bytes, numbered from the freelist's base:
   node 0 is the header, and the others come off a chain of emptied nodes or
   past the last one, so the node count is the freelist's size, and the
   tree, in node numbers, is copied whole when a worker takes a copy of its
   pool. A freelist starts empty, without a header, until a span is freed.
   Every span comes from a slice of the pool, so spans stay inside the pool's
   length whatever the program frees: freeing a slice twice leaves
   overlapping spans that hand the same elements out twice, never anything
   outside the pool. */

#define GS_SPAN_LEAF ((GS_SPAN_NODE - 16) / 16)
#define GS_SPAN_FAN ((GS_SPAN_NODE - 16) / 24)
/* A full node splits into halves and an empty one leaves its parent, so
   every level a tree gains takes about GS_SPAN_FAN / 2 times the insertions
   of the one before: no freelist gets this deep. */
#define GS_SPAN_DEPTH 24

/* `link` chains emptied nodes. */
typedef struct { int64_t n, link, idx[GS_SPAN_LEAF], cnt[GS_SPAN_LEAF]; } gs_spleaf;
typedef struct { int64_t n, link, key[GS_SPAN_FAN], max[GS_SPAN_FAN], child[GS_SPAN_FAN]; } gs_spinner;
typedef struct { int64_t root, height, chain; } gs_sphead;

/* A freelist, and a path down it: the node and entry taken at each level,
   the leaf's last. */
typedef struct {
    uint8_t *base;
    int64_t *n;
    uint8_t **top;
    gs_stack *stk;
    int64_t h, node[GS_SPAN_DEPTH], pos[GS_SPAN_DEPTH];
} gs_sppath;

#define GS_SPHEAD(p) ((gs_sphead *)(p)->base)
#define GS_SPLEAF(p, i) ((gs_spleaf *)((p)->base + (i) * GS_SPAN_NODE))
#define GS_SPINNER(p, i) ((gs_spinner *)((p)->base + (i) * GS_SPAN_NODE))

static int64_t gs_sp_newnode(gs_sppath *p) {
    int64_t i = GS_SPHEAD(p)->chain;
    if (i) {
        GS_SPHEAD(p)->chain = GS_SPLEAF(p, i)->link;
        return i;
    }
    GS_RESERVE(p->stk, *p->top, GS_SPAN_NODE);
    *p->top += GS_SPAN_NODE;
    return (*p->n)++;
}

static void gs_sp_dropnode(gs_sppath *p, int64_t i) {
    GS_SPLEAF(p, i)->link = GS_SPHEAD(p)->chain;
    GS_SPHEAD(p)->chain = i;
}

/* Moves a node's entries from position s on up one, making room at s, or
   those after s down onto it. A loop over the arrays together rather than
   a memmove of each: a node holds a few entries, and the call costs more
   than moving them. */
static void gs_sp_open(gs_spleaf *lf, int64_t s) {
    int64_t j;
    for (j = lf->n; j > s; j--) {
        lf->idx[j] = lf->idx[j - 1];
        lf->cnt[j] = lf->cnt[j - 1];
    }
    lf->n++;
}

static void gs_sp_close(gs_spleaf *lf, int64_t s) {
    int64_t j;
    lf->n--;
    for (j = s; j < lf->n; j++) {
        lf->idx[j] = lf->idx[j + 1];
        lf->cnt[j] = lf->cnt[j + 1];
    }
}

static void gs_sp_openin(gs_spinner *in, int64_t s) {
    int64_t j;
    for (j = in->n; j > s; j--) {
        in->key[j] = in->key[j - 1];
        in->max[j] = in->max[j - 1];
        in->child[j] = in->child[j - 1];
    }
    in->n++;
}

static void gs_sp_closein(gs_spinner *in, int64_t s) {
    int64_t j;
    in->n--;
    for (j = s; j < in->n; j++) {
        in->key[j] = in->key[j + 1];
        in->max[j] = in->max[j + 1];
        in->child[j] = in->child[j + 1];
    }
}

/* The largest of the w counts at v, or `stop` as soon as one reaches it. */
static int64_t gs_sp_most(const int64_t *v, int64_t w, int64_t stop) {
    int64_t m = 0, k;
    for (k = 0; k < w && m < stop; k++)
        if (v[k] > m) m = v[k];
    return m;
}

/* The largest count under node i, a leaf or an inner node, or `stop` as
   soon as one reaches it. */
static int64_t gs_sp_max(gs_sppath *p, int64_t i, int leaf, int64_t stop) {
    return leaf ? gs_sp_most(GS_SPLEAF(p, i)->cnt, GS_SPLEAF(p, i)->n, stop)
                : gs_sp_most(GS_SPINNER(p, i)->max, GS_SPINNER(p, i)->n, stop);
}

static int64_t gs_sp_key(gs_sppath *p, int64_t i, int leaf) {
    return leaf ? GS_SPLEAF(p, i)->idx[0] : GS_SPINNER(p, i)->key[0];
}

/* Brings the entries above level l of the path (the leaf being level h) up
   to date with the node below each, after one count in the node at level l
   went from `was` to `now` (0 for an entry added or removed), stopping at
   the first entry that is unchanged. A node's largest count is rescanned
   only where the count that held it shrank, and only until another as
   large turns up; a `was` of INT64_MAX rescans the node at level l whole,
   whatever changed in it. */
static void gs_sp_fix(gs_sppath *p, int64_t l, int64_t was, int64_t now) {
    for (; l > 0; l--) {
        gs_spinner *in = GS_SPINNER(p, p->node[l - 1]);
        int64_t k = p->pos[l - 1], c = p->node[l], m = in->max[k];
        int leaf = l == p->h;
        int64_t key = gs_sp_key(p, c, leaf);
        int64_t nm = now >= m ? now : was < m ? m : gs_sp_max(p, c, leaf, was);
        if (in->key[k] == key && nm == m) return;
        in->key[k] = key;
        in->max[k] = nm;
        was = m;
        now = nm;
    }
}

/* Descends to the leaf holding the last span that starts at or before idx,
   and returns its position there, or -1 where no span does. */
static int64_t gs_sp_find(gs_sppath *p, int64_t idx) {
    int64_t l, i = GS_SPHEAD(p)->root, k;
    gs_spleaf *lf;
    p->h = GS_SPHEAD(p)->height;
    for (l = 0; l < p->h; l++) {
        gs_spinner *in = GS_SPINNER(p, i);
        for (k = 1; k < in->n && in->key[k] <= idx; k++) {}
        p->node[l] = i;
        p->pos[l] = k - 1;
        i = in->child[k - 1];
    }
    p->node[p->h] = i;
    lf = GS_SPLEAF(p, i);
    for (k = 0; k < lf->n && lf->idx[k] <= idx; k++) {}
    p->pos[p->h] = k - 1;
    return k - 1;
}

/* A node full at the root splits under a new root of the two halves. */
static void gs_sp_newroot(gs_sppath *p, int64_t a, int64_t b, int leaf) {
    int64_t r = gs_sp_newnode(p);
    gs_spinner *rn = GS_SPINNER(p, r);
    rn->n = 2;
    rn->key[0] = gs_sp_key(p, a, leaf);
    rn->max[0] = gs_sp_max(p, a, leaf, INT64_MAX);
    rn->child[0] = a;
    rn->key[1] = gs_sp_key(p, b, leaf);
    rn->max[1] = gs_sp_max(p, b, leaf, INT64_MAX);
    rn->child[1] = b;
    GS_SPHEAD(p)->root = r;
    GS_SPHEAD(p)->height++;
}

/* Puts the entry for node `child` at position k of the inner node at level
   l of the path, splitting full nodes on the way up. */
static void gs_sp_addchild(gs_sppath *p, int64_t l, int64_t k, int64_t child, int leaf) {
    for (;;) {
        gs_spinner *in = GS_SPINNER(p, p->node[l]), *o = in;
        int64_t key = gs_sp_key(p, child, leaf), max = gs_sp_max(p, child, leaf, INT64_MAX);
        int64_t s = k, nn = 0;
        if (in->n == GS_SPAN_FAN) {
            int64_t half = GS_SPAN_FAN / 2;
            gs_spinner *r;
            nn = gs_sp_newnode(p);
            r = GS_SPINNER(p, nn);
            r->n = in->n - half;
            memcpy(r->key, in->key + half, (size_t)r->n * 8);
            memcpy(r->max, in->max + half, (size_t)r->n * 8);
            memcpy(r->child, in->child + half, (size_t)r->n * 8);
            in->n = half;
            if (k > half) {
                o = r;
                s = k - half;
            }
        }
        gs_sp_openin(o, s);
        o->key[s] = key;
        o->max[s] = max;
        o->child[s] = child;
        if (!nn) {
            gs_sp_fix(p, l, 0, max);
            return;
        }
        if (l == 0) {
            gs_sp_newroot(p, p->node[0], nn, 0);
            return;
        }
        /* The node keeps its place above, and its new right half goes
           after it. */
        gs_sp_fix(p, l, INT64_MAX, 0);
        child = nn;
        leaf = 0;
        k = p->pos[l - 1] + 1;
        l--;
    }
}

/* Puts span (idx, cnt) at position k of the path's leaf. */
static void gs_sp_insert(gs_sppath *p, int64_t k, int64_t idx, int64_t cnt) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]), *o = lf;
    int64_t s = k, nn = 0;
    if (lf->n == GS_SPAN_LEAF) {
        int64_t half = GS_SPAN_LEAF / 2;
        gs_spleaf *r;
        nn = gs_sp_newnode(p);
        r = GS_SPLEAF(p, nn);
        r->n = lf->n - half;
        memcpy(r->idx, lf->idx + half, (size_t)r->n * 8);
        memcpy(r->cnt, lf->cnt + half, (size_t)r->n * 8);
        lf->n = half;
        if (k > half) {
            o = r;
            s = k - half;
        }
    }
    gs_sp_open(o, s);
    o->idx[s] = idx;
    o->cnt[s] = cnt;
    if (!nn) {
        gs_sp_fix(p, p->h, 0, cnt);
    } else if (p->h == 0) {
        gs_sp_newroot(p, p->node[0], nn, 1);
    } else {
        gs_sp_fix(p, p->h, INT64_MAX, 0);
        gs_sp_addchild(p, p->h - 1, p->pos[p->h - 1] + 1, nn, 1);
    }
}

/* Removes the span at position k of the path's leaf. An emptied node
   leaves its parent, and a root left with one child hands the root down. */
static void gs_sp_delete(gs_sppath *p, int64_t k) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]);
    int64_t c = lf->cnt[k], l;
    gs_sp_close(lf, k);
    if (lf->n > 0 || p->h == 0) {
        gs_sp_fix(p, p->h, c, 0);
        return;
    }
    gs_sp_dropnode(p, p->node[p->h]);
    for (l = p->h - 1;; l--) {
        gs_spinner *in = GS_SPINNER(p, p->node[l]);
        int64_t e = p->pos[l], m = in->max[e];
        gs_sp_closein(in, e);
        if (in->n > 0) {
            gs_sp_fix(p, l, m, 0);
            break;
        }
        /* Never the root: a root of one child is handed down below, so
           every root has two or more. */
        gs_sp_dropnode(p, p->node[l]);
    }
    while (GS_SPHEAD(p)->height > 0 && GS_SPINNER(p, GS_SPHEAD(p)->root)->n == 1) {
        int64_t r = GS_SPHEAD(p)->root;
        GS_SPHEAD(p)->root = GS_SPINNER(p, r)->child[0];
        GS_SPHEAD(p)->height--;
        gs_sp_dropnode(p, r);
    }
}

/* Takes cnt elements off the front of the span at position k of the path's
   leaf, or the whole span where it holds no more. */
static void gs_sp_take(gs_sppath *p, int64_t k, int64_t cnt) {
    gs_spleaf *lf = GS_SPLEAF(p, p->node[p->h]);
    int64_t c = lf->cnt[k];
    if (c <= cnt) {
        gs_sp_delete(p, k);
        return;
    }
    lf->idx[k] += cnt;
    lf->cnt[k] = c - cnt;
    gs_sp_fix(p, p->h, c, c - cnt);
}

/* The front of the first span holding cnt, in index order, else the end of
   the array, where a free span that reaches the end starts the run. The
   caller grows the array to the returned index plus cnt. First fit rather
   than best: in index order it packs runs toward the start and leaves the
   end free. */
GS_API int64_t gs_spans_alloc(uint8_t *base, int64_t *n, uint8_t **top, gs_stack *stk,
                              int64_t len, int64_t cnt) {
    gs_sppath p;
    int64_t l, i, k = 0, j, m, c, now, idx, before[GS_SPAN_DEPTH];
    gs_spleaf *lf = NULL;
    if (cnt == 0 || *n == 0) return len;
    p.base = base;
    p.n = n;
    p.top = top;
    p.stk = stk;
    p.h = GS_SPHEAD(&p)->height;
    i = GS_SPHEAD(&p)->root;
    /* Down the first entry at each level whose largest count holds cnt,
       noting the largest count of the ones before it, all smaller than
       cnt, for bringing the entries up to date once the span is taken
       from. Where the root holds none, down to the last span. */
    for (l = 0; l < p.h; l++) {
        gs_spinner *in = GS_SPINNER(&p, i);
        for (k = 0, m = 0; k < in->n && in->max[k] < cnt; k++)
            if (in->max[k] > m) m = in->max[k];
        if (k == in->n) break;
        p.node[l] = i;
        p.pos[l] = k;
        before[l] = m;
        i = in->child[k];
    }
    if (l == p.h) {
        lf = GS_SPLEAF(&p, i);
        for (k = 0, m = 0; k < lf->n && lf->cnt[k] < cnt; k++)
            if (lf->cnt[k] > m) m = lf->cnt[k];
        before[l] = m;
    }
    if (l < p.h || k == lf->n) {
        for (l = 0, i = GS_SPHEAD(&p)->root; l < p.h; l++) {
            gs_spinner *in = GS_SPINNER(&p, i);
            p.node[l] = i;
            p.pos[l] = in->n - 1;
            i = in->child[in->n - 1];
        }
        p.node[p.h] = i;
        lf = GS_SPLEAF(&p, i);
        k = lf->n - 1;
        if (k < 0 || lf->idx[k] + lf->cnt[k] != len) return len;
        idx = lf->idx[k];
        gs_sp_take(&p, k, cnt);
        return idx;
    }
    p.node[p.h] = i;
    p.pos[p.h] = k;
    idx = lf->idx[k];
    c = lf->cnt[k];
    if (c > cnt) {
        lf->idx[k] = idx + cnt;
        lf->cnt[k] = now = c - cnt;
        j = k + 1;
    } else if (lf->n > 1 || p.h == 0) {
        gs_sp_close(lf, k);
        now = 0;
        j = k;
    } else {
        gs_sp_delete(&p, k);
        return idx;
    }
    /* As gs_sp_fix, with what the descent noted: the count on the path at
       level l went from c to `now`, and the node's other entries are the
       ones before, smaller than cnt, and those from j on, which need
       scanning only where c was the node's largest. */
    for (l = p.h; l > 0; l--) {
        gs_spinner *in = GS_SPINNER(&p, p.node[l - 1]);
        int64_t e = p.pos[l - 1], mx = in->max[e], nm = mx;
        int64_t key = gs_sp_key(&p, p.node[l], l == p.h);
        if (c == mx) {
            const int64_t *v = l == p.h ? lf->cnt : GS_SPINNER(&p, p.node[l])->max;
            int64_t w = l == p.h ? lf->n : GS_SPINNER(&p, p.node[l])->n;
            nm = before[l] > now ? before[l] : now;
            for (; j < w && nm < c; j++)
                if (v[j] > nm) nm = v[j];
        }
        if (in->key[e] == key && nm == mx) break;
        in->key[e] = key;
        in->max[e] = nm;
        c = mx;
        now = nm;
        j = e + 1;
    }
    return idx;
}

/* The spans around a run [idx, end): the path to the leaf holding the last
   span that starts at or before idx (its position k there, or -1), and the
   span after that one where it follows in the same leaf, or where it starts
   the next leaf and at end (nl and nk, reached by the path np). A next
   leaf's first index is the key of the entry that leads to it, so a path
   to it is only made where its first span touches the run. */
typedef struct {
    gs_spleaf *lf, *nl;
    int64_t k, nk;
    gs_sppath *np;
} gs_spnear;

static void gs_sp_near(gs_sppath *p, gs_sppath *q, int64_t idx, int64_t end, gs_spnear *s) {
    int64_t l;
    s->k = gs_sp_find(p, idx);
    s->lf = GS_SPLEAF(p, p->node[p->h]);
    s->nl = NULL;
    s->nk = -1;
    s->np = p;
    if (s->k + 1 < s->lf->n) {
        s->nl = s->lf;
        s->nk = s->k + 1;
        return;
    }
    for (l = p->h - 1; l >= 0 && p->pos[l] + 1 >= GS_SPINNER(p, p->node[l])->n; l--) {}
    if (l < 0 || GS_SPINNER(p, p->node[l])->key[p->pos[l] + 1] != end) return;
    q->base = p->base;
    q->n = p->n;
    q->top = p->top;
    q->stk = p->stk;
    q->h = p->h;
    memcpy(q->node, p->node, (size_t)(l + 1) * 8);
    memcpy(q->pos, p->pos, (size_t)(l + 1) * 8);
    for (q->pos[l]++; l < q->h; l++) {
        q->node[l + 1] = GS_SPINNER(q, q->node[l])->child[q->pos[l]];
        q->pos[l + 1] = 0;
    }
    s->np = q;
    s->nl = GS_SPLEAF(q, q->node[q->h]);
    s->nk = 0;
}

/* [idx, idx + cnt) back on the freelist beside the spans gs_sp_near found
   around it, merged with the ones it touches. */
static void gs_sp_release(gs_sppath *p, gs_spnear *s, int64_t idx, int64_t cnt) {
    gs_spleaf *lf = s->lf, *nl = s->nl;
    int64_t k = s->k, nk = s->nk;
    int prev = k >= 0 && lf->idx[k] + lf->cnt[k] == idx;
    int next = nl && idx + cnt == nl->idx[nk];
    if (prev) {
        int64_t c = lf->cnt[k], m = c + cnt + (next ? nl->cnt[nk] : 0);
        lf->cnt[k] = m;
        /* The merged count is larger than both it replaces, so one fix
           covers the span after leaving the leaf as well. */
        if (next && nl == lf) gs_sp_close(lf, nk);
        gs_sp_fix(p, p->h, c, m);
        if (next && nl != lf) gs_sp_delete(s->np, nk);
    } else if (next) {
        int64_t c = nl->cnt[nk];
        nl->idx[nk] = idx;
        nl->cnt[nk] = c + cnt;
        gs_sp_fix(s->np, s->np->h, c, c + cnt);
    } else {
        gs_sp_insert(p, k + 1, idx, cnt);
    }
}

/* Merged with the spans it touches. */
GS_API void gs_spans_free(uint8_t *base, int64_t *n, uint8_t **top, gs_stack *stk,
                          int64_t idx, int64_t cnt) {
    gs_sppath p, q;
    gs_spnear s;
    if (cnt <= 0) return;
    p.base = base;
    p.n = n;
    p.top = top;
    p.stk = stk;
    if (*n == 0) {
        GS_RESERVE(stk, base, GS_SPAN_NODE);
        gs_sphead *hd = (gs_sphead *)base;
        *n = 1;
        *top = base + GS_SPAN_NODE;
        hd->chain = 0;
        hd->height = 0;
        hd->root = gs_sp_newnode(&p);
        GS_SPLEAF(&p, hd->root)->n = 0;
    }
    gs_sp_near(&p, &q, idx, idx + cnt, &s);
    gs_sp_release(&p, &s, idx, cnt);
}

/* In place where a free span starts where the slice ends and holds the
   difference or reaches the end of the array; otherwise the slice's
   elements go back on the freelist and the run goes where alloc_slice
   places one of cnt elements. The span after the slice is the one after
   the last span before it, so one descent finds both what growth takes
   from and what the elements merge with. */
GS_API int64_t gs_spans_regrow(uint8_t *base, int64_t *n, uint8_t **top, gs_stack *stk,
                               int64_t len, int64_t idx, int64_t ol, int64_t cnt) {
    gs_sppath p, q;
    gs_spnear s;
    int64_t end = idx + ol;
    if (*n == 0) {
        gs_spans_free(base, n, top, stk, idx, ol);
        return gs_spans_alloc(base, n, top, stk, len, cnt);
    }
    p.base = base;
    p.n = n;
    p.top = top;
    p.stk = stk;
    gs_sp_near(&p, &q, idx, end, &s);
    if (s.nl && s.nl->idx[s.nk] == end &&
        (s.nl->cnt[s.nk] >= cnt - ol || end + s.nl->cnt[s.nk] == len)) {
        gs_sp_take(s.np, s.nk, cnt - ol);
        return idx;
    }
    gs_sp_release(&p, &s, idx, ol);
    return gs_spans_alloc(base, n, top, stk, len, cnt);
}

/* ---------------------------------------------------------------------------
   Byte search: std's find_any and find_pair (docs/stdlib.md). A set arrives
   as std's ByteSet, made by its byte_set, which gs_byteset lays out as the
   Goose struct is (spec C.2: packed, in declaration order). `members` is
   the set. `kind` says how a block of bytes is tested for it: by comparing
   with 1 to 3 of `bytes` (kinds 1-3), or as the range bytes[0] .. bytes[0] +
   bytes[1] (kind 4), both complemented where `invert` is set; kind 0 is the
   empty set, or with `invert` every byte. Every set also has nibble tables,
   bit k of lo[j] standing for the byte k * 16 + j and bit k of hi[j] for the
   byte 128 + k * 16 + j, which are all that kind 5 has.

   Every x86-64 CPU has SSE2, so the comparisons test blocks of 16 bytes
   without any dispatch. The tables take SSSE3's pshufb, which the CPU is
   asked for as the runtime starts, and a search where either set is of kind
   5 tests both by their tables. Where the CPU has AVX2 and the operating
   system saves its registers, which the runtime also asks as it starts, a
   search over 32 positions or more tests blocks of 32 bytes instead, by
   the same comparisons and tables (vpshufb looks up each 16-byte half in a
   copy of the table), from the loops the 16-byte search is written with.
   clang and gcc build those loops for AVX2 by a target attribute on their
   functions alone, and MSVC builds AVX2 intrinsics in any function, so the
   rest of the program is built for the target as before.
   Every AArch64 CPU has NEON, whose TBL does the same lookups, so there
   both tests run without dispatch. NEON has no movemask: a block's result
   is narrowed to 4 bits a byte (shrn), which gives one 64-bit word with a
   nibble for each byte, in order. Without
   SSSE3 a search by the tables, and on other targets (and big-endian
   AArch64), under TinyCC (which has no intrinsics), or
   over fewer than 16 positions, every search, tests one byte at a time, a
   single byte by memchr. No load reaches past the range: its last part is
   tested as the range's last whole block, with the positions before it,
   already tested, shifted out of the result.

   The set is a ByteSet the program wrote, read here as a gs_byteset: may_alias
   keeps gcc's type-based alias analysis from taking those for two objects,
   which at -O2 had it drop the program's stores to a set it then searched. */

#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
#define GS_MAY_ALIAS __attribute__((may_alias))
#else
#define GS_MAY_ALIAS
#endif
#pragma pack(push, 1)
typedef struct {
    uint8_t members[256];
    uint8_t kind, invert, bytes[3], lo[16], hi[16];
} GS_MAY_ALIAS gs_byteset;
#pragma pack(pop)

static int64_t gs_scan_any_bytes(const uint8_t *p, int64_t n, const gs_byteset *s) {
    if (s->kind == 1 && !s->invert) {
        const uint8_t *q = (const uint8_t *)memchr(p, s->bytes[0], (size_t)n);
        return q ? (int64_t)(q - p) : -1;
    }
    for (int64_t i = 0; i < n; i++)
        if (s->members[p[i]]) return i;
    return -1;
}

/* The first of the np positions i with p[i] in a and p[i + d] in b. */
static int64_t gs_scan_pair_bytes(const uint8_t *p, int64_t np, const gs_byteset *a, int64_t d,
                                  const gs_byteset *b) {
    for (int64_t i = 0; i < np; i++)
        if (a->members[p[i]] & b->members[p[i + d]]) return i;
    return -1;
}

static volatile int gs_hw_inited;
static int gs_cpu_nt;
static void gs_crc32c_tbl_init(void);
static void gs_hw_ensure_init(void);

#if !defined(__TINYC__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#define GS_SCAN_SSE2 1
#include <immintrin.h>
#ifdef _WIN32
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#define GS_SCAN_AVX2 1
#if defined(__GNUC__) || defined(__clang__)
/* clang and gcc compile pshufb/vpshufb only into a function that asks for them. */
#define GS_SSSE3 __attribute__((target("ssse3")))
#define GS_SSSE3_INLINE GS_SSSE3 GS_INLINE
#define GS_AVX2  __attribute__((target("avx2")))
#define GS_AVX2_INLINE GS_AVX2 GS_INLINE
#define GS_AVX2_END() ((void)0)
#define GS_SSE42 __attribute__((target("sse4.2")))
#define GS_CRC_PCLMUL __attribute__((target("sse4.2,pclmul")))
#define GS_CRC_PCLMUL_INLINE GS_CRC_PCLMUL GS_INLINE
#define GS_AES_TGT __attribute__((target("aes")))
#define GS_AES_INLINE GS_AES_TGT GS_INLINE
#define GS_AES_CRC_TGT __attribute__((target("aes,sse4.2")))
#define GS_AES_GCM_TGT __attribute__((target("aes,pclmul,ssse3")))
#define GS_AES_GCM_INLINE GS_AES_GCM_TGT GS_INLINE
#define GS_SHA_TGT __attribute__((target("sha,ssse3")))
#define gs_ctz32(x) __builtin_ctz(x)
#elif defined(_MSC_VER)
/* Prevent MSVC /O2 from inlining outer dispatch targets and hoisting SSSE3/AVX2
   above CPUID guards; inner helpers stay plain GS_INLINE to avoid C4714 conflicts. */
#define GS_SSSE3 __declspec(noinline)
#define GS_SSSE3_INLINE GS_INLINE
#define GS_AVX2  __declspec(noinline)
#define GS_AVX2_INLINE GS_INLINE
#ifdef GS_SCAN_AVX2
#define GS_AVX2_END() _mm256_zeroupper()
#else
#define GS_AVX2_END() ((void)0)
#endif
#define GS_SSE42 __declspec(noinline)
#define GS_CRC_PCLMUL __declspec(noinline)
#define GS_CRC_PCLMUL_INLINE GS_INLINE
#define GS_AES_TGT __declspec(noinline)
#define GS_AES_INLINE GS_INLINE
#define GS_AES_CRC_TGT __declspec(noinline)
#define GS_AES_GCM_TGT __declspec(noinline)
#define GS_AES_GCM_INLINE GS_INLINE
#define GS_SHA_TGT __declspec(noinline)
static int gs_ctz32(unsigned x) {
    unsigned long i;
    _BitScanForward(&i, x);
    return (int)i;
}
#else
#define GS_SSSE3
#define GS_SSSE3_INLINE GS_INLINE
#define GS_AVX2
#define GS_AVX2_INLINE GS_INLINE
#define GS_AVX2_END() ((void)0)
#define GS_SSE42
#define GS_CRC_PCLMUL
#define GS_CRC_PCLMUL_INLINE GS_INLINE
#define GS_AES_TGT
#define GS_AES_INLINE GS_INLINE
#define GS_AES_CRC_TGT
#define GS_AES_GCM_TGT
#define GS_AES_GCM_INLINE GS_INLINE
#define GS_SHA_TGT
static int gs_ctz32(unsigned x) {
    unsigned long i;
    _BitScanForward(&i, x);
    return (int)i;
}
#endif

static int gs_cpu_ssse3;
static int gs_cpu_avx2;
static int gs_cpu_sse42;
static int gs_cpu_pclmul;
static int gs_cpu_aes;
static int gs_cpu_sha;

static void gs_scan_init(void) {
    uint64_t caps = gs_hw_caps();
    gs_cpu_ssse3     = (caps & GS_CAP_SSSE3)     != 0;
    gs_cpu_sse42     = (caps & GS_CAP_SSE42)     != 0;
    gs_cpu_pclmul    = (caps & GS_CAP_PCLMUL)    != 0;
    gs_cpu_aes       = (caps & GS_CAP_AES)       != 0;
    gs_cpu_sha       = gs_cpu_ssse3 && ((caps & GS_CAP_SHA) != 0);
#ifdef GS_SCAN_AVX2
    gs_cpu_avx2      = gs_cpu_ssse3 && ((caps & GS_CAP_AVX2) != 0);
#else
    gs_cpu_avx2      = 0;
#endif
}

/* A set's block test, held in registers: the bytes or range it compares
   with and all ones where the result is complemented, or its tables. */
typedef struct { __m128i a, b, c, flip; } gs_bsm;

static GS_INLINE void gs_bsm_init(gs_bsm *m, const gs_byteset *s, int tables) {
    if (tables) {
        m->a = _mm_loadu_si128((const __m128i *)s->lo);
        m->b = _mm_loadu_si128((const __m128i *)s->hi);
        m->c = _mm_setr_epi8(1, 2, 4, 8, 16, 32, 64, -128, 1, 2, 4, 8, 16, 32, 64, -128);
        m->flip = _mm_setzero_si128();
    } else {
        m->a = _mm_set1_epi8((char)s->bytes[0]);
        m->b = _mm_set1_epi8((char)s->bytes[1]);
        m->c = _mm_set1_epi8((char)s->bytes[2]);
        m->flip = s->invert ? _mm_set1_epi8(-1) : _mm_setzero_si128();
    }
}

/* The members among the 16 bytes of x, as 0xff bytes, for a set of kind k
   from 1 to 4, a constant wherever this is inlined. A range holds x where
   x - lo, wrapping, is at most its width. */
static GS_INLINE __m128i gs_bsm_test(const gs_bsm *m, int k, __m128i x) {
    __m128i r, t;
    if (k == 1) {
        r = _mm_cmpeq_epi8(x, m->a);
    } else if (k == 2) {
        r = _mm_or_si128(_mm_cmpeq_epi8(x, m->a), _mm_cmpeq_epi8(x, m->b));
    } else if (k == 3) {
        r = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(x, m->a), _mm_cmpeq_epi8(x, m->b)),
                         _mm_cmpeq_epi8(x, m->c));
    } else {
        t = _mm_sub_epi8(x, m->a);
        r = _mm_cmpeq_epi8(_mm_min_epu8(t, m->b), t);
    }
    return _mm_xor_si128(r, m->flip);
}

/* The same by the tables: pshufb looks up lo[x & 15] where x < 128 and
   hi[x & 15] where not (it gives 0 for an index with its top bit set), and
   the bit for x's bits 4 to 6, which the entry has or not. */
static GS_SSSE3_INLINE __m128i gs_bsm_tables(const gs_bsm *m, __m128i x) {
    __m128i lo = _mm_shuffle_epi8(m->a, x);
    __m128i hi = _mm_shuffle_epi8(m->b, _mm_xor_si128(x, _mm_set1_epi8(-128)));
    __m128i bit = _mm_shuffle_epi8(m->c, _mm_and_si128(_mm_srli_epi16(x, 4), _mm_set1_epi8(7)));
    return _mm_cmpeq_epi8(_mm_and_si128(_mm_or_si128(lo, hi), bit), bit);
}

#define GS_LOAD(q) _mm_loadu_si128((const __m128i *)(q))
#define GS_AND(x, y) _mm_and_si128(x, y)

/* A block's members as a mask, bit i for byte i; GS_BMASK_DROP removes the
   first k positions and GS_BMASK_FIRST is the first that is left. */
typedef unsigned gs_bmask;
#define GS_BMASK(v) ((unsigned)_mm_movemask_epi8(v))
#define GS_BMASK16(v) ((uint32_t)_mm_movemask_epi8(v))
#define GS_BMASK_DROP(m, k) ((m) >> (k))
#define GS_BMASK_FIRST(m) gs_ctz32(m)

#ifdef GS_SCAN_AVX2
/* The same tests on 32 bytes: a set's registers hold its 16-byte ones
   twice, which for the tables is a copy for each half's lookups. */
typedef struct { __m256i a, b, c, flip; } gs_bsm32;

static GS_AVX2_INLINE void gs_bsm32_init(gs_bsm32 *m, const gs_byteset *s, int tables) {
    gs_bsm h;
    gs_bsm_init(&h, s, tables);
    m->a = _mm256_broadcastsi128_si256(h.a);
    m->b = _mm256_broadcastsi128_si256(h.b);
    m->c = _mm256_broadcastsi128_si256(h.c);
    m->flip = _mm256_broadcastsi128_si256(h.flip);
}

static GS_AVX2_INLINE __m256i gs_bsm32_test(const gs_bsm32 *m, int k, __m256i x) {
    __m256i r, t;
    if (k == 1) {
        r = _mm256_cmpeq_epi8(x, m->a);
    } else if (k == 2) {
        r = _mm256_or_si256(_mm256_cmpeq_epi8(x, m->a), _mm256_cmpeq_epi8(x, m->b));
    } else if (k == 3) {
        r = _mm256_or_si256(_mm256_or_si256(_mm256_cmpeq_epi8(x, m->a), _mm256_cmpeq_epi8(x, m->b)),
                            _mm256_cmpeq_epi8(x, m->c));
    } else {
        t = _mm256_sub_epi8(x, m->a);
        r = _mm256_cmpeq_epi8(_mm256_min_epu8(t, m->b), t);
    }
    return _mm256_xor_si256(r, m->flip);
}

static GS_AVX2_INLINE __m256i gs_bsm32_tables(const gs_bsm32 *m, __m256i x) {
    __m256i lo = _mm256_shuffle_epi8(m->a, x);
    __m256i hi = _mm256_shuffle_epi8(m->b, _mm256_xor_si256(x, _mm256_set1_epi8(-128)));
    __m256i bit =
        _mm256_shuffle_epi8(m->c, _mm256_and_si256(_mm256_srli_epi16(x, 4), _mm256_set1_epi8(7)));
    return _mm256_cmpeq_epi8(_mm256_and_si256(_mm256_or_si256(lo, hi), bit), bit);
}

#define GS_LOAD32(q) _mm256_loadu_si256((const __m256i *)(q))
#define GS_AND32(x, y) _mm256_and_si256(x, y)
#define GS_BMASK32(v) ((unsigned)_mm256_movemask_epi8(v))
#endif

#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN) && \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
#define GS_SCAN_NEON 1
#include <arm_neon.h>
#define GS_SSSE3

static void gs_scan_init(void) {}

typedef struct { uint8x16_t a, b, c, flip; } gs_bsm;

static const uint8_t gs_bsm_bits[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};

static GS_INLINE void gs_bsm_init(gs_bsm *m, const gs_byteset *s, int tables) {
    if (tables) {
        m->a = vld1q_u8(s->lo);
        m->b = vld1q_u8(s->hi);
        m->c = vld1q_u8(gs_bsm_bits);
        m->flip = vdupq_n_u8(0);
    } else {
        m->a = vdupq_n_u8(s->bytes[0]);
        m->b = vdupq_n_u8(s->bytes[1]);
        m->c = vdupq_n_u8(s->bytes[2]);
        m->flip = vdupq_n_u8(s->invert ? 0xff : 0);
    }
}

/* As the SSE2 gs_bsm_test: the members among the 16 bytes of x, as 0xff
   bytes, for a set of kind k from 1 to 4. */
static GS_INLINE uint8x16_t gs_bsm_test(const gs_bsm *m, int k, uint8x16_t x) {
    uint8x16_t r;
    if (k == 1) {
        r = vceqq_u8(x, m->a);
    } else if (k == 2) {
        r = vorrq_u8(vceqq_u8(x, m->a), vceqq_u8(x, m->b));
    } else if (k == 3) {
        r = vorrq_u8(vorrq_u8(vceqq_u8(x, m->a), vceqq_u8(x, m->b)), vceqq_u8(x, m->c));
    } else {
        r = vcleq_u8(vsubq_u8(x, m->a), m->b);
    }
    return veorq_u8(r, m->flip);
}

/* The same by the tables. TBL gives 0 for an index of 16 or more, so
   masking x with 0x8f looks up lo[x & 15] where x < 128 and gives 0 where
   not, and the same of x ^ 0x80 looks up hi[x & 15] where x >= 128. */
static GS_INLINE uint8x16_t gs_bsm_tables(const gs_bsm *m, uint8x16_t x) {
    uint8x16_t low4 = vdupq_n_u8(0x8f);
    uint8x16_t lo = vqtbl1q_u8(m->a, vandq_u8(x, low4));
    uint8x16_t hi = vqtbl1q_u8(m->b, vandq_u8(veorq_u8(x, vdupq_n_u8(0x80)), low4));
    uint8x16_t bit = vqtbl1q_u8(m->c, vshrq_n_u8(x, 4));
    return vceqq_u8(vandq_u8(vorrq_u8(lo, hi), bit), bit);
}

#define GS_LOAD(q) vld1q_u8(q)
#define GS_AND(x, y) vandq_u8(x, y)

/* A block's members as a mask, the nibble i (4 bits) for byte i: shifting
   each 16-bit lane right by 4 and keeping its low byte (shrn) takes the high
   nibble of the lane's first byte and the low nibble of its second. */
typedef uint64_t gs_bmask;
static GS_INLINE uint64_t gs_bmask_neon(uint8x16_t v) {
    return vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(v), 4)), 0);
}
#define GS_BMASK(v) gs_bmask_neon(v)
static GS_INLINE uint32_t gs_bmask16_neon(uint8x16_t v) {
    uint8x16_t m = vandq_u8(v, vld1q_u8(gs_bsm_bits));
    return (uint32_t)vaddv_u8(vget_low_u8(m)) | ((uint32_t)vaddv_u8(vget_high_u8(m)) << 8);
}
#define GS_BMASK16(v) gs_bmask16_neon(v)
#define GS_BMASK_DROP(m, k) ((m) >> (4 * (k)))
#ifdef _MSC_VER
static GS_INLINE int gs_neon_ctz64(uint64_t m) { unsigned long i; _BitScanForward64(&i, m); return (int)i; }
#define GS_BMASK_FIRST(m) (gs_neon_ctz64(m) >> 2)
#else
#define GS_BMASK_FIRST(m) (__builtin_ctzll(m) >> 2)
#endif

#elif !defined(__TINYC__) && defined(__wasm_simd128__)
#define GS_SCAN_WASM128 1
#include <wasm_simd128.h>
#define GS_SSSE3

static void gs_scan_init(void) {}

typedef struct { v128_t a, b, c, flip; } gs_bsm;

static const uint8_t gs_bsm_bits_w[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};

static GS_INLINE void gs_bsm_init(gs_bsm *m, const gs_byteset *s, int tables) {
    if (tables) {
        m->a = wasm_v128_load(s->lo);
        m->b = wasm_v128_load(s->hi);
        m->c = wasm_v128_load(gs_bsm_bits_w);
        m->flip = wasm_i8x16_splat(0);
    } else {
        m->a = wasm_i8x16_splat((int8_t)s->bytes[0]);
        m->b = wasm_i8x16_splat((int8_t)s->bytes[1]);
        m->c = wasm_i8x16_splat((int8_t)s->bytes[2]);
        m->flip = wasm_i8x16_splat(s->invert ? -1 : 0);
    }
}

static GS_INLINE v128_t gs_bsm_test(const gs_bsm *m, int k, v128_t x) {
    v128_t r;
    if (k == 1) {
        r = wasm_i8x16_eq(x, m->a);
    } else if (k == 2) {
        r = wasm_v128_or(wasm_i8x16_eq(x, m->a), wasm_i8x16_eq(x, m->b));
    } else if (k == 3) {
        r = wasm_v128_or(wasm_v128_or(wasm_i8x16_eq(x, m->a), wasm_i8x16_eq(x, m->b)),
                         wasm_i8x16_eq(x, m->c));
    } else {
        r = wasm_u8x16_le(wasm_i8x16_sub(x, m->a), m->b);
    }
    return wasm_v128_xor(r, m->flip);
}

static GS_INLINE v128_t gs_bsm_tables(const gs_bsm *m, v128_t x) {
    v128_t low4 = wasm_i8x16_splat((int8_t)0x8f);
    v128_t hi_idx = wasm_v128_and(wasm_v128_xor(x, wasm_i8x16_splat((int8_t)0x80)), low4);
    v128_t lo_idx = wasm_v128_and(x, low4);
    v128_t b_idx = wasm_u8x16_shr(x, 4);
#ifdef __wasm_relaxed_simd__
    v128_t lo = wasm_i8x16_relaxed_swizzle(m->a, lo_idx);
    v128_t hi = wasm_i8x16_relaxed_swizzle(m->b, hi_idx);
    v128_t bit = wasm_i8x16_relaxed_swizzle(m->c, b_idx);
#else
    v128_t lo = wasm_i8x16_swizzle(m->a, lo_idx);
    v128_t hi = wasm_i8x16_swizzle(m->b, hi_idx);
    v128_t bit = wasm_i8x16_swizzle(m->c, b_idx);
#endif
    return wasm_i8x16_eq(wasm_v128_and(wasm_v128_or(lo, hi), bit), bit);
}

#define GS_LOAD(q) wasm_v128_load(q)
#define GS_AND(x, y) wasm_v128_and(x, y)

typedef unsigned gs_bmask;
#define GS_BMASK(v) ((unsigned)wasm_i8x16_bitmask(v))
#define GS_BMASK16(v) ((uint32_t)wasm_i8x16_bitmask(v))
#define GS_BMASK_DROP(m, k) ((m) >> (k))
#define GS_BMASK_FIRST(m) __builtin_ctz(m)

#else
static void gs_scan_init(void) {}
#endif

#if defined(GS_SCAN_SSE2) || defined(GS_SCAN_NEON) || defined(GS_SCAN_WASM128)
/* The block loop of a search over n >= W positions for the bytes TEST
   finds in a block of W bytes, which LOAD loads and MASK turns into a
   gs_bmask. */
#define GS_ANY_LOOP_W(TEST, W, LOAD, MASK)                                             \
    int64_t i = 0;                                                                     \
    gs_bmask k;                                                                        \
    for (; i + (W) <= n; i += (W)) {                                                   \
        k = MASK(TEST(LOAD(p + i)));                                                   \
        if (k) return i + GS_BMASK_FIRST(k);                                           \
    }                                                                                  \
    if (i == n) return -1;                                                             \
    k = GS_BMASK_DROP(MASK(TEST(LOAD(p + n - (W)))), (W) - (n - i));                   \
    return k ? i + GS_BMASK_FIRST(k) : -1;

/* The same over np >= W positions for two sets, d bytes apart (2xW unrolled for 64B/iter AVX2). */
#define GS_PAIR_LOOP_W(TESTA, TESTB, W, LOAD, MASK, AND)                               \
    int64_t i = 0;                                                                     \
    gs_bmask k;                                                                        \
    for (; i + 2 * (W) <= np; i += 2 * (W)) {                                          \
        gs_bmask k0 = MASK(AND(TESTA(LOAD(p + i)), TESTB(LOAD(p + i + d))));           \
        gs_bmask k1 = MASK(AND(TESTA(LOAD(p + i + (W))), TESTB(LOAD(p + i + (W) + d)))); \
        if (GS_UNLIKELY(k0 | k1)) {                                                    \
            return k0 ? i + GS_BMASK_FIRST(k0) : i + (W) + GS_BMASK_FIRST(k1);         \
        }                                                                              \
    }                                                                                  \
    for (; i + (W) <= np; i += (W)) {                                                  \
        k = MASK(AND(TESTA(LOAD(p + i)), TESTB(LOAD(p + i + d))));                     \
        if (k) return i + GS_BMASK_FIRST(k);                                           \
    }                                                                                  \
    if (i == np) return -1;                                                            \
    k = GS_BMASK_DROP(MASK(AND(TESTA(LOAD(p + np - (W))), TESTB(LOAD(p + np - (W) + d)))), \
                      (W) - (np - i));                                                 \
    return k ? i + GS_BMASK_FIRST(k) : -1;

#define GS_ANY_LOOP(TEST) GS_ANY_LOOP_W(TEST, 16, GS_LOAD, GS_BMASK)
#define GS_PAIR_LOOP(TESTA, TESTB) GS_PAIR_LOOP_W(TESTA, TESTB, 16, GS_LOAD, GS_BMASK, GS_AND)

#define GS_TEST_S(x) gs_bsm_test(&ms, ks, x)
#define GS_TEST_A(x) gs_bsm_test(&ma, ka, x)
#define GS_TEST_B(x) gs_bsm_test(&mb, kb, x)
#define GS_TABLES_S(x) gs_bsm_tables(&ms, x)
#define GS_TABLES_A(x) gs_bsm_tables(&ma, x)
#define GS_TABLES_B(x) gs_bsm_tables(&mb, x)

static GS_INLINE int64_t gs_scan_any_k(const uint8_t *p, int64_t n, const gs_byteset *s, int ks) {
    gs_bsm ms;
    gs_bsm_init(&ms, s, 0);
    GS_ANY_LOOP(GS_TEST_S)
}

static GS_SSSE3 int64_t gs_scan_any_tables(const uint8_t *p, int64_t n, const gs_byteset *s) {
    gs_bsm ms;
    gs_bsm_init(&ms, s, 1);
    GS_ANY_LOOP(GS_TABLES_S)
}

static GS_INLINE int64_t gs_scan_pair_k(const uint8_t *p, int64_t np, const gs_byteset *a,
                                        int64_t d, const gs_byteset *b, int ka, int kb) {
    gs_bsm ma, mb;
    gs_bsm_init(&ma, a, 0);
    gs_bsm_init(&mb, b, 0);
    GS_PAIR_LOOP(GS_TEST_A, GS_TEST_B)
}

static GS_SSSE3 int64_t gs_scan_pair_tables(const uint8_t *p, int64_t np, const gs_byteset *a,
                                            int64_t d, const gs_byteset *b) {
    gs_bsm ma, mb;
    gs_bsm_init(&ma, a, 1);
    gs_bsm_init(&mb, b, 1);
    GS_PAIR_LOOP(GS_TABLES_A, GS_TABLES_B)
}

/* A loop of its own for each kind, and for each pair of kinds, from 1 to 4. */
static int64_t gs_scan_any_blocks(const uint8_t *p, int64_t n, const gs_byteset *s) {
    switch (s->kind) {
        case 1: return gs_scan_any_k(p, n, s, 1);
        case 2: return gs_scan_any_k(p, n, s, 2);
        case 3: return gs_scan_any_k(p, n, s, 3);
        default: return gs_scan_any_k(p, n, s, 4);
    }
}

#define GS_PAIR_CASE(ka, kb) \
    case (ka) * 4 + (kb): return GS_PAIR_K(p, np, a, d, b, ka, kb);
#define GS_PAIR_K gs_scan_pair_k

static int64_t gs_scan_pair_blocks(const uint8_t *p, int64_t np, const gs_byteset *a, int64_t d,
                                   const gs_byteset *b) {
    switch (a->kind * 4 + b->kind) {
        GS_PAIR_CASE(1, 1) GS_PAIR_CASE(1, 2) GS_PAIR_CASE(1, 3) GS_PAIR_CASE(1, 4)
        GS_PAIR_CASE(2, 1) GS_PAIR_CASE(2, 2) GS_PAIR_CASE(2, 3) GS_PAIR_CASE(2, 4)
        GS_PAIR_CASE(3, 1) GS_PAIR_CASE(3, 2) GS_PAIR_CASE(3, 3) GS_PAIR_CASE(3, 4)
        GS_PAIR_CASE(4, 1) GS_PAIR_CASE(4, 2) GS_PAIR_CASE(4, 3)
        default: return gs_scan_pair_k(p, np, a, d, b, 4, 4);
    }
}
#undef GS_PAIR_K

static GS_INLINE uint64_t gs_scan_mask64_k(const uint8_t *p, const gs_byteset *s, int ks) {
    gs_bsm m;
    gs_bsm_init(&m, s, 0);
    uint64_t m0 = GS_BMASK16(gs_bsm_test(&m, ks, GS_LOAD(p)));
    uint64_t m1 = GS_BMASK16(gs_bsm_test(&m, ks, GS_LOAD(p + 16)));
    uint64_t m2 = GS_BMASK16(gs_bsm_test(&m, ks, GS_LOAD(p + 32)));
    uint64_t m3 = GS_BMASK16(gs_bsm_test(&m, ks, GS_LOAD(p + 48)));
    return m0 | (m1 << 16) | (m2 << 32) | (m3 << 48);
}

static GS_SSSE3 uint64_t gs_scan_mask64_tables(const uint8_t *p, const gs_byteset *s) {
    gs_bsm m;
    gs_bsm_init(&m, s, 1);
    uint64_t m0 = GS_BMASK16(gs_bsm_tables(&m, GS_LOAD(p)));
    uint64_t m1 = GS_BMASK16(gs_bsm_tables(&m, GS_LOAD(p + 16)));
    uint64_t m2 = GS_BMASK16(gs_bsm_tables(&m, GS_LOAD(p + 32)));
    uint64_t m3 = GS_BMASK16(gs_bsm_tables(&m, GS_LOAD(p + 48)));
    return m0 | (m1 << 16) | (m2 << 32) | (m3 << 48);
}

static uint64_t gs_scan_mask64_blocks(const uint8_t *p, const gs_byteset *s) {
    switch (s->kind) {
        case 1: return gs_scan_mask64_k(p, s, 1);
        case 2: return gs_scan_mask64_k(p, s, 2);
        case 3: return gs_scan_mask64_k(p, s, 3);
        default: return gs_scan_mask64_k(p, s, 4);
    }
}

#ifdef GS_SCAN_AVX2
static GS_AVX2 uint64_t gs_scan_mask64_tables_avx2(const uint8_t *p, const gs_byteset *s) {
    gs_bsm32 m;
    gs_bsm32_init(&m, s, 1);
    uint64_t m0 = (uint64_t)GS_BMASK32(gs_bsm32_tables(&m, GS_LOAD32(p)));
    uint64_t m1 = (uint64_t)GS_BMASK32(gs_bsm32_tables(&m, GS_LOAD32(p + 32)));
    return m0 | (m1 << 32);
}

static GS_AVX2_INLINE uint64_t gs_scan_mask64_k32(const uint8_t *p, const gs_byteset *s, int ks) {
    gs_bsm32 m;
    gs_bsm32_init(&m, s, 0);
    uint64_t m0 = (uint64_t)GS_BMASK32(gs_bsm32_test(&m, ks, GS_LOAD32(p)));
    uint64_t m1 = (uint64_t)GS_BMASK32(gs_bsm32_test(&m, ks, GS_LOAD32(p + 32)));
    return m0 | (m1 << 32);
}

static GS_AVX2 uint64_t gs_scan_mask64_blocks_avx2(const uint8_t *p, const gs_byteset *s) {
    switch (s->kind) {
        case 1: return gs_scan_mask64_k32(p, s, 1);
        case 2: return gs_scan_mask64_k32(p, s, 2);
        case 3: return gs_scan_mask64_k32(p, s, 3);
        default: return gs_scan_mask64_k32(p, s, 4);
    }
}

/* The 32-byte search, for n or np >= 32 on a CPU with AVX2. */
#define GS_TEST32_S(x) gs_bsm32_test(&ms, ks, x)
#define GS_TEST32_A(x) gs_bsm32_test(&ma, ka, x)
#define GS_TEST32_B(x) gs_bsm32_test(&mb, kb, x)
#define GS_TABLES32_S(x) gs_bsm32_tables(&ms, x)
#define GS_TABLES32_A(x) gs_bsm32_tables(&ma, x)
#define GS_TABLES32_B(x) gs_bsm32_tables(&mb, x)

static GS_AVX2_INLINE int64_t gs_scan_any_k32(const uint8_t *p, int64_t n, const gs_byteset *s,
                                              int ks) {
    gs_bsm32 ms;
    gs_bsm32_init(&ms, s, 0);
    GS_ANY_LOOP_W(GS_TEST32_S, 32, GS_LOAD32, GS_BMASK32)
}

static GS_AVX2 int64_t gs_scan_any_tables32(const uint8_t *p, int64_t n, const gs_byteset *s) {
    gs_bsm32 ms;
    gs_bsm32_init(&ms, s, 1);
    GS_ANY_LOOP_W(GS_TABLES32_S, 32, GS_LOAD32, GS_BMASK32)
}

static GS_AVX2_INLINE int64_t gs_scan_pair_k32(const uint8_t *p, int64_t np, const gs_byteset *a,
                                               int64_t d, const gs_byteset *b, int ka, int kb) {
    gs_bsm32 ma, mb;
    gs_bsm32_init(&ma, a, 0);
    gs_bsm32_init(&mb, b, 0);
    GS_PAIR_LOOP_W(GS_TEST32_A, GS_TEST32_B, 32, GS_LOAD32, GS_BMASK32, GS_AND32)
}

static GS_AVX2 int64_t gs_scan_pair_tables32(const uint8_t *p, int64_t np, const gs_byteset *a,
                                             int64_t d, const gs_byteset *b) {
    gs_bsm32 ma, mb;
    gs_bsm32_init(&ma, a, 1);
    gs_bsm32_init(&mb, b, 1);
    GS_PAIR_LOOP_W(GS_TABLES32_A, GS_TABLES32_B, 32, GS_LOAD32, GS_BMASK32, GS_AND32)
}

static GS_AVX2 int64_t gs_scan_any_blocks32(const uint8_t *p, int64_t n, const gs_byteset *s) {
    switch (s->kind) {
        case 1: return gs_scan_any_k32(p, n, s, 1);
        case 2: return gs_scan_any_k32(p, n, s, 2);
        case 3: return gs_scan_any_k32(p, n, s, 3);
        default: return gs_scan_any_k32(p, n, s, 4);
    }
}

#define GS_PAIR_K gs_scan_pair_k32
static GS_AVX2 int64_t gs_scan_pair_blocks32(const uint8_t *p, int64_t np, const gs_byteset *a,
                                             int64_t d, const gs_byteset *b) {
    switch (a->kind * 4 + b->kind) {
        GS_PAIR_CASE(1, 1) GS_PAIR_CASE(1, 2) GS_PAIR_CASE(1, 3) GS_PAIR_CASE(1, 4)
        GS_PAIR_CASE(2, 1) GS_PAIR_CASE(2, 2) GS_PAIR_CASE(2, 3) GS_PAIR_CASE(2, 4)
        GS_PAIR_CASE(3, 1) GS_PAIR_CASE(3, 2) GS_PAIR_CASE(3, 3) GS_PAIR_CASE(3, 4)
        GS_PAIR_CASE(4, 1) GS_PAIR_CASE(4, 2) GS_PAIR_CASE(4, 3)
        default: return gs_scan_pair_k32(p, np, a, d, b, 4, 4);
    }
}
#undef GS_PAIR_K
#endif
#endif

GS_API int64_t gs_scan_any(const uint8_t *p, int64_t n, const void *set) {
    const gs_byteset *s = (const gs_byteset *)set;
    if (n <= 0) return -1;
    if (s->kind == 0) return s->invert ? 0 : -1;
#ifdef GS_SCAN_AVX2
    if (n >= 32 && gs_cpu_avx2) {
        int64_t r = s->kind != 5 ? gs_scan_any_blocks32(p, n, s) : gs_scan_any_tables32(p, n, s);
        GS_AVX2_END();
        return r;
    }
#endif
#ifdef GS_SCAN_SSE2
    if (n >= 16 && s->kind != 5) return gs_scan_any_blocks(p, n, s);
    if (n >= 16 && gs_cpu_ssse3) return gs_scan_any_tables(p, n, s);
#elif defined(GS_SCAN_NEON) || defined(GS_SCAN_WASM128)
    if (n >= 16) return s->kind != 5 ? gs_scan_any_blocks(p, n, s) : gs_scan_any_tables(p, n, s);
#endif
    return gs_scan_any_bytes(p, n, s);
}

GS_API uint64_t gs_scan_mask64(const uint8_t *p, int64_t n, const void *set) {
    const gs_byteset *s = (const gs_byteset *)set;
    if (n <= 0) return 0;
    if (n > 64) n = 64;
    if (s->kind == 0) {
        if (!s->invert) return 0;
        return n == 64 ? ~(uint64_t)0 : ((uint64_t)1 << n) - 1;
    }
#ifdef GS_SCAN_SSE2
    if (n == 64) {
#ifdef GS_SCAN_AVX2
        if (gs_cpu_avx2) {
            uint64_t r = s->kind != 5 ? gs_scan_mask64_blocks_avx2(p, s)
                                      : gs_scan_mask64_tables_avx2(p, s);
            GS_AVX2_END();
            return r;
        }
#endif
        if (s->kind != 5) return gs_scan_mask64_blocks(p, s);
        if (gs_cpu_ssse3) return gs_scan_mask64_tables(p, s);
    }
#elif defined(GS_SCAN_NEON) || defined(GS_SCAN_WASM128)
    if (n == 64) {
        return s->kind != 5 ? gs_scan_mask64_blocks(p, s) : gs_scan_mask64_tables(p, s);
    }
#endif
    uint64_t r = 0;
    for (int64_t i = 0; i < n; i++)
        if (s->members[p[i]]) r |= (uint64_t)1 << i;
    return r;
}

GS_API int64_t gs_scan_pair(const uint8_t *p, int64_t n, const void *a, int64_t d,
                            const void *b) {
    const gs_byteset *sa = (const gs_byteset *)a, *sb = (const gs_byteset *)b;
    if (d < 0 || d >= n) return -1;
    int64_t np = n - d;     /* the positions both bytes fit at */
    /* A set of every byte leaves a search for the other. */
    if (sa->kind == 0) return sa->invert ? gs_scan_any(p + d, np, sb) : -1;
    if (sb->kind == 0) return sb->invert ? gs_scan_any(p, np, sa) : -1;
#ifdef GS_SCAN_AVX2
    if (np >= 32 && gs_cpu_avx2) {
        int64_t r = sa->kind != 5 && sb->kind != 5 ? gs_scan_pair_blocks32(p, np, sa, d, sb)
                                                   : gs_scan_pair_tables32(p, np, sa, d, sb);
        GS_AVX2_END();
        return r;
    }
#endif
#ifdef GS_SCAN_SSE2
    if (np >= 16 && sa->kind != 5 && sb->kind != 5) return gs_scan_pair_blocks(p, np, sa, d, sb);
    if (np >= 16 && gs_cpu_ssse3) return gs_scan_pair_tables(p, np, sa, d, sb);
#elif defined(GS_SCAN_NEON) || defined(GS_SCAN_WASM128)
    if (np >= 16) {
        if (sa->kind != 5 && sb->kind != 5) return gs_scan_pair_blocks(p, np, sa, d, sb);
        return gs_scan_pair_tables(p, np, sa, d, sb);
    }
#endif
    return gs_scan_pair_bytes(p, np, sa, d, sb);
}

/* The 64 MB of CMakeLists.txt's goose_main_stack. Linux does not reserve the
   main thread's stack at link time: it grows until the soft RLIMIT_STACK,
   often 8 MB where the process was started. This raises it for an executable
   when the hard limit allows, without lowering a higher soft limit or
   exceeding the hard limit. goose's main (main.cpp) and a built program's
   generated main call this; a C host of a --shared library does not. */
GS_API void gs_raise_main_stack(void) {
#ifdef __linux__
    struct rlimit rl;
    const rlim_t want = (rlim_t)64 << 20;
    if (getrlimit(RLIMIT_STACK, &rl)) return;
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < want) {
        if (rl.rlim_cur < rl.rlim_max) {
            rl.rlim_cur = rl.rlim_max;
            (void)setrlimit(RLIMIT_STACK, &rl);
        }
    } else if (rl.rlim_cur < want) {
        rl.rlim_cur = want;
        (void)setrlimit(RLIMIT_STACK, &rl);
    }
#endif
}

GS_API void gs_rt_start(int argc, char **argv, uint64_t reserve, uint64_t gap,
                        uint64_t budget, int64_t mainregions, int64_t workerregions,
                        int abort_on_fail) {
    /* A host's goose_init of a second program (an image it reloaded, say)
       over the regions of the first, which share this runtime: starting
       would forget them rather than release them. */
    if (gs_regions)
        gs_panic("a program is already started in this process: call its goose_exit first");
#ifdef GS_HOSTED_JIT
    (void)abort_on_fail;   /* The process is the compiler's. */
#else
    gs_abort_on_fail = abort_on_fail;
#endif
    gs_argc = argc;
    gs_argv = argv;
    /* A region's usable part is whole pages: the guard gap behind it has to
       start on a page to be protected, and on Windows a stack would run on
       unseen through the rest of a part page committed at its end, past the
       GS_STACK_RESERVE bytes the compiler's checks go by. */
    gs_region_page = gs_os_page_size();
    reserve -= reserve % gs_region_page;
    if (!reserve) gs_panic("the data stack reservation (GS_STACK_RESERVE) is less than a page");
    gs_region_usable = gs_region_reserve = (size_t)reserve;
    gs_region_gap = (size_t)gap;
    gs_stack_budget = budget;
    gs_mainregions = mainregions;
    gs_workerregions = workerregions;
    /* The workers the budget holds beside the main program, each at the
       most regions one can take: what hardware_threads() reports at most.
       At least one, so a program sized by it still runs; the regions the
       platform then refuses are retried smaller (gs_reserve_region). */
    if (workerregions > 0) {
        uint64_t per = reserve + gap;
        uint64_t total = per ? budget / per : 0;
        int64_t spare = total > (uint64_t)INT64_MAX ? INT64_MAX : (int64_t)total;
        spare -= mainregions;
        gs_thread_cap = spare > workerregions ? spare / workerregions : 1;
    } else {
        gs_thread_cap = INT64_MAX;
    }
#ifndef GS_HOSTED_LIB
    // Unbuffered stdout: output is never lost to an abort or a killed run,
    // and interleaves correctly with stderr diagnostics. Revisit if print
    // throughput ever matters.
    setvbuf(stdout, NULL, _IONBF, 0);
    #ifdef _WIN32
        // The bytes a program writes are the bytes that come out, '\n' one
        // byte as on every other platform, rather than a "\r\n" the CRT's
        // text mode makes of it byte by byte; and the bytes it reads are
        // the bytes that came in, where text mode would make "\r\n" '\n'
        // and stop at the first Ctrl-Z.
        _setmode(_fileno(stdin), _O_BINARY);
        _setmode(_fileno(stdout), _O_BINARY);
        _setmode(_fileno(stderr), _O_BINARY);
    #endif
#endif
    gs_regions_init();
    gs_regions_begin(mainregions);
    /* An executable's main has already raised the limit; a C host of a
       --shared library has not. Record the bounds as they stand. */
    gs_native_stack_init();
    gs_hw_ensure_init();
}

static volatile long gs_attached_threads = 0;

GS_API void gs_thread_attach_rt(int64_t regions) {
    if (gs_regions) return;
    gs_regions_begin(regions);
    gs_native_stack_init();
    gs_tls_state()->ct_depth = 0;
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __atomic_add_fetch(&gs_attached_threads, 1, __ATOMIC_ACQ_REL);
#elif defined(_WIN32)
    InterlockedIncrement(&gs_attached_threads);
#else
    gs_attached_threads++;
#endif
}

GS_API void gs_thread_detach_rt(void) {
    if (!gs_regions) return;
    gs_release_regions();
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __atomic_sub_fetch(&gs_attached_threads, 1, __ATOMIC_ACQ_REL);
#elif defined(_WIN32)
    InterlockedDecrement(&gs_attached_threads);
#else
    gs_attached_threads--;
#endif
}

/* The inverse, on main's thread: its regions and registry, then the fault
   handling and the arguments. gs_rt_stop (runtime_threads.h) adds the
   thread programs' part; the JIT host calls this directly, since a program
   it runs may return from main with workers still running (jit_runtime.c). */
static void gs_rt_release(void) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    if (__atomic_load_n(&gs_attached_threads, __ATOMIC_ACQUIRE) != 0)
#elif defined(_WIN32)
    if (InterlockedCompareExchange(&gs_attached_threads, 0, 0) != 0)
#else
    if (gs_attached_threads != 0)
#endif
        gs_panic("goose_exit: an attached foreign thread has not called goose_thread_detach");
    gs_release_regions();
    gs_fault_uninstall();
#ifdef GS_HOSTED_LIB
#if !defined(__wasi__) && !defined(__wasm__)
    gs_hosted_free_detach_key();
#endif
#endif
    gs_abort_on_fail = 0;
    gs_argc = 0;
    gs_argv = NULL;
}

/* ---------------------------------------------------------------------------
   Text forms (§3.7). */

/* Integers are written by a digit loop rather than printf, whose locale
   handling and format parsing cost several times the conversion itself:
   the digit count first, then the digits from the right, two per division
   by 100. */
static const char gs_digit_pairs[201] =
    "00010203040506070809101112131415161718192021222324252627282930313233343536373839"
    "40414243444546474849505152535455565758596061626364656667686970717273747576777879"
    "8081828384858687888990919293949596979899";

static int gs_fmt_digits(uint64_t v) {
    int n = 1;
    for (;;) {
        if (v < 10) return n;
        if (v < 100) return n + 1;
        if (v < 1000) return n + 2;
        if (v < 10000) return n + 3;
        v /= 10000;
        n += 4;
    }
}

GS_API int64_t gs_fmt_u64(uint8_t *dst, uint64_t v) {
    int n = gs_fmt_digits(v);
    uint8_t *p = dst + n;
    while (v >= 100) {
        unsigned r = (unsigned)(v % 100);
        v /= 100;
        p -= 2;
        p[0] = (uint8_t)gs_digit_pairs[2 * r];
        p[1] = (uint8_t)gs_digit_pairs[2 * r + 1];
    }
    if (v >= 10) {
        p[-2] = (uint8_t)gs_digit_pairs[2 * v];
        p[-1] = (uint8_t)gs_digit_pairs[2 * v + 1];
    } else {
        p[-1] = (uint8_t)('0' + v);
    }
    return n;
}

GS_API int64_t gs_fmt_i64(uint8_t *dst, int64_t v) {
    if (v >= 0) return gs_fmt_u64(dst, (uint64_t)v);
    /* The magnitude in unsigned arithmetic, so i64.min needs no case. */
    dst[0] = '-';
    return 1 + gs_fmt_u64(dst + 1, 0 - (uint64_t)v);
}

/* A float's text is the fewest significant digits that read back as the
   same value of its own type and, of those, the ones nearest it, a tie going
   to the even digit (as Python's repr and Ryu choose). They are found in
   integers, not through the C library: msvcrt, which tcc uses on Windows,
   rounds a printf tie away from zero, and below a power of two the gap to the
   next float is half the gap above, so the shortest text can lie above the
   value while the correctly rounded spelling of that length, below it, does
   not read back. test/float_digits.c checks this code against Burger and
   Dybvig's free-format algorithm over bignums, which it replaced. */

/* Shortest digits by Schubfach (Giulietti, "The Schubfach way to render
   doubles", 2020; the results are Ryu's and the free-format algorithm's).
   Four times the value, v = c * 2^q, as vb and the ends of the interval it
   reads back from, vbl and vbr, in units of 10^kk, where kk is
   floor(log10 2^q) (floor(log10 (3/4 2^q)) below a power of two): the
   interval is then between 1 and 10 such units wide, so a spelling with
   digits s or s + 1 in it exists, and one of 10 floor(s / 10) or that plus
   10 may be shorter. Each product 10^-kk * x is taken from the table gs_g10,
   floor(10^-kk / 2^r) + 1 for r = floor(log2 10^-kk) - 125 as g1 * 2^63 + g0,
   kk from -324 to 292, generated by exact integer arithmetic. The result of
   the multiplication is rounded to odd, which is enough to compare it with
   the ends of the interval. The code is written from the paper's figures 7
   and 9; the table is computed here. */
static const uint64_t gs_g10[] = {
    0x4f0cedc95a718dd4u, 0x5b01e8b09aa0d1b5u, 0x7e7b160ef71c1621u, 0x119ca780f767b5eeu, 0x652f44d8c5b011b4u, 0x0e16ec672c52f7f2u,
    0x50f29d7a37c00e29u, 0x581256b8f0425ff5u, 0x40c21794f96671bau, 0x79a84560c0351991u, 0x679cf287f570b5f7u, 0x75da089acd21c281u,
    0x52e3f5399126f7f9u, 0x44ae6d48a41b0201u, 0x424ff76140ebf994u, 0x36f1f106e9af34cdu, 0x6a198bcece465c20u, 0x57e981a4a918547bu,
    0x54e13ca571d1e34du, 0x2cbace1d541376c9u, 0x43e763b78e4182a4u, 0x23c8a4e44342c56eu, 0x6ca56c58e39c043au, 0x060dd4a06b9e08b0u,
    0x56eabd13e9499cfbu, 0x1e7176e6bc7e6d59u, 0x458897432107b0c8u, 0x7ec12bebc9febde1u, 0x6f40f20501a5e7a7u, 0x7e01dfdfa9979635u,
    0x5900c19d9aeb1fb9u, 0x4b34b319547944f7u, 0x4733ce17af227fc7u, 0x55c3c27aa9fa9d93u, 0x71ec7cf2b1d0cc72u, 0x560603f7765dc8eau,
    0x5b2397288e40a38eu, 0x7804cff92b7e3a55u, 0x48e945ba0b66e93fu, 0x13370cc755fe9511u, 0x74a86f90123e41feu, 0x51f1ae0bbcca881bu,
    0x5d538c7341cb67feu, 0x74c1580963d539afu, 0x4aa93d29016f8665u, 0x43cde0078310faf3u, 0x77752ea8024c0a3cu, 0x0616333f381b2b1eu,
    0x5f90f22001d66e96u, 0x3811c298f9af55b1u, 0x4c73f4e667debedeu, 0x600e35472e25de28u, 0x7a532170a6313164u, 0x3349eed849d6303fu,
    0x61dc1ac084f42783u, 0x42a18be03b11c033u, 0x4e49af006a5cec69u, 0x1bb46fe695a7ccf5u, 0x7d42b19a43c7e0a8u, 0x2c53e63dbc3fae55u,
    0x64355ae1cfd31a20u, 0x237651cafcffbeaau, 0x502aaf1b0ca8e1b3u, 0x35f8416f30cc9888u, 0x402225af3d53e7c2u, 0x5e603458f3d6e06du,
    0x669d0918621fd937u, 0x4a3386f4b957cd7bu, 0x52173a79e8197a92u, 0x6e8f9f2a2ddfd796u, 0x41ac2ec7ece12edbu, 0x720c7f54f17fdfabu,
    0x69137e0cae3517c6u, 0x1ce0cbbb1bffcc45u, 0x540f980a24f74638u, 0x171a3c95afffd69eu, 0x433facd4ea5f6b60u, 0x127b63aaf3331218u,
    0x6b991487dd657899u, 0x6a5f05de51eb5026u, 0x5614106cb11dfa14u, 0x5518d17ea7ef7352u, 0x44dcd9f08db194ddu, 0x2a7a41321ff2c2a8u,
    0x6e2e2980e2b5bafbu, 0x5d906850331e043fu, 0x5824ee00b55e2f2fu, 0x647386a68f4b3699u, 0x4683f19a2ab1bf59u, 0x36c2d21ed908f87bu,
    0x70d31c29dde93228u, 0x579e1cfe280e5a5du, 0x5a427cee4b20f4edu, 0x2c7e7d98200b7b7eu, 0x483530bea280c3f1u, 0x09fecae019a2c932u,
    0x73884dfdd0ce064eu, 0x43314499c29e0eb6u, 0x5c6d0b3173d8050bu, 0x4f5a9d47cee4d891u, 0x49f0d5c129799da2u, 0x72aee4397250ad41u,
    0x764e22cea8c295d1u, 0x377e39f583b44868u, 0x5ea4e8a553cede41u, 0x12cb61913629d387u, 0x4bb72084430be500u, 0x756f8140f8217605u,
    0x792500d39e796e67u, 0x6f18cece59cf233cu, 0x60ea670fb1fabeb9u, 0x3f470bd847d8e8fdu, 0x4d885272f4c89894u, 0x329f3cad064720cau,
    0x7c0d50b7ee0dc0edu, 0x37652de1a3a50143u, 0x633dda2cbe716724u, 0x2c50f1814fb73436u, 0x4f64ae8a31f45283u, 0x3d0d8e010c92902bu,
    0x7f077da9e986ea6bu, 0x7b48e334e0ea8045u, 0x659f97bb2138bb89u, 0x49071c2a4d88669du, 0x514c796280fa2fa1u, 0x20d27ceea46d1ee4u,
    0x4109fab533fb594du, 0x670eca58838a7f1du, 0x680ff788532bc216u, 0x0b4add5a6c10cb62u, 0x533ff939dc2301abu, 0x22a24aaebcda3c4eu,
    0x4299942e49b59aefu, 0x354ea22563e1c9d8u, 0x6a8f537d42bc2b18u, 0x554a9d089fcfa95au, 0x553f75fdcefcef46u, 0x776ee406e63fbaaeu,
    0x4432c4cb0bfd8c38u, 0x5f8be99f1e996225u, 0x6d1e07ab466279f4u, 0x327975cb64289d08u, 0x574b3955d1e86190u, 0x28612b091ced4a6du,
    0x45d5c777db204e0du, 0x06b4226db0bdd524u, 0x6fbc72595e9a167bu, 0x24536a491ac95506u, 0x59638eade54811fcu, 0x1d0f883a7bd44405u,
    0x4782d88b1dd34196u, 0x4a72d361fca9d004u, 0x726af411c952028au, 0x43eaebcffaa94cd3u, 0x5b88c3416ddb353bu, 0x4fef230cc88770a9u,
    0x493a35cdf17c2a96u, 0x0cbf4f3d6d3926eeu, 0x7529efafe8c6aa89u, 0x61321862485b717cu, 0x5dbb262653d22207u, 0x675b46b506af8dfdu,
    0x4afc1e850fdb4e6cu, 0x52af6bc405593e64u, 0x77f9ca6e7fc54a47u, 0x377f12d33bc1fd6du, 0x5ffb085866376e9fu, 0x45ff42429634cabdu,
    0x4cc8d379eb5f8bb2u, 0x6b329b68782a3bcbu, 0x7adaebf64565ac51u, 0x2b842bda59dd2c77u, 0x6248bcc5045156a7u, 0x3c69bcaeae4a89f9u,
    0x4ea0970403744552u, 0x6387ca25583ba194u, 0x7dcdbe6cd253a21eu, 0x05a6103bc05f68edu, 0x64a498570ea94e7eu, 0x37b80cfc99e5ed8au,
    0x5083ad1272210b98u, 0x2c933d96e184be08u, 0x40695741f4e73c79u, 0x7075cadf1ad09807u, 0x670ef2032171fa5cu, 0x4d8944982ae759a4u,
    0x52725b35b45b2eb0u, 0x3e076a135585e150u, 0x41f515c49048f226u, 0x64d2bb42aad1810du, 0x698822d41a0e503eu, 0x07b7920444826815u,
    0x546ce8a9ae71d9cbu, 0x1fc60e69d0685344u, 0x438a53baf1f4ae3cu, 0x196b3ebb0d20429du, 0x6c1085f7e9877d2du, 0x0f11fdf815006a94u,
    0x56739e5fee05fdbdu, 0x58db319344005543u, 0x45294b7ff19e6497u, 0x60af5adc3666aa9cu, 0x6ea878ccb5ca3a8cu, 0x344bc4938a3dddc7u,
    0x5886c70a2b082ed6u, 0x5d096a0fa1cb17d2u, 0x46d238d4ef39bf12u, 0x173abb3fb4a27975u, 0x71505aee4b8f981du, 0x0b912b992103f588u,
    0x5aa6af25093face4u, 0x0940efadb4032ad3u, 0x488558ea6dcc8a50u, 0x07672624900288a9u, 0x74088e43e2e0dd4cu, 0x723ea36db337410eu,
    0x5cd3a5031be71770u, 0x5b654f8af5c5cda5u, 0x4a42ea68e31f45f3u, 0x62b772d5916b0aebu, 0x76d1770e38320986u, 0x0458b7bc1bde77ddu,
    0x5f0df8d82cf4d46bu, 0x1d13c630164b9318u, 0x4c0b2d79bd90a9efu, 0x30dc9e8cdea2dc13u, 0x79ab7bf5fc1aa97fu, 0x0160fdae31049351u,
    0x6155fcc4c9aeedffu, 0x1ab3fe24f403a90eu, 0x4dde63d0a158be65u, 0x6229981d9002eda5u, 0x7c97061a9bc130a2u, 0x69dc2695b337e2a1u,
    0x63ac04e2163426e8u, 0x54b01ede28f9821bu, 0x4fbcd0b4de901f20u, 0x43c018b1ba6134e2u, 0x7f9481216419cb67u, 0x1f99c11c5d68549du,
    0x6610674de9ae3c52u, 0x4c7b00e37ded107eu, 0x51a6b90b21583042u, 0x09fc00b5fe574065u, 0x41522da2811359ceu, 0x3b3000919845cd1du,
    0x68837c3734ebc2e3u, 0x784ccdb5c06fae95u, 0x539c635f5d8968b6u, 0x2d0a3e2b00595877u, 0x42e382b2b13aba2bu, 0x3da1cb5599e11393u,
    0x6b059deab52ac378u, 0x629c7888f634ec1eu, 0x559e17eef755692du, 0x3549fa072b5d89b1u, 0x447e798bf91120f1u, 0x1107fb38ef7e07c1u,
    0x6d9728dff4e834b5u, 0x01a65ec17f300c68u, 0x57ac20b32a535d5du, 0x4e1eb23465c009edu, 0x46234d5c21dc4ab1u, 0x24e55b5d1e333b24u,
    0x70387bc69c93aab5u, 0x216ef894fd1ec506u, 0x59c6c96bb076222au, 0x4df2607730e56a6cu, 0x47d23abc8d2b4e88u, 0x3e5b805f5a5121f0u,
    0x72e9f79415121740u, 0x63c59a322a1b697fu, 0x5bee5fa9aa74df67u, 0x03047b5b54e2baccu, 0x498b7fbaeec3e5ecu, 0x0269fc4910b5623du,
    0x75abff917e063cacu, 0x6a432d41b45569fbu, 0x5e2332dacb38308au, 0x21cf5767c37787fcu, 0x4b4f5be23c2cf3a1u, 0x67d912b9692c6ccau,
    0x787ef969f9e185cfu, 0x595b5128a8471476u, 0x60659454c7e79e3fu, 0x6115da86ed05a9f8u, 0x4d1e1043d31fb1ccu, 0x4dab1538bd9e2193u,
    0x7b634d3951cc4fadu, 0x62ab552795c9cf52u, 0x62b5d7610e3d0c8bu, 0x0222aa86116e3f75u, 0x4ef7df80d830d6d5u, 0x4e822204dabe992au,
    0x7e59659af38157bcu, 0x17369cd49130f510u, 0x65145148c2cddfc9u, 0x5f5ee3dd40f3f740u, 0x50dd0dd3cf0b196eu, 0x1918b64a9a5cc5cdu,
    0x40b0d7dca5a27abeu, 0x4746f83baeb09e3eu, 0x678159610903f797u, 0x253e59f91780fd2fu, 0x52cde11a6d9cc612u, 0x50feae60df9a6426u,
    0x423e4daebe1704dbu, 0x5a65584d7faeb685u, 0x69fd4917968b3af9u, 0x10a226e265e4573bu, 0x54caa0dfaba29594u, 0x0d4e8581eb1d1295u,
    0x43d54d7fbc821143u, 0x243ed134bc174211u, 0x6c887bff94034ed2u, 0x06cae85460253682u, 0x56d396661002a574u, 0x6bd586a9e6842b9bu,
    0x457611eb40021df7u, 0x09779eee52035616u, 0x6f234fdeccd02ff1u, 0x5bf297e3b66bbcefu, 0x58e90cb23d73598eu, 0x165bacb62b8963f3u,
    0x4720d6f4fdf5e13eu, 0x451623c4efa11cc2u, 0x71ce24bb2fefcecau, 0x3b569fa17f682e03u, 0x5b0b5095bff30bd5u, 0x15dee61acc535803u,
    0x48d5da11665c0977u, 0x2b18b8157042accfu, 0x74895ce8a3c6758bu, 0x5e8df355806aae18u, 0x5d3ab0ba1c9ec46fu, 0x653e5c4466bbbe7au,
    0x4a955a2e7d4bd059u, 0x3765169d1efc9861u, 0x77555d172edfb3c2u, 0x256e8a94fe60f3cfu, 0x5f777dac257fc301u, 0x6abed543feb3f63fu,
    0x4c5f97bceacc9c01u, 0x3bcbddcffef65e99u, 0x7a328c6177adc668u, 0x5fac961997f0975bu, 0x61c209e792f16b86u, 0x7fbd44e1465a12afu,
    0x4e34d4b9425abc6bu, 0x7fca9d810514dbbfu, 0x7d21545b9d5dfa46u, 0x32ddc8ce6e87c5ffu, 0x641aa9e2e44b2e9eu, 0x5be4a0a525396b32u,
    0x501554b5836f587eu, 0x7cb6e6ea842def5cu, 0x4011109135f2ad32u, 0x30925255368b25e3u, 0x6681b41b89844850u, 0x4db6ea21f0dea304u,
    0x52015ce2d469d373u, 0x57c5881b2718826au, 0x419ab0b576bb0f8fu, 0x5fd139af527a01efu, 0x68f781225791b27fu, 0x4c81f5e550c3364au,
    0x53f9341b79415b99u, 0x239b2b1dda35c508u, 0x432dc3492dcde2e1u, 0x02e288e4ae916a6du, 0x6b7c6ba849496b01u, 0x516a74a1174f10aeu,
    0x55fd22ed076def34u, 0x4121f6e745d8da25u, 0x44ca82573924bf5du, 0x1a8192529e4714ebu, 0x6e10d08b8ea1322eu, 0x5d9c1d50fd3e87ddu,
    0x580d73a2d880f4f2u, 0x17b01773fdcb9fe4u, 0x4671294f139a5d8eu, 0x4626792997d61984u, 0x70b50ee4ec2a2f4au, 0x3d0a5b75bfbcf59fu,
    0x5a2a7250bcee8c3bu, 0x4a6eaf916630c47fu, 0x4821f50d63f209c9u, 0x21f2260deb5a36ccu, 0x736988156cb6760eu, 0x69837016455d247au,
    0x5c546cddf091f80bu, 0x6e02c011d1175062u, 0x49dd23e4c074c66fu, 0x719bccdb0dac404eu, 0x762e9fd467213d7fu, 0x68f947c4e2ad33b0u,
    0x5e8bb3105280fdffu, 0x6d94396a4ef0f627u, 0x4ba2f5a6a8673199u, 0x3e102deea58d91b9u, 0x7904bc3dda3eb5c2u, 0x3019e3176f48e927u,
    0x60d09697e1cbc49bu, 0x4014b5ac590720ecu, 0x4d73abacb4a303afu, 0x4cdd5e237a6c1a57u, 0x7bec45e12104d2b2u, 0x47c8969f2a46908au,
    0x63236b1a80d0a88eu, 0x6ca0787f5505406fu, 0x4f4f88e200a6ed3fu, 0x0a19f9ff773766bfu, 0x7ee5a7d0010b1531u, 0x5cf65ccbf1f23dfeu,
    0x6584864000d5aa8eu, 0x172b7d6ff4c1cb32u, 0x5136d1cccd77bba4u, 0x78ef978cc3ce3c28u, 0x40f8a7d70ac62fb7u, 0x13f2dfa3cfd83020u,
    0x67f43fbe77a37f8bu, 0x398499061959e699u, 0x5329cc985fb5ffa2u, 0x6136e0d1ade18548u, 0x4287d6e04c91994fu, 0x00f8b3daf181376du,
    0x6a72f166e0e8f54bu, 0x1b27862b1c01f247u, 0x5528c11f1a53f76fu, 0x2f52d1bc1667f506u, 0x44209a7f48432c59u, 0x0c424163451ff738u,
    0x6d00f7320d3846f4u, 0x7a039bd208332526u, 0x5733f8f4d76038c3u, 0x7b361641a028ea85u, 0x45c32d90ac4cfa36u, 0x2f5e78348020bb9eu,
    0x6f9eaf4de07b29f0u, 0x4bca59ed99cdf8fcu, 0x594bbf71806287f3u, 0x563b7b247b0b2d96u, 0x476fcc5acd1b9ff6u, 0x11c92f50626f57acu,
    0x724c7a2ae1c5ccbdu, 0x02db7ee703e55912u, 0x5b7061bbe7d17097u, 0x1be2cbec031de0dcu, 0x4926b496530df3acu, 0x164f09899c17e716u,
    0x750aba8a1e7cb913u, 0x3d4b4275c68ca4f0u, 0x5da22ed4e530940fu, 0x4aa29b916ba3b726u, 0x4ae825771dc07672u, 0x6ee87c74561c9285u,
    0x77d9d58b62cd8a51u, 0x3173fa53bcfa8408u, 0x5fe177a2b5713b74u, 0x278ffb7630c869a0u, 0x4cb45fb55df42f90u, 0x1fa662c4f3d387b3u,
    0x7aba32bbc986b280u, 0x32a3d13b1fb8d91fu, 0x622e8efca1388ecdu, 0x0ee9742f4c93e0e6u, 0x4e8ba596e760723du, 0x58bac3590a0fe71eu,
    0x7dac3c24a5671d2fu, 0x412ad228101971c9u, 0x6489c9b6eab8e426u, 0x00ef0e8673478e3bu, 0x506e3af8bbc71cebu, 0x1a58d86b8f6c71c9u,
    0x40582f2d6305b0bcu, 0x1513e0560c56c16eu, 0x66f37eaf04d5e793u, 0x3b530089ad579be2u, 0x525c6558d0ab1fa9u, 0x15dc006e2446164fu,
    0x41e384470d55b2edu, 0x5e4999f1b69e783fu, 0x696c06d81555eb15u, 0x7d428fe92430c065u, 0x54566be0111188deu, 0x31020cba835a3384u,
    0x4378564cda746d7eu, 0x5a680a2ecf7b5c69u, 0x6bf3bd47c3ed7bfdu, 0x770cdd17b25efa42u, 0x565c976c9cbdfccbu, 0x1270b0dfc1e59502u,
    0x4516df8a16fe63d5u, 0x5b8d5a4c9b1e10ceu, 0x6e8aff4357fd6c89u, 0x127bc3adc4fce7b0u, 0x586f329c466456d4u, 0x0ec96957d0ca52f3u,
    0x46bf5bb038504576u, 0x3f07877973d50f29u, 0x71322c4d26e6d58au, 0x31a5a58f1fbb4b75u, 0x5a8e89d75252446eu, 0x5aeaead8e62f6f91u,
    0x487207df750e9d25u, 0x2f22557a51bf8c74u, 0x73e9a63254e42ea2u, 0x1836ef2a1c65ad86u, 0x5cbaeb5b771cf21bu, 0x2cf8bf54e3848ad2u,
    0x4a2f22af927d8e7cu, 0x23fa32aa4f9d3bdbu, 0x76b1d118ea627d93u, 0x5329eaaa18fb92f8u, 0x5ef4a74721e86476u, 0x0f54bbbb472fa8c6u,
    0x4bf6ec38e7ed1d2bu, 0x25dd62fc38f2ed6cu, 0x798b138e3fe1c845u, 0x22fbd1938e517bdfu, 0x613c0fa4ffe7d36au, 0x4f2fdadc71dac97fu,
    0x4dc9a61d998642bbu, 0x58f3157d27e23accu, 0x7c75d695c2706ac5u, 0x74b82261d969f7adu, 0x63917877cec0556bu, 0x10934eb4adee5fbeu,
    0x4fa793930bcd1122u, 0x4075d8908b251965u, 0x7f7285b812e1b504u, 0x00bc8db411d4f56eu, 0x65f537c675815d9cu, 0x66fd3e29a7dd9125u,
    0x5190f96b91344ae3u, 0x6bfdcb54864ada84u, 0x4140c78940f6a24fu, 0x6ffe3c439ea2486au, 0x6867a5a867f103b2u, 0x7ffd2d38fdd073dcu,
    0x53861e2053273628u, 0x6664242d97d9f64au, 0x42d1b1b375b8f820u, 0x51e9b68adfe191d5u, 0x6ae91c5255f4c034u, 0x1ca924116635b621u,
    0x558749db77f70029u, 0x63ba83411e915e81u, 0x446c3b15f9926687u, 0x6962029a7edab201u, 0x6d79f82328ea3da6u, 0x0f03375d97c45001u,
    0x5794c6828721caebu, 0x259c2c4adfd04001u, 0x46109eced2816f22u, 0x5149bd08b30d0001u, 0x701a97b150cf1837u, 0x3542c80deb480001u,
    0x59aedfc10d7279c5u, 0x7768a00b22a00001u, 0x47bf19673df52e37u, 0x79208008e8800001u, 0x72cb5bd86321e38cu, 0x5b67334174000001u,
    0x5bd5e313828182d6u, 0x7c528f6790000001u, 0x4977e8dc68679bdfu, 0x16a872b940000001u, 0x758ca7c70d7292feu, 0x5773eac200000001u,
    0x5e0a1fd271287598u, 0x45f6556800000001u, 0x4b3b4ca85a86c47au, 0x04c5112000000001u, 0x785ee10d5da46d90u, 0x07a1b50000000001u,
    0x604be73de4838ad9u, 0x52e7c40000000001u, 0x4d0985cb1d3608aeu, 0x0f1fd00000000001u, 0x7b426fab61f00de3u, 0x31cc800000000001u,
    0x629b8c891b267182u, 0x5b0a000000000001u, 0x4ee2d6d415b85aceu, 0x7c08000000000001u, 0x7e37be2022c0914bu, 0x1340000000000001u,
    0x64f964e68233a76fu, 0x2900000000000001u, 0x50c783eb9b5c85f2u, 0x5400000000000001u, 0x409f9cbc7c4a04c2u, 0x1000000000000001u,
    0x6765c793fa10079du, 0x0000000000000001u, 0x52b7d2dcc80cd2e4u, 0x0000000000000001u, 0x422ca8b0a00a4250u, 0x0000000000000001u,
    0x69e10de76676d080u, 0x0000000000000001u, 0x54b40b1f852bda00u, 0x0000000000000001u, 0x43c33c1937564800u, 0x0000000000000001u,
    0x6c6b935b8bbd4000u, 0x0000000000000001u, 0x56bc75e2d6310000u, 0x0000000000000001u, 0x4563918244f40000u, 0x0000000000000001u,
    0x6f05b59d3b200000u, 0x0000000000000001u, 0x58d15e1762800000u, 0x0000000000000001u, 0x470de4df82000000u, 0x0000000000000001u,
    0x71afd498d0000000u, 0x0000000000000001u, 0x5af3107a40000000u, 0x0000000000000001u, 0x48c2739500000000u, 0x0000000000000001u,
    0x746a528800000000u, 0x0000000000000001u, 0x5d21dba000000000u, 0x0000000000000001u, 0x4a817c8000000000u, 0x0000000000000001u,
    0x7735940000000000u, 0x0000000000000001u, 0x5f5e100000000000u, 0x0000000000000001u, 0x4c4b400000000000u, 0x0000000000000001u,
    0x7a12000000000000u, 0x0000000000000001u, 0x61a8000000000000u, 0x0000000000000001u, 0x4e20000000000000u, 0x0000000000000001u,
    0x7d00000000000000u, 0x0000000000000001u, 0x6400000000000000u, 0x0000000000000001u, 0x5000000000000000u, 0x0000000000000001u,
    0x4000000000000000u, 0x0000000000000001u, 0x6666666666666666u, 0x3333333333333334u, 0x51eb851eb851eb85u, 0x0f5c28f5c28f5c29u,
    0x4189374bc6a7ef9du, 0x5916872b020c49bbu, 0x68db8bac710cb295u, 0x74f0d844d013a92bu, 0x53e2d6238da3c211u, 0x43f3e0370cdc8755u,
    0x431bde82d7b634dau, 0x698fe69270b06c44u, 0x6b5fca6af2bd215eu, 0x0f4ca41d811a46d4u, 0x55e63b88c230e77eu, 0x3f70834acdae9f10u,
    0x44b82fa09b5a52cbu, 0x4c5a02a23e254c0du, 0x6df37f675ef6eadfu, 0x2d5cd10396a21347u, 0x57f5ff85e592557fu, 0x3de3da69454e75d3u,
    0x465e6604b7a84465u, 0x7e4fe1edd10b9175u, 0x709709a125da0709u, 0x4a19697c81ac1befu, 0x5a126e1a84ae6c07u, 0x54e1213067bce326u,
    0x480ebe7b9d58566cu, 0x43e74dc052fd8285u, 0x734aca5f6226f0adu, 0x530baf9a1e626a6du, 0x5c3bd5191b525a24u, 0x426fbfae7eb521f1u,
    0x49c97747490eae83u, 0x4ebfcc8b9890e7f4u, 0x760f253edb4ab0d2u, 0x4acc7a78f41b0cbau, 0x5e72843249088d75u, 0x223d2ec729af3d62u,
    0x4b8ed0283a6d3df7u, 0x34fdbf05baf29781u, 0x78e480405d7b9658u, 0x54c931a2c4b758cfu, 0x60b6cd004ac94513u, 0x5d6dc14f03c5e0a5u,
    0x4d5f0a66a23a9da9u, 0x31249aa59c9e4d51u, 0x7bcb43d769f762a8u, 0x4ea0f76f60fd4882u, 0x63090312bb2c4eedu, 0x254d92bf80caa068u,
    0x4f3a68dbc8f03f24u, 0x1dd7a89933d54d20u, 0x7ec3daf941806506u, 0x62f2a75b86221500u, 0x65697bfa9acd1d9fu, 0x025bb91604e810cdu,
    0x51212ffbaf0a7e18u, 0x684960de6a5340a4u, 0x40e7599625a1fe7au, 0x203ab3e521dc33b6u, 0x67d88f56a29cca5du, 0x19f7863b696052bdu,
    0x5313a5dee87d6eb0u, 0x7b2c6b62bab37564u, 0x42761e4bed31255au, 0x2f56bc4efbc2c450u, 0x6a5696dfe1e83bc3u, 0x655793b192d13a1au,
    0x5512124cb4b9c969u, 0x377942f475742e7bu, 0x440e750a2a2e3abau, 0x5f9435905df68b96u, 0x6ce3ee76a9e3912au, 0x65b9ef4d63241289u,
    0x571cbec554b60dbbu, 0x6afb25d782834207u, 0x45b0989ddd5e7163u, 0x08c8eb12cecf6806u, 0x6f80f42fc8971bd1u, 0x5adb11b7b14bd9a3u,
    0x5933f68ca078e30eu, 0x157c0e2c8dd647b5u, 0x475cc53d4d2d8271u, 0x5dfcd823a4ab6c91u, 0x722e086215159d82u, 0x632e269f6ddf141bu,
    0x5b5806b4ddaae468u, 0x4f581ee5f17f4349u, 0x49133890b1558386u, 0x72ace584c1329c3bu, 0x74eb8db44eef38d7u, 0x6aae3c079b842d2au,
    0x5d893e29d8bf60acu, 0x5558300616035755u, 0x4ad431bb13cc4d56u, 0x7779c004de6912abu, 0x77b9e92b52e07bbeu, 0x258f99a163db5111u,
    0x5fc7edbc424d2fcbu, 0x37a614811caf740du, 0x4c9ff163683dbfd5u, 0x7951aa00e3bf900bu, 0x7a998238a6c932efu, 0x754f7667d2cc19abu,
    0x6214682d523a8f26u, 0x2aa5f8530f09ae22u, 0x4e76b9bddb620c1eu, 0x55519375a5a1581bu, 0x7d8ac2c95f034697u, 0x3bb5b8bc3c3559c5u,
    0x646f023ab2690545u, 0x7c9160969691149eu, 0x5058ce955b87376bu, 0x16dab3ababa743b2u, 0x40470baaaf9f5f88u, 0x78aef622efb902f5u,
    0x66d812aab29898dbu, 0x0de4bd04b2c19e54u, 0x524675555bad4715u, 0x57ea30d08f014b76u, 0x41d1f7777c8a9f44u, 0x4654f3da0c01092cu,
    0x694ff258c7443207u, 0x23bb1fc346680eacu, 0x543ff513d29cf4d2u, 0x4fc8e635d1ecd88au, 0x43665da9754a5d75u, 0x263a51c4a7f0ad3bu,
    0x6bd6fc425543c8bbu, 0x56c3b607731aaec4u, 0x5645969b77696d62u, 0x789c919f8f488bd0u, 0x4504787c5f878ab5u, 0x46e3a7b2d906d640u,
    0x6e6d8d93cc0c1122u, 0x3e390c515b3e239au, 0x5857a4763cd6741bu, 0x4b60d6a77c31b615u, 0x46ac8391ca4529afu, 0x55e7121f968e2b44u,
    0x711405b6106ea919u, 0x0971b698f0e3786du, 0x5a766af80d255414u, 0x078e2bad8d82c6bdu, 0x485ebbf9a41ddcdcu, 0x6c71bc8ad79bd231u,
    0x73cac65c39c96161u, 0x2d82c7448c2c8382u, 0x5ca23849c7d44de7u, 0x3e023903a356cf9bu, 0x4a1b603b06437185u, 0x7e682d9c82abd949u,
    0x76923391a39f1c09u, 0x4a4048fa6aac8edbu, 0x5edb5c7482e5b007u, 0x55003a61eef07249u, 0x4be2b05d35848cd2u, 0x773361e7f259f507u,
    0x796ab3c855a0e151u, 0x3eb89ca6508fee71u, 0x6122296d114d810du, 0x7efa16eb73a6585bu, 0x4db4edf0daa4673eu, 0x3261abef8fb846afu,
    0x7c54afe7c43a3ecau, 0x1d691318e5f3a44bu, 0x6376f31fd02e98a1u, 0x64540f471e5c836fu, 0x4f925c1973587a1bu, 0x0376729f4b7d35f3u,
    0x7f50935bebc0c35eu, 0x38bd84321261efebu, 0x65da0f7cbc9a35e5u, 0x13cad0280eb4bfefu, 0x517b3f96fd482b1du, 0x5ca240200bc3ccbfu,
    0x412f66126439bc17u, 0x63b50019a3030a33u, 0x684bd683d38f9359u, 0x1f88002904d1a9eau, 0x536fdecfdc72dc47u, 0x32d3335403daee55u,
    0x42bfe57316c249d2u, 0x5bdc291003158b77u, 0x6acca251be03a951u, 0x12f9db4cd1bc1258u, 0x557081dafe695440u, 0x7594af70a7c9a847u,
    0x445a017bfebaa9cdu, 0x4476f2c0863aed06u, 0x6d5ccf2ccac442e2u, 0x3a57eacda3917b3cu, 0x577d728a3bd03581u, 0x7b7988a482dac8fdu,
    0x45fdf53b630cf79bu, 0x15fad3b6cf156d97u, 0x6ffcbb923814bf5eu, 0x565e1f8ae4ef15beu, 0x5996fc74f9aa32b2u, 0x11e4e608b725aaffu,
    0x47abfd2a6154f55bu, 0x27ea51a0928488ccu, 0x72acc843ceee555eu, 0x7310829a84074146u, 0x5bbd6d030bf1dde5u, 0x42739baed005cdd2u,
    0x49645735a327e4b7u, 0x4ec2e2f24004a4a8u, 0x756d5855d1d96df2u, 0x4ad16b1d333aa10cu, 0x5df11377db1457f5u, 0x2241227dc2954da3u,
    0x4b2742c648dd132au, 0x4e9a81fe35443e1cu, 0x783ed13d4161b844u, 0x175d9cc9eed39694u, 0x603240fdcde7c69cu, 0x7917b0a18bdc7876u,
    0x4cf500cb0b1fd217u, 0x1412f3b46fe39392u, 0x7b219ade7832e9beu, 0x535185ed7fd285b6u, 0x628148b1f9c25498u, 0x42a79e57997537c5u,
    0x4ecdd3c1949b76e0u, 0x3552e512e12a9304u, 0x7e161f9c20f8be33u, 0x6eeb081e3510eb39u, 0x64de7fb01a609829u, 0x3f226ce4f740bc2eu,
    0x50b1ffc0151a1354u, 0x3281f0b72c33c9beu, 0x408e66334414dc43u, 0x42018d5f568fd498u, 0x674a3d1ed354939fu, 0x1ccf48988a7fba8du,
    0x52a1ca7f0f76dc7fu, 0x30a5d3ad3b99620bu, 0x421b0865a5f8b065u, 0x73b7dc8a96144e6fu, 0x69c4da3c3cc11a3cu, 0x52bfc7442353b0b1u,
    0x549d7b6363cdae96u, 0x756639034f7626f4u, 0x43b12f82b63e2545u, 0x4451c735d92b525du, 0x6c4eb26abd303ba2u, 0x3a1c71efc1deea2eu,
    0x56a55b889759c94eu, 0x61b05b2634b254f2u, 0x45511606df7b0772u, 0x1af37c1e908eaa5bu, 0x6ee8233e325e7250u, 0x2b1f2cfdb41776f8u,
    0x58b9b5cb5b7ec1d9u, 0x6f4c23fe29ac5f2du, 0x46faf7d5e2cbce47u, 0x72a34ffe87bd18f1u, 0x71918c896adfb073u, 0x04387ffda5fb5b1bu,
    0x5adad6d4557fc05cu, 0x0360666484c915afu, 0x48af1243779966b0u, 0x02b3851d3707448cu, 0x744b506bf28f0ab3u, 0x1dec082ebe720746u,
    0x5d090d2328726ef5u, 0x64bcd358985b3905u, 0x4a6da41c205b8bf7u, 0x6a30a913ad15c738u, 0x7715d36033c5acbfu, 0x5d1aa81f7b560b8cu,
    0x5f44a919c3048a32u, 0x7daeece5fc44d609u, 0x4c36edae359d3b5bu, 0x7e258a51969d7808u, 0x79f17c49ef61f893u, 0x16a276e8f0fbf33fu,
    0x618dfd07f2b4c6dcu, 0x121b9253f3fcc299u, 0x4e0b30d328909f16u, 0x41afa84329970214u, 0x7cdeb4850db431bdu, 0x4f7f739ea8f19cedu,
    0x63e55d373e29c164u, 0x3f99294bba5ae3f1u, 0x4feab0f8fe87cde9u, 0x7fadbaa2fb7be98du, 0x7fdde7f4ca72e30fu, 0x7f7c5dd1925fdc15u,
    0x664b1ff7085be8d9u, 0x4c637e4141e649abu, 0x51d5b32c06afed7au, 0x704f983434b83aefu, 0x4177c2899ef32462u, 0x26a6135cf6f9c8bfu,
    0x68bf9da8fe51d3d0u, 0x3dd685618b294132u, 0x53cc7e20cb74a973u, 0x4b12044e08edcdc2u, 0x4309fe80a2c3bac2u, 0x6f419d0b3a57d7ceu,
    0x6b4330cdd1392ad1u, 0x320294dec3bfbfb0u, 0x55cf5a3e40fa88a7u, 0x419baa4bcfcc995au, 0x44a5e1cb672ed3b9u, 0x1ae2eea30ca3ade1u,
    0x6dd636123eb152c1u, 0x77d17dd1add2afcfu, 0x57de91a832277567u, 0x797464a7be42263fu, 0x464ba7b9c1b92ab9u, 0x4790508631ce84ffu,
    0x70790c5c6928445cu, 0x0c1a1a704fb0d4ccu, 0x59fa7049edb9d049u, 0x567b4859d95a43d6u, 0x47fb8d07f161736eu, 0x11fc39e17aae9cabu,
    0x732c14d98235857du, 0x032d2968c44a9445u, 0x5c2343e134f79dfdu, 0x4f575453d03ba9d1u, 0x49b5cfe75d92e4cau, 0x72ac4376402fbb0eu,
    0x75efb30bc8eb07abu, 0x0446d256cd192b49u, 0x5e595c096d88d2efu, 0x1d0575123dadbc3au, 0x4b7ab0078ad3dbf2u, 0x4a6ac40e97be302fu,
    0x78c44cd8de1fc650u, 0x771139b0f2c9e6b1u, 0x609d0a4718196b73u, 0x78da948d8f07ebc1u, 0x4d4a6e9f467abc5cu, 0x60aedd3e0c065634u,
    0x7baa4a9870c46094u, 0x344afb9679a3bd20u, 0x62eea2138d69e6ddu, 0x103bfc78614fca80u, 0x4f254e760abb1f17u, 0x26966393810ca200u,
    0x7ea21723445e9825u, 0x2423d2859b476999u, 0x654e78e9037ee01du, 0x69b642047c392148u, 0x510b93ed9c658017u, 0x6e2b680396941aa0u,
    0x40d60ff149eaccdfu, 0x71bc53361210154du, 0x67bce64edcaae166u, 0x1c6085235019bbaeu, 0x52fd850be3bbe784u, 0x7d1a041c40149625u,
    0x42646a6fe9631f9du, 0x4a7b367d0010781du, 0x6a3a43e642383295u, 0x5d91f0c8001a59c8u, 0x54fb698501c68edeu, 0x17a7f3d3334847d4u,
    0x43fc546a67d20be4u, 0x79532975c2a03976u, 0x6cc6ed770c83463bu, 0x0eeb75893766c256u, 0x57058ac5a39c382fu, 0x25892ad42c523512u,
    0x459e089e1c7cf9bfu, 0x37a0ef102374f742u, 0x6f6340fcfa618f98u, 0x59017e8038bb2536u, 0x591c33fd951ad946u, 0x7a67986693c8ea91u,
    0x4749c33144157a9fu, 0x151fad1edca0bba8u, 0x720f9eb539bbf765u, 0x0832ae97c76792a5u, 0x5b3fb22a94965f84u, 0x068ef21305ec7551u,
    0x48ffc1bbaa11e603u, 0x1ed8c1a8d189f774u, 0x74cc692c434fd66bu, 0x4af4690e1c0ff253u, 0x5d705423690cab89u, 0x225d20d816732843u,
    0x4ac0434f873d5607u, 0x35174d79ab8f5369u, 0x779a054c0b955672u, 0x21bee25c45b21f0eu, 0x5fae6aa33c77785bu, 0x3498b5169e2818d8u,
    0x4c8b888296c5f9e2u, 0x5d46f7454b534713u, 0x7a78da6a8ad65c9du, 0x7ba4bed545520b52u, 0x61fa48553bdeb07eu, 0x2fb6ff110441a2a8u,
    0x4e61d37763188d31u, 0x72f8cc0d9d014eedu, 0x7d6952589e8daeb6u, 0x1e5ae015c80217e1u, 0x645441e07ed7bef8u, 0x1848b344a001acb4u,
    0x504367e6cbdfcbf9u, 0x603a2903b3348a2au, 0x4035ecb8a3196ffbu, 0x002e873628f6d4eeu, 0x66bcadf43828b32bu, 0x19e40b89db2487e3u,
    0x52308b29c686f5bcu, 0x14b66fa17c1d3983u, 0x41c06f549ed25e30u, 0x1091f2e7967dc79cu, 0x6933e554315096b3u, 0x341cb7d8f0c93f5fu,
    0x542984435aa6def5u, 0x767d5fe0c0a0ff80u, 0x435469cf7bb8b25eu, 0x2b977fe70080cc66u, 0x6bba42e592c11d63u, 0x5f58cca4cd9ae0a3u,
    0x562e9beadbcdb11cu, 0x4c470a1d7148b3b6u, 0x44f216557ca48db0u, 0x3d05a1b1276d5c92u, 0x6e5023bbfaa0e2b3u, 0x7b3c35e83f1560e9u,
    0x58401c96621a4ef6u, 0x2f635e5365aab3edu, 0x4699b0784e7b725eu, 0x591c4b75eaeef658u, 0x70f5e726e3f8b6fdu, 0x74fa125644b18a26u,
    0x5a5e5285832d5f31u, 0x43fb41de9d5ad4ebu, 0x484b75379c244c27u, 0x4ffc34b2177bdd89u, 0x73abeebf603a1372u, 0x4cc6bab68bf96274u,
    0x5c898bcc4cfb42c2u, 0x0a38955ed6611b90u, 0x4a07a309d72f689bu, 0x21c6dde5784dafa7u, 0x76729e762518a75eu, 0x693e2fd58d49190bu,
    0x5ec2185e8413b918u, 0x5431bfde0aa0e0d5u, 0x4bce79e536762dadu, 0x29c1664b3bb3e711u, 0x794a5ca1f0bd15e2u, 0x0f9bd6dec5eca4e8u,
    0x61084a1b26fdab1bu, 0x2616457f04bd50bau, 0x4da03b48ebfe227cu, 0x1e783798d09773c8u, 0x7c33920e46636a60u, 0x30c058f480f252d9u,
    0x635c74d8384f884du, 0x0d66ad9067284247u, 0x4f7d2a469372d370u, 0x711ef14052869b6cu, 0x7f2eaa0a85848581u, 0x34fe4ecd50d75f14u,
    0x65beee6ed136d134u, 0x2a650bd773df7f43u, 0x51658b8bda9240f6u, 0x551da312c319329cu, 0x411e093caedb672bu, 0x5db14f4235adc217u,
    0x68300ec77e2bd845u, 0x7c4ee536bc49368au, 0x5359a56c64efe037u, 0x7d0bea92303a9208u, 0x42ae1df050bfe693u, 0x173cbba8269541a0u,
    0x6ab02fe6e79970ebu, 0x3ec792a6a422029au, 0x5559bfebec7ac0bcu, 0x3239421ee9b4cee1u, 0x4447ccbcbd2f0096u, 0x5b6101b25490a581u,
    0x6d3fadfac84b3424u, 0x2bce691d541aa268u, 0x576624c8a03c29b6u, 0x563eba7ddce21b87u, 0x45eb50a08030215eu, 0x78322ecb171b4939u,
    0x6fdee76733803564u, 0x59e9e47824f87527u, 0x597f1f85c2ccf783u, 0x6187e9f9b72d2a86u, 0x4798e6049bd72c69u, 0x346cbb2e2c242205u,
    0x728e3cd42c8b7a42u, 0x20adf849e039d007u, 0x5ba4fd768a092e9bu, 0x33be603b19c7d99fu, 0x4950cac53b3a8bafu, 0x42feb3627b0647b3u,
    0x754e113b91f745e5u, 0x5197856a5e7072b8u, 0x5dd80dc941929e51u, 0x27ac6abb7ec05bc6u, 0x4b133e3a9adbb1dau, 0x52f05562cbcd1638u,
    0x781ec9f75e2c4fc4u, 0x1e4d556adfae89f3u, 0x6018a192b1bd0c9cu, 0x7ea444557fbed4c3u, 0x4ce0814227ca707du, 0x4bb69d1132ff109cu,
    0x7b00ced03faa4d95u, 0x5f8a94e851981a93u, 0x62670bd9cc883e11u, 0x32d543ed0e134875u, 0x4eb8d647d6d364dau, 0x5bddcff0d80f6d2bu,
    0x7df48a0c8aebd491u, 0x12fc7fe7c018aeabu, 0x64c3a1a3a25643a7u, 0x28c9ffec99ad5889u, 0x509c814fb511cfb9u, 0x0707fff07af113a1u,
    0x407d343fc40e3fc7u, 0x1f39998d2f2742e7u, 0x672eb9ffa016cc71u, 0x7ec28f484b7204a4u, 0x528bc7ffb345705bu, 0x189ba5d36f8e6a1du,
    0x42096ccc8f6ac048u, 0x7a161e42bfa521b1u, 0x69a8ae1418aacd41u, 0x435696d132a1cf81u, 0x5486f1a9ad557101u, 0x1c454574288172ceu,
    0x439f27baf1112734u, 0x169dd129ba0128a5u, 0x6c31d92b1b4ea520u, 0x242fb50f9001daa1u, 0x568e4755af721db3u, 0x368c90d940017bb4u,
    0x453e9f77bf8e7e29u, 0x120a0d7a999ac95du, 0x6eca98bf98e3fd0eu, 0x50101590f5c47561u, 0x58a213cc7a4ffda5u, 0x26734473f7d05de8u,
    0x46e80fd6c83ffe1du, 0x6b8f69f65fd9e4b9u, 0x71734c8ad9fffcfcu, 0x45b24323cc8fd45cu, 0x5ac2a3a247fffd96u, 0x6af502830a0ca9e3u,
    0x489bb61b6ccccadfu, 0x08c402026e7087e9u, 0x742c569247ae1164u, 0x746cd003e3e73fdbu, 0x5cf04541d2f1a783u, 0x76bd73364fec3315u,
    0x4a59d101758e1f9cu, 0x5efdf5c50cbcf5abu, 0x76f61b3588e365c7u, 0x4b2fefa1adfb22abu, 0x5f2b48f7a0b5eb06u, 0x08f3261af195b555u,
    0x4c22a0c61a2b226bu, 0x20c284e25ade2aabu, 0x79d1013cf6ab6a45u, 0x1ad0d49d5e304444u, 0x617400fd9222bb6au, 0x48a7107de4f369d0u,
    0x4df6673141b562bbu, 0x53b8d9fe50c2bb0du, 0x7cbd71e869223792u, 0x52c15cca1ad12b48u, 0x63cac186ba81c60eu, 0x75677d6e7bda8906u,
    0x4fd5679efb9b04d8u, 0x5dec645863153a6cu, 0x7fbbd8fe5f5e6e27u, 0x497a3a2704eec3dfu,
};

static uint64_t gs_fd_mulhi(uint64_t a, uint64_t b) {
#if GS_HAVE_U128
    return gs_mulhi_u64(a, b);
#else
    uint64_t al = (uint32_t)a, ah = a >> 32, bl = (uint32_t)b, bh = b >> 32;
    uint64_t m = ah * bl + ((al * bl) >> 32);
    uint64_t n = al * bh + (uint32_t)m;
    return ah * bh + (m >> 32) + (n >> 32);
#endif
}

/* floor(g * cp / 2^127) for g = g1 * 2^63 + g0, with its low bit set if the
   rest is not zero. */
static uint64_t gs_fd_rop(uint64_t g1, uint64_t g0, uint64_t cp) {
    uint64_t x1 = gs_fd_mulhi(g0, cp), y0 = g1 * cp, y1 = gs_fd_mulhi(g1, cp);
    uint64_t z = (y0 >> 1) + x1;
    return (y1 + (z >> 63)) | (((z & 0x7FFFFFFFFFFFFFFFull) + 0x7FFFFFFFFFFFFFFFull) >> 63);
}

/* The shortest digits of f * 2^e (f > 0) as a float of `bits` significant
   bits and least exponent emin, into dig; returns their count and sets *k
   so that the value they spell is 0.d1d2... * 10^*k. Of the spellings that
   read back as the value, the fewest digits, then the nearest, and of two
   as near the even one. Reading rounds a tie to the even significand, so the
   interval includes its ends when f is even. */
static int gs_float_digits(uint64_t f, int e, int bits, int emin, char *dig, int *k) {
    uint64_t cb = f << 2, cbl = cb - 2, cbr = cb + 2, vb, vbl, vbr, s, t, r, sp10, tp10;
    int out = (int)(f & 1), kk = (int)(((int64_t)e * 661971961083) >> 41), h, n, i;
    uint8_t raw[24];
    if (f == (uint64_t)1 << (bits - 1) && e > emin) {
        /* Below a power of two the gap to the next float down is half the gap up. */
        cbl = cb - 1;
        kk = (int)(((int64_t)e * 661971961083 - 274743187321) >> 41);
    }
    h = e + (((-kk) * 108853) >> 15) + 2;
    {
        const uint64_t *g = gs_g10 + 2 * (kk + 324);
        vb = gs_fd_rop(g[0], g[1], cb << h);
        vbl = gs_fd_rop(g[0], g[1], cbl << h);
        vbr = gs_fd_rop(g[0], g[1], cbr << h);
    }
    s = vb >> 2;
    sp10 = s / 10 * 10;
    tp10 = sp10 + 10;
    if ((vbl + out <= sp10 << 2) != ((tp10 << 2) + out <= vbr)) {
        r = vbl + out <= sp10 << 2 ? sp10 : tp10;
    } else {
        t = s + 1;
        if ((vbl + out <= s << 2) != ((t << 2) + out <= vbr)) {
            r = vbl + out <= s << 2 ? s : t;
        } else {
            /* Both read back: the nearer, and of two as near the even one. */
            int64_t cmp = (int64_t)(vb - ((s + t) << 1));
            r = cmp < 0 || (cmp == 0 && !(s & 1)) ? s : t;
        }
    }
    n = (int)gs_fmt_u64(raw, r);
    *k = n + kk;
    while (raw[n - 1] == '0') n--;
    for (i = 0; i < n; i++) dig[i] = (char)raw[i];
    return n;
}

/* The text of a finite float from its fields: the sign, the significand
   without its implicit bit and the biased exponent, for a type of `bits`
   significant bits and least exponent emin. The digits are laid out as C's
   %g lays them out at a precision of max(15, digits): in exponent form, with
   at least two exponent digits, below 1e-4 or from that power of ten up. */
static int64_t gs_fmt_float(uint8_t *dst, int neg, uint64_t frac, int bexp, int bits,
                            int emin) {
    char dig[20], *p = (char *)dst;
    int k, n, x, i;
    if (neg) *p++ = '-';
    if (!frac && !bexp) {
        memcpy(p, "0.0", 3);
        return p + 3 - (char *)dst;
    }
    n = gs_float_digits(bexp ? frac | (uint64_t)1 << (bits - 1) : frac,
                        (bexp ? bexp - 1 : 0) + emin, bits, emin, dig, &k);
    x = k - 1;
    if (x < -4 || x >= (n > 15 ? n : 15)) {
        *p++ = dig[0];
        if (n > 1) *p++ = '.';
        for (i = 1; i < n; i++) *p++ = dig[i];
        *p++ = 'e';
        *p++ = x < 0 ? '-' : '+';
        if (x < 0) x = -x;
        if (x >= 100) *p++ = (char)('0' + x / 100);
        *p++ = (char)('0' + x / 10 % 10);
        *p++ = (char)('0' + x % 10);
    } else if (x < 0) {
        *p++ = '0';
        *p++ = '.';
        for (i = -1; i > x; i--) *p++ = '0';
        for (i = 0; i < n; i++) *p++ = dig[i];
    } else {
        for (i = 0; i < n || i <= x; i++) {
            if (i == x + 1) *p++ = '.';
            *p++ = i < n ? dig[i] : '0';
        }
        /* A whole number still reads as a float: 1.0, not 1. */
        if (n <= x + 1) {
            *p++ = '.';
            *p++ = '0';
        }
    }
    return p - (char *)dst;
}

GS_API int64_t gs_fmt_f64(uint8_t *dst, double v) {
    uint64_t b;
    /* C libraries disagree here (msvcrt, which tcc uses on Windows, writes
       1.#INF and -1.#IND; others give a NaN's sign bit, which depends on
       the CPU that made it), so these are spelled by the runtime. */
    if (v != v) { memcpy(dst, "nan", 3); return 3; }
    if (isinf(v)) {
        if (v > 0) { memcpy(dst, "inf", 3); return 3; }
        memcpy(dst, "-inf", 4);
        return 4;
    }
    memcpy(&b, &v, sizeof b);
    return gs_fmt_float(dst, (int)(b >> 63), b & (((uint64_t)1 << 52) - 1),
                        (int)(b >> 52) & 0x7FF, 53, -1074);
}

/* The digits are the f32's own, laid out as an f64's are, so 0.1 as an f32
   prints as 0.1, not as the digits of the f64 it widens to. */
GS_API int64_t gs_fmt_f32(uint8_t *dst, float v) {
    double d = v;
    uint32_t b;
    if (d != d || isinf(d)) return gs_fmt_f64(dst, d);
    memcpy(&b, &v, sizeof b);
    return gs_fmt_float(dst, (int)(b >> 31), b & 0x7FFFFF, (int)(b >> 23) & 0xFF, 24, -149);
}

GS_API int64_t gs_fmt_bool(uint8_t *dst, int64_t v) {
    memcpy(dst, v ? "true" : "false", v ? 4 : 5);
    return v ? 4 : 5;
}

GS_API int64_t gs_fmt_quoted(uint8_t *dst, const uint8_t *s, int64_t n) {
    uint8_t *d = dst;
    *d++ = '"';
    for (int64_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        switch (c) {
            case '"': *d++ = '\\'; *d++ = '"'; break;
            case '\\': *d++ = '\\'; *d++ = '\\'; break;
            case '\n': *d++ = '\\'; *d++ = 'n'; break;
            case '\r': *d++ = '\\'; *d++ = 'r'; break;
            case '\t': *d++ = '\\'; *d++ = 't'; break;
            default: *d++ = c; break;
        }
    }
    *d++ = '"';
    return (int64_t)(d - dst);
}

/* stdout is unbuffered (gs_rt_start): each print is this one write. */
GS_API void gs_out_bytes(const uint8_t *p, int64_t len) { fwrite(p, 1, (size_t)len, stdout); }
GS_API void gs_err_bytes(const uint8_t *p, int64_t len) { fwrite(p, 1, (size_t)len, stderr); }

/* Host-side per-thread program state for TinyCC JIT / separate-runtime builds. */
static GS_TLS gs_prog_tls gs_prog_tls_slot;
GS_API gs_prog_tls *gs_tls_state(void) { return &gs_prog_tls_slot; }

/* Hardware 3-way interleaved SSE4.2 crc32q + PCLMULQDQ combine (plus ARM64 ACLE
   __crc32cd and race-free slice-by-4 Castagnoli fallback). */
#if defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && !defined(__TINYC__)
#include <arm_acle.h>
#endif

static uint32_t gs_crc32c_tbl[4][256];
static uint32_t gs_crc32_ieee_tbl[4][256];

static void gs_crc32_tbl_init_poly(uint32_t tbl[4][256], uint32_t poly) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (poly & (0u - (c & 1u)));
        tbl[0][i] = c;
    }
    for (int t = 1; t < 4; t++) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t v = tbl[t - 1][i];
            tbl[t][i] = tbl[0][v & 0xFFu] ^ (v >> 8);
        }
    }
}

static void gs_crc32c_tbl_init(void) {
    gs_crc32_tbl_init_poly(gs_crc32c_tbl, 0x82F63B78u);
    gs_crc32_tbl_init_poly(gs_crc32_ieee_tbl, 0xEDB88320u);
}

/* Race-free one-time init for both gs_rt_start() and callers before it (e.g. --shared libs). */
#if defined(_MSC_VER) && !defined(__GNUC__) && !defined(__clang__) && !defined(__TINYC__)
static inline int gs_hw_load_inited(const volatile int *p) {
#if defined(_M_ARM64) || defined(_M_ARM64EC)
    return (int)__ldar32((const volatile unsigned int *)p);
#elif defined(_M_X64)
    int v = __iso_volatile_load32(p);
    _ReadWriteBarrier();
    return v;
#else
    return (int)_InterlockedOr((volatile long *)p, 0);
#endif
}
#endif

static volatile int gs_crc_inited = 0;
static void gs_crc_ensure_init(void) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    if (GS_LIKELY(__atomic_load_n(&gs_crc_inited, __ATOMIC_ACQUIRE) == 2)) return;
    int expected = 0;
    if (__atomic_compare_exchange_n(&gs_crc_inited, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        gs_crc32c_tbl_init();
        __atomic_store_n(&gs_crc_inited, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&gs_crc_inited, __ATOMIC_ACQUIRE) != 2) gs_cpu_pause();
    }
#elif defined(_MSC_VER) && !defined(__TINYC__)
    if (GS_LIKELY(gs_hw_load_inited(&gs_crc_inited) == 2)) return;
    if (_InterlockedCompareExchange((volatile long *)&gs_crc_inited, 1, 0) == 0) {
        gs_crc32c_tbl_init();
        _InterlockedExchange((volatile long *)&gs_crc_inited, 2);
    } else {
        while (gs_hw_load_inited(&gs_crc_inited) != 2) gs_cpu_pause();
    }
#else
    if (!gs_crc_inited) {
        gs_crc32c_tbl_init();
        gs_crc_inited = 2;
    }
#endif
}

static void gs_hw_ensure_init(void) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    if (GS_LIKELY(__atomic_load_n(&gs_hw_inited, __ATOMIC_ACQUIRE) == 2)) return;
    int expected = 0;
    if (__atomic_compare_exchange_n(&gs_hw_inited, &expected, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        gs_cpu_nt = (gs_hw_caps() & GS_CAP_NT) != 0;
        gs_scan_init();
        __atomic_store_n(&gs_hw_inited, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&gs_hw_inited, __ATOMIC_ACQUIRE) != 2) gs_cpu_pause();
    }
#elif defined(_MSC_VER) && !defined(__TINYC__)
    if (GS_LIKELY(gs_hw_load_inited(&gs_hw_inited) == 2)) return;
    if (_InterlockedCompareExchange((volatile long *)&gs_hw_inited, 1, 0) == 0) {
        gs_cpu_nt = (gs_hw_caps() & GS_CAP_NT) != 0;
        gs_scan_init();
        _InterlockedExchange((volatile long *)&gs_hw_inited, 2);
    } else {
        while (gs_hw_load_inited(&gs_hw_inited) != 2) gs_cpu_pause();
    }
#else
    if (!gs_hw_inited) {
        gs_cpu_nt = (gs_hw_caps() & GS_CAP_NT) != 0;
        gs_scan_init();
        gs_hw_inited = 2;
    }
#endif
}

static uint32_t gs_crc32_sw_tbl(uint32_t tbl[4][256], uint32_t crc, const uint8_t *p, int64_t n) {
    gs_crc_ensure_init();
    int64_t i = 0;
    while (i + 4 <= n) {
        uint32_t w;
        memcpy(&w, p + i, 4);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        w = __builtin_bswap32(w);
#endif
        w ^= crc;
        crc = tbl[3][w & 0xFFu]
            ^ tbl[2][(w >> 8) & 0xFFu]
            ^ tbl[1][(w >> 16) & 0xFFu]
            ^ tbl[0][(w >> 24) & 0xFFu];
        i += 4;
    }
    while (i < n) {
        crc = tbl[0][(crc ^ p[i]) & 0xFFu] ^ (crc >> 8);
        i++;
    }
    return crc;
}

static uint32_t gs_crc32c_sw(uint32_t crc, const uint8_t *p, int64_t n) {
    return gs_crc32_sw_tbl(gs_crc32c_tbl, crc, p, n);
}

#if defined(GS_SCAN_SSE2)
static GS_SSE42 uint32_t gs_crc32c_sse42_1way(uint32_t crc, const uint8_t *p, int64_t n) {
    uint64_t c = crc;
    while (n >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        c = _mm_crc32_u64(c, w);
        p += 8;
        n -= 8;
    }
    while (n > 0) {
        c = _mm_crc32_u8((uint32_t)c, *p++);
        n--;
    }
    return (uint32_t)c;
}

static GS_CRC_PCLMUL_INLINE uint64_t gs_crc32c_3way_block(
    uint64_t c0, const uint8_t *p, int blk, uint64_t k_long, uint64_t k_short) {
    uint64_t c1 = 0, c2 = 0;
    const uint8_t *p1 = p + blk, *p2 = p + 2 * blk;
    for (int i = 0; i < blk; i += 8) {
        uint64_t w0, w1, w2;
        memcpy(&w0, p + i, 8);
        memcpy(&w1, p1 + i, 8);
        memcpy(&w2, p2 + i, 8);
        c0 = _mm_crc32_u64(c0, w0);
        c1 = _mm_crc32_u64(c1, w1);
        c2 = _mm_crc32_u64(c2, w2);
    }
    uint64_t m0 = (uint64_t)_mm_cvtsi128_si64(
        _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)c0), _mm_cvtsi64_si128((long long)k_long), 0x00));
    uint64_t m1 = (uint64_t)_mm_cvtsi128_si64(
        _mm_clmulepi64_si128(_mm_cvtsi64_si128((long long)c1), _mm_cvtsi64_si128((long long)k_short), 0x00));
    return _mm_crc32_u64(0, m0) ^ _mm_crc32_u64(0, m1) ^ c2;
}

static GS_CRC_PCLMUL uint32_t gs_crc32c_sse42_3way(uint32_t crc, const uint8_t *p, int64_t n) {
    uint64_t c = crc;
    while (n >= 3072) {
        c = gs_crc32c_3way_block(c, p, 1024, 0x1a0f717c4ULL, 0x170076faULL);
        p += 3072;
        n -= 3072;
    }
    while (n >= 768) {
        c = gs_crc32c_3way_block(c, p, 256, 0xdd7e3b0cULL, 0xb9e02b86ULL);
        p += 768;
        n -= 768;
    }
    return gs_crc32c_sse42_1way((uint32_t)c, p, n);
}

/* 4-way 128-bit (64 B/iter) PCLMULQDQ folding for IEEE 802.3 CRC-32 (0xEDB88320). */
static GS_CRC_PCLMUL uint32_t gs_crc32_ieee_pclmul(uint32_t crc, const uint8_t *p, int64_t n) {
    __m128i x0 = _mm_loadu_si128((const __m128i *)(p + 0));
    __m128i x1 = _mm_loadu_si128((const __m128i *)(p + 16));
    __m128i x2 = _mm_loadu_si128((const __m128i *)(p + 32));
    __m128i x3 = _mm_loadu_si128((const __m128i *)(p + 48));
    x0 = _mm_xor_si128(x0, _mm_cvtsi32_si128((int)crc));
    p += 64;
    n -= 64;

    const __m128i k512 = _mm_set_epi64x((long long)0x1c6e41596ULL, (long long)0x154442bd4ULL);
    while (n >= 64) {
        __m128i t0 = _mm_clmulepi64_si128(x0, k512, 0x00);
        __m128i t1 = _mm_clmulepi64_si128(x1, k512, 0x00);
        __m128i t2 = _mm_clmulepi64_si128(x2, k512, 0x00);
        __m128i t3 = _mm_clmulepi64_si128(x3, k512, 0x00);
        x0 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k512, 0x11), t0),
                           _mm_loadu_si128((const __m128i *)(p + 0)));
        x1 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1, k512, 0x11), t1),
                           _mm_loadu_si128((const __m128i *)(p + 16)));
        x2 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2, k512, 0x11), t2),
                           _mm_loadu_si128((const __m128i *)(p + 32)));
        x3 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x3, k512, 0x11), t3),
                           _mm_loadu_si128((const __m128i *)(p + 48)));
        p += 64;
        n -= 64;
    }

    const __m128i k128 = _mm_set_epi64x((long long)0x0ccaa009eULL, (long long)0x1751997d0ULL);
    x1 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x0, k128, 0x00),
                                     _mm_clmulepi64_si128(x0, k128, 0x11)), x1);
    x2 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x1, k128, 0x00),
                                     _mm_clmulepi64_si128(x1, k128, 0x11)), x2);
    x3 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x2, k128, 0x00),
                                     _mm_clmulepi64_si128(x2, k128, 0x11)), x3);

    while (n >= 16) {
        x3 = _mm_xor_si128(_mm_xor_si128(_mm_clmulepi64_si128(x3, k128, 0x00),
                                         _mm_clmulepi64_si128(x3, k128, 0x11)),
                           _mm_loadu_si128((const __m128i *)p));
        p += 16;
        n -= 16;
    }

    const __m128i mask32 = _mm_set_epi32(0, 0, 0, -1);
    __m128i r = _mm_xor_si128(_mm_clmulepi64_si128(x3, k128, 0x10), _mm_srli_si128(x3, 8));
    const __m128i k64 = _mm_cvtsi64_si128((long long)0x163cd6124ULL);
    r = _mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(r, mask32), k64, 0x00), _mm_srli_si128(r, 4));

    const __m128i kbar = _mm_set_epi64x((long long)0x1db710641ULL, (long long)0x1f7011641ULL);
    __m128i q = _mm_clmulepi64_si128(_mm_and_si128(r, mask32), kbar, 0x00);
    __m128i p2 = _mm_clmulepi64_si128(_mm_and_si128(q, mask32), kbar, 0x10);
    uint32_t res = (uint32_t)_mm_extract_epi32(_mm_xor_si128(r, p2), 1);
    return (n > 0) ? gs_crc32_sw_tbl(gs_crc32_ieee_tbl, res, p, n) : res;
}

#ifdef GS_SCAN_AVX2
static GS_AVX2 void gs_copy_nt_avx2(uint8_t *dst, const uint8_t *src, int64_t n) {
    /* 64B cache-line alignment eliminates Zen 2 partial-WC split-line penalty (-11%). */
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        memcpy(dst, src, (size_t)mis);
        dst += mis;
        src += mis;
        n -= (int64_t)mis;
    }
    while (n >= 128) {
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(src + 0));
        __m256i v1 = _mm256_loadu_si256((const __m256i *)(src + 32));
        __m256i v2 = _mm256_loadu_si256((const __m256i *)(src + 64));
        __m256i v3 = _mm256_loadu_si256((const __m256i *)(src + 96));
        _mm256_stream_si256((__m256i *)(dst + 0), v0);
        _mm256_stream_si256((__m256i *)(dst + 32), v1);
        _mm256_stream_si256((__m256i *)(dst + 64), v2);
        _mm256_stream_si256((__m256i *)(dst + 96), v3);
        dst += 128;
        src += 128;
        n -= 128;
    }
    while (n >= 32) {
        _mm256_stream_si256((__m256i *)dst, _mm256_loadu_si256((const __m256i *)src));
        dst += 32;
        src += 32;
        n -= 32;
    }
    _mm_sfence();
    GS_AVX2_END();
    if (n > 0) memcpy(dst, src, (size_t)n);
}

static GS_AVX2 void gs_zero_nt_avx2(uint8_t *dst, int64_t n) {
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        gs_volatile_zero(dst, (int64_t)mis);
        dst += mis;
        n -= (int64_t)mis;
    }
    __m256i z = _mm256_setzero_si256();
    while (n >= 128) {
        _mm256_stream_si256((__m256i *)(dst + 0), z);
        _mm256_stream_si256((__m256i *)(dst + 32), z);
        _mm256_stream_si256((__m256i *)(dst + 64), z);
        _mm256_stream_si256((__m256i *)(dst + 96), z);
        dst += 128;
        n -= 128;
    }
    while (n >= 32) {
        _mm256_stream_si256((__m256i *)dst, z);
        dst += 32;
        n -= 32;
    }
    _mm_sfence();
    GS_AVX2_END();
    if (n > 0) gs_volatile_zero(dst, n);
}
#endif

static void gs_copy_nt_sse2(uint8_t *dst, const uint8_t *src, int64_t n) {
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        memcpy(dst, src, (size_t)mis);
        dst += mis;
        src += mis;
        n -= (int64_t)mis;
    }
    while (n >= 64) {
        __m128i v0 = _mm_loadu_si128((const __m128i *)(src + 0));
        __m128i v1 = _mm_loadu_si128((const __m128i *)(src + 16));
        __m128i v2 = _mm_loadu_si128((const __m128i *)(src + 32));
        __m128i v3 = _mm_loadu_si128((const __m128i *)(src + 48));
        _mm_stream_si128((__m128i *)(dst + 0), v0);
        _mm_stream_si128((__m128i *)(dst + 16), v1);
        _mm_stream_si128((__m128i *)(dst + 32), v2);
        _mm_stream_si128((__m128i *)(dst + 48), v3);
        dst += 64;
        src += 64;
        n -= 64;
    }
    while (n >= 16) {
        _mm_stream_si128((__m128i *)dst, _mm_loadu_si128((const __m128i *)src));
        dst += 16;
        src += 16;
        n -= 16;
    }
    _mm_sfence();
    if (n > 0) memcpy(dst, src, (size_t)n);
}

static void gs_zero_nt_sse2(uint8_t *dst, int64_t n) {
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        gs_volatile_zero(dst, (int64_t)mis);
        dst += mis;
        n -= (int64_t)mis;
    }
    __m128i z = _mm_setzero_si128();
    while (n >= 64) {
        _mm_stream_si128((__m128i *)(dst + 0), z);
        _mm_stream_si128((__m128i *)(dst + 16), z);
        _mm_stream_si128((__m128i *)(dst + 32), z);
        _mm_stream_si128((__m128i *)(dst + 48), z);
        dst += 64;
        n -= 64;
    }
    while (n >= 16) {
        _mm_stream_si128((__m128i *)dst, z);
        dst += 16;
        n -= 16;
    }
    _mm_sfence();
    if (n > 0) gs_volatile_zero(dst, n);
}
#elif !defined(__TINYC__) && defined(__aarch64__) && !defined(_MSC_VER)
static void gs_copy_nt_arm64(uint8_t *dst, const uint8_t *src, int64_t n) {
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        memcpy(dst, src, (size_t)mis);
        dst += mis;
        src += mis;
        n -= (int64_t)mis;
    }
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
            "stnp %6, %7, [%8, #48]"
            :: "r"(w0), "r"(w1), "r"(w2), "r"(w3), "r"(w4), "r"(w5), "r"(w6), "r"(w7), "r"(dst)
            : "memory");
        dst += 64;
        src += 64;
        n -= 64;
    }
    __asm__ __volatile__("dmb ishst" ::: "memory");
    if (n > 0) memcpy(dst, src, (size_t)n);
}

static void gs_zero_nt_arm64(uint8_t *dst, int64_t n) {
    uintptr_t mis = (-(uintptr_t)dst) & 63u;
    if (mis) {
        gs_volatile_zero(dst, (int64_t)mis);
        dst += mis;
        n -= (int64_t)mis;
    }
    while (n >= 64) {
        __asm__ __volatile__(
            "stnp xzr, xzr, [%0]\n\t"
            "stnp xzr, xzr, [%0, #16]\n\t"
            "stnp xzr, xzr, [%0, #32]\n\t"
            "stnp xzr, xzr, [%0, #48]"
            :: "r"(dst) : "memory");
        dst += 64;
        n -= 64;
    }
    __asm__ __volatile__("dmb ishst" ::: "memory");
    if (n > 0) gs_volatile_zero(dst, n);
}
#endif

GS_API uint32_t gs_crc32c_bytes(uint32_t init_crc, const uint8_t *p, int64_t n) {
    if (n <= 0) return init_crc;
    gs_hw_ensure_init();
    uint32_t c = ~init_crc;
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_sse42) {
        c = (gs_cpu_pclmul && n >= 768) ? gs_crc32c_sse42_3way(c, p, n)
                                        : gs_crc32c_sse42_1way(c, p, n);
        return ~c;
    }
#elif defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && !defined(__TINYC__)
    while (n >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        w = __builtin_bswap64(w);
#endif
        c = __crc32cd(c, w);
        p += 8;
        n -= 8;
    }
    while (n > 0) {
        c = __crc32cb(c, *p++);
        n--;
    }
    return ~c;
#endif
    return ~gs_crc32c_sw(c, p, n);
}

GS_API uint32_t gs_crc32_ieee_bytes(uint32_t init_crc, const uint8_t *p, int64_t n) {
    if (n <= 0) return init_crc;
    gs_hw_ensure_init();
    uint32_t c = ~init_crc;
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_pclmul && gs_cpu_sse42 && n >= 64) {
        return ~gs_crc32_ieee_pclmul(c, p, n);
    }
#elif defined(__aarch64__) && defined(__ARM_FEATURE_CRC32) && !defined(__TINYC__)
    while (n >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
        w = __builtin_bswap64(w);
#endif
        c = __crc32d(c, w);
        p += 8;
        n -= 8;
    }
    while (n > 0) {
        c = __crc32b(c, *p++);
        n--;
    }
    return ~c;
#endif
    return ~gs_crc32_sw_tbl(gs_crc32_ieee_tbl, c, p, n);
}

GS_API void gs_copy_nt_bytes(uint8_t *dst, const uint8_t *src, int64_t n) {
    if (n <= 0 || dst == src) return;
    gs_hw_ensure_init();
    /* Dual-silicon verified 256 KiB crossover (kills 28x Intel / 39x Zen 2 small-NT cliff);
       also honor GOOSE_NO_HW=nt|all and fall back to memmove on overlapping spans. */
    uintptr_t du = (uintptr_t)dst, su = (uintptr_t)src, un = (uintptr_t)n;
    if (!gs_cpu_nt || n < 262144 || (du >= su && du - su < un) || (su > du && su - du < un)) {
        memmove(dst, src, (size_t)n);
        return;
    }
#if defined(GS_SCAN_SSE2)
#ifdef GS_SCAN_AVX2
    if (gs_cpu_avx2) {
        gs_copy_nt_avx2(dst, src, n);
        GS_AVX2_END();
        return;
    }
#endif
    gs_copy_nt_sse2(dst, src, n);
#elif !defined(__TINYC__) && defined(__aarch64__) && !defined(_MSC_VER)
    gs_copy_nt_arm64(dst, src, n);
#else
    memcpy(dst, src, (size_t)n);
#endif
}

GS_API void gs_zero_nt_bytes(uint8_t *dst, int64_t n) {
    if (!dst || n <= 0) return;
    gs_hw_ensure_init();
    int done = 0;
    if (gs_cpu_nt && n >= 262144) {
#if defined(GS_SCAN_SSE2)
#ifdef GS_SCAN_AVX2
        if (gs_cpu_avx2) {
            gs_zero_nt_avx2(dst, n);
            GS_AVX2_END();
            done = 1;
        }
#endif
        if (!done) {
            gs_zero_nt_sse2(dst, n);
            done = 1;
        }
#elif !defined(__TINYC__) && defined(__aarch64__) && !defined(_MSC_VER)
        gs_zero_nt_arm64(dst, n);
        done = 1;
#endif
    }
    if (!done) gs_volatile_zero(dst, n);
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __asm__ __volatile__("" : : "r"(dst) : "memory");
#elif defined(_MSC_VER)
    _ReadWriteBarrier();
#endif
}

/* =========================================================================
   54A-HW-CRYPTO-AEAD: SHA-NI, Keyed AES-NI Hash, Triple-Fused NT+AES-CTR+CRC32C
   & 1-Pass Karatsuba PCLMULQDQ NT+AES-128-GCM (100% bit-exact HW == SW parity).
   ========================================================================= */

static const uint32_t gs_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t gs_sha_rotr32(uint32_t x, unsigned n) { return (x >> n) | (x << (32u - n)); }

static inline uint32_t gs_load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void gs_store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}
static inline void gs_store_be64(uint8_t *p, uint64_t v) {
    gs_store_be32(p, (uint32_t)(v >> 32));
    gs_store_be32(p + 4, (uint32_t)v);
}

static void gs_sha256_blocks_sw(uint32_t st[8], const uint8_t *p, int64_t nblocks) {
    uint32_t w[64];
    for (int64_t b = 0; b < nblocks; b++, p += 64) {
        for (int i = 0; i < 16; i++) w[i] = gs_load_be32(p + i * 4);
        for (int i = 16; i < 64; i++) {
            uint32_t s0 = gs_sha_rotr32(w[i - 15], 7) ^ gs_sha_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = gs_sha_rotr32(w[i - 2], 17) ^ gs_sha_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = st[0], bb = st[1], c = st[2], d = st[3];
        uint32_t e = st[4], f = st[5], g = st[6], h = st[7];
        for (int i = 0; i < 64; i++) {
            uint32_t S1 = gs_sha_rotr32(e, 6) ^ gs_sha_rotr32(e, 11) ^ gs_sha_rotr32(e, 25);
            uint32_t ch = (e & f) ^ ((~e) & g);
            uint32_t t1 = h + S1 + ch + gs_sha256_k[i] + w[i];
            uint32_t S0 = gs_sha_rotr32(a, 2) ^ gs_sha_rotr32(a, 13) ^ gs_sha_rotr32(a, 22);
            uint32_t maj = (a & bb) ^ (a & c) ^ (bb & c);
            uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = bb; bb = a; a = t1 + t2;
        }
        st[0] += a; st[1] += bb; st[2] += c; st[3] += d;
        st[4] += e; st[5] += f; st[6] += g; st[7] += h;
    }
    gs_secure_zero(w, sizeof(w));
}

#if defined(GS_SCAN_SSE2)
static GS_SHA_TGT void gs_sha256_blocks_shani(uint32_t st[8], const uint8_t *p, int64_t nblocks) {
    const __m128i shuf = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    __m128i abef = _mm_set_epi32((int)st[0], (int)st[1], (int)st[4], (int)st[5]);
    __m128i cdgh = _mm_set_epi32((int)st[2], (int)st[3], (int)st[6], (int)st[7]);
    for (int64_t b = 0; b < nblocks; b++, p += 64) {
        __m128i abef_s = abef, cdgh_s = cdgh;
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 0)), shuf);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16)), shuf);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 32)), shuf);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 48)), shuf);
        __m128i msg, tmp;
#define GS_SHA_R4(M, IDX) do { \
    msg = _mm_add_epi32((M), _mm_loadu_si128((const __m128i *)(gs_sha256_k + (IDX)))); \
    cdgh = _mm_sha256rnds2_epu32(cdgh, abef, msg); \
    msg = _mm_shuffle_epi32(msg, 0x0E); \
    abef = _mm_sha256rnds2_epu32(abef, cdgh, msg); \
} while (0)
#define GS_SHA_UPD(A, B, C, D) do { \
    A = _mm_sha256msg1_epu32((A), (B)); \
    tmp = _mm_alignr_epi8((D), (C), 4); \
    A = _mm_add_epi32((A), tmp); \
    A = _mm_sha256msg2_epu32((A), (D)); \
} while (0)
        GS_SHA_R4(m0, 0);  GS_SHA_R4(m1, 4);  GS_SHA_R4(m2, 8);  GS_SHA_R4(m3, 12);
        GS_SHA_UPD(m0, m1, m2, m3); GS_SHA_R4(m0, 16);
        GS_SHA_UPD(m1, m2, m3, m0); GS_SHA_R4(m1, 20);
        GS_SHA_UPD(m2, m3, m0, m1); GS_SHA_R4(m2, 24);
        GS_SHA_UPD(m3, m0, m1, m2); GS_SHA_R4(m3, 28);
        GS_SHA_UPD(m0, m1, m2, m3); GS_SHA_R4(m0, 32);
        GS_SHA_UPD(m1, m2, m3, m0); GS_SHA_R4(m1, 36);
        GS_SHA_UPD(m2, m3, m0, m1); GS_SHA_R4(m2, 40);
        GS_SHA_UPD(m3, m0, m1, m2); GS_SHA_R4(m3, 44);
        GS_SHA_UPD(m0, m1, m2, m3); GS_SHA_R4(m0, 48);
        GS_SHA_UPD(m1, m2, m3, m0); GS_SHA_R4(m1, 52);
        GS_SHA_UPD(m2, m3, m0, m1); GS_SHA_R4(m2, 56);
        GS_SHA_UPD(m3, m0, m1, m2); GS_SHA_R4(m3, 60);
#undef GS_SHA_R4
#undef GS_SHA_UPD
        abef = _mm_add_epi32(abef, abef_s);
        cdgh = _mm_add_epi32(cdgh, cdgh_s);
    }
    uint32_t t0[4], t1[4];
    _mm_storeu_si128((__m128i *)t0, abef);
    _mm_storeu_si128((__m128i *)t1, cdgh);
    st[0] = t0[3]; st[1] = t0[2]; st[4] = t0[1]; st[5] = t0[0];
    st[2] = t1[3]; st[3] = t1[2]; st[6] = t1[1]; st[7] = t1[0];
    gs_secure_zero(t0, sizeof(t0));
    gs_secure_zero(t1, sizeof(t1));
}
#endif

GS_API int64_t gs_sha256_blocks_bytes(uint32_t *st, const uint8_t *blocks, int64_t blocks_len) {
    if (!st || !blocks || blocks_len < 64) return 0;
    int64_t nblocks = blocks_len / 64;
    gs_hw_ensure_init();
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_sha && gs_cpu_ssse3) {
        gs_sha256_blocks_shani(st, blocks, nblocks);
        return nblocks;
    }
#endif
    gs_sha256_blocks_sw(st, blocks, nblocks);
    return nblocks;
}

/* Shared FIPS-197 AES S-box powering bit-exact SW fallbacks for gs_aes_hash64, AES-CTR & AES-GCM. */
static const uint8_t gs_aes_sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
};

static inline uint8_t gs_aes_xtime(uint8_t x) {
    return (uint8_t)((x << 1) ^ (uint8_t)((-(int)(x >> 7)) & 0x1b));
}

static void gs_aes_enc_round_sw(uint8_t st[16], const uint8_t rk[16]) {
    static const uint8_t sr[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
    uint8_t t[16];
    for (int i = 0; i < 16; i++) t[i] = gs_aes_sbox[st[sr[i]]];
    for (int c = 0; c < 4; c++) {
        uint8_t a0 = t[c * 4 + 0], a1 = t[c * 4 + 1], a2 = t[c * 4 + 2], a3 = t[c * 4 + 3];
        uint8_t u = a0 ^ a1 ^ a2 ^ a3;
        st[c * 4 + 0] = (uint8_t)(a0 ^ u ^ gs_aes_xtime((uint8_t)(a0 ^ a1)) ^ rk[c * 4 + 0]);
        st[c * 4 + 1] = (uint8_t)(a1 ^ u ^ gs_aes_xtime((uint8_t)(a1 ^ a2)) ^ rk[c * 4 + 1]);
        st[c * 4 + 2] = (uint8_t)(a2 ^ u ^ gs_aes_xtime((uint8_t)(a2 ^ a3)) ^ rk[c * 4 + 2]);
        st[c * 4 + 3] = (uint8_t)(a3 ^ u ^ gs_aes_xtime((uint8_t)(a3 ^ a0)) ^ rk[c * 4 + 3]);
    }
}

static void gs_aes_enc_last_sw(uint8_t st[16], const uint8_t rk[16]) {
    static const uint8_t sr[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
    uint8_t t[16];
    for (int i = 0; i < 16; i++) t[i] = gs_aes_sbox[st[sr[i]]];
    for (int i = 0; i < 16; i++) st[i] = (uint8_t)(t[i] ^ rk[i]);
}

static void gs_aes128_expand_sw(const uint8_t key[16], uint8_t rk[11][16]) {
    static const uint8_t rcon[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };
    memcpy(rk[0], key, 16);
    for (int r = 1; r <= 10; r++) {
        const uint8_t *prev = rk[r - 1];
        uint8_t *cur = rk[r];
        cur[0] = (uint8_t)(prev[0] ^ gs_aes_sbox[prev[13]] ^ rcon[r - 1]);
        cur[1] = (uint8_t)(prev[1] ^ gs_aes_sbox[prev[14]]);
        cur[2] = (uint8_t)(prev[2] ^ gs_aes_sbox[prev[15]]);
        cur[3] = (uint8_t)(prev[3] ^ gs_aes_sbox[prev[12]]);
        for (int i = 4; i < 16; i++) cur[i] = (uint8_t)(prev[i] ^ cur[i - 4]);
    }
}

static void gs_aes128_enc_blk_sw(const uint8_t rk[11][16], const uint8_t in[16], uint8_t out[16]) {
    for (int i = 0; i < 16; i++) out[i] = (uint8_t)(in[i] ^ rk[0][i]);
    for (int r = 1; r < 10; r++) gs_aes_enc_round_sw(out, rk[r]);
    gs_aes_enc_last_sw(out, rk[10]);
}

/* Keyed AES-NI 4-lane universal hash (100% bit-exact HW == SW parity). */
static uint64_t gs_aes_hash64_sw(const uint8_t *p, int64_t n, uint64_t seed0, uint64_t seed1) {
    uint8_t k0[16], s0[16], s1[16], s2[16], s3[16];
    uint64_t c0 = seed0 ^ 0x9e3779b97f4a7c15ULL, c1 = seed1 ^ 0xbf58476d1ce4e5b9ULL;
    uint64_t d0 = c0 ^ 0x94d049bb133111ebULL,    d1 = c1 ^ 0x517cc1b727220a95ULL;
    uint64_t e0 = d0 ^ 0x2545f4914f6cdd1dULL,    e1 = d1 ^ 0xa0761d6478bd642fULL;
    uint64_t f0 = e0 ^ 0xe7037ed1a0b428dbULL,    f1 = e1 ^ 0x8ebc6af09c88c6e3ULL;
    memcpy(k0, &seed0, 8); memcpy(k0 + 8, &seed1, 8);
    memcpy(s0, &c0, 8);    memcpy(s0 + 8, &c1, 8);
    memcpy(s1, &d0, 8);    memcpy(s1 + 8, &d1, 8);
    memcpy(s2, &e0, 8);    memcpy(s2 + 8, &e1, 8);
    memcpy(s3, &f0, 8);    memcpy(s3 + 8, &f1, 8);
    int64_t rem = n;
    while (rem >= 64) {
        gs_aes_enc_round_sw(s0, p + 0);
        gs_aes_enc_round_sw(s1, p + 16);
        gs_aes_enc_round_sw(s2, p + 32);
        gs_aes_enc_round_sw(s3, p + 48);
        p += 64; rem -= 64;
    }
    while (rem >= 16) {
        gs_aes_enc_round_sw(s0, p);
        p += 16; rem -= 16;
    }
    uint8_t tail[16];
    memset(tail, 0, 16);
    if (rem > 0) memcpy(tail, p, (size_t)rem);
    uint64_t nl = (uint64_t)n;
    uint64_t t0, t1;
    memcpy(&t0, tail, 8); memcpy(&t1, tail + 8, 8);
    t0 ^= nl; t1 ^= (nl * 0x9e3779b97f4a7c15ULL);
    memcpy(tail, &t0, 8); memcpy(tail + 8, &t1, 8);
    gs_aes_enc_round_sw(s0, tail);
    gs_aes_enc_round_sw(s0, s1);
    gs_aes_enc_round_sw(s2, s3);
    gs_aes_enc_round_sw(s0, s2);
    gs_aes_enc_round_sw(s0, k0);
    gs_aes_enc_round_sw(s0, k0);
    uint64_t r0, r1;
    memcpy(&r0, s0, 8); memcpy(&r1, s0 + 8, 8);
    return r0 ^ r1;
}

#if defined(GS_SCAN_SSE2)
static GS_AES_TGT uint64_t gs_aes_hash64_hw(const uint8_t *p, int64_t n, uint64_t seed0, uint64_t seed1) {
    uint64_t c0 = seed0 ^ 0x9e3779b97f4a7c15ULL, c1 = seed1 ^ 0xbf58476d1ce4e5b9ULL;
    uint64_t d0 = c0 ^ 0x94d049bb133111ebULL,    d1 = c1 ^ 0x517cc1b727220a95ULL;
    uint64_t e0 = d0 ^ 0x2545f4914f6cdd1dULL,    e1 = d1 ^ 0xa0761d6478bd642fULL;
    uint64_t f0 = e0 ^ 0xe7037ed1a0b428dbULL,    f1 = e1 ^ 0x8ebc6af09c88c6e3ULL;
    __m128i k0 = _mm_set_epi64x((long long)seed1, (long long)seed0);
    __m128i s0 = _mm_set_epi64x((long long)c1, (long long)c0);
    __m128i s1 = _mm_set_epi64x((long long)d1, (long long)d0);
    __m128i s2 = _mm_set_epi64x((long long)e1, (long long)e0);
    __m128i s3 = _mm_set_epi64x((long long)f1, (long long)f0);
    int64_t rem = n;
    while (rem >= 64) {
        s0 = _mm_aesenc_si128(s0, _mm_loadu_si128((const __m128i *)(p + 0)));
        s1 = _mm_aesenc_si128(s1, _mm_loadu_si128((const __m128i *)(p + 16)));
        s2 = _mm_aesenc_si128(s2, _mm_loadu_si128((const __m128i *)(p + 32)));
        s3 = _mm_aesenc_si128(s3, _mm_loadu_si128((const __m128i *)(p + 48)));
        p += 64; rem -= 64;
    }
    while (rem >= 16) {
        s0 = _mm_aesenc_si128(s0, _mm_loadu_si128((const __m128i *)p));
        p += 16; rem -= 16;
    }
    uint8_t tail[16];
    memset(tail, 0, 16);
    if (rem > 0) memcpy(tail, p, (size_t)rem);
    uint64_t nl = (uint64_t)n;
    __m128i tv = _mm_xor_si128(_mm_loadu_si128((const __m128i *)tail),
                               _mm_set_epi64x((long long)(nl * 0x9e3779b97f4a7c15ULL), (long long)nl));
    s0 = _mm_aesenc_si128(s0, tv);
    s0 = _mm_aesenc_si128(s0, s1);
    s2 = _mm_aesenc_si128(s2, s3);
    s0 = _mm_aesenc_si128(s0, s2);
    s0 = _mm_aesenc_si128(s0, k0);
    s0 = _mm_aesenc_si128(s0, k0);
    uint64_t out[2];
    _mm_storeu_si128((__m128i *)out, s0);
    return out[0] ^ out[1];
}
#endif

GS_API uint64_t gs_aes_hash64_bytes(const uint8_t *p, int64_t n, uint64_t seed0, uint64_t seed1) {
    if (!p || n < 0) n = 0;
    gs_hw_ensure_init();
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_aes) return gs_aes_hash64_hw(p, n, seed0, seed1);
#endif
    return gs_aes_hash64_sw(p, n, seed0, seed1);
}

/* Software GF(2^128) GHASH (NIST SP 800-38D bit-exact reference fallback). */
static void gs_ghash_mul_sw(uint8_t x[16], const uint8_t h[16]) {
    uint64_t z0 = 0, z1 = 0;
    uint64_t v0 = ((uint64_t)gs_load_be32(h) << 32) | gs_load_be32(h + 4);
    uint64_t v1 = ((uint64_t)gs_load_be32(h + 8) << 32) | gs_load_be32(h + 12);
    for (int i = 0; i < 16; i++) {
        uint8_t b = x[i];
        for (int bit = 7; bit >= 0; bit--) {
            uint64_t m = 0ULL - (uint64_t)((b >> bit) & 1u);
            z0 ^= v0 & m;
            z1 ^= v1 & m;
            uint64_t lsb = v1 & 1ULL;
            v1 = (v1 >> 1) | (v0 << 63);
            v0 = (v0 >> 1) ^ ((0ULL - lsb) & 0xe100000000000000ULL);
        }
    }
    gs_store_be64(x, z0);
    gs_store_be64(x + 8, z1);
}

static void gs_ghash_update_sw(uint8_t y[16], const uint8_t h[16], const uint8_t *p, int64_t n) {
    while (n >= 16) {
        for (int i = 0; i < 16; i++) y[i] ^= p[i];
        gs_ghash_mul_sw(y, h);
        p += 16; n -= 16;
    }
    if (n > 0) {
        for (int64_t i = 0; i < n; i++) y[i] ^= p[i];
        gs_ghash_mul_sw(y, h);
    }
}

static void gs_aes128_ctr_sw(const uint8_t rk[11][16], const uint8_t nonce12[12], uint32_t ctr,
                             uint8_t *dst, const uint8_t *src, int64_t n) {
    uint8_t cb[16], ks[16];
    memcpy(cb, nonce12, 12);
    while (n > 0) {
        gs_store_be32(cb + 12, ctr++);
        gs_aes128_enc_blk_sw(rk, cb, ks);
        int64_t take = n < 16 ? n : 16;
        for (int64_t i = 0; i < take; i++) dst[i] = (uint8_t)(src[i] ^ ks[i]);
        dst += take; src += take; n -= take;
    }
    gs_secure_zero(ks, sizeof(ks));
}

#if defined(GS_SCAN_SSE2)
static GS_INLINE uint32_t gs_bswap32_u(uint32_t x) {
    return ((x & 0x000000FFu) << 24) | ((x & 0x0000FF00u) << 8) |
           ((x & 0x00FF0000u) >> 8)  | ((x & 0xFF000000u) >> 24);
}

static GS_AES_INLINE __m128i gs_aes128_key_assist(__m128i k, __m128i g) {
    g = _mm_shuffle_epi32(g, 0xFF);
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    k = _mm_xor_si128(k, _mm_slli_si128(k, 4));
    return _mm_xor_si128(k, g);
}

static GS_AES_INLINE void gs_aes128_expand_hw(const uint8_t key[16], __m128i rk[11]) {
    rk[0]  = _mm_loadu_si128((const __m128i *)key);
    rk[1]  = gs_aes128_key_assist(rk[0], _mm_aeskeygenassist_si128(rk[0], 0x01));
    rk[2]  = gs_aes128_key_assist(rk[1], _mm_aeskeygenassist_si128(rk[1], 0x02));
    rk[3]  = gs_aes128_key_assist(rk[2], _mm_aeskeygenassist_si128(rk[2], 0x04));
    rk[4]  = gs_aes128_key_assist(rk[3], _mm_aeskeygenassist_si128(rk[3], 0x08));
    rk[5]  = gs_aes128_key_assist(rk[4], _mm_aeskeygenassist_si128(rk[4], 0x10));
    rk[6]  = gs_aes128_key_assist(rk[5], _mm_aeskeygenassist_si128(rk[5], 0x20));
    rk[7]  = gs_aes128_key_assist(rk[6], _mm_aeskeygenassist_si128(rk[6], 0x40));
    rk[8]  = gs_aes128_key_assist(rk[7], _mm_aeskeygenassist_si128(rk[7], 0x80));
    rk[9]  = gs_aes128_key_assist(rk[8], _mm_aeskeygenassist_si128(rk[8], 0x1b));
    rk[10] = gs_aes128_key_assist(rk[9], _mm_aeskeygenassist_si128(rk[9], 0x36));
}

static GS_AES_INLINE __m128i gs_aes128_enc_hw(const __m128i rk[11], __m128i v) {
    v = _mm_xor_si128(v, rk[0]);
    for (int r = 1; r < 10; r++) v = _mm_aesenc_si128(v, rk[r]);
    return _mm_aesenclast_si128(v, rk[10]);
}

/* Register-only 4-block AES-128-CTR keystream XOR (zero store-to-load forwarding stalls). */
static GS_AES_INLINE void gs_aes128_ctr4_hw(const __m128i rk[11], int n0, int n1, int n2,
                                            uint32_t ctr, const uint8_t *src,
                                            __m128i *o0, __m128i *o1, __m128i *o2, __m128i *o3) {
    __m128i c0 = _mm_xor_si128(_mm_set_epi32((int)gs_bswap32_u(ctr + 0), n2, n1, n0), rk[0]);
    __m128i c1 = _mm_xor_si128(_mm_set_epi32((int)gs_bswap32_u(ctr + 1), n2, n1, n0), rk[0]);
    __m128i c2 = _mm_xor_si128(_mm_set_epi32((int)gs_bswap32_u(ctr + 2), n2, n1, n0), rk[0]);
    __m128i c3 = _mm_xor_si128(_mm_set_epi32((int)gs_bswap32_u(ctr + 3), n2, n1, n0), rk[0]);
    for (int r = 1; r < 10; r++) {
        c0 = _mm_aesenc_si128(c0, rk[r]); c1 = _mm_aesenc_si128(c1, rk[r]);
        c2 = _mm_aesenc_si128(c2, rk[r]); c3 = _mm_aesenc_si128(c3, rk[r]);
    }
    *o0 = _mm_xor_si128(_mm_aesenclast_si128(c0, rk[10]), _mm_loadu_si128((const __m128i *)(src + 0)));
    *o1 = _mm_xor_si128(_mm_aesenclast_si128(c1, rk[10]), _mm_loadu_si128((const __m128i *)(src + 16)));
    *o2 = _mm_xor_si128(_mm_aesenclast_si128(c2, rk[10]), _mm_loadu_si128((const __m128i *)(src + 32)));
    *o3 = _mm_xor_si128(_mm_aesenclast_si128(c3, rk[10]), _mm_loadu_si128((const __m128i *)(src + 48)));
}

/* Gueron Karatsuba PCLMULQDQ reflected GHASH (1-way + 4-way aggregated reduction). */
static GS_AES_GCM_INLINE __m128i gs_ghash_prep_ref_hw(__m128i h) {
    __m128i carry_lo = _mm_srli_epi64(h, 63);
    __m128i sh = _mm_or_si128(_mm_slli_epi64(h, 1), _mm_slli_si128(carry_lo, 8));
    __m128i msb_mask = _mm_srai_epi32(_mm_shuffle_epi32(h, 0xFF), 31);
    __m128i poly = _mm_set_epi64x((long long)0xC200000000000000ULL, 1LL);
    return _mm_xor_si128(sh, _mm_and_si128(msb_mask, poly));
}

static GS_AES_GCM_INLINE __m128i gs_ghash_reduce_hw(__m128i lo, __m128i hi) {
    /* Gueron 2-step reduction by P_ref(x) = x^128 + x^127 + x^126 + x^121 + 1. */
    const __m128i poly = _mm_set_epi64x((long long)0xC200000000000000ULL, 0LL);
    __m128i r0 = _mm_clmulepi64_si128(lo, poly, 0x10);
    __m128i s0 = _mm_xor_si128(_mm_shuffle_epi32(lo, 0x4E), r0);
    __m128i r1 = _mm_clmulepi64_si128(s0, poly, 0x10);
    __m128i s1 = _mm_xor_si128(_mm_shuffle_epi32(s0, 0x4E), r1);
    return _mm_xor_si128(hi, s1);
}

static GS_AES_GCM_INLINE __m128i gs_ghash_mul_hw(__m128i a, __m128i h) {
    __m128i t0 = _mm_clmulepi64_si128(a, h, 0x00);
    __m128i t3 = _mm_clmulepi64_si128(a, h, 0x11);
    __m128i a_xor = _mm_xor_si128(a, _mm_srli_si128(a, 8));
    __m128i h_xor = _mm_xor_si128(h, _mm_srli_si128(h, 8));
    __m128i tm = _mm_xor_si128(_mm_clmulepi64_si128(a_xor, h_xor, 0x00), _mm_xor_si128(t0, t3));
    __m128i lo = _mm_xor_si128(t0, _mm_slli_si128(tm, 8));
    __m128i hi = _mm_xor_si128(t3, _mm_srli_si128(tm, 8));
    return gs_ghash_reduce_hw(lo, hi);
}

static GS_AES_GCM_INLINE __m128i gs_ghash_mul4_hw(__m128i y, __m128i c0, __m128i c1, __m128i c2, __m128i c3,
                                                  const __m128i hp[4], const __m128i hpx[4]) {
    __m128i b0 = _mm_xor_si128(y, c0);
    __m128i s0 = _mm_clmulepi64_si128(b0, hp[3], 0x00);
    __m128i s3 = _mm_clmulepi64_si128(b0, hp[3], 0x11);
    __m128i sm = _mm_clmulepi64_si128(_mm_xor_si128(b0, _mm_srli_si128(b0, 8)), hpx[3], 0x00);
    s0 = _mm_xor_si128(s0, _mm_clmulepi64_si128(c1, hp[2], 0x00));
    s3 = _mm_xor_si128(s3, _mm_clmulepi64_si128(c1, hp[2], 0x11));
    sm = _mm_xor_si128(sm, _mm_clmulepi64_si128(_mm_xor_si128(c1, _mm_srli_si128(c1, 8)), hpx[2], 0x00));
    s0 = _mm_xor_si128(s0, _mm_clmulepi64_si128(c2, hp[1], 0x00));
    s3 = _mm_xor_si128(s3, _mm_clmulepi64_si128(c2, hp[1], 0x11));
    sm = _mm_xor_si128(sm, _mm_clmulepi64_si128(_mm_xor_si128(c2, _mm_srli_si128(c2, 8)), hpx[1], 0x00));
    s0 = _mm_xor_si128(s0, _mm_clmulepi64_si128(c3, hp[0], 0x00));
    s3 = _mm_xor_si128(s3, _mm_clmulepi64_si128(c3, hp[0], 0x11));
    sm = _mm_xor_si128(sm, _mm_clmulepi64_si128(_mm_xor_si128(c3, _mm_srli_si128(c3, 8)), hpx[0], 0x00));
    __m128i tm = _mm_xor_si128(sm, _mm_xor_si128(s0, s3));
    return gs_ghash_reduce_hw(_mm_xor_si128(s0, _mm_slli_si128(tm, 8)),
                              _mm_xor_si128(s3, _mm_srli_si128(tm, 8)));
}

static GS_AES_CRC_TGT uint32_t gs_aes128_ctr_nt_crc32c_hw(
    const uint8_t key[16], const uint8_t nonce12[12], uint32_t ctr, uint32_t init_crc,
    uint8_t *dst, const uint8_t *src, int64_t n, int use_nt) {
    __m128i rk[11];
    gs_aes128_expand_hw(key, rk);
    uint64_t crc = (uint64_t)(~init_crc);
    int n0, n1, n2;
    memcpy(&n0, nonce12 + 0, 4); memcpy(&n1, nonce12 + 4, 4); memcpy(&n2, nonce12 + 8, 4);
    int nt_ok = use_nt && (((uintptr_t)dst & 15u) == 0);
    /* Peel 1..3 16B blocks to align NT stores to full 64B write-combining cache lines. */
    while (nt_ok && n >= 16 && (((uintptr_t)dst & 63u) != 0)) {
        __m128i ks = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(ctr++), n2, n1, n0));
        __m128i ct = _mm_xor_si128(ks, _mm_loadu_si128((const __m128i *)src));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(ct));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(ct, 1));
        _mm_stream_si128((__m128i *)dst, ct);
        dst += 16; src += 16; n -= 16;
    }
    while (n >= 64) {
        __m128i c0, c1, c2, c3;
        gs_aes128_ctr4_hw(rk, n0, n1, n2, ctr, src, &c0, &c1, &c2, &c3);
        ctr += 4;
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(c0));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(c0, 1));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(c1));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(c1, 1));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(c2));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(c2, 1));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(c3));
        crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(c3, 1));
        if (nt_ok) {
            _mm_stream_si128((__m128i *)(dst + 0), c0);
            _mm_stream_si128((__m128i *)(dst + 16), c1);
            _mm_stream_si128((__m128i *)(dst + 32), c2);
            _mm_stream_si128((__m128i *)(dst + 48), c3);
        } else {
            _mm_storeu_si128((__m128i *)(dst + 0), c0);
            _mm_storeu_si128((__m128i *)(dst + 16), c1);
            _mm_storeu_si128((__m128i *)(dst + 32), c2);
            _mm_storeu_si128((__m128i *)(dst + 48), c3);
        }
        dst += 64; src += 64; n -= 64;
    }
    while (n > 0) {
        __m128i ks = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(ctr++), n2, n1, n0));
        if (n >= 16) {
            __m128i ct = _mm_xor_si128(ks, _mm_loadu_si128((const __m128i *)src));
            crc = _mm_crc32_u64(crc, (uint64_t)_mm_cvtsi128_si64(ct));
            crc = _mm_crc32_u64(crc, (uint64_t)_mm_extract_epi64(ct, 1));
            if (nt_ok) _mm_stream_si128((__m128i *)dst, ct);
            else _mm_storeu_si128((__m128i *)dst, ct);
            dst += 16; src += 16; n -= 16;
        } else {
            uint8_t kbuf[16];
            _mm_storeu_si128((__m128i *)kbuf, ks);
            for (int64_t i = 0; i < n; i++) {
                uint8_t b = (uint8_t)(src[i] ^ kbuf[i]);
                dst[i] = b;
                crc = _mm_crc32_u8((uint32_t)crc, b);
            }
            gs_secure_zero(kbuf, sizeof(kbuf));
            n = 0;
        }
    }
    if (nt_ok) _mm_sfence();
    gs_secure_zero(rk, sizeof(rk));
    return ~(uint32_t)crc;
}

static GS_AES_GCM_TGT void gs_aes128_gcm_hw_core(
    const uint8_t key[16], const uint8_t nonce12[12], const uint8_t *aad, int64_t aad_len,
    uint8_t *dst, const uint8_t *src, int64_t n, uint8_t tag_out[16], int is_open,
    const uint8_t *exp_tag, int *auth_ok, int use_nt) {
    const __m128i bswap = _mm_set_epi8(0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15);
    __m128i rk[11];
    gs_aes128_expand_hw(key, rk);
    __m128i h1_ref = _mm_shuffle_epi8(gs_aes128_enc_hw(rk, _mm_setzero_si128()), bswap);
    __m128i hp[4], hpx[4];
    hp[0] = gs_ghash_prep_ref_hw(h1_ref);
    hpx[0] = _mm_xor_si128(hp[0], _mm_srli_si128(hp[0], 8));
    if (n >= 64 || aad_len >= 64) {
        __m128i h2_ref = gs_ghash_mul_hw(h1_ref, hp[0]);
        __m128i h3_ref = gs_ghash_mul_hw(h2_ref, hp[0]);
        __m128i h4_ref = gs_ghash_mul_hw(h3_ref, hp[0]);
        hp[1] = gs_ghash_prep_ref_hw(h2_ref);
        hp[2] = gs_ghash_prep_ref_hw(h3_ref);
        hp[3] = gs_ghash_prep_ref_hw(h4_ref);
        hpx[1] = _mm_xor_si128(hp[1], _mm_srli_si128(hp[1], 8));
        hpx[2] = _mm_xor_si128(hp[2], _mm_srli_si128(hp[2], 8));
        hpx[3] = _mm_xor_si128(hp[3], _mm_srli_si128(hp[3], 8));
    }
    int n0, n1, n2;
    memcpy(&n0, nonce12 + 0, 4); memcpy(&n1, nonce12 + 4, 4); memcpy(&n2, nonce12 + 8, 4);
    __m128i s0 = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(1u), n2, n1, n0));
    __m128i y = _mm_setzero_si128();
    /* GHASH AAD (4-way aggregated + 1-way tail) */
    int64_t arem = aad_len;
    const uint8_t *ap = aad;
    while (arem >= 64) {
        y = gs_ghash_mul4_hw(y,
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(ap + 0)), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(ap + 16)), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(ap + 32)), bswap),
            _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(ap + 48)), bswap), hp, hpx);
        ap += 64; arem -= 64;
    }
    while (arem >= 16) {
        y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)ap), bswap)), hp[0]);
        ap += 16; arem -= 16;
    }
    if (arem > 0) {
        uint8_t tb[16]; memset(tb, 0, 16); memcpy(tb, ap, (size_t)arem);
        y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)tb), bswap)), hp[0]);
    }
    if (is_open) {
        /* Authenticate ciphertext BEFORE writing any plaintext to dst (fail-closed!). */
        int64_t crem = n;
        const uint8_t *cp = src;
        while (crem >= 64) {
            y = gs_ghash_mul4_hw(y,
                _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(cp + 0)), bswap),
                _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(cp + 16)), bswap),
                _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(cp + 32)), bswap),
                _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(cp + 48)), bswap), hp, hpx);
            cp += 64; crem -= 64;
        }
        while (crem >= 16) {
            y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)cp), bswap)), hp[0]);
            cp += 16; crem -= 16;
        }
        if (crem > 0) {
            uint8_t tb[16]; memset(tb, 0, 16); memcpy(tb, cp, (size_t)crem);
            y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)tb), bswap)), hp[0]);
        }
        uint8_t lb[16];
        gs_store_be64(lb, (uint64_t)aad_len * 8ULL);
        gs_store_be64(lb + 8, (uint64_t)n * 8ULL);
        y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)lb), bswap)), hp[0]);
        __m128i tv = _mm_xor_si128(_mm_shuffle_epi8(y, bswap), s0);
        uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(tv, _mm_loadu_si128((const __m128i *)exp_tag)));
        if (gs_ct_barrier_u64((uint64_t)eq) != 0xFFFFu) {
            *auth_ok = 0;
            gs_secure_zero(rk, sizeof(rk));
            gs_secure_zero(hp, sizeof(hp));
            gs_secure_zero(hpx, sizeof(hpx));
            return;
        }
        *auth_ok = 1;
        /* Authenticated: decrypt src -> dst using register-only 4-block AES-CTR. */
        uint32_t ctr = 2u;
        int64_t rem = n;
        while (rem >= 64) {
            __m128i p0, p1, p2, p3;
            gs_aes128_ctr4_hw(rk, n0, n1, n2, ctr, src, &p0, &p1, &p2, &p3);
            ctr += 4;
            _mm_storeu_si128((__m128i *)(dst + 0), p0);
            _mm_storeu_si128((__m128i *)(dst + 16), p1);
            _mm_storeu_si128((__m128i *)(dst + 32), p2);
            _mm_storeu_si128((__m128i *)(dst + 48), p3);
            dst += 64; src += 64; rem -= 64;
        }
        while (rem > 0) {
            __m128i ks = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(ctr++), n2, n1, n0));
            if (rem >= 16) {
                _mm_storeu_si128((__m128i *)dst, _mm_xor_si128(ks, _mm_loadu_si128((const __m128i *)src)));
                dst += 16; src += 16; rem -= 16;
            } else {
                uint8_t kb[16]; _mm_storeu_si128((__m128i *)kb, ks);
                for (int64_t i = 0; i < rem; i++) dst[i] = (uint8_t)(src[i] ^ kb[i]);
                gs_secure_zero(kb, sizeof(kb));
                rem = 0;
            }
        }
        gs_secure_zero(rk, sizeof(rk));
        gs_secure_zero(hp, sizeof(hp));
        gs_secure_zero(hpx, sizeof(hpx));
        return;
    }
    /* Seal: fused 1-pass 4-block AES-CTR + 4-way aggregated Karatsuba GHASH + 64B-aligned NT store. */
    uint32_t ctr = 2u;
    int64_t rem = n;
    int nt_ok = use_nt && (((uintptr_t)dst & 15u) == 0);
    while (nt_ok && rem >= 16 && (((uintptr_t)dst & 63u) != 0)) {
        __m128i ks = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(ctr++), n2, n1, n0));
        __m128i ct = _mm_xor_si128(ks, _mm_loadu_si128((const __m128i *)src));
        y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(ct, bswap)), hp[0]);
        _mm_stream_si128((__m128i *)dst, ct);
        dst += 16; src += 16; rem -= 16;
    }
    while (rem >= 64) {
        __m128i c0, c1, c2, c3;
        gs_aes128_ctr4_hw(rk, n0, n1, n2, ctr, src, &c0, &c1, &c2, &c3);
        ctr += 4;
        y = gs_ghash_mul4_hw(y,
            _mm_shuffle_epi8(c0, bswap), _mm_shuffle_epi8(c1, bswap),
            _mm_shuffle_epi8(c2, bswap), _mm_shuffle_epi8(c3, bswap), hp, hpx);
        if (nt_ok) {
            _mm_stream_si128((__m128i *)(dst + 0), c0);
            _mm_stream_si128((__m128i *)(dst + 16), c1);
            _mm_stream_si128((__m128i *)(dst + 32), c2);
            _mm_stream_si128((__m128i *)(dst + 48), c3);
        } else {
            _mm_storeu_si128((__m128i *)(dst + 0), c0);
            _mm_storeu_si128((__m128i *)(dst + 16), c1);
            _mm_storeu_si128((__m128i *)(dst + 32), c2);
            _mm_storeu_si128((__m128i *)(dst + 48), c3);
        }
        dst += 64; src += 64; rem -= 64;
    }
    while (rem > 0) {
        __m128i ks = gs_aes128_enc_hw(rk, _mm_set_epi32((int)gs_bswap32_u(ctr++), n2, n1, n0));
        if (rem >= 16) {
            __m128i ct = _mm_xor_si128(ks, _mm_loadu_si128((const __m128i *)src));
            y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(ct, bswap)), hp[0]);
            if (nt_ok) _mm_stream_si128((__m128i *)dst, ct);
            else _mm_storeu_si128((__m128i *)dst, ct);
            dst += 16; src += 16; rem -= 16;
        } else {
            uint8_t kb[16], tb[16];
            _mm_storeu_si128((__m128i *)kb, ks);
            memset(tb, 0, 16);
            for (int64_t i = 0; i < rem; i++) {
                uint8_t b = (uint8_t)(src[i] ^ kb[i]);
                dst[i] = b; tb[i] = b;
            }
            y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)tb), bswap)), hp[0]);
            gs_secure_zero(kb, sizeof(kb));
            rem = 0;
        }
    }
    if (nt_ok) _mm_sfence();
    uint8_t lb[16];
    gs_store_be64(lb, (uint64_t)aad_len * 8ULL);
    gs_store_be64(lb + 8, (uint64_t)n * 8ULL);
    y = gs_ghash_mul_hw(_mm_xor_si128(y, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)lb), bswap)), hp[0]);
    _mm_storeu_si128((__m128i *)tag_out, _mm_xor_si128(_mm_shuffle_epi8(y, bswap), s0));
    gs_secure_zero(rk, sizeof(rk));
    gs_secure_zero(hp, sizeof(hp));
    gs_secure_zero(hpx, sizeof(hpx));
}
#endif

static GS_INLINE int gs_gcm_validate(const uint8_t *key, int64_t key_len,
                                     const uint8_t *nonce, int64_t nonce_len,
                                     const uint8_t *aad, int64_t aad_len,
                                     const uint8_t *dst, int64_t dst_len,
                                     const uint8_t *src, int64_t src_len,
                                     const uint8_t *tag, int64_t tag_len) {
    if (!key || key_len != 16 || !nonce || nonce_len != 12 || !tag || tag_len != 16) return 0;
    if (src_len < 0 || aad_len < 0 || dst_len < src_len) return 0;
    if (src_len > 0 && (!src || !dst)) return 0;
    if (aad_len > 0 && !aad) return 0;
    /* NIST SP 800-38D §5.2.1.1 bounds: PT <= 2^39-256 bits, AAD <= 2^64-1 bits. */
    if ((uint64_t)src_len > 0xFFFFFFFE0ULL || (uint64_t)aad_len > 0x1FFFFFFFFFFFFFFFULL) return 0;
    uintptr_t du = (uintptr_t)dst, su = (uintptr_t)src, un = (uintptr_t)src_len;
    if (src_len > 0 && dst != src && ((du > su && du - su < un) || (su > du && su - du < un)))
        return 0;
    return 1;
}

static void gs_gcm_sw_init(const uint8_t key[16], const uint8_t nonce[12],
                           const uint8_t *aad, int64_t aad_len,
                           uint8_t rk[11][16], uint8_t h[16], uint8_t s0[16], uint8_t y[16]) {
    uint8_t zero[16], j0[16];
    memset(zero, 0, 16); memset(y, 0, 16);
    gs_aes128_expand_sw(key, rk);
    gs_aes128_enc_blk_sw(rk, zero, h);
    memcpy(j0, nonce, 12); gs_store_be32(j0 + 12, 1u);
    gs_aes128_enc_blk_sw(rk, j0, s0);
    if (aad_len > 0) gs_ghash_update_sw(y, h, aad, aad_len);
}

GS_API uint32_t gs_aes128_ctr_nt_crc32c_bytes(const uint8_t *key, int64_t key_len,
                                              const uint8_t *nonce, int64_t nonce_len,
                                              uint32_t init_ctr, uint32_t init_crc,
                                              uint8_t *dst, int64_t dst_len,
                                              const uint8_t *src, int64_t src_len) {
    if (!key || key_len != 16 || !nonce || nonce_len != 12) return init_crc;
    if (src_len <= 0 || !src || !dst || dst_len < src_len) return init_crc;
    int64_t n = src_len;
    uintptr_t du = (uintptr_t)dst, su = (uintptr_t)src, un = (uintptr_t)n;
    int partial_overlap = (dst != src) && ((du > su && du - su < un) || (su > du && su - du < un));
    if (partial_overlap) return init_crc;
    gs_hw_ensure_init();
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_aes && gs_cpu_sse42 && gs_cpu_ssse3) {
        int use_nt = gs_cpu_nt && n >= 262144 && dst != src;
        return gs_aes128_ctr_nt_crc32c_hw(key, nonce, init_ctr, init_crc,
                                          dst, src, n, use_nt);
    }
#endif
    uint8_t rk[11][16];
    gs_aes128_expand_sw(key, rk);
    gs_aes128_ctr_sw(rk, nonce, init_ctr, dst, src, n);
    gs_secure_zero(rk, sizeof(rk));
    return gs_crc32c_bytes(init_crc, dst, n);
}

GS_API int64_t gs_aes128_gcm_seal_nt_bytes(const uint8_t *key, int64_t key_len,
                                           const uint8_t *nonce, int64_t nonce_len,
                                           const uint8_t *aad, int64_t aad_len,
                                           uint8_t *dst, int64_t dst_len,
                                           const uint8_t *src, int64_t src_len,
                                           uint8_t *tag, int64_t tag_len) {
    if (!gs_gcm_validate(key, key_len, nonce, nonce_len, aad, aad_len,
                         dst, dst_len, src, src_len, tag, tag_len)) return 0;
    gs_hw_ensure_init();
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_aes && gs_cpu_pclmul && gs_cpu_ssse3) {
        int use_nt = gs_cpu_nt && src_len >= 262144 && dst != src;
        int dummy = 1;
        gs_aes128_gcm_hw_core(key, nonce, aad, aad_len,
                              dst, src, src_len, tag, 0, NULL, &dummy, use_nt);
        return 1;
    }
#endif
    uint8_t rk[11][16], h[16], s0[16], y[16], lb[16];
    gs_gcm_sw_init(key, nonce, aad, aad_len, rk, h, s0, y);
    if (src_len > 0) {
        gs_aes128_ctr_sw(rk, nonce, 2u, dst, src, src_len);
        gs_ghash_update_sw(y, h, dst, src_len);
    }
    gs_store_be64(lb, (uint64_t)aad_len * 8ULL);
    gs_store_be64(lb + 8, (uint64_t)src_len * 8ULL);
    gs_ghash_update_sw(y, h, lb, 16);
    for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(y[i] ^ s0[i]);
    gs_secure_zero(rk, sizeof(rk));
    gs_secure_zero(h, sizeof(h));
    gs_secure_zero(s0, sizeof(s0));
    return 1;
}

GS_API int64_t gs_aes128_gcm_open_bytes(const uint8_t *key, int64_t key_len,
                                        const uint8_t *nonce, int64_t nonce_len,
                                        const uint8_t *aad, int64_t aad_len,
                                        uint8_t *dst, int64_t dst_len,
                                        const uint8_t *src, int64_t src_len,
                                        const uint8_t *tag, int64_t tag_len) {
    if (!gs_gcm_validate(key, key_len, nonce, nonce_len, aad, aad_len,
                         dst, dst_len, src, src_len, tag, tag_len)) return 0;
    gs_hw_ensure_init();
#if defined(GS_SCAN_SSE2)
    if (gs_cpu_aes && gs_cpu_pclmul && gs_cpu_ssse3) {
        int auth_ok = 0;
        gs_aes128_gcm_hw_core(key, nonce, aad, aad_len,
                              dst, src, src_len, NULL, 1, tag, &auth_ok, 0);
        if (!auth_ok) {
            if (src_len > 0) gs_secure_zero(dst, src_len);
            return 0;
        }
        return 1;
    }
#endif
    uint8_t rk[11][16], h[16], s0[16], y[16], lb[16];
    gs_gcm_sw_init(key, nonce, aad, aad_len, rk, h, s0, y);
    if (src_len > 0) gs_ghash_update_sw(y, h, src, src_len);
    gs_store_be64(lb, (uint64_t)aad_len * 8ULL);
    gs_store_be64(lb + 8, (uint64_t)src_len * 8ULL);
    gs_ghash_update_sw(y, h, lb, 16);
    uint64_t diff = 0;
    for (int i = 0; i < 16; i++) {
        diff |= gs_ct_barrier_u64((uint64_t)((uint8_t)(y[i] ^ s0[i]) ^ tag[i]));
    }
    gs_secure_zero(h, sizeof(h));
    gs_secure_zero(s0, sizeof(s0));
    if (gs_ct_barrier_u64(diff) != 0) {
        gs_secure_zero(rk, sizeof(rk));
        if (src_len > 0) gs_secure_zero(dst, src_len);
        return 0;
    }
    if (src_len > 0) gs_aes128_ctr_sw(rk, nonce, 2u, dst, src, src_len);
    gs_secure_zero(rk, sizeof(rk));
    return 1;
}
