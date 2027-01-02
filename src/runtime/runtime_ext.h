/* Goose runtime: extern-fn support, spliced in after the generated type
   declarations, since it is written against them: sl_u8 (a u8 slice: data,
   len) and gs_rref (a reference to a resizable: its header and its data
   stack). The runtime object has no generated types, and lays out the ones
   it uses here as codegen does (CodeGen::EmitCoreTypes, CT). An --include
   header follows this and may use what it defines. The generated program
   calls the OS primitives behind stdlib/os.goose (spec §7.10), slice_pool's
   span tree (both defined in runtime_os.h) and std's byte search directly
   from `extern "gs_..." fn` declarations; no prototype is emitted for a
   function declared here. */

#ifdef GS_RUNTIME_OBJECT
#pragma pack(push, 1)
typedef struct { uint8_t *base; int64_t len; } gs_rhdr;
typedef struct { gs_rhdr *hdr; gs_stack *stk; } gs_rref;
typedef struct { uint8_t *data; int64_t len; } sl_u8;
#pragma pack(pop)
#endif

/* Appends n bytes to the u8[>..] a builder reference points at: the
   resizable's elements top its stack, so the bytes go at the stack top and
   the header's count grows. */
static void gs_bld_append(gs_rref b, const void *p, int64_t n) {
    if (n <= 0) return;
    GS_RESERVE(b.stk, b.stk->top, n);
    memcpy(b.stk->top, p, (size_t)n);
    b.stk->top += n;
    b.hdr->len += n;
}

/* ffi's cstr and bytes (stdlib/ffi.goose): the bytes at a pointer a C
   library handed back as a u64, copied into a builder, so nothing foreign
   is a Goose value without a copy. The pointer is trusted as every extern
   call trusts C; a null one appends nothing and is the false result. */
static uint8_t gs_ffi_cstr(uint64_t p, gs_rref out) {
    const char *s = (const char *)(uintptr_t)p;
    if (!s) return 0;
    gs_bld_append(out, s, (int64_t)strlen(s));
    return 1;
}
static uint8_t gs_ffi_bytes(uint64_t p, int64_t n, gs_rref out) {
    if (!p) return 0;
    gs_bld_append(out, (const void *)(uintptr_t)p, n);
    return 1;
}

/* math's sqrt (stdlib/math.goose). Goose has no errno, and C's sqrt has to
   set it for a negative argument: clang and gcc then guard the square root
   instruction with a test and a library call at every use, and will not
   vectorize a loop around one. A compiler that has a square root without
   errno uses that instead; the value is the same correctly rounded root
   either way, and NaN for a negative argument. */
#if defined(__has_builtin)
#if __has_builtin(__builtin_elementwise_sqrt)
#define GS_SQRT_NO_ERRNO 1
#endif
#endif
#ifdef GS_SQRT_NO_ERRNO
static double gs_sqrt(double x) { return __builtin_elementwise_sqrt(x); }
static float gs_sqrtf(float x) { return __builtin_elementwise_sqrt(x); }
#else
static double gs_sqrt(double x) { return sqrt(x); }
static float gs_sqrtf(float x) { return sqrtf(x); }
#endif

/* binary's float reads and writes (stdlib/binary.goose): a value from its
   bits and back, which memcpy keeps exactly, NaN payloads included. */
static GS_INLINE float gs_f32_from_bits(uint32_t bits) {
    float x;
    memcpy(&x, &bits, sizeof x);
    return x;
}
static GS_INLINE double gs_f64_from_bits(uint64_t bits) {
    double x;
    memcpy(&x, &bits, sizeof x);
    return x;
}
static GS_INLINE uint32_t gs_f32_to_bits(float x) {
    uint32_t bits;
    memcpy(&bits, &x, sizeof bits);
    return bits;
}
static GS_INLINE uint64_t gs_f64_to_bits(double x) {
    uint64_t bits;
    memcpy(&bits, &x, sizeof bits);
    return bits;
}

/* math's mul_add (stdlib/math.goose): x * y + z, fused into one rounding
   where the code is built for FMA, as two roundings elsewhere
   (GS_MUL_ADD_MODE, runtime.h). A call names the macro, which picks the
   mode where the call is written: a simd function's AVX2 and AVX-512
   versions fuse whatever the target. A function value is resolved at
   compile time, so its calls name the macro too. The function of the same
   name, in the target's mode, is only for C that names it without the
   macro. The fused form is inlined into its caller, so that it is built
   with the caller's FMA. */
static inline double gs_mul_add_separate(double x, double y, double z) { return x * y + z; }
static inline float gs_mul_addf_separate(float x, float y, float z) { return x * y + z; }
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
static inline __attribute__((always_inline)) double gs_mul_add_fused(double x, double y, double z) {
    return __builtin_fma(x, y, z);
}
static inline __attribute__((always_inline)) float gs_mul_addf_fused(float x, float y, float z) {
    return __builtin_fmaf(x, y, z);
}
#elif defined(_MSC_VER) && defined(GS_SIMD_MSVC) && GS_SIMD_MSVC >= 1
/* MSVC fuses only in a simd fn's AVX2 and AVX-512 versions (runtime_lanes.h
   gives them to it), which run where the CPU has FMA: the instruction, where
   fma() would be a call into the C library. */
static __forceinline double gs_mul_add_fused(double x, double y, double z) {
    return _mm_cvtsd_f64(_mm_fmadd_sd(_mm_set_sd(x), _mm_set_sd(y), _mm_set_sd(z)));
}
static __forceinline float gs_mul_addf_fused(float x, float y, float z) {
    return _mm_cvtss_f32(_mm_fmadd_ss(_mm_set_ss(x), _mm_set_ss(y), _mm_set_ss(z)));
}
#else
static inline double gs_mul_add_fused(double x, double y, double z) { return fma(x, y, z); }
static inline float gs_mul_addf_fused(float x, float y, float z) { return fmaf(x, y, z); }
#endif
#define GS_MUL_ADD_CAT2(a, b) a##b
#define GS_MUL_ADD_CAT(a, b) GS_MUL_ADD_CAT2(a, b)
static double gs_mul_add(double x, double y, double z) {
    return GS_MUL_ADD_CAT(gs_mul_add_, GS_MUL_ADD_BASE)(x, y, z);
}
static float gs_mul_addf(float x, float y, float z) {
    return GS_MUL_ADD_CAT(gs_mul_addf_, GS_MUL_ADD_BASE)(x, y, z);
}
#define gs_mul_add(x, y, z) GS_MUL_ADD_CAT(gs_mul_add_, GS_MUL_ADD_MODE)(x, y, z)
#define gs_mul_addf(x, y, z) GS_MUL_ADD_CAT(gs_mul_addf_, GS_MUL_ADD_MODE)(x, y, z)

/* math's other libm functions (stdlib/math.goose). C has them set errno on a
   domain or range error, so a C compiler takes each call for a write to
   memory: a loop around one loads again after it whatever it had hoisted
   out or kept in registers. Goose has no errno, so gcc and clang are told
   that each depends on its arguments alone. Under clang each is libm's own
   function declared under a name of its own with an asm label, which clang
   still knows as that libm function where symbols take no prefix. Where
   they do (Apple's leading underscore), clang marks the label as a literal
   symbol name, "\01_pow", and no longer knows it as libm's. gcc knows a
   function only by the name it is declared under, so there, and under
   clang on Apple, each name forwards to libm's, redeclared const: the
   compiler then still combines sin and cos of one value into sincos, turns
   pow(x, 2.0) into x * x and folds constant arguments. Since gcc 16, gcc
   turns pow(x, 2.0) into x * x only without -fmath-errno (the call would
   set errno on overflow), so under gcc pow squares a constant 2 itself;
   that is the only one of gcc's folds that errno holds back. Elsewhere the
   name forwards to libm. */
#if defined(__clang__) && !defined(__APPLE__) && !defined(__TINYC__)
#define GS_LIBM_SYM2(p, f) #p #f
#define GS_LIBM_SYM(p, f) GS_LIBM_SYM2(p, f)
#define GS_LIBM
#define GS_LIBM1(f) __asm__(GS_LIBM_SYM(__USER_LABEL_PREFIX__, f)) __attribute__((const));
#define GS_LIBM2(f) GS_LIBM1(f)
#define GS_LIBM_POW(f) GS_LIBM1(f)
#elif defined(__GNUC__) && !defined(__TINYC__)
__attribute__((const)) double sin(double), cos(double), tan(double), asin(double), acos(double),
    atan(double), atan2(double, double), exp(double), log(double), log2(double), log10(double),
    pow(double, double), hypot(double, double), cbrt(double), exp2(double), expm1(double),
    log1p(double), sinh(double), cosh(double), tanh(double);
__attribute__((const)) float sinf(float), cosf(float), tanf(float), asinf(float), acosf(float),
    atanf(float), atan2f(float, float), expf(float), logf(float), log2f(float), log10f(float),
    powf(float, float), hypotf(float, float), cbrtf(float), exp2f(float), expm1f(float),
    log1pf(float), sinhf(float), coshf(float), tanhf(float);
#define GS_LIBM static inline
#define GS_LIBM1(f) { return f(x); }
#define GS_LIBM2(f) { return f(x, y); }
#define GS_LIBM_POW(f) { return __builtin_constant_p(y) && y == 2 ? x * x : f(x, y); }
#else
#define GS_LIBM static
#define GS_LIBM1(f) { return f(x); }
#define GS_LIBM2(f) { return f(x, y); }
#define GS_LIBM_POW(f) GS_LIBM2(f)
#endif
GS_LIBM double gs_sin(double x) GS_LIBM1(sin)
GS_LIBM double gs_cos(double x) GS_LIBM1(cos)
GS_LIBM double gs_tan(double x) GS_LIBM1(tan)
GS_LIBM double gs_asin(double x) GS_LIBM1(asin)
GS_LIBM double gs_acos(double x) GS_LIBM1(acos)
GS_LIBM double gs_atan(double x) GS_LIBM1(atan)
GS_LIBM double gs_atan2(double x, double y) GS_LIBM2(atan2)
GS_LIBM double gs_exp(double x) GS_LIBM1(exp)
GS_LIBM double gs_log(double x) GS_LIBM1(log)
#if defined(__TINYC__) && defined(_WIN32)
GS_LIBM double gs_log2(double x) {
    if (!(x > 0.0) || !(x < INFINITY)) return log(x);
    int e = 0;
    double m = frexp(x, &e);
    return (double)(e - 1) + log(m * 2.0) * 1.44269504088896340736;
}
GS_LIBM double gs_log10(double x) GS_LIBM1(log10)
GS_LIBM double gs_pow(double x, double y) GS_LIBM_POW(pow)
GS_LIBM double gs_hypot(double x, double y) {
    x = fabs(x); y = fabs(y);
    if (x == INFINITY || y == INFINITY) return INFINITY;
    if (x != x || y != y) return x + y;
    if (x < y) { double t = x; x = y; y = t; }
    if (x == 0.0) return 0.0;
    double r = y / x;
    return x * sqrt(1.0 + r * r);
}
GS_LIBM double gs_cbrt(double x)  { return x < 0.0 ? -pow(-x, 1.0 / 3.0) : (x > 0.0 ? pow(x, 1.0 / 3.0) : x); }
GS_LIBM double gs_exp2(double x)  { return pow(2.0, x); }
GS_LIBM double gs_expm1(double x) {
    if (!(x > -0.5 && x < 0.5)) return exp(x) - 1.0;
    if (x == 0.0) return x;
    double u = exp(x);
    if (u == 1.0) return x;
    return (u - 1.0) * x / log(u);
}
GS_LIBM double gs_log1p(double x) {
    if (!(x > -0.5 && x < 0.5)) return log(1.0 + x);
    if (x == 0.0) return x;
    double u = 1.0 + x;
    if (u == 1.0) return x;
    return log(u) * (x / (u - 1.0));
}
#else
GS_LIBM double gs_log2(double x) GS_LIBM1(log2)
GS_LIBM double gs_log10(double x) GS_LIBM1(log10)
GS_LIBM double gs_pow(double x, double y) GS_LIBM_POW(pow)
GS_LIBM double gs_hypot(double x, double y) GS_LIBM2(hypot)
GS_LIBM double gs_cbrt(double x) GS_LIBM1(cbrt)
GS_LIBM double gs_exp2(double x) GS_LIBM1(exp2)
GS_LIBM double gs_expm1(double x) GS_LIBM1(expm1)
GS_LIBM double gs_log1p(double x) GS_LIBM1(log1p)
#endif
GS_LIBM double gs_sinh(double x) GS_LIBM1(sinh)
GS_LIBM double gs_cosh(double x) GS_LIBM1(cosh)
GS_LIBM double gs_tanh(double x) GS_LIBM1(tanh)
GS_LIBM float gs_sinf(float x) GS_LIBM1(sinf)
GS_LIBM float gs_cosf(float x) GS_LIBM1(cosf)
GS_LIBM float gs_tanf(float x) GS_LIBM1(tanf)
GS_LIBM float gs_asinf(float x) GS_LIBM1(asinf)
GS_LIBM float gs_acosf(float x) GS_LIBM1(acosf)
GS_LIBM float gs_atanf(float x) GS_LIBM1(atanf)
GS_LIBM float gs_atan2f(float x, float y) GS_LIBM2(atan2f)
GS_LIBM float gs_expf(float x) GS_LIBM1(expf)
GS_LIBM float gs_logf(float x) GS_LIBM1(logf)
#if defined(__TINYC__) && defined(_WIN32)
GS_LIBM float gs_log2f(float x)  { return (float)gs_log2((double)x); }
GS_LIBM float gs_log10f(float x) GS_LIBM1(log10f)
GS_LIBM float gs_powf(float x, float y) GS_LIBM_POW(powf)
GS_LIBM float gs_hypotf(float x, float y) { return (float)gs_hypot((double)x, (double)y); }
GS_LIBM float gs_cbrtf(float x)  { return (float)gs_cbrt((double)x); }
GS_LIBM float gs_exp2f(float x)  { return (float)gs_exp2((double)x); }
GS_LIBM float gs_expm1f(float x) { return (float)gs_expm1((double)x); }
GS_LIBM float gs_log1pf(float x) { return (float)gs_log1p((double)x); }
#else
GS_LIBM float gs_log2f(float x) GS_LIBM1(log2f)
GS_LIBM float gs_log10f(float x) GS_LIBM1(log10f)
GS_LIBM float gs_powf(float x, float y) GS_LIBM_POW(powf)
GS_LIBM float gs_hypotf(float x, float y) GS_LIBM2(hypotf)
GS_LIBM float gs_cbrtf(float x) GS_LIBM1(cbrtf)
GS_LIBM float gs_exp2f(float x) GS_LIBM1(exp2f)
GS_LIBM float gs_expm1f(float x) GS_LIBM1(expm1f)
GS_LIBM float gs_log1pf(float x) GS_LIBM1(log1pf)
#endif
GS_LIBM float gs_sinhf(float x) GS_LIBM1(sinhf)
GS_LIBM float gs_coshf(float x) GS_LIBM1(coshf)
GS_LIBM float gs_tanhf(float x) GS_LIBM1(tanhf)

/* std's find_any and find_pair over a slice (gs_scan_any, gs_scan_pair); a
   set is a pointer to std's ByteSet. */
static int64_t gs_find_any(sl_u8 s, const void *set) { return gs_scan_any(s.data, s.len, set); }
/* std's find_byte: the first b by memchr, which libc runs 16 or more bytes at a time. */
static int64_t gs_find_byte(sl_u8 s, uint8_t b) {
    const uint8_t *q = s.len > 0 ? (const uint8_t *)memchr(s.data, b, (size_t)s.len) : NULL;
    return q ? q - s.data : -1;
}
static int64_t gs_find_pair(sl_u8 s, const void *a, int64_t d, const void *b) {
    return gs_scan_pair(s.data, s.len, a, d, b);
}
static uint64_t gs_byte_mask64(sl_u8 s, const void *set) {
    return gs_scan_mask64(s.data, s.len, set);
}

/* std's popcount, clz and ctz (64 for zero): the instruction where the C
   compiler has one, and counting under TinyCC. MSVC's popcount is an
   instruction past x86-64's baseline, which /arch:AVX and up promise. */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif
static GS_INLINE int64_t gs_popcount(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __builtin_popcountll(x);
#elif defined(_MSC_VER) && defined(_M_X64) && defined(__AVX__)
    return (int64_t)__popcnt64(x);
#else
    /* Branchless 64-bit SWAR popcount (O(1) on TinyCC & MSVC without /arch:AVX). */
    x -= (x >> 1) & 0x5555555555555555ULL;
    x = (x & 0x3333333333333333ULL) + ((x >> 2) & 0x3333333333333333ULL);
    x = (x + (x >> 4)) & 0x0F0F0F0F0F0F0F0FULL;
    return (int64_t)((x * 0x0101010101010101ULL) >> 56);
#endif
}
static GS_INLINE int64_t gs_clz(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return x ? __builtin_clzll(x) : 64;
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long i;
    return _BitScanReverse64(&i, x) ? 63 - (int64_t)i : 64;
#elif defined(__TINYC__) && defined(__x86_64__)
    if (!x) return 64;
    uint64_t idx;
    __asm__("bsrq %1, %0" : "=r"(idx) : "r"(x) : "cc");
    return (int64_t)(63u - idx);
#else
    int64_t n = 0;
    if (!x) return 64;
    while (!(x >> 63)) {
        x <<= 1;
        n++;
    }
    return n;
#endif
}
static GS_INLINE int64_t gs_ctz(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return x ? __builtin_ctzll(x) : 64;
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    unsigned long i;
    return _BitScanForward64(&i, x) ? (int64_t)i : 64;
#elif defined(__TINYC__) && defined(__x86_64__)
    if (!x) return 64;
    uint64_t idx;
    __asm__("bsfq %1, %0" : "=r"(idx) : "r"(x) : "cc");
    return (int64_t)idx;
#else
    int64_t n = 0;
    if (!x) return 64;
    while (!(x & 1)) {
        x >>= 1;
        n++;
    }
    return n;
#endif
}
/* A program TinyCC compiles against the separate runtime (goose run) calls
   the runtime's copies of std's mul_hi, mul_wide, add_carry and sub_borrow
   (gs_rt_mul_hi and kin, below): TinyCC has neither the 128-bit product nor
   add with carry, so its own code for them takes four multiplications or a
   pair of comparisons, where the runtime, compiled with Goose itself, takes
   one instruction. */
#if defined(__TINYC__) && defined(GS_SEPARATE_RUNTIME) && !defined(GS_RUNTIME_OBJECT)
#define gs_mul_hi gs_rt_mul_hi
#define gs_mul_wide gs_rt_mul_wide
#define gs_add_carry gs_rt_add_carry
#define gs_sub_borrow gs_rt_sub_borrow
#else
/* std's mul_hi: the high 64 bits of a * b, one instruction (umulh on
   arm64, mul on x86-64) through the divisions' gs_mulhi_u64 where the C
   compiler has 128-bit products, mulq inline asm on x86-64 TinyCC, and
   four 32-bit products elsewhere (under goose run TinyCC calls the
   runtime's copy instead, below). */
static GS_INLINE uint64_t gs_mul_hi(uint64_t a, uint64_t b) {
#if GS_HAVE_U128
    return gs_mulhi_u64(a, b);
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t hi, lo = a;
    __asm__("mulq %2" : "+a"(lo), "=d"(hi) : "r"(b) : "cc");
    return hi;
#else
    uint64_t a0 = a & 0xFFFFFFFF, a1 = a >> 32, b0 = b & 0xFFFFFFFF, b1 = b >> 32;
    uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0;
    uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFF) + (p10 & 0xFFFFFFFF);
    return a1 * b1 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
#endif
}

/* std's mul_wide: the 128-bit product of a and b, its low half through lo.
   Under clang and GCC 14 on one unsigned __int128 product (mul on x86-64,
   mul and umulh on arm64), which keeps the halves together in the carry
   chains that follow: with GCC 16 on an i7-8700 RSA ran 8-22% and the NIST
   curves 5-9% faster than with the halves apart. GCC 9 made slower code of
   it than of the high half from gs_mul_hi and the low one from a * b, which
   older GCCs keep. */
static GS_INLINE uint64_t gs_mul_wide(uint64_t a, uint64_t b, uint64_t *lo) {
#if (defined(__clang__) || (defined(__GNUC__) && __GNUC__ >= 14)) && defined(__SIZEOF_INT128__)
    unsigned __int128 p = (unsigned __int128)a * b;
    *lo = (uint64_t)p;
    return (uint64_t)(p >> 64);
#elif defined(_MSC_VER) && _MSC_VER >= 1920 && defined(_M_X64)
    uint64_t hi;
    *lo = _umul128(a, b, &hi);
    return hi;
#else
    *lo = a * b;
    return gs_mul_hi(a, b);
#endif
}
#endif

/* std's load_le64 and load_le32: the bytes at s.data + i as one little-endian
   word, one unaligned load (memcpy, which C compilers fold). The caller has
   checked that they lie inside the slice. */
static GS_INLINE uint64_t gs_load_le64(sl_u8 s, int64_t i) {
#if defined(__TINYC__) && (defined(__x86_64__) || defined(__aarch64__))
    return *(const uint64_t *)(s.data + i);
#else
    uint64_t v;
    memcpy(&v, s.data + i, 8);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    return v;
#endif
}
static GS_INLINE uint64_t gs_load_le32(sl_u8 s, int64_t i) {
#if defined(__TINYC__) && (defined(__x86_64__) || defined(__aarch64__))
    return (uint64_t)(*(const uint32_t *)(s.data + i));
#else
    uint32_t v;
    memcpy(&v, s.data + i, 4);
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    return v;
#endif
}
static GS_INLINE void gs_store_le64(sl_u8 s, int64_t i, uint64_t v) {
#if defined(__TINYC__) && (defined(__x86_64__) || defined(__aarch64__))
    *(uint64_t *)(s.data + i) = v;
#else
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    memcpy(s.data + i, &v, 8);
#endif
}
static GS_INLINE void gs_store_le32(sl_u8 s, int64_t i, uint32_t v) {
#if defined(__TINYC__) && (defined(__x86_64__) || defined(__aarch64__))
    *(uint32_t *)(s.data + i) = v;
#else
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    memcpy(s.data + i, &v, 4);
#endif
}

static GS_INLINE uint32_t gs_crc32c_hw(uint32_t init_crc, sl_u8 s) {
    return gs_crc32c_bytes(init_crc, s.data, s.len);
}
static GS_INLINE uint32_t gs_crc32_ieee_hw(uint32_t init_crc, sl_u8 s) {
    return gs_crc32_ieee_bytes(init_crc, s.data, s.len);
}
static GS_INLINE void gs_copy_nt(sl_u8 dst, sl_u8 src) {
    int64_t n = dst.len < src.len ? dst.len : src.len;
    if (n > 0) gs_copy_nt_bytes(dst.data, src.data, n);
}
/* Genuine acquire/release 64-bit atomics backing std::AtomicSnap<T> (lock-free MVCC swap). */
static GS_INLINE uint64_t gs_atomic_load_u64(const void *p) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __atomic_load_n((const volatile uint64_t *)p, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return (uint64_t)_InterlockedOr64((volatile __int64 *)p, 0);
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t v = *(const volatile uint64_t *)p;
    __asm__ __volatile__("" ::: "memory");
    return v;
#else
    uint64_t v;
    memcpy(&v, p, 8);
    return v;
#endif
}
static GS_INLINE void gs_atomic_store_u64(void *p, uint64_t v) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __atomic_store_n((volatile uint64_t *)p, v, __ATOMIC_RELEASE);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    (void)_InterlockedExchange64((volatile __int64 *)p, (__int64)v);
#elif defined(__TINYC__) && defined(__x86_64__)
    __asm__ __volatile__("xchgq %0, (%1)" : "+r"(v) : "r"(p) : "memory");
#else
    memcpy(p, &v, 8);
#endif
}
static GS_INLINE uint64_t gs_atomic_cas_u64(void *p, uint64_t expected, uint64_t desired) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    __atomic_compare_exchange_n((volatile uint64_t *)p, &expected, desired, 0,
                                __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    return expected;
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return (uint64_t)_InterlockedCompareExchange64((volatile __int64 *)p, (__int64)desired, (__int64)expected);
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t prev = expected;
    __asm__ __volatile__("lock cmpxchgq %2, (%1)"
                         : "+a"(prev) : "r"(p), "r"(desired) : "memory", "cc");
    return prev;
#else
    uint64_t cur;
    memcpy(&cur, p, 8);
    if (cur == expected) memcpy(p, &desired, 8);
    return cur;
#endif
}
static GS_INLINE uint64_t gs_atomic_fetch_add_u64(void *p, uint64_t delta) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __atomic_fetch_add((volatile uint64_t *)p, delta, __ATOMIC_RELAXED);
#elif defined(_MSC_VER) && (defined(_M_X64) || defined(_M_ARM64))
    return (uint64_t)_InterlockedExchangeAdd64((volatile __int64 *)p, (__int64)delta);
#elif defined(__TINYC__) && defined(__x86_64__)
    uint64_t prev = delta;
    __asm__ __volatile__("lock xaddq %0, (%1)"
                         : "+r"(prev) : "r"(p) : "memory", "cc");
    return prev;
#else
    uint64_t cur;
    memcpy(&cur, p, 8);
    uint64_t nxt = cur + delta;
    memcpy(p, &nxt, 8);
    return cur;
#endif
}

/* 54A-SHADOW-RELEASE-FALLBACK: lock-free per-site atomic sample counter & latching circuit breaker
   (1 cache line [8 x u64] per slot, 0 false sharing, thread-safe under `par for`).
   Return codes from gs_shadow_probe: 0 = fast path only, 1 = sample vs ref, 2 = tripped -> fallback. */
#ifndef GS_RUNTIME_OBJECT
GS_PROGRAM_SHARED GS_ALIGN_PRE(64) uint64_t gs_shadow_slots[256 * 8] GS_ALIGN_POST(64);
static GS_INLINE uint64_t gs_shadow_probe(uint64_t slot, uint64_t mask) {
    uint64_t off = (slot & 255ULL) * 8ULL;
    if (GS_UNLIKELY(gs_atomic_load_u64((const void *)&gs_shadow_slots[off + 1]) != 0)) return 2;
    uint64_t c = gs_atomic_fetch_add_u64((void *)&gs_shadow_slots[off], 1);
    return (c & mask) == 0 ? 1 : 0;
}
static GS_INLINE void gs_shadow_trip(uint64_t slot) {
    uint64_t off = (slot & 255ULL) * 8ULL;
    gs_atomic_store_u64((void *)&gs_shadow_slots[off + 1], 1);
}
#endif

/* std's match_byte16 and match_high_bit16: 16-byte group compare and MSB
   extraction into a 16-bit mask (bit k = lane k). The caller has checked
   0 <= i <= s.len - 16. SSE2 on x86-64, NEON on ARM64, exact SWAR elsewhere. */
/* Host-compiled SIMD kernels exposed for TinyCC JIT + web-stack byte scanners. */
GS_API uint32_t gs_jit_match_byte16(sl_u8 s, int64_t i, uint8_t b);
GS_API uint32_t gs_jit_match_high_bit16(sl_u8 s, int64_t i);
GS_API int64_t gs_html_escape_scan(sl_u8 s);
GS_API int64_t gs_http_find_crlf(sl_u8 s);
GS_API void gs_lut16(sl_u8 lut, sl_u8 idx, sl_u8 out);
GS_API int64_t gs_nibble_find16(sl_u8 lo, sl_u8 hi, sl_u8 s);
GS_API uint8_t gs_valid_utf8(sl_u8 s);
/* CP-151: 6 coarse bulk AVX2 `GS_API` macro-kernels + runtime hw_caps bridge for TinyCC `--fast` / JIT. */
GS_API uint64_t gs_hw_caps_rt(void);
GS_API int64_t gs_avx2_count_byte(sl_u8 s, uint8_t target);
GS_API uint64_t gs_avx2_scan_delim_nl_64(sl_u8 s, int64_t off, uint8_t sep, uint64_t *nl_out);
GS_API int64_t gs_avx2_json_scan_structural(sl_u8 text, uint32_t *out, int64_t out_cap);
GS_API int64_t gs_avx2_teddy_find(sl_u8 lo0, sl_u8 hi0, sl_u8 lo1, sl_u8 hi1, int64_t fp_len,
                                  sl_u8 hay, int64_t at, uint64_t *mask_out);
GS_API void gs_avx2_fastscan32_lut4_acc(sl_u8 lut32, sl_u8 packed, int64_t cbytes, uint32_t *totals32);
GS_API void gs_avx2_blake3_hash8(sl_u8 blk8k, uint64_t base_counter, const uint32_t *key8, uint32_t flags, uint32_t *out_cvs64);
/* 54A-HW-CRYPTO-AEAD: SHA-NI, keyed AES-NI hash, triple-fused NT+AES-CTR+CRC32C,
   1-pass NT+AES-GCM AEAD, and AuthenticAMD-only PREFETCHNTA slice wrappers. */
static GS_INLINE int64_t gs_sha256_blocks(uint32_t *state8, sl_u8 blocks) {
    return gs_sha256_blocks_bytes(state8, blocks.data, blocks.len);
}
static GS_INLINE uint64_t gs_aes_hash64(sl_u8 data, uint64_t seed0, uint64_t seed1) {
    return gs_aes_hash64_bytes(data.data, data.len, seed0, seed1);
}
static GS_INLINE uint32_t gs_aes128_ctr_nt_crc32c(sl_u8 key16, sl_u8 nonce12, uint32_t init_ctr,
                                                  uint32_t init_crc, sl_u8 dst, sl_u8 src) {
    return gs_aes128_ctr_nt_crc32c_bytes(key16.data, key16.len, nonce12.data, nonce12.len,
                                         init_ctr, init_crc, dst.data, dst.len, src.data, src.len);
}
static GS_INLINE int64_t gs_aes128_gcm_seal_nt(sl_u8 key16, sl_u8 nonce12, sl_u8 aad,
                                               sl_u8 dst, sl_u8 src, sl_u8 tag16) {
    return gs_aes128_gcm_seal_nt_bytes(key16.data, key16.len, nonce12.data, nonce12.len,
                                       aad.data, aad.len, dst.data, dst.len, src.data, src.len,
                                       tag16.data, tag16.len);
}
static GS_INLINE int64_t gs_aes128_gcm_open(sl_u8 key16, sl_u8 nonce12, sl_u8 aad,
                                            sl_u8 dst, sl_u8 src, sl_u8 tag16) {
    return gs_aes128_gcm_open_bytes(key16.data, key16.len, nonce12.data, nonce12.len,
                                    aad.data, aad.len, dst.data, dst.len, src.data, src.len,
                                    tag16.data, tag16.len);
}
static GS_INLINE void gs_prefetch_nta_amd_slice(sl_u8 buf, int64_t off) {
    if (!buf.data || off < 0 || off >= buf.len) return;
    gs_prefetch_nta_amd(buf.data + off);
}

#if !defined(__TINYC__) && !defined(__CPPGM__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#include <immintrin.h>
static GS_INLINE uint32_t gs_match_byte16(sl_u8 s, int64_t i, uint8_t b) {
    __m128i g = _mm_loadu_si128((const __m128i *)(s.data + i));
    return (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8((char)b)));
}
static GS_INLINE uint32_t gs_match_high_bit16(sl_u8 s, int64_t i) {
    __m128i g = _mm_loadu_si128((const __m128i *)(s.data + i));
    return (uint32_t)_mm_movemask_epi8(g);
}
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64)) && !defined(__ARM_BIG_ENDIAN)
#define GS_HAS_ARM64_NEON 1
#include <arm_neon.h>
static uint32_t gs_neon_pack16(uint8x16_t mask) {
    static const uint8_t w[16] = {1, 2, 4, 8, 16, 32, 64, 128, 1, 2, 4, 8, 16, 32, 64, 128};
    uint8x16_t m = vandq_u8(mask, vld1q_u8(w));
    return (uint32_t)vaddv_u8(vget_low_u8(m)) | ((uint32_t)vaddv_u8(vget_high_u8(m)) << 8);
}
static uint32_t gs_match_byte16(sl_u8 s, int64_t i, uint8_t b) {
    return gs_neon_pack16(vceqq_u8(vld1q_u8(s.data + i), vdupq_n_u8(b)));
}
static uint32_t gs_match_high_bit16(sl_u8 s, int64_t i) {
    return gs_neon_pack16(vcltzq_s8(vld1q_s8((const int8_t *)(s.data + i))));
}
#elif (defined(__TINYC__) || defined(__CPPGM__)) && defined(GS_SEPARATE_RUNTIME)
static uint32_t gs_match_byte16(sl_u8 s, int64_t i, uint8_t b) { return gs_jit_match_byte16(s, i, b); }
static uint32_t gs_match_high_bit16(sl_u8 s, int64_t i) { return gs_jit_match_high_bit16(s, i); }
#else
static uint32_t gs_match_byte16(sl_u8 s, int64_t i, uint8_t b) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    uint32_t r = 0;
    for (int k = 0; k < 16; k++)
        if (s.data[i + k] == b) r |= 1u << k;
    return r;
#else
    uint64_t w0, w1;
    memcpy(&w0, s.data + i, 8);
    memcpy(&w1, s.data + i + 8, 8);
    const uint64_t L = 0x0101010101010101ULL, H = 0x8080808080808080ULL;
    uint64_t needle = L * b;
    uint64_t d0 = w0 ^ needle, m0 = H & ~(d0 | ((d0 | H) - L));
    uint64_t d1 = w1 ^ needle, m1 = H & ~(d1 | ((d1 | H) - L));
    uint32_t r0 = (uint32_t)(((m0 >> 7) * 0x0102040810204080ULL) >> 56);
    uint32_t r1 = (uint32_t)(((m1 >> 7) * 0x0102040810204080ULL) >> 56);
    return r0 | (r1 << 8);
#endif
}
static uint32_t gs_match_high_bit16(sl_u8 s, int64_t i) {
#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    uint32_t r = 0;
    for (int k = 0; k < 16; k++)
        if (s.data[i + k] & 0x80) r |= 1u << k;
    return r;
#else
    uint64_t w0, w1;
    memcpy(&w0, s.data + i, 8);
    memcpy(&w1, s.data + i + 8, 8);
    const uint64_t H = 0x8080808080808080ULL;
    uint32_t r0 = (uint32_t)((((w0 & H) >> 7) * 0x0102040810204080ULL) >> 56);
    uint32_t r1 = (uint32_t)((((w1 & H) >> 7) * 0x0102040810204080ULL) >> 56);
    return r0 | (r1 << 8);
#endif
}
#endif

/* std's add_carry and sub_borrow: a + b + c with its carry out through k,
   and a - b - c with its borrow out, where any nonzero c counts as 1. c is
   normalized on every path because MSVC's intrinsics read only a byte of
   it, as zero or nonzero, while the builtins and the comparisons would add
   all of it. In a chain c is the last call's 0 or 1, and the C compiler
   drops the test. Sum and carry come from
   one call, so that the C compiler sees one addition with carry in and out:
   clang's (and GCC 14's) __builtin_addcll and __builtin_subcll, which LLVM
   chains through the flags (adc and sbb on x86-64, adcs and sbcs on arm64),
   MSVC's _addcarry_u64 and _subborrow_u64, and elsewhere unsigned
   comparisons. With the sum and the carry apart, as comparisons on a sum
   computed again, clang left a setb or cset and an add at every limb: P-256
   ECDH ran 10.8k op/s against 13.7k on an i7-8700 (clang 17), and 10.5k
   against 16.2k on an Apple M1. */
#if !(defined(__TINYC__) && defined(GS_SEPARATE_RUNTIME) && !defined(GS_RUNTIME_OBJECT))
#if defined(__has_builtin) && !defined(__TINYC__)
#if __has_builtin(__builtin_addcll) && __has_builtin(__builtin_subcll)
#define GS_ADDC_BUILTIN 1
#endif
#endif
#if !defined(GS_ADDC_BUILTIN) && defined(_MSC_VER) && !defined(__clang__) && defined(_M_X64)
#include <intrin.h>
#define GS_ADDC_MSVC 1
#endif
static GS_INLINE uint64_t gs_add_carry(uint64_t a, uint64_t b, uint64_t c, uint64_t *k) {
    c = c != 0;
#if defined(GS_ADDC_BUILTIN)
    unsigned long long co;
    uint64_t s = __builtin_addcll(a, b, c, &co);
    *k = co;
    return s;
#elif defined(GS_ADDC_MSVC)
    unsigned long long s;
    *k = _addcarry_u64((unsigned char)c, a, b, &s);
    return s;
#else
    uint64_t s = a + b;
    uint64_t t = s + c;
    *k = (uint64_t)(s < a) | (uint64_t)(t < s);
    return t;
#endif
}

static GS_INLINE uint64_t gs_sub_borrow(uint64_t a, uint64_t b, uint64_t c, uint64_t *k) {
    c = c != 0;
#if defined(GS_ADDC_BUILTIN)
    unsigned long long bo;
    uint64_t d = __builtin_subcll(a, b, c, &bo);
    *k = bo;
    return d;
#elif defined(GS_ADDC_MSVC)
    unsigned long long d;
    *k = _subborrow_u64((unsigned char)c, a, b, &d);
    return d;
#else
    uint64_t d = a - b;
    *k = (uint64_t)(a < b) | (uint64_t)(d < c);
    return d - c;
#endif
}
#endif

#ifdef GS_SEPARATE_RUNTIME
GS_API uint64_t gs_rt_mul_hi(uint64_t a, uint64_t b);
GS_API uint64_t gs_rt_mul_wide(uint64_t a, uint64_t b, uint64_t *lo);
GS_API uint64_t gs_rt_add_carry(uint64_t a, uint64_t b, uint64_t c, uint64_t *k);
GS_API uint64_t gs_rt_sub_borrow(uint64_t a, uint64_t b, uint64_t c, uint64_t *k);
#ifdef GS_RUNTIME_OBJECT
/* Their definitions, in the runtime object alone: extern by the
   declarations above (no GS_API here, which the JIT's symbol table would
   list a second time). */
uint64_t gs_rt_mul_hi(uint64_t a, uint64_t b) { return gs_mul_hi(a, b); }
uint64_t gs_rt_mul_wide(uint64_t a, uint64_t b, uint64_t *lo) { return gs_mul_wide(a, b, lo); }
uint64_t gs_rt_add_carry(uint64_t a, uint64_t b, uint64_t c, uint64_t *k) { return gs_add_carry(a, b, c, k); }
uint64_t gs_rt_sub_borrow(uint64_t a, uint64_t b, uint64_t c, uint64_t *k) { return gs_sub_borrow(a, b, c, k); }
#endif
#endif

/* std's rotl, rotr and byte_swap, so each is one instruction rather than an
   idiom the C compiler may or may not recognize: MSVC's intrinsics, GCC's
   and clang's byte-swap builtins, and the rotate idiom both GCC and clang
   turn into rol/ror. Under TinyCC they are plain shifts. The count is taken
   modulo the width, so a negative one turns the other way. */
static GS_INLINE uint32_t gs_rotl32(uint32_t x, int64_t n) {
#if defined(_MSC_VER) && !defined(__clang__)
    return _rotl(x, (int)(n & 31));
#elif defined(__TINYC__) && defined(__x86_64__)
    uint8_t c = (uint8_t)(n & 31);
    __asm__("roll %%cl, %0" : "+r"(x) : "c"(c) : "cc");
    return x;
#else
    uint32_t s = (uint32_t)n & 31;
    return (x << s) | (x >> (-s & 31));
#endif
}
static GS_INLINE uint64_t gs_rotl64(uint64_t x, int64_t n) {
#if defined(_MSC_VER) && !defined(__clang__)
    return _rotl64(x, (int)(n & 63));
#elif defined(__TINYC__) && defined(__x86_64__)
    uint8_t c = (uint8_t)(n & 63);
    __asm__("rolq %%cl, %0" : "+r"(x) : "c"(c) : "cc");
    return x;
#else
    uint32_t s = (uint32_t)n & 63;
    return (x << s) | (x >> (-s & 63));
#endif
}
static GS_INLINE uint32_t gs_rotr32(uint32_t x, int64_t n) {
#if defined(_MSC_VER) && !defined(__clang__)
    return _rotr(x, (int)(n & 31));
#elif defined(__TINYC__) && defined(__x86_64__)
    uint8_t c = (uint8_t)(n & 31);
    __asm__("rorl %%cl, %0" : "+r"(x) : "c"(c) : "cc");
    return x;
#else
    uint32_t s = (uint32_t)n & 31;
    return (x >> s) | (x << (-s & 31));
#endif
}
static GS_INLINE uint64_t gs_rotr64(uint64_t x, int64_t n) {
#if defined(_MSC_VER) && !defined(__clang__)
    return _rotr64(x, (int)(n & 63));
#elif defined(__TINYC__) && defined(__x86_64__)
    uint8_t c = (uint8_t)(n & 63);
    __asm__("rorq %%cl, %0" : "+r"(x) : "c"(c) : "cc");
    return x;
#else
    uint32_t s = (uint32_t)n & 63;
    return (x >> s) | (x << (-s & 63));
#endif
}
static GS_INLINE uint16_t gs_byte_swap16(uint16_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __builtin_bswap16(x);
#elif defined(_MSC_VER)
    return _byteswap_ushort(x);
#else
    return (uint16_t)((x << 8) | (x >> 8));
#endif
}
static GS_INLINE uint32_t gs_byte_swap32(uint32_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __builtin_bswap32(x);
#elif defined(_MSC_VER)
    return _byteswap_ulong(x);
#elif defined(__TINYC__) && defined(__x86_64__)
    __asm__("bswapl %0" : "+r"(x));
    return x;
#else
    return (x << 24) | ((x & 0xFF00) << 8) | ((x >> 8) & 0xFF00) | (x >> 24);
#endif
}
static GS_INLINE uint64_t gs_byte_swap64(uint64_t x) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
    return __builtin_bswap64(x);
#elif defined(_MSC_VER)
    return _byteswap_uint64(x);
#elif defined(__TINYC__) && defined(__x86_64__)
    __asm__("bswapq %0" : "+r"(x));
    return x;
#else
    return ((uint64_t)gs_byte_swap32((uint32_t)x) << 32) | gs_byte_swap32((uint32_t)(x >> 32));
#endif
}

GS_API uint8_t gs_os_read_file(sl_u8 path, gs_rref out);
GS_API int64_t gs_os_read_file_range(sl_u8 path, int64_t offset, int64_t max, gs_rref out);
GS_API uint8_t gs_os_write_file(sl_u8 path, sl_u8 data);
GS_API uint8_t gs_os_write_file_atomic(sl_u8 path, sl_u8 data);
GS_API uint8_t gs_os_append_file(sl_u8 path, sl_u8 data);
GS_API uint8_t gs_os_append_file_sync(sl_u8 path, sl_u8 data);
GS_API uint8_t gs_os_file_exists(sl_u8 path);
GS_API uint8_t gs_os_remove_file(sl_u8 path);
GS_API uint8_t gs_os_rename_file(sl_u8 from, sl_u8 to);
GS_API uint8_t gs_os_make_dir(sl_u8 path);
GS_API uint8_t gs_os_is_dir(sl_u8 path);
GS_API uint8_t gs_os_remove_dir(sl_u8 path);
GS_API uint8_t gs_os_list_dir(sl_u8 path, gs_rref out);
GS_API uint8_t gs_os_list_dir_kinds(sl_u8 path, gs_rref out);
GS_API uint8_t gs_os_read_dir_fast(sl_u8 path, gs_rref out);
GS_API uint8_t gs_os_read_dir_du(sl_u8 path, gs_rref dirs_out, int64_t *bytes_out,
                                 int64_t *disk_out, int64_t *files_out, gs_rref hardlinks_out);
GS_API int64_t gs_os_dir_open(sl_u8 path);
GS_API int64_t gs_os_dir_openat(int64_t parent_fd, sl_u8 name);
GS_API void    gs_os_dir_close(int64_t fd);
GS_API uint8_t gs_os_read_dir_fast_fd(int64_t fd, gs_rref out);
GS_API uint8_t gs_os_read_file_at(int64_t parent_fd, sl_u8 name, gs_rref out);
GS_API uint8_t gs_os_cap_read_file(sl_u8 root, sl_u8 rel, gs_rref out);
GS_API uint8_t gs_os_cap_write_file(sl_u8 root, sl_u8 rel, sl_u8 data);
GS_API uint64_t gs_os_cap_mmap_shared(sl_u8 root, sl_u8 rel);
GS_API uint8_t gs_os_cap_entry_kind(sl_u8 dir, sl_u8 name);
GS_API uint64_t gs_os_confine_process(sl_u8 fs_root, uint8_t allow_write, uint8_t allow_io, uint8_t allow_extern, uint8_t allow_thread);
GS_API uint8_t gs_os_read_dir_du_fd(int64_t fd, gs_rref dirs_out, int64_t *bytes_out,
                                    int64_t *disk_out, int64_t *files_out, gs_rref hardlinks_out);
GS_API uint8_t gs_os_cwd(gs_rref out);
GS_API int64_t gs_os_exec(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, int64_t timeout_ms,
                          gs_rref out_stdout, gs_rref out_stderr);
GS_API int64_t gs_os_exec_stdin(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, sl_u8 stdin_buf,
                                int64_t timeout_ms, gs_rref out_stdout, gs_rref out_stderr);
GS_API uint8_t gs_os_stat(sl_u8 path, int64_t *size_out, int64_t *mtime_ns_out, uint8_t *kind_out);
GS_API int64_t gs_os_pid(void);
GS_API uint8_t gs_os_is_tty(int64_t fd);
GS_API void gs_os_signal_init(void);
GS_API int64_t gs_os_signal_fired(void);
GS_API int64_t gs_os_file_open(sl_u8 path, int64_t mode);
GS_API int64_t gs_os_file_read(int64_t h, gs_rref out, int64_t max);
GS_API int64_t gs_os_file_write(int64_t h, sl_u8 data);
GS_API uint8_t gs_os_file_flush(int64_t h);
GS_API uint8_t gs_os_file_close(int64_t h);
GS_API uint64_t gs_os_mmap_open(sl_u8 path, int64_t *len_out);
GS_API void gs_os_mmap_close(uint64_t base, int64_t len);
GS_API int64_t gs_os_mmap_read(uint64_t base, int64_t size, int64_t off, int64_t max, gs_rref out);
GS_API int64_t gs_os_spawn(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul);
GS_API int64_t gs_os_spawn_ex(sl_u8 argv_nul, sl_u8 cwd, sl_u8 env_nul, uint8_t capture_stderr);
GS_API int64_t gs_os_child_write(int64_t h, sl_u8 data);
GS_API void gs_os_child_close_stdin(int64_t h);
GS_API uint8_t gs_os_child_read_line(int64_t h, gs_rref out);
GS_API int64_t gs_os_child_read_line_timeout(int64_t h, gs_rref out, int64_t timeout_ms);
GS_API int64_t gs_os_child_read_stderr(int64_t h, gs_rref out);
GS_API int64_t gs_os_child_wait(int64_t h);
GS_API int64_t gs_os_child_kill(int64_t h);
GS_API int64_t gs_os_child_kill_tree(int64_t h);
GS_API uint8_t gs_os_dev_signal_ready(void);
GS_API int64_t gs_os_proc_peak_rss_kib(int64_t target_pid);
GS_API uint8_t gs_os_proc_cpu_ticks(int64_t target_pid, int64_t *utime_out, int64_t *stime_out);
GS_API int64_t gs_os_try_write_stdout(sl_u8 s);
GS_API int32_t gs_os_try_flush_stdout(void);
GS_API void gs_os_write_stdout(sl_u8 s);
GS_API void gs_os_write_stderr(sl_u8 s);
GS_API void gs_os_flush_stdout(void);
GS_API void gs_ct_emit(sl_u8 s);
GS_API void gs_ct_decls(gs_rref out);
GS_API void gs_ct_table(int64_t which, gs_rref out);
GS_API void gs_ct_check(void);
GS_API void gs_ct_depth_fail(void);
GS_API void gs_ct_progress(sl_u8 label, int64_t done, int64_t total);
GS_API void gs_ct_fail(sl_u8 msg, sl_u8 file, int64_t line);
GS_API uint8_t gs_os_read_line(gs_rref out);
GS_API void gs_os_read_stdin(gs_rref out);
GS_API uint8_t gs_os_read_stdin_max(gs_rref out, int64_t max);
GS_API int64_t gs_os_arg_count(void);
GS_API void gs_os_arg(int64_t i, gs_rref out);
GS_API uint8_t gs_os_getenv(sl_u8 name, gs_rref out);
GS_API uint8_t gs_os_resource_dir(gs_rref out);
GS_API uint8_t gs_os_list_sep(void);
GS_API uint8_t gs_os_temp_dir(gs_rref out);
GS_API uint8_t gs_os_home_dir(gs_rref out);
GS_API int64_t gs_os_time_ns(void);
GS_API int64_t gs_os_clock_ns(void);
GS_API void gs_os_sleep_ms(int64_t ms);
GS_API uint64_t gs_os_random_u64(void);
GS_API uint8_t gs_os_random_bytes(sl_u8 out);
/* os.trim_memory: discards unused complete pages of this thread program's
   data stacks. Defined with the region registry it walks (runtime_impl.h),
   but declared here like the other os primitives, so that no prototype is
   emitted for it. For generated code only, whose callers write back their
   cached tops first; C called from Goose must not call it. 0 means an OS
   request failed; a top outside its region panics. */
GS_API uint8_t gs_trim_memory(void);
/* The shortest digits of a finite double, by magnitude: the ones print
   writes (runtime_impl.h's gs_float_digits), into dig, which holds at least
   17. Their count, and in *point the power of ten they are a fraction of:
   they spell 0.d1 d2 ... * 10^*point. 0 for zero, NaN and the infinities.
   Behind std's float_text::shortest_digits, for json's format_number. */
GS_API int64_t gs_f64_digits(double x, sl_u8 dig, int64_t *point);
/* std's slice_pool (stdlib/slice_pool_internal.goose) keeps its freelist in
   a checked copy of the runtime's span tree (runtime_os.h): `nodes` is a
   node[>..] of GS_SPAN_NODE-byte nodes, and `tree` its header, a field
   beside it. A corrupt tree is reported at `at`, where the program called
   slice_pool (SFunction::takesloc). */
GS_API int64_t gs_slice_pool_place(gs_rref nodes, void *tree, int64_t len, int64_t cnt,
                                   const gs_loc *at);
GS_API void gs_slice_pool_free(gs_rref nodes, void *tree, int64_t idx, int64_t cnt,
                               const gs_loc *at);
GS_API int64_t gs_slice_pool_regrow(gs_rref nodes, void *tree, int64_t len, int64_t idx,
                                    int64_t ol, int64_t cnt, const gs_loc *at);
/* slice_pool's trim: discards the complete pages inside every free span of
   `items`, elements of `elem` bytes; 0 means an OS request failed. */
GS_API uint8_t gs_slice_pool_trim(gs_rref nodes, void *tree, sl_u8 items, int64_t elem,
                                  const gs_loc *at);
/* Mechanical Sympathy Tier A-Tooling (Stage 34B): serialized cycle counter,
   PMU/page-fault profiler, thread core pinning, and huge-page buffers. */
GS_API uint64_t gs_rdtscp(void);
GS_API int64_t gs_pmu_begin(void);
GS_API void gs_pmu_end(int64_t handle, sl_u8 out64);
GS_API int64_t gs_pmu_group_open(void);
GS_API void gs_pmu_group_begin(int64_t handle);
GS_API void gs_pmu_group_end(int64_t handle, sl_u8 out64);
GS_API void gs_pmu_group_close(int64_t handle);
GS_API uint8_t gs_os_proc_io(sl_u8 out48);
GS_API uint8_t gs_os_pin_thread(int64_t core_id);
GS_API int64_t gs_os_numa_node(void);
GS_API uint64_t gs_os_alloc_huge(int64_t bytes);
GS_API uint64_t gs_os_alloc_huge_numa(int64_t bytes, int64_t node);
GS_API void gs_os_free_huge(uint64_t ptr, int64_t bytes);
GS_API uint8_t gs_os_huge_write(uint64_t ptr, int64_t cap, int64_t off, sl_u8 src);
GS_API uint8_t gs_os_huge_read(uint64_t ptr, int64_t cap, int64_t off, sl_u8 dst);
GS_API uint64_t gs_os_shared_page_new(uint64_t ptr, int64_t bytes);
GS_API uint64_t gs_os_shared_page_from_static(sl_u8 s);
GS_API uint64_t gs_os_mmap_open_shared(sl_u8 path);
GS_API uint64_t gs_os_mmap_open_shared_ex(sl_u8 path, uint8_t eager);
GS_API void gs_os_shared_page_advise_willneed(uint64_t h);
GS_API uint64_t gs_os_shared_page_add_refs(uint64_t h, int64_t n);
GS_API uint64_t gs_os_shared_page_clone(uint64_t h);
GS_API void gs_os_shared_page_release(uint64_t h);
GS_API int64_t gs_os_shared_page_kind(uint64_t h);
GS_API uint64_t gs_os_shared_page_release_fn(void);
GS_API uint64_t gs_os_shared_page_ptr(uint64_t h);
GS_API int64_t gs_os_shared_page_len(uint64_t h);
GS_API uint64_t gs_os_shared_page_refs(uint64_t h);
GS_API uint8_t gs_os_shared_page_read(uint64_t h, int64_t off, sl_u8 dst);
/* CP-189a: Unprivileged hardware double-mapped VirtualRing (Win10/11 VirtualAlloc2+MapViewOfFile3, Linux memfd+mmap). */
GS_API uint64_t gs_os_vring_create(int64_t min_bytes);
GS_API void gs_os_vring_free(uint64_t h);
GS_API int64_t gs_os_vring_cap(uint64_t h);
GS_API uint8_t gs_os_vring_mirrored(uint64_t h);
GS_API uint8_t gs_os_vring_write(uint64_t h, int64_t off, sl_u8 src);
GS_API uint8_t gs_os_vring_read(uint64_t h, int64_t off, sl_u8 dst);
GS_API sl_u8 gs_os_vring_span(uint64_t h);
GS_API uint64_t gs_os_vring_base(uint64_t h);

/* Mechanical Sympathy Tier B (Stage 35A): Portable Typed SIMD Primitives,
   clmul64, pext/pdep, and non-temporal vector stores.
   Each operation has a bit-exact portable `_sw` implementation and, on x86-64
   GCC/Clang/MSVC (excluding TinyCC & ARM64EC), a target-attributed `_hw`
   implementation selected via `GS_SIMD_*_MODE` (flipped to `hw` inside
   `simd fn` AVX2/AVX-512 clones or under `--cpu=native` / `-march=x86-64-v3`). */
#define GS_SIMD_CAT2(a, b) a##b
#define GS_SIMD_CAT(a, b) GS_SIMD_CAT2(a, b)

#if !defined(__TINYC__) && !defined(__CPPGM__) && (defined(__x86_64__) || defined(_M_X64)) && !defined(_M_ARM64EC)
#define GS_HAS_X86_TIERB 1
#define GS_HAS_WASM_SIMD128 0
#ifndef GS_HAS_ARM64_NEON
#define GS_HAS_ARM64_NEON 0
#endif
#define GS_SIMD_HW_MODE hw
#if defined(__GNUC__) || defined(__clang__)
#define GS_TGT_AVX2 __attribute__((target("avx2")))
#define GS_TGT_AVX2_FMA __attribute__((target("avx2,fma")))
#define GS_TGT_PCLMUL __attribute__((target("pclmul,sse2")))
#define GS_TGT_BMI2 __attribute__((target("bmi2")))
#else
#define GS_TGT_AVX2
#define GS_TGT_AVX2_FMA
#define GS_TGT_PCLMUL
#define GS_TGT_BMI2
#endif
#ifdef __AVX2__
#define GS_SIMD_AVX2_BASE hw
#else
#define GS_SIMD_AVX2_BASE sw
#endif
#if defined(__AVX2__) && (defined(__FMA__) || (defined(_MSC_VER) && !defined(__clang__)))
#define GS_SIMD_FMA_BASE hw
#else
#define GS_SIMD_FMA_BASE sw
#endif
#if defined(__PCLMUL__) || (defined(_MSC_VER) && !defined(__clang__) && defined(__AVX2__))
#define GS_SIMD_PCLMUL_BASE hw
#else
#define GS_SIMD_PCLMUL_BASE sw
#endif
#if defined(__BMI2__) || (defined(_MSC_VER) && !defined(__clang__) && defined(__AVX2__))
#define GS_SIMD_BMI2_BASE hw
#else
#define GS_SIMD_BMI2_BASE sw
#endif
#elif defined(__wasm_simd128__)
#include <wasm_simd128.h>
#define GS_HAS_X86_TIERB 0
#define GS_HAS_WASM_SIMD128 1
#ifndef GS_HAS_ARM64_NEON
#define GS_HAS_ARM64_NEON 0
#endif
#define GS_SIMD_HW_MODE sw
#define GS_SIMD_AVX2_BASE hw
#define GS_SIMD_FMA_BASE hw
#define GS_SIMD_PCLMUL_BASE sw
#define GS_SIMD_BMI2_BASE sw
#else
#define GS_HAS_X86_TIERB 0
#define GS_HAS_WASM_SIMD128 0
#ifndef GS_HAS_ARM64_NEON
#define GS_HAS_ARM64_NEON 0
#endif
#define GS_SIMD_HW_MODE sw
#define GS_SIMD_AVX2_BASE sw
#define GS_SIMD_FMA_BASE sw
#define GS_SIMD_PCLMUL_BASE sw
#define GS_SIMD_BMI2_BASE sw
#endif
#ifndef GS_SIMD_AVX2_MODE
#define GS_SIMD_AVX2_MODE GS_SIMD_AVX2_BASE
#endif
#ifndef GS_SIMD_FMA_MODE
#define GS_SIMD_FMA_MODE GS_SIMD_FMA_BASE
#endif
#ifndef GS_SIMD_PCLMUL_MODE
#define GS_SIMD_PCLMUL_MODE GS_SIMD_PCLMUL_BASE
#endif
#ifndef GS_SIMD_BMI2_MODE
#define GS_SIMD_BMI2_MODE GS_SIMD_BMI2_BASE
#endif

static GS_INLINE void gs_sfence(void) {
#if GS_HAS_X86_TIERB
    _mm_sfence();
#elif !defined(__TINYC__) && (defined(__aarch64__) || defined(_M_ARM64) || defined(_M_ARM64EC))
#if defined(_MSC_VER) && !defined(__clang__)
    __dmb(_ARM64_BARRIER_ISHST);
#else
    __asm__ __volatile__("dmb ishst" ::: "memory");
#endif
#endif
}
static GS_INLINE void gs_v16_copy(const void *src, void *dst) { memcpy(dst, src, 16); }
static GS_INLINE void gs_v32_copy(const void *src, void *dst) { memcpy(dst, src, 32); }

/* --- Scalar GF(2) carryless multiply (clmul64) & BMI2 pext/pdep --- */
static GS_INLINE uint64_t gs_clmul64_sw(uint64_t a, uint64_t b) {
#if (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__) && !defined(__CPPGM__)
    if (__builtin_constant_p(b) && b == ~0ULL) {
        a ^= a << 1; a ^= a << 2; a ^= a << 4;
        a ^= a << 8; a ^= a << 16; a ^= a << 32;
        return a;
    }
#endif
    uint64_t r = 0, av = a, bv = gs_ct_barrier_u64(b);
    for (int i = 0; i < 64; i++) {
        uint64_t m = 0ULL - gs_ct_barrier_u64(bv & 1ULL);
        r ^= av & m;
        av <<= 1;
        bv >>= 1;
    }
    return r;
}
static GS_INLINE uint64_t gs_pext_u64_sw(uint64_t a, uint64_t mask) {
    uint64_t res = 0, bit = 1;
    while (mask) {
        uint64_t lsb = mask & (0ULL - mask);
        if (a & lsb) res |= bit;
        bit <<= 1;
        mask &= mask - 1;
    }
    return res;
}
static GS_INLINE uint64_t gs_pdep_u64_sw(uint64_t a, uint64_t mask) {
    uint64_t res = 0, bit = 1;
    while (mask) {
        uint64_t lsb = mask & (0ULL - mask);
        if (a & bit) res |= lsb;
        bit <<= 1;
        mask &= mask - 1;
    }
    return res;
}
#if GS_HAS_X86_TIERB
static GS_TGT_PCLMUL GS_INLINE uint64_t gs_clmul64_hw(uint64_t a, uint64_t b) {
    __m128i va = _mm_cvtsi64_si128((long long)a);
    __m128i vb = _mm_cvtsi64_si128((long long)b);
    return (uint64_t)_mm_cvtsi128_si64(_mm_clmulepi64_si128(va, vb, 0x00));
}
static GS_TGT_BMI2 GS_INLINE uint64_t gs_pext_u64_hw(uint64_t a, uint64_t mask) {
    return (uint64_t)_pext_u64(a, mask);
}
static GS_TGT_BMI2 GS_INLINE uint64_t gs_pdep_u64_hw(uint64_t a, uint64_t mask) {
    return (uint64_t)_pdep_u64(a, mask);
}
#endif
static inline uint64_t gs_clmul64(uint64_t a, uint64_t b) {
    return GS_SIMD_CAT(gs_clmul64_, GS_SIMD_PCLMUL_BASE)(a, b);
}
static inline uint64_t gs_pext_u64(uint64_t a, uint64_t mask) {
    return GS_SIMD_CAT(gs_pext_u64_, GS_SIMD_BMI2_BASE)(a, mask);
}
static inline uint64_t gs_pdep_u64(uint64_t a, uint64_t mask) {
    return GS_SIMD_CAT(gs_pdep_u64_, GS_SIMD_BMI2_BASE)(a, mask);
}
#define gs_clmul64(a, b) GS_SIMD_CAT(gs_clmul64_, GS_SIMD_PCLMUL_MODE)((a), (b))
#define gs_pext_u64(a, m) GS_SIMD_CAT(gs_pext_u64_, GS_SIMD_BMI2_MODE)((a), (m))
#define gs_pdep_u64(a, m) GS_SIMD_CAT(gs_pdep_u64_, GS_SIMD_BMI2_MODE)((a), (m))

/* --- 16B u8x16 & 32B u8x32 vector ops --- */
static GS_INLINE void gs_v16_pshufb_sw(const void *tbl, const void *idx, void *out) {
    const uint8_t *t = (const uint8_t *)tbl, *x = (const uint8_t *)idx;
    uint8_t r[16];
    for (int i = 0; i < 16; i++) r[i] = (x[i] & 0x80u) ? 0u : t[x[i] & 15u];
    memcpy(out, r, 16);
}
static GS_INLINE void gs_v32_pshufb_sw(const void *tbl, const void *idx, void *out) {
    const uint8_t *t = (const uint8_t *)tbl, *x = (const uint8_t *)idx;
    uint8_t r[32];
    for (int i = 0; i < 16; i++) r[i] = (x[i] & 0x80u) ? 0u : t[x[i] & 15u];
    for (int i = 0; i < 16; i++) r[16 + i] = (x[16 + i] & 0x80u) ? 0u : t[16 + (x[16 + i] & 15u)];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v16_cmpeq_u8_sw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t r[16];
    for (int i = 0; i < 16; i++) r[i] = (pa[i] == pb[i]) ? 0xFFu : 0u;
    memcpy(out, r, 16);
}
static GS_INLINE void gs_v32_cmpeq_u8_sw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t r[32];
    for (int i = 0; i < 32; i++) r[i] = (pa[i] == pb[i]) ? 0xFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE uint32_t gs_v16_movemask_u8_sw(const void *a) {
    const uint8_t *pa = (const uint8_t *)a;
    uint32_t m = 0;
    for (int i = 0; i < 16; i++) m |= ((uint32_t)(pa[i] >> 7)) << i;
    return m;
}
static GS_INLINE uint32_t gs_v32_movemask_u8_sw(const void *a) {
    const uint8_t *pa = (const uint8_t *)a;
    uint32_t m = 0;
    for (int i = 0; i < 32; i++) m |= ((uint32_t)(pa[i] >> 7)) << i;
    return m;
}
static GS_INLINE void gs_v32_min_u8_sw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t r[32];
    for (int i = 0; i < 32; i++) r[i] = pa[i] < pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_u8_sw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t r[32];
    for (int i = 0; i < 32; i++) r[i] = pa[i] > pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_shr4_u8_sw(const void *a, void *out) {
    const uint8_t *pa = (const uint8_t *)a;
    uint8_t *po = (uint8_t *)out;
#if GS_HAS_ARM64_NEON
    vst1q_u8(po, vshrq_n_u8(vld1q_u8(pa), 4));
    vst1q_u8(po + 16, vshrq_n_u8(vld1q_u8(pa + 16), 4));
#else
    uint8_t r[32];
    for (int i = 0; i < 32; i++) r[i] = (uint8_t)(pa[i] >> 4);
    memcpy(po, r, 32);
#endif
}
static GS_INLINE void gs_v32_broadcast16_u8_sw(const void *a, void *out) {
    const uint8_t *pa = (const uint8_t *)a;
    uint8_t *po = (uint8_t *)out;
#if GS_HAS_ARM64_NEON
    uint8x16_t v = vld1q_u8(pa);
    vst1q_u8(po, v);
    vst1q_u8(po + 16, v);
#else
    uint8_t r[16];
    memcpy(r, pa, 16);
    memcpy(po, r, 16);
    memcpy(po + 16, r, 16);
#endif
}
static GS_INLINE void gs_v32_store_nt_sw(void *dst, const void *src) {
    memcpy(dst, src, 32);
}

/* --- 32B u32x8 / i32x8 / f32x8 vector ops --- */
static GS_INLINE void gs_v32_add_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] + pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_sub_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] - pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_xor_u8_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] ^ pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_and_u8_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] & pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpeq_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] == pb[i] ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpgt_i32_sw(const void *a, const void *b, void *out) {
    int32_t pa[8], pb[8]; uint32_t r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] > pb[i] ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpgt_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] > pb[i] ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_min_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] < pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] > pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_min_i32_sw(const void *a, const void *b, void *out) {
    int32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] < pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_i32_sw(const void *a, const void *b, void *out) {
    int32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] > pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_permd_u32_sw(const void *src, const void *idx, void *out) {
    uint32_t s[8], ix[8], r[8];
    memcpy(s, src, 32); memcpy(ix, idx, 32);
    for (int i = 0; i < 8; i++) r[i] = s[ix[i] & 7u];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_pmovzxbd_sw(const void *src8, void *out) {
    const uint8_t *s = (const uint8_t *)src8;
    uint32_t r[8];
    for (int i = 0; i < 8; i++) r[i] = (uint32_t)s[i];
    memcpy(out, r, 32);
}
static GS_INLINE uint32_t gs_v32_movemask_32_sw(const void *a) {
    uint32_t pa[8], m = 0;
    memcpy(pa, a, 32);
    for (int i = 0; i < 8; i++) m |= ((pa[i] >> 31) & 1u) << i;
    return m;
}
static GS_INLINE uint32_t gs_v32_cmpgt_mask8_f32_bytes_sw(sl_u8 s, int64_t boff, float thresh) {
    float v[8];
    memcpy(v, s.data + boff, 32);
    uint32_t m = 0;
    for (int i = 0; i < 8; i++) { if (v[i] > thresh) m |= (1u << i); }
    return m;
}
static GS_INLINE void gs_v32_cmplt_f32_sw(const void *a, const void *b, void *out) {
    float pa[8], pb[8]; uint32_t r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] < pb[i]) ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmple_f32_sw(const void *a, const void *b, void *out) {
    float pa[8], pb[8]; uint32_t r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] <= pb[i]) ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpeq_f32_sw(const void *a, const void *b, void *out) {
    float pa[8], pb[8]; uint32_t r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] == pb[i]) ? 0xFFFFFFFFu : 0u;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_min_f32_sw(const void *a, const void *b, void *out) {
    float pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] < pb[i]) ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_f32_sw(const void *a, const void *b, void *out) {
    float pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] > pb[i]) ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_blendv_32_sw(const void *a, const void *b, const void *mask, void *out) {
    uint32_t pa[8], pb[8], pm[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pm, mask, 32);
    for (int i = 0; i < 8; i++) r[i] = (pm[i] & 0x80000000u) ? pb[i] : pa[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_unpacklo_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    r[0]=pa[0]; r[1]=pb[0]; r[2]=pa[1]; r[3]=pb[1]; r[4]=pa[4]; r[5]=pb[4]; r[6]=pa[5]; r[7]=pb[5];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_unpackhi_u32_sw(const void *a, const void *b, void *out) {
    uint32_t pa[8], pb[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    r[0]=pa[2]; r[1]=pb[2]; r[2]=pa[3]; r[3]=pb[3]; r[4]=pa[6]; r[5]=pb[6]; r[6]=pa[7]; r[7]=pb[7];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_unpacklo_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    r[0]=pa[0]; r[1]=pb[0]; r[2]=pa[2]; r[3]=pb[2];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_unpackhi_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    r[0]=pa[1]; r[1]=pb[1]; r[2]=pa[3]; r[3]=pb[3];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_perm2x128_lo_sw(const void *a, const void *b, void *out) {
    uint8_t r[32];
    memcpy(r, a, 16); memcpy(r + 16, b, 16);
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_perm2x128_hi_sw(const void *a, const void *b, void *out) {
    uint8_t r[32];
    memcpy(r, (const uint8_t *)a + 16, 16); memcpy(r + 16, (const uint8_t *)b + 16, 16);
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_rotr_u32_sw(const void *a, int64_t rbits, void *out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 32); return; }
    uint32_t pa[8], r[8];
    memcpy(pa, a, 32);
    for (int i = 0; i < 8; i++) r[i] = (pa[i] >> s) | (pa[i] << (32u - s));
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v16_rotr_u32_sw(const void *a, int64_t rbits, void *out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 16); return; }
    uint32_t pa[4], r[4];
    memcpy(pa, a, 16);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] >> s) | (pa[i] << (32u - s));
    memcpy(out, r, 16);
}

/* --- 32B u64x4 / f64x4 vector ops --- */
static GS_INLINE void gs_v32_cmpeq_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] == pb[i] ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpgt_i64_sw(const void *a, const void *b, void *out) {
    int64_t pa[4], pb[4]; uint64_t r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] > pb[i] ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpgt_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] > pb[i] ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_min_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] < pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_u64_sw(const void *a, const void *b, void *out) {
    uint64_t pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] > pb[i] ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE uint32_t gs_v32_movemask_64_sw(const void *a) {
    uint64_t pa[4]; uint32_t m = 0;
    memcpy(pa, a, 32);
    for (int i = 0; i < 4; i++) m |= (uint32_t)((pa[i] >> 63) & 1ULL) << i;
    return m;
}
static GS_INLINE void gs_v32_cmplt_f64_sw(const void *a, const void *b, void *out) {
    double pa[4], pb[4]; uint64_t r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] < pb[i]) ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmple_f64_sw(const void *a, const void *b, void *out) {
    double pa[4], pb[4]; uint64_t r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] <= pb[i]) ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_cmpeq_f64_sw(const void *a, const void *b, void *out) {
    double pa[4], pb[4]; uint64_t r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] == pb[i]) ? ~0ULL : 0ULL;
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_min_f64_sw(const void *a, const void *b, void *out) {
    double pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] < pb[i]) ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_max_f64_sw(const void *a, const void *b, void *out) {
    double pa[4], pb[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 4; i++) r[i] = (pa[i] > pb[i]) ? pa[i] : pb[i];
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_blendv_64_sw(const void *a, const void *b, const void *mask, void *out) {
    uint64_t pa[4], pb[4], pm[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pm, mask, 32);
    for (int i = 0; i < 4; i++) r[i] = (pm[i] >> 63) ? pb[i] : pa[i];
    memcpy(out, r, 32);
}
/* Track 37C-Perf-3: FMA (fused 1-rounding when HW FMA is active, separate a*b+c otherwise;
   <= 0.5 ULP of |a*b|+|c|, <= 1 ULP on same-sign operands, matching math::mul_add on GCC/Clang)
   + 5 bit-exact i16x16/u16x16/i8x32 widening & dot ops. */
static GS_INLINE void gs_v32_fma_f32_sw(const void *a, const void *b, const void *c, void *out) {
#if GS_HAS_ARM64_NEON
    float pa[8], pb[8], pc[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pc, c, 32);
    vst1q_f32(r, vfmaq_f32(vld1q_f32(pc), vld1q_f32(pa), vld1q_f32(pb)));
    vst1q_f32(r + 4, vfmaq_f32(vld1q_f32(pc + 4), vld1q_f32(pa + 4), vld1q_f32(pb + 4)));
    memcpy(out, r, 32);
#else
    float pa[8], pb[8], pc[8], r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pc, c, 32);
    for (int i = 0; i < 8; i++) r[i] = pa[i] * pb[i] + pc[i];
    memcpy(out, r, 32);
#endif
}
static GS_INLINE void gs_v32_fma_f64_sw(const void *a, const void *b, const void *c, void *out) {
#if GS_HAS_ARM64_NEON
    double pa[4], pb[4], pc[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pc, c, 32);
    vst1q_f64(r, vfmaq_f64(vld1q_f64(pc), vld1q_f64(pa), vld1q_f64(pb)));
    vst1q_f64(r + 2, vfmaq_f64(vld1q_f64(pc + 2), vld1q_f64(pa + 2), vld1q_f64(pb + 2)));
    memcpy(out, r, 32);
#else
    double pa[4], pb[4], pc[4], r[4];
    memcpy(pa, a, 32); memcpy(pb, b, 32); memcpy(pc, c, 32);
    for (int i = 0; i < 4; i++) r[i] = pa[i] * pb[i] + pc[i];
    memcpy(out, r, 32);
#endif
}
static GS_INLINE void gs_v32_add_i16_sw(const void *a, const void *b, void *out) {
#if GS_HAS_ARM64_NEON
    int16_t pa[16], pb[16], r[16];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    vst1q_s16(r, vaddq_s16(vld1q_s16(pa), vld1q_s16(pb)));
    vst1q_s16(r + 8, vaddq_s16(vld1q_s16(pa + 8), vld1q_s16(pb + 8)));
    memcpy(out, r, 32);
#else
    uint16_t pa[16], pb[16], r[16];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 16; i++) r[i] = (uint16_t)(pa[i] + pb[i]);
    memcpy(out, r, 32);
#endif
}
static GS_INLINE void gs_v32_cvtepi8_i16_sw(const void *a16, void *out) {
#if GS_HAS_ARM64_NEON
    int8_t pa[16]; int16_t r[16];
    memcpy(pa, a16, 16);
    int8x16_t v = vld1q_s8(pa);
    vst1q_s16(r, vmovl_s8(vget_low_s8(v)));
    vst1q_s16(r + 8, vmovl_s8(vget_high_s8(v)));
    memcpy(out, r, 32);
#else
    int8_t pa[16]; int16_t r[16];
    memcpy(pa, a16, 16);
    for (int i = 0; i < 16; i++) r[i] = (int16_t)pa[i];
    memcpy(out, r, 32);
#endif
}
static GS_INLINE void gs_v32_madd_i16_sw(const void *a, const void *b, void *out) {
    int16_t pa[16], pb[16]; uint32_t r[8];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 8; i++) {
        uint32_t p0 = (uint32_t)((int32_t)pa[2 * i] * (int32_t)pb[2 * i]);
        uint32_t p1 = (uint32_t)((int32_t)pa[2 * i + 1] * (int32_t)pb[2 * i + 1]);
        r[i] = p0 + p1;
    }
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_maddubs_u8_i8_sw(const void *a, const void *b, void *out) {
    uint8_t pa[32]; int8_t pb[32]; int16_t r[16];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 16; i++) {
        int32_t s = (int32_t)pa[2 * i] * (int32_t)pb[2 * i] +
                    (int32_t)pa[2 * i + 1] * (int32_t)pb[2 * i + 1];
        if (s > 32767) s = 32767;
        else if (s < -32768) s = -32768;
        r[i] = (int16_t)s;
    }
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_sign_i8_sw(const void *a, const void *b, void *out) {
    uint8_t pa[32], r[32]; int8_t pb[32];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 32; i++) {
        if (pb[i] < 0) r[i] = (uint8_t)(0u - (uint32_t)pa[i]);
        else if (pb[i] == 0) r[i] = 0u;
        else r[i] = pa[i];
    }
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_mulhi_u16_sw(const void *a, const void *b, void *out) {
    uint16_t pa[16], pb[16], r[16];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 16; i++) r[i] = (uint16_t)(((uint32_t)pa[i] * (uint32_t)pb[i]) >> 16);
    memcpy(out, r, 32);
}
static GS_INLINE void gs_v32_mullo_i16_sw(const void *a, const void *b, void *out) {
    uint16_t pa[16], pb[16], r[16];
    memcpy(pa, a, 32); memcpy(pb, b, 32);
    for (int i = 0; i < 16; i++) r[i] = (uint16_t)((uint32_t)pa[i] * (uint32_t)pb[i]);
    memcpy(out, r, 32);
}

#ifndef GS_RESTRICT
#if defined(_MSC_VER)
#define GS_RESTRICT __restrict
#elif defined(__GNUC__) || defined(__clang__)
#define GS_RESTRICT __restrict__
#else
#define GS_RESTRICT
#endif
#endif

#if GS_HAS_X86_TIERB
static GS_TGT_AVX2 GS_INLINE void gs_v16_pshufb_hw(const void *GS_RESTRICT tbl, const void *GS_RESTRICT idx, void *GS_RESTRICT out) {
    _mm_storeu_si128((__m128i *)out,
                     _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)tbl),
                                      _mm_loadu_si128((const __m128i *)idx)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_pshufb_hw(const void *GS_RESTRICT tbl, const void *GS_RESTRICT idx, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_shuffle_epi8(_mm256_loadu_si256((const __m256i *)tbl),
                                            _mm256_loadu_si256((const __m256i *)idx)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v16_cmpeq_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm_storeu_si128((__m128i *)out,
                     _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)a),
                                    _mm_loadu_si128((const __m128i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpeq_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)a),
                                          _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE uint32_t gs_v16_movemask_u8_hw(const void *GS_RESTRICT a) {
    return (uint32_t)_mm_movemask_epi8(_mm_loadu_si128((const __m128i *)a));
}
static GS_TGT_AVX2 GS_INLINE uint32_t gs_v32_movemask_u8_hw(const void *GS_RESTRICT a) {
    return (uint32_t)_mm256_movemask_epi8(_mm256_loadu_si256((const __m256i *)a));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_min_epu8(_mm256_loadu_si256((const __m256i *)a),
                                        _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_max_epu8(_mm256_loadu_si256((const __m256i *)a),
                                        _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_shr4_u8_hw(const void *GS_RESTRICT a, void *GS_RESTRICT out) {
    __m256i v = _mm256_loadu_si256((const __m256i *)a);
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_and_si256(_mm256_srli_epi16(v, 4), _mm256_set1_epi8(0x0F)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_broadcast16_u8_hw(const void *GS_RESTRICT a, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)a)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_store_nt_hw(void *GS_RESTRICT dst, const void *GS_RESTRICT src) {
    __m256i v = _mm256_loadu_si256((const __m256i *)src);
    if (((uintptr_t)dst & 31u) == 0) _mm256_stream_si256((__m256i *)dst, v);
    else _mm256_storeu_si256((__m256i *)dst, v);
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpeq_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpeq_epi32(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpgt_i32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpgt_epi32(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpgt_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    __m256i bias = _mm256_set1_epi32((int)0x80000000u);
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpgt_epi32(_mm256_xor_si256(_mm256_loadu_si256((const __m256i *)a), bias),
                                           _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)b), bias)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_min_epu32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_max_epu32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_i32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_min_epi32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_i32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_max_epi32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_permd_u32_hw(const void *GS_RESTRICT src, const void *GS_RESTRICT idx, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_permutevar8x32_epi32(_mm256_loadu_si256((const __m256i *)src),
                                                    _mm256_loadu_si256((const __m256i *)idx)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_pmovzxbd_hw(const void *GS_RESTRICT src8, void *GS_RESTRICT out) {
    __m128i lo = _mm_loadl_epi64((const __m128i *)src8);
    _mm256_storeu_si256((__m256i *)out, _mm256_cvtepu8_epi32(lo));
}
static GS_TGT_AVX2 GS_INLINE uint32_t gs_v32_movemask_32_hw(const void *GS_RESTRICT a) {
    return (uint32_t)_mm256_movemask_ps(_mm256_loadu_ps((const float *)a));
}
static GS_TGT_AVX2 GS_INLINE uint32_t gs_v32_cmpgt_mask8_f32_bytes_hw(sl_u8 s, int64_t boff, float thresh) {
    return (uint32_t)_mm256_movemask_ps(
        _mm256_cmp_ps(_mm256_set1_ps(thresh), _mm256_loadu_ps((const float *)(s.data + boff)), _CMP_LT_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmplt_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_cmp_ps(_mm256_loadu_ps((const float *)a),
                                                 _mm256_loadu_ps((const float *)b), _CMP_LT_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmple_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_cmp_ps(_mm256_loadu_ps((const float *)a),
                                                 _mm256_loadu_ps((const float *)b), _CMP_LE_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpeq_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_cmp_ps(_mm256_loadu_ps((const float *)a),
                                                 _mm256_loadu_ps((const float *)b), _CMP_EQ_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_min_ps(_mm256_loadu_ps((const float *)a),
                                                 _mm256_loadu_ps((const float *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_max_ps(_mm256_loadu_ps((const float *)a),
                                                 _mm256_loadu_ps((const float *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_blendv_32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, const void *GS_RESTRICT mask, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_blendv_ps(_mm256_loadu_ps((const float *)a),
                                                    _mm256_loadu_ps((const float *)b),
                                                    _mm256_loadu_ps((const float *)mask)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpeq_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpeq_epi64(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpgt_i64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpgt_epi64(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpgt_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    __m256i bias = _mm256_set1_epi64x((long long)0x8000000000000000ULL);
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cmpgt_epi64(_mm256_xor_si256(_mm256_loadu_si256((const __m256i *)a), bias),
                                           _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)b), bias)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    __m256i va = _mm256_loadu_si256((const __m256i *)a);
    __m256i vb = _mm256_loadu_si256((const __m256i *)b);
    __m256i bias = _mm256_set1_epi64x((long long)0x8000000000000000ULL);
    __m256i gt = _mm256_cmpgt_epi64(_mm256_xor_si256(va, bias), _mm256_xor_si256(vb, bias));
    _mm256_storeu_si256((__m256i *)out, _mm256_blendv_epi8(va, vb, gt));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    __m256i va = _mm256_loadu_si256((const __m256i *)a);
    __m256i vb = _mm256_loadu_si256((const __m256i *)b);
    __m256i bias = _mm256_set1_epi64x((long long)0x8000000000000000ULL);
    __m256i gt = _mm256_cmpgt_epi64(_mm256_xor_si256(va, bias), _mm256_xor_si256(vb, bias));
    _mm256_storeu_si256((__m256i *)out, _mm256_blendv_epi8(vb, va, gt));
}
static GS_TGT_AVX2 GS_INLINE uint32_t gs_v32_movemask_64_hw(const void *GS_RESTRICT a) {
    return (uint32_t)_mm256_movemask_pd(_mm256_loadu_pd((const double *)a));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmplt_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_cmp_pd(_mm256_loadu_pd((const double *)a),
                                                  _mm256_loadu_pd((const double *)b), _CMP_LT_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmple_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_cmp_pd(_mm256_loadu_pd((const double *)a),
                                                  _mm256_loadu_pd((const double *)b), _CMP_LE_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cmpeq_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_cmp_pd(_mm256_loadu_pd((const double *)a),
                                                  _mm256_loadu_pd((const double *)b), _CMP_EQ_OQ));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_min_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_min_pd(_mm256_loadu_pd((const double *)a),
                                                  _mm256_loadu_pd((const double *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_max_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_max_pd(_mm256_loadu_pd((const double *)a),
                                                  _mm256_loadu_pd((const double *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_blendv_64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, const void *GS_RESTRICT mask, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_blendv_pd(_mm256_loadu_pd((const double *)a),
                                                     _mm256_loadu_pd((const double *)b),
                                                     _mm256_loadu_pd((const double *)mask)));
}
static GS_TGT_AVX2_FMA GS_INLINE void gs_v32_fma_f32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, const void *GS_RESTRICT c, void *GS_RESTRICT out) {
    _mm256_storeu_ps((float *)out, _mm256_fmadd_ps(_mm256_loadu_ps((const float *)a),
                                                   _mm256_loadu_ps((const float *)b),
                                                   _mm256_loadu_ps((const float *)c)));
}
static GS_TGT_AVX2_FMA GS_INLINE void gs_v32_fma_f64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, const void *GS_RESTRICT c, void *GS_RESTRICT out) {
    _mm256_storeu_pd((double *)out, _mm256_fmadd_pd(_mm256_loadu_pd((const double *)a),
                                                    _mm256_loadu_pd((const double *)b),
                                                    _mm256_loadu_pd((const double *)c)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_add_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_add_epi32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_sub_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_sub_epi32(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_xor_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_xor_si256(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_and_u8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_and_si256(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_add_i16_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_add_epi16(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_cvtepi8_i16_hw(const void *GS_RESTRICT a16, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i *)a16)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_madd_i16_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_madd_epi16(_mm256_loadu_si256((const __m256i *)a),
                                          _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_maddubs_u8_i8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_maddubs_epi16(_mm256_loadu_si256((const __m256i *)a),
                                             _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_sign_i8_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_sign_epi8(_mm256_loadu_si256((const __m256i *)a),
                                         _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_mulhi_u16_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_mulhi_epu16(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_mullo_i16_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_mullo_epi16(_mm256_loadu_si256((const __m256i *)a),
                                           _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_unpacklo_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_unpacklo_epi32(_mm256_loadu_si256((const __m256i *)a),
                                              _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_unpackhi_u32_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_unpackhi_epi32(_mm256_loadu_si256((const __m256i *)a),
                                              _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_unpacklo_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_unpacklo_epi64(_mm256_loadu_si256((const __m256i *)a),
                                              _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_unpackhi_u64_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_unpackhi_epi64(_mm256_loadu_si256((const __m256i *)a),
                                              _mm256_loadu_si256((const __m256i *)b)));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_perm2x128_lo_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_permute2x128_si256(_mm256_loadu_si256((const __m256i *)a),
                                                  _mm256_loadu_si256((const __m256i *)b), 0x20));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_perm2x128_hi_hw(const void *GS_RESTRICT a, const void *GS_RESTRICT b, void *GS_RESTRICT out) {
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_permute2x128_si256(_mm256_loadu_si256((const __m256i *)a),
                                                  _mm256_loadu_si256((const __m256i *)b), 0x31));
}
static GS_TGT_AVX2 GS_INLINE void gs_v32_rotr_u32_hw(const void *GS_RESTRICT a, int64_t rbits, void *GS_RESTRICT out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 32); return; }
    __m256i v = _mm256_loadu_si256((const __m256i *)a);
    _mm256_storeu_si256((__m256i *)out,
                        _mm256_or_si256(_mm256_srli_epi32(v, (int)s), _mm256_slli_epi32(v, (int)(32u - s))));
}
static GS_TGT_AVX2 GS_INLINE void gs_v16_rotr_u32_hw(const void *GS_RESTRICT a, int64_t rbits, void *GS_RESTRICT out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 16); return; }
    __m128i v = _mm_loadu_si128((const __m128i *)a);
    _mm_storeu_si128((__m128i *)out,
                     _mm_or_si128(_mm_srli_epi32(v, (int)s), _mm_slli_epi32(v, (int)(32u - s))));
}
#elif GS_HAS_WASM_SIMD128
/* Stage 37A-4 W2: Deterministic Baseline WebAssembly SIMD128 (`v128`) Backend.
   Bit-exact parity with x86_64 AVX2 & scalar across all 42 bit-exact `vsimd` ops (+ 2 baseline 2-rounding FMA ops):
   - `pshufb`: masks idx with 0x8F before `wasm_i8x16_swizzle` (matches x86 mod-16 wrap for 16..127!).
   - `min/max f32/f64`: uses `wasm_f32x4_pmin(b, a)` / `pmax(b, a)` for exact `a < b ? a : b` NaN parity. */
#define GS_W2_BIN(fn, op) \
    static GS_INLINE void fn(const void *a, const void *b, void *out) { \
        const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; \
        uint8_t *po = (uint8_t *)out; \
        wasm_v128_store(po, op(wasm_v128_load(pa), wasm_v128_load(pb))); \
        wasm_v128_store(po + 16, op(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16))); \
    }

static GS_INLINE void gs_v16_pshufb_hw(const void *tbl, const void *idx, void *out) {
    v128_t vt = wasm_v128_load(tbl);
    v128_t vi = wasm_v128_and(wasm_v128_load(idx), wasm_i8x16_splat((int8_t)0x8F));
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(out, wasm_i8x16_relaxed_swizzle(vt, vi));
#else
    wasm_v128_store(out, wasm_i8x16_swizzle(vt, vi));
#endif
}
static GS_INLINE void gs_v32_pshufb_hw(const void *tbl, const void *idx, void *out) {
    const uint8_t *pt = (const uint8_t *)tbl, *pi = (const uint8_t *)idx;
    uint8_t *po = (uint8_t *)out;
    v128_t m = wasm_i8x16_splat((int8_t)0x8F);
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(po, wasm_i8x16_relaxed_swizzle(wasm_v128_load(pt), wasm_v128_and(wasm_v128_load(pi), m)));
    wasm_v128_store(po + 16, wasm_i8x16_relaxed_swizzle(wasm_v128_load(pt + 16), wasm_v128_and(wasm_v128_load(pi + 16), m)));
#else
    wasm_v128_store(po, wasm_i8x16_swizzle(wasm_v128_load(pt), wasm_v128_and(wasm_v128_load(pi), m)));
    wasm_v128_store(po + 16, wasm_i8x16_swizzle(wasm_v128_load(pt + 16), wasm_v128_and(wasm_v128_load(pi + 16), m)));
#endif
}
static GS_INLINE void gs_v16_cmpeq_u8_hw(const void *a, const void *b, void *out) {
    wasm_v128_store(out, wasm_i8x16_eq(wasm_v128_load(a), wasm_v128_load(b)));
}
GS_W2_BIN(gs_v32_cmpeq_u8_hw, wasm_i8x16_eq)
static GS_INLINE uint32_t gs_v16_movemask_u8_hw(const void *a) {
    return (uint32_t)wasm_i8x16_bitmask(wasm_v128_load(a));
}
static GS_INLINE uint32_t gs_v32_movemask_u8_hw(const void *a) {
    const uint8_t *p = (const uint8_t *)a;
    return (uint32_t)wasm_i8x16_bitmask(wasm_v128_load(p)) |
           ((uint32_t)wasm_i8x16_bitmask(wasm_v128_load(p + 16)) << 16);
}
GS_W2_BIN(gs_v32_min_u8_hw, wasm_u8x16_min)
GS_W2_BIN(gs_v32_max_u8_hw, wasm_u8x16_max)
static GS_INLINE void gs_v32_shr4_u8_hw(const void *a, void *out) {
    const uint8_t *pa = (const uint8_t *)a;
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_u8x16_shr(wasm_v128_load(pa), 4));
    wasm_v128_store(po + 16, wasm_u8x16_shr(wasm_v128_load(pa + 16), 4));
}
static GS_INLINE void gs_v32_broadcast16_u8_hw(const void *a, void *out) {
    v128_t v = wasm_v128_load(a);
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, v);
    wasm_v128_store(po + 16, v);
}
static GS_INLINE void gs_v32_store_nt_hw(void *dst, const void *src) { memcpy(dst, src, 32); }
GS_W2_BIN(gs_v32_cmpeq_u32_hw, wasm_i32x4_eq)
GS_W2_BIN(gs_v32_cmpgt_i32_hw, wasm_i32x4_gt)
GS_W2_BIN(gs_v32_cmpgt_u32_hw, wasm_u32x4_gt)
GS_W2_BIN(gs_v32_min_u32_hw, wasm_u32x4_min)
GS_W2_BIN(gs_v32_max_u32_hw, wasm_u32x4_max)
GS_W2_BIN(gs_v32_min_i32_hw, wasm_i32x4_min)
GS_W2_BIN(gs_v32_max_i32_hw, wasm_i32x4_max)
static GS_INLINE v128_t gs_w_permd_half(v128_t s0, v128_t s1, v128_t ix) {
    v128_t m = wasm_v128_and(ix, wasm_i32x4_splat(7));
    v128_t b = wasm_i8x16_shuffle(m, m, 0,0,0,0, 4,4,4,4, 8,8,8,8, 12,12,12,12);
    v128_t b4 = wasm_i8x16_add(wasm_i8x16_shl(b, 2),
                               wasm_i8x16_const(0,1,2,3, 0,1,2,3, 0,1,2,3, 0,1,2,3));
    v128_t lo = wasm_i8x16_swizzle(s0, b4);
    v128_t hi = wasm_i8x16_swizzle(s1, wasm_i8x16_sub(b4, wasm_i8x16_splat(16)));
    return wasm_v128_or(lo, hi);
}
static GS_INLINE void gs_v32_permd_u32_hw(const void *src, const void *idx, void *out) {
    const uint8_t *ps = (const uint8_t *)src, *pi = (const uint8_t *)idx;
    uint8_t *po = (uint8_t *)out;
    v128_t s0 = wasm_v128_load(ps), s1 = wasm_v128_load(ps + 16);
    wasm_v128_store(po,      gs_w_permd_half(s0, s1, wasm_v128_load(pi)));
    wasm_v128_store(po + 16, gs_w_permd_half(s0, s1, wasm_v128_load(pi + 16)));
}
static GS_INLINE void gs_v32_unpacklo_u32_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po,      wasm_i32x4_shuffle(wasm_v128_load(pa),      wasm_v128_load(pb),      0, 4, 1, 5));
    wasm_v128_store(po + 16, wasm_i32x4_shuffle(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), 0, 4, 1, 5));
}
static GS_INLINE void gs_v32_unpackhi_u32_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po,      wasm_i32x4_shuffle(wasm_v128_load(pa),      wasm_v128_load(pb),      2, 6, 3, 7));
    wasm_v128_store(po + 16, wasm_i32x4_shuffle(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), 2, 6, 3, 7));
}
static GS_INLINE void gs_v32_unpacklo_u64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po,      wasm_i64x2_shuffle(wasm_v128_load(pa),      wasm_v128_load(pb),      0, 2));
    wasm_v128_store(po + 16, wasm_i64x2_shuffle(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), 0, 2));
}
static GS_INLINE void gs_v32_unpackhi_u64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b; uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po,      wasm_i64x2_shuffle(wasm_v128_load(pa),      wasm_v128_load(pb),      1, 3));
    wasm_v128_store(po + 16, wasm_i64x2_shuffle(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), 1, 3));
}
static GS_INLINE void gs_v32_perm2x128_lo_hw(const void *a, const void *b, void *out) {
    v128_t v0 = wasm_v128_load(a), v1 = wasm_v128_load(b);
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, v0);
    wasm_v128_store(po + 16, v1);
}
static GS_INLINE void gs_v32_perm2x128_hi_hw(const void *a, const void *b, void *out) {
    v128_t v0 = wasm_v128_load((const uint8_t *)a + 16), v1 = wasm_v128_load((const uint8_t *)b + 16);
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, v0);
    wasm_v128_store(po + 16, v1);
}
static GS_INLINE void gs_v32_rotr_u32_hw(const void *a, int64_t rbits, void *out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 32); return; }
    const uint8_t *pa = (const uint8_t *)a; uint8_t *po = (uint8_t *)out;
    v128_t v0 = wasm_v128_load(pa), v1 = wasm_v128_load(pa + 16);
    wasm_v128_store(po,      wasm_v128_or(wasm_u32x4_shr(v0, s), wasm_i32x4_shl(v0, 32u - s)));
    wasm_v128_store(po + 16, wasm_v128_or(wasm_u32x4_shr(v1, s), wasm_i32x4_shl(v1, 32u - s)));
}
static GS_INLINE void gs_v16_rotr_u32_hw(const void *a, int64_t rbits, void *out) {
    uint32_t s = (uint32_t)rbits & 31u;
    if (s == 0u) { memcpy(out, a, 16); return; }
    v128_t v = wasm_v128_load(a);
    wasm_v128_store(out, wasm_v128_or(wasm_u32x4_shr(v, s), wasm_i32x4_shl(v, 32u - s)));
}
static GS_INLINE void gs_v32_pmovzxbd_hw(const void *src8, void *out) {
    uint64_t raw = 0;
    memcpy(&raw, src8, 8);
    v128_t u16s = wasm_u16x8_extend_low_u8x16(wasm_v128_load64_zero(&raw));
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_u32x4_extend_low_u16x8(u16s));
    wasm_v128_store(po + 16, wasm_u32x4_extend_high_u16x8(u16s));
}
static GS_INLINE uint32_t gs_v32_movemask_32_hw(const void *a) {
    const uint8_t *p = (const uint8_t *)a;
    return (uint32_t)wasm_i32x4_bitmask(wasm_v128_load(p)) |
           ((uint32_t)wasm_i32x4_bitmask(wasm_v128_load(p + 16)) << 4);
}
static GS_INLINE uint32_t gs_v32_cmpgt_mask8_f32_bytes_hw(sl_u8 s, int64_t boff, float thresh) {
    const uint8_t *p = s.data + boff;
    v128_t vt = wasm_f32x4_splat(thresh);
    return (uint32_t)wasm_i32x4_bitmask(wasm_f32x4_lt(vt, wasm_v128_load(p))) |
           ((uint32_t)wasm_i32x4_bitmask(wasm_f32x4_lt(vt, wasm_v128_load(p + 16))) << 4);
}
GS_W2_BIN(gs_v32_cmplt_f32_hw, wasm_f32x4_lt)
GS_W2_BIN(gs_v32_cmple_f32_hw, wasm_f32x4_le)
GS_W2_BIN(gs_v32_cmpeq_f32_hw, wasm_f32x4_eq)
static GS_INLINE void gs_v32_min_f32_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_f32x4_pmin(wasm_v128_load(pb), wasm_v128_load(pa)));
    wasm_v128_store(po + 16, wasm_f32x4_pmin(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16)));
}
static GS_INLINE void gs_v32_max_f32_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_f32x4_pmax(wasm_v128_load(pb), wasm_v128_load(pa)));
    wasm_v128_store(po + 16, wasm_f32x4_pmax(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16)));
}
static GS_INLINE void gs_v32_blendv_32_hw(const void *a, const void *b, const void *mask, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b, *pm = (const uint8_t *)mask;
    uint8_t *po = (uint8_t *)out;
    v128_t m0 = wasm_i32x4_shr(wasm_v128_load(pm), 31);
    v128_t m1 = wasm_i32x4_shr(wasm_v128_load(pm + 16), 31);
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(po, wasm_i32x4_relaxed_laneselect(wasm_v128_load(pb), wasm_v128_load(pa), m0));
    wasm_v128_store(po + 16, wasm_i32x4_relaxed_laneselect(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16), m1));
#else
    wasm_v128_store(po, wasm_v128_bitselect(wasm_v128_load(pb), wasm_v128_load(pa), m0));
    wasm_v128_store(po + 16, wasm_v128_bitselect(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16), m1));
#endif
}
GS_W2_BIN(gs_v32_cmpeq_u64_hw, wasm_i64x2_eq)
GS_W2_BIN(gs_v32_cmpgt_i64_hw, wasm_i64x2_gt)
static GS_INLINE v128_t gs_w_gt_u64(v128_t a, v128_t b) {
    v128_t bias = wasm_i64x2_splat((int64_t)0x8000000000000000ULL);
    return wasm_i64x2_gt(wasm_v128_xor(a, bias), wasm_v128_xor(b, bias));
}
GS_W2_BIN(gs_v32_cmpgt_u64_hw, gs_w_gt_u64)
static GS_INLINE void gs_v32_min_u64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    v128_t a0 = wasm_v128_load(pa), b0 = wasm_v128_load(pb);
    v128_t a1 = wasm_v128_load(pa + 16), b1 = wasm_v128_load(pb + 16);
    wasm_v128_store(po, wasm_v128_bitselect(a0, b0, gs_w_gt_u64(b0, a0)));
    wasm_v128_store(po + 16, wasm_v128_bitselect(a1, b1, gs_w_gt_u64(b1, a1)));
}
static GS_INLINE void gs_v32_max_u64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    v128_t a0 = wasm_v128_load(pa), b0 = wasm_v128_load(pb);
    v128_t a1 = wasm_v128_load(pa + 16), b1 = wasm_v128_load(pb + 16);
    wasm_v128_store(po, wasm_v128_bitselect(a0, b0, gs_w_gt_u64(a0, b0)));
    wasm_v128_store(po + 16, wasm_v128_bitselect(a1, b1, gs_w_gt_u64(a1, b1)));
}
static GS_INLINE uint32_t gs_v32_movemask_64_hw(const void *a) {
    const uint8_t *p = (const uint8_t *)a;
    return (uint32_t)wasm_i64x2_bitmask(wasm_v128_load(p)) |
           ((uint32_t)wasm_i64x2_bitmask(wasm_v128_load(p + 16)) << 2);
}
GS_W2_BIN(gs_v32_cmplt_f64_hw, wasm_f64x2_lt)
GS_W2_BIN(gs_v32_cmple_f64_hw, wasm_f64x2_le)
GS_W2_BIN(gs_v32_cmpeq_f64_hw, wasm_f64x2_eq)
static GS_INLINE void gs_v32_min_f64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_f64x2_pmin(wasm_v128_load(pb), wasm_v128_load(pa)));
    wasm_v128_store(po + 16, wasm_f64x2_pmin(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16)));
}
static GS_INLINE void gs_v32_max_f64_hw(const void *a, const void *b, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b;
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_f64x2_pmax(wasm_v128_load(pb), wasm_v128_load(pa)));
    wasm_v128_store(po + 16, wasm_f64x2_pmax(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16)));
}
static GS_INLINE void gs_v32_blendv_64_hw(const void *a, const void *b, const void *mask, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b, *pm = (const uint8_t *)mask;
    uint8_t *po = (uint8_t *)out;
    v128_t m0 = wasm_i64x2_shr(wasm_v128_load(pm), 63);
    v128_t m1 = wasm_i64x2_shr(wasm_v128_load(pm + 16), 63);
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(po, wasm_i64x2_relaxed_laneselect(wasm_v128_load(pb), wasm_v128_load(pa), m0));
    wasm_v128_store(po + 16, wasm_i64x2_relaxed_laneselect(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16), m1));
#else
    wasm_v128_store(po, wasm_v128_bitselect(wasm_v128_load(pb), wasm_v128_load(pa), m0));
    wasm_v128_store(po + 16, wasm_v128_bitselect(wasm_v128_load(pb + 16), wasm_v128_load(pa + 16), m1));
#endif
}
static GS_INLINE void gs_v32_fma_f32_hw(const void *a, const void *b, const void *c, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b, *pc = (const uint8_t *)c;
    uint8_t *po = (uint8_t *)out;
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(po, wasm_f32x4_relaxed_madd(wasm_v128_load(pa), wasm_v128_load(pb), wasm_v128_load(pc)));
    wasm_v128_store(po + 16, wasm_f32x4_relaxed_madd(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), wasm_v128_load(pc + 16)));
#else
    wasm_v128_store(po, wasm_f32x4_add(wasm_f32x4_mul(wasm_v128_load(pa), wasm_v128_load(pb)), wasm_v128_load(pc)));
    wasm_v128_store(po + 16, wasm_f32x4_add(wasm_f32x4_mul(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16)), wasm_v128_load(pc + 16)));
#endif
}
static GS_INLINE void gs_v32_fma_f64_hw(const void *a, const void *b, const void *c, void *out) {
    const uint8_t *pa = (const uint8_t *)a, *pb = (const uint8_t *)b, *pc = (const uint8_t *)c;
    uint8_t *po = (uint8_t *)out;
#ifdef __wasm_relaxed_simd__
    wasm_v128_store(po, wasm_f64x2_relaxed_madd(wasm_v128_load(pa), wasm_v128_load(pb), wasm_v128_load(pc)));
    wasm_v128_store(po + 16, wasm_f64x2_relaxed_madd(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16), wasm_v128_load(pc + 16)));
#else
    wasm_v128_store(po, wasm_f64x2_add(wasm_f64x2_mul(wasm_v128_load(pa), wasm_v128_load(pb)), wasm_v128_load(pc)));
    wasm_v128_store(po + 16, wasm_f64x2_add(wasm_f64x2_mul(wasm_v128_load(pa + 16), wasm_v128_load(pb + 16)), wasm_v128_load(pc + 16)));
#endif
}
GS_W2_BIN(gs_v32_add_u32_hw, wasm_i32x4_add)
GS_W2_BIN(gs_v32_sub_u32_hw, wasm_i32x4_sub)
GS_W2_BIN(gs_v32_xor_u8_hw, wasm_v128_xor)
GS_W2_BIN(gs_v32_and_u8_hw, wasm_v128_and)
GS_W2_BIN(gs_v32_add_i16_hw, wasm_i16x8_add)
static GS_INLINE void gs_v32_cvtepi8_i16_hw(const void *a16, void *out) {
    v128_t v = wasm_v128_load(a16);
    uint8_t *po = (uint8_t *)out;
    wasm_v128_store(po, wasm_i16x8_extend_low_i8x16(v));
    wasm_v128_store(po + 16, wasm_i16x8_extend_high_i8x16(v));
}
GS_W2_BIN(gs_v32_madd_i16_hw, wasm_i32x4_dot_i16x8)
static GS_INLINE v128_t gs_w_maddubs_16(v128_t va, v128_t vb) {
#ifdef __wasm_relaxed_simd__
    /* Exact u8*i8 pairwise dot via 2-op i7 split: va = (va & 0x7F) + 2*((va & 0x80)>>1).
       p0 in [-32512, 32258], p1 in [-16384, 16256]; sat(sat(p0+p1)+p1) == sat(p0+2*p1) for all u8,i8. */
    v128_t a0 = wasm_v128_and(va, wasm_i8x16_splat(0x7F));
    v128_t a1 = wasm_u8x16_shr(wasm_v128_and(va, wasm_i8x16_splat((int8_t)0x80)), 1);
    v128_t p0 = wasm_i16x8_relaxed_dot_i8x16_i7x16(vb, a0);
    v128_t p1 = wasm_i16x8_relaxed_dot_i8x16_i7x16(vb, a1);
    return wasm_i16x8_add_sat(wasm_i16x8_add_sat(p0, p1), p1);
#else
    v128_t a_ev = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(va, va, 0,2,4,6,8,10,12,14, 0,0,0,0,0,0,0,0));
    v128_t a_od = wasm_u16x8_extend_low_u8x16(wasm_i8x16_shuffle(va, va, 1,3,5,7,9,11,13,15, 0,0,0,0,0,0,0,0));
    v128_t b_ev = wasm_i16x8_extend_low_i8x16(wasm_i8x16_shuffle(vb, vb, 0,2,4,6,8,10,12,14, 0,0,0,0,0,0,0,0));
    v128_t b_od = wasm_i16x8_extend_low_i8x16(wasm_i8x16_shuffle(vb, vb, 1,3,5,7,9,11,13,15, 0,0,0,0,0,0,0,0));
    /* Every individual product is in [-32640, +32385], fitting i16 exactly; add_sat gives exact saturation. */
    return wasm_i16x8_add_sat(wasm_i16x8_mul(a_ev, b_ev), wasm_i16x8_mul(a_od, b_od));
#endif
}
GS_W2_BIN(gs_v32_maddubs_u8_i8_hw, gs_w_maddubs_16)
static GS_INLINE v128_t gs_w_sign_i8_16(v128_t va, v128_t vb) {
    v128_t z = wasm_i8x16_splat(0);
    v128_t gt = wasm_i8x16_gt(vb, z);
    v128_t lt = wasm_i8x16_lt(vb, z);
    return wasm_v128_or(wasm_v128_and(va, gt), wasm_v128_and(wasm_i8x16_neg(va), lt));
}
GS_W2_BIN(gs_v32_sign_i8_hw, gs_w_sign_i8_16)
static GS_INLINE v128_t gs_w_mulhi_u16_8(v128_t va, v128_t vb) {
    v128_t lo = wasm_i32x4_mul(wasm_u32x4_extend_low_u16x8(va), wasm_u32x4_extend_low_u16x8(vb));
    v128_t hi = wasm_i32x4_mul(wasm_u32x4_extend_high_u16x8(va), wasm_u32x4_extend_high_u16x8(vb));
    return wasm_i16x8_shuffle(lo, hi, 1, 3, 5, 7, 9, 11, 13, 15);
}
GS_W2_BIN(gs_v32_mulhi_u16_hw, gs_w_mulhi_u16_8)
GS_W2_BIN(gs_v32_mullo_i16_hw, wasm_i16x8_mul)
#undef GS_W2_BIN
#endif

#define gs_v16_pshufb(t, i, o) GS_SIMD_CAT(gs_v16_pshufb_, GS_SIMD_AVX2_MODE)((t), (i), (o))
#define gs_v32_pshufb(t, i, o) GS_SIMD_CAT(gs_v32_pshufb_, GS_SIMD_AVX2_MODE)((t), (i), (o))
#define gs_v16_cmpeq_u8(a, b, o) GS_SIMD_CAT(gs_v16_cmpeq_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpeq_u8(a, b, o) GS_SIMD_CAT(gs_v32_cmpeq_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v16_movemask_u8(a) GS_SIMD_CAT(gs_v16_movemask_u8_, GS_SIMD_AVX2_MODE)((a))
#define gs_v32_movemask_u8(a) GS_SIMD_CAT(gs_v32_movemask_u8_, GS_SIMD_AVX2_MODE)((a))
#define gs_v32_min_u8(a, b, o) GS_SIMD_CAT(gs_v32_min_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_u8(a, b, o) GS_SIMD_CAT(gs_v32_max_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_shr4_u8(a, o) GS_SIMD_CAT(gs_v32_shr4_u8_, GS_SIMD_AVX2_MODE)((a), (o))
#define gs_v32_broadcast16_u8(a, o) GS_SIMD_CAT(gs_v32_broadcast16_u8_, GS_SIMD_AVX2_MODE)((a), (o))
#define gs_v32_store_nt(d, s) GS_SIMD_CAT(gs_v32_store_nt_, GS_SIMD_AVX2_MODE)((d), (s))
#define gs_v32_cmpeq_u32(a, b, o) GS_SIMD_CAT(gs_v32_cmpeq_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpgt_i32(a, b, o) GS_SIMD_CAT(gs_v32_cmpgt_i32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpgt_u32(a, b, o) GS_SIMD_CAT(gs_v32_cmpgt_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_min_u32(a, b, o) GS_SIMD_CAT(gs_v32_min_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_u32(a, b, o) GS_SIMD_CAT(gs_v32_max_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_min_i32(a, b, o) GS_SIMD_CAT(gs_v32_min_i32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_i32(a, b, o) GS_SIMD_CAT(gs_v32_max_i32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_permd_u32(s, i, o) GS_SIMD_CAT(gs_v32_permd_u32_, GS_SIMD_AVX2_MODE)((s), (i), (o))
#define gs_v32_pmovzxbd(s, o) GS_SIMD_CAT(gs_v32_pmovzxbd_, GS_SIMD_AVX2_MODE)((s), (o))
#define gs_v32_movemask_32(a) GS_SIMD_CAT(gs_v32_movemask_32_, GS_SIMD_AVX2_MODE)((a))
#define gs_v32_cmplt_f32(a, b, o) GS_SIMD_CAT(gs_v32_cmplt_f32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmple_f32(a, b, o) GS_SIMD_CAT(gs_v32_cmple_f32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpeq_f32(a, b, o) GS_SIMD_CAT(gs_v32_cmpeq_f32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_min_f32(a, b, o) GS_SIMD_CAT(gs_v32_min_f32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_f32(a, b, o) GS_SIMD_CAT(gs_v32_max_f32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_blendv_32(a, b, m, o) GS_SIMD_CAT(gs_v32_blendv_32_, GS_SIMD_AVX2_MODE)((a), (b), (m), (o))
#define gs_v32_cmpeq_u64(a, b, o) GS_SIMD_CAT(gs_v32_cmpeq_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpgt_i64(a, b, o) GS_SIMD_CAT(gs_v32_cmpgt_i64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpgt_u64(a, b, o) GS_SIMD_CAT(gs_v32_cmpgt_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_min_u64(a, b, o) GS_SIMD_CAT(gs_v32_min_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_u64(a, b, o) GS_SIMD_CAT(gs_v32_max_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_movemask_64(a) GS_SIMD_CAT(gs_v32_movemask_64_, GS_SIMD_AVX2_MODE)((a))
#define gs_v32_cmplt_f64(a, b, o) GS_SIMD_CAT(gs_v32_cmplt_f64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmple_f64(a, b, o) GS_SIMD_CAT(gs_v32_cmple_f64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cmpeq_f64(a, b, o) GS_SIMD_CAT(gs_v32_cmpeq_f64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_min_f64(a, b, o) GS_SIMD_CAT(gs_v32_min_f64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_max_f64(a, b, o) GS_SIMD_CAT(gs_v32_max_f64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_blendv_64(a, b, m, o) GS_SIMD_CAT(gs_v32_blendv_64_, GS_SIMD_AVX2_MODE)((a), (b), (m), (o))
#define gs_v32_fma_f32(a, b, c, o) GS_SIMD_CAT(gs_v32_fma_f32_, GS_SIMD_FMA_MODE)((a), (b), (c), (o))
#define gs_v32_fma_f64(a, b, c, o) GS_SIMD_CAT(gs_v32_fma_f64_, GS_SIMD_FMA_MODE)((a), (b), (c), (o))
#define gs_v32_add_u32(a, b, o) GS_SIMD_CAT(gs_v32_add_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_sub_u32(a, b, o) GS_SIMD_CAT(gs_v32_sub_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_xor_u8(a, b, o) GS_SIMD_CAT(gs_v32_xor_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_and_u8(a, b, o) GS_SIMD_CAT(gs_v32_and_u8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_add_i16(a, b, o) GS_SIMD_CAT(gs_v32_add_i16_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_cvtepi8_i16(a, o) GS_SIMD_CAT(gs_v32_cvtepi8_i16_, GS_SIMD_AVX2_MODE)((a), (o))
#define gs_v32_madd_i16(a, b, o) GS_SIMD_CAT(gs_v32_madd_i16_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_maddubs_u8_i8(a, b, o) GS_SIMD_CAT(gs_v32_maddubs_u8_i8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_sign_i8(a, b, o) GS_SIMD_CAT(gs_v32_sign_i8_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_mulhi_u16(a, b, o) GS_SIMD_CAT(gs_v32_mulhi_u16_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_mullo_i16(a, b, o) GS_SIMD_CAT(gs_v32_mullo_i16_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_unpacklo_u32(a, b, o) GS_SIMD_CAT(gs_v32_unpacklo_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_unpackhi_u32(a, b, o) GS_SIMD_CAT(gs_v32_unpackhi_u32_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_unpacklo_u64(a, b, o) GS_SIMD_CAT(gs_v32_unpacklo_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_unpackhi_u64(a, b, o) GS_SIMD_CAT(gs_v32_unpackhi_u64_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_perm2x128_lo(a, b, o) GS_SIMD_CAT(gs_v32_perm2x128_lo_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_perm2x128_hi(a, b, o) GS_SIMD_CAT(gs_v32_perm2x128_hi_, GS_SIMD_AVX2_MODE)((a), (b), (o))
#define gs_v32_rotr_u32(a, r, o) GS_SIMD_CAT(gs_v32_rotr_u32_, GS_SIMD_AVX2_MODE)((a), (r), (o))
#define gs_v16_rotr_u32(a, r, o) GS_SIMD_CAT(gs_v16_rotr_u32_, GS_SIMD_AVX2_MODE)((a), (r), (o))
#define gs_v32_cmpgt_mask8_f32_bytes(s, boff, thresh) GS_SIMD_CAT(gs_v32_cmpgt_mask8_f32_bytes_, GS_SIMD_AVX2_MODE)((s), (boff), (thresh))
