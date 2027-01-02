/* The runtime's shortest float digits (the Schubfach code in
   src/runtime/runtime_impl.h, taken from there by float_digits.py) against
   the free-format algorithm of Burger and Dybvig over bignums, which the
   runtime used before: the same digits and exponent for every f64 and f32
   tried -- each exponent with significands at the edges and random ones,
   short decimals, powers of ten, then random bit patterns (argv[1] of them)
   and every argv[2]-th f32 pattern. Exit 1 on the first mismatches. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>
#define GS_HAVE_U128 1
static uint64_t gs_mulhi_u64(uint64_t a, uint64_t b) { return (uint64_t)(((unsigned __int128)a * b) >> 64); }
static int64_t gs_fmt_u64(uint8_t *dst, uint64_t v) {
    char tmp[24];
    int n = 0, i;
    do { tmp[n++] = (char)('0' + v % 10); v /= 10; } while (v);
    for (i = 0; i < n; i++) dst[i] = (uint8_t)tmp[n - 1 - i];
    return n;
}

/* The reference: Burger and Dybvig. */
typedef struct { int n; uint32_t d[36]; } gs_big;

/* a = v << sh, for v > 0. */
static void gs_big_set(gs_big *a, uint64_t v, int sh) {
    int w = sh >> 5, b = sh & 31, i;
    uint64_t lo = v << b, hi = b ? v >> (64 - b) : 0;
    for (i = 0; i < w; i++) a->d[i] = 0;
    a->d[w] = (uint32_t)lo;
    a->d[w + 1] = (uint32_t)(lo >> 32);
    a->d[w + 2] = (uint32_t)hi;
    a->n = w + 3;
    while (!a->d[a->n - 1]) a->n--;
}

static void gs_big_mul(gs_big *a, uint32_t m) {
    uint64_t c = 0;
    for (int i = 0; i < a->n; i++) {
        c += (uint64_t)a->d[i] * m;
        a->d[i] = (uint32_t)c;
        c >>= 32;
    }
    if (c) a->d[a->n++] = (uint32_t)c;
}

static void gs_big_mul_pow10(gs_big *a, int k) {
    for (; k >= 9; k -= 9) gs_big_mul(a, 1000000000u);
    for (; k > 0; k--) gs_big_mul(a, 10);
}

static int gs_big_cmp(const gs_big *a, const gs_big *b) {
    if (a->n != b->n) return a->n < b->n ? -1 : 1;
    for (int i = a->n - 1; i >= 0; i--)
        if (a->d[i] != b->d[i]) return a->d[i] < b->d[i] ? -1 : 1;
    return 0;
}

/* t = a + b */
static void gs_big_add(gs_big *t, const gs_big *a, const gs_big *b) {
    int n = a->n > b->n ? a->n : b->n;
    uint64_t c = 0;
    for (int i = 0; i < n; i++) {
        c += (uint64_t)(i < a->n ? a->d[i] : 0) + (i < b->n ? b->d[i] : 0);
        t->d[i] = (uint32_t)c;
        c >>= 32;
    }
    t->n = n;
    if (c) t->d[t->n++] = (uint32_t)c;
}

/* a -= b, for a >= b. */
static void gs_big_sub(gs_big *a, const gs_big *b) {
    uint64_t borrow = 0;
    for (int i = 0; i < a->n; i++) {
        uint64_t x = (uint64_t)a->d[i] - (i < b->n ? b->d[i] : 0) - borrow;
        a->d[i] = (uint32_t)x;
        borrow = x >> 63;
    }
    while (a->n && !a->d[a->n - 1]) a->n--;
}

/* The shortest digits of f * 2^e (f > 0) as a float of `bits` significant
   bits and least exponent emin, into dig; returns their count and sets *k
   so that the value they spell is 0.d1d2... * 10^*k. */
static int ora_digits(uint64_t f, int e, int bits, int emin, char *dig, int *k) {
    gs_big r, s, mp, mlo, t;
    /* Reading rounds a tie to the even significand, so the interval that
       reads back as f * 2^e includes its ends when f is even. */
    int even = !(f & 1);
    /* Below a power of two, the gap to the next float down is half the gap up. */
    int asym = f == (uint64_t)1 << (bits - 1) && e > emin;
    int up = e > 0 ? e : 0, lg = e - 1, n = 0, c;
    /* The value is r / s, and what reads back as it reaches from (r - *mm) / s
       to (r + mp) / s: half the gap to each neighbour. */
    gs_big *mm = asym ? &mlo : &mp;
    gs_big_set(&r, f, up + 1 + asym);
    gs_big_set(&s, 1, up - e + 1 + asym);
    gs_big_set(&mp, 1, up + asym);
    gs_big_set(&mlo, 1, up);
    /* Scale to 10^*k, the least power of ten above the interval: with
       lg = floor(log2 value), ceil(lg log10 2) is it or one short, and
       78913 / 2^18 is log10 2 closely enough to compute that for |lg| < 1650. */
    for (uint64_t g = f; g; g >>= 1) lg++;
    *k = lg > 0 ? ((lg * 78913) >> 18) + 1 : -((-lg * 78913) >> 18);
    if (*k >= 0) gs_big_mul_pow10(&s, *k);
    else {
        gs_big_mul_pow10(&r, -*k);
        gs_big_mul_pow10(&mp, -*k);
        if (asym) gs_big_mul_pow10(&mlo, -*k);
    }
    gs_big_add(&t, &r, &mp);
    c = gs_big_cmp(&t, &s);
    if (even ? c >= 0 : c > 0) {
        gs_big_mul(&s, 10);
        ++*k;
    }
    /* Each digit d leaves the remainder r: stop where the digits so far
       followed by d (r within *mm) or by d + 1 (r + mp past s) read back. */
    for (;;) {
        int d = 0, low, high;
        gs_big_mul(&r, 10);
        gs_big_mul(&mp, 10);
        if (asym) gs_big_mul(&mlo, 10);
        while (gs_big_cmp(&r, &s) >= 0) {
            gs_big_sub(&r, &s);
            d++;
        }
        c = gs_big_cmp(&r, mm);
        low = even ? c <= 0 : c < 0;
        gs_big_add(&t, &r, &mp);
        c = gs_big_cmp(&t, &s);
        high = even ? c >= 0 : c > 0;
        if (!low && !high) {
            dig[n++] = (char)('0' + d);
            continue;
        }
        if (low && high) {
            /* Both read back: the nearer, d + 1 when r is past half of s,
               and of two as near, the even one. */
            gs_big_add(&t, &r, &r);
            c = gs_big_cmp(&t, &s);
            high = c > 0 || (c == 0 && (d & 1));
        }
        dig[n++] = (char)('0' + d + high);
        return n;
    }
}

#include "under_test.inc"

static uint64_t rs = 88172645463325252ull;
static uint64_t xs(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }
static long bad = 0, total = 0;
static void cmp(uint64_t f, int e, int bits, int emin) {
    char a[24], b[24]; int ka, kb, na, nb;
    na = ora_digits(f, e, bits, emin, a, &ka);
    nb = gs_float_digits(f, e, bits, emin, b, &kb);
    total++;
    if (na != nb || ka != kb || memcmp(a, b, na)) {
        if (bad++ < 20) printf("MISMATCH bits=%d f=%llu e=%d: oracle %.*s k=%d, new %.*s k=%d\n", bits, (unsigned long long)f, e, na, a, ka, nb, b, kb);
    }
}
static void f64bits(uint64_t b) {
    int bexp = (int)(b >> 52) & 0x7FF; uint64_t frac = b & ((1ull << 52) - 1);
    if (bexp == 0x7FF || (!bexp && !frac)) return;
    cmp(bexp ? frac | 1ull << 52 : frac, (bexp ? bexp - 1 : 0) - 1074, 53, -1074);
}
static void f32bits(uint32_t b) {
    int bexp = (int)(b >> 23) & 0xFF; uint64_t frac = b & 0x7FFFFF;
    if (bexp == 0xFF || (!bexp && !frac)) return;
    cmp(bexp ? frac | 1ull << 23 : frac, (bexp ? bexp - 1 : 0) - 149, 24, -149);
}
int main(int argc, char **argv) {
    long n64 = atol(argv[1]); long stride32 = atol(argv[2]); int part = argc > 3 ? atoi(argv[3]) : 0;
    clock_t t0;
    /* structured f64: every exponent with significands near 2^52, 0, 1, 2, random */
    for (int bexp = 0; bexp < 0x7FF; bexp++) {
        uint64_t fr[] = {0, 1, 2, 3, 4, 5, 9, 10, 99, 100, 1000, (1ull<<52)-1, (1ull<<52)-2, (1ull<<51), (1ull<<51)+1, (1ull<<51)-1, 0x8000000000000ull>>1, 0x4CCCCCCCCCCCDull, 0x199999999999Aull};
        for (size_t i = 0; i < sizeof fr / sizeof *fr; i++) f64bits((uint64_t)bexp << 52 | fr[i]);
        for (int r = 0; r < 200; r++) f64bits((uint64_t)bexp << 52 | (xs() & ((1ull << 52) - 1)));
    }
    /* integers and short decimals */
    for (int i = 1; i < 200000; i++) { double d = i; uint64_t b; memcpy(&b, &d, 8); f64bits(b); d = i / 1000.0; memcpy(&b, &d, 8); f64bits(b); d = i * 1e15; memcpy(&b, &d, 8); f64bits(b); d = 1.0 / i; memcpy(&b, &d, 8); f64bits(b);}
    for (int e = -330; e < 310; e++) for (int m = 1; m < 50; m++) { double d = m * pow(10.0, e); uint64_t b; memcpy(&b, &d, 8); f64bits(b); }
    printf("structured f64: %ld checked, %ld bad\n", total, bad);
    t0 = clock();
    for (long i = 0; i < n64; i++) f64bits(xs());
    printf("random f64 %ld: total %ld bad %ld (%.1fs)\n", n64, total, bad, (double)(clock() - t0) / CLOCKS_PER_SEC);
    t0 = clock();
    for (uint64_t b = part; b < (1ull << 32); b += stride32) f32bits((uint32_t)b);
    printf("f32 stride %ld part %d: total %ld bad %ld (%.1fs)\n", stride32, part, total, bad, (double)(clock() - t0) / CLOCKS_PER_SEC);
    return bad != 0;
}
