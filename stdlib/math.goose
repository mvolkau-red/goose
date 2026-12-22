// The Goose standard library: `math` (docs/stdlib.md): libm, declared once
// per function and float width (spec §7.10), plus the constants and
// conversions that need no C. floor/ceil/round/trunc return floats, as in C;
// `as i64` converts. Float `%` is already fmod (§6.1). sqrt is the runtime's
// (runtime_ext.h), which has no errno to set and so compiles to the bare
// square root instruction where the C compiler allows. The functions C has
// set errno are libm's under the runtime's names, which tell the C compiler
// they depend on their arguments alone (Goose has no errno).

pure extern fn sqrt(x: f64) -> f64 = "gs_sqrt";            pure extern fn sqrt(x: f32) -> f32 = "gs_sqrtf";
pure extern fn sin(x: f64) -> f64 = "gs_sin";              pure extern fn sin(x: f32) -> f32 = "gs_sinf";
pure extern fn cos(x: f64) -> f64 = "gs_cos";              pure extern fn cos(x: f32) -> f32 = "gs_cosf";
pure extern fn tan(x: f64) -> f64 = "gs_tan";              pure extern fn tan(x: f32) -> f32 = "gs_tanf";
pure extern fn asin(x: f64) -> f64 = "gs_asin";            pure extern fn asin(x: f32) -> f32 = "gs_asinf";
pure extern fn acos(x: f64) -> f64 = "gs_acos";            pure extern fn acos(x: f32) -> f32 = "gs_acosf";
pure extern fn atan(x: f64) -> f64 = "gs_atan";            pure extern fn atan(x: f32) -> f32 = "gs_atanf";
pure extern fn atan2(y: f64, x: f64) -> f64 = "gs_atan2";  pure extern fn atan2(y: f32, x: f32) -> f32 = "gs_atan2f";
pure extern fn exp(x: f64) -> f64 = "gs_exp";              pure extern fn exp(x: f32) -> f32 = "gs_expf";
pure extern fn log(x: f64) -> f64 = "gs_log";              pure extern fn log(x: f32) -> f32 = "gs_logf";
pure extern fn log2(x: f64) -> f64 = "gs_log2";            pure extern fn log2(x: f32) -> f32 = "gs_log2f";
pure extern fn log10(x: f64) -> f64 = "gs_log10";          pure extern fn log10(x: f32) -> f32 = "gs_log10f";
pure extern fn pow(x: f64, y: f64) -> f64 = "gs_pow";      pure extern fn pow(x: f32, y: f32) -> f32 = "gs_powf";
pure extern fn hypot(x: f64, y: f64) -> f64 = "gs_hypot";  pure extern fn hypot(x: f32, y: f32) -> f32 = "gs_hypotf";
pure extern fn cbrt(x: f64) -> f64 = "gs_cbrt";            pure extern fn cbrt(x: f32) -> f32 = "gs_cbrtf";
pure extern fn exp2(x: f64) -> f64 = "gs_exp2";            pure extern fn exp2(x: f32) -> f32 = "gs_exp2f";
pure extern fn expm1(x: f64) -> f64 = "gs_expm1";          pure extern fn expm1(x: f32) -> f32 = "gs_expm1f";
pure extern fn log1p(x: f64) -> f64 = "gs_log1p";          pure extern fn log1p(x: f32) -> f32 = "gs_log1pf";
pure extern fn sinh(x: f64) -> f64 = "gs_sinh";            pure extern fn sinh(x: f32) -> f32 = "gs_sinhf";
pure extern fn cosh(x: f64) -> f64 = "gs_cosh";            pure extern fn cosh(x: f32) -> f32 = "gs_coshf";
pure extern fn tanh(x: f64) -> f64 = "gs_tanh";            pure extern fn tanh(x: f32) -> f32 = "gs_tanhf";
// x * y + z, rounded once where the code is built for FMA and twice where it
// is not: which is the implementation's, so results may differ between
// machines (§7.12). A simd fn's versions past the baseline round once.
pure extern fn mul_add(x: f64, y: f64, z: f64) -> f64 = "gs_mul_add";
pure extern fn mul_add(x: f32, y: f32, z: f32) -> f32 = "gs_mul_addf";
pure extern fn floor(x: f64) -> f64;                       pure extern fn floor(x: f32) -> f32 = "floorf";
pure extern fn ceil(x: f64) -> f64;                        pure extern fn ceil(x: f32) -> f32 = "ceilf";
pure extern fn round(x: f64) -> f64;                       pure extern fn round(x: f32) -> f32 = "roundf";
pure extern fn trunc(x: f64) -> f64;                       pure extern fn trunc(x: f32) -> f32 = "truncf";
// x's magnitude with y's sign, -0.0 and NaN's sign included: the sign bit,
// which no comparison can read.
pure extern fn copysign(x: f64, y: f64) -> f64;            pure extern fn copysign(x: f32, y: f32) -> f32 = "copysignf";

let PI = 3.141592653589793;
let TAU = 6.283185307179586;
let E = 2.718281828459045;
let INF = 1.0 / 0.0;
let NAN = 0.0 / 0.0;

// Both widths, as libm's functions above. The f32 forms multiply by the
// ratio written out, which rounds to f32 once; 180.0 / PI worked out in
// f32 rounds PI first and comes out an ulp off.
fn radians(deg: f64) -> f64 { deg * (PI / 180.0) }
fn radians(deg: f32) -> f32 { deg * 0.017453292519943295 }
fn degrees(rad: f64) -> f64 { rad * (180.0 / PI) }
fn degrees(rad: f32) -> f32 { rad * 57.29577951308232 }

// x - x is 0 for every finite x, and NaN for an infinity or a NaN.
fn is_nan(x: f64) -> bool { x != x }
fn is_nan(x: f32) -> bool { x != x }
fn is_inf(x: f64) -> bool { x == x && (x - x) != (x - x) }
fn is_inf(x: f32) -> bool { x == x && (x - x) != (x - x) }
fn is_finite(x: f64) -> bool { x - x == 0.0 }
fn is_finite(x: f32) -> bool { x - x == 0.0 }

// x - floor(x), as GLSL's fract: in [0, 1) for a negative x as well
// (fract(-0.25) is 0.75), though a tiny negative x rounds up to 1.0. NaN
// for an infinity or a NaN.
pure fn fract(x: f64) -> f64 { x - floor(x) }
pure fn fract(x: f32) -> f32 { x - floor(x) }
pure fn rsqrt(x: f64) -> f64 { 1.0 / sqrt(x) }
pure fn rsqrt(x: f32) -> f32 { 1.0 / sqrt(x) }

// The fraction of the way from a to b that v is, the inverse of std's lerp:
// 0 at a, 1 at b, and past them outside [a, b]. Not clamped; NaN or an
// infinity when a == b, or when b - a or v - a overflows.
fn inverse_lerp(a: f64, b: f64, v: f64) -> f64 { (v - a) / (b - a) }
fn inverse_lerp(a: f32, b: f32, v: f32) -> f32 { (v - a) / (b - a) }

// GLSL's smoothstep: 0 at or below edge0, 1 at or above edge1, and the
// cubic 3t^2 - 2t^3 of t = inverse_lerp(edge0, edge1, x) between. edge0 >
// edge1 runs it backwards; edge0 == edge1, which GLSL leaves undefined, is
// 0 below the edge, 1 above it and NaN at it.
fn smoothstep(edge0: f64, edge1: f64, x: f64) -> f64 {
    var t = (x - edge0) / (edge1 - edge0);
    if t < 0.0 { t = 0.0; } else if t > 1.0 { t = 1.0; }
    t * t * (3.0 - 2.0 * t)
}
fn smoothstep(edge0: f32, edge1: f32, x: f32) -> f32 {
    var t = (x - edge0) / (edge1 - edge0);
    if t < 0.0 { t = 0.0; } else if t > 1.0 { t = 1.0; }
    t * t * (3.0 - 2.0 * t)
}

// An angle in radians brought into [-PI, PI) by whole turns: PI itself
// wraps to -PI, as a floored remainder would. A huge input's quotient can
// round and leave the remainder many turns out, so repeat the reduction
// until it lands in range; for such inputs only the range is promised.
// NaN for an infinity or a NaN.
fn wrap_angle(x: f64) -> f64 {
    var r = x - TAU * floor((x + PI) / TAU);
    while r >= PI || r < -PI { r -= TAU * floor((r + PI) / TAU); }
    r
}
fn wrap_angle(x: f32) -> f32 {
    var r = x - TAU * floor((x + PI) / TAU);
    while r >= PI || r < -PI { r -= TAU * floor((r + PI) / TAU); }
    r
}

// ---- Stage 37A: Probability & Log-Tail Special Functions (f64) ----
// Serves `prof::dudect_t_stat` tail p-values and Stage 39C `GforkOpt` without underflow.

// Shared Cody rational approximation for `erf(x)` on `|x| < 0.46875` (rel error < 1e-15).
pure fn erf_small(ax: f64) -> f64 {
    let y = ax * ax;
    let num = ((((1.85777706184603153e-1 * y + 3.16112374387056560e0) * y +
                 1.13864154151050156e2) * y + 3.77485237685302021e2) * y +
               3.20937758913846947e3);
    let den = ((((y + 2.36012909523441209e1) * y + 2.44024637934444173e2) * y +
                 1.28261652607737228e3) * y + 2.84423683343917062e3);
    return ax * num / den;
}

// Scaled complementary error function `erfcx(x) = exp(x^2) * erfc(x)` for x >= 0,
// via Cody's rational Chebyshev approximation (relative error < 1e-15).
pure fn erfcx_pos(x: f64) -> f64 {
    if x < 0.46875 {
        return (1.0 - erf_small(x)) * exp(x * x);
    }
    if x < 4.0 {
        let num = ((((((((2.15311535474403846e-8 * x + 5.64188496988670089e-1) * x +
                         8.88314979438837594e0) * x + 6.61191906371416295e1) * x +
                       2.98635138197400131e2) * x + 8.81952221241769090e2) * x +
                     1.71204761263407058e3) * x + 2.05107837782607147e3) * x +
                   1.23033935479799725e3);
        let den = ((((((((x + 1.57449261107098347e1) * x + 1.17693950891312499e2) * x +
                         5.37181101862009858e2) * x + 1.62138957456669019e3) * x +
                       3.29079923573345963e3) * x + 4.36261909014324716e3) * x +
                     3.43936767414372164e3) * x + 1.23033935480374942e3);
        return num / den;
    }
    let y = 1.0 / (x * x);
    let num = ((((1.63153871373020978e-2 * y + 3.05326634961232344e-1) * y +
                 3.60344899949804439e-1) * y + 1.25781726111229246e-1) * y +
               1.60837851487422766e-2) * y + 6.58749161529837803e-4;
    let den = ((((y + 2.56852019228982242e0) * y + 1.87295284992346047e0) * y +
                 5.27905102951428412e-1) * y + 6.05183413124413191e-2) * y +
               2.33520497626869185e-3;
    return (0.56418958354775628695 - y * num / den) / x;
}

pure fn erfcx(x: f64) -> f64 {
    if x != x { return x; }
    if x >= 0.0 { return erfcx_pos(x); }
    return 2.0 * exp(x * x) - erfcx_pos(-x);
}

pure fn erfc(x: f64) -> f64 {
    if x != x { return x; }
    if x == 0.0 { return 1.0; }
    let ax = if x < 0.0 { -x } else { x };
    if ax < 0.46875 {
        let e = erf_small(ax);
        return if x < 0.0 { 1.0 + e } else { 1.0 - e };
    }
    let ec = if ax > 27.3 { 0.0 } else { erfcx_pos(ax) * exp(-ax * ax) };
    return if x < 0.0 { 2.0 - ec } else { ec };
}

pure fn erf(x: f64) -> f64 {
    if x != x { return x; }
    let ax = if x < 0.0 { -x } else { x };
    if ax < 0.46875 {
        let e = erf_small(ax);
        return if x < 0.0 { -e } else { e };
    }
    let e = 1.0 - erfc(ax);
    return if x < 0.0 { -e } else { e };
}

// Lanczos g=7, n=9 double-precision `ln(|Gamma(x)|)` (relative error < 1e-14).
pure fn lgamma_pos(x0: f64) -> f64 {
    let c: f64[9] = [
        0.99999999999980993,
        676.5203681218851,
        -1259.1392167224028,
        771.32342877765313,
        -176.61502916214059,
        12.507343278686905,
        -0.13857109526572012,
        9.9843695780195716e-6,
        1.5056327351493116e-7,
    ];
    let z = x0 - 1.0;
    var acc = c[0];
    for i in 1..9 { acc += c[i] / (z + i); }
    let t = z + 7.5;
    return 0.91893853320467274178 + (z + 0.5) * log(t) - t + log(acc);
}

pure fn lgamma(x0: f64) -> f64 {
    if x0 != x0 { return x0; }
    if x0 == INF { return INF; }
    if x0 <= 0.0 && floor(x0) == x0 { return INF; }
    if x0 < 0.5 {
        let f = x0 - floor(x0);
        let s = sin(PI * f);
        return log(PI / s) - lgamma_pos(1.0 - x0);
    }
    return lgamma_pos(x0);
}

// Inverse complementary error function `erfcinv(q)` for `q in (0, 2)` (accurate down to q = 1e-300).
pure fn erfcinv(q: f64) -> f64 {
    if q != q || q < 0.0 || q > 2.0 { return NAN; }
    if q == 0.0 { return INF; }
    if q == 2.0 { return -INF; }
    if q == 1.0 { return 0.0; }
    let sgn = if q > 1.0 { -1.0 } else { 1.0 };
    let qq = if q > 1.0 { 2.0 - q } else { q };
    var x: f64 = 0.0;
    if qq >= 0.5 {
        let ay = 1.0 - qq;
        let ln1 = log((1.0 - ay) * (1.0 + ay));
        let a = 0.147;
        let t = 2.0 / (PI * a) + 0.5 * ln1;
        x = sqrt(sqrt(t * t - ln1 / a) - t);
        for _ in 0..2 {
            let err = erf(x) - ay;
            let d = 1.12837916709551257390 * exp(-x * x);
            let u = err / d;
            x -= u / (1.0 + x * u);
        }
        return sgn * x;
    }
    // Tail regime `qq < 0.5`: asymptotic init + 3 log-space Halley iterations (zero underflow down to 1e-300).
    let lq = log(qq);
    let r0 = sqrt(-lq);
    x = r0 - (0.5 * log(-lq) + 0.57236494292470008707) / (2.0 * r0);
    if x < 0.4 { x = 0.4; }
    for _ in 0..3 {
        let ex = erfcx_pos(x);
        let f = log(ex) - x * x - lq;
        let fp = -1.12837916709551257390 / ex;
        let u = f / fp;
        x -= u / (1.0 + 0.5 * u * (2.0 * x + fp));
    }
    return sgn * x;
}

// Inverse error function `erfinv(y)` for y in (-1, 1) without cancellation near |y| -> 1.
pure fn erfinv(y: f64) -> f64 {
    if y != y || y < -1.0 || y > 1.0 { return NAN; }
    if y == 0.0 { return 0.0; }
    if y == 1.0 { return INF; }
    if y == -1.0 { return -INF; }
    let sgn = if y < 0.0 { -1.0 } else { 1.0 };
    let ay = if y < 0.0 { -y } else { y };
    if ay > 0.5 { return sgn * erfcinv(1.0 - ay); }
    let ln1 = log((1.0 - ay) * (1.0 + ay));
    let a = 0.147;
    let t = 2.0 / (PI * a) + 0.5 * ln1;
    var x = sqrt(sqrt(t * t - ln1 / a) - t);
    for _ in 0..2 {
        let err = erf(x) - ay;
        let d = 1.12837916709551257390 * exp(-x * x);
        let u = err / d;
        x -= u / (1.0 + x * u);
    }
    return sgn * x;
}

pure fn norm_pdf(x: f64) -> f64 {
    return 0.39894228040143267794 * exp(-0.5 * x * x);
}

pure fn norm_cdf(x: f64) -> f64 {
    return 0.5 * erfc(-x * 0.70710678118654752440);
}

pure fn norm_ppf(p: f64) -> f64 {
    if p != p || p < 0.0 || p > 1.0 { return NAN; }
    if p == 0.0 { return -INF; }
    if p == 1.0 { return INF; }
    if p == 0.5 { return 0.0; }
    if p < 0.5 {
        return -1.41421356237309504880 * erfcinv(2.0 * p);
    }
    return 1.41421356237309504880 * erfcinv(2.0 * (1.0 - p));
}

// Underflow-free log normal CDF `log(Phi(x))`, exact even for x = -50.
pure fn log_ndtr(x: f64) -> f64 {
    if x != x { return x; }
    if x > 6.0 {
        return log1p(-0.5 * erfc(x * 0.70710678118654752440));
    }
    if x > -1.0 {
        return log(norm_cdf(x));
    }
    // For x <= -1: log(0.5 * erfc(-x/sqrt(2))) = log(0.5 * erfcx(-x/sqrt(2))) - 0.5 * x^2
    return log(0.5 * erfcx(-x * 0.70710678118654752440)) - 0.5 * x * x;
}
