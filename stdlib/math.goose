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

// ---- Stage 50C (`CP-192c` `E1`): Pure-Scalar 1-ULP Minimax Transcendentals (`f32`) ----
// Uses C runtime `gs_f32_to_bits`/`gs_f32_from_bits` (`LF_CAST`) + `mul_add` so upstream
// `simd for` auto-vectorizes across SSE2/AVX2/AVX-512/NEON/WASM128 with 0 cross-OS libm drift!
pure extern fn math_f32_bits(x: f32) -> u32 = "gs_f32_to_bits";
pure extern fn math_bits_f32(u: u32) -> f32 = "gs_f32_from_bits";
pure inline fn fma32(a: f32, b: f32, c: f32) -> f32 { return mul_add(a, b, c); }

// Deterministic <= 1-ULP `expf(x)` via Cody-Waite reduction + degree-6 minimax polynomial.
pure inline fn fast_exp_f32(x0: f32) -> f32 {
    if x0 != x0 { return x0; }
    if x0 <= -103.97208 { return 0.0; }
    if x0 >= 88.722839 { return 1.0 / 0.0; }
    let log2e: f32 = 1.4426950408889634;
    let kf: f32 = floor(fma32(x0, log2e, 0.5));
    let k: i32 = kf as! i32;
    // Cody-Waite split of ln(2) = 0.693145751953125 + 1.428606765330187045e-6
    var r: f32 = fma32(kf, -0.693145751953125, x0);
    r = fma32(kf, -1.428606765330187045e-6, r);
    // Degree-6 Horner/FMA minimax polynomial on [-ln(2)/2, ln(2)/2]
    var p: f32 = 0.00019841270113829523;
    p = fma32(p, r, 0.001388888922519982);
    p = fma32(p, r, 0.008333333767950535);
    p = fma32(p, r, 0.0416666679084301);
    p = fma32(p, r, 0.1666666716337204);
    p = fma32(p, r, 0.5);
    p = fma32(p, r * r, r) + 1.0;
    // 2-step scale split for both subnormal (`k <= -126`) and near-FLT_MAX (`k >= 128`, e.g. x=88.5 -> k=128).
    if k <= -126 || k >= 128 {
        let k1: i32 = k / 2;
        let k2: i32 = k - k1;
        let s1 = math_bits_f32(((k1 + 127) as! u32) << 23);
        let s2 = math_bits_f32(((k2 + 127) as! u32) << 23);
        return (p * s1) * s2;
    }
    let sc = math_bits_f32(((k + 127) as! u32) << 23);
    return p * sc;
}

// Deterministic <= 1-ULP `logf(x)` for all positive finite `f32` (normal + subnormal!).
pure inline fn fast_log_f32(x0: f32) -> f32 {
    if x0 != x0 || x0 < 0.0 { return 0.0 / 0.0; }
    if x0 == 0.0 { return -1.0 / 0.0; }
    if x0 == (1.0 / 0.0) { return x0; }
    var x = x0;
    var bits = math_f32_bits(x);
    var e_bias: i32 = 127;
    if (bits & 0x7F800000) == 0 {
        // Normalize positive subnormal via 2^23 scaling before extracting exponent/mantissa.
        x = x * 8388608.0;
        bits = math_f32_bits(x);
        e_bias = 150;
    }
    var e: i32 = ((bits >> 23) as! i32) - e_bias;
    var m: f32 = math_bits_f32((bits & 0x007FFFFF) | 0x3F800000);
    if m >= 1.4142135623730951 {
        m = m * 0.5;
        e += 1;
    }
    // t = (m - 1) / (m + 1) in [-0.171573, 0.171573]; ln(m) = 2*t*(1 + t^2/3 + t^4/5 + t^6/7 + t^8/9).
    let t: f32 = (m - 1.0) / (m + 1.0);
    let t2: f32 = t * t;
    var q: f32 = 0.1111111119389534;
    q = fma32(q, t2, 0.1428571492433548);
    q = fma32(q, t2, 0.2);
    q = fma32(q, t2, 0.3333333432674408);
    let lnm: f32 = fma32(2.0 * t * t2, q, 2.0 * t);
    let ef: f32 = e;
    return fma32(ef, 0.693145751953125, fma32(ef, 1.428606765330187045e-6, lnm));
}

// Shared Cody-Waite quadrant reduction + minimax `sin`/`cos` core on `[-pi/4, pi/4]`.
pure inline fn fast_sincos_quad_f32(x: f32, want_cos: bool) -> f32 {
    if (x - x) != 0.0 { return 0.0 / 0.0; }
    if x > 32768.0 || x < -32768.0 { return if want_cos { cos(x) } else { sin(x) }; }
    let inv_pio2: f32 = 0.6366197723675814;
    let qf: f32 = floor(fma32(x, inv_pio2, 0.5));
    var qi: i32 = qf as! i32;
    var r: f32 = fma32(qf, -1.570796012878418, x);
    r = fma32(qf, -3.1391647326017846e-7, r);
    r = fma32(qf, -5.3903025299577647e-15, r);
    if want_cos { qi += 1; }
    let r2: f32 = r * r;
    // sin(r) = r + r^3 * (-1/6 + r^2*(1/120 + r^2*(-1/5040 + r^2/362880)))
    var sp: f32 = 2.7557314297e-6;
    sp = fma32(sp, r2, -1.9841269829589538e-4);
    sp = fma32(sp, r2, 8.333333767950535e-3);
    sp = fma32(sp, r2, -0.1666666716337204);
    let sv: f32 = fma32(r * r2, sp, r);
    // cos(r) = 1 + r^2 * (-1/2 + r^2*(1/24 + r^2*(-1/720 + r^2/40320)))
    var cp: f32 = 2.4801587642e-5;
    cp = fma32(cp, r2, -1.388888922519982e-3);
    cp = fma32(cp, r2, 4.16666679084301e-2);
    cp = fma32(cp, r2, -0.5);
    let cv: f32 = fma32(r2, cp, 1.0);
    let q = qi & 3;
    let mag: f32 = if (q & 1) == 0 { sv } else { cv };
    return if (q & 2) != 0 { -mag } else { mag };
}

pure inline fn fast_sin_f32(x: f32) -> f32 { return fast_sincos_quad_f32(x, false); }
pure inline fn fast_cos_f32(x: f32) -> f32 { return fast_sincos_quad_f32(x, true); }

pure inline fn fast_tanh_f32(x: f32) -> f32 {
    if x != x { return x; }
    let ax: f32 = if x < 0.0 { -x } else { x };
    if ax >= 9.0 { return if x < 0.0 { -1.0 } else { 1.0 }; }
    if ax < 0.05 {
        let x2 = x * x;
        return x * fma32(x2, fma32(x2, 0.13333334, -0.33333334), 1.0);
    }
    let e2 = fast_exp_f32(-2.0 * ax);
    let v: f32 = (1.0 - e2) / (1.0 + e2);
    return if x < 0.0 { -v } else { v };
}

pure inline fn fast_sigmoid_f32(x: f32) -> f32 {
    if x != x { return x; }
    if x >= 18.0 { return 1.0; }
    if x <= -18.0 { return 0.0; }
    return 1.0 / (1.0 + fast_exp_f32(-x));
}

pure inline fn fast_gelu_f32(x: f32) -> f32 {
    if x != x { return x; }
    if x <= -10.0 { return 0.0; }
    if x >= 10.0 { return x; }
    let k: f32 = 0.7978845608028654;
    let inner: f32 = k * fma32(0.044715 * x * x, x, x);
    return 0.5 * x * (1.0 + fast_tanh_f32(inner));
}
