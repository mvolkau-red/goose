// Eshkol ADR-0058 Portable IEEE-754 Outward-Rounded Interval Arithmetic (0 `fesetround`).
// Uses `float_text::f64_{to,from}_bits` (pure bitcast) so bounds stay provably sound across
// TinyCC JIT, Clang/GCC `-O3`, ThinLTO, and WASM without ambient rounding-mode hazards.
namespace gfork_prism;

import std, math;

const F64_EXP_MASK: u64 = 0x7FF0000000000000;
const F64_SIGN_BIT: u64 = 0x8000000000000000;
const F64_POS_INF:  u64 = 0x7FF0000000000000;
const F64_NEG_INF:  u64 = 0xFFF0000000000000;
const F64_MAX_FIN:  u64 = 0x7FEFFFFFFFFFFFFF;
const F64_QNAN:     u64 = 0x7FF8000000000000;

struct ProbInterval {
    lo: f64 = 0.0,
    hi: f64 = 0.0,
}

pure fn is_finite_f64(x: f64) -> bool {
    let b = float_text::f64_to_bits(x);
    return (b & F64_EXP_MASK) != F64_EXP_MASK;
}

// IEEE-754 nextUp(x): smallest f64 strictly greater than x (NaN -> NaN, +Inf -> +Inf).
pure fn fl_next_up(x: f64) -> f64 {
    if !(x == x) { return x; }
    let b = float_text::f64_to_bits(x);
    if b == F64_POS_INF { return x; }
    if b == F64_NEG_INF { return float_text::f64_from_bits(F64_SIGN_BIT | F64_MAX_FIN); }
    if x == 0.0 { return float_text::f64_from_bits(1); }
    if (b & F64_SIGN_BIT) == 0 {
        return float_text::f64_from_bits(b + 1);
    }
    return float_text::f64_from_bits(b - 1);
}

// IEEE-754 nextDown(x): largest f64 strictly less than x (NaN -> NaN, -Inf -> -Inf).
pure fn fl_next_down(x: f64) -> f64 {
    if !(x == x) { return x; }
    let b = float_text::f64_to_bits(x);
    if b == F64_NEG_INF { return x; }
    if b == F64_POS_INF { return float_text::f64_from_bits(F64_MAX_FIN); }
    if x == 0.0 { return float_text::f64_from_bits(F64_SIGN_BIT | 1); }
    if (b & F64_SIGN_BIT) == 0 {
        return float_text::f64_from_bits(b - 1);
    }
    return float_text::f64_from_bits(b + 1);
}

pure fn clamp01(x: f64) -> f64 {
    if !(x == x) { return 0.0; }
    if x < 0.0 { return 0.0; }
    if x > 1.0 { return 1.0; }
    return x;
}

// Directed outward-rounded primitives (RN error <= 0.5 ULP => 1 ULP outward is sound).
// Exact identities (x + 0, x * 0, x * 1, 0 / y) avoid drifting exact 0.0 / 1.0 probabilities.
pure fn add_dn(a: f64, b: f64) -> f64 {
    if a == 0.0 { return b; }
    if b == 0.0 { return a; }
    return fl_next_down(a + b);
}

pure fn add_up(a: f64, b: f64) -> f64 {
    if a == 0.0 { return b; }
    if b == 0.0 { return a; }
    return fl_next_up(a + b);
}

pure fn sub_dn(a: f64, b: f64) -> f64 {
    if b == 0.0 { return a; }
    if a == b && is_finite_f64(a) { return 0.0; }
    return fl_next_down(a - b);
}

pure fn sub_up(a: f64, b: f64) -> f64 {
    if b == 0.0 { return a; }
    if a == b && is_finite_f64(a) { return 0.0; }
    return fl_next_up(a - b);
}

pure fn mul_dn(a: f64, b: f64) -> f64 {
    if (a == 0.0 || b == 0.0) && is_finite_f64(a) && is_finite_f64(b) { return 0.0; }
    if a == 1.0 { return b; }
    if b == 1.0 { return a; }
    return fl_next_down(a * b);
}

pure fn mul_up(a: f64, b: f64) -> f64 {
    if (a == 0.0 || b == 0.0) && is_finite_f64(a) && is_finite_f64(b) { return 0.0; }
    if a == 1.0 { return b; }
    if b == 1.0 { return a; }
    return fl_next_up(a * b);
}

pure fn div_dn(a: f64, b: f64) -> f64 {
    if a == 0.0 && b > 0.0 && is_finite_f64(b) { return 0.0; }
    if a == b && b > 0.0 && is_finite_f64(a) { return 1.0; }
    if !(b > 0.0) || !is_finite_f64(a) || !is_finite_f64(b) {
        return float_text::f64_from_bits(F64_NEG_INF);
    }
    return fl_next_down(a / b);
}

pure fn div_up(a: f64, b: f64) -> f64 {
    if a == 0.0 && b > 0.0 && is_finite_f64(b) { return 0.0; }
    if a == b && b > 0.0 && is_finite_f64(a) { return 1.0; }
    if !(b > 0.0) || !is_finite_f64(a) || !is_finite_f64(b) {
        return float_text::f64_from_bits(F64_POS_INF);
    }
    return fl_next_up(a / b);
}

pure fn prob_iv_valid(iv: ProbInterval) -> bool {
    return is_finite_f64(iv.lo) && is_finite_f64(iv.hi) &&
           iv.lo >= 0.0 && iv.hi <= 1.0 && iv.lo <= iv.hi;
}

// ============================================================================
// General Real-Valued Outward-Rounded Interval Arithmetic & ADR-0058 Banach IBP
// ============================================================================

struct Iv {
    lo: f64 = 0.0,
    hi: f64 = 0.0,
}

pure fn iv_nan() -> Iv {
    let q = float_text::f64_from_bits(F64_QNAN);
    return Iv { lo: q, hi: q };
}

pure fn iv_valid(a: Iv) -> bool {
    return is_finite_f64(a.lo) && is_finite_f64(a.hi) && a.lo <= a.hi;
}

pure fn iv_add(a: Iv, b: Iv) -> Iv {
    if !(a.lo <= a.hi) || !(b.lo <= b.hi) { return iv_nan(); }
    return Iv { lo: add_dn(a.lo, b.lo), hi: add_up(a.hi, b.hi) };
}

pure fn iv_mul_const(a: Iv, c: f64) -> Iv {
    if !(a.lo <= a.hi) || !(c == c) { return iv_nan(); }
    if c >= 0.0 {
        return Iv { lo: mul_dn(a.lo, c), hi: mul_up(a.hi, c) };
    }
    return Iv { lo: mul_dn(a.hi, c), hi: mul_up(a.lo, c) };
}

// Monotone tanh outward-rounded interval enclosure (4-ULP outward margin covers multi-ULP
// libm tanh implementations across glibc, musl, libSystem, and MSVC UCRT).
pure fn iv_tanh(a: Iv) -> Iv {
    if !(a.lo <= a.hi) { return iv_nan(); }
    var t_lo = tanh(a.lo);
    var t_hi = tanh(a.hi);
    for _ in 0..4 {
        t_lo = fl_next_down(t_lo);
        t_hi = fl_next_up(t_hi);
    }
    return Iv {
        lo: if t_lo < -1.0 { -1.0 } else { t_lo },
        hi: if t_hi > 1.0 { 1.0 } else { t_hi },
    };
}

// Sound outward-rounded effective contraction rate: `gamma_eff_up = (1 - km_alpha) + km_alpha * spec_cap^2`.
pure fn banach_gamma_eff_up(spec_cap: f64, km_alpha: f64) -> f64, bool {
    if !is_finite_f64(spec_cap) || !(spec_cap >= 0.0 && spec_cap < 1.0) ||
       !is_finite_f64(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) {
        return 1.0, false;
    }
    let lip_up = mul_up(spec_cap, spec_cap);
    let one_m_a = sub_up(1.0, km_alpha);
    let gamma_up = add_up(one_m_a, mul_up(km_alpha, lip_up));
    if !is_finite_f64(gamma_up) || !(gamma_up < 1.0) { return gamma_up, false; }
    return gamma_up, true;
}

// Exact O(1) Banach contraction certified radius: `rad_star = rad_in / (1 - gamma_eff)` (outward-up).
// Rejects NaN, +/-Inf inputs, non-contractive `gamma_eff_up`, and +Inf radius overflow.
pure fn banach_certified_radius_up(rad_in: f64, gamma_eff_up: f64) -> f64, bool {
    if !is_finite_f64(rad_in) || !(rad_in >= 0.0) ||
       !is_finite_f64(gamma_eff_up) || !(gamma_eff_up >= 0.0 && gamma_eff_up < 1.0) {
        return 0.0, false;
    }
    let denom_dn = sub_dn(1.0, gamma_eff_up);
    if !is_finite_f64(denom_dn) || !(denom_dn > 0.0) { return 0.0, false; }
    let rad_up = div_up(rad_in, denom_dn);
    if !is_finite_f64(rad_up) { return 0.0, false; }
    return rad_up, true;
}
