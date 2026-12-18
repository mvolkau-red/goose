// Eshkol ADR-0058 Portable IEEE-754 Outward-Rounded Interval Arithmetic (0 `fesetround`).
// Uses `float_text::f64_{to,from}_bits` (pure bitcast) so bounds stay provably sound across
// TinyCC JIT, Clang/GCC `-O3`, ThinLTO, and WASM without ambient rounding-mode hazards.
namespace gfork_prism;

import std;

const F64_EXP_MASK: u64 = 0x7FF0000000000000;
const F64_SIGN_BIT: u64 = 0x8000000000000000;
const F64_POS_INF:  u64 = 0x7FF0000000000000;
const F64_NEG_INF:  u64 = 0xFFF0000000000000;
const F64_MAX_FIN:  u64 = 0x7FEFFFFFFFFFFFFF;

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
