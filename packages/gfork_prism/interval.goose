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

// Outward-rounded matrix infinity norm `||W||_inf = max_i sum_j |W[i, j]|` (`53A-FASTCHECK`).
// Returns `(norm_up, ok)`; fails closed on NaN/+Inf or invalid dims.
pure fn banach_mat_inf_norm_up(w: const f64[:], rows: i64, cols: i64) -> f64, bool {
    if rows <= 0 || cols <= 0 || rows > w.len / cols { return 0.0, false; }
    var max_row: f64 = 0.0;
    for r in 0..rows {
        var acc: f64 = 0.0;
        let base = r * cols;
        for c in 0..cols {
            let v = w[base + c];
            if !is_finite_f64(v) { return 0.0, false; }
            let av = if v < 0.0 { -v } else { v };
            acc = add_up(acc, av);
            if !is_finite_f64(acc) { return 0.0, false; }
        }
        if acc > max_row { max_row = acc; }
    }
    return max_row, true;
}

// Sound outward-rounded effective contraction rate:
//   - 1-layer recurrence (`layers == 1`, default for `tanh(x + W*z)`): `gamma_eff_up = (1 - km_alpha) + km_alpha * spec_cap`
//   - 2-layer recurrence (`layers == 2`): `gamma_eff_up = (1 - km_alpha) + km_alpha * spec_cap^2`
// Fixes `53A-FASTCHECK` 1-layer `spec_cap^2` underestimation bug!
pure fn banach_gamma_eff_up(spec_cap: f64, km_alpha: f64, layers: i64 = 1) -> f64, bool {
    if !is_finite_f64(spec_cap) || !(spec_cap >= 0.0 && spec_cap < 1.0) ||
       !is_finite_f64(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) ||
       layers < 1 || layers > 1024 {
        return 1.0, false;
    }
    var lip_up = spec_cap;
    for _ in 1..layers {
        if lip_up == 0.0 { break; }
        lip_up = mul_up(lip_up, spec_cap);
        if !is_finite_f64(lip_up) { return 1.0, false; }
    }
    let one_m_a = sub_up(1.0, km_alpha);
    let gamma_up = add_up(one_m_a, mul_up(km_alpha, lip_up));
    if !is_finite_f64(gamma_up) || !(gamma_up < 1.0) { return gamma_up, false; }
    return gamma_up, true;
}

// Weight-verified outward-rounded Banach contraction certificate directly from raw matrix `W`!
// Computes exact outward-rounded `||W||_inf`, verifies `||W||_inf < 1.0`, and certifies `rad_star_up`.
pure fn banach_certify_mat_inf_up(w: const f64[:], rows: i64, cols: i64,
                                  km_alpha: f64, rad_in: f64) -> f64, f64, bool {
    let norm_up, nok = banach_mat_inf_norm_up(w, rows, cols);
    if !nok || !(norm_up < 1.0) { return 1.0, 0.0, false; }
    let gamma_up, gok = banach_gamma_eff_up(norm_up, km_alpha, 1);
    if !gok { return gamma_up, 0.0, false; }
    let rad_up, rok = banach_certified_radius_up(rad_in, gamma_up);
    if !rok { return gamma_up, 0.0, false; }
    return gamma_up, rad_up, true;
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

// ---- Stage 42C Pre-Phase-43 IBP Interval Ops (Pure `f64_to_bits`, TinyCC `#check #run` Safe!) ----

pure fn iv_sub(a: Iv, b: Iv) -> Iv {
    if !iv_valid(a) || !iv_valid(b) { return iv_nan(); }
    return Iv { lo: sub_dn(a.lo, b.hi), hi: sub_up(a.hi, b.lo) };
}

pure fn iv_mul(a: Iv, b: Iv) -> Iv {
    if !iv_valid(a) || !iv_valid(b) { return iv_nan(); }
    let l0 = mul_dn(a.lo, b.lo); let l1 = mul_dn(a.lo, b.hi);
    let l2 = mul_dn(a.hi, b.lo); let l3 = mul_dn(a.hi, b.hi);
    let h0 = mul_up(a.lo, b.lo); let h1 = mul_up(a.lo, b.hi);
    let h2 = mul_up(a.hi, b.lo); let h3 = mul_up(a.hi, b.hi);
    var lo = if l0 < l1 { l0 } else { l1 };
    let lo2 = if l2 < l3 { l2 } else { l3 };
    if lo2 < lo { lo = lo2; }
    var hi = if h0 > h1 { h0 } else { h1 };
    let hi2 = if h2 > h3 { h2 } else { h3 };
    if hi2 > hi { hi = hi2; }
    return Iv { lo: lo, hi: hi };
}

pure fn iv_relu(a: Iv) -> Iv {
    if !iv_valid(a) { return iv_nan(); }
    return Iv {
        lo: if a.lo > 0.0 { a.lo } else { 0.0 },
        hi: if a.hi > 0.0 { a.hi } else { 0.0 },
    };
}

pure fn iv_dot(xs: const Iv[:], ws: const f64[:], bias: f64 = 0.0) -> Iv {
    if xs.len != ws.len || !is_finite_f64(bias) { return iv_nan(); }
    var acc = Iv { lo: bias, hi: bias };
    for i in 0..xs.len {
        if !iv_valid(xs[i]) || !is_finite_f64(ws[i]) { return iv_nan(); }
        acc = iv_add(acc, iv_mul_const(xs[i], ws[i]));
        if !iv_valid(acc) { return iv_nan(); }
    }
    return acc;
}

// Sound 2-layer ReLU MLP Interval Bound Propagation: `y = W2 * ReLU(W1 * x + b1) + b2`.
// `w1` is row-major `[hid * in_dim]`, `w2` is row-major `[out_dim * hid]`.
// Writes sound output enclosures into `out_y[0..out_dim]` atomically (never partially mutates `out_y` on failure);
// returns `false` fail-closed on NaN/Inf/bad dims.
// shortcut: stack-bounded `hid_d <= 64, out_d <= 64` for TinyCC `#check #run`; upgrade to dynamic buffer in Phase 43 if wider MLPs are verified.
fn iv_mlp_bounds(xs: const Iv[:],
                 w1: const f64[:], b1: const f64[:],
                 w2: const f64[:], b2: const f64[:],
                 out_y: Iv[:]) -> bool {
    let in_d  = xs.len;
    let hid_d = b1.len;
    let out_d = b2.len;
    if in_d <= 0 || hid_d <= 0 || hid_d > 64 || out_d <= 0 || out_d > 64 || out_y.len < out_d { return false; }
    if w1.len != hid_d * in_d || w2.len != out_d * hid_d { return false; }
    var h: Iv[64] = [Iv {}; 64];
    for j in 0..hid_d {
        let row = w1[j * in_d..(j + 1) * in_d];
        let z = iv_dot(xs, row, b1[j]);
        if !iv_valid(z) { return false; }
        h[j] = iv_relu(z);
    }
    var tmp_y: Iv[64] = [Iv {}; 64];
    for k in 0..out_d {
        let row = w2[k * hid_d..(k + 1) * hid_d];
        let yk = iv_dot(h[..hid_d], row, b2[k]);
        if !iv_valid(yk) { return false; }
        tmp_y[k] = yk;
    }
    for k in 0..out_d { out_y[k] = tmp_y[k]; }
    return true;
}
