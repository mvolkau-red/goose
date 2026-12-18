// Stage 39C: 24-byte wrap-free u64-tagged Forward-Mode Dual64 & AVX2 Dual4
// (Eshkol ADR-0027 / ADR-0057: deletes `_guard: u8` because live ElementwiseOK
// already rejects raw `*`/`/` on mixed `f64`+`u64` structs — 25% smaller!).
namespace gfork_opt;

import std, math, vsimd;

struct Dual64 {
    v:       f64 = 0.0,
    d:       f64 = 0.0,
    pass_id: u64 = 0,
}

#assert sizeof<Dual64> == 24, "Dual64 must be exact 24 bytes (f64 + f64 + u64 pass_id)";

pure fn dual_const(v: f64) -> Dual64 { return Dual64 { v: v, d: 0.0, pass_id: 0 }; }
pure fn dual_var(v: f64, pass_id: u64 = 1) -> Dual64 { return Dual64 { v: v, d: 1.0, pass_id: pass_id }; }

pure fn dual_d_for(x: Dual64, pid: u64) -> f64 {
    return if x.pass_id == pid { x.d } else { 0.0 };
}

pure fn dual_add(a: Dual64, b: Dual64) -> Dual64 {
    let pid = max(a.pass_id, b.pass_id);
    return Dual64 { v: a.v + b.v, d: dual_d_for(a, pid) + dual_d_for(b, pid), pass_id: pid };
}

pure fn dual_sub(a: Dual64, b: Dual64) -> Dual64 {
    let pid = max(a.pass_id, b.pass_id);
    return Dual64 { v: a.v - b.v, d: dual_d_for(a, pid) - dual_d_for(b, pid), pass_id: pid };
}

pure fn dual_mul(a: Dual64, b: Dual64) -> Dual64 {
    let pid = max(a.pass_id, b.pass_id);
    let da = dual_d_for(a, pid);
    let db = dual_d_for(b, pid);
    return Dual64 { v: a.v * b.v, d: da * b.v + a.v * db, pass_id: pid };
}

pure fn dual_div(a: Dual64, b: Dual64) -> Dual64 {
    let pid = max(a.pass_id, b.pass_id);
    let da = dual_d_for(a, pid);
    let db = dual_d_for(b, pid);
    let q = a.v / b.v;
    return Dual64 { v: q, d: (da - q * db) / b.v, pass_id: pid };
}

pure fn dual_scale(a: Dual64, c: f64) -> Dual64 {
    return Dual64 { v: a.v * c, d: a.d * c, pass_id: a.pass_id };
}

pure fn dual_exp(a: Dual64) -> Dual64 {
    let e = exp(a.v);
    return Dual64 { v: e, d: e * a.d, pass_id: a.pass_id };
}

pure fn dual_log(a: Dual64) -> Dual64 {
    return Dual64 { v: log(a.v), d: a.d / a.v, pass_id: a.pass_id };
}

pure fn dual_sqrt(a: Dual64) -> Dual64 {
    let s = sqrt(a.v);
    return Dual64 { v: s, d: if s > 0.0 { 0.5 * a.d / s } else { 0.0 }, pass_id: a.pass_id };
}

pure fn dual_sin(a: Dual64) -> Dual64 {
    return Dual64 { v: sin(a.v), d: cos(a.v) * a.d, pass_id: a.pass_id };
}

pure fn dual_cos(a: Dual64) -> Dual64 {
    return Dual64 { v: cos(a.v), d: -sin(a.v) * a.d, pass_id: a.pass_id };
}

// 4-wide AVX2 Dual4 for vectorized forward-mode kernel/acquisition derivatives.
struct Dual4 {
    v:       vsimd::f64x4 = vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] },
    d:       vsimd::f64x4 = vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] },
    pass_id: u64          = 0,
}

pure fn dual4_add(a: Dual4, b: Dual4) -> Dual4 {
    let pid = max(a.pass_id, b.pass_id);
    let da = if a.pass_id == pid { a.d } else { vsimd::splat_f64x4(0.0) };
    let db = if b.pass_id == pid { b.d } else { vsimd::splat_f64x4(0.0) };
    return Dual4 { v: a.v + b.v, d: da + db, pass_id: pid };
}

pure fn dual4_mul(a: Dual4, b: Dual4) -> Dual4 {
    let pid = max(a.pass_id, b.pass_id);
    let da = if a.pass_id == pid { a.d } else { vsimd::splat_f64x4(0.0) };
    let db = if b.pass_id == pid { b.d } else { vsimd::splat_f64x4(0.0) };
    return Dual4 { v: a.v * b.v, d: da * b.v + a.v * db, pass_id: pid };
}

pure fn dual_matern52_scalar(r: Dual64) -> Dual64 {
    let s5 = 2.2360679774997896964;
    let sr = dual_scale(r, s5);
    let sr2 = dual_mul(sr, sr);
    let poly = dual_add(dual_add(dual_const(1.0), sr), dual_scale(sr2, 1.0 / 3.0));
    return dual_mul(poly, dual_exp(dual_scale(sr, -1.0)));
}

// `@verify::shadow` bit-exact analytic oracle matching Dual64 Matérn-5/2 derivative.
pure fn matern52_val_deriv_ref(r: f64) -> f64 {
    let s5 = 2.2360679774997896964;
    let sr = r * s5;
    let dsr = 1.0 * s5;
    let sr2 = sr * sr;
    let dsr2 = dsr * sr + sr * dsr;
    let poly = (1.0 + sr) + sr2 * (1.0 / 3.0);
    let dpoly = (0.0 + dsr) + dsr2 * (1.0 / 3.0);
    let e = exp(sr * -1.0);
    let de = e * (dsr * -1.0);
    return dpoly * e + poly * de;
}

@verify::shadow("gfork_opt::matern52_val_deriv_ref")
pure fn matern52_deriv_dual(r: f64) -> f64 {
    return dual_matern52_scalar(dual_var(r, 1)).d;
}
