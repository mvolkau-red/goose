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

// ============================================================================
// Stage 51A (`CP-190b`): `checkfree` Static-Tape Reverse-Mode AD (0 Heap Allocs!)
// ============================================================================
// Computes all D input gradients in 1 backward pass (`D*` speedup vs `Dual64`),
// fixed 512-node stack-resident Wengert tape (0 dynamic allocs, fail-closed on overflow).

const REV_MAX_NODES: i64 = 512;

struct RevTape {
    len:      i64       = 0,
    overflow: bool      = false,
    val:      f64[512]  = [0.0; 512],
    adj:      f64[512]  = [0.0; 512],
    p0:       i32[512]  = [-1; 512],
    p1:       i32[512]  = [-1; 512],
    w0:       f64[512]  = [0.0; 512],
    w1:       f64[512]  = [0.0; 512],
}

checkfree fn rev_reset(t: RevTape&) {
    t.len = 0;
    t.overflow = false;
}

checkfree fn rev_push(t: RevTape&, v: f64, p0: i32, w0: f64, p1: i32, w1: f64) -> i32 {
    if t.len < 0 || t.len >= REV_MAX_NODES || !is_finite(v) || !is_finite(w0) || !is_finite(w1) {
        t.overflow = true;
        return -1;
    }
    let idx = t.len;
    t.val[idx] = v;
    t.adj[idx] = 0.0;
    t.p0[idx] = p0;
    t.p1[idx] = p1;
    t.w0[idx] = w0;
    t.w1[idx] = w1;
    t.len = idx + 1;
    return idx as! i32;
}

checkfree fn rev_var(t: RevTape&, v: f64) -> i32 { return rev_push(t, v, -1, 0.0, -1, 0.0); }
checkfree fn rev_const(t: RevTape&, v: f64) -> i32 { return rev_push(t, v, -1, 0.0, -1, 0.0); }

checkfree fn rev_val(t: const RevTape&, id: i32) -> f64 {
    if id < 0 || id >= t.len || id >= REV_MAX_NODES { return 0.0; }
    return t.val[id];
}

checkfree fn rev_grad(t: const RevTape&, id: i32) -> f64 {
    if id < 0 || id >= t.len || id >= REV_MAX_NODES { return 0.0; }
    return t.adj[id];
}

checkfree fn rev_add(t: RevTape&, a: i32, b: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || b < 0 || b >= t.len || b >= REV_MAX_NODES {
        t.overflow = true; return -1;
    }
    return rev_push(t, t.val[a] + t.val[b], a, 1.0, b, 1.0);
}

checkfree fn rev_sub(t: RevTape&, a: i32, b: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || b < 0 || b >= t.len || b >= REV_MAX_NODES {
        t.overflow = true; return -1;
    }
    return rev_push(t, t.val[a] - t.val[b], a, 1.0, b, -1.0);
}

checkfree fn rev_mul(t: RevTape&, a: i32, b: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || b < 0 || b >= t.len || b >= REV_MAX_NODES {
        t.overflow = true; return -1;
    }
    let va = t.val[a];
    let vb = t.val[b];
    return rev_push(t, va * vb, a, vb, b, va);
}

checkfree fn rev_div(t: RevTape&, a: i32, b: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || b < 0 || b >= t.len || b >= REV_MAX_NODES {
        t.overflow = true; return -1;
    }
    let va = t.val[a];
    let vb = t.val[b];
    if vb == 0.0 { t.overflow = true; return -1; }
    let inv_b = 1.0 / vb;
    let q = va * inv_b;
    return rev_push(t, q, a, inv_b, b, -q * inv_b);
}

checkfree fn rev_scale(t: RevTape&, a: i32, c: f64) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    return rev_push(t, t.val[a] * c, a, c, -1, 0.0);
}

checkfree fn rev_sin(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    let va = t.val[a];
    return rev_push(t, sin(va), a, cos(va), -1, 0.0);
}

checkfree fn rev_cos(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    let va = t.val[a];
    return rev_push(t, cos(va), a, -sin(va), -1, 0.0);
}

checkfree fn rev_exp(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    let e = exp(t.val[a]);
    return rev_push(t, e, a, e, -1, 0.0);
}

checkfree fn rev_log(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || !(t.val[a] > 0.0) { t.overflow = true; return -1; }
    return rev_push(t, log(t.val[a]), a, 1.0 / t.val[a], -1, 0.0);
}

checkfree fn rev_sqrt(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES || !(t.val[a] >= 0.0) { t.overflow = true; return -1; }
    let s = sqrt(t.val[a]);
    let ds = if s > 0.0 { 0.5 / s } else { 0.0 };
    return rev_push(t, s, a, ds, -1, 0.0);
}

checkfree fn rev_tanh(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    let th = tanh(t.val[a]);
    return rev_push(t, th, a, 1.0 - th * th, -1, 0.0);
}

checkfree fn rev_relu(t: RevTape&, a: i32) -> i32 {
    if a < 0 || a >= t.len || a >= REV_MAX_NODES { t.overflow = true; return -1; }
    let va = t.val[a];
    return rev_push(t, if va > 0.0 { va } else { 0.0 }, a, if va > 0.0 { 1.0 } else { 0.0 }, -1, 0.0);
}

// Single-pass reverse accumulation computing exact partial derivatives w.r.t. all tape nodes.
checkfree fn rev_backward(t: RevTape&, out_id: i32) -> bool {
    let n = t.len;
    if t.overflow || n <= 0 || n > REV_MAX_NODES || out_id < 0 || out_id >= n || out_id >= REV_MAX_NODES { return false; }
    for i in 0..n {
        if i >= 0 && i < REV_MAX_NODES { t.adj[i] = 0.0; }
    }
    t.adj[out_id] = 1.0;
    var idx: i64 = out_id;
    while idx >= 0 {
        if idx < REV_MAX_NODES {
            let g = t.adj[idx];
            if g != 0.0 {
                let p0 = t.p0[idx];
                if p0 >= 0 && p0 < idx && p0 < REV_MAX_NODES {
                    t.adj[p0] = mul_add(g, t.w0[idx], t.adj[p0]);
                }
                let p1 = t.p1[idx];
                if p1 >= 0 && p1 < idx && p1 < REV_MAX_NODES {
                    t.adj[p1] = mul_add(g, t.w1[idx], t.adj[p1]);
                }
            }
        }
        idx -= 1;
    }
    return true;
}
