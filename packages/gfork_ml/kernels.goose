// Stage 44B: Pure Non-Blocking CPU/SIMD ML Kernels & Stage-2 IBP Certification.
// Strict 1-cone imports only (`std`, `math`, `vsimd`, `gfork_prism`, `dtype`, `formats`).
namespace gfork_ml;

import std, math, vsimd, gfork_prism, dtype, formats;

struct MlpOut16 {
    len: i64     = 0,
    v:   f64[16] = [0.0; 16],
    ok:  bool    = false,
}

// Pure linear classifier/regressor score `bias + dot(w, x)` (`0` Alloc, `0` Blocking — safe in `#sm::machine`!).
pure fn linear_score_f64(w: const f64[:], bias: f64, x: const f64[:]) -> f64
requires w.len == x.len {
    var acc = bias;
    for i in 0..w.len {
        acc += w[i] * x[i];
    }
    return acc;
}

// Pure 2-layer MLP forward pass (0 Alloc, 0 Blocking, fail-closed on NaN/Inf/bad dims).
pure fn mlp2_infer_f64(x: const f64[:], in_d: i64, hid_d: i64, out_d: i64, act: u8,
                       w1: const f64[:], b1: const f64[:],
                       w2: const f64[:], b2: const f64[:]) -> MlpOut16 {
    var res = MlpOut16 {};
    if in_d <= 0 || in_d > 64 || hid_d <= 0 || hid_d > 64 || out_d <= 0 || out_d > 16 || act > ACT_TANH { return res; }
    if x.len < in_d || w1.len < hid_d * in_d || b1.len < hid_d || w2.len < out_d * hid_d || b2.len < out_d {
        return res;
    }
    for i in 0..in_d { if !f64_is_finite(x[i]) { return res; } }
    var h: f64[64] = [0.0; 64];
    for j in 0..hid_d {
        var acc = b1[j];
        let row = j * in_d;
        for i in 0..in_d { acc += w1[row + i] * x[i]; }
        if !f64_is_finite(acc) { return res; }
        h[j] = if act == ACT_RELU {
            if acc > 0.0 { acc } else { 0.0 }
        } else if act == ACT_TANH {
            tanh(acc)
        } else {
            acc
        };
    }
    for k in 0..out_d {
        var acc = b2[k];
        let row = k * hid_d;
        for j in 0..hid_d { acc += w2[row + j] * h[j]; }
        if !f64_is_finite(acc) { return res; }
        res.v[k] = acc;
    }
    res.len = out_d;
    res.ok = true;
    return res;
}

// Pure Banach-contractive 4-state Krasnoselskii-Mann TRM inference step (reused by `gfork_decide::trm_contractive_decide`!).
pure fn trm_contractive_step4_f64(x: const f64[4]&, w_rec: const f64[16]&, w_head: const f64[16]&,
                                  km_alpha: f64, max_steps: i64, halt_eps: f64) -> i64, f64, i64 {
    if !f64_is_finite(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) { return 0, 0.0, 0; }
    if !f64_is_finite(halt_eps) || !(halt_eps >= 0.0) { return 0, 0.0, 0; }
    let lim = if max_steps < 1 { 1 } else if max_steps > 256 { 256 } else { max_steps };
    for i in 0..4 { if !f64_is_finite(x[i]) { return 0, 0.0, 0; } }
    for i in 0..16 { if !f64_is_finite(w_rec[i]) || !f64_is_finite(w_head[i]) { return 0, 0.0, 0; } }

    var z: f64[4] = [0.0; 4];
    var steps_used: i64 = 0;
    for s in 0..lim {
        var zn: f64[4] = [0.0; 4];
        var diff2: f64 = 0.0;
        for r in 0..4 {
            let row = r * 4;
            let pre = x[r] + w_rec[row] * z[0] + w_rec[row + 1] * z[1]
                           + w_rec[row + 2] * z[2] + w_rec[row + 3] * z[3];
            let fz = tanh(pre);
            let nxt = (1.0 - km_alpha) * z[r] + km_alpha * fz;
            let d = nxt - z[r];
            diff2 += d * d;
            zn[r] = nxt;
        }
        z = zn;
        steps_used = s + 1;
        if diff2 <= halt_eps * halt_eps { break; }
    }
    var best_act: i64 = 0;
    var best_v: f64 = 0.0;
    var second_v: f64 = 0.0;
    var has_second = false;
    for a in 0..4 {
        let row = a * 4;
        let logit = w_head[row] * z[0] + w_head[row + 1] * z[1]
                  + w_head[row + 2] * z[2] + w_head[row + 3] * z[3];
        if !f64_is_finite(logit) { return 0, 0.0, steps_used; }
        if a == 0 {
            best_v = logit;
            best_act = 0;
        } else if logit > best_v {
            second_v = best_v;
            has_second = true;
            best_v = logit;
            best_act = a;
        } else if !has_second || logit > second_v {
            second_v = logit;
            has_second = true;
        }
    }
    let margin = best_v - second_v;
    let conf = 1.0 / (1.0 + exp(-clamp(margin, -40.0, 40.0)));
    return best_act, conf, steps_used;
}

// Hardware AVX2/FMA `f32` dot product over `vsimd`.
simd fn dot_f32_avx2(a: const f32[:], b: const f32[:]) -> f32 {
    return vsimd::dot_f32_in(a, b);
}

// Stage-2 outward-rounded Interval Bound Propagation (`gfork_prism::iv_mlp_bounds`) over a `.gfm` MLP!
fn certify_gfm_ibp(m: const GfmMlp&, in_lo: const f64[:], in_hi: const f64[:],
                   out_y: gfork_prism::Iv[:]) -> bool {
    if m.in_d <= 0 || m.in_d > 64 || m.hid_d <= 0 || m.hid_d > 64 || m.out_d <= 0 || m.out_d > 16 || m.act > ACT_TANH {
        return false;
    }
    if m.w1.len != m.hid_d * m.in_d || m.b1.len != m.hid_d || m.w2.len != m.out_d * m.hid_d || m.b2.len != m.out_d {
        return false;
    }
    if in_lo.len < m.in_d || in_hi.len < m.in_d || out_y.len < m.out_d { return false; }
    var xs: gfork_prism::Iv[64] = [gfork_prism::Iv {}; 64];
    for i in 0..m.in_d {
        if !f64_is_finite(in_lo[i]) || !f64_is_finite(in_hi[i]) || in_lo[i] > in_hi[i] { return false; }
        xs[i] = gfork_prism::Iv { lo: in_lo[i], hi: in_hi[i] };
    }
    if m.act == ACT_RELU {
        return gfork_prism::iv_mlp_bounds(xs[0..m.in_d], m.w1[..], m.b1[..], m.w2[..], m.b2[..], out_y[0..m.out_d]);
    }
    // General outward-rounded IBP for `ACT_LINEAR` and `ACT_TANH` (atomic write to `out_y` only on full pass!).
    var hid: gfork_prism::Iv[64] = [gfork_prism::Iv {}; 64];
    for j in 0..m.hid_d {
        let row = j * m.in_d;
        let pre = gfork_prism::iv_dot(xs[0..m.in_d], m.w1[row..row + m.in_d], m.b1[j]);
        let h = if m.act == ACT_TANH { gfork_prism::iv_tanh(pre) } else { pre };
        if !gfork_prism::iv_valid(h) { return false; }
        hid[j] = h;
    }
    var tmp_y: gfork_prism::Iv[16] = [gfork_prism::Iv {}; 16];
    for k in 0..m.out_d {
        let row = k * m.hid_d;
        let y = gfork_prism::iv_dot(hid[0..m.hid_d], m.w2[row..row + m.hid_d], m.b2[k]);
        if !gfork_prism::iv_valid(y) { return false; }
        tmp_y[k] = y;
    }
    for k in 0..m.out_d { out_y[k] = tmp_y[k]; }
    return true;
}

#assert !effects<linear_score_f64>().has(Alloc) && !effects<linear_score_f64>().has(Blocking);
#assert !effects<mlp2_infer_f64>().has(Alloc) && !effects<mlp2_infer_f64>().has(Blocking);
#assert !effects<trm_contractive_step4_f64>().has(Alloc) && !effects<trm_contractive_step4_f64>().has(Blocking);
