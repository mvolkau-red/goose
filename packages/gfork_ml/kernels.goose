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
    if in_d <= 0 || in_d > 128 || hid_d <= 0 || hid_d > 256 || out_d <= 0 || out_d > 16 || act > ACT_TANH { return res; }
    if x.len < in_d || w1.len < hid_d * in_d || b1.len < hid_d || w2.len < out_d * hid_d || b2.len < out_d {
        return res;
    }
    for i in 0..in_d { if !f64_is_finite(x[i]) { return res; } }
    var h: f64[256] = [0.0; 256];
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

// ============================================================================
// Stage 48C (`CP-173`): Pure 1 B/w `Q8_0` AVX2 `maddubs_u8_i8` GEMV &
// 0.5 B/w Packed `int4` T-MAC LUT GEMV (0 Alloc, 0 Blocking, Bit-Exact Oracles!)
// ============================================================================
const Q8_0_BLK: i64 = 32;

// Symmetric block-32 quantization into `[-127, 127]` `i8` bytes (two's complement in `dst_q[0..32]`).
// Clamping to `[-127, 127]` guarantees `sign_i8x32(a, a)` never hits `-128` overflow in `maddubs_u8_i8`!
fn q8_0_quantize_block32(src: const f32[:], dst_q: u8[:]) -> f32 {
    if src.len < Q8_0_BLK || dst_q.len < Q8_0_BLK { return 0.0; }
    var amax: f32 = 0.0;
    for i in 0..Q8_0_BLK {
        let v = src[i];
        if !f32_is_finite(v) {
            for k in 0..Q8_0_BLK { dst_q[k] = 0; }
            return 0.0;
        }
        let av = if v < 0.0 { -v } else { v };
        if av > amax { amax = av; }
    }
    if amax == 0.0 {
        for k in 0..Q8_0_BLK { dst_q[k] = 0; }
        return 0.0;
    }
    let scale: f32 = amax / 127.0;
    if scale == 0.0 || !f32_is_finite(scale) {
        for k in 0..Q8_0_BLK { dst_q[k] = 0; }
        return 0.0;
    }
    let scale_d: f64 = scale;
    for i in 0..Q8_0_BLK {
        let qf: f64 = src[i] / scale_d;
        let qi = clamp(round(qf) as i64, -127, 127);
        dst_q[i] = (qi as! i8) as! u8;
    }
    return scale;
}

// Pure scalar reference `Q8_0` block-32 dot product (exact `i32` block sum * scale product).
pure fn q8_0_dot_ref(w_q: const u8[:], w_scales: const f32[:],
                     x_q: const u8[:], x_scales: const f32[:], n_blocks: i64) -> f32 {
    if n_blocks <= 0 || w_scales.len < n_blocks || x_scales.len < n_blocks { return 0.0; }
    if n_blocks > w_q.len / Q8_0_BLK || n_blocks > x_q.len / Q8_0_BLK { return 0.0; }
    var total: f32 = 0.0;
    for b in 0..n_blocks {
        let off = b * Q8_0_BLK;
        var acc: i32 = 0;
        for k in 0..Q8_0_BLK {
            let wi: i32 = w_q[off + k] as! i8;
            let xi: i32 = x_q[off + k] as! i8;
            acc += wi * xi;
        }
        total += acc * (w_scales[b] * x_scales[b]);
    }
    return total;
}

// Pure AVX2 `Q8_0` dot product (`vpsignb` + `vpmaddubsw` + `vpmaddwd`, 0 Alloc, 0 Blocking!).
// Bit-exact with `q8_0_dot_ref` for all `i8` inputs in `[-127, 127]`!
checkfree pure fn q8_0_dot_avx2(w_q: const u8[:], w_scales: const f32[:],
                                x_q: const u8[:], x_scales: const f32[:], n_blocks: i64) -> f32 {
    if n_blocks <= 0 || w_scales.len < n_blocks || x_scales.len < n_blocks { return 0.0; }
    if n_blocks > w_q.len / Q8_0_BLK || n_blocks > x_q.len / Q8_0_BLK { return 0.0; }
    let ones = vsimd::i16x16 { v: [1; 16] };
    var total: f32 = 0.0;
    for b in 0..n_blocks {
        let off = b * Q8_0_BLK;
        var wv = vsimd::u8x32 { v: [0; 32] };
        var xv = vsimd::u8x32 { v: [0; 32] };
        for k in 0..Q8_0_BLK {
            wv.v[k] = w_q[off + k];
            xv.v[k] = x_q[off + k];
        }
        let aw = vsimd::sign_i8x32(wv, wv);          // |w| in [0..127] as u8
        let sx = vsimd::sign_i8x32(xv, wv);          // sgn(w) * x in [-127..127] as i8
        let p16 = vsimd::maddubs_u8_i8(aw, sx);      // 16 pairwise products, max |sum| = 32258 <= 32767
        let p32 = vsimd::madd_i16(p16, ones);        // 8 i32 partial sums
        let s0: i32 = (p32.v[0] as! i32) + (p32.v[1] as! i32);
        let s1: i32 = (p32.v[2] as! i32) + (p32.v[3] as! i32);
        let s2: i32 = (p32.v[4] as! i32) + (p32.v[5] as! i32);
        let s3: i32 = (p32.v[6] as! i32) + (p32.v[7] as! i32);
        let blk_sum: i32 = (s0 + s1) + (s2 + s3);
        total += blk_sum * (w_scales[b] * x_scales[b]);
    }
    return total;
}

// Pure AVX2 `Q8_0` matrix-vector multiply (`rows` x `n_blocks * 32`).
checkfree fn q8_0_gemv_avx2(w_q: const u8[:], w_scales: const f32[:],
                                 x_q: const u8[:], x_scales: const f32[:],
                                 rows: i64, n_blocks: i64, out: f32[:]) -> bool {
    if rows <= 0 || n_blocks <= 0 || out.len < rows { return false; }
    if n_blocks > x_q.len / Q8_0_BLK || x_scales.len < n_blocks { return false; }
    let row_b = n_blocks * Q8_0_BLK;
    if rows > w_q.len / row_b || rows > w_scales.len / n_blocks { return false; }
    for r in 0..rows {
        let q0 = r * row_b;
        let s0 = r * n_blocks;
        out[r] = q8_0_dot_avx2(w_q[q0..(q0 + row_b)], w_scales[s0..(s0 + n_blocks)], x_q, x_scales, n_blocks);
    }
    return true;
}

// ---- 0.5 B/w Packed Signed `int4` (`[-8..7]`, biased `+8` into `[0..15]`) T-MAC LUT GEMV ----
// Precomputes 16-entry activation-sum LUTs per 2-element group (1 byte = 2 signed 4-bit weights ->
// 2 nibble lookups, 0 multiplications in the inner row loop!).
fn int4_tmac_quantize_row(src: const f32[:], packed_out: u8[:], n: i64) -> f32 {
    if n <= 0 || (n & 1) != 0 || src.len < n || packed_out.len < n / 2 { return 0.0; }
    var amax: f32 = 0.0;
    for i in 0..n {
        let v = src[i];
        if !f32_is_finite(v) {
            for k in 0..(n / 2) { packed_out[k] = 0x88; }
            return 0.0;
        }
        let av = if v < 0.0 { -v } else { v };
        if av > amax { amax = av; }
    }
    if amax == 0.0 {
        for i in 0..(n / 2) { packed_out[i] = 0x88; } // (0+8) | ((0+8) << 4)
        return 0.0;
    }
    let scale: f32 = amax / 7.0;
    if scale == 0.0 || !f32_is_finite(scale) {
        for i in 0..(n / 2) { packed_out[i] = 0x88; }
        return 0.0;
    }
    let scale_d: f64 = scale;
    for g in 0..(n / 2) {
        let q0 = clamp(round(src[g * 2] / scale_d) as i64, -7, 7) + 8;
        let q1 = clamp(round(src[g * 2 + 1] / scale_d) as i64, -7, 7) + 8;
        packed_out[g] = ((q0 as! u8) & 0x0F) | (((q1 as! u8) & 0x0F) << 4);
    }
    return scale;
}

// Precompute T-MAC 16-entry LUT table for activation vector `x[0..n]`: `lut[k * 16 + nib] = (nib - 8) * x[k]`.
fn int4_tmac_build_lut(x: const f32[:], n: i64, lut_out: f32[:]) -> bool {
    if n <= 0 || x.len < n || n > lut_out.len / 16 { return false; }
    for k in 0..n {
        let xk = x[k];
        let base = k * 16;
        for q in 0..16 {
            lut_out[base + q] = (q - 8) * xk;
        }
    }
    return true;
}

// Multiplication-free inner loop T-MAC `int4` GEMV using precomputed `lut[n * 16]`.
checkfree fn int4_tmac_gemv_lut(packed_w: const u8[:], w_scales: const f32[:],
                                     lut: const f32[:], rows: i64, n: i64, out: f32[:]) -> bool {
    if rows <= 0 || n <= 0 || (n & 1) != 0 || out.len < rows { return false; }
    let half = n / 2;
    if rows > packed_w.len / half || w_scales.len < rows || n > lut.len / 16 { return false; }
    for r in 0..rows {
        let r0 = r * half;
        var acc: f32 = 0.0;
        for g in 0..half {
            let pk = packed_w[r0 + g];
            let lo = (pk & 0x0F) as i64;
            let hi = ((pk >> 4) & 0x0F) as i64;
            let b0 = (g * 2) * 16;
            acc += lut[b0 + lo] + lut[b0 + 16 + hi];
        }
        out[r] = acc * w_scales[r];
    }
    return true;
}

// Reference scalar `int4` dot product for exact parity verification.
pure fn int4_tmac_dot_ref(packed_w: const u8[:], w_scale: f32, x: const f32[:], n: i64) -> f32 {
    if n <= 0 || (n & 1) != 0 || packed_w.len < n / 2 || x.len < n { return 0.0; }
    var acc: f32 = 0.0;
    for g in 0..(n / 2) {
        let pk = packed_w[g];
        let q0 = ((pk & 0x0F) as i64) - 8;
        let q1 = (((pk >> 4) & 0x0F) as i64) - 8;
        acc += q0 * x[g * 2] + q1 * x[g * 2 + 1];
    }
    return acc * w_scale;
}

// Stage-2 outward-rounded Interval Bound Propagation (`gfork_prism::iv_mlp_bounds`) over a `.gfm` MLP!
fn certify_gfm_ibp(m: const GfmMlp&, in_lo: const f64[:], in_hi: const f64[:],
                   out_y: gfork_prism::Iv[:]) -> bool {
    if m.in_d <= 0 || m.in_d > 128 || m.hid_d <= 0 || m.hid_d > 256 || m.out_d <= 0 || m.out_d > 32 || m.act > ACT_TANH {
        return false;
    }
    if m.w1.len != m.hid_d * m.in_d || m.b1.len != m.hid_d || m.w2.len != m.out_d * m.hid_d || m.b2.len != m.out_d {
        return false;
    }
    if in_lo.len < m.in_d || in_hi.len < m.in_d || out_y.len < m.out_d { return false; }
    var xs: gfork_prism::Iv[128] = [gfork_prism::Iv {}; 128];
    for i in 0..m.in_d {
        if !f64_is_finite(in_lo[i]) || !f64_is_finite(in_hi[i]) || in_lo[i] > in_hi[i] { return false; }
        xs[i] = gfork_prism::Iv { lo: in_lo[i], hi: in_hi[i] };
    }
    if m.act == ACT_RELU && m.in_d <= 64 && m.hid_d <= 64 && m.out_d <= 16 {
        return gfork_prism::iv_mlp_bounds(xs[0..m.in_d], m.w1[..], m.b1[..], m.w2[..], m.b2[..], out_y[0..m.out_d]);
    }
    // General outward-rounded IBP for `ACT_LINEAR`, `ACT_RELU`, and `ACT_TANH` (atomic write to `out_y` only on full pass!).
    var hid: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for j in 0..m.hid_d {
        let row = j * m.in_d;
        let pre = gfork_prism::iv_dot(xs[0..m.in_d], m.w1[row..row + m.in_d], m.b1[j]);
        let h = if m.act == ACT_RELU { gfork_prism::iv_relu(pre) } else if m.act == ACT_TANH { gfork_prism::iv_tanh(pre) } else { pre };
        if !gfork_prism::iv_valid(h) { return false; }
        hid[j] = h;
    }
    var tmp_y: gfork_prism::Iv[32] = [gfork_prism::Iv {}; 32];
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
#assert !effects<q8_0_dot_avx2>().has(Alloc) && !effects<q8_0_dot_avx2>().has(Blocking);
#assert !effects<q8_0_gemv_avx2>().has(Alloc) && !effects<q8_0_gemv_avx2>().has(Blocking);
#assert !effects<int4_tmac_gemv_lut>().has(Alloc) && !effects<int4_tmac_gemv_lut>().has(Blocking);
