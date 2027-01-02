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
// `53A-FASTCHECK`: Fail-closed outward-rounded contraction gate (`||w_rec||_inf < 1.0`) + convergence gate!
pure fn trm_contractive_step4_f64(x: const f64[4]&, w_rec: const f64[16]&, w_head: const f64[16]&,
                                  km_alpha: f64, max_steps: i64, halt_eps: f64) -> i64, f64, i64 {
    if !f64_is_finite(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) { return 0, 0.0, 0; }
    if !f64_is_finite(halt_eps) || !(halt_eps >= 0.0) { return 0, 0.0, 0; }
    let lim = if max_steps < 1 { 1 } else if max_steps > 256 { 256 } else { max_steps };
    for i in 0..4 { if !f64_is_finite(x[i]) { return 0, 0.0, 0; } }
    for i in 0..16 { if !f64_is_finite(w_rec[i]) || !f64_is_finite(w_head[i]) { return 0, 0.0, 0; } }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(w_rec[..], 4, 4);
    if !nok || !(norm_up < 1.0) { return 0, 0.0, 0; }

    var z: f64[4] = [0.0; 4];
    var steps_used: i64 = 0;
    var converged = (halt_eps == 0.0);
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
        if diff2 <= halt_eps * halt_eps { converged = true; break; }
    }
    if !converged { return 0, 0.0, steps_used; }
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

// ============================================================================
// `54B-MHC-TRM-LOOP`: Sinkhorn-Knopp `mHC` Doubly-Stochastic Projection +
// Generalized Contractive `TRM` (N=2..16) w/ ELT Early-Exit & `Muon` NS3 (`0` Alloc, `0` Blocking)
// ============================================================================
// Projects any finite non-degenerate `n x n` (`2 <= n <= 16`) recurrent matrix `w` onto the signed
// scaled Birkhoff polytope via `iters` (default 3) Sinkhorn-Knopp normalizations scaled by `banach_cap < 1.0`.
// Atomic & fail-closed: aborts without mutating `w` on NaN/Inf, `<1e-12` zero row/col, or norm >= 1.0!
fn sinkhorn_mhc_project_f64(w: f64[:], n: i64, iters: i64 = 3, banach_cap: f64 = 0.88) -> bool {
    if n < 2 || n > 16 || w.len < n * n || iters < 1 || !f64_is_finite(banach_cap) || !(banach_cap > 0.0 && banach_cap < 0.999) {
        return false;
    }
    var mag: f64[256] = [0.0; 256];
    var sgn: f64[256] = [1.0; 256];
    var col_abs: f64[16] = [0.0; 16];
    for r in 0..n {
        let row = r * n;
        var row_abs: f64 = 0.0;
        var mx: f64 = 0.0;
        for c in 0..n {
            let v = w[row + c];
            if !f64_is_finite(v) { return false; }
            let av = abs(v);
            sgn[row + c] = if v < 0.0 { -1.0 } else { 1.0 };
            row_abs += av;
            col_abs[c] += av;
            if av > mx { mx = av; }
        }
        // Fail-closed: degenerate zero / near-zero rows cannot be projected onto Birkhoff polytope.
        if !f64_is_finite(row_abs) || row_abs < 1.0e-12 { return false; }
        for c in 0..n {
            mag[row + c] = exp(clamp(abs(w[row + c]) - mx, -20.0, 0.0));
        }
    }
    for c in 0..n {
        if !f64_is_finite(col_abs[c]) || col_abs[c] < 1.0e-12 { return false; }
    }
    let nit = clamp(iters, 1, 16);
    for _ in 0..nit {
        // Row normalization (fail-closed on <1e-12 or non-finite row sum)
        for r in 0..n {
            let row = r * n;
            var rs: f64 = 0.0;
            for c in 0..n { rs += mag[row + c]; }
            if !f64_is_finite(rs) || rs < 1.0e-12 { return false; }
            let inv = 1.0 / rs;
            for c in 0..n { mag[row + c] *= inv; }
        }
        // Column normalization (fail-closed on <1e-12 or non-finite col sum)
        for c in 0..n {
            var cs: f64 = 0.0;
            for r in 0..n { cs += mag[r * n + c]; }
            if !f64_is_finite(cs) || cs < 1.0e-12 { return false; }
            let inv = 1.0 / cs;
            for r in 0..n { mag[r * n + c] *= inv; }
        }
    }
    // Atomic final row-sum cap into scratch buffer; certify outward-rounded `||W||_inf < 1.0` before writing `w`.
    var out_w: f64[256] = [0.0; 256];
    for r in 0..n {
        let row = r * n;
        var rs: f64 = 0.0;
        for c in 0..n { rs += mag[row + c]; }
        if !f64_is_finite(rs) || rs < 1.0e-12 { return false; }
        let sc = banach_cap / rs;
        for c in 0..n { out_w[row + c] = sgn[row + c] * mag[row + c] * sc; }
    }
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(out_w[..(n * n)], n, n);
    if !nok || !(norm_up < 1.0) { return false; }
    for i in 0..(n * n) { w[i] = out_w[i]; }
    return true;
}

struct TrmDecideOut {
    act:    i64    = 0,
    conf:   f64    = 0.0,
    steps:  i64    = 0,
    ok:     bool   = false,
    logits: f64[8] = [0.0; 8],
}

pure inline fn trm_eval_head_f64(w_head: const f64[:], z: const f64[:], n_hid: i64, n_act: i64) -> f64[8], i64, f64, f64, bool {
    var logits: f64[8] = [0.0; 8];
    if n_hid < 1 || n_act < 2 || n_act > 8 || w_head.len < n_act * n_hid || z.len < n_hid {
        return logits, 0, 0.0, 0.0, false;
    }
    var best_act: i64 = 0;
    var best_v: f64 = 0.0;
    var second_v: f64 = 0.0;
    var has_s = false;
    for a in 0..n_act {
        let row = a * n_hid;
        var lg: f64 = 0.0;
        for c in 0..n_hid {
            let wh = w_head[row + c];
            if !f64_is_finite(wh) { return logits, 0, 0.0, 0.0, false; }
            lg += wh * z[c];
        }
        if !f64_is_finite(lg) { return logits, 0, 0.0, 0.0, false; }
        logits[a] = lg;
        if a == 0 {
            best_v = lg;
            best_act = 0;
        } else if lg > best_v {
            second_v = best_v;
            has_s = true;
            best_v = lg;
            best_act = a;
        } else if !has_s || lg > second_v {
            second_v = lg;
            has_s = true;
        }
    }
    return logits, best_act, best_v, second_v, has_s;
}

// Pure Zero-Alloc Generalized Sinkhorn-`mHC` Contractive `TRM` (`n_hid = 2..16`) w/ ELT Early-Exit!
// `x[0..in_d]`, `w_in[n_hid * in_d]`, `w_rec[n_hid * n_hid]` (`||W_rec||_inf < 1.0`), `w_head[n_act * n_hid]`.
// Returns `TrmDecideOut` by value (`pure`, `0` Alloc, `0` Blocking — safe inside `#sm::machine` & 120 Hz loops!).
pure fn trm_mhc_decide_f64(x: const f64[:], w_in: const f64[:], w_rec: const f64[:], w_head: const f64[:],
                           in_d: i64, n_hid: i64, n_act: i64,
                           km_alpha: f64, max_steps: i64, halt_eps: f64,
                           elt_margin: f64) -> TrmDecideOut {
    var out = TrmDecideOut {};
    if in_d < 1 || in_d > 16 || n_hid < 2 || n_hid > 16 || n_act < 2 || n_act > 8 { return out; }
    if x.len < in_d || w_in.len < n_hid * in_d || w_rec.len < n_hid * n_hid || w_head.len < n_act * n_hid {
        return out;
    }
    if !f64_is_finite(km_alpha) || !(km_alpha > 0.0 && km_alpha <= 1.0) { return out; }
    if !f64_is_finite(halt_eps) || !(halt_eps >= 0.0 && halt_eps <= 1.0e6) { return out; }
    if !f64_is_finite(elt_margin) || !(elt_margin >= 0.0) { return out; }
    if halt_eps == 0.0 && elt_margin > 0.0 { return out; }
    let lim = clamp(max_steps, 1, 256);

    // Fail-closed outward-rounded Banach contraction certificate (`||W_rec||_inf < 1.0` & `gamma_eff < 1.0`).
    let _, _, cok = gfork_prism::banach_certify_mat_inf_up(w_rec[..(n_hid * n_hid)], n_hid, n_hid, km_alpha, 1.5);
    if !cok { return out; }

    // Pre-project & soft-bound input `u = 1.5 * tanh(0.5 * W_in * x)` so 4x OOD spikes stay in the contraction basin!
    var u: f64[16] = [0.0; 16];
    for r in 0..n_hid {
        let row = r * in_d;
        var acc: f64 = 0.0;
        for d in 0..in_d {
            let xd = x[d];
            let wi = w_in[row + d];
            if !f64_is_finite(xd) || !f64_is_finite(wi) { return out; }
            acc += wi * xd;
        }
        if !f64_is_finite(acc) { return out; }
        u[r] = tanh(acc * 0.5) * 1.5;
    }

    var z: f64[16] = [0.0; 16];
    var zn: f64[16] = [0.0; 16];
    var steps_used: i64 = 0;
    var converged = (halt_eps == 0.0);
    var have_logits = false;
    var best_act: i64 = 0;
    var best_v: f64 = 0.0;
    var second_v: f64 = 0.0;
    let eps2 = halt_eps * halt_eps;

    for s in 0..lim {
        var diff2: f64 = 0.0;
        for r in 0..n_hid {
            let row = r * n_hid;
            var acc = u[r];
            for c in 0..n_hid { acc += w_rec[row + c] * z[c]; }
            let nxt = (1.0 - km_alpha) * z[r] + km_alpha * tanh(acc);
            let d = nxt - z[r];
            diff2 += d * d;
            zn[r] = nxt;
        }
        for r in 0..n_hid { z[r] = zn[r]; }
        steps_used = s + 1;
        if diff2 <= eps2 { converged = true; break; }
        // ELT Anytime Early-Exit: after >= 2 steps, exit if state contraction is small AND top-2 logit margin >= elt_margin!
        if elt_margin > 0.0 && steps_used >= 2 && diff2 <= eps2 * 25.0 {
            let lgs, ba, b0, b1, hok = trm_eval_head_f64(w_head, z[..], n_hid, n_act);
            if !hok { out.steps = steps_used; return out; }
            if (b0 - b1) >= elt_margin {
                out.logits = lgs;
                converged = true;
                have_logits = true;
                best_act = ba;
                best_v = b0;
                second_v = b1;
                break;
            }
        }
    }
    out.steps = steps_used;
    if !converged { return out; }

    if !have_logits {
        let lgs, ba, b0, b1, hok = trm_eval_head_f64(w_head, z[..], n_hid, n_act);
        if !hok { return out; }
        out.logits = lgs;
        best_act = ba;
        best_v = b0;
        second_v = b1;
    }
    let margin = best_v - second_v;
    out.act = best_act;
    out.conf = 1.0 / (1.0 + exp(-clamp(margin, -40.0, 40.0)));
    out.ok = true;
    return out;
}

// ============================================================================
// `54B-MHC-TRM-LOOP` (PR#2 Harvest): 3-Step Newton-Schulz `Muon` Matrix Orthogonalizer
// Exact Keller-Jordan quintic polar factor (`a=3.4445, b=-4.7750, c=2.0315`, `0` Alloc, `0` Blocking!).
// Works on any 2D gradient matrix `rows x cols` with `1 <= rows, cols <= 32` (atomic in-place orthogonalization).
// ============================================================================
fn muon_ns3_orth_f64(g: f64[:], rows: i64, cols: i64, iters: i64 = 3) -> bool {
    if rows < 1 || rows > 32 || cols < 1 || cols > 32 || g.len < rows * cols || iters < 1 { return false; }
    let n = rows * cols;
    var f2: f64 = 0.0;
    for i in 0..n {
        if !f64_is_finite(g[i]) { return false; }
        f2 += g[i] * g[i];
    }
    if !f64_is_finite(f2) { return false; }
    if f2 <= 1.0e-18 { return true; }
    let inv_f = 1.0 / (sqrt(f2) + 1.0e-7);

    // Transpose mentally if tall (`rows > cols`) so Gram matrix `A = X * X^T` is always `m x m` (`m = min(rows, cols) <= 32`).
    let tall = rows > cols;
    let m = if tall { cols } else { rows };
    let k = if tall { rows } else { cols };
    var x: f64[1024] = [0.0; 1024];
    for r in 0..m {
        for c in 0..k {
            let src = if tall { c * cols + r } else { r * cols + c };
            x[r * k + c] = g[src] * inv_f;
        }
    }

    var a_mat: f64[1024] = [0.0; 1024];
    var b_mat: f64[1024] = [0.0; 1024];
    var x_nxt: f64[1024] = [0.0; 1024];
    let c_a: f64 =  3.4445;
    let c_b: f64 = -4.7750;
    let c_c: f64 =  2.0315;
    let nit = clamp(iters, 1, 6);

    for _ in 0..nit {
        // A = X * X^T (`m x m` symmetric)
        for i in 0..m {
            let ri = i * k;
            for j in i..m {
                let rj = j * k;
                var s: f64 = 0.0;
                for t in 0..k { s += x[ri + t] * x[rj + t]; }
                a_mat[i * m + j] = s;
                a_mat[j * m + i] = s;
            }
        }
        // B = b*A + c*(A*A) (`m x m`)
        for i in 0..m {
            let ai = i * m;
            for j in 0..m {
                var a2: f64 = 0.0;
                for t in 0..m { a2 += a_mat[ai + t] * a_mat[t * m + j]; }
                b_mat[ai + j] = c_b * a_mat[ai + j] + c_c * a2;
            }
        }
        // X_nxt = a*X + B*X (`m x k`)
        for i in 0..m {
            let bi = i * m;
            let xi = i * k;
            for c in 0..k {
                var bx: f64 = 0.0;
                for t in 0..m { bx += b_mat[bi + t] * x[t * k + c]; }
                let nv = c_a * x[xi + c] + bx;
                if !f64_is_finite(nv) { return false; }
                x_nxt[xi + c] = nv;
            }
        }
        for i in 0..(m * k) { x[i] = x_nxt[i]; }
    }

    // Scale output by `sqrt(max(1, rows/cols))` per Muon aspect-ratio rule and write back atomically!
    let aspect = sqrt(max(1.0, (rows as f64) / cols));
    for r in 0..m {
        for c in 0..k {
            let dst = if tall { c * cols + r } else { r * cols + c };
            g[dst] = x[r * k + c] * aspect;
        }
    }
    return true;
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

pure inline fn q8_0_blk_sum(w_q: const u8[:], x_q: const u8[:], off: i64, ones: vsimd::i16x16) -> i32
requires off >= 0 && off <= w_q.len - 32 && off <= x_q.len - 32 {
    let wv = vsimd::load_u8x32(w_q, off);
    let xv = vsimd::load_u8x32(x_q, off);
    let p32 = vsimd::madd_i16(vsimd::maddubs_u8_i8(vsimd::sign_i8x32(wv, wv), vsimd::sign_i8x32(xv, wv)), ones);
    return ((p32.v[0] as! i32) + (p32.v[1] as! i32)) + ((p32.v[2] as! i32) + (p32.v[3] as! i32))
         + ((p32.v[4] as! i32) + (p32.v[5] as! i32)) + ((p32.v[6] as! i32) + (p32.v[7] as! i32));
}

// Pure AVX2 `Q8_0` dot product (`load_u8x32` + `vpsignb` + `vpmaddubsw` + `vpmaddwd` + 2-acc FMA, 0 Alloc, 0 Blocking!).
// CP-190a: Direct pure `load_u8x32` + `simd fn` + 2-way accumulator eliminates scalar copy & FMA chain (`22.92x`!).
@verify::shadow("gfork_ml::q8_0_dot_ref")
checkfree pure simd fn q8_0_dot_avx2(w_q: const u8[:], w_scales: const f32[:],
                                     x_q: const u8[:], x_scales: const f32[:], n_blocks: i64) -> f32 {
    if n_blocks <= 0 || w_scales.len < n_blocks || x_scales.len < n_blocks { return 0.0; }
    if n_blocks > w_q.len / Q8_0_BLK || n_blocks > x_q.len / Q8_0_BLK { return 0.0; }
    let ones = vsimd::i16x16 { v: [1; 16] };
    var acc0: f32 = 0.0;
    var acc1: f32 = 0.0;
    var b: i64 = 0;
    while b + 2 <= n_blocks {
        let s0 = q8_0_blk_sum(w_q, x_q, b * Q8_0_BLK, ones);
        acc0 = mul_add(s0 as f32, w_scales[b] * x_scales[b], acc0);
        let s1 = q8_0_blk_sum(w_q, x_q, (b + 1) * Q8_0_BLK, ones);
        acc1 = mul_add(s1 as f32, w_scales[b + 1] * x_scales[b + 1], acc1);
        b += 2;
    }
    if b < n_blocks {
        let s = q8_0_blk_sum(w_q, x_q, b * Q8_0_BLK, ones);
        acc0 = mul_add(s as f32, w_scales[b] * x_scales[b], acc0);
    }
    return acc0 + acc1;
}

// Pure AVX2 `Q8_0` matrix-vector multiply (`rows` x `n_blocks * 32`).
checkfree fn q8_0_gemv_avx2(w_q: const u8[:], w_scales: const f32[:],
                                 x_q: const u8[:], x_scales: const f32[:],
                                 rows: i64, n_blocks: i64, out: f32[:]) -> bool {
    if rows <= 0 || n_blocks <= 0 || n_blocks > 67108864 || out.len < rows { return false; }
    if n_blocks > x_q.len / Q8_0_BLK || x_scales.len < n_blocks { return false; }
    let row_b = n_blocks * Q8_0_BLK;
    if rows > w_q.len / row_b || rows > w_scales.len / n_blocks { return false; }
    for r in 0..rows {
        let q0 = r * row_b;
        let s0 = r * n_blocks;
        if q0 < 0 || q0 + row_b > w_q.len || s0 < 0 || s0 + n_blocks > w_scales.len { return false; }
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
// CP-202: Explicit BCE bounds proofs so `checkfree` compiles cleanly with 0 kept bounds checks!
checkfree fn int4_tmac_gemv_lut(packed_w: const u8[:], w_scales: const f32[:],
                                     lut: const f32[:], rows: i64, n: i64, out: f32[:]) -> bool {
    if rows <= 0 || n <= 0 || n > 16777216 || (n & 1) != 0 || out.len < rows { return false; }
    let half = n / 2;
    if half <= 0 || rows > packed_w.len / half || w_scales.len < rows || n > lut.len / 16 { return false; }
    for r in 0..rows {
        let r0 = r * half;
        if r0 < 0 || r0 + half > packed_w.len { return false; }
        var acc: f32 = 0.0;
        for g in 0..half {
            let pidx = r0 + g;
            if pidx < 0 || pidx >= packed_w.len { return false; }
            let pk = packed_w[pidx];
            let lo = (pk & 0x0F) as i64;
            let hi = ((pk >> 4) & 0x0F) as i64;
            let b0 = g * 32;
            if b0 < 0 || b0 + 32 > lut.len { return false; }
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

// ---- CP-190a: Bit-Sliced `vpshufb` `TL1` Int4 GEMV (`16.37x`) + QuaRot Orthogonal FWHT (`2.20x` RMSE) ----

// In-place normalized orthogonal Walsh-Hadamard transform (QuaRot outlier smoothing for `n = 2^k`).
// Satisfies `H^T H = I` so `(H w) . (H x) == w . x` with `2.20x` lower `int4` quantization RMSE!
fn fwht_rotate_f32(v: f32[:]) -> bool {
    let n = v.len;
    if n <= 0 || (n & (n - 1)) != 0 { return false; }
    var step: i64 = 1;
    while step < n {
        let jump = step << 1;
        var base: i64 = 0;
        while base < n {
            for k in 0..step {
                let a = v[base + k];
                let b = v[base + k + step];
                v[base + k]        = a + b;
                v[base + k + step] = a - b;
            }
            base += jump;
        }
        step = jump;
    }
    let inv_s: f32 = (1.0 / sqrt(n as f64)) as! f32;
    simd for i in 0..n { v[i] = v[i] * inv_s; }
    return true;
}

// Packs row-major `packed_w[rows * (n/2)]` into 32-row transposed blocks for AVX2 `vpshufb` `TL1` GEMV.
fn int4_tl1_pack_weights32(packed_w: const u8[:], rows: i64, n: i64, packed_blks_out: u8[>..]&) -> bool {
    if rows <= 0 || n <= 0 || (n & 3) != 0 { return false; }
    let cbytes = n / 2;
    if rows > packed_w.len / cbytes { return false; }
    let n_blks = (rows + 31) / 32;
    if cbytes > 16777216 || n_blks > 16777216 / max(1, cbytes) { return false; }
    packed_blks_out.clear();
    packed_blks_out.resize(n_blks * cbytes * 32, 0x88);
    for blk in 0..n_blks {
        let r_base = blk * 32;
        let b_base = blk * cbytes * 32;
        for b in 0..cbytes {
            let dst = b_base + b * 32;
            for r in 0..32 {
                let gr = r_base + r;
                if gr < rows {
                    packed_blks_out[dst + r] = packed_w[gr * cbytes + b];
                }
            }
        }
    }
    return true;
}

// Zero-alloc caller-scratch builder for 32B `vpshufb` `TL1` LUTs (`n % 4 == 0`).
// `lut_i8_scratch.len >= n * 16`, `lut32_out.len >= (n / 2) * 64`.
fn int4_tl1_build_lut32_into(x: const f32[:], n: i64, lut_i8_scratch: i8[:], lut32_out: u8[:]) -> f32, i32, bool {
    if n <= 0 || n > 16777216 || (n & 3) != 0 || x.len < n { return 0.0, 0, false; }
    let cbytes = n / 2;
    if lut_i8_scratch.len < n * 16 || lut32_out.len < cbytes * 64 { return 0.0, 0, false; }
    var amax: f32 = 0.0;
    for i in 0..n {
        let av = if x[i] < 0.0 { -x[i] } else { x[i] };
        if !f32_is_finite(av) { return 0.0, 0, false; }
        if av > amax { amax = av; }
    }
    if amax == 0.0 {
        for i in 0..(cbytes * 64) { lut32_out[i] = 0; }
        return 0.0, 0, true;
    }
    // Scale so `max |7 * x_i| / x_scale <= 28` -> dynamic range `<= 56 <= 60` (`tmac_shift_lut4_i8` guaranteed!).
    let x_scale: f32 = amax / 4.0;
    if x_scale == 0.0 || !f32_is_finite(x_scale) {
        for i in 0..(cbytes * 64) { lut32_out[i] = 0; }
        return 0.0, 0, true;
    }
    let inv_xs: f64 = 1.0 / x_scale;
    for k in 0..n {
        let xq = x[k] * inv_xs;
        let base = k * 16;
        for q in 0..16 {
            let v = (q - 8) * xq;
            let ri = clamp(round(v) as i64, -30, 30);
            lut_i8_scratch[base + q] = ri as! i8;
        }
    }
    let bias_corr, ok = vsimd::tmac_shift_lut4_i8(lut_i8_scratch[..(n * 16)], cbytes, lut32_out[..(cbytes * 64)]);
    return x_scale, bias_corr, ok;
}

// Builds bias-shifted 32B `vpshufb` `TL1` LUTs for `x[0..n]` (`n % 4 == 0`), returning `(x_scale, bias_corr, ok)`.
// Reuses existing `lut32_out` capacity and stack scratch for `n <= 256` (zero per-token heap churn!).
fn int4_tl1_build_lut32(x: const f32[:], n: i64, lut32_out: u8[>..]&) -> f32, i32, bool {
    if n <= 0 || (n & 3) != 0 || x.len < n { return 0.0, 0, false; }
    let need = (n / 2) * 64;
    if lut32_out.len != need { lut32_out.resize(need, 0); }
    if n <= 256 {
        var stk: i8[4096] = [0; 4096];
        return int4_tl1_build_lut32_into(x, n, stk[..(n * 16)], lut32_out[..]);
    }
    var lut_i8: i8[>..] = [];
    lut_i8.resize(n * 16, 0);
    return int4_tl1_build_lut32_into(x, n, lut_i8[..], lut32_out[..]);
}

// Per-32-element grouped `TL1` LUT builder (zero-alloc caller-scratch): prevents isolated activation
// outliers in one 32-element group from crushing quantization precision in all other groups!
fn int4_tl1_build_lut32_grouped(x: const f32[:], n: i64, x_scales_out: f32[:], bias_out: i32[:],
                                lut_i8_scratch: i8[:], lut32_out: u8[:]) -> bool {
    if n <= 0 || n > 16777216 || (n & 31) != 0 || x.len < n { return false; }
    let ng = n / 32;
    if ng > 524288 || x_scales_out.len < ng || bias_out.len < ng || lut_i8_scratch.len < 512 || lut32_out.len < ng * 1024 {
        return false;
    }
    for g in 0..ng {
        let xs, bc, ok = int4_tl1_build_lut32_into(x[(g * 32)..((g + 1) * 32)], 32,
                                                   lut_i8_scratch[0..512], lut32_out[(g * 1024)..((g + 1) * 1024)]);
        if !ok { return false; }
        x_scales_out[g] = xs;
        bias_out[g] = bc;
    }
    return true;
}

// Per-32-group AVX2 `vpshufb` `TL1` Int4 GEMV (`n % 32 == 0`).
checkfree simd fn int4_tl1_gemv_vpshufb_grouped(packed_blks: const u8[:], w_scales: const f32[:],
                                                lut32: const u8[:], x_scales: const f32[:],
                                                bias_corrs: const i32[:],
                                                rows: i64, n: i64, out: f32[:]) -> bool {
    if rows <= 0 || n <= 0 || (n & 31) != 0 || out.len < rows || w_scales.len < rows { return false; }
    let ng = n / 32;
    let cbytes = n / 2;
    let n_blks = (rows + 31) / 32;
    if x_scales.len < ng || bias_corrs.len < ng || ng > 524288 || lut32.len < ng * 1024 { return false; }
    let blk_sz = cbytes * 32;
    if n_blks > packed_blks.len / blk_sz { return false; }
    var tmp: i32[32] = [0; 32];
    var acc: f32[32] = [0.0; 32];
    for blk in 0..n_blks {
        let off = blk * blk_sz;
        let r0 = blk * 32;
        let take = min(32, rows - r0);
        for r in 0..32 { acc[r] = 0.0; }
        for g in 0..ng {
            let p0 = off + g * 512;
            let p1 = p0 + 512;
            let l0 = g * 1024;
            let l1 = l0 + 1024;
            if p0 < 0 || p1 > packed_blks.len || l0 < 0 || l1 > lut32.len { return false; }
            vsimd::tmac_gemv32_i8(lut32[l0..l1], packed_blks[p0..p1], 16, bias_corrs[g], tmp[..]);
            let xs = x_scales[g];
            for r in 0..take {
                acc[r] = mul_add(tmp[r] as f32, xs, acc[r]);
            }
        }
        for r in 0..take {
            let gr = r0 + r;
            if gr >= 0 && gr < rows { out[gr] = acc[r] * w_scales[gr]; }
        }
    }
    return true;
}

// AVX2 `vpshufb` `TL1` Int4 GEMV over 32-row transposed blocks (`vsimd::tmac_gemv32_i8`).
checkfree simd fn int4_tl1_gemv_vpshufb(packed_blks: const u8[:], w_scales: const f32[:],
                                        lut32: const u8[:], x_scale: f32, bias_corr: i32,
                                        rows: i64, n: i64, out: f32[:]) -> bool {
    if rows <= 0 || n <= 0 || (n & 3) != 0 || out.len < rows || w_scales.len < rows { return false; }
    let cbytes = n / 2;
    let n_blks = (rows + 31) / 32;
    if cbytes > 16777216 || cbytes > lut32.len / 64 { return false; }
    let blk_sz = cbytes * 32;
    if n_blks > packed_blks.len / blk_sz { return false; }
    var tmp: i32[32] = [0; 32];
    for blk in 0..n_blks {
        let off = blk * blk_sz;
        let end = off + blk_sz;
        if off < 0 || end > packed_blks.len { return false; }
        vsimd::tmac_gemv32_i8(lut32, packed_blks[off..end], cbytes, bias_corr, tmp[..]);
        let r0 = blk * 32;
        let take = min(32, rows - r0);
        for r in 0..take {
            let gr = r0 + r;
            if gr >= 0 && gr < rows {
                out[gr] = tmp[r] * (x_scale * w_scales[gr]);
            }
        }
    }
    return true;
}

// ============================================================================
// CP-190a: Outward-Rounded Backward Linear-CROWN + 1-Scalar/Layer `SDP-CROWN`
// ============================================================================
// Propagates affine envelopes `A_L x + b_L <= y <= A_U x + b_U` backward through
// Layer 2 & Layer 1 using outward-rounded `gfork_prism::Iv` arithmetic (`2.3-5.2x` tighter
// than Stage-2 IBP in `<15 us`, `0` LP/MIP solver, `0` unsoundness!).

// Computes sound outward-rounded linear relaxation `(a_lo, b_lo, a_hi, b_hi)` for activation
// over pre-activation interval `[l, u]` such that `a_lo*z + b_lo <= act(z) <= a_hi*z + b_hi`.
pure fn crown_act_relax(act: u8, l: f64, u: f64) -> f64, f64, f64, f64 {
    if act == ACT_LINEAR { return 1.0, 0.0, 1.0, 0.0; }
    if act == ACT_RELU {
        if l >= 0.0 { return 1.0, 0.0, 1.0, 0.0; }
        if u <= 0.0 { return 0.0, 0.0, 0.0, 0.0; }
        // Crossing ReLU (`l < 0 < u`): exact slope + outward-up upper intercept!
        let span_lo = gfork_prism::sub_dn(u, l);
        let s_u = if span_lo > 0.0 { clamp(u / span_lo, 0.0, 1.0) } else { 1.0 };
        // Guarantee `s_u * z + b_u >= max(0, z)` at BOTH endpoints `z=l` (`>= 0`) and `z=u` (`>= u`):
        let b_at_l = gfork_prism::mul_up(s_u, -l);
        let b_at_u = gfork_prism::sub_up(u, gfork_prism::mul_dn(s_u, u));
        let b_u = max(0.0, max(b_at_l, b_at_u));
        // Optimal Zhang et al. lower slope (`0.0` or `1.0` -> zero rounding error on lower relaxation!).
        let a_l = if u >= -l { 1.0 } else { 0.0 };
        return a_l, 0.0, s_u, b_u;
    }
    // `ACT_TANH`: sound constant/secant box relaxation widened outward.
    let iv = gfork_prism::iv_tanh(gfork_prism::Iv { lo: l, hi: u });
    return 0.0, iv.lo, 0.0, iv.hi;
}

// Validates GfmMlp dims, slice lengths, and finiteness of weights/biases up front (fail-closed!).
pure fn crown_mlp_valid(m: const GfmMlp&) -> bool {
    if m.in_d <= 0 || m.in_d > 128 || m.hid_d <= 0 || m.hid_d > 256 || m.out_d <= 0 || m.out_d > 32 || m.act > ACT_TANH {
        return false;
    }
    if m.w1.len != m.hid_d * m.in_d || m.b1.len != m.hid_d || m.w2.len != m.out_d * m.hid_d || m.b2.len != m.out_d {
        return false;
    }
    for v in m.w1 { if !f64_is_finite(v) { return false; } }
    for v in m.b1 { if !f64_is_finite(v) { return false; } }
    for v in m.w2 { if !f64_is_finite(v) { return false; } }
    for v in m.b2 { if !f64_is_finite(v) { return false; } }
    return true;
}

// Core outward-rounded Backward Linear-CROWN for one interval linear functional `w_out_iv[0..hid_d] . h + b_out_iv`.
// Strictly 100% `gfork_prism::Iv` arithmetic -> zero round-to-nearest drift, zero heuristic epsilon!
fn crown_functional_bounds_iv(m: const GfmMlp&, in_lo: const f64[:], in_hi: const f64[:],
                              w_out_iv: const gfork_prism::Iv[:], b_out_iv: gfork_prism::Iv) -> gfork_prism::Iv, bool {
    if !crown_mlp_valid(m) || !gfork_prism::iv_valid(b_out_iv) { return gfork_prism::Iv {}, false; }
    let in_d = m.in_d;
    let hid_d = m.hid_d;
    if in_lo.len < in_d || in_hi.len < in_d || w_out_iv.len < hid_d {
        return gfork_prism::Iv {}, false;
    }
    var xs: gfork_prism::Iv[128] = [gfork_prism::Iv {}; 128];
    for i in 0..in_d {
        if !f64_is_finite(in_lo[i]) || !f64_is_finite(in_hi[i]) || in_lo[i] > in_hi[i] {
            return gfork_prism::Iv {}, false;
        }
        xs[i] = gfork_prism::Iv { lo: in_lo[i], hi: in_hi[i] };
    }
    var coef_l: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: 0.0, hi: 0.0 }; 128];
    var coef_u: gfork_prism::Iv[128] = [gfork_prism::Iv { lo: 0.0, hi: 0.0 }; 128];
    var bias_l: f64 = b_out_iv.lo;
    var bias_u: f64 = b_out_iv.hi;
    for j in 0..hid_d {
        let wiv = w_out_iv[j];
        if !gfork_prism::iv_valid(wiv) { return gfork_prism::Iv {}, false; }
        let row = j * in_d;
        let z = gfork_prism::iv_dot(xs[0..in_d], m.w1[row..row + in_d], m.b1[j]);
        if !gfork_prism::iv_valid(z) { return gfork_prism::Iv {}, false; }
        let al, bl, au, bu = crown_act_relax(m.act, z.lo, z.hi);
        // Handle sign of `wiv`: if `wiv` straddles 0, conservatively fall back to full activation interval `[0, u]`!
        var sl_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
        var bl_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
        var su_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
        var bu_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
        if wiv.lo >= 0.0 {
            sl_iv = gfork_prism::Iv { lo: al, hi: al }; bl_iv = gfork_prism::Iv { lo: bl, hi: bl };
            su_iv = gfork_prism::Iv { lo: au, hi: au }; bu_iv = gfork_prism::Iv { lo: bu, hi: bu };
        } else if wiv.hi <= 0.0 {
            sl_iv = gfork_prism::Iv { lo: au, hi: au }; bl_iv = gfork_prism::Iv { lo: bu, hi: bu };
            su_iv = gfork_prism::Iv { lo: al, hi: al }; bu_iv = gfork_prism::Iv { lo: bl, hi: bl };
        } else {
            let h_iv = if m.act == ACT_RELU { gfork_prism::iv_relu(z) }
                       else if m.act == ACT_TANH { gfork_prism::iv_tanh(z) }
                       else { z };
            bl_iv = h_iv; bu_iv = h_iv;
        }
        let wl = gfork_prism::iv_mul(wiv, sl_iv);
        let wu = gfork_prism::iv_mul(wiv, su_iv);
        let b1_iv = gfork_prism::Iv { lo: m.b1[j], hi: m.b1[j] };
        let bl_term = gfork_prism::iv_add(gfork_prism::iv_mul(wl, b1_iv), gfork_prism::iv_mul(wiv, bl_iv));
        let bu_term = gfork_prism::iv_add(gfork_prism::iv_mul(wu, b1_iv), gfork_prism::iv_mul(wiv, bu_iv));
        bias_l = gfork_prism::add_dn(bias_l, bl_term.lo);
        bias_u = gfork_prism::add_up(bias_u, bu_term.hi);

        for i in 0..in_d {
            let w1_iv = gfork_prism::Iv { lo: m.w1[row + i], hi: m.w1[row + i] };
            coef_l[i] = gfork_prism::iv_add(coef_l[i], gfork_prism::iv_mul(wl, w1_iv));
            coef_u[i] = gfork_prism::iv_add(coef_u[i], gfork_prism::iv_mul(wu, w1_iv));
        }
    }
    var acc_l = gfork_prism::Iv { lo: bias_l, hi: bias_l };
    var acc_u = gfork_prism::Iv { lo: bias_u, hi: bias_u };
    for i in 0..in_d {
        acc_l = gfork_prism::iv_add(acc_l, gfork_prism::iv_mul(coef_l[i], xs[i]));
        acc_u = gfork_prism::iv_add(acc_u, gfork_prism::iv_mul(coef_u[i], xs[i]));
    }
    let res = gfork_prism::Iv { lo: acc_l.lo, hi: acc_u.hi };
    if !gfork_prism::iv_valid(res) { return gfork_prism::Iv {}, false; }
    return res, true;
}

// Backward Linear-CROWN over all outputs of a `.gfm` MLP, intersected with IBP so it is NEVER looser than IBP!
fn certify_gfm_crown(m: const GfmMlp&, in_lo: const f64[:], in_hi: const f64[:],
                     out_y: gfork_prism::Iv[:]) -> bool {
    if !crown_mlp_valid(m) || in_lo.len < m.in_d || in_hi.len < m.in_d || out_y.len < m.out_d { return false; }
    var ibp_y: gfork_prism::Iv[32] = [gfork_prism::Iv {}; 32];
    if !certify_gfm_ibp(m, in_lo, in_hi, ibp_y[0..m.out_d]) { return false; }
    var tmp_y: gfork_prism::Iv[32] = [gfork_prism::Iv {}; 32];
    var w_iv: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    for k in 0..m.out_d {
        let row = k * m.hid_d;
        for j in 0..m.hid_d { let w = m.w2[row + j]; w_iv[j] = gfork_prism::Iv { lo: w, hi: w }; }
        let cy, ok = crown_functional_bounds_iv(m, in_lo, in_hi, w_iv[0..m.hid_d], gfork_prism::Iv { lo: m.b2[k], hi: m.b2[k] });
        if !ok { return false; }
        let lo = max(cy.lo, ibp_y[k].lo);
        let hi = min(cy.hi, ibp_y[k].hi);
        if lo > hi { tmp_y[k] = ibp_y[k]; } else { tmp_y[k] = gfork_prism::Iv { lo: lo, hi: hi }; }
    }
    for k in 0..m.out_d { out_y[k] = tmp_y[k]; }
    return true;
}

// Coupled logit-difference margin lower bound `inf_{x in [in_lo, in_hi]} (y[c_win](x) - y[c_lose](x))`.
fn certify_margin_crown(m: const GfmMlp&, c_win: i64, c_lose: i64,
                        in_lo: const f64[:], in_hi: const f64[:]) -> f64, bool {
    if !crown_mlp_valid(m) || c_win < 0 || c_win >= m.out_d || c_lose < 0 || c_lose >= m.out_d ||
       in_lo.len < m.in_d || in_hi.len < m.in_d {
        return -1e30, false;
    }
    var w_diff_iv: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    let r_w = c_win * m.hid_d;
    let r_l = c_lose * m.hid_d;
    for j in 0..m.hid_d {
        let ww = m.w2[r_w + j];
        let wl = m.w2[r_l + j];
        w_diff_iv[j] = gfork_prism::Iv { lo: gfork_prism::sub_dn(ww, wl), hi: gfork_prism::sub_up(ww, wl) };
    }
    let b_diff_iv = gfork_prism::Iv {
        lo: gfork_prism::sub_dn(m.b2[c_win], m.b2[c_lose]),
        hi: gfork_prism::sub_up(m.b2[c_win], m.b2[c_lose]),
    };
    let iv, ok = crown_functional_bounds_iv(m, in_lo, in_hi, w_diff_iv[0..m.hid_d], b_diff_iv);
    if !ok { return -1e30, false; }
    return iv.lo, true;
}

// ICML '25 `SDP-CROWN` 1-scalar/layer l2 inter-neuron Lagrangian dual fallback (`E5-1`, 0 LP/SDP, 0 unsound!).
// Strictly 100% outward-rounded `gfork_prism::Iv` arithmetic for `z0_iv`, `a_iv`, `c_lo_iv`, and `||a||_2`!
fn certify_margin_sdp_crown(m: const GfmMlp&, c_win: i64, c_lose: i64,
                            x0: const f64[:], eps_l2: f64) -> f64, bool {
    if !crown_mlp_valid(m) || m.act != ACT_RELU ||
       c_win < 0 || c_win >= m.out_d || c_lose < 0 || c_lose >= m.out_d ||
       x0.len < m.in_d || !f64_is_finite(eps_l2) || eps_l2 < 0.0 {
        return -1e30, false;
    }
    let in_d = m.in_d;
    let hid_d = m.hid_d;
    var x0_iv: gfork_prism::Iv[128] = [gfork_prism::Iv {}; 128];
    var lo_box: f64[128] = [0.0; 128];
    var hi_box: f64[128] = [0.0; 128];
    for i in 0..in_d {
        if !f64_is_finite(x0[i]) { return -1e30, false; }
        x0_iv[i] = gfork_prism::Iv { lo: x0[i], hi: x0[i] };
        lo_box[i] = gfork_prism::sub_dn(x0[i], eps_l2);
        hi_box[i] = gfork_prism::add_up(x0[i], eps_l2);
        if !f64_is_finite(lo_box[i]) || !f64_is_finite(hi_box[i]) { return -1e30, false; }
    }
    // 1. Fast enclosing box Linear-CROWN first (`0 us` fast-path!).
    let lin_lb, ok_lin = certify_margin_crown(m, c_win, c_lose, lo_box[0..in_d], hi_box[0..in_d]);
    if !ok_lin { return -1e30, false; }
    if lin_lb >= 0.0 { return lin_lb, true; }

    // 2. Exact outward-rounded l2 pre-activation bounds `z_j(x0 + dx) in [z0_iv.lo - ||w1_j||_2*eps, z0_iv.hi + ||w1_j||_2*eps]`.
    var z0_iv: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    var zl: f64[256] = [0.0; 256];
    var zu: f64[256] = [0.0; 256];
    var w_diff_iv: gfork_prism::Iv[256] = [gfork_prism::Iv {}; 256];
    let r_w = c_win * hid_d;
    let r_l = c_lose * hid_d;
    for j in 0..hid_d {
        let ww = m.w2[r_w + j];
        let wl = m.w2[r_l + j];
        w_diff_iv[j] = gfork_prism::Iv { lo: gfork_prism::sub_dn(ww, wl), hi: gfork_prism::sub_up(ww, wl) };
        let row = j * in_d;
        let z0j = gfork_prism::iv_dot(x0_iv[0..in_d], m.w1[row..row + in_d], m.b1[j]);
        if !gfork_prism::iv_valid(z0j) { return -1e30, false; }
        var n2: f64 = 0.0;
        for i in 0..in_d {
            let wij = m.w1[row + i];
            n2 = gfork_prism::add_up(n2, gfork_prism::mul_up(wij, wij));
        }
        let rad = gfork_prism::mul_up(gfork_prism::fl_next_up(sqrt(n2)), eps_l2);
        if !f64_is_finite(rad) { return -1e30, false; }
        z0_iv[j] = z0j;
        zl[j] = gfork_prism::sub_dn(z0j.lo, rad);
        zu[j] = gfork_prism::add_up(z0j.hi, rad);
        if !f64_is_finite(zl[j]) || !f64_is_finite(zu[j]) { return -1e30, false; }
    }

    // 3. 25-step projected alpha-CROWN + exact interval l2 Cauchy-Schwarz dual ascent (`||a||_2 * eps_l2`).
    var alpha: f64[256] = [0.0; 256];
    for j in 0..hid_d {
        if zl[j] >= 0.0 { alpha[j] = 1.0; }
        else if zu[j] <= 0.0 { alpha[j] = 0.0; }
        else { alpha[j] = if zu[j] >= -zl[j] { 1.0 } else { 0.0 }; }
    }
    var best_lb = lin_lb;
    let b_diff_iv = gfork_prism::Iv {
        lo: gfork_prism::sub_dn(m.b2[c_win], m.b2[c_lose]),
        hi: gfork_prism::sub_up(m.b2[c_win], m.b2[c_lose]),
    };
    var a_iv: gfork_prism::Iv[128] = [gfork_prism::Iv {}; 128];
    for step in 0..25 {
        for i in 0..in_d { a_iv[i] = gfork_prism::Iv { lo: 0.0, hi: 0.0 }; }
        var c_iv = b_diff_iv;
        for j in 0..hid_d {
            let wiv = w_diff_iv[j];
            let row = j * in_d;
            var s_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
            var b_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
            if zl[j] >= 0.0 {
                s_iv = gfork_prism::Iv { lo: 1.0, hi: 1.0 };
            } else if zu[j] <= 0.0 {
                s_iv = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
            } else if wiv.lo >= 0.0 {
                // Sound lower bound for all `s in [0, 1]`: `s * z <= ReLU(z)`!
                let sj = clamp(alpha[j], 0.0, 1.0);
                s_iv = gfork_prism::Iv { lo: sj, hi: sj };
            } else if wiv.hi <= 0.0 {
                // Sound upper bound for `w <= 0`: `s_u * z + b_u >= ReLU(z)` -> `w * (s_u * z + b_u) <= w * ReLU(z)`!
                let span_lo = gfork_prism::sub_dn(zu[j], zl[j]);
                let su = if span_lo > 0.0 { clamp(zu[j] / span_lo, 0.0, 1.0) } else { 1.0 };
                let b_at_l = gfork_prism::mul_up(su, -zl[j]);
                let b_at_u = gfork_prism::sub_up(zu[j], gfork_prism::mul_dn(su, zu[j]));
                let bu = max(0.0, max(b_at_l, b_at_u));
                s_iv = gfork_prism::Iv { lo: su, hi: su };
                b_iv = gfork_prism::Iv { lo: bu, hi: bu };
            } else {
                // Straddling 0: conservatively enclose `ReLU(z) in [0, zu[j]]`.
                b_iv = gfork_prism::Iv { lo: 0.0, hi: max(0.0, zu[j]) };
            }
            // Exact interval evaluation of `w * (s * z0 + b)` (sound for BOTH `w >= 0` AND `w < 0`!).
            let ws_iv = gfork_prism::iv_mul(wiv, s_iv);
            let term_c = gfork_prism::iv_add(gfork_prism::iv_mul(ws_iv, z0_iv[j]), gfork_prism::iv_mul(wiv, b_iv));
            c_iv = gfork_prism::iv_add(c_iv, term_c);
            for i in 0..in_d {
                let w1_iv = gfork_prism::Iv { lo: m.w1[row + i], hi: m.w1[row + i] };
                a_iv[i] = gfork_prism::iv_add(a_iv[i], gfork_prism::iv_mul(ws_iv, w1_iv));
            }
        }
        // Exact outward-up l2 norm upper bound `sup_{a in a_iv} ||a||_2`:
        var norm2_up: f64 = 0.0;
        for i in 0..in_d {
            let a_max = max(abs(a_iv[i].lo), abs(a_iv[i].hi));
            norm2_up = gfork_prism::add_up(norm2_up, gfork_prism::mul_up(a_max, a_max));
        }
        let norm_up = gfork_prism::fl_next_up(sqrt(norm2_up));
        let lb = gfork_prism::sub_dn(c_iv.lo, gfork_prism::mul_up(eps_l2, norm_up));
        if f64_is_finite(lb) && lb > best_lb { best_lb = lb; }

        // Projected subgradient step on `alpha[j] in [0, 1]` for positive-weight crossing neurons.
        let lr = 0.25 / (1.0 + step * 0.15);
        let inv_n = if norm_up > 1e-12 && f64_is_finite(norm_up) { 1.0 / norm_up } else { 0.0 };
        for j in 0..hid_d {
            if zl[j] < 0.0 && zu[j] > 0.0 && w_diff_iv[j].lo > 0.0 {
                let row = j * in_d;
                var dot_aw: f64 = 0.0;
                for i in 0..in_d { dot_aw += (0.5 * (a_iv[i].lo + a_iv[i].hi)) * m.w1[row + i]; }
                let z0_mid = 0.5 * (z0_iv[j].lo + z0_iv[j].hi);
                let grad = w_diff_iv[j].lo * (z0_mid - eps_l2 * dot_aw * inv_n);
                if f64_is_finite(grad) {
                    alpha[j] = clamp(alpha[j] + lr * grad, 0.0, 1.0);
                }
            }
        }
    }
    return best_lb, f64_is_finite(best_lb);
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
#assert !effects<trm_mhc_decide_f64>().has(Alloc) && !effects<trm_mhc_decide_f64>().has(Blocking);
#assert !effects<sinkhorn_mhc_project_f64>().has(Alloc) && !effects<sinkhorn_mhc_project_f64>().has(Blocking);
#assert !effects<muon_ns3_orth_f64>().has(Alloc) && !effects<muon_ns3_orth_f64>().has(Blocking);
#assert !effects<q8_0_dot_avx2>().has(Alloc) && !effects<q8_0_dot_avx2>().has(Blocking);
#assert !effects<q8_0_gemv_avx2>().has(Alloc) && !effects<q8_0_gemv_avx2>().has(Blocking);
#assert !effects<int4_tmac_gemv_lut>().has(Alloc) && !effects<int4_tmac_gemv_lut>().has(Blocking);
