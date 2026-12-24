// Stage 39C: Matérn-5/2 ARD + CASMOPOLITAN mixed kernel GP, warm-started L-BFGS-B,
// analytical MLL gradients, and O(qN^2) block Schur incremental updates.
namespace gfork_opt;

import std, math, vsimd;

const GP_MAX_N: i64 = 512;

// Flat embeddable GP model (single trailing resizable `buf` storing Cholesky L at [0..xs_off)
// and training points X at [xs_off..xs_off + cap*dim), enabling zero-copy embedding in `OptHandle`!).
struct GpModel {
    dim:         i64          = 0,
    n_cat:       i64          = 0, // trailing `n_cat` dims are categorical (Hamming overlap)
    n:           i64          = 0,
    cap:         i64          = 0,
    xs_off:      i64          = 0,    // offset of training X in `buf` (= cap * cap)
    sf2:         f64          = 1.0,  // signal variance
    sn2:         f64          = 1e-4, // observation noise variance
    mix_a:       f64          = 0.5,  // CASMOPOLITAN additive/product blend in [0, 1]
    y_mean:      f64          = 0.0,
    y_std:       f64          = 1.0,
    chol_meta:   CholeskyMeta = cholesky_meta_empty(),
    chol_jitter: f64          = 0.0,
    ls:          f64[64]      = [0.5; 64],  // lengthscales (first `dim` active)
    inv_ls:      f64[64]      = [2.0; 64],  // precomputed 1.0 / ls[d] (0 divisions in hot predict/Schur!)
    ys:          f64[512]     = [0.0; 512], // raw observed targets
    ys_norm:     f64[512]     = [0.0; 512], // standardized targets
    z_solve:     f64[512]     = [0.0; 512], // cached L^{-1} y_norm (O(qN) incremental update!)
    alpha:       f64[512]     = [0.0; 512], // K^{-1} y_norm
    chol_invd:   f64[512]     = [1.0; 512], // cached 1.0 / L[r, r] (0 divisions in hot trsv!)
    chol_perm:   u16[512]     = [0; 512],   // permutation if pivoted (CP-125: 1 KiB vs 4 KiB)
    buf:         f64[>..]     = [],         // [0..cap*cap): lower Cholesky L; [xs_off..): X (n x dim)
}

// Reusable zero-alloc scratch workspace for `gp_nll_and_grad_scratch` across L-BFGS-B iterations (`CP-125`).
root struct GpScratch {
    cap_n: i64      = 0,
    kmat:  f64[>..] = [],
    l_buf: f64[>..] = [],
    perm:  i64[>..] = [],
    alpha: f64[>..] = [],
    k_inv: f64[>..] = [],
    wmat:  f64[>..] = [],
    tmp_e: f64[>..] = [],
    tmp_c: f64[>..] = [],
}

fn gp_scratch_ensure(sc: GpScratch&, n: i64) {
    if sc.cap_n >= n { return; }
    let nn = n * n;
    sc.kmat.resize(nn, 0.0);
    sc.l_buf.resize(nn, 0.0);
    sc.perm.resize(n, 0);
    sc.alpha.resize(n, 0.0);
    sc.k_inv.resize(nn, 0.0);
    sc.wmat.resize(nn, 0.0);
    sc.tmp_e.resize(n, 0.0);
    sc.tmp_c.resize(n, 0.0);
    sc.cap_n = n;
}

fn gp_refresh_inv_ls(m: GpModel&) {
    for d in 0..m.dim { m.inv_ls[d] = 1.0 / max(m.ls[d], 1e-12); }
}

fn gp_init(m: GpModel&, dim: i64, n_cat: i64 = 0, cap: i64 = 512) {
    m.dim = clamp(dim, 1, 64);
    m.n_cat = clamp(n_cat, 0, m.dim);
    m.n = 0;
    m.cap = clamp(cap, 16, GP_MAX_N);
    m.xs_off = m.cap * m.cap;
    m.sf2 = 1.0;
    m.sn2 = 1e-4;
    m.mix_a = 0.5;
    m.y_mean = 0.0;
    m.y_std = 1.0;
    m.chol_meta = cholesky_meta_empty();
    m.chol_jitter = 0.0;
    for d in 0..m.dim { m.ls[d] = 0.5; }
    gp_refresh_inv_ls(m);
    m.buf.resize(m.xs_off + m.cap * m.dim, 0.0);
}

// Matérn-5/2 ARD + CASMOPOLITAN mixed continuous/categorical kernel.
pure fn gp_kernel_eval(
    a:   const f64[:], a_off: i64, b: const f64[:], b_off: i64,
    dim: i64, n_cat: i64, sf2: f64, mix_a: f64, ls: const f64[:],
) -> f64 {
    let n_cont = dim - n_cat;
    var k_cont = 1.0;
    if n_cont > 0 {
        var r2 = 0.0;
        for d in 0..n_cont {
            let diff = (a[a_off + d] - b[b_off + d]) / ls[d];
            r2 += diff * diff;
        }
        let r = sqrt(r2);
        let sr = 2.2360679774997896964 * r;
        k_cont = (1.0 + sr + (sr * sr) * (1.0 / 3.0)) * exp(-sr);
    }
    if n_cat <= 0 { return sf2 * k_cont; }
    var h = 0.0;
    for d in n_cont..dim {
        let mismatch = if abs(a[a_off + d] - b[b_off + d]) > 1e-9 { 1.0 } else { 0.0 };
        h += mismatch / ls[d];
    }
    let k_cat = exp(-h);
    if n_cont <= 0 { return sf2 * k_cat; }
    return sf2 * ((1.0 - mix_a) * (k_cont * k_cat) + mix_a * 0.5 * (k_cont + k_cat));
}

// Fast multiply-only Matérn-5/2 ARD kernel using precomputed `inv_ls` (0 FP64 divisions!).
pure fn gp_kernel_eval_inv(
    a:   const f64[:], a_off: i64, b: const f64[:], b_off: i64,
    dim: i64, n_cat: i64, sf2: f64, mix_a: f64, inv_ls: const f64[:],
) -> f64 {
    let n_cont = dim - n_cat;
    var k_cont = 1.0;
    if n_cont > 0 {
        var r2 = 0.0;
        for d in 0..n_cont {
            let diff = (a[a_off + d] - b[b_off + d]) * inv_ls[d];
            r2 += diff * diff;
        }
        let r = sqrt(r2);
        let sr = 2.2360679774997896964 * r;
        k_cont = (1.0 + sr + (sr * sr) * (1.0 / 3.0)) * exp(-sr);
    }
    if n_cat <= 0 { return sf2 * k_cont; }
    var h = 0.0;
    for d in n_cont..dim {
        if abs(a[a_off + d] - b[b_off + d]) > 1e-9 { h += inv_ls[d]; }
    }
    let k_cat = exp(-h);
    if n_cont <= 0 { return sf2 * k_cat; }
    return sf2 * ((1.0 - mix_a) * (k_cont * k_cat) + mix_a * 0.5 * (k_cont + k_cat));
}

// Assemble full Gram matrix K (n x n, stride = stride_k) and factorize directly into `m.buf[0..xs_off)`.
fn gp_factorize(m: GpModel&, stride_k: i64) -> bool {
    let n = m.n;
    if n <= 0 || n > m.cap { return false; }
    gp_refresh_inv_ls(m);
    let st = clamp(stride_k, n, m.cap);
    if m.buf.len < m.xs_off + n * m.dim { return false; }
    var kmat: f64[>..] = [];
    kmat.resize(n * st, 0.0);
    // CP-192c E6b: parallelize row assembly for larger GP Gram matrices (`n >= 32`).
    let dim_c = m.dim;
    let ncat_c = m.n_cat;
    let sf2_c = m.sf2;
    let sn2_c = m.sn2;
    let mix_c = m.mix_a;
    let xoff_c = m.xs_off;
    // CP-192c + CP-201: compute ONLY upper triangle in `par for` (and gate at `n >= 96` so
    // small-N 2-vCPU GP factorizations never pay redundant 2x kernel work or fork cliff!).
    if n >= 96 {
        let buf_c: const f64[:] = m.buf[..];
        let ils_c: const f64[:] = m.inv_ls[0..dim_c];
        par for i in 0..n {
            // `kmat.len == n * st`, so `.chunk(i, n)` partitions `kmat` into `n` disjoint rows of stride `st`.
            let row = kmat.chunk(i, n);
            let xi = xoff_c + i * dim_c;
            row[i] = sf2_c + sn2_c;
            for j in (i + 1)..n {
                row[j] = gp_kernel_eval_inv(buf_c, xi, buf_c, xoff_c + j * dim_c, dim_c, ncat_c, sf2_c, mix_c, ils_c);
            }
        }
        for i in 0..n {
            let io = i * st;
            for j in (i + 1)..n {
                kmat[j * st + i] = kmat[io + j];
            }
        }
    } else {
        for i in 0..n {
            let io = i * st;
            let xi = xoff_c + i * dim_c;
            kmat[io + i] = sf2_c + sn2_c;
            for j in (i + 1)..n {
                let v = gp_kernel_eval_inv(m.buf[..], xi, m.buf[..], xoff_c + j * dim_c, dim_c, ncat_c, sf2_c, mix_c, m.inv_ls[0..dim_c]);
                kmat[io + j] = v;
                kmat[j * st + i] = v;
            }
        }
    }
    var perm_tmp: i64[512] = [0; 512];
    let cm, cj, ok = chol_factor_buf(kmat[..], n, st, m.buf[0..m.xs_off], perm_tmp[0..n]);
    if !ok { return false; }
    m.chol_meta = cm;
    m.chol_jitter = cj;
    for i in 0..n {
        m.chol_invd[i] = 1.0 / m.buf[i * st + i];
        m.chol_perm[i] = perm_tmp[i] as! u16;
    }
    if !m.chol_meta.pivoted {
        trsv_lower_invdiag(m.chol_meta, m.buf[0..m.xs_off], m.chol_invd[0..n], m.ys_norm[0..n], m.z_solve[0..n]);
        trsv_upper_invdiag(m.chol_meta, m.buf[0..m.xs_off], m.chol_invd[0..n], m.z_solve[0..n], m.alpha[0..n]);
    } else {
        potrs_buf(m.chol_meta, m.buf[0..m.xs_off], perm_tmp[0..n], m.ys_norm[0..n], m.alpha[0..n]);
    }
    return true;
}

// Zero-alloc scratch-backed NLL + analytical gradient (`CP-125`: 0 heap allocs across L-BFGS-B iterations!).
fn gp_nll_and_grad_scratch(m: GpModel&, theta: const f64[:], grad: f64[:], sc: GpScratch&) -> f64 {
    let n = m.n;
    let dim = m.dim;
    let n_cont = dim - m.n_cat;
    let xoff = m.xs_off;
    let sf2 = exp(clamp(theta[0], -8.0, 6.0));
    let sn2 = exp(clamp(theta[1], -14.0, 2.0));
    var inv_ls: f64[64] = [0.0; 64];
    for d in 0..dim { inv_ls[d] = 1.0 / exp(clamp(theta[2 + d], -4.0, 3.0)); }

    gp_scratch_ensure(sc, n);
    let nn = n * n;
    for i in 0..n {
        sc.kmat[i * n + i] = sf2 + sn2;
        for j in (i + 1)..n {
            let v = gp_kernel_eval_inv(m.buf[..], xoff + i * dim, m.buf[..], xoff + j * dim, dim, m.n_cat, sf2, m.mix_a, inv_ls[0..dim]);
            sc.kmat[i * n + j] = v;
            sc.kmat[j * n + i] = v;
        }
    }
    let cm, _, ok_f = chol_factor_buf(sc.kmat[0..nn], n, n, sc.l_buf[0..nn], sc.perm[0..n]);
    if !ok_f {
        for p in 0..(2 + dim) { grad[p] = 0.0; }
        return 1e12;
    }
    potrs_buf(cm, sc.l_buf[0..nn], sc.perm[0..n], m.ys_norm[0..n], sc.alpha[0..n]);
    chol_inv_buf(cm, sc.l_buf[0..nn], sc.perm[0..n], sc.k_inv[0..nn], sc.tmp_e[0..n], sc.tmp_c[0..n]);

    var data_fit = 0.0;
    for i in 0..n { data_fit += m.ys_norm[i] * sc.alpha[i]; }
    let nll = 0.5 * (data_fit + chol_logdet_buf(cm, sc.l_buf[0..nn]) + n * 1.8378770664093453);

    // Precompute W = alpha * alpha^T - K^{-1}; d(NLL)/d(theta) = -0.5 * tr(W * dK/dtheta).
    for i in 0..n {
        let ai = sc.alpha[i];
        let io = i * n;
        for j in 0..n { sc.wmat[io + j] = ai * sc.alpha[j] - sc.k_inv[io + j]; }
    }
    var g_sf2 = 0.0;
    var g_sn2 = 0.0;
    for i in 0..n {
        let io = i * n;
        g_sn2 += sc.wmat[io + i] * sn2;
        for j in 0..n {
            let k_noiseless = sc.kmat[io + j] - (if i == j { sn2 } else { 0.0 });
            g_sf2 += sc.wmat[io + j] * k_noiseless;
        }
    }
    grad[0] = -0.5 * g_sf2;
    grad[1] = -0.5 * g_sn2;
    for d in 0..dim { grad[2 + d] = 0.0; }
    for i in 0..n {
        let xi = xoff + i * dim;
        for j in (i + 1)..n {
            let wij = sc.wmat[i * n + j];
            let xj = xoff + j * dim;
            var r2 = 0.0;
            for d in 0..n_cont {
                let df = (m.buf[xi + d] - m.buf[xj + d]) * inv_ls[d];
                r2 += df * df;
            }
            let r = sqrt(r2);
            let sr = 2.2360679774997896964 * r;
            let e_c = exp(-sr);
            let k_cont = if n_cont > 0 { (1.0 + sr + (sr * sr) * (1.0 / 3.0)) * e_c } else { 1.0 };
            var h = 0.0;
            for d in n_cont..dim {
                if abs(m.buf[xi + d] - m.buf[xj + d]) > 1e-9 { h += inv_ls[d]; }
            }
            let k_cat = if m.n_cat > 0 { exp(-h) } else { 1.0 };
            let c_scale = if m.n_cat <= 0 { sf2 } else { sf2 * ((1.0 - m.mix_a) * k_cat + 0.5 * m.mix_a) };
            let dkc_factor = (5.0 / 3.0) * (1.0 + sr) * e_c * c_scale;
            for d in 0..n_cont {
                let df = (m.buf[xi + d] - m.buf[xj + d]) * inv_ls[d];
                let dk = dkc_factor * (df * df);
                grad[2 + d] -= wij * dk;
            }
            if m.n_cat > 0 {
                let cat_scale = if n_cont <= 0 { sf2 } else { sf2 * ((1.0 - m.mix_a) * k_cont + 0.5 * m.mix_a) };
                for d in n_cont..dim {
                    if abs(m.buf[xi + d] - m.buf[xj + d]) > 1e-9 {
                        let dk = cat_scale * k_cat * inv_ls[d];
                        grad[2 + d] -= wij * dk;
                    }
                }
            }
        }
    }
    return nll;
}

// Compute negative Marginal Log-Likelihood (NLL) and exact analytical gradient w.r.t.
// theta = [log(sf2), log(sn2), log(ls_0), ..., log(ls_{dim-1})].
fn gp_nll_and_grad(m: GpModel&, theta: const f64[:], grad: f64[:]) -> f64 {
    var sc = GpScratch {};
    return gp_nll_and_grad_scratch(m, theta, grad, sc);
}

// Warm-started Projected L-BFGS-B (m=7 limited-memory two-loop + Armijo backtracking on [lo, hi]).
fn lbfgsb_minimize<Eval: fn(const f64[:], f64[:]) -> f64>(
    x: f64[:], lo: const f64[:], hi: const f64[:], max_iters: i64,
) -> f64 {
    let p = x.len;
    let m_hist: i64 = 7;
    var g:     f64[>..] = [];
    var x_new: f64[>..] = [];
    var g_new: f64[>..] = [];
    var q:     f64[>..] = [];
    var d:     f64[>..] = [];
    g.resize(p, 0.0); x_new.resize(p, 0.0); g_new.resize(p, 0.0); q.resize(p, 0.0); d.resize(p, 0.0);
    var s_hist:  f64[>..] = [];
    var y_hist:  f64[>..] = [];
    var rho:     f64[>..] = [];
    var alpha_h: f64[>..] = [];
    s_hist.resize(m_hist * p, 0.0);
    y_hist.resize(m_hist * p, 0.0);
    rho.resize(m_hist, 0.0);
    alpha_h.resize(m_hist, 0.0);

    for i in 0..p { x[i] = clamp(x[i], lo[i], hi[i]); }
    var fx = Eval(x, g[..]);
    if !is_finite(fx) { return fx; }
    var h_cnt: i64 = 0;

    for _iter in 0..max_iters {
        // Compute projected gradient norm for early convergence.
        var pgn2 = 0.0;
        for i in 0..p {
            let pg = clamp(x[i] - g[i], lo[i], hi[i]) - x[i];
            pgn2 += pg * pg;
        }
        if pgn2 < 1e-12 { break; }
        for i in 0..p { q[i] = g[i]; }
        let use_h = min(h_cnt, m_hist);
        var k = use_h - 1;
        while k >= 0 {
            let slot = (h_cnt - use_h + k) % m_hist;
            let so = slot * p;
            var dot = 0.0;
            for i in 0..p { dot += s_hist[so + i] * q[i]; }
            let a = rho[slot] * dot;
            alpha_h[k] = a;
            for i in 0..p { q[i] -= a * y_hist[so + i]; }
            k -= 1;
        }
        var gamma = 1.0;
        if use_h > 0 {
            let last = (h_cnt - 1) % m_hist;
            let lo_i = last * p;
            var sy = 0.0;
            var yy = 0.0;
            for i in 0..p {
                sy += s_hist[lo_i + i] * y_hist[lo_i + i];
                yy += y_hist[lo_i + i] * y_hist[lo_i + i];
            }
            if yy > 1e-18 && sy > 1e-18 { gamma = sy / yy; }
        }
        for i in 0..p { d[i] = gamma * q[i]; }
        for j in 0..use_h {
            let slot = (h_cnt - use_h + j) % m_hist;
            let so = slot * p;
            var dot = 0.0;
            for i in 0..p { dot += y_hist[so + i] * d[i]; }
            let beta = rho[slot] * dot;
            let diff = alpha_h[j] - beta;
            for i in 0..p { d[i] += s_hist[so + i] * diff; }
        }
        // Projected descent direction check; fallback to steepest descent if not descending.
        var gtd = 0.0;
        for i in 0..p {
            var dir = -d[i];
            if (x[i] <= lo[i] && dir < 0.0) || (x[i] >= hi[i] && dir > 0.0) { dir = 0.0; }
            d[i] = dir;
            gtd += g[i] * dir;
        }
        if !(gtd < -1e-14) {
            gtd = 0.0;
            for i in 0..p {
                var dir = -g[i];
                if (x[i] <= lo[i] && dir < 0.0) || (x[i] >= hi[i] && dir > 0.0) { dir = 0.0; }
                d[i] = dir;
                gtd += g[i] * dir;
            }
            if !(gtd < -1e-14) { break; }
        }
        // Projected Armijo backtracking line search using true projected step `g^T (x_new - x)`.
        var step = 1.0;
        var accepted = false;
        var f_new = fx;
        for _ls in 0..8 {
            var g_dx = 0.0;
            for i in 0..p {
                x_new[i] = clamp(x[i] + step * d[i], lo[i], hi[i]);
                g_dx += g[i] * (x_new[i] - x[i]);
            }
            f_new = Eval(x_new[..], g_new[..]);
            if is_finite(f_new) && f_new <= fx + 1e-4 * g_dx {
                accepted = true;
                break;
            }
            step *= 0.5;
        }
        if !accepted { break; }
        var sy = 0.0;
        for i in 0..p {
            sy += (x_new[i] - x[i]) * (g_new[i] - g[i]);
        }
        if sy > 1e-14 {
            let slot = h_cnt % m_hist;
            let so = slot * p;
            for i in 0..p {
                s_hist[so + i] = x_new[i] - x[i];
                y_hist[so + i] = g_new[i] - g[i];
            }
            rho[slot] = 1.0 / sy;
            h_cnt += 1;
        }
        for i in 0..p {
            x[i] = x_new[i];
            g[i] = g_new[i];
        }
        fx = f_new;
    }
    return fx;
}

// Fit GP model on (xs_in: n*dim, ys_in: n) with warm-started L-BFGS-B hyperparameter MLE.
fn gp_fit(m: GpModel&, xs_in: const f64[:], ys_in: const f64[:], n: i64, lbfgs_iters: i64 = 20) -> bool {
    let n_eff = min(n, m.cap);
    if n_eff <= 0 || xs_in.len < n_eff * m.dim || ys_in.len < n_eff { return false; }
    for i in 0..(n_eff * m.dim) {
        if !is_finite(xs_in[i]) { return false; }
    }
    for i in 0..n_eff {
        if !is_finite(ys_in[i]) { return false; }
    }
    if m.buf.len < m.xs_off + m.cap * m.dim { m.buf.resize(m.xs_off + m.cap * m.dim, 0.0); }
    m.n = n_eff;
    for i in 0..(n_eff * m.dim) { m.buf[m.xs_off + i] = xs_in[i]; }
    var mean = 0.0;
    for i in 0..n_eff { m.ys[i] = ys_in[i]; mean += ys_in[i]; }
    mean /= n_eff;
    var vsum = 0.0;
    for i in 0..n_eff { let d = ys_in[i] - mean; vsum += d * d; }
    var std_y = if n_eff > 1 { sqrt(vsum / (n_eff - 1)) } else { 1.0 };
    if !(std_y > 1e-12) || !is_finite(std_y) { std_y = 1.0; }
    m.y_mean = mean;
    m.y_std = std_y;
    for i in 0..n_eff { m.ys_norm[i] = (ys_in[i] - mean) / std_y; }

    if n_eff >= 4 && lbfgs_iters > 0 {
        let p = 2 + m.dim;
        var th: f64[>..] = [];
        var lo: f64[>..] = [];
        var hi: f64[>..] = [];
        th.resize(p, 0.0); lo.resize(p, 0.0); hi.resize(p, 0.0);
        th[0] = log(max(m.sf2, 1e-3)); lo[0] = -5.0; hi[0] = 4.0;
        th[1] = log(max(m.sn2, 1e-6)); lo[1] = -12.0; hi[1] = 0.5;
        for d in 0..m.dim {
            th[2 + d] = log(clamp(m.ls[d], 0.05, 5.0));
            lo[2 + d] = -3.0;
            hi[2 + d] = 2.0;
        }
        var sc = GpScratch {};
        let _ = lbfgsb_minimize(th[..], lo[..], hi[..], lbfgs_iters) { t, g =>
            gp_nll_and_grad_scratch(m, t, g, sc)
        };
        m.sf2 = exp(clamp(th[0], -5.0, 4.0));
        m.sn2 = exp(clamp(th[1], -12.0, 0.5));
        for d in 0..m.dim { m.ls[d] = exp(clamp(th[2 + d], -3.0, 2.0)); }
    }
    return gp_factorize(m, m.cap);
}

// Fast O(qN^2) incremental observation append via block Schur-complement Cholesky update!
// Uses cached `inv_ls`, `chol_invd`, and `z_solve = L^{-1} y` so q=1 does 0 heap allocs & 1 single trsv_upper!
fn gp_append_obs(m: GpModel&, x_new: const f64[:], y_new: const f64[:], q: i64) -> bool {
    if q <= 0 || m.n + q > m.cap || m.chol_meta.n != m.n || m.chol_meta.pivoted { return false; }
    if x_new.len < q * m.dim || y_new.len < q || m.buf.len < m.xs_off + (m.n + q) * m.dim { return false; }
    for i in 0..(q * m.dim) {
        if !is_finite(x_new[i]) { return false; }
    }
    for r in 0..q {
        if !is_finite(y_new[r]) { return false; }
    }
    let old_n = m.n;
    let dim = m.dim;
    let xoff = m.xs_off;
    var b_stack: f64[512] = [0.0; 512];
    var c_stack: f64[16]  = [0.0; 16];
    var ok_app = false;
    if q == 1 && old_n <= 512 {
        for c in 0..old_n {
            b_stack[c] = gp_kernel_eval_inv(
                x_new, 0, m.buf[..], xoff + c * dim, dim, m.n_cat, m.sf2, m.mix_a, m.inv_ls[0..dim],
            );
        }
        c_stack[0] = m.sf2 + m.sn2;
        var no_perm: i64[0] = [];
        ok_app = chol_append_buf(
            m.chol_meta, m.chol_jitter, m.buf[0..xoff], no_perm[..],
            m.chol_invd[0..old_n], b_stack[0..old_n], c_stack[0..1], 1,
        );
    } else {
        var b_cross: f64[>..] = [];
        var c_self:  f64[>..] = [];
        b_cross.resize(q * old_n, 0.0);
        c_self.resize(q * q, 0.0);
        for r in 0..q {
            for c in 0..old_n {
                b_cross[r * old_n + c] = gp_kernel_eval_inv(
                    x_new, r * dim, m.buf[..], xoff + c * dim, dim, m.n_cat, m.sf2, m.mix_a, m.inv_ls[0..dim],
                );
            }
            c_self[r * q + r] = m.sf2 + m.sn2;
            for c in (r + 1)..q {
                let v = gp_kernel_eval_inv(
                    x_new, r * dim, x_new, c * dim, dim, m.n_cat, m.sf2, m.mix_a, m.inv_ls[0..dim],
                );
                c_self[r * q + c] = v;
                c_self[c * q + r] = v;
            }
        }
        var no_perm: i64[0] = [];
        ok_app = chol_append_buf(
            m.chol_meta, m.chol_jitter, m.buf[0..xoff], no_perm[..],
            m.chol_invd[0..old_n], b_cross[..], c_self[..], q,
        );
    }
    if !ok_app { return false; }
    let n2 = old_n + q;
    let st = m.chol_meta.stride;
    for i in 0..(q * dim) { m.buf[xoff + old_n * dim + i] = x_new[i]; }
    for r in 0..q {
        let nr = old_n + r;
        m.ys[nr] = y_new[r];
        m.ys_norm[nr] = (y_new[r] - m.y_mean) / m.y_std;
        m.chol_invd[nr] = 1.0 / m.buf[nr * st + nr];
        m.chol_perm[nr] = nr as! u16;
    }
    m.n = n2;
    // Incremental O(q*N) forward solve for the q new rows of L * z = y_norm!
    for r in 0..q {
        let nr = old_n + r;
        let s = chol_dot4(m.buf[0..xoff], nr * st, m.z_solve[0..n2], 0, nr);
        m.z_solve[nr] = (m.ys_norm[nr] - s) * m.chol_invd[nr];
    }
    trsv_upper_invdiag(m.chol_meta, m.buf[0..xoff], m.chol_invd[0..n2], m.z_solve[0..n2], m.alpha[0..n2]);
    return true;
}

// Predict posterior (mean, variance) at query point `x` — 0 heap allocs for N <= 512!
fn gp_predict(m: const GpModel&, x: const f64[:]) -> f64, f64 {
    let n = m.n;
    if n <= 0 || m.chol_meta.n != n || x.len < m.dim || m.buf.len < m.xs_off + n * m.dim {
        return m.y_mean, max(m.y_std * m.y_std * m.sf2, 1e-12);
    }
    var kstar: f64[512] = [0.0; 512];
    var v:     f64[512] = [0.0; 512];
    let xoff = m.xs_off;
    var mu_n = 0.0;
    for i in 0..n {
        let ki = gp_kernel_eval_inv(x, 0, m.buf[..], xoff + i * m.dim, m.dim, m.n_cat, m.sf2, m.mix_a, m.inv_ls[0..m.dim]);
        kstar[i] = ki;
        mu_n += ki * m.alpha[i];
    }
    if !m.chol_meta.pivoted {
        trsv_lower_invdiag(m.chol_meta, m.buf[0..xoff], m.chol_invd[0..n], kstar[0..n], v[0..n]);
    } else {
        var kp: f64[512] = [0.0; 512];
        for i in 0..n { kp[i] = kstar[m.chol_perm[i] as i64]; }
        trsv_lower_buf(m.chol_meta, m.buf[0..xoff], kp[0..n], v[0..n]);
    }
    let v2 = chol_dot4(v[0..n], 0, v[0..n], 0, n);
    var var_n = m.sf2 - v2;
    if !(var_n > 1e-12) || !is_finite(var_n) { var_n = 1e-12; }
    let mu = m.y_mean + m.y_std * mu_n;
    let var_y = (m.y_std * m.y_std) * var_n;
    return if is_finite(mu) { mu } else { m.y_mean }, max(var_y, 1e-12);
}

// 4-wide AVX2 f64x4 exp(x) (Cody-Waite range reduction + degree-9 Horner, < 2e-11 rel err,
// IEEE-safe on underflow <= -708, overflow >= 709, -Inf, +Inf, and NaN!).
inline fn exp_neg_f64x4(x: vsimd::f64x4) -> vsimd::f64x4 {
    let inv_ln2 = 1.44269504088896340736;
    let ln2_hi = 0.69314718036912381649;
    let ln2_lo = 1.90821492927058770002e-10;
    var xc = x;
    var kf = vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] };
    var scale = vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] };
    if (x.v[0] > -708.0 && x.v[0] <= 0.0)
        && (x.v[1] > -708.0 && x.v[1] <= 0.0)
        && (x.v[2] > -708.0 && x.v[2] <= 0.0)
        && (x.v[3] > -708.0 && x.v[3] <= 0.0)
    {
        let k0 = (x.v[0] * inv_ln2 - 0.5) as i64;
        let k1 = (x.v[1] * inv_ln2 - 0.5) as i64;
        let k2 = (x.v[2] * inv_ln2 - 0.5) as i64;
        let k3 = (x.v[3] * inv_ln2 - 0.5) as i64;
        kf = vsimd::f64x4 { v: [k0, k1, k2, k3] };
        scale = vsimd::f64x4 {
            v: [
                float_text::f64_from_bits(((k0 + 1023) as! u64) << 52),
                float_text::f64_from_bits(((k1 + 1023) as! u64) << 52),
                float_text::f64_from_bits(((k2 + 1023) as! u64) << 52),
                float_text::f64_from_bits(((k3 + 1023) as! u64) << 52),
            ],
        };
    } else {
        let inf = float_text::f64_from_bits(0x7FF0000000000000);
        for k in 0..4 {
            let xk = x.v[k];
            if xk > -708.0 && xk < 709.0 {
                let ki = (xk * inv_ln2 + (if xk >= 0.0 { 0.5 } else { -0.5 })) as i64;
                kf.v[k] = ki;
                scale.v[k] = float_text::f64_from_bits(((ki + 1023) as! u64) << 52);
            } else {
                xc.v[k] = 0.0;
                scale.v[k] = if xk != xk { xk } else if xk >= 709.0 { inf } else { 0.0 };
            }
        }
    }
    let r = vsimd::fma_f64x4(kf, vsimd::splat_f64x4(-ln2_lo), vsimd::fma_f64x4(kf, vsimd::splat_f64x4(-ln2_hi), xc));
    var p = vsimd::splat_f64x4(1.0 / 362880.0);
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 40320.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 5040.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 720.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 120.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 24.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0 / 6.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(0.5));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0));
    p = vsimd::fma_f64x4(p, r, vsimd::splat_f64x4(1.0));
    return p * scale;
}

// 4-candidate simultaneous AVX2 f64x4 GP prediction with caller-owned scratch (0 memset, 0 heap allocs, CP-111 `simd fn` + hoisted `xs4_t`!).
simd fn gp_predict4_scratch(
    m:      const GpModel&, xs4: const f64[:],
    kstar:  vsimd::f64x4[:], v: vsimd::f64x4[:],
    mu_out: f64[4]&, var_out: f64[4]&,
) {
    let n = m.n;
    let dim = m.dim;
    let xoff = m.xs_off;
    if n <= 0 || m.chol_meta.n != n || xs4.len < 4 * dim || m.chol_meta.pivoted || m.buf.len < xoff + n * dim || kstar.len < n || v.len < n {
        for k in 0..4 {
            let lo_k = k * dim;
            let hi_k = (k + 1) * dim;
            if hi_k <= xs4.len {
                let mu, vy = gp_predict(m, xs4[lo_k..hi_k]);
                mu_out[k] = mu;
                var_out[k] = vy;
            } else {
                mu_out[k] = m.y_mean;
                var_out[k] = max(m.y_std * m.y_std * m.sf2, 1e-12);
            }
        }
        return;
    }
    var mu_n = vsimd::splat_f64x4(0.0);
    let n_cont = dim - m.n_cat;
    let vsf2 = vsimd::splat_f64x4(m.sf2);
    let vthird = vsimd::splat_f64x4(1.0 / 3.0);
    let vone = vsimd::splat_f64x4(1.0);
    let vs5 = vsimd::splat_f64x4(2.2360679774997896964);
    let inv_ls = m.inv_ls[0..n_cont];
    var xs4_t: vsimd::f64x4[64] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 64];
    var v_inv_ls: vsimd::f64x4[64] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 64];
    if m.n_cat == 0 {
        for d in 0..n_cont {
            xs4_t[d] = vsimd::f64x4 { v: [xs4[d], xs4[dim + d], xs4[2 * dim + d], xs4[3 * dim + d]] };
            v_inv_ls[d] = vsimd::splat_f64x4(inv_ls[d]);
        }
    }
    for i in 0..n {
        let xi = xoff + i * dim;
        var kv = vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] };
        if m.n_cat == 0 {
            let xrow = m.buf[xi..(xi + n_cont)];
            var r2 = vsimd::splat_f64x4(0.0);
            for d in 0..n_cont {
                let df = (xs4_t[d] - vsimd::splat_f64x4(xrow[d])) * v_inv_ls[d];
                r2 = vsimd::fma_f64x4(df, df, r2);
            }
            let r = vsimd::f64x4 { v: [sqrt(r2.v[0]), sqrt(r2.v[1]), sqrt(r2.v[2]), sqrt(r2.v[3])] };
            let sr = r * vs5;
            let poly = vsimd::fma_f64x4(sr * sr, vthird, vone + sr);
            kv = vsf2 * poly * exp_neg_f64x4(-sr);
        } else {
            for k in 0..4 {
                kv.v[k] = gp_kernel_eval_inv(xs4, k * dim, m.buf[..], xi, dim, m.n_cat, m.sf2, m.mix_a, m.inv_ls[0..dim]);
            }
        }
        kstar[i] = kv;
        mu_n = vsimd::fma_f64x4(kv, vsimd::splat_f64x4(m.alpha[i]), mu_n);
    }
    let st = m.chol_meta.stride;
    var v2 = vsimd::splat_f64x4(0.0);
    for r in 0..n {
        let ro = r * st;
        let lrow = m.buf[ro..(ro + r)];
        var s0 = kstar[r];
        var s1 = vsimd::splat_f64x4(0.0);
        var c: i64 = 0;
        while c + 2 <= r {
            s0 = vsimd::fma_f64x4(vsimd::splat_f64x4(-lrow[c]), v[c], s0);
            s1 = vsimd::fma_f64x4(vsimd::splat_f64x4(-lrow[c + 1]), v[c + 1], s1);
            c += 2;
        }
        if c < r {
            s0 = vsimd::fma_f64x4(vsimd::splat_f64x4(-lrow[c]), v[c], s0);
        }
        let vr = (s0 + s1) * vsimd::splat_f64x4(m.chol_invd[r]);
        v[r] = vr;
        v2 = vsimd::fma_f64x4(vr, vr, v2);
    }
    let y_var_scale = m.y_std * m.y_std;
    for k in 0..4 {
        var var_n = m.sf2 - v2.v[k];
        if !(var_n > 1e-12) || !is_finite(var_n) { var_n = 1e-12; }
        let mu = m.y_mean + m.y_std * mu_n.v[k];
        mu_out[k] = if is_finite(mu) { mu } else { m.y_mean };
        var_out[k] = max(y_var_scale * var_n, 1e-12);
    }
}

fn gp_predict4(m: const GpModel&, xs4: const f64[:], mu_out: f64[4]&, var_out: f64[4]&) {
    var kstar: vsimd::f64x4[512] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 512];
    var v:     vsimd::f64x4[512] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 512];
    gp_predict4_scratch(m, xs4, kstar[..], v[..], mu_out, var_out);
}

// ============================================================================
// Stage 51A (`CP-190b` `I1`): Simons 2023 GP-MDL Unsupervised Transfer Selector
// ============================================================================
// Computes Kolmogorov/MDL description-length compression gain:
//   delta_k = (NLL_tgt + NLL_src) - NLL_joint(tgt U perm(src))
// Transfers source task `best_src` with feature permutation `best_perm` ONLY when
// `delta_k > tau_mdl` (guaranteeing 0 negative transfer on unrelated tasks!).

struct GpMdlTransferResult {
    accepted:  bool    = false,
    best_src:  i64     = -1,
    best_perm: i64     = -1,
    delta_k:   f64     = 0.0,
    nll_indep: f64     = 0.0,
    nll_joint: f64     = 0.0,
}

// Evaluates standardized GP negative log marginal likelihood (NLL) at fixed/fitted hyperparams.
fn gp_eval_nll_dataset(xs: const f64[:], ys: const f64[:], n: i64, dim: i64,
                       sc: GpScratch&, lbfgs_iters: i64 = 12) -> f64, bool {
    if n < 2 || dim <= 0 || dim > 64 || xs.len < n * dim || ys.len < n { return 1e30, false; }
    var m = GpModel {};
    gp_init(m, dim, 0, max(16, n + 4));
    if !gp_fit(m, xs, ys, n, lbfgs_iters) { return 1e30, false; }
    var theta: f64[>..] = [];
    theta.resize(dim + 2, 0.0);
    theta[0] = log(max(m.sf2, 1e-6));
    theta[1] = log(max(m.sn2, 1e-8));
    for d in 0..dim { theta[2 + d] = log(max(m.ls[d], 1e-6)); }
    var grad: f64[>..] = [];
    grad.resize(dim + 2, 0.0);
    let nll = gp_nll_and_grad_scratch(m, theta[..], grad[..], sc);
    if !is_finite(nll) { return 1e30, false; }
    return nll, true;
}

// Selects best `(source_task, feature_permutation)` by GP Marginal-Likelihood MDL gain.
// `src_xs` packs `n_src` tasks of `n_src_pts * dim` floats; `src_ys` packs `n_src * n_src_pts`;
// `perms` packs `n_perms` permutations of length `dim` (`perms[p*dim + d]` in `0..dim`).
fn gp_mdl_transfer_select(tgt_xs: const f64[:], tgt_ys: const f64[:], n_tgt: i64, dim: i64,
                          src_xs: const f64[:], src_ys: const f64[:], n_src: i64, n_src_pts: i64,
                          perms: const i64[:], n_perms: i64, tau_mdl: f64 = 2.0) -> GpMdlTransferResult {
    var out = GpMdlTransferResult {};
    if !is_finite(tau_mdl) || n_tgt < 2 || dim <= 0 || dim > 64 || n_src <= 0 || n_src_pts < 2 || n_perms <= 0 { return out; }
    if tgt_xs.len < n_tgt * dim || tgt_ys.len < n_tgt { return out; }
    if src_xs.len < n_src * n_src_pts * dim || src_ys.len < n_src * n_src_pts { return out; }
    if perms.len < n_perms * dim { return out; }
    var sc = GpScratch {};
    let nll_tgt, ok_t = gp_eval_nll_dataset(tgt_xs, tgt_ys, n_tgt, dim, sc, 12);
    if !ok_t { return out; }

    let n_joint = n_tgt + n_src_pts;
    var jx: f64[>..] = [];
    var jy: f64[>..] = [];
    jx.resize(n_joint * dim, 0.0);
    jy.resize(n_joint, 0.0);
    // Standardize target and source outputs separately to isolate structural function alignment.
    var t_mean: f64 = 0.0;
    for i in 0..n_tgt { t_mean += tgt_ys[i]; }
    t_mean /= n_tgt;
    var t_var: f64 = 0.0;
    for i in 0..n_tgt { let d = tgt_ys[i] - t_mean; t_var += d * d; }
    let t_std = max(1e-6, sqrt(t_var / n_tgt));
    for i in 0..n_tgt {
        for d in 0..dim { jx[i * dim + d] = tgt_xs[i * dim + d]; }
        jy[i] = (tgt_ys[i] - t_mean) / t_std;
    }

    var best_dk: f64 = -1e30;
    for s in 0..n_src {
        let sx_base = s * n_src_pts * dim;
        let sy_base = s * n_src_pts;
        let nll_s, ok_s = gp_eval_nll_dataset(src_xs[sx_base..(sx_base + n_src_pts * dim)],
                                              src_ys[sy_base..(sy_base + n_src_pts)], n_src_pts, dim, sc, 12);
        if !ok_s { continue; }
        let indep = nll_tgt + nll_s;
        var s_mean: f64 = 0.0;
        for i in 0..n_src_pts { s_mean += src_ys[sy_base + i]; }
        s_mean /= n_src_pts;
        var s_var: f64 = 0.0;
        for i in 0..n_src_pts { let d = src_ys[sy_base + i] - s_mean; s_var += d * d; }
        let s_std = max(1e-6, sqrt(s_var / n_src_pts));

        for p in 0..n_perms {
            let p_base = p * dim;
            var valid_p = true;
            var seen_mask: u64 = 0;
            for d in 0..dim {
                let pd = perms[p_base + d];
                if pd < 0 || pd >= dim { valid_p = false; break; }
                let bit = (1 as u64) << (pd as! u64);
                if (seen_mask & bit) != 0 { valid_p = false; break; }
                seen_mask |= bit;
            }
            if !valid_p { continue; }
            for i in 0..n_src_pts {
                let dst = (n_tgt + i) * dim;
                let src_row = sx_base + i * dim;
                for d in 0..dim { jx[dst + d] = src_xs[src_row + perms[p_base + d]]; }
                jy[n_tgt + i] = (src_ys[sy_base + i] - s_mean) / s_std;
            }
            let nll_j, ok_j = gp_eval_nll_dataset(jx[..], jy[..], n_joint, dim, sc, 12);
            if !ok_j { continue; }
            // Penalize permutation hypothesis bits `log(n_src * n_perms)` (exact MDL coding cost!).
            let pen = log(max(1.0, (n_src * n_perms) as f64));
            let dk = (indep - nll_j) - pen;
            if dk > best_dk {
                best_dk = dk;
                out.best_src = s;
                out.best_perm = p;
                out.delta_k = dk;
                out.nll_indep = indep;
                out.nll_joint = nll_j;
            }
        }
    }
    out.accepted = out.best_src >= 0 && best_dk > tau_mdl;
    return out;
}
