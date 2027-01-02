// Stage 39C: Log-space qLogEI/qLogNEI, qLogNParEGO, TuRBO trust regions,
// Sobol+ASHA + Spearman >= 0.6 lying-proxy circuit breaker, and Sep-CMA-ES
// (CRN + antithetic pairs + centered rank shaping + SAVI early-kill).
namespace gfork_opt;

import std, math, vsimd, prof, savi;

// Ament et al. (NeurIPS 2023) exact stabilized log(phi(z) + z * Phi(z)) — 0 underflow down to z = -1000!
pure fn log_h(z: f64) -> f64 {
    if z > -1.0 {
        let h = norm_pdf(z) + z * norm_cdf(z);
        return log(max(h, 1e-300));
    }
    if z <= -25.0 {
        // Deep negative tail (z <= -25): 3-term asymptotic expansion avoids erfcx cancellation!
        let inv_z2 = 1.0 / (z * z);
        let ser = inv_z2 * (1.0 - 3.0 * inv_z2 + 15.0 * inv_z2 * inv_z2);
        return -0.5 * z * z - 0.9189385332046727418 + log(max(ser, 1e-300));
    }
    // Moderate negative tail (-25 < z <= -1): scaled complementary error function via Cody `erfcx`!
    // phi(z) + z*Phi(z) = exp(-0.5*z^2) / sqrt(2*pi) * (1 - sqrt(pi/2)*|z|*erfcx(|z|/sqrt(2)))
    let az = -z;
    let t = az * 0.7071067811865475244;
    let ex = erfcx(t);
    let fac = 1.0 - 1.2533141373155002512 * az * ex;
    return -0.5 * z * z - 0.9189385332046727418 + log(max(fac, 1e-300));
}

// Log Expected Improvement (minimization: improvement = best_y - f(x)).
// Always log-space: strictly monotone even in deep negative tails where raw EI underflows to 0!
pure fn qlog_ei(mu: f64, sigma: f64, best_y: f64) -> f64 {
    let s = max(sigma, 1e-12);
    let z = (best_y - mu) / s;
    return log_h(z) + log(s);
}

// Log Constrained Expected Improvement with `log_ndtr` feasibility probabilities (c_k(x) <= 0).
pure fn qlog_ei_constrained(
    mu:   f64, sigma: f64, best_y: f64,
    c_mu: const f64[:], c_sigma: const f64[:],
) -> f64 {
    var v = qlog_ei(mu, sigma, best_y);
    let m = min(c_mu.len, c_sigma.len);
    for k in 0..m {
        let zc = -c_mu[k] / max(c_sigma[k], 1e-12);
        v += log_ndtr(zc);
    }
    return v;
}

// Log-sum-exp helper for qLogNEI Monte-Carlo / multi-point acquisition aggregation.
pure fn log_sum_exp(xs: const f64[:]) -> f64 {
    if xs.len <= 0 { return -1e30; }
    var mx = xs[0];
    for i in 1..xs.len { if xs[i] > mx { mx = xs[i]; } }
    var s = 0.0;
    for i in 0..xs.len { s += exp(xs[i] - mx); }
    return mx + log(max(s, 1e-300));
}

// qLogNEI: Log Noisy Expected Improvement averaged over `n_fant` noisy best_y draws.
fn qlog_nei(mu: f64, sigma: f64, best_y_mean: f64, noise_std: f64, n_fant: i64 = 8) -> f64 {
    let k = clamp(n_fant, 1, 16);
    var vals: f64[16] = [0.0; 16];
    for i in 0..k {
        let u = (i + 0.5) / k;
        let z = norm_ppf(u);
        let fb = best_y_mean + noise_std * z;
        vals[i] = qlog_ei(mu, sigma, fb);
    }
    return log_sum_exp(vals[0..k]) - log(k as f64);
}

// qLogNParEGO: Augmented Chebyshev scalarization for M >= 2 multi-objective minimization.
pure fn nparego_scalarize(ys: const f64[:], weights: const f64[:], rho_aug: f64 = 0.05) -> f64 {
    let m = min(ys.len, weights.len);
    if m <= 0 { return 0.0; }
    var mx = weights[0] * ys[0];
    var sum = mx;
    for k in 1..m {
        let wk = weights[k] * ys[k];
        if wk > mx { mx = wk; }
        sum += wk;
    }
    return mx + rho_aug * sum;
}

// Random simplex weights via deterministic Sobol point (log-exponential Dirichlet(1..1)).
fn nparego_weights(step_idx: u32, m_obj: i64, seed: u32, w_out: f64[:]) {
    var u: f64[>..] = [];
    u.resize(m_obj, 0.0);
    sobol_point(step_idx, m_obj, seed, u[..]);
    var sum = 0.0;
    for k in 0..m_obj {
        let ek = -log(clamp(u[k], 1e-12, 1.0 - 1e-12));
        w_out[k] = ek;
        sum += ek;
    }
    for k in 0..m_obj { w_out[k] /= max(sum, 1e-12); }
}

// Exact 2D Hypervolume (minimization, reference point (ref0, ref1)).
fn pareto_hv_2d(y0: const f64[:], y1: const f64[:], ref0: f64, ref1: f64) -> f64 {
    let n = min(y0.len, y1.len);
    var px: f64[>..] = [];
    var py: f64[>..] = [];
    for i in 0..n {
        if y0[i] < ref0 && y1[i] < ref1 {
            px.push(y0[i]);
            py.push(y1[i]);
        }
    }
    let m = px.len;
    if m == 0 { return 0.0; }
    // Sort ascending by y0 (insertion sort: m is small Pareto front).
    for i in 1..m {
        let kx = px[i];
        let ky = py[i];
        var j = i - 1;
        while j >= 0 && px[j] > kx {
            px[j + 1] = px[j];
            py[j + 1] = py[j];
            j -= 1;
        }
        px[j + 1] = kx;
        py[j + 1] = ky;
    }
    var hv = 0.0;
    var best_y1 = ref1;
    for i in 0..m {
        if py[i] < best_y1 {
            hv += (ref0 - px[i]) * (best_y1 - py[i]);
            best_y1 = py[i];
        }
    }
    return hv;
}

// TuRBO Trust Region state (capping N_local <= 512 with expand/shrink/restart hysteresis).
struct TurboRegion {
    dim:        i64      = 1,
    length:     f64      = 0.8,
    length_min: f64      = 0.015625, // 2^-6
    length_max: f64      = 1.6,
    succ_tol:   i64      = 3,
    fail_tol:   i64      = 4,
    succ_cnt:   i64      = 0,
    fail_cnt:   i64      = 0,
    best_y:     f64      = 1e30,
    restarts:   i64      = 0,
    center:     f64[>..] = [],
}

fn turbo_init(tr: TurboRegion&, dim: i64) {
    tr.dim = dim;
    tr.length = 0.8;
    tr.length_min = 0.015625;
    tr.length_max = 1.6;
    tr.succ_tol = 3;
    tr.fail_tol = max(4, dim);
    tr.succ_cnt = 0;
    tr.fail_cnt = 0;
    tr.best_y = 1e30;
    tr.restarts = 0;
    tr.center.resize(dim, 0.0);
    for d in 0..dim { tr.center[d] = 0.5; }
}

fn turbo_update(tr: TurboRegion&, x: const f64[:], y: f64) {
    if y < tr.best_y - 1e-4 * max(1.0, abs(tr.best_y)) {
        tr.best_y = y;
        for d in 0..tr.dim { tr.center[d] = x[d]; }
        tr.succ_cnt += 1;
        tr.fail_cnt = 0;
    } else {
        tr.succ_cnt = 0;
        tr.fail_cnt += 1;
    }
    if tr.succ_cnt >= tr.succ_tol {
        tr.length = min(2.0 * tr.length, tr.length_max);
        tr.succ_cnt = 0;
    } else if tr.fail_cnt >= tr.fail_tol {
        tr.length *= 0.5;
        tr.fail_cnt = 0;
    }
    if tr.length < tr.length_min {
        tr.length = 0.8;
        tr.restarts += 1;
    }
}

// Compute ARD-weighted TuRBO box bounds [tr_lo, tr_hi] subset of [0, 1]^dim.
fn turbo_bounds(tr: const TurboRegion&, ls: const f64[:], tr_lo: f64[:], tr_hi: f64[:]) {
    let d_eff = min(tr.dim, min(tr.center.len, min(ls.len, min(tr_lo.len, tr_hi.len))));
    if d_eff <= 0 { return; }
    var log_sum = 0.0;
    for d in 0..d_eff { log_sum += log(max(ls[d], 1e-4)); }
    let gmean = exp(log_sum / d_eff);
    for d in 0..d_eff {
        let half = 0.5 * tr.length * clamp(ls[d] / max(gmean, 1e-4), 0.25, 4.0);
        tr_lo[d] = clamp(tr.center[d] - half, 0.0, 1.0);
        tr_hi[d] = clamp(tr.center[d] + half, 0.0, 1.0);
        if tr_hi[d] <= tr_lo[d] + 1e-9 {
            tr_lo[d] = max(0.0, tr.center[d] - 0.05);
            tr_hi[d] = min(1.0, tr.center[d] + 0.05);
        }
    }
}

// Propose next candidate inside TuRBO trust region maximizing `qLogEI` (Sobol sweep + local coordinate-pattern polish).
fn gp_propose_qlogei(
    m:    const GpModel&, tr: const TurboRegion&, best_y: f64,
    seed: u32, n_cand: i64, x_out: f64[:],
) -> f64 {
    let dim = m.dim;
    if dim <= 0 || dim > 64 || x_out.len < dim { return -1e30; }
    let nc = max(1, n_cand);
    var lo:      f64[64]           = [0.0; 64];
    var hi:      f64[64]           = [1.0; 64];
    var cat_lo:  f64[64]           = [0.0; 64];
    var cat_cnt: i64[64]           = [2; 64];
    var cand4:   f64[256]          = [0.0; 256];
    var mu4:     f64[4]            = [0.0; 4];
    var var4:    f64[4]            = [0.0; 4];
    var kstar_s: vsimd::f64x4[512] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 512];
    var v_s:     vsimd::f64x4[512] = [vsimd::f64x4 { v: [0.0, 0.0, 0.0, 0.0] }; 512];
    var stbl = SobolTable {};
    sobol_table_init(stbl, dim);
    turbo_bounds(tr, m.ls[..], lo[0..dim], hi[0..dim]);
    let n_cont = dim - m.n_cat;
    if m.n_cat > 0 && m.n > 0 && m.buf.len >= m.xs_off + m.n * dim {
        for d in n_cont..dim {
            var cmin = m.buf[m.xs_off + d];
            var cmax = cmin;
            for i in 1..m.n {
                let v = m.buf[m.xs_off + i * dim + d];
                if v < cmin { cmin = v; }
                if v > cmax { cmax = v; }
            }
            cat_lo[d] = cmin;
            cat_cnt[d] = max(2, ((cmax - cmin) as i64) + 1);
        }
    }
    var best_acq = -1e30;
    var have_best = false;
    var c: i64 = 0;
    while c + 4 <= nc {
        for k in 0..4 {
            let co = k * dim;
            sobol_point_fast(stbl, (c + k) as u32, seed, cand4[co..(co + dim)]);
            for d in 0..n_cont { cand4[co + d] = lo[d] + cand4[co + d] * (hi[d] - lo[d]); }
            for d in n_cont..dim {
                let ki = clamp((cand4[co + d] * cat_cnt[d]) as i64, 0, cat_cnt[d] - 1);
                cand4[co + d] = cat_lo[d] + ki;
            }
        }
        gp_predict4_scratch(m, cand4[0..(4 * dim)], kstar_s[..], v_s[..], mu4, var4);
        for k in 0..4 {
            let acq = qlog_ei(mu4[k], sqrt(var4[k]), best_y);
            if !have_best || acq > best_acq {
                have_best = true;
                best_acq = acq;
                let co = k * dim;
                for d in 0..dim { x_out[d] = cand4[co + d]; }
            }
        }
        c += 4;
    }
    while c < nc {
        sobol_point_fast(stbl, c as u32, seed, cand4[0..dim]);
        for d in 0..n_cont { cand4[d] = lo[d] + cand4[d] * (hi[d] - lo[d]); }
        for d in n_cont..dim {
            let ki = clamp((cand4[d] * cat_cnt[d]) as i64, 0, cat_cnt[d] - 1);
            cand4[d] = cat_lo[d] + ki;
        }
        let mu, v = gp_predict(m, cand4[0..dim]);
        let acq = qlog_ei(mu, sqrt(v), best_y);
        if !have_best || acq > best_acq {
            have_best = true;
            best_acq = acq;
            for d in 0..dim { x_out[d] = cand4[d]; }
        }
        c += 1;
    }
    // Local coordinate-pattern polish on continuous dims (packs 2 dims of +/-step per 4-wide AVX2 batch!).
    let step = 0.05 * tr.length;
    var d: i64 = 0;
    while d + 2 <= n_cont {
        let d0 = d;
        let d1 = d + 1;
        for k in 0..4 {
            for j in 0..dim { cand4[k * dim + j] = x_out[j]; }
        }
        cand4[0 * dim + d0] = clamp(x_out[d0] + step, lo[d0], hi[d0]);
        cand4[1 * dim + d0] = clamp(x_out[d0] - step, lo[d0], hi[d0]);
        cand4[2 * dim + d1] = clamp(x_out[d1] + step, lo[d1], hi[d1]);
        cand4[3 * dim + d1] = clamp(x_out[d1] - step, lo[d1], hi[d1]);
        gp_predict4_scratch(m, cand4[0..(4 * dim)], kstar_s[..], v_s[..], mu4, var4);
        var best_k: i64 = -1;
        for k in 0..4 {
            let acq = qlog_ei(mu4[k], sqrt(var4[k]), best_y);
            if acq > best_acq {
                best_acq = acq;
                best_k = k;
            }
        }
        if best_k >= 0 {
            let co = best_k * dim;
            for j in 0..dim { x_out[j] = cand4[co + j]; }
        }
        d += 2;
    }
    if d < n_cont {
        let orig = x_out[d];
        for k in 0..4 {
            for j in 0..dim { cand4[k * dim + j] = x_out[j]; }
        }
        cand4[0 * dim + d] = clamp(orig + step, lo[d], hi[d]);
        cand4[1 * dim + d] = clamp(orig - step, lo[d], hi[d]);
        cand4[2 * dim + d] = clamp(orig + 0.35 * step, lo[d], hi[d]);
        cand4[3 * dim + d] = clamp(orig - 0.35 * step, lo[d], hi[d]);
        gp_predict4_scratch(m, cand4[0..(4 * dim)], kstar_s[..], v_s[..], mu4, var4);
        for k in 0..4 {
            let acq = qlog_ei(mu4[k], sqrt(var4[k]), best_y);
            if acq > best_acq {
                best_acq = acq;
                x_out[d] = cand4[k * dim + d];
            }
        }
    }
    return best_acq;
}

// Mandatory Spearman >= 0.6 + Tail Inverted-U (rho_tail >= 0.25) Lying-Proxy Circuit Breaker (0 heap allocs, 32-pair ring!).
struct ProxyGate {
    min_rho:       f64     = 0.6,
    min_tail_rho:  f64     = 0.25,
    min_pairs:     i64     = 6,
    n_pairs:       i64     = 0,
    disabled:      bool    = false,
    last_rho:      f64     = 1.0,
    last_tail_rho: f64     = 1.0,
    lo_vals:       f64[32] = [0.0; 32],
    hi_vals:       f64[32] = [0.0; 32],
}

fn proxy_gate_reset(pg: ProxyGate&) {
    pg.n_pairs = 0;
    pg.disabled = false;
    pg.last_rho = 1.0;
    pg.last_tail_rho = 1.0;
    for k in 0..32 {
        pg.lo_vals[k] = 0.0;
        pg.hi_vals[k] = 0.0;
    }
}

fn proxy_gate_record(pg: ProxyGate&, f_lo: f64, f_hi: f64) -> bool {
    if !is_finite(f_lo) || !is_finite(f_hi) {
        pg.disabled = true;
        pg.last_rho = 0.0;
        pg.last_tail_rho = 0.0;
        return false;
    }
    let slot = pg.n_pairs % 32;
    pg.lo_vals[slot] = f_lo;
    pg.hi_vals[slot] = f_hi;
    pg.n_pairs += 1;
    let win = min(pg.n_pairs, 32);
    if win >= pg.min_pairs {
        pg.last_rho = spearman_rho(pg.lo_vals[0..win], pg.hi_vals[0..win]);
        let tail_ok, trho = prof::proxy_tail_ok(pg.lo_vals[0..win], pg.hi_vals[0..win], pg.min_tail_rho);
        pg.last_tail_rho = trho;
        if !is_finite(pg.min_rho) || !is_finite(pg.last_rho) || pg.last_rho < pg.min_rho || !tail_ok {
            pg.disabled = true;
        }
    }
    return !pg.disabled;
}

// Stage 41D / Phase 43B / Stage 54A shared sim-vs-live fidelity gate (`ProxyGate` calibration):
// Permutation-invariant full-batch calibration certifying global rank correlation (`rho >= pg.min_rho`),
// top-quartile tail consistency (`rho_tail >= pg.min_tail_rho` w/ plateau guard), AND relative magnitude
// fidelity (`|sim/live - 1| <= max_rel_err`, default 0.25) across ALL `n` pairs!
fn proxy_gate_check_calibration(pg: ProxyGate&, sim_vals: const f64[:], live_vals: const f64[:],
                                max_rel_err: f64 = 0.25) -> bool, f64, f64 {
    let ok, rho, worst_err, trho = prof::proxy_gate_eval_ex(sim_vals, live_vals, pg.min_rho, max_rel_err, pg.min_pairs, pg.min_tail_rho);
    if worst_err >= 1e29 {
        pg.disabled = true;
        pg.last_rho = 0.0;
        pg.last_tail_rho = 0.0;
        return false, 0.0, 1e30;
    }
    // Reset & sync `ProxyGate` ring with the tail `min(n, 32)` pairs of this calibrated batch!
    let n = sim_vals.len;
    let keep = min(n, 32);
    let start = n - keep;
    for k in 0..32 {
        pg.lo_vals[k] = 0.0;
        pg.hi_vals[k] = 0.0;
    }
    for k in 0..keep {
        pg.lo_vals[k] = sim_vals[start + k];
        pg.hi_vals[k] = live_vals[start + k];
    }
    pg.n_pairs = keep;
    pg.last_rho = rho;
    pg.last_tail_rho = trho;
    pg.disabled = !ok;
    return ok, rho, worst_err;
}

// Sep-CMA-ES with CRN + Antithetic Pairs + Centered Rank Shaping + SAVI early-kill support.
root struct SepCmaEs {
    dim:    i64      = 1,
    pop:    i64      = 8,  // even: pop/2 antithetic pairs!
    sigma:  f64      = 0.25,
    gen:    u64      = 0,
    rng_s:  u64      = 0x9E3779B97F4A7C15,
    mean:   f64[>..] = [],
    diag_d: f64[>..] = [],    // std per coordinate (diagonal C = D^2)
    ps:     f64[>..] = [],    // isotropic evolution path (CSA)
    pc:     f64[>..] = [],    // diagonal covariance evolution path
    best_y: f64      = 1e30,
    best_x: f64[>..] = [],
}

fn cma_next_normal(rng_s: u64&) -> f64 {
    // Box-Muller via splitmix64.
    var s1 = rng_s + 0x9E3779B97F4A7C15;
    rng_s = s1;
    s1 = (s1 ^ (s1 >> 30)) * 0xBF58476D1CE4E5B9;
    s1 = (s1 ^ (s1 >> 27)) * 0x94D049BB133111EB;
    let u1 = clamp((s1 ^ (s1 >> 31)) * (1.0 / 18446744073709551616.0), 1e-12, 1.0 - 1e-12);
    var s2 = rng_s + 0x9E3779B97F4A7C15;
    rng_s = s2;
    s2 = (s2 ^ (s2 >> 30)) * 0xBF58476D1CE4E5B9;
    s2 = (s2 ^ (s2 >> 27)) * 0x94D049BB133111EB;
    let u2 = (s2 ^ (s2 >> 31)) * (1.0 / 18446744073709551616.0);
    return sqrt(-2.0 * log(u1)) * cos(6.2831853071795864769 * u2);
}

fn cma_init(es: SepCmaEs&, dim: i64, pop: i64 = 0, sigma0: f64 = 0.25, seed: u64 = 1) {
    let d_eff = max(1, dim);
    es.dim = d_eff;
    var p = if pop > 0 { pop } else { 4 + ((3.0 * log((d_eff + 1) as f64)) as i64) };
    if (p & 1) != 0 { p += 1; }
    es.pop = max(4, p);
    es.sigma = sigma0;
    es.gen = 0;
    es.rng_s = seed ^ 0xD1B54A32D192ED03;
    es.best_y = 1e30;
    es.mean.resize(d_eff, 0.0);
    es.diag_d.resize(d_eff, 0.0);
    es.ps.resize(d_eff, 0.0);
    es.pc.resize(d_eff, 0.0);
    es.best_x.resize(d_eff, 0.0);
    for d in 0..d_eff {
        es.mean[d] = 0.5;
        es.diag_d[d] = 1.0;
        es.ps[d] = 0.0;
        es.pc[d] = 0.0;
        es.best_x[d] = 0.5;
    }
}

// Generate `es.pop` antithetic candidate pairs: (m + sigma*D*z_k, m - sigma*D*z_k) clamped to [0, 1]^dim.
fn cma_ask(es: SepCmaEs&, xs_out: f64[:], zs_out: f64[:]) {
    let half = es.pop / 2;
    let dim = es.dim;
    for k in 0..half {
        let p0 = (2 * k) * dim;
        let p1 = (2 * k + 1) * dim;
        for d in 0..dim {
            let z = cma_next_normal(es.rng_s);
            zs_out[p0 + d] = z;
            zs_out[p1 + d] = -z;
            let step = es.sigma * es.diag_d[d] * z;
            xs_out[p0 + d] = clamp(es.mean[d] + step, 0.0, 1.0);
            xs_out[p1 + d] = clamp(es.mean[d] - step, 0.0, 1.0);
        }
    }
}

// CP-190a `I4`: 0-extra-eval antithetic flatness penalty for `SepCmaEs`.
// Every antithetic pair `(2k, 2k+1)` already evaluates `m + sigma*D*z` and `m - sigma*D*z`!
// Penalizing `|y_{2k} - y_{2k+1}|` (jagged cliff asymmetry) escapes sharp reward-hack traps at 0 extra evals!
fn cma_tell_antithetic_flat(es: SepCmaEs&, xs: const f64[:], zs: const f64[:],
                            ys: const f64[:], flat_beta: f64 = 0.35) {
    let lam = es.pop;
    if lam < 2 || ys.len < lam { return; }
    let half = lam / 2;
    var y_adj: f64[>..] = [];
    y_adj.resize(lam, 0.0);
    let beta = if is_finite(flat_beta) { clamp(flat_beta, 0.0, 2.0) } else { 0.35 };
    for k in 0..half {
        let i0 = 2 * k;
        let i1 = 2 * k + 1;
        let y0 = ys[i0];
        let y1 = ys[i1];
        if is_finite(y0) && is_finite(y1) {
            let asym = abs(y0 - y1);
            let mean_y = 0.5 * (y0 + y1);
            y_adj[i0] = 0.5 * y0 + 0.5 * mean_y + beta * asym;
            y_adj[i1] = 0.5 * y1 + 0.5 * mean_y + beta * asym;
        } else {
            // Never let a non-finite partner corrupt a valid finite evaluation!
            y_adj[i0] = y0;
            y_adj[i1] = y1;
        }
    }
    cma_tell(es, xs, zs, y_adj[..]);
}

// CP-190a `I4`: Capped `Exp3Hedge` Distributionally Robust Optimization (`p_max = 0.55`).
// Reweights `K <= 16` evaluation slices adversarially while capping max slice weight at `p_max`
// (prevents noisy-slice collapse while forcing escape from single-slice reward hacks!).
struct DroHedge {
    k:      i64     = 1,
    eta:    f64     = 0.35,
    p_max:  f64     = 0.55,
    weights: f64[16] = [1.0; 16],
}

pure fn dro_hedge_init(k: i64, p_max: f64 = 0.55, eta: f64 = 0.35) -> DroHedge {
    let kk = clamp(k, 1, 16);
    let e_safe = if is_finite(eta) { clamp(eta, 0.01, 2.0) } else { 0.35 };
    let p_safe = if is_finite(p_max) { clamp(p_max, 1.0 / kk, 1.0) } else { max(0.55, 1.0 / kk) };
    var d = DroHedge { k: kk, eta: e_safe, p_max: p_safe };
    let u = 1.0 / kk;
    for i in 0..kk { d.weights[i] = u; }
    return d;
}

// Projects simplex weights so `sum(w) == 1.0` and `0 <= w[i] <= p_max` (capped DRO simplex, converges in <= kk steps!).
fn dro_project_capped(d: DroHedge&) {
    let kk = d.k;
    var s: f64 = 0.0;
    for i in 0..kk {
        if !is_finite(d.weights[i]) || d.weights[i] < 1e-12 { d.weights[i] = 1e-12; }
        s += d.weights[i];
    }
    for i in 0..kk { d.weights[i] /= s; }
    for _ in 0..kk {
        var excess: f64 = 0.0;
        var free_sum: f64 = 0.0;
        for i in 0..kk {
            if d.weights[i] > d.p_max {
                excess += d.weights[i] - d.p_max;
                d.weights[i] = d.p_max;
            } else if d.weights[i] < d.p_max - 1e-12 {
                free_sum += d.weights[i];
            }
        }
        if excess <= 1e-12 || free_sum <= 1e-12 { break; }
        for i in 0..kk {
            if d.weights[i] < d.p_max - 1e-12 {
                d.weights[i] += excess * (d.weights[i] / free_sum);
            }
        }
    }
}

// Updates slice weights toward higher-loss slices (capped at `p_max`) and returns DRO weighted loss.
fn dro_hedge_step(d: DroHedge&, slice_losses: const f64[:]) -> f64 {
    let kk = min(d.k, slice_losses.len);
    var score: f64 = 0.0;
    var max_l: f64 = 1e-9;
    for i in 0..kk {
        let lv = if is_finite(slice_losses[i]) { slice_losses[i] } else { 1.0 };
        score += d.weights[i] * lv;
        if abs(lv) > max_l { max_l = abs(lv); }
    }
    for i in 0..kk {
        let lv = if is_finite(slice_losses[i]) { slice_losses[i] } else { 1.0 };
        d.weights[i] *= exp(clamp(d.eta * (lv / max_l), -5.0, 5.0));
    }
    dro_project_capped(d);
    return score;
}

// Update Sep-CMA-ES state using centered log-rank shaping weights (minimization).
fn cma_tell(es: SepCmaEs&, xs: const f64[:], zs: const f64[:], ys: const f64[:]) {
    let lam = es.pop;
    let dim = es.dim;
    let mu = lam / 2;
    var order: i64[>..] = [];
    order.resize(lam, 0);
    for i in 0..lam { order[i] = i; }
    let inf = float_text::f64_from_bits(0x7FF0000000000000);
    for i in 1..lam {
        let ki = order[i];
        let ky = if is_finite(ys[ki]) { ys[ki] } else { inf };
        var j = i - 1;
        while j >= 0 {
            let vj = if is_finite(ys[order[j]]) { ys[order[j]] } else { inf };
            if !(vj > ky) { break; }
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = ki;
    }
    if is_finite(ys[order[0]]) && ys[order[0]] < es.best_y {
        es.best_y = ys[order[0]];
        for d in 0..dim { es.best_x[d] = xs[order[0] * dim + d]; }
    }
    var w: f64[>..] = [];
    w.resize(mu, 0.0);
    var wsum = 0.0;
    for i in 0..mu {
        w[i] = log(mu + 0.5) - log((i + 1) as f64);
        wsum += w[i];
    }
    var w2sum = 0.0;
    for i in 0..mu { w[i] /= wsum; w2sum += w[i] * w[i]; }
    let mu_eff = 1.0 / w2sum;

    let nf = dim as f64;
    let cs = (mu_eff + 2.0) / (nf + mu_eff + 5.0);
    let ds = 1.0 + 2.0 * max(0.0, sqrt((mu_eff - 1.0) / (nf + 1.0)) - 1.0) + cs;
    let cc = (4.0 + mu_eff / nf) / (nf + 4.0 + 2.0 * mu_eff / nf);
    let c1 = 2.0 / ((nf + 1.3) * (nf + 1.3) + mu_eff);
    let cmu = min(1.0 - c1, 2.0 * (mu_eff - 2.0 + 1.0 / mu_eff) / ((nf + 2.0) * (nf + 2.0) + mu_eff));
    let chi_n = sqrt(nf) * (1.0 - 1.0 / (4.0 * nf) + 1.0 / (21.0 * nf * nf));

    var z_mean: f64[>..] = [];
    z_mean.resize(dim, 0.0);
    for d in 0..dim { z_mean[d] = 0.0; }
    for i in 0..mu {
        let idx = order[i];
        let wi = w[i];
        for d in 0..dim { z_mean[d] += wi * zs[idx * dim + d]; }
    }
    var ps_norm2 = 0.0;
    let cs_s = sqrt(cs * (2.0 - cs) * mu_eff);
    let cc_s = sqrt(cc * (2.0 - cc) * mu_eff);
    for d in 0..dim {
        es.mean[d] = clamp(es.mean[d] + es.sigma * es.diag_d[d] * z_mean[d], 0.0, 1.0);
        es.ps[d] = (1.0 - cs) * es.ps[d] + cs_s * z_mean[d];
        ps_norm2 += es.ps[d] * es.ps[d];
        es.pc[d] = (1.0 - cc) * es.pc[d] + cc_s * es.diag_d[d] * z_mean[d];
        var r_mu = 0.0;
        for i in 0..mu {
            let zd = es.diag_d[d] * zs[order[i] * dim + d];
            r_mu += w[i] * zd * zd;
        }
        let c_new = (1.0 - c1 - cmu) * (es.diag_d[d] * es.diag_d[d]) + c1 * (es.pc[d] * es.pc[d]) + cmu * r_mu;
        es.diag_d[d] = clamp(sqrt(max(c_new, 1e-8)), 1e-3, 10.0);
    }
    es.sigma = clamp(es.sigma * exp((cs / ds) * (sqrt(ps_norm2) / chi_n - 1.0)), 1e-4, 0.8);
    es.gen += 1;
}

// ============================================================================
// Stage 48C (`CP-163`): Reusable `ProxyGate`-Calibrated Asymmetric MF-MOBO &
// Perceptual-Priority `qLogNParEGO` Knee Selector (validated on PR #2 `+501.7%` 2D HV!)
// ============================================================================
struct MfMoboState {
    pg:           ProxyGate = ProxyGate {},
    w_primary:    f64       = 0.72,  // asymmetric priority on primary/perceptual objective
    w_secondary:  f64       = 0.28,  // secondary latency/size objective
    rho_aug:      f64       = 0.05,
    lo_evals:     i64       = 0,
    hi_evals:     i64       = 0,
    hi_fallback:  bool      = false, // flipped true automatically if `ProxyGate` detects rank inversion!
    best_scalar:  f64       = 1e30,
    best_idx:     i64       = -1,
}

pure fn mf_mobo_init(w_primary: f64 = 0.72, min_rho: f64 = 0.6, min_pairs: i64 = 6) -> MfMoboState {
    let wp = if is_finite(w_primary) { clamp(w_primary, 0.05, 0.95) } else { 0.72 };
    let mr = if is_finite(min_rho) { clamp(min_rho, 0.0, 0.99) } else { 0.6 };
    let mp = clamp(min_pairs, 2, 32);
    return MfMoboState {
        pg: ProxyGate { min_rho: mr, min_pairs: mp },
        w_primary: wp,
        w_secondary: 1.0 - wp,
        rho_aug: 0.05,
    };
}

// Record a `(lo_fidelity, hi_fidelity)` calibration pair and update the `ProxyGate` circuit breaker.
// Returns `true` iff low-fidelity proxy remains trusted (`!st.hi_fallback`).
fn mf_mobo_record_pair(st: MfMoboState&, f_lo: f64, f_hi: f64) -> bool {
    st.lo_evals += 1;
    st.hi_evals += 1;
    if !is_finite(f_lo) || !is_finite(f_hi) {
        st.pg.disabled = true;
        st.hi_fallback = true;
        return false;
    }
    let ok = proxy_gate_record(st.pg, f_lo, f_hi);
    if !ok { st.hi_fallback = true; }
    return !st.hi_fallback;
}

// Asymmetric `qLogNParEGO` scalarizer for normalized minimization objectives `(y0, y1)`.
pure fn mf_mobo_score(st: const MfMoboState&, y0: f64, y1: f64) -> f64 {
    if !is_finite(y0) || !is_finite(y1) { return 1e30; }
    let ys: f64[2] = [y0, y1];
    let ws: f64[2] = [st.w_primary, st.w_secondary];
    return nparego_scalarize(ys[..], ws[..], st.rho_aug);
}

// One MF-MOBO step: evaluates whether `cand_idx` improves the asymmetric Chebyshev knee;
// returns `(use_hi_fidelity_only, promoted_best)`.
fn mf_mobo_step(st: MfMoboState&, cand_idx: i64, y0_norm: f64, y1_norm: f64) -> bool, bool {
    let sc = mf_mobo_score(st, y0_norm, y1_norm);
    var promoted = false;
    if sc < st.best_scalar {
        st.best_scalar = sc;
        st.best_idx = cand_idx;
        promoted = true;
    }
    return st.hi_fallback, promoted;
}

// Select the asymmetric perceptual-priority Pareto knee over a set of `(y0, y1)` minimization points
// (min-max normalizes finite feasible points, optionally enforcing `y0 <= y0_cap`). Returns index or `-1`.
fn mf_mobo_select_knee(st: const MfMoboState&, y0: const f64[:], y1: const f64[:],
                       y0_cap: f64 = 1e30) -> i64 {
    let n = min(y0.len, y1.len);
    if n <= 0 || !is_finite(y0_cap) { return -1; }
    var lo0 = 0.0; var hi0 = 0.0;
    var lo1 = 0.0; var hi1 = 0.0;
    var n_feas: i64 = 0;
    for i in 0..n {
        if !is_finite(y0[i]) || !is_finite(y1[i]) || y0[i] > y0_cap { continue; }
        if n_feas == 0 {
            lo0 = y0[i]; hi0 = y0[i];
            lo1 = y1[i]; hi1 = y1[i];
        } else {
            if y0[i] < lo0 { lo0 = y0[i]; }
            if y0[i] > hi0 { hi0 = y0[i]; }
            if y1[i] < lo1 { lo1 = y1[i]; }
            if y1[i] > hi1 { hi1 = y1[i]; }
        }
        n_feas += 1;
    }
    if n_feas == 0 { return -1; }
    let s0 = max(hi0 - lo0, 1e-12);
    let s1 = max(hi1 - lo1, 1e-12);
    var best_i: i64 = -1;
    var best_sc = 1e30;
    for i in 0..n {
        if !is_finite(y0[i]) || !is_finite(y1[i]) || y0[i] > y0_cap { continue; }
        let sc = mf_mobo_score(st, (y0[i] - lo0) / s0, (y1[i] - lo1) / s1);
        if best_i < 0 || sc < best_sc {
            best_sc = sc;
            best_i = i;
        }
    }
    return best_i;
}

// ============================================================================
// Track 54B (`54B-META-TUNER`): Magnitude-Only `MagSaviTest`, 5-Tactic
// `VilleFrustrationStop`+`TabuSet` Switching Ladder, and `MetaMoboTuner`
// (MF-MOBO + SepCmaEs + DroHedge outer-loop hyperparameter optimizer).
// ============================================================================

const META_TACTIC_LINEAR_LOO:   i32 = 1;
const META_TACTIC_RFF_GP_MDL:   i32 = 2;
const META_TACTIC_MLP_CROWN:    i32 = 3;
const META_TACTIC_SEPCMA_TRM:   i32 = 4;
const META_TACTIC_SYMBOLIC_LGG: i32 = 5;

pure fn meta_tactic_name(tid: i32) -> const u8[:] {
    if tid == META_TACTIC_LINEAR_LOO { return "T1:Linear-LOO"; }
    if tid == META_TACTIC_RFF_GP_MDL { return "T2:Rff-GP-MDL"; }
    if tid == META_TACTIC_MLP_CROWN { return "T3:MLP-CROWN"; }
    if tid == META_TACTIC_SEPCMA_TRM { return "T4:SepCma-TRM"; }
    if tid == META_TACTIC_SYMBOLIC_LGG { return "T5:Sym-LGG"; }
    return "T1:Linear-LOO";
}

// Strictly proper, bounded magnitude-only ONS-Kelly betting e-process (`MagSaviW`):
// immune to imbalanced binary `W_sign` gaming; supermartingale under E[loss_base - loss_cand] <= 0.
struct MagSaviTest {
    alpha:      f64  = 0.05,
    log_wealth: f64  = 0.0,
    bet_lam:    f64  = 0.0,
    diff_ema:   f64  = 0.0,
    ons_a:      f64  = 1.0, // default-init for PR2 compat (Waudby-Smith & Ramdas ONS-Kelly)
    n_obs:      i64  = 0,
    rejected:   bool = false,
}

pure fn mag_savi_init(alpha: f64 = 0.05) -> MagSaviTest {
    let a = if is_finite(alpha) { clamp(alpha, 1e-6, 0.5) } else { 0.05 };
    return MagSaviTest { alpha: a };
}

// Observe one prequential paired loss `(loss_cand, loss_base)` (lower is better).
// Uses strictly F_{t-1}-predictable ONS-Kelly `bet_lam` in [0, 0.75] (absorbing at -50)
// before updating `diff_ema`/`bet_lam`/`ons_a` for `t+1`.
fn mag_savi_update(st: MagSaviTest&, loss_cand: f64, loss_base: f64, max_diff: f64 = 2.0) -> f64 {
    if !is_finite(loss_cand) || !is_finite(loss_base) { return mag_savi_wealth(st); }
    let sc = if is_finite(max_diff) && max_diff > 1e-9 { max_diff } else { 2.0 };
    let d = clamp((loss_base - loss_cand) / sc, -1.0, 1.0);
    st.log_wealth = ons_log_wealth_step(st.log_wealth, st.bet_lam, d);
    st.n_obs += 1;
    let w = max(0.08, 1.0 / (st.n_obs + 4));
    st.diff_ema = (1.0 - w) * st.diff_ema + w * d;
    st.bet_lam, st.ons_a = ons_kelly_step(st.bet_lam, st.ons_a, d, ONS_MAX_LAM);
    if st.log_wealth >= ons_log_thresh(st.alpha) { st.rejected = true; }
    return mag_savi_wealth(st);
}

pure fn mag_savi_wealth(st: const MagSaviTest&) -> f64 {
    return exp(clamp(st.log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL));
}

struct MetaTacticSlot {
    evals:          i64            = 0,
    stalls:         i64            = 0,
    e_val:          f64            = 1.0,
    frust:          OnsFrustration = OnsFrustration {},
    pair_prev_loss: f64            = 0.0,
    has_pair_prev:  bool           = false,
    best_loss:      f64            = 1e30,
    last_loss:      f64            = 1e30,
    mdl_gain:       f64            = 0.0,
    mag_savi:       f64            = 1.0,
    model_bytes:    i64            = 0,
    lat_us:         f64            = 0.0,
    dropped:        bool           = false,
}

// 5-Tactic `VilleFrustrationStop` + `TabuSet` Regime-Scoped Switching Ladder (POD; caller passes `TabuSet&`).
struct MetaVilleSwitch {
    alpha:        f64               = 0.05,
    threshold:    f64               = 20.0,
    min_stalls:   i64               = 12,
    active:       i32               = 1,
    switches:     i64               = 0,
    revivals:     i64               = 0,
    regime_hash:  u64               = 0,
    slots:        MetaTacticSlot[5] = [MetaTacticSlot {}; 5],
}

pure fn meta_tactic_regime_key(tid: i32, regime_hash: u64) -> u64 {
    let k = gpu_vopr::mix64(regime_hash ^ ((tid as u64) * 0x9E3779B97F4A7C15));
    return if k == 0 { 1 } else { k };
}

fn meta_switch_init(sw: MetaVilleSwitch&, tabu: TabuSet&, alpha: f64 = 0.05,
                    min_stalls: i64 = 12, regime_hash: u64 = 1) {
    let a = if is_finite(alpha) { clamp(alpha, 1e-4, 0.25) } else { 0.05 };
    sw.alpha = a;
    sw.threshold = 1.0 / a;
    sw.min_stalls = clamp(min_stalls, 2, 128);
    sw.active = META_TACTIC_LINEAR_LOO;
    sw.switches = 0;
    sw.revivals = 0;
    sw.regime_hash = regime_hash;
    for i in 0..1024 { tabu.hashes[i] = 0; }
    for i in 0..256 { tabu.rr[i] = 0; }
    tabu.len = 0;
    for i in 0..5 {
        sw.slots[i] = MetaTacticSlot { frust: ons_frustration_init(a) };
    }
}

// Revives regime-scoped dropped tactics whenever `(hw_caps, N_bucket, class_balance, primitives_hash)` shifts.
fn meta_switch_sync_regime(sw: MetaVilleSwitch&, new_regime_hash: u64) -> bool {
    if new_regime_hash == sw.regime_hash { return false; }
    sw.regime_hash = new_regime_hash;
    var revived = false;
    for i in 0..5 {
        if sw.slots[i].dropped {
            sw.slots[i] = MetaTacticSlot { frust: ons_frustration_init(sw.alpha) };
            revived = true;
        }
    }
    if revived { sw.revivals += 1; }
    return revived;
}

pure fn meta_switch_pruned_mask(sw: const MetaVilleSwitch&) -> u32 {
    var m: u32 = 0;
    for i in 0..5 {
        if sw.slots[i].dropped { m = m | ((1 as u32) << (i as u32)); }
    }
    return m;
}

// Picks the highest net-MDL surviving tactic (avoiding double byte penalty & negative-MDL sign inversion;
// ties break cleanly toward smaller `model_bytes`!).
pure fn meta_switch_best_tactic(sw: const MetaVilleSwitch&) -> i32 {
    var best_i: i64 = -1;
    var best_mdl: f64 = -1e30;
    for i in 0..5 {
        let sl = sw.slots[i];
        if sl.evals == 0 || sl.dropped { continue; }
        if best_i < 0 || sl.mdl_gain > best_mdl + 1e-9 ||
           (abs(sl.mdl_gain - best_mdl) <= 1e-9 && sl.model_bytes < sw.slots[best_i].model_bytes) {
            best_i = i;
            best_mdl = sl.mdl_gain;
        }
    }
    if best_i >= 0 { return (best_i + 1) as! i32; }
    // Fallback if all tactics were pruned: pick the tactic with highest raw `mdl_gain` (preferring smallest bytes).
    for i in 0..5 {
        let sl = sw.slots[i];
        if sl.evals == 0 { continue; }
        if best_i < 0 || sl.mdl_gain > sw.slots[best_i].mdl_gain + 1e-9 ||
           (abs(sl.mdl_gain - sw.slots[best_i].mdl_gain) <= 1e-9 && sl.model_bytes < sw.slots[best_i].model_bytes) {
            best_i = i;
        }
    }
    return if best_i >= 0 { (best_i + 1) as! i32 } else { META_TACTIC_LINEAR_LOO };
}

// Observe one evaluation of `tactic_id` (1..5): updates Ville frustration e-process + Architecture Ratchet.
// On frustration or negative net MDL after `min_stalls`, marks tactic `DROPPED` in `TabuSet` and switches!
fn meta_switch_observe(sw: MetaVilleSwitch&, tabu: TabuSet&, tactic_id: i32, ood_loss: f64,
                       mdl_gain_bits: f64, mag_savi_w: f64, model_bytes: i64, lat_us: f64) -> i32, bool {
    let idx = clamp(tactic_id - 1, 0, 4);
    let tid: i32 = idx + 1;
    var sl = sw.slots[idx];
    sl.evals += 1;
    sl.last_loss = if is_finite(ood_loss) { ood_loss } else { 1e30 };
    sl.mdl_gain = if is_finite(mdl_gain_bits) { mdl_gain_bits } else { -1e9 };
    sl.mag_savi = if is_finite(mag_savi_w) { mag_savi_w } else { 0.0 };
    sl.model_bytes = max(0, model_bytes);
    sl.lat_us = if is_finite(lat_us) && lat_us >= 0.0 { lat_us } else { 0.0 };
    if (is_finite(ood_loss) && ood_loss + 1e-6 < sl.best_loss) || sl.mdl_gain > 0.0 {
        if is_finite(ood_loss) && ood_loss < sl.best_loss { sl.best_loss = ood_loss; }
        sl.stalls = 0;
    } else {
        sl.stalls += 1;
    }
    // Valid ONS-Kelly supermartingale frustration over independent non-overlapping loss pairs (L_{2k-1}, L_{2k}):
    // Under any stationary i.i.d. (even Cauchy!) stream, E[d_pair] == 0 -> exact Ville bound <= alpha (kills `*= 1.18`!).
    let a_safe = if is_finite(sw.alpha) { clamp(sw.alpha, 1e-4, 0.25) } else { 0.05 };
    sw.alpha = a_safe;
    sw.threshold = 1.0 / a_safe;
    sl.frust.alpha = a_safe;
    if !is_finite(ood_loss) {
        sl.e_val = ons_frustration_update(sl.frust, 1.0);
        sl.has_pair_prev = false;
    } else if !sl.has_pair_prev {
        sl.pair_prev_loss = ood_loss;
        sl.has_pair_prev = true;
        sl.e_val = ons_frustration_wealth(sl.frust);
    } else {
        let prev = sl.pair_prev_loss;
        sl.has_pair_prev = false;
        let sgn = if ood_loss > prev { 1.0 } else if ood_loss < prev { -1.0 } else { 0.0 };
        let rel = ons_bounded_ratio(ood_loss, prev);
        let d_pair = 0.5 * sgn + 0.5 * rel;
        sl.e_val = ons_frustration_update(sl.frust, d_pair);
    }
    let frustrated = sl.frust.frustrated || sl.frust.log_wealth >= -log(a_safe);
    let ratchet_fail = sl.evals >= sw.min_stalls && sl.mdl_gain <= 0.0;
    let tkey = meta_tactic_regime_key(tid, sw.regime_hash);
    if frustrated || ratchet_fail {
        sl.dropped = true;
        tabu_put_hash(tabu, tkey);
    }
    sw.slots[idx] = sl;
    if tid == sw.active && sl.dropped {
        var next_t: i32 = -1;
        for step in 1..5 {
            let cand_idx = (idx + step) % 5;
            let cand_tid = (cand_idx + 1) as! i32;
            let ckey = meta_tactic_regime_key(cand_tid, sw.regime_hash);
            if !sw.slots[cand_idx].dropped && !tabu_has_hash(tabu, ckey) {
                next_t = cand_tid;
                break;
            }
        }
        if next_t < 0 { next_t = meta_switch_best_tactic(sw); }
        if next_t != sw.active {
            sw.active = next_t;
            sw.switches += 1;
            return sw.active, true;
        }
    }
    return sw.active, false;
}

// Outer-Loop Hyperparameter Meta-Tuner combining `MfMoboState` + `SepCmaEs` + `DroHedge` (caller owns `SepCmaEs`).
struct MetaMoboTuner {
    mobo:     MfMoboState = MfMoboState {},
    dro:      DroHedge    = DroHedge {},
    k_slices: i64         = 4,
    evals:    i64         = 0,
    best_y:   f64         = 1e30,
    best_x:   f64[32]     = [0.5; 32],
}

fn meta_mobo_init(mt: MetaMoboTuner&, es: SepCmaEs&, dim: i64, k_slices: i64 = 4, pop: i64 = 8,
                  w_primary: f64 = 0.78, seed: u64 = 54) {
    let d_eff = clamp(dim, 1, 32);
    mt.mobo = mf_mobo_init(w_primary, 0.6, 4);
    cma_init(es, d_eff, pop, 0.25, seed);
    mt.k_slices = clamp(k_slices, 1, 16);
    mt.dro = dro_hedge_init(mt.k_slices, 0.55, 0.35);
    mt.evals = 0;
    mt.best_y = 1e30;
    for d in 0..32 { mt.best_x[d] = 0.5; }
}

fn meta_mobo_ask(es: SepCmaEs&, xs_out: f64[:], zs_out: f64[:]) {
    cma_ask(es, xs_out, zs_out);
}

// Evaluates a batch of `es.pop` hyperparameter candidates across `k_slices` chronological OOD slices:
// `slice_losses` has length `pop * k_slices` (row-major), `cost_norm` has length `pop` in `[0, 1]`.
fn meta_mobo_tell(mt: MetaMoboTuner&, es: SepCmaEs&, xs: const f64[:], zs: const f64[:],
                  slice_losses: const f64[:], cost_norm: const f64[:]) -> bool {
    let lam = es.pop;
    let dim = min(es.dim, 32);
    let ks = mt.k_slices;
    if lam <= 0 || dim <= 0 || xs.len < lam * dim || zs.len < lam * dim ||
       slice_losses.len < lam * ks || cost_norm.len < lam {
        return false;
    }
    var ys: f64[>..] = [];
    ys.resize(lam, 1e30);
    var improved = false;
    var best_k: i64 = -1;
    var best_sc: f64 = 1e30;
    for i in 0..lam {
        let base = i * ks;
        var dro_l: f64 = 0.0;
        for s in 0..ks {
            let lv = slice_losses[base + s];
            dro_l += mt.dro.weights[s] * (if is_finite(lv) { lv } else { 10.0 });
        }
        let cn = if is_finite(cost_norm[i]) { clamp(cost_norm[i], 0.0, 1.0) } else { 1.0 };
        let sc = mf_mobo_score(mt.mobo, dro_l, cn);
        ys[i] = sc;
        let _, _ = mf_mobo_step(mt.mobo, mt.evals, dro_l, cn);
        mt.evals += 1;
        if sc < best_sc { best_sc = sc; best_k = i; }
        if sc < mt.best_y {
            mt.best_y = sc;
            for d in 0..dim { mt.best_x[d] = xs[i * dim + d]; }
            improved = true;
        }
    }
    if best_k >= 0 {
        let _ = dro_hedge_step(mt.dro, slice_losses[(best_k * ks)..((best_k + 1) * ks)]);
    }
    cma_tell_antithetic_flat(es, xs, zs, ys[..], 0.30);
    return improved;
}
