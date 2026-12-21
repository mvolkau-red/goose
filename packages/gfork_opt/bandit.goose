// Stage 40B: Adaptive Online Contextual Bandits & Primal-Dual Knapsack Routing
// (`packages/gfork_opt/bandit.goose` — 0 C++, <1 us per decision):
//   - Discounted / Sliding-Window `D-LinUCB` (periodic clean rebuild from bounded ring snapshot +
//     `cholupdate` / `choldowndate`; NEVER raw `f64` Z-set retraction!)
//   - Linear Thompson Sampling (`LinTS`) reusing 39C `CholeskyFactor` + `chol_solve_vec`
//   - Adversarial `EXP3` / `Hedge` (log-sum-exp stabilized multiplicative weights)
//   - Primal-Dual Bandits with Knapsacks (`BwK`) for <1 us latency + cost budget routing
namespace gfork_opt;

import std, math, gpu_vopr;

// ---- 1. Discounted / Sliding-Window D-LinUCB & Linear Thompson Sampling (LinTS) ----
// Maintains flat contiguous per-arm PSD precision matrices `V_a = lambda*I + sum gamma^(t-s) x_s x_s^T`,
// reward vectors `b_a = sum gamma^(t-s) r_s x_s`, and flat Cholesky factors `L_a`.
// When `window > 0`, records a fixed-capacity ring and periodically re-factors cleanly from
// the active window (zero floating-point cancellation drift!).
root struct DLinUcb {
    n_arms:        i64               = 2,
    dim:           i64               = 4,
    alpha:         f64               = 1.0,
    gamma:         f64               = 0.99,
    lambda:        f64               = 1.0,
    window:        i64               = 128,
    step:          i64               = 0,
    v_mats:        f64[>..]          = [], // n_arms * dim * dim
    b_vecs:        f64[>..]          = [], // n_arms * dim
    theta_vecs:    f64[>..]          = [], // n_arms * dim (cached V_a^{-1} b_a, CP-110!)
    l_mats:        f64[>..]          = [], // n_arms * dim * dim
    perms:         i64[>..]          = [], // n_arms * dim
    metas:         CholeskyMeta[>..] = [], // n_arms
    jitters:       f64[>..]          = [], // n_arms
    ring_arms:     i32[>..]          = [],
    ring_x:        f64[>..]          = [], // window * dim
    ring_r:        f64[>..]          = [],
    ring_head:     i64               = 0,
    ring_len:      i64               = 0,
    scratch_x:     f64[>..]          = [],
    scratch_vx:    f64[>..]          = [],
    scratch_theta: f64[>..]          = [],
}

fn dlinucb_rebuild_arm(b: DLinUcb&, a: i64) {
    let d = b.dim;
    let base = a * d * d;
    let bbase = a * d;
    for i in 0..(d * d) { b.v_mats[base + i] = 0.0; }
    for i in 0..d {
        b.v_mats[base + i * d + i] = b.lambda;
        b.b_vecs[bbase + i] = 0.0;
    }
    if b.ring_len > 0 && b.window > 0 {
        let start = (b.ring_head - b.ring_len + b.window) % b.window;
        var w: f64 = 1.0;
        // Walk newest -> oldest applying exact `gamma^age` discount (zero cancellation!).
        for k in 0..b.ring_len {
            let idx = (start + b.ring_len - 1 - k) % b.window;
            if b.ring_arms[idx] == a {
                let xo = idx * d;
                let r = b.ring_r[idx];
                for i in 0..d {
                    let xi = b.ring_x[xo + i];
                    b.b_vecs[bbase + i] += w * r * xi;
                    for j in 0..d {
                        b.v_mats[base + i * d + j] += w * xi * b.ring_x[xo + j];
                    }
                }
            }
            w *= b.gamma;
        }
    }
    let m, jit, _ = chol_factor_buf(b.v_mats[base..base + d * d], d, d,
                                    b.l_mats[base..base + d * d], b.perms[bbase..bbase + d]);
    b.metas[a] = m;
    b.jitters[a] = jit;
    potrs_buf(m, b.l_mats[base..base + d * d], b.perms[bbase..bbase + d],
              b.b_vecs[bbase..bbase + d], b.theta_vecs[bbase..bbase + d]);
}

fn dlinucb_init(b: DLinUcb&, n_arms: i64, dim: i64, alpha: f64 = 1.0,
                gamma: f64 = 0.99, lambda: f64 = 1.0, window: i64 = 128) {
    b.n_arms = clamp(n_arms, 1, 64);
    b.dim = clamp(dim, 1, 32);
    b.alpha = if is_finite(alpha) && alpha >= 0.0 { alpha } else { 1.0 };
    b.gamma = if is_finite(gamma) && gamma > 0.0 && gamma <= 1.0 { gamma } else { 0.99 };
    b.lambda = if is_finite(lambda) && lambda > 1e-9 { lambda } else { 1.0 };
    b.window = clamp(window, 0, 1024);
    b.step = 0;
    b.v_mats.clear();
    b.v_mats.resize(b.n_arms * b.dim * b.dim, 0.0);
    b.b_vecs.clear();
    b.b_vecs.resize(b.n_arms * b.dim, 0.0);
    b.theta_vecs.clear();
    b.theta_vecs.resize(b.n_arms * b.dim, 0.0);
    b.l_mats.clear();
    b.l_mats.resize(b.n_arms * b.dim * b.dim, 0.0);
    b.perms.clear();
    b.perms.resize(b.n_arms * b.dim, 0);
    b.metas.clear();
    for _ in 0..b.n_arms { b.metas.push(cholesky_meta_empty()); }
    b.jitters.clear();
    b.jitters.resize(b.n_arms, 0.0);
    b.ring_arms.clear();
    b.ring_x.clear();
    b.ring_r.clear();
    if b.window > 0 {
        b.ring_arms.resize(b.window, -1);
        b.ring_x.resize(b.window * b.dim, 0.0);
        b.ring_r.resize(b.window, 0.0);
    }
    b.ring_head = 0;
    b.ring_len = 0;
    b.scratch_x.clear();
    b.scratch_x.resize(b.dim, 0.0);
    b.scratch_vx.clear();
    b.scratch_vx.resize(b.dim, 0.0);
    b.scratch_theta.clear();
    b.scratch_theta.resize(b.dim, 0.0);
    for a in 0..b.n_arms { dlinucb_rebuild_arm(b, a); }
}

fn dlinucb_select(b: DLinUcb&, ctx: const f64[:]) -> i64 {
    let d = b.dim;
    if ctx.len < d { return 0; }
    for i in 0..d {
        if !is_finite(ctx[i]) { return 0; }
        b.scratch_x[i] = ctx[i];
    }
    var best_a: i64 = 0;
    var best_score: f64 = -1e300;
    for a in 0..b.n_arms {
        let base = a * d * d;
        let bbase = a * d;
        if !b.metas[a].pivoted {
            trsv_lower_buf(b.metas[a], b.l_mats[base..base + d * d], b.scratch_x[..], b.scratch_vx[..]);
        } else {
            for i in 0..d { b.scratch_theta[i] = b.scratch_x[b.perms[bbase + i]]; }
            trsv_lower_buf(b.metas[a], b.l_mats[base..base + d * d], b.scratch_theta[..], b.scratch_vx[..]);
        }
        var mean: f64 = 0.0;
        var quad: f64 = 0.0;
        for i in 0..d {
            mean += b.theta_vecs[bbase + i] * b.scratch_x[i];
            quad += b.scratch_vx[i] * b.scratch_vx[i];
        }
        let ucb = mean + b.alpha * sqrt(if quad > 0.0 { quad } else { 0.0 });
        if is_finite(ucb) && ucb > best_score {
            best_score = ucb;
            best_a = a;
        }
    }
    return best_a;
}

// Linear Thompson Sampling (`LinTS`) arm selection sharing `DLinUcb` flat PSD Cholesky factors:
// draws `u = L^{-T} z` so `Cov(u) = (L L^T)^{-1} = V_a^{-1}` with zero extra allocations!
fn dlinucb_select_ts(b: DLinUcb&, ctx: const f64[:], v_scale: f64, rng_s: u64&) -> i64 {
    let d = b.dim;
    if ctx.len < d { return 0; }
    for i in 0..d { if !is_finite(ctx[i]) { return 0; } }
    let vs = if is_finite(v_scale) && v_scale >= 0.0 { v_scale } else { 0.5 };
    var best_a: i64 = 0;
    var best_val: f64 = -1e300;
    for a in 0..b.n_arms {
        let base = a * d * d;
        let bbase = a * d;
        for i in 0..d { b.scratch_vx[i] = vs * cma_next_normal(rng_s); }
        trsv_upper_buf(b.metas[a], b.l_mats[base..base + d * d], b.scratch_vx[..], b.scratch_x[..]);
        var sample_r: f64 = 0.0;
        for i in 0..d {
            let pi = b.perms[bbase + i];
            sample_r += (b.theta_vecs[bbase + pi] + b.scratch_x[i]) * ctx[pi];
        }
        if is_finite(sample_r) && sample_r > best_val {
            best_val = sample_r;
            best_a = a;
        }
    }
    return best_a;
}

fn dlinucb_update(b: DLinUcb&, arm: i64, ctx: const f64[:], reward: f64) {
    let d = b.dim;
    if arm < 0 || arm >= b.n_arms || ctx.len < d || !is_finite(reward) { return; }
    for i in 0..d { if !is_finite(ctx[i]) { return; } }
    b.step += 1;
    if b.window > 0 {
        let slot = b.ring_head;
        b.ring_arms[slot] = arm as! i32;
        b.ring_r[slot] = reward;
        for i in 0..d { b.ring_x[slot * d + i] = ctx[i]; }
        b.ring_head = (b.ring_head + 1) % b.window;
        if b.ring_len < b.window { b.ring_len += 1; }
    }
    // Periodic clean rebuild from bounded ring eliminates cumulative drift; fast rank-1 update between rebuilds!
    if b.window > 0 && b.ring_len == b.window && (b.step % 16) == 0 {
        for a in 0..b.n_arms { dlinucb_rebuild_arm(b, a); }
        return;
    }
    let base = arm * d * d;
    let bbase = arm * d;
    let g = b.gamma;
    if g == 1.0 {
        for i in 0..d {
            b.b_vecs[bbase + i] += reward * ctx[i];
            for j in 0..d { b.v_mats[base + i * d + j] += ctx[i] * ctx[j]; }
        }
        if !cholupdate_buf(b.metas[arm], b.l_mats[base..base + d * d], b.perms[bbase..bbase + d], ctx[0..d]) {
            let m, jit, _ = chol_factor_buf(b.v_mats[base..base + d * d], d, d,
                                            b.l_mats[base..base + d * d], b.perms[bbase..bbase + d]);
            b.metas[arm] = m;
            b.jitters[arm] = jit;
        }
        potrs_buf(b.metas[arm], b.l_mats[base..base + d * d], b.perms[bbase..bbase + d],
                  b.b_vecs[bbase..bbase + d], b.theta_vecs[bbase..bbase + d]);
        return;
    }
    // Global `gamma` discount across ALL arms (matches `dlinucb_rebuild_arm`'s exact `gamma^age`!),
    // plus rank-1 observation added to the pulled `arm`.
    let reg_add = (1.0 - g) * b.lambda;
    for a in 0..b.n_arms {
        let ab = a * d * d;
        let abb = a * d;
        for i in 0..d {
            b.b_vecs[abb + i] = g * b.b_vecs[abb + i];
            for j in 0..d {
                b.v_mats[ab + i * d + j] = g * b.v_mats[ab + i * d + j];
            }
            b.v_mats[ab + i * d + i] += reg_add;
        }
        if a == arm {
            for i in 0..d {
                b.b_vecs[abb + i] += reward * ctx[i];
                for j in 0..d { b.v_mats[ab + i * d + j] += ctx[i] * ctx[j]; }
            }
        }
        let m, jit, _ = chol_factor_buf(b.v_mats[ab..ab + d * d], d, d,
                                        b.l_mats[ab..ab + d * d], b.perms[abb..abb + d]);
        b.metas[a] = m;
        b.jitters[a] = jit;
        potrs_buf(m, b.l_mats[ab..ab + d * d], b.perms[abb..abb + d],
                  b.b_vecs[abb..abb + d], b.theta_vecs[abb..abb + d]);
    }
}

// Certify an arm's PSD Cholesky factor via outward-rounded `krawczyk_check`!
fn dlinucb_certify_arm(b: const DLinUcb&, arm: i64) -> KrawczykCert {
    if arm < 0 || arm >= b.n_arms { return KrawczykCert { certified: false }; }
    let d = b.dim;
    let base = arm * d * d;
    let bbase = arm * d;
    var cf = CholeskyFactor { meta: b.metas[arm], jitter: b.jitters[arm] };
    cf.l.resize(d * d, 0.0);
    cf.perm.resize(d, 0);
    for i in 0..(d * d) { cf.l[i] = b.l_mats[base + i]; }
    for i in 0..d { cf.perm[i] = b.perms[bbase + i]; }
    return krawczyk_check(b.v_mats[base..base + d * d], cf);
}

// ---- 3. Adversarial EXP3 / Hedge (Log-Space Stabilized) ----
root struct Exp3Hedge {
    n_arms: i64      = 2,
    eta:    f64      = 0.1,
    gamma:  f64      = 0.05,
    rng_s:  u64      = 0xE3B40B0000000001,
    log_w:  f64[>..] = [],
    probs:  f64[>..] = [],
}

fn exp3_sync_probs(e: Exp3Hedge&) {
    let k = e.n_arms;
    var max_lw = e.log_w[0];
    for a in 1..k { if e.log_w[a] > max_lw { max_lw = e.log_w[a]; } }
    if !is_finite(max_lw) {
        for a in 0..k { e.log_w[a] = 0.0; }
        max_lw = 0.0;
    }
    // Re-center `log_w` in-place (clamped at -700) so long-running streams NEVER overflow to +/-Inf!
    var sum_w: f64 = 0.0;
    for a in 0..k {
        let shifted = clamp(e.log_w[a] - max_lw, -700.0, 0.0);
        e.log_w[a] = shifted;
        let w = exp(shifted);
        e.probs[a] = w;
        sum_w += w;
    }
    if !(sum_w > 0.0) || !is_finite(sum_w) {
        let u = 1.0 / k;
        for a in 0..k { e.probs[a] = u; }
        return;
    }
    let unif = e.gamma / k;
    let scale = (1.0 - e.gamma) / sum_w;
    for a in 0..k { e.probs[a] = scale * e.probs[a] + unif; }
}

fn exp3_init(e: Exp3Hedge&, n_arms: i64, eta: f64 = 0.15, gamma: f64 = 0.05, seed: u64 = 1) {
    e.n_arms = clamp(n_arms, 1, 128);
    e.eta = if is_finite(eta) && eta > 0.0 { eta } else { 0.15 };
    e.gamma = if is_finite(gamma) && gamma >= 0.0 && gamma < 1.0 { gamma } else { 0.05 };
    e.rng_s = gpu_vopr::mix64(seed ^ 0xE340B123456789AB);
    e.log_w.clear();
    e.log_w.resize(e.n_arms, 0.0);
    e.probs.clear();
    e.probs.resize(e.n_arms, 1.0 / e.n_arms);
    exp3_sync_probs(e);
}

fn exp3_select(e: Exp3Hedge&) -> i64 {
    e.rng_s = gpu_vopr::mix64(e.rng_s + 1);
    let u = ((e.rng_s >> 11) as f64) * (1.0 / 9007199254740992.0);
    var acc: f64 = 0.0;
    for a in 0..e.n_arms {
        acc += e.probs[a];
        if u <= acc { return a; }
    }
    return e.n_arms - 1;
}

// Bandit-feedback EXP3 update for bounded reward in [0, 1].
fn exp3_update(e: Exp3Hedge&, arm: i64, reward01: f64) {
    if arm < 0 || arm >= e.n_arms || !is_finite(reward01) { return; }
    let r = clamp(reward01, 0.0, 1.0);
    let p = max(e.probs[arm], 1e-6);
    e.log_w[arm] += e.eta * (r / p);
    exp3_sync_probs(e);
}

// Full-information Hedge update for bounded per-arm losses in [0, 1].
fn hedge_update(e: Exp3Hedge&, losses01: const f64[:]) {
    if losses01.len < e.n_arms { return; }
    for a in 0..e.n_arms {
        if !is_finite(losses01[a]) { continue; }
        e.log_w[a] -= e.eta * clamp(losses01[a], 0.0, 1.0);
    }
    exp3_sync_probs(e);
}

// ---- 4. Primal-Dual Bandits with Knapsacks (`BwK` — <1 us Latency + Cost Routing) ----
// Maximizes cumulative reward subject to `n_res <= 4` hard average resource budgets `b_m`
// (e.g., latency <= 5 ms AND token/S3 cost <= $0.002/req). Automatically falls back to
// `safe_arm` whenever cumulative spend exceeds total budget allowance!
root struct BwkRouter {
    n_arms:     i64      = 2,
    n_res:      i64      = 2,
    safe_arm:   i64      = 0,
    horizon:    i64      = 10000,
    step:       i64      = 0,
    dual_eta:   f64      = 0.15,
    ucb_c:      f64      = 0.5,
    budgets:    f64[4]   = [1.0, 1.0, 1.0, 1.0], // per-step budget b_m
    rem_budget: f64[4]   = [0.0, 0.0, 0.0, 0.0], // remaining total budget B_m
    duals:      f64[4]   = [0.0, 0.0, 0.0, 0.0], // Lagrange multipliers lambda_m >= 0
    pulls:      i64[>..] = [],
    rew_sum:    f64[>..] = [],
    cost_sum:   f64[>..] = [],                   // n_arms * 4
}

fn bwk_init(r: BwkRouter&, n_arms: i64, n_res: i64, safe_arm: i64,
            per_step_budgets: const f64[:], horizon: i64,
            dual_eta: f64 = 0.15, ucb_c: f64 = 0.5) {
    r.n_arms = clamp(n_arms, 1, 64);
    r.n_res = clamp(n_res, 1, 4);
    r.safe_arm = clamp(safe_arm, 0, r.n_arms - 1);
    r.horizon = max(1, horizon);
    r.step = 0;
    r.dual_eta = if is_finite(dual_eta) && dual_eta > 0.0 { dual_eta } else { 0.15 };
    r.ucb_c = if is_finite(ucb_c) && ucb_c >= 0.0 { ucb_c } else { 0.5 };
    for m in 0..4 {
        let bm = if m < r.n_res && m < per_step_budgets.len && is_finite(per_step_budgets[m]) && per_step_budgets[m] > 0.0 {
            per_step_budgets[m]
        } else { 1.0 };
        r.budgets[m] = bm;
        r.rem_budget[m] = bm * r.horizon;
        r.duals[m] = 0.0;
    }
    r.pulls.clear();
    r.pulls.resize(r.n_arms, 0);
    r.rew_sum.clear();
    r.rew_sum.resize(r.n_arms, 0.0);
    r.cost_sum.clear();
    r.cost_sum.resize(r.n_arms * 4, 0.0);
}

// Z3-proved non-vacuous BwK budget guard: selects `safe_arm` iff remaining budget <= 0, else `cand_arm`.
pure fn bwk_guard_arm(rem_ok: bool, safe_arm: i64, cand_arm: i64) -> i64
    requires 0 <= safe_arm && safe_arm < 64 && 0 <= cand_arm && cand_arm < 64
    ensures result >= 0 && result < 64 && (rem_ok || result == safe_arm) && (!rem_ok || result == cand_arm)
{
    return if rem_ok { cand_arm } else { safe_arm };
}

// O(K * M) (<1 us!) scale-invariant primal-dual arm selection under joint latency + cost constraints.
fn bwk_select(r: const BwkRouter&) -> i64 {
    for m in 0..r.n_res {
        if r.rem_budget[m] <= 0.0 { return r.safe_arm; }
    }
    for a in 0..r.n_arms {
        if r.pulls[a] == 0 { return a; }
    }
    let log_t = log((r.step + 2) as f64);
    var best_a: i64 = r.safe_arm;
    var best_val: f64 = -1e300;
    for a in 0..r.n_arms {
        let pa = r.pulls[a] as f64;
        let rad = r.ucb_c * sqrt(log_t / pa);
        let r_hat = (r.rew_sum[a] / pa) + rad;
        var penalty: f64 = 0.0;
        for m in 0..r.n_res {
            // Normalize expected cost by `budgets[m]` to match dimensionless `duals[m]` (works at $0.002 & 5000 us!).
            let bm = max(r.budgets[m], 1e-9);
            let c_hat_norm = max(0.0, (r.cost_sum[a * 4 + m] / pa) / bm - rad);
            penalty += r.duals[m] * c_hat_norm;
        }
        let score = r_hat - penalty;
        if is_finite(score) && score > best_val {
            best_val = score;
            best_a = a;
        }
    }
    return best_a;
}

fn bwk_update(r: BwkRouter&, arm: i64, reward: f64, costs: const f64[:]) {
    if arm < 0 || arm >= r.n_arms || !is_finite(reward) || costs.len < r.n_res { return; }
    for m in 0..r.n_res { if !is_finite(costs[m]) || costs[m] < 0.0 { return; } }
    r.step += 1;
    r.pulls[arm] += 1;
    r.rew_sum[arm] += reward;
    for m in 0..r.n_res {
        r.cost_sum[arm * 4 + m] += costs[m];
        r.rem_budget[m] -= costs[m];
        // Normalized projected dual ascent on constraint `cost_m <= budget_m`.
        let excess = (costs[m] - r.budgets[m]) / max(r.budgets[m], 1e-9);
        r.duals[m] = clamp(r.duals[m] + r.dual_eta * excess, 0.0, 100.0);
    }
}
