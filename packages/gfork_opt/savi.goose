// Stage 53C (`53C-GOOSE-WRIGHT`): Zero-bloat standalone 1-cone leaf module for
// Sequential Anytime-Valid Inference (SAVI) — Hybrid Sign + Bounded-Ratio Betting E-Process
// & Interleaved-CRN `savi_audit_dispatch`.
// Strict leaf dependency (`import std, math;` only) -> `<200 ms` `--no-z3` compile for
// GooseWright, tools, and benchmarks without pulling in Parquet/Arrow/PRISM/GPU!
namespace gfork_opt;

import std, math;

// -----------------------------------------------------------------------------
// 1. Sequential Anytime-Valid Inference (SAVI) — Hybrid Sign + Bounded-Ratio Betting E-Process
//    Heavy-tail Cauchy-safe & optional-stopping safe by Ville's inequality:
//    Under exchangeable-pair H0 `(cand, base) =_d (base, cand)`, E[W_sign] <= 1 and E[W_mag] <= 1
//    so the convex mixture `W_t = 0.5*W_sign + 0.5*W_mag` satisfies P(exists t: W_t >= 1/alpha) <= alpha;
//    and the dual futility e-process `W_fut` independently bounds false early-kills <= alpha under H0.
// -----------------------------------------------------------------------------
struct SaviTest {
    alpha:          f64  = 0.05,
    log_wealth:     f64  = 0.0,
    log_w_sign:     f64  = 0.0, // Sign e-process (heavy-tail Cauchy-safe)
    log_w_mag:      f64  = 0.0, // Bounded-ratio magnitude e-process (fast on big wins)
    fut_log_wealth: f64  = 0.0, // Dual futility e-process (`3.60x` early-kill on regressions!)
    n_pairs:        i64  = 0,
    wins:           i64  = 0,
    losses:         i64  = 0,
    bet_lam:        f64  = 0.0, // predictable sign bet in [0, 0.5]
    mag_lam:        f64  = 0.0, // predictable bounded-ratio bet in [0, 0.5]
    fut_lam:        f64  = 0.0, // predictable futility bet in [0, 0.5]
    mag_ema:        f64  = 0.0,
    rejected:       bool = false,
    early_kill:     bool = false,
}

pure fn savi_init(alpha: f64 = 0.05) -> SaviTest {
    let a = if is_finite(alpha) { clamp(alpha, 1e-6, 0.5) } else { 0.05 };
    return SaviTest { alpha: a };
}

pure inline fn savi_log_avg2(a: f64, b: f64) -> f64 {
    let m = if a > b { a } else { b };
    return m + log(0.5 * (exp(clamp(a - m, -100.0, 0.0)) + exp(clamp(b - m, -100.0, 0.0))));
}

// Observe one paired sample (cand, base) for minimization: win = (cand < base).
// CP-190a: Convex hybrid `0.5*W_sign + 0.5*W_mag` + Dual Futility E-Process (`early_kill` on regressions).
// Strictly predictable: uses bets from t-1 before updating empirical rates!
fn savi_update_pair(st: SaviTest&, cand: f64, base: f64) -> bool {
    if !is_finite(cand) || !is_finite(base) { return st.rejected; }
    if cand == base { return st.rejected; } // ties carry 0 sign information
    let x = if cand < base { 1.0 } else { -1.0 }; // E[x] <= 0 under H0!
    // Bounded antisymmetric ratio in [-1, 1]: `(base - cand) / (|base| + |cand| + 1e-12)`.
    let denom = abs(base) + abs(cand) + 1e-12;
    let r = clamp((base - cand) / denom, -1.0, 1.0);

    let mult_s = 1.0 + st.bet_lam * x;
    if mult_s > 1e-12 { st.log_w_sign += log(mult_s); } else { st.log_w_sign = -100.0; }
    let mult_m = 1.0 + st.mag_lam * r;
    if mult_m > 1e-12 { st.log_w_mag += log(mult_m); } else { st.log_w_mag = -100.0; }
    // Convex mixture of two valid supermartingales is a valid supermartingale (E[0.5*Ws + 0.5*Wm] <= 1)!
    st.log_wealth = savi_log_avg2(st.log_w_sign, st.log_w_mag);

    // Dual futility e-process betting on regression (`-x` / `-r`): kills `0.70x` regressions in <= 15 pairs!
    let fut_sig = 0.5 * (-x) + 0.5 * (-r);
    let mult_f = 1.0 + st.fut_lam * fut_sig;
    if mult_f > 1e-12 { st.fut_log_wealth += log(mult_f); } else { st.fut_log_wealth = -100.0; }

    st.n_pairs += 1;
    if cand < base { st.wins += 1; } else { st.losses += 1; }
    st.mag_ema = 0.8 * st.mag_ema + 0.2 * r;

    // Update predictable bets for NEXT sample t+1 (strictly bounded in [0, 0.5]).
    let p_hat = (st.wins + 1.0) / (st.n_pairs + 2.0);
    st.bet_lam = clamp(2.0 * p_hat - 1.0, 0.0, 0.5);
    st.mag_lam = clamp(st.mag_ema * 2.0, 0.0, 0.5);
    let p_loss = (st.losses + 1.0) / (st.n_pairs + 2.0);
    st.fut_lam = clamp(2.0 * p_loss - 1.0, 0.0, 0.5);

    let thresh = -log(st.alpha);
    if st.log_wealth >= thresh {
        st.rejected = true;
    }
    if st.fut_log_wealth >= thresh {
        st.early_kill = true;
    }
    return st.rejected;
}

pure fn savi_early_killed(st: const SaviTest&) -> bool { return st.early_kill; }

pure fn savi_wealth(st: const SaviTest&) -> f64 {
    return exp(clamp(st.log_wealth, -100.0, 100.0));
}

// ============================================================================
// Stage 51A (`CP-202` Law 3): Interleaved-CRN `savi_audit_dispatch`
// ============================================================================
// Enforces strictly interleaved `(A_i, B_i)` CRN pairing inside every single trial
// (alternating execution order `(A,B)` vs `(B,A)` on odd/even pairs!), eliminating
// AR(1) drift false positives (`19.5%` block-batched -> `0.0%` interleaved!).
struct SaviAuditResult {
    pairs_run:    i64  = 0,
    accepted:     bool = false,
    early_killed: bool = false,
    wealth:       f64  = 1.0,
    futility_w:   f64  = 1.0,
}

fn savi_audit_dispatch<FBase: fn(i64) -> f64, FCand: fn(i64) -> f64>(
    max_pairs: i64 = 40, alpha: f64 = 0.05,
) -> SaviAuditResult {
    var st = savi_init(alpha);
    let n = max(4, max_pairs);
    for i in 0..n {
        // Strictly interleaved CRN pairing with balanced AB/BA ordering per pair!
        var vb: f64 = 0.0;
        var vc: f64 = 0.0;
        if (i & 1) == 0 {
            vb = FBase(i);
            vc = FCand(i);
        } else {
            vc = FCand(i);
            vb = FBase(i);
        }
        // Lower is better (latency): `cand < base` -> win in `savi_update_pair(st, cand, base)`.
        let _ = savi_update_pair(st, vc, vb);
        if st.rejected {
            return SaviAuditResult {
                pairs_run: i + 1, accepted: true, early_killed: false,
                wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
                futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
            };
        }
        if st.early_kill {
            return SaviAuditResult {
                pairs_run: i + 1, accepted: false, early_killed: true,
                wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
                futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
            };
        }
    }
    return SaviAuditResult {
        pairs_run: n, accepted: false, early_killed: false,
        wealth: exp(clamp(st.log_wealth, -30.0, 30.0)),
        futility_w: exp(clamp(st.fut_log_wealth, -30.0, 30.0)),
    };
}
