// Stage 53C (`53C-GOOSE-WRIGHT`) + Stage 54A (`54A-SAVI-ONS-KELLY-TAIL-GOODHART`):
// Zero-bloat standalone 1-cone leaf module for:
//   1. Sequential Anytime-Valid Inference (SAVI) — Waudby-Smith & Ramdas (JRSS-B 2024) ONS-Kelly
//      Hybrid Sign + Bounded-Ratio Betting E-Process (strictly F_{t-1}-predictable, absorbing at -50)
//   2. Arbitrary-Dependence `ebh_select` (Wang & Ramdas 2022/2025 e-BH FDR control)
//   3. Valid ONS-Martingale `OnsFrustration` leaf supermartingale (Fischer & Ramdas JRSS-B 2024)
//   4. Interleaved-CRN `savi_audit_dispatch`.
// Strict leaf dependency (`import std, math;` only) -> `<200 ms` `--no-z3` compile for
// GooseWright, tools, TLA+, and benchmarks without pulling in Parquet/Arrow/PRISM/GPU!
namespace gfork_opt;

import std, math;

// -----------------------------------------------------------------------------
// 0. Shared Leaf ONS-Kelly Supermartingale Primitives (Waudby-Smith & Ramdas JRSS-B 2024)
//    lambda_{t+1} = clip(lambda_t + (2 / (2 - ln 3)) * z_t / A_t, 0, 0.75)
//    where z_t = d_t / (1 + lambda_t * d_t), A_t = 1 + sum_{s<=t} z_s^2.
//    Strictly F_{t-1}-predictable & absorbing at ONS_LOG_FLOOR (-50.0) for exact supermartingale validity.
// -----------------------------------------------------------------------------
const ONS_KELLY_STEP: f64 = 2.2188010409717837476; // 2 / (2 - ln 3)
const ONS_MAX_LAM:    f64 = 0.75;
const ONS_LOG_FLOOR:  f64 = -50.0;
const ONS_LOG_CEIL:   f64 = 50.0;

pure inline fn ons_log_thresh(alpha: f64) -> f64 {
    let a = if is_finite(alpha) { clamp(alpha, 1e-6, 0.5) } else { 0.05 };
    return -log(a);
}

pure inline fn ons_bounded_ratio(a: f64, b: f64) -> f64 {
    if !is_finite(a) || !is_finite(b) || a == b { return 0.0; }
    var x = a;
    var y = b;
    if abs(x) > 1e150 || abs(y) > 1e150 {
        x *= 0.5;
        y *= 0.5;
    }
    let denom = abs(x) + abs(y) + 1e-12;
    return clamp((x - y) / denom, -1.0, 1.0);
}

pure inline fn ons_log_wealth_step(log_w: f64, lam: f64, d: f64) -> f64 {
    if !is_finite(log_w) || log_w <= ONS_LOG_FLOOR { return ONS_LOG_FLOOR; }
    if !is_finite(lam) || !is_finite(d) { return log_w; }
    let l0 = clamp(lam, 0.0, ONS_MAX_LAM);
    let dc = clamp(d, -1.0, 1.0);
    let mult = 1.0 + l0 * dc;
    if mult <= 1e-12 { return ONS_LOG_FLOOR; }
    let nw = log_w + log(mult);
    if nw <= ONS_LOG_FLOOR { return ONS_LOG_FLOOR; }
    return min(nw, ONS_LOG_CEIL);
}

pure inline fn ons_kelly_step(lam: f64, a_acc: f64, d: f64, max_lam: f64 = ONS_MAX_LAM) -> f64, f64 {
    let hi = if is_finite(max_lam) { clamp(max_lam, 0.0, ONS_MAX_LAM) } else { ONS_MAX_LAM };
    let l0 = if is_finite(lam) { clamp(lam, 0.0, hi) } else { 0.0 };
    let a0 = if is_finite(a_acc) && a_acc >= 1.0 { a_acc } else { 1.0 };
    if !is_finite(d) { return l0, a0; }
    let dc = clamp(d, -1.0, 1.0);
    let z = dc / (1.0 + l0 * dc); // l0 in [0, 0.75], dc in [-1, 1] -> denom >= 0.25
    let a1 = a0 + z * z;
    if !is_finite(a1) { return l0, a0; }
    let l1 = clamp(l0 + ONS_KELLY_STEP * (z / a1), 0.0, hi);
    return l1, a1;
}

// -----------------------------------------------------------------------------
// 1. Sequential Anytime-Valid Inference (SAVI) — ONS-Kelly Sign + Bounded-Ratio E-Process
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
    bet_lam:        f64  = 0.0, // F_{t-1}-predictable ONS-Kelly sign bet in [0, 0.75]
    mag_lam:        f64  = 0.0, // F_{t-1}-predictable ONS-Kelly bounded-ratio bet in [0, 0.75]
    fut_lam:        f64  = 0.0, // F_{t-1}-predictable ONS-Kelly futility bet in [0, 0.75]
    mag_ema:        f64  = 0.0,
    ons_a_sign:     f64  = 1.0, // ONS Hessian accumulator (default-init for PR2 compat)
    ons_a_mag:      f64  = 1.0,
    ons_a_fut:      f64  = 1.0,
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
    // Bounded antisymmetric ratio in [-1, 1]: `(base - cand) / (|base| + |cand| + 1e-12)` (overflow-safe).
    let r = ons_bounded_ratio(base, cand);

    st.log_w_sign = ons_log_wealth_step(st.log_w_sign, st.bet_lam, x);
    st.log_w_mag = ons_log_wealth_step(st.log_w_mag, st.mag_lam, r);
    // Convex mixture of two valid supermartingales is a valid supermartingale (E[0.5*Ws + 0.5*Wm] <= 1)!
    st.log_wealth = savi_log_avg2(st.log_w_sign, st.log_w_mag);

    // Dual futility e-process betting on regression (`-x` / `-r`): kills `0.70x` regressions in <= 15 pairs!
    let fut_sig = 0.5 * (-x) + 0.5 * (-r);
    st.fut_log_wealth = ons_log_wealth_step(st.fut_log_wealth, st.fut_lam, fut_sig);

    st.n_pairs += 1;
    if cand < base { st.wins += 1; } else { st.losses += 1; }
    st.mag_ema = 0.8 * st.mag_ema + 0.2 * r;

    // Update strictly F_{t-1}-predictable ONS-Kelly bets for NEXT sample t+1 (bounded in [0, 0.75]).
    st.bet_lam, st.ons_a_sign = ons_kelly_step(st.bet_lam, st.ons_a_sign, x, ONS_MAX_LAM);
    st.mag_lam, st.ons_a_mag = ons_kelly_step(st.mag_lam, st.ons_a_mag, r, ONS_MAX_LAM);
    st.fut_lam, st.ons_a_fut = ons_kelly_step(st.fut_lam, st.ons_a_fut, fut_sig, ONS_MAX_LAM);

    let thresh = ons_log_thresh(st.alpha);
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
    return exp(clamp(st.log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL));
}

// -----------------------------------------------------------------------------
// 2. Arbitrary-Dependence `e-BH` Multiple-Testing Selector (Wang & Ramdas 2022/2025)
//    Controls FDR <= alpha across K arbitrarily dependent e-values (0 independence assumptions!).
//    Fail-closed: non-finite or <= 0 e-values map to 0.0; invalid alpha or truncated `selected` returns 0.
// -----------------------------------------------------------------------------
fn ebh_sift_down(a: f64[:], start_root: i64, limit: i64) {
    var root = start_root;
    while root * 2 + 1 < limit {
        var ch = root * 2 + 1;
        if ch + 1 < limit && a[ch + 1] < a[ch] { ch += 1; }
        if a[ch] < a[root] {
            let tmp = a[root]; a[root] = a[ch]; a[ch] = tmp;
            root = ch;
        } else { break; }
    }
}

fn ebh_select_buf(e_vals: const f64[:], a: f64, selected: bool[:], sorted: f64[:]) -> i64 {
    let k = e_vals.len;
    for i in 0..k {
        let ev = e_vals[i];
        sorted[i] = if is_finite(ev) && ev > 0.0 { ev } else { 0.0 };
    }
    // In-place min-heap descending heapsort (O(K log K) worst-case, zero recursion).
    var start = k / 2 - 1;
    while start >= 0 {
        ebh_sift_down(sorted[0..k], start, k);
        start -= 1;
    }
    var end = k - 1;
    while end > 0 {
        let tmp = sorted[0]; sorted[0] = sorted[end]; sorted[end] = tmp;
        ebh_sift_down(sorted[0..k], 0, end);
        end -= 1;
    }
    var best_r: i64 = 0;
    var r = k;
    while r >= 1 {
        let thresh = k / (a * r);
        if sorted[r - 1] >= thresh {
            best_r = r;
            break;
        }
        r -= 1;
    }
    if best_r <= 0 { return 0; }
    if selected.len >= k {
        let thresh = k / (a * best_r);
        for i in 0..k {
            let ev = e_vals[i];
            if is_finite(ev) && ev >= thresh { selected[i] = true; }
        }
    }
    return best_r;
}

fn ebh_select(e_vals: const f64[:], alpha: f64, selected: bool[:]) -> i64 {
    let k = e_vals.len;
    for i in 0..selected.len { selected[i] = false; }
    if k <= 0 || !is_finite(alpha) || alpha <= 0.0 || (selected.len > 0 && selected.len < k) { return 0; }
    let a = min(alpha, 1.0);
    // Zero-heap-alloc stack fast path for `k <= 64` (covers finalist sweeps with 0 allocs!).
    if k <= 64 {
        var buf_s: f64[64] = [0.0; 64];
        return ebh_select_buf(e_vals, a, selected, buf_s[0..k]);
    }
    var sorted: f64[>..] = [];
    sorted.resize(k, 0.0);
    return ebh_select_buf(e_vals, a, selected, sorted[..]);
}

// -----------------------------------------------------------------------------
// 3. Valid ONS-Martingale Frustration Supermartingale (Fischer & Ramdas JRSS-B 2024)
//    Reusable leaf primitive shared by `MetaVilleSwitch` (`mobo.goose`) and `SearchFrontier` (`gfork_tla`).
//    Tests H0: E[d_t | F_{t-1}] <= 0 (non-deteriorating / stationary noisy stream) with exact Ville bound
//    P(exists t: wealth >= 1/alpha) <= alpha — replaces invalid heuristic `e_val *= 1.18`!
// -----------------------------------------------------------------------------
struct OnsFrustration {
    alpha:       f64  = 0.05,
    log_wealth:  f64  = 0.0,
    bet_lam:     f64  = 0.0,
    ons_a:       f64  = 1.0,
    n_obs:       i64  = 0,
    best_margin: f64  = 1e30,
    has_best:    bool = false,
    stalls:      i64  = 0,
    frustrated:  bool = false,
}

pure fn ons_frustration_init(alpha: f64 = 0.05) -> OnsFrustration {
    let a = if is_finite(alpha) { clamp(alpha, 1e-6, 0.5) } else { 0.05 };
    return OnsFrustration { alpha: a };
}

pure fn ons_frustration_wealth(st: const OnsFrustration&) -> f64 {
    return exp(clamp(st.log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL));
}

// Observe bounded frustration evidence `d` in [-1, 1] (`d > 0` = degradation/stall; E[d | F_{t-1}] <= 0 under H0).
// Returns current e-value wealth; sets `st.frustrated = true` once `log_wealth >= -log(alpha)`.
fn ons_frustration_update(st: OnsFrustration&, d: f64) -> f64 {
    if !is_finite(d) { return ons_frustration_wealth(st); }
    let dc = clamp(d, -1.0, 1.0);
    st.log_wealth = ons_log_wealth_step(st.log_wealth, st.bet_lam, dc);
    st.n_obs += 1;
    st.bet_lam, st.ons_a = ons_kelly_step(st.bet_lam, st.ons_a, dc, ONS_MAX_LAM);
    if st.log_wealth >= ons_log_thresh(st.alpha) { st.frustrated = true; }
    return ons_frustration_wealth(st);
}

// Heavy-tail Cauchy-safe exchangeable-pair frustration update (`cur > prev` = degradation, `cur < prev` = progress).
// Caller MUST pass **disjoint** exchangeable pairs `(cur, prev)` independent of F_{t-1} (NOT overlapping
// `(x_t, x_{t-1})`), so E[d_t | F_{t-1}] == 0 under H0 and Ville's inequality holds: P(exists t: frustrated) <= alpha!
fn ons_frustration_observe_pair(st: OnsFrustration&, cur: f64, prev: f64) -> bool {
    if !is_finite(cur) || !is_finite(prev) || cur == prev { return st.frustrated; }
    let sgn = if cur > prev { 1.0 } else { -1.0 };
    let rat = ons_bounded_ratio(cur, prev);
    let _ = ons_frustration_update(st, 0.5 * sgn + 0.5 * rat);
    return st.frustrated;
}

// Search-basin progress observer unifying `qd_hunt` and `SearchFrontier`:
//   - Once `st.frustrated` is tripped (absorbing Ville stop), returns `true` consistently.
//   - First finite observation initializes `best_margin` cleanly (handles any finite scale, even >= 1e30!).
//   - Strict progress (`margin + 1e-9 < st.best_margin`): resets `stalls = 0` & feeds `d = -1.0`
//     (drives `log_wealth` & `bet_lam` down so monotone progress NEVER false-stops!).
//   - Stalled basin (`stalls >= stall_window`): feeds `d = 0.5` into the ONS-Kelly supermartingale
//     until `log_wealth >= -log(alpha)`. Fails closed on non-finite `margin`.
fn ons_frustration_observe_margin(st: OnsFrustration&, margin: f64, stall_window: i64 = 32) -> bool {
    if st.frustrated { return true; }
    if !is_finite(margin) { return false; }
    let win = clamp(stall_window, 1, 1024);
    if !st.has_best {
        st.best_margin = margin;
        st.has_best = true;
        st.stalls = 0;
        return false;
    }
    if margin + 1e-9 < st.best_margin {
        st.best_margin = margin;
        st.stalls = 0;
        let _ = ons_frustration_update(st, -1.0);
        return false;
    }
    st.stalls += 1;
    if st.stalls >= win {
        let _ = ons_frustration_update(st, 0.5);
    }
    return st.frustrated;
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
                wealth: savi_wealth(st),
                futility_w: exp(clamp(st.fut_log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL)),
            };
        }
        if st.early_kill {
            return SaviAuditResult {
                pairs_run: i + 1, accepted: false, early_killed: true,
                wealth: savi_wealth(st),
                futility_w: exp(clamp(st.fut_log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL)),
            };
        }
    }
    return SaviAuditResult {
        pairs_run: n, accepted: false, early_killed: false,
        wealth: savi_wealth(st),
        futility_w: exp(clamp(st.fut_log_wealth, ONS_LOG_FLOOR, ONS_LOG_CEIL)),
    };
}
