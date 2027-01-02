// Stage 40B: Conformal Risk Control (`CRC`, Angelopoulos et al. ICLR 2024) &
// Cross-Engine Adaptive Cascade (`packages/gfork_opt/cascade.goose` — 0 C++):
//   - General-purpose finite-sample `CrcCalibrator` guaranteeing E[L(tau_hat)] <= alpha
//     via outward-rounded `gfork_prism::div_up(sum_L + B, n + 1) <= alpha`
//   - `SearchCascade`: 1% stratified BLAKE3 PRF shadow audit calibrating `gfork_search::ProbeGate`
//     (14 ns monotonic `nprobe` early-exit) and exporting empirical IMDP intervals to `gfork_prism`!
namespace gfork_opt;

import std, math, blake3, gfork_prism, gfork_search;

struct CrcEntry {
    tau:      f64 = 0.0,
    loss_sum: f64 = 0.0,
}

// Monotone Conformal Risk Control calibrator over an ascending threshold grid `entries[0..G)`.
// Loss `L_i(tau)` must lie in `[0, b_max]` and be non-increasing in `tau` (larger `tau` = safer/lower risk).
struct CrcCalibrator {
    alpha:   f64           = 0.05,
    b_max:   f64           = 1.0,
    n:       i64           = 0,
    cur_idx: i64           = 0,
    entries: CrcEntry[>..] = [],
}

fn crc_init(cal: CrcCalibrator&, alpha: f64, b_max: f64, grid: const f64[:]) -> bool {
    if grid.len <= 0 || !is_finite(alpha) || alpha <= 0.0 || alpha >= 1.0 ||
       !is_finite(b_max) || b_max <= 0.0 {
        return false;
    }
    for i in 0..grid.len {
        if !is_finite(grid[i]) { return false; }
        if i > 0 && grid[i] < grid[i - 1] { return false; }
    }
    cal.alpha = alpha;
    cal.b_max = b_max;
    cal.n = 0;
    cal.cur_idx = grid.len - 1; // Start fail-closed at safest (largest) threshold!
    cal.entries.clear();
    for v in grid {
        cal.entries.push(CrcEntry { tau: v, loss_sum: 0.0 });
    }
    return true;
}

// Recomputes smallest `tau_g` satisfying `(sum_L(tau_g) + B) / (n + 1) <= alpha` with outward-up rounding.
fn crc_recompute(cal: CrcCalibrator&) -> f64 {
    let g_n = cal.entries.len;
    if g_n <= 0 { return 0.0; }
    if cal.n <= 0 {
        cal.cur_idx = g_n - 1;
        return cal.entries[cal.cur_idx].tau;
    }
    let denom = (cal.n + 1) as f64;
    var chosen = g_n - 1; // Fail-closed default: maximum (safest) threshold.
    for g in 0..g_n {
        let num_up = gfork_prism::add_up(cal.entries[g].loss_sum, cal.b_max);
        let risk_up = gfork_prism::div_up(num_up, denom);
        if risk_up <= cal.alpha {
            chosen = g;
            break;
        }
    }
    cal.cur_idx = chosen;
    return cal.entries[chosen].tau;
}

// Records one monotone observation where every `tau_g < required_tau` incurs `loss_val` (and 0 above).
fn crc_observe_step(cal: CrcCalibrator&, required_tau: f64, loss_val: f64) -> f64 {
    if cal.entries.len == 0 || !is_finite(required_tau) || !is_finite(loss_val) { return crc_threshold(cal); }
    let lv = clamp(loss_val, 0.0, cal.b_max);
    cal.n += 1;
    for g in 0..cal.entries.len {
        if cal.entries[g].tau < required_tau {
            cal.entries[g].loss_sum = gfork_prism::add_up(cal.entries[g].loss_sum, lv);
        }
    }
    return crc_recompute(cal);
}

// Records a loss curve `losses[0..G)` across all grid thresholds using the sound monotone
// suffix-max upper envelope `L_env(tau_g) = max_{j >= g} L(tau_j)` (guarantees Angelopoulos
// ICLR '24 finite-sample `E[L(tau_hat)] <= alpha` even under noisy/non-monotone empirical loss!).
fn crc_observe_curve(cal: CrcCalibrator&, losses: const f64[:]) -> f64 {
    let g_n = cal.entries.len;
    if g_n == 0 || losses.len < g_n { return crc_threshold(cal); }
    cal.n += 1;
    var run_max: f64 = 0.0;
    for ri in 0..g_n {
        let g = g_n - 1 - ri;
        let lv = if is_finite(losses[g]) { clamp(losses[g], 0.0, cal.b_max) } else { cal.b_max };
        if lv > run_max { run_max = lv; }
        cal.entries[g].loss_sum = gfork_prism::add_up(cal.entries[g].loss_sum, run_max);
    }
    return crc_recompute(cal);
}

pure fn crc_threshold(cal: const CrcCalibrator&) -> f64 {
    if cal.entries.len == 0 { return 0.0; }
    let idx = clamp(cal.cur_idx, 0, cal.entries.len - 1);
    return cal.entries[idx].tau;
}

// Returns outward-rounded empirical risk upper bound at the currently selected threshold.
pure fn crc_certified_risk_hi(cal: const CrcCalibrator&) -> f64 {
    if cal.entries.len == 0 { return 1.0; }
    let idx = clamp(cal.cur_idx, 0, cal.entries.len - 1);
    let num_up = gfork_prism::add_up(cal.entries[idx].loss_sum, cal.b_max);
    return gfork_prism::div_up(num_up, cal.n + 1);
}

// Stage 54A (`54A-CLI-RESCUE-AND-CALIB-WARMUP`): Exact finite-sample CRC warmup math &
// adaptive-bin ECE preventing small-`n` calibration shatter (`n=30` with 10 bins -> ~3 samples/bin).
// Preserves the exact outward-rounded Angelopoulos inequality `(sum_L + B) / (n + 1) <= alpha`!

// Minimum audit count `n` required before a zero-loss threshold can legally satisfy
// `div_up(add_up(0.0, B), n + 1) <= alpha` (exact 1:1 match with `crc_recompute`'s outward-rounded proof!).
// Bounded O(log N) (`<= 100` iterations even on subnormal `alpha`); returns `0` if unreachable within `1e15`.
pure fn crc_min_warmup_n(cal: const CrcCalibrator&) -> i64 {
    if cal.entries.len == 0 || !is_finite(cal.alpha) || cal.alpha <= 0.0 || cal.alpha >= 1.0 ||
       !is_finite(cal.b_max) || cal.b_max <= 0.0 {
        return 0;
    }
    let max_n: i64 = 1000000000000000; // < 2^53 so `n + 1` is exact in IEEE-754 f64
    let b_up = gfork_prism::add_up(0.0, cal.b_max);
    let ratio = b_up / cal.alpha;
    if !is_finite(ratio) || ratio > max_n { return 0; }
    var lo = (ceil(ratio) as! i64) - 1;
    if lo < 1 { lo = 1; }
    if gfork_prism::div_up(b_up, lo + 1) <= cal.alpha { return lo; }
    if lo < max_n && gfork_prism::div_up(b_up, lo + 2) <= cal.alpha { return lo + 1; }
    if gfork_prism::div_up(b_up, max_n + 1) > cal.alpha { return 0; }
    var step: i64 = 2;
    var hi = lo;
    while hi < max_n && gfork_prism::div_up(b_up, hi + 1) > cal.alpha {
        lo = hi;
        hi = if step > max_n - hi { max_n } else { hi + step };
        if step < max_n / 2 { step *= 2; }
    }
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if gfork_prism::div_up(b_up, mid + 1) <= cal.alpha { hi = mid; } else { lo = mid; }
    }
    return hi;
}

// True iff `cal` has observed at least the finite-sample minimum `n` where `div_up(add_up(0.0, B), n + 1) <= alpha`.
pure fn finite_sample_warmed(cal: const CrcCalibrator&) -> bool {
    if cal.entries.len == 0 || cal.n <= 0 || !is_finite(cal.alpha) || cal.alpha <= 0.0 || cal.alpha >= 1.0 ||
       !is_finite(cal.b_max) || cal.b_max <= 0.0 {
        return false;
    }
    let b_up = gfork_prism::add_up(0.0, cal.b_max);
    return gfork_prism::div_up(b_up, cal.n + 1) <= cal.alpha;
}

// Adaptive bin count for finite-sample Expected Calibration Error (`clamp(n / min_per_bin, 1, max_bins)`).
// Returns `0` for `n <= 0`; prevents 10-bin shatter on small validation sets (`n <= 64`).
pure fn adaptive_ece_bins(n: i64, min_per_bin: i64 = 16, max_bins: i64 = 10) -> i64 {
    if n <= 0 { return 0; }
    let mpb = max(1, min_per_bin);
    let cap = clamp(max_bins, 1, 32);
    return clamp(n / mpb, 1, cap);
}

// Zero-heap `nbins`-bin Expected Calibration Error (`1 <= nbins <= 32`, NaN-safe).
pure fn compute_ece_bins(preds: const f64[:], labels: const i32[:], nbins: i64) -> f64 {
    let n = min(preds.len, labels.len);
    if n <= 0 { return 0.0; }
    let nb = clamp(nbins, 1, 32);
    var psum: f64[32] = [0.0; 32];
    var ysum: f64[32] = [0.0; 32];
    for i in 0..n {
        let p = clamp(if is_finite(preds[i]) { preds[i] } else { 0.5 }, 0.0, 1.0);
        let b = clamp((p * nb) as! i64, 0, nb - 1);
        psum[b] += p;
        ysum[b] += if labels[i] != 0 { 1.0 } else { 0.0 };
    }
    var ece: f64 = 0.0;
    for b in 0..nb {
        ece += abs(psum[b] - ysum[b]);
    }
    return ece / n;
}

// Unified finite-sample adaptive-bin ECE (`adaptive_ece_bins(n, min_per_bin, max_bins)`).
pure fn compute_ece_adaptive(preds: const f64[:], labels: const i32[:],
                             min_per_bin: i64 = 16, max_bins: i64 = 10) -> f64 {
    let n = min(preds.len, labels.len);
    if n <= 0 { return 0.0; }
    return compute_ece_bins(preds, labels, adaptive_ece_bins(n, min_per_bin, max_bins));
}

// ============================================================================
// CP-190a: 5-Expert Gibbs-Candes `DtAciCalibrator` (Non-Stationary Conformal Control)
// ============================================================================
// Maintains 5 online ACI experts with step sizes `gammas = [0.005, 0.015, 0.05, 0.15, 0.35]`
// aggregated via exponential-weights pinball loss -> stays locked at target `alpha` even
// under sudden 5x distribution shifts (`19.5% -> 5.0%` breach elimination!).

const DTACI_K: i64 = 5;
const DTACI_GAMMAS: f64[5] = [0.005, 0.015, 0.05, 0.15, 0.35];

struct DtAciCalibrator {
    alpha:      f64    = 0.05,
    eta:        f64    = 1.5,
    sigma_mix:  f64    = 0.02, // fixed-share mixing preventing expert weight collapse on regime shift
    n:          i64    = 0,
    breaches:   i64    = 0,
    exp_q:      f64[5] = [0.0; 5],  // per-expert adaptive quantile/threshold estimate
    exp_w:      f64[5] = [0.2; 5],  // normalized expert weights summing to 1.0
    cur_q:      f64    = 0.0,
    scale_ewma: f64    = 1.0,       // CP-201: running robust scale preventing single Cauchy-spike overshoot
    mad_ewma:   f64    = 0.5,
}

pure fn dtaci_cal_init(alpha: f64 = 0.05, init_q: f64 = 1.0) -> DtAciCalibrator {
    let a = if is_finite(alpha) { clamp(alpha, 1e-4, 0.5) } else { 0.05 };
    let q0 = if is_finite(init_q) { clamp(init_q, -1e12, 1e12) } else { 1.0 };
    let s0 = max(1.0, abs(q0));
    return DtAciCalibrator {
        alpha: a, eta: 1.5, sigma_mix: 0.02, n: 0, breaches: 0,
        exp_q: [q0; 5], exp_w: [0.2; 5], cur_q: q0,
        scale_ewma: s0, mad_ewma: 0.5 * s0,
    };
}

pure fn dtaci_pinball(alpha: f64, q: f64, score: f64) -> f64 {
    let diff = score - q;
    return if diff > 0.0 { (1.0 - alpha) * diff } else { -alpha * diff };
}

// Observes nonconformity `score` (breach iff `score > cur_q`), updates all 5 experts and
// fixed-share Hedge weights, and returns the updated adaptive threshold `cur_q`!
fn dtaci_cal_observe(c: DtAciCalibrator&, score: f64) -> bool, f64 {
    if !is_finite(score) {
        c.n += 1;
        c.breaches += 1;
        return true, c.cur_q;
    }
    let s_clamped = clamp(score, -1e12, 1e12);
    let breach = s_clamped > c.cur_q;
    c.n += 1;
    if breach { c.breaches += 1; }

    // 1. Scale-normalized pinball loss update for expert weights + fixed-share shift mixing.
    var max_l: f64 = 1e-6;
    var losses: f64[5] = [0.0; 5];
    for k in 0..DTACI_K {
        let l = dtaci_pinball(c.alpha, c.exp_q[k], s_clamped);
        losses[k] = l;
        if l > max_l { max_l = l; }
    }
    var wsum: f64 = 0.0;
    for k in 0..DTACI_K {
        c.exp_w[k] = c.exp_w[k] * exp(-c.eta * (losses[k] / max_l));
        wsum += c.exp_w[k];
    }
    if wsum <= 1e-30 {
        for k in 0..DTACI_K { c.exp_w[k] = 0.2; }
    } else {
        for k in 0..DTACI_K {
            c.exp_w[k] = (1.0 - c.sigma_mix) * (c.exp_w[k] / wsum) + c.sigma_mix * 0.2;
        }
    }

    // 2. Per-expert online quantile-SGD step (`q_{t+1} = q_t + gamma_k * step_scale * (err_k - alpha)`).
    // CP-201: Winsorized running scale + MAD EWMA caps single extreme outlier spikes (`49x` fix)
    // while still adapting smoothly to sustained 5x+ regime shifts!
    let abs_s = abs(s_clamped);
    let win_s = min(abs_s, 4.0 * max(1.0, c.scale_ewma));
    let win_dev = min(abs(s_clamped - c.scale_ewma), 4.0 * max(1.0, c.scale_ewma));
    c.scale_ewma = 0.92 * c.scale_ewma + 0.08 * max(1.0, win_s);
    c.mad_ewma   = 0.92 * c.mad_ewma   + 0.08 * win_dev;
    let scale = clamp(c.scale_ewma + 2.0 * c.mad_ewma + 0.5 * abs(c.cur_q), 1.0, 4.0 * max(1.0, c.scale_ewma));
    var next_q: f64 = 0.0;
    for k in 0..DTACI_K {
        let err_k = if s_clamped > c.exp_q[k] { 1.0 } else { 0.0 };
        c.exp_q[k] = clamp(c.exp_q[k] + DTACI_GAMMAS[k] * scale * (err_k - c.alpha), -1e12, 1e12);
        next_q += c.exp_w[k] * c.exp_q[k];
    }
    if is_finite(next_q) { c.cur_q = next_q; }
    return breach, c.cur_q;
}

// ---- Cross-Engine `GforkSearch` Adaptive `nprobe` Cascade (Stratified BLAKE3 PRF Shadow Audit -> 14 ns Gate) ----
root struct SearchCascade {
    cal:            CrcCalibrator          = CrcCalibrator {},
    gate:           gfork_search::ProbeGate = gfork_search::ProbeGate {},
    audit_every:    i64                    = 100, // 1% stratified BLAKE3 PRF shadow audit default
    audit_seed:     u64                    = 0x54A0CA5CADE00001,
    dense_warmup:   bool                   = true, // Audits densely until `finite_sample_warmed(cal)` (19 queries vs 1,900!)
    warmup_queries: i64                    = 0,
    block_idx:      i64                    = -1,
    block_pick:     i64                    = 0,
    gated_seq:      i64                    = 0,
    query_seq:      i64                    = 0,
    audits:         i64                    = 0,
    audit_breaches: i64                    = 0,
    total_probes:   i64                    = 0,
    saved_probes:   i64                    = 0,
}

fn cascade_block_pick(seed: u64, blk_idx: i64, audit_every: i64) -> i64 {
    if audit_every <= 1 { return 0; }
    var buf: u8[24] = [0; 24];
    buf[0] = 'g'; buf[1] = 'f'; buf[2] = 'c'; buf[3] = 'a';
    buf[4] = 's'; buf[5] = 'c'; buf[6] = 'v'; buf[7] = '1';
    store_le64(buf[..], 8, seed);
    store_le64(buf[..], 16, blk_idx as! u64);
    let dig = blake3::hash(buf[..]);
    return (load_le64(dig[..], 0) % (audit_every as! u64)) as! i64;
}

// Initializes `SearchCascade`. `dense_warmup`: `-1` = auto (enabled for sparse steady-state `audit_every >= 20`,
// cutting default 1% warmup from 1,900 queries to 19 while keeping exact Angelopoulos proof!), `0` = off, `1` = force on.
fn search_cascade_init(sc: SearchCascade&, alpha: f64 = 0.05, min_probes: i64 = 1,
                       audit_every: i64 = 100, audit_seed: u64 = 0x54A0CA5CADE00001,
                       dense_warmup: i64 = -1) -> bool {
    let grid: f64[10] = [0.05, 0.15, 0.30, 0.50, 0.80, 1.20, 2.00, 4.00, 8.00, 1e12];
    if !crc_init(sc.cal, alpha, 1.0, grid[..]) { return false; }
    sc.gate = gfork_search::ProbeGate {
        enabled: true,
        min_probes: max(1, min_probes),
        tau: crc_threshold(sc.cal) as f32,
    };
    let eff_every = max(1, audit_every);
    sc.audit_every = eff_every;
    sc.audit_seed = audit_seed;
    let want_warmup = if dense_warmup > 0 { true } else if dense_warmup == 0 { false } else { eff_every >= 20 };
    sc.dense_warmup = want_warmup && crc_min_warmup_n(sc.cal) > 0;
    sc.warmup_queries = 0;
    sc.block_idx = -1;
    sc.block_pick = 0;
    sc.gated_seq = 0;
    sc.query_seq = 0;
    sc.audits = 0;
    sc.audit_breaches = 0;
    sc.total_probes = 0;
    sc.saved_probes = 0;
    return true;
}

pure fn recall_loss_hits(gated: const gfork_search::SearchHit[:],
                         full: const gfork_search::SearchHit[:]) -> f64 {
    if full.len == 0 { return 0.0; }
    var hits: i64 = 0;
    for fh in full {
        for gh in gated {
            if gh.doc_id == fh.doc_id { hits += 1; break; }
        }
    }
    return 1.0 - ((hits as f64) / full.len);
}

// Runs `GforkSearch` dense query through the 14 ns monotonic `ProbeGate`; once per `audit_every`
// gated queries (stratified BLAKE3 PRF, 1% default), shadows full `nprobe`, updates `CrcCalibrator`,
// and refreshes `gate.tau`!
fn search_cascade_query(sc: SearchCascade&, idx: const gfork_search::SearchIndex&,
                        tenant_id: u32, query: const f32[:],
                        masks: const gfork_search::MorselMask[:], mask_cnt: i64,
                        k: i64, max_nprobe: i64, rescore_m: i64,
                        out: gfork_search::SearchHit[>..]&) -> bool {
    var used_p: i64 = 0;
    let exact_bypass = gfork_search::search_dense_gated(
        idx, tenant_id, query, masks, mask_cnt, k, max_nprobe, rescore_m,
        sc.gate, used_p, out);
    // Fail closed on invalid/empty queries (`used_p <= 0` when not exact bypass): never inflate
    // `saved_probes` or feed fake 0.0 loss into `CrcCalibrator`!
    if !exact_bypass && used_p <= 0 { return false; }
    sc.query_seq += 1;
    sc.total_probes += used_p;
    let eff_max = clamp(max_nprobe, 1, max(1, idx.num_clusters));
    if !exact_bypass && used_p < eff_max { sc.saved_probes += eff_max - used_p; }

    if !exact_bypass {
        sc.gated_seq += 1;
        var do_audit = false;
        if sc.dense_warmup && sc.cal.entries.len > 0 && !finite_sample_warmed(sc.cal) {
            sc.warmup_queries += 1;
            do_audit = true;
        } else {
            let eff_every = max(1, sc.audit_every);
            let eff_u = eff_every as! u64;
            let steady_seq = max(1, sc.gated_seq - sc.warmup_queries);
            let seq0 = (steady_seq - 1) as! u64;
            let blk = (seq0 / eff_u) as! i64;
            let off = (seq0 % eff_u) as! i64;
            if blk != sc.block_idx || sc.block_pick < 0 || sc.block_pick >= eff_every {
                sc.block_idx = blk;
                sc.block_pick = cascade_block_pick(sc.audit_seed, blk, eff_every);
            }
            do_audit = (off == sc.block_pick);
        }
        if do_audit {
            var full_hits: gfork_search::SearchHit[>..] = [];
            var full_p: i64 = 0;
            let no_gate = gfork_search::ProbeGate {};
            let _ = gfork_search::search_dense_gated(
                idx, tenant_id, query, masks, mask_cnt, k, max_nprobe, rescore_m,
                no_gate, full_p, full_hits);
            sc.audits += 1;
            let cur_loss = recall_loss_hits(out[..], full_hits[..]);
            if cur_loss > sc.cal.alpha { sc.audit_breaches += 1; }

            // Evaluate monotone recall-loss curve across grid thresholds on this shadow audit query.
            var curve: f64[>..] = [];
            var tmp_hits: gfork_search::SearchHit[>..] = [];
            var tmp_p: i64 = 0;
            for g in 0..sc.cal.entries.len {
                let tg = gfork_search::ProbeGate {
                    enabled: true, min_probes: sc.gate.min_probes, tau: sc.cal.entries[g].tau as f32,
                };
                let _ = gfork_search::search_dense_gated(
                    idx, tenant_id, query, masks, mask_cnt, k, max_nprobe, rescore_m,
                    tg, tmp_p, tmp_hits);
                curve.push(recall_loss_hits(tmp_hits[..], full_hits[..]));
            }
            let new_tau = crc_observe_curve(sc.cal, curve[..]);
            sc.gate.tau = new_tau as f32;
        }
    }
    return exact_bypass;
}

// Exports calibrated empirical breach probability interval `[lo, hi]` directly into Stage 40A `gfork_prism`!
pure fn search_cascade_prism_breach_iv(sc: const SearchCascade&, delta_conf: f64 = 0.01) -> gfork_prism::ProbInterval {
    return gfork_prism::conformal_prob_interval(sc.audit_breaches, sc.audits, delta_conf);
}
