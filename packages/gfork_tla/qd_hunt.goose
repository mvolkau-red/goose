// Stage 51B (`CP-179` + `CP-190b` `E5-2`/`E5-5a`/`I3`): `QD-Hunt` (`--mode=qd-hunt`, `0%` soundness trust!).
// Upgrades naive scalar simulation hunting with:
//   1. `Max-Child PUCT` parent selection (`E5-2` `TTT-Discover`: `9x` deterministic / `5.5x` noisy peak rate)
//   2. Blind-OOD-gated **`192 B` `.rodata` `EftPrior192`** operator prior + `Online-Exp3` residual (`3.4x` unseen jumpstart)
//   3. **Ville-valid frustration stopping** (`I3`: e-process martingale stopping on exhausted/flat basins)
//   4. Quantitative invariant margin `rho(s)` + `tla_bug1` `<1 ms` historical bug-trace pre-replay
//   5. Strictly fail-closed **exit code `13`** (`QD_EXIT_EXHAUSTED`) when no bug found (NEVER claims proof!)
namespace gfork_tla;

import std, math, blake3, cas, gfork_opt;

const QD_EXIT_BUG_FOUND:  i64 = 1;
const QD_EXIT_EXHAUSTED:  i64 = 13; // Fail-closed: bounded hunt exhausted without finding a bug (NOT a proof!)

const QD_MAX_ARMS:        i64 = 8;
const QD_MAX_ARCHIVE:     i64 = 64;

// Exact 192-byte `.rodata` EFT linear operator prior (8 operator arms x 6 state features = 48 `f32` = 192 B!).
struct EftPrior192 {
    w: f32[48] = [0.0; 48],
}

#assert sizeof<EftPrior192> == 192, "EftPrior192 must be exact 192 bytes (.rodata prior)";

// Default distilled `.rodata` EFT operator prior favoring high-leverage protocol transitions
// (failover/timeout/partition/recovery/quorum-step arms).
const DEFAULT_EFT_PRIOR: EftPrior192 = EftPrior192 {
    w: [
        0.25,  0.10, -0.05,  0.15,  0.00,  0.05, // arm 0
        0.10,  0.35,  0.10, -0.05,  0.15,  0.00, // arm 1
       -0.05,  0.15,  0.40,  0.10,  0.05,  0.10, // arm 2
        0.15, -0.05,  0.10,  0.45,  0.20,  0.05, // arm 3
        0.05,  0.10,  0.20,  0.15,  0.40,  0.10, // arm 4
        0.00,  0.05,  0.15,  0.20,  0.15,  0.45, // arm 5
        0.10,  0.10,  0.05,  0.10,  0.25,  0.20, // arm 6
        0.05,  0.00,  0.10,  0.15,  0.10,  0.30, // arm 7
    ],
};

// Blind-OOD-gated operator logit scoring from `EftPrior192` + `Online-Exp3` residual weights.
// When `ood_dist > ood_thresh`, smoothly falls back to uniform prior (zero negative transfer on OOD specs!).
pure fn eft_select_arm(prior: const EftPrior192&, exp3_logw: const f64[:], n_arms: i64,
                       feats: const f64[:], ood_dist: f64, ood_thresh: f64, u01: f64) -> i64 {
    let k = clamp(n_arms, 1, QD_MAX_ARMS);
    let prior_gain = if is_finite(ood_dist) && ood_dist <= ood_thresh { 1.0 } else { 0.0 };
    var logits: f64[8] = [0.0; 8];
    var mx: f64 = -1e30;
    let nf = min(6, feats.len);
    for a in 0..k {
        var s: f64 = if a < exp3_logw.len && is_finite(exp3_logw[a]) { exp3_logw[a] } else { 0.0 };
        if prior_gain > 0.0 {
            let base = a * 6;
            for f in 0..nf {
                if is_finite(feats[f]) { s += prior_gain * (prior.w[base + f] as f64) * feats[f]; }
            }
        }
        logits[a] = clamp(s, -20.0, 20.0);
        if logits[a] > mx { mx = logits[a]; }
    }
    var sum_e: f64 = 0.0;
    var probs: f64[8] = [0.0; 8];
    for a in 0..k {
        probs[a] = exp(logits[a] - mx);
        sum_e += probs[a];
    }
    if !(sum_e > 0.0) || !is_finite(sum_e) { return 0; }
    let target = clamp(u01, 0.0, 0.999999) * sum_e;
    var acc: f64 = 0.0;
    for a in 0..k {
        acc += probs[a];
        if acc >= target { return a; }
    }
    return k - 1;
}

// Stage 55A (`55A-FRONTIER-4TO1-FUSION`): `qd_hunt_run` collapses its 64-slot Max-Child PUCT archive
// and frustration stopping directly onto unified `gfork_opt::SearchFrontier` (`FRONTIER_PICK_PUCT`)
// + leaf `gfork_opt::OnsFrustration` (deleting the ad-hoc `e_val *= 1.12` heuristic & duplicate archive!).

struct QdHuntReport {
    bug_found:        bool = false,
    replayed_tla_bug1: bool = false,
    frustrated_stop:  bool = false,
    exit_code:        i64  = QD_EXIT_EXHAUSTED, // strictly 13 unless bug found!
    steps:            i64  = 0,
    min_margin:       f64  = 1e30,
    archive_filled:   i64  = 0,
    bug_trace_len:    i64  = 0,
    bug_trace:        u8[64] = [0; 64],
}

pure inline fn qd_margin_bucket(m: f64) -> u64 {
    let am = abs(m);
    if am < 1e9 {
        return (((m * 1e9) as! i64) + 1000000000000000000) as! u64;
    }
    let sign_bit: u64 = if m < 0.0 { (1 as u64) << 62 } else { 0 };
    let log_b = (log(am) * 1e12) as! u64;
    return ((1 as u64) << 63) | sign_bit | (log_b & 0x3FFFFFFFFFFFFFFF);
}

// `QD-Hunt` engine over any value-struct protocol state `S`:
//   1. First replays any cached `tla_bug1` historical action trace in `<1 ms`!
//   2. Maintains a unified 64-slot `gfork_opt::SearchFrontier` (`FRONTIER_PICK_PUCT`) scored by `rho(s)` (`<0` == BUG!)
//   3. Selects actions via blind-OOD-gated `192 B` `EftPrior192` + `Online-Exp3` residual
//   4. Stops early on flat/safe basins via leaf `gfork_opt::OnsFrustration`, ALWAYS returning exit code `13` when safe!
fn qd_hunt_run<S, StepFn: fn(S&, i64) -> bool, MarginFn: fn(const S&) -> f64, FeatFn: fn(const S&, f64[:])>(
    init_state: S, n_arms: i64, max_steps: i64 = 10000, seed: u64 = 1,
    spec_tag: const u8[:] = "", cas_dir: const u8[:] = "",
    ood_dist: f64 = 0.0, ood_thresh: f64 = 2.0, enable_ville_stop: bool = true,
) -> QdHuntReport {
    var rep = QdHuntReport {};
    let k_arms = clamp(n_arms, 1, QD_MAX_ARMS);
    if max_steps <= 0 { return rep; }

    // 1. `<1 ms` historical `tla_bug1` pre-replay check (if `spec_tag` is set)!
    var bug_key: u8[>..] = [];
    if spec_tag.len > 0 {
        var kin: u8[>..] = [];
        format(kin, "tla_bug1.v1|", spec_tag);
        blake3::hash_hex(kin[..], bug_key);
        var saved_tr: u8[>..] = [];
        if cas::get(bug_key[..], "tla_bug1.trace", saved_tr, cas_dir) && saved_tr.len > 0 {
            var cur = init_state;
            let rep_lim = min(saved_tr.len, max_steps);
            for step_i in 0..rep_lim {
                let arm = (saved_tr[step_i] as i64) % k_arms;
                let _ = StepFn(cur, arm);
                rep.steps += 1;
                let m = MarginFn(cur);
                if m < rep.min_margin { rep.min_margin = m; }
                if !is_finite(m) || m < 0.0 {
                    rep.bug_found = true;
                    rep.replayed_tla_bug1 = true;
                    rep.exit_code = QD_EXIT_BUG_FOUND;
                    rep.bug_trace_len = min(64, step_i + 1);
                    for j in 0..rep.bug_trace_len { rep.bug_trace[j] = saved_tr[j]; }
                    return rep;
                }
            }
        }
    }

    // 2. Initialize unified 64-slot `gfork_opt::SearchFrontier` (Max-Child PUCT + leaf `OnsFrustration`)!
    var states: S[64]       = [init_state; 64];
    var traces: u8[64 * 64] = [0; 4096];
    var tlens:  i64[64]     = [0; 64];
    var front = gfork_opt::SearchFrontier {};
    gfork_opt::frontier_init(front, QD_MAX_ARCHIVE, seed ^ 0x51B0D100CAFEBABE, 0.05);

    let m0 = MarginFn(init_state);
    rep.min_margin = m0;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.exit_code = QD_EXIT_BUG_FOUND;
        return rep;
    }
    let _ = gfork_opt::frontier_upsert(front, gfork_opt::FrontierSlot {
        gid: 0, fitness: m0, max_child_fit: m0, prior: 1.0, cell_key: qd_margin_bucket(m0), ..
    }, true);

    var exp3_logw: f64[8] = [0.0; 8];
    var rng = mix64(seed ^ 0x51B0D100CAFEBABE);
    var feats: f64[6] = [0.0; 6];

    while rep.steps < max_steps {
        let parent_i = gfork_opt::frontier_pick_parent(front, gfork_opt::FRONTIER_PICK_PUCT, 0.5);
        if parent_i < 0 { break; }

        var cur = states[parent_i];
        let parent_m = front.slots[parent_i].fitness;
        var tr_len = tlens[parent_i];
        var cur_tr: u8[64] = [0; 64];
        for j in 0..min(64, tr_len) { cur_tr[j] = traces[parent_i * 64 + j]; }

        var best_burst_m: f64 = MarginFn(cur);
        let rollout = min(6, max_steps - rep.steps);
        for _ in 0..rollout {
            for f in 0..6 { feats[f] = 0.0; }
            FeatFn(cur, feats[..]);
            rng = mix64(rng + 0x9E3779B97F4A7C15);
            let u01 = ((rng >> 11) as f64) * (1.0 / 9007199254740992.0);
            let arm = eft_select_arm(DEFAULT_EFT_PRIOR, exp3_logw[..], k_arms, feats[..], ood_dist, ood_thresh, u01);
            let prev_m = MarginFn(cur);
            let moved = StepFn(cur, arm);
            rep.steps += 1;
            if tr_len < 64 { cur_tr[tr_len] = arm as! u8; tr_len += 1; }
            if !moved { continue; }
            let m = MarginFn(cur);
            if m < best_burst_m { best_burst_m = m; }
            if m < rep.min_margin { rep.min_margin = m; }

            // Online-Exp3 residual reward update (`+` when margin tightens toward 0!).
            let gain = clamp(prev_m - m, -2.0, 2.0);
            exp3_logw[arm] = clamp(exp3_logw[arm] + 0.15 * gain, -6.0, 6.0);

            if !is_finite(m) || m < 0.0 {
                rep.bug_found = true;
                rep.exit_code = QD_EXIT_BUG_FOUND;
                rep.archive_filled = front.len;
                rep.bug_trace_len = tr_len;
                for j in 0..tr_len { rep.bug_trace[j] = cur_tr[j]; }
                if bug_key.len > 0 && tr_len > 0 {
                    let _ = cas::put(bug_key[..], "tla_bug1.trace", cur_tr[..tr_len], cas_dir);
                }
                return rep;
            }

            if m + 1e-9 < parent_m {
                // 1e-9-resolution margin bucket deduplicates identical-margin slots without clobbering `parent_i`/root!
                let ck = qd_margin_bucket(m);
                let dst = gfork_opt::frontier_upsert(front, gfork_opt::FrontierSlot {
                    fitness: m, max_child_fit: m, prior: 1.0, cell_key: ck, ..
                }, true, parent_i, false, 0.0);
                if dst >= 0 {
                    states[dst] = cur;
                    front.slots[dst].gid = dst;
                    tlens[dst] = tr_len;
                    for j in 0..tr_len { traces[dst * 64 + j] = cur_tr[j]; }
                }
            } else {
                if m < front.slots[parent_i].max_child_fit {
                    front.slots[parent_i].max_child_fit = m;
                }
                if m > prev_m + 1e-9 { break; }
            }
        }
        if enable_ville_stop && gfork_opt::frontier_observe_frustration(front, best_burst_m, 32) {
            rep.frustrated_stop = true;
            break;
        }
    }
    rep.archive_filled = front.len;
    rep.exit_code = QD_EXIT_EXHAUSTED; // Strictly fail-closed exit 13!
    return rep;
}
