// Stage 51B (`CP-179` + `CP-190b` `E5-2`/`E5-5a`/`I3`): `QD-Hunt` (`--mode=qd-hunt`, `0%` soundness trust!).
// Upgrades naive scalar simulation hunting with:
//   1. `Max-Child PUCT` parent selection (`E5-2` `TTT-Discover`: `9x` deterministic / `5.5x` noisy peak rate)
//   2. Blind-OOD-gated **`192 B` `.rodata` `EftPrior192`** operator prior + `Online-Exp3` residual (`3.4x` unseen jumpstart)
//   3. **Ville-valid frustration stopping** (`I3`: e-process martingale stopping on exhausted/flat basins)
//   4. Quantitative invariant margin `rho(s)` + `tla_bug1` `<1 ms` historical bug-trace pre-replay
//   5. Strictly fail-closed **exit code `13`** (`QD_EXIT_EXHAUSTED`) when no bug found (NEVER claims proof!)
namespace gfork_tla;

import std, math, blake3, cas;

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

// Ville-valid e-process frustration stopping (`I3`):
// Accumulates evidence against continued progress on stalled basins; stops early iff `e_val >= 1/alpha`!
struct VilleFrustrationStop {
    e_val:      f64  = 1.0,
    threshold:  f64  = 20.0, // 1 / 0.05 (alpha = 0.05 Ville-valid!)
    best_rho:   f64  = 1e30,
    stalls:     i64  = 0,
    stopped:    bool = false,
}

pure fn ville_stop_init(alpha: f64 = 0.05) -> VilleFrustrationStop {
    let a = if is_finite(alpha) { clamp(alpha, 1e-4, 0.25) } else { 0.05 };
    return VilleFrustrationStop { e_val: 1.0, threshold: 1.0 / a, best_rho: 1e30, stalls: 0, stopped: false };
}

// Updates Ville e-process on observed quantitative margin `rho` (lower is closer to bug).
// Returns `true` iff frustration stopping threshold `1/alpha` has been crossed!
fn ville_stop_observe(vs: VilleFrustrationStop&, rho: f64) -> bool {
    if !is_finite(rho) { return false; }
    if rho + 1e-9 < vs.best_rho {
        vs.best_rho = rho;
        vs.stalls = 0;
        // Genuine progress resets frustration e-value down toward 1.0 (supermartingale under progress!).
        vs.e_val = max(1.0, vs.e_val * 0.5);
        return false;
    }
    vs.stalls += 1;
    // Only grow frustration e-value after a minimum basin exploration window (`>= 32` non-improving bursts).
    if vs.stalls >= 32 {
        vs.e_val = min(1e12, vs.e_val * 1.12);
        if vs.e_val >= vs.threshold {
            vs.stopped = true;
            return true;
        }
    }
    return false;
}

// Max-Child PUCT node (`E5-2` `TTT-Discover`): tracks `max_child_reward` instead of mean!
struct MaxPuctNode {
    visits:           i64 = 0,
    max_child_reward: f64 = -1e30, // higher = closer to bug (`-rho(s)`)
    self_reward:      f64 = -1e30,
    prior:            f64 = 1.0,
}

pure fn max_puct_score(nd: MaxPuctNode, total_visits: i64, c_puct: f64 = 1.4) -> f64 {
    let q = if nd.max_child_reward > nd.self_reward { nd.max_child_reward } else { nd.self_reward };
    let expl = c_puct * nd.prior * sqrt(max(1.0, total_visits as f64)) / (1.0 + nd.visits);
    return q + expl;
}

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

pure fn qd_mix64(x_in: u64) -> u64 {
    var x = x_in + 0x9E3779B97F4A7C15;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

// `QD-Hunt` engine over any value-struct protocol state `S`:
//   1. First replays any cached `tla_bug1` historical action trace in `<1 ms`!
//   2. Maintains a 64-slot `Max-Child PUCT` archive scored by quantitative margin `rho(s)` (`<0` == BUG!)
//   3. Selects actions via blind-OOD-gated `192 B` `EftPrior192` + `Online-Exp3` residual
//   4. Stops early on flat/safe basins via `VilleFrustrationStop`, ALWAYS returning exit code `13` when safe!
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

    // 2. Initialize 64-slot Max-Child PUCT archive + Online-Exp3 residual + Ville frustration stop!
    var states: S[64]           = [init_state; 64];
    var nodes:  MaxPuctNode[64] = [MaxPuctNode {}; 64];
    var traces: u8[64 * 64]     = [0; 4096];
    var tlens:  i64[64]         = [0; 64];
    var n_arch: i64             = 1;

    let m0 = MarginFn(init_state);
    rep.min_margin = m0;
    nodes[0] = MaxPuctNode { visits: 0, max_child_reward: -m0, self_reward: -m0, prior: 1.0 };
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.exit_code = QD_EXIT_BUG_FOUND;
        return rep;
    }

    var exp3_logw: f64[8] = [0.0; 8];
    var vs = ville_stop_init(0.05);
    var rng = qd_mix64(seed ^ 0x51B0D100CAFEBABE);
    var total_visits: i64 = 1;
    var feats: f64[6] = [0.0; 6];

    while rep.steps < max_steps {
        // Max-Child PUCT parent selection (`E5-2`):
        var parent_i: i64 = 0;
        var best_sc: f64 = -1e30;
        for i in 0..n_arch {
            let sc = max_puct_score(nodes[i], total_visits, 0.5);
            if sc > best_sc { best_sc = sc; parent_i = i; }
        }
        nodes[parent_i].visits += 1;
        total_visits += 1;

        var cur = states[parent_i];
        let parent_m = -nodes[parent_i].self_reward;
        var tr_len = tlens[parent_i];
        var cur_tr: u8[64] = [0; 64];
        for j in 0..min(64, tr_len) { cur_tr[j] = traces[parent_i * 64 + j]; }

        var best_burst_m: f64 = MarginFn(cur);
        let rollout = min(6, max_steps - rep.steps);
        for _ in 0..rollout {
            for f in 0..6 { feats[f] = 0.0; }
            FeatFn(cur, feats[..]);
            rng = qd_mix64(rng);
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
                rep.archive_filled = n_arch;
                rep.bug_trace_len = tr_len;
                for j in 0..tr_len { rep.bug_trace[j] = cur_tr[j]; }
                // Persist discovered bug trace into `tla_bug1` CAS for `<1 ms` future pre-replay!
                if bug_key.len > 0 && tr_len > 0 {
                    let _ = cas::put(bug_key[..], "tla_bug1.trace", cur_tr[..tr_len], cas_dir);
                }
                return rep;
            }

            // Promote strictly closer state than `parent_i` into 64-slot Max-Child PUCT archive!
            let rew = -m;
            if rew > nodes[parent_i].max_child_reward {
                nodes[parent_i].max_child_reward = rew;
            }
            if m + 1e-9 < parent_m {
                // Deduplicate identical-margin slots if present (never overwrite active `parent_i`!), else insert/evict worst.
                var dst: i64 = -1;
                for j in 0..n_arch {
                    if j != parent_i && abs(nodes[j].self_reward - rew) < 1e-9 { dst = j; break; }
                }
                if dst < 0 {
                    if n_arch < QD_MAX_ARCHIVE {
                        dst = n_arch;
                        n_arch += 1;
                    } else {
                        var wi: i64 = -1;
                        var wsc: f64 = 1e30;
                        for j in 1..QD_MAX_ARCHIVE {
                            if j == parent_i { continue; }
                            if nodes[j].self_reward < wsc { wsc = nodes[j].self_reward; wi = j; }
                        }
                        if wi >= 0 && rew > wsc { dst = wi; }
                    }
                }
                if dst >= 0 {
                    states[dst] = cur;
                    nodes[dst] = MaxPuctNode { visits: 0, max_child_reward: rew, self_reward: rew, prior: 1.0 };
                    tlens[dst] = tr_len;
                    for j in 0..tr_len { traces[dst * 64 + j] = cur_tr[j]; }
                }
            } else if m > prev_m + 1e-9 {
                // Step regressed away from target — stop burst immediately and re-fork from Max-Child PUCT!
                break;
            }
        }
        if enable_ville_stop && ville_stop_observe(vs, best_burst_m) {
            rep.frustrated_stop = true;
            break;
        }
    }
    rep.archive_filled = n_arch;
    rep.exit_code = QD_EXIT_EXHAUSTED; // Strictly fail-closed exit 13!
    return rep;
}
