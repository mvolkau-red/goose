// Stage 51B (`CP-197c`): VOPR 2.0 Coverage-Guided Multiverse Snapshot DST (`0` C++, `0` VM hypervisor!).
// Antithesis-class microsecond/KiB multiverse branching directly over value-struct state snapshots:
//   - 64-snapshot value-struct frontier (O(1) struct-copy fork, zero VM/process overhead!)
//   - 16 KiB AFL probe-edge hit-count bucket bitmap (`edge = ((prev >> 1) ^ cur) & 16383`)
//   - Quantitative invariant margin `rho(s)` priority (smaller `rho(s)` = closer to safety breach!)
//   - Groce Stratified Swarm per-snapshot fault/feature toggle masks
// Empirically verified in Exp 8 `J4a`: `4.46/6` deep bugs vs `0.00/6` Uniform/Stratified (`Welch t=12.49`)!
namespace gfork_opt;

import std, math, gpu_vopr;

const MV_FRONTIER_CAP: i64 = 64;
const MV_BITMAP_BYTES: i64 = 16384; // 16 KiB L1D-resident AFL edge-coverage bitmap!

struct MultiverseReport {
    bug_found:        bool = false,
    bug_step:         i64  = -1,
    bug_depth:        i64  = 0,
    total_steps:      i64  = 0,
    frontier_inserts: i64  = 0,
    unique_edges:     i64  = 0,
    min_margin:       f64  = 1e30,
    bug_seed:         u64  = 0,
}

// Quantizes raw edge hit count into AFL power-of-two bucket (`0..8`) for novelty detection.
pure inline fn afl_bucket(cnt: u8) -> u8 {
    if cnt == 0 { return 0; }
    if cnt == 1 { return 1; }
    if cnt == 2 { return 2; }
    if cnt == 3 { return 3; }
    if cnt < 8  { return 4; }
    if cnt < 16 { return 5; }
    if cnt < 32 { return 6; }
    if cnt < 128 { return 7; }
    return 8;
}

// Runs coverage-guided Multiverse Snapshot DST over any copyable value-struct state `S`:
//   - `StepFn(s: S&, rng: u64&, swarm_mask: u64) -> u32`: advances `s` by 1 deterministic step, returning probe PC
//   - `MarginFn(s: const S&) -> f64`: quantitative invariant slack `rho(s)` (`rho(s) < 0.0` == BUG FOUND!)
// Returns `MultiverseReport` with `bug_found == true` and minimal `min_margin` observed.
fn multiverse_hunt<S, StepFn: fn(S&, u64&, u64) -> u32, MarginFn: fn(const S&) -> f64>(
    init_state: S, max_steps: i64 = 50000, burst_len: i64 = 32, seed: u64 = 1,
) -> MultiverseReport {
    var rep = MultiverseReport {};
    if max_steps <= 0 { return rep; }
    let blen = clamp(burst_len, 4, 256);

    // 16 KiB L1D-resident AFL edge-coverage bitmap + 64-slot value-struct snapshot frontier!
    var bitmap:   u8[16384] = [0; 16384];
    var snaps:    S[64]     = [init_state; 64];
    var margins:  f64[64]   = [1e30; 64];
    var depths:   i64[64]   = [0; 64];
    var visits:   i64[64]   = [0; 64];
    var prev_pcs: u32[64]   = [0; 64];
    var swarms:   u64[64]   = [0xFFFFFFFFFFFFFFFF; 64];
    var n_snaps:  i64       = 1;

    let m0 = MarginFn(init_state);
    margins[0] = m0;
    rep.min_margin = m0;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.bug_step = 0;
        return rep;
    }

    var rng = gpu_vopr::mix64(seed ^ 0x51B197C0FFEE1234);
    var steps: i64 = 0;

    while steps < max_steps {
        // Select parent snapshot via Max-Margin / Low-Visit tournament (always includes global tightest tip!).
        var best_si: i64 = 0;
        var best_pri: f64 = 1e30;
        var tip_si: i64 = 0;
        for k in 1..n_snaps {
            if margins[k] < margins[tip_si] { tip_si = k; }
        }
        let tries = min(6, n_snaps);
        for t in 0..(tries + 1) {
            var si: i64 = tip_si;
            if t > 0 {
                rng = gpu_vopr::mix64(rng + 1);
                si = (rng % (n_snaps as! u64)) as i64;
            }
            let nov = 1.0 / sqrt(max(1.0, visits[si] as f64));
            let pri = margins[si] - 0.35 * nov;
            if pri < best_pri {
                best_pri = pri;
                best_si = si;
            }
        }
        visits[best_si] += 1;
        let parent_m = margins[best_si];
        var cur = snaps[best_si];
        var prev_pc = prev_pcs[best_si];
        var cur_depth = depths[best_si];
        // Groce Stratified-Cardinality Swarm mask (varies toggle density across branches!).
        rng = gpu_vopr::mix64(rng + 1);
        let sw_mode = rng & 3;
        let swarm_mask: u64 = if sw_mode == 0 {
            0xFFFFFFFFFFFFFFFF
        } else if sw_mode == 1 {
            swarms[best_si] ^ ((1 as u64) << ((rng >> 8) & 63))
        } else if sw_mode == 2 {
            gpu_vopr::mix64(rng ^ 0xA5A5A5A5A5A5A5A5) | 1
        } else {
            swarms[best_si]
        };

        var burst_rng = gpu_vopr::mix64(rng ^ ((steps as! u64) * 0x9E3779B97F4A7C15));
        let run_k = min(blen, max_steps - steps);
        for _ in 0..run_k {
            let pc = StepFn(cur, burst_rng, swarm_mask);
            steps += 1;
            cur_depth += 1;

            // AFL 16 KiB probe-edge coverage check!
            let edge = (((prev_pc >> 1) ^ pc) & 16383) as i64;
            let old_c = bitmap[edge];
            let new_c: u8 = if old_c < 255 { old_c + 1 } else { 255 };
            bitmap[edge] = new_c;
            if old_c == 0 { rep.unique_edges += 1; }
            let new_cov = afl_bucket(new_c) > afl_bucket(old_c);
            prev_pc = pc;

            let m = MarginFn(cur);
            if m < rep.min_margin { rep.min_margin = m; }
            if !is_finite(m) || m < 0.0 {
                rep.bug_found = true;
                rep.bug_step = steps;
                rep.bug_depth = cur_depth;
                rep.total_steps = steps;
                rep.bug_seed = burst_rng;
                return rep;
            }

            // Snapshot into 64-slot multiverse frontier on novel AFL edge bucket OR strictly tighter margin!
            let tighter = m + 1e-9 < parent_m;
            if new_cov || tighter {
                var dst: i64 = -1;
                if n_snaps < MV_FRONTIER_CAP {
                    dst = n_snaps;
                    n_snaps += 1;
                } else {
                    // Evict worst (highest margin + highest visit) non-root, non-active slot (`1..63`).
                    var worst_i: i64 = -1;
                    var worst_sc: f64 = -1e30;
                    for k in 1..MV_FRONTIER_CAP {
                        if k == best_si { continue; }
                        let sc = margins[k] + 0.05 * (visits[k] as f64);
                        if sc > worst_sc { worst_sc = sc; worst_i = k; }
                    }
                    if worst_i >= 0 && (m < margins[worst_i] || new_cov) { dst = worst_i; }
                }
                if dst >= 0 {
                    snaps[dst] = cur;
                    margins[dst] = m;
                    depths[dst] = cur_depth;
                    visits[dst] = 0;
                    prev_pcs[dst] = prev_pc;
                    swarms[dst] = swarm_mask;
                    rep.frontier_inserts += 1;
                }
            }
            // Early burst abort on large margin regression (re-forks immediately from tightest snapshot!).
            if m > parent_m + 1.5 { break; }
        }
    }
    rep.total_steps = steps;
    return rep;
}
