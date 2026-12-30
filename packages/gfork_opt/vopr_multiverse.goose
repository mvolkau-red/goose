// Stage 51B (`CP-197c`): VOPR 2.0 Coverage-Guided Multiverse Snapshot DST (`0` C++, `0` VM hypervisor!).
// Antithesis-class microsecond/KiB multiverse branching directly over value-struct state snapshots:
//   - 64-snapshot value-struct frontier (O(1) struct-copy fork, zero VM/process overhead!)
//   - 16 KiB AFL probe-edge hit-count bucket bitmap (`edge = ((prev >> 1) ^ cur) & 16383`)
//   - Quantitative invariant margin `rho(s)` priority (smaller `rho(s)` = closer to safety breach!)
//   - Groce Stratified Swarm per-snapshot fault/feature toggle masks
// Empirically verified in Exp 8 `J4a`: `4.46/6` deep bugs vs `0.00/6` Uniform/Stratified (`Welch t=12.49`)!
namespace gfork_opt;

import std, math, sim;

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
    preemptions:      i64  = 0,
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

// Shared parent-selection tournament & eviction slot picker for 64-slot multiverse frontiers.
fn mv_pick_parent(margins: const f64[:], visits: const i64[:], n_snaps: i64, rng: u64&) -> i64 {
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
            rng = mix64(rng + 1);
            si = (rng % (n_snaps as! u64)) as i64;
        }
        let vf: f64 = visits[si];
        let nov = 1.0 / sqrt(max(1.0, vf));
        let pri = margins[si] - 0.35 * nov + 0.02 * vf;
        if pri < best_pri {
            best_pri = pri;
            best_si = si;
        }
    }
    return best_si;
}

fn mv_pick_slot(margins: const f64[:], visits: const i64[:], n_snaps: i64&,
                best_si: i64, m: f64, new_cov: bool) -> i64 {
    if n_snaps < MV_FRONTIER_CAP {
        let dst = n_snaps;
        n_snaps += 1;
        return dst;
    }
    var worst_i: i64 = -1;
    var worst_sc: f64 = -1e30;
    for k in 1..MV_FRONTIER_CAP {
        if k == best_si { continue; }
        let sc = margins[k] + 0.05 * visits[k];
        if sc > worst_sc { worst_sc = sc; worst_i = k; }
    }
    if worst_i >= 0 && (m < margins[worst_i] || new_cov) { return worst_i; }
    return -1;
}

pure inline fn mv_next_swarm(swarms: const u64[:], best_si: i64, rng: u64) -> u64 {
    let sw_mode = rng & 3;
    if sw_mode == 0 { return 0xFFFFFFFFFFFFFFFF; }
    if sw_mode == 1 { return swarms[best_si] ^ ((1 as u64) << ((rng >> 8) & 63)); }
    if sw_mode == 2 { return mix64(rng ^ 0xA5A5A5A5A5A5A5A5) | 1; }
    return swarms[best_si];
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

    var rng = mix64(seed ^ 0x51B197C0FFEE1234);
    var steps: i64 = 0;

    while steps < max_steps {
        let best_si = mv_pick_parent(margins[..], visits[..], n_snaps, rng);
        visits[best_si] += 1;
        let parent_m = margins[best_si];
        var cur = snaps[best_si];
        var prev_pc = prev_pcs[best_si];
        var cur_depth = depths[best_si];
        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(swarms[..], best_si, rng);

        var burst_rng = mix64(rng ^ ((steps as! u64) * 0x9E3779B97F4A7C15));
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
                let dst = mv_pick_slot(margins[..], visits[..], n_snaps, best_si, m, new_cov);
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

struct PctTraceNode {
    parent:   i32 = -1,
    task:     i32 = -1,
    pc:       u32 = 0,
    step_idx: i32 = 0,
    preempt:  u8  = 0,
}

fn mv_emit_pct_trace(nodes: const PctTraceNode[:], head: i32, seed: u64,
                     depth: i64, preemptions: i64, out: u8[>..]&) {
    out.clear();
    var path: i32[>..] = [];
    var cur = head;
    var hops: i64 = 0;
    while cur >= 0 && cur < nodes.len && hops < 131072 {
        path.push(cur);
        cur = nodes[cur].parent;
        hops += 1;
    }
    let tid: u64 = if seed != 0 { seed } else { 1 };
    var lsn: u64 = 0;
    var last_task: i32 = 0;
    var i = path.len - 1;
    while i >= 0 {
        let nd = nodes[path[i]];
        let cause = lsn;
        lsn += 1;
        last_task = nd.task;
        let lbl = if nd.preempt != 0 { "pct_preempt" } else { "pct_step" };
        format(out, "{\"schema\":\"gfork.trace.v1\",\"ts\":", lsn, ",\"lsn\":", lsn,
               ",\"trace_id\":", tid, ",\"span_id\":", lsn, ",\"cause_lsn\":", cause,
               ",\"kind\":\"call\",\"actor\":\"task_", nd.task, "\",\"peer\":\"sched\",\"label\":\"",
               lbl, " pc=", nd.pc, " step=", nd.step_idx, "\"}\n");
        i -= 1;
    }
    let cause_f = lsn;
    lsn += 1;
    format(out, "{\"schema\":\"gfork.trace.v1\",\"ts\":", lsn, ",\"lsn\":", lsn,
           ",\"trace_id\":", tid, ",\"span_id\":", lsn, ",\"cause_lsn\":", cause_f,
           ",\"kind\":\"fault\",\"actor\":\"task_", last_task,
           "\",\"peer\":\"invariant\",\"label\":\"margin_breach depth=", depth,
           " preemptions=", preemptions, "\"}\n");
}

// 53C-DST-LAW-SYNERGY: Coverage-Guided Multiverse Snapshot DST bridged with `sim::PctScheduler` (PCT(d)).
// Combines O(1) 64-slot struct-copy snapshot forking + 16 KiB AFL (prev_pc, pc, task) edge bitmap +
// Burckhardt PCT(d) bounded-preemption schedules + root-to-bug `gfork.trace.v1` JSONL emission!
fn multiverse_hunt_pct<S,
                       RunnableFn: fn(const S&) -> u32,
                       StepTaskFn: fn(S&, i64, u64&, u64) -> u32,
                       MarginFn: fn(const S&) -> f64>(
    init_state: S, n_tasks: i64, pct_depth: i64, max_steps: i64, burst_len: i64,
    seed: u64, trace_jsonl_out: u8[>..]&
) -> MultiverseReport {
    var rep = MultiverseReport {};
    trace_jsonl_out.clear();
    if max_steps <= 0 || n_tasks < 1 || n_tasks > sim::PCT_MAX_TASKS ||
       pct_depth < 1 || pct_depth > sim::PCT_MAX_DEPTH {
        return rep;
    }
    let blen = clamp(burst_len, 4, 256);
    let pct_horizon = min(max_steps, blen);
    let valid_mask: u32 = if n_tasks == 32 { 0xFFFFFFFF } else { ((1 as u32) << (n_tasks as! u32)) - 1 };

    var bitmap:    u8[16384]             = [0; 16384];
    var snaps:     S[64]                 = [init_state; 64];
    var pcts:      sim::PctScheduler[64] = [sim::PctScheduler {}; 64];
    var margins:   f64[64]               = [1e30; 64];
    var depths:    i64[64]               = [0; 64];
    var visits:    i64[64]               = [0; 64];
    var prev_pcs:  u32[64]               = [0; 64];
    var swarms:    u64[64]               = [0xFFFFFFFFFFFFFFFF; 64];
    var snap_head: i32[64]               = [-1; 64];
    var n_snaps:   i64                   = 1;

    var trace_nodes: PctTraceNode[>..] = [];
    let max_trace_nodes: i64 = 262144;

    let m0 = MarginFn(init_state);
    margins[0] = m0;
    rep.min_margin = m0;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.bug_step = 0;
        mv_emit_pct_trace(trace_nodes[..], -1, seed, 0, 0, trace_jsonl_out);
        return rep;
    }
    if (RunnableFn(init_state) & valid_mask) == 0 {
        return rep;
    }

    var rng = mix64(seed ^ 0x53CD57C0FFEE1234);
    let _ = sim::pct_init(pcts[0], n_tasks, pct_depth, pct_horizon, rng);
    var steps: i64 = 0;
    var burst_idx: i64 = 0;
    var idle_bursts: i64 = 0;

    while steps < max_steps {
        // Every 4th burst restarts from root with a fresh PCT(d) schedule (preserving PCT(d)'s
        // 1/(n*k^(d-1)) guarantee against trap basins); remaining 75% fork from tightest frontier snapshots!
        let best_si = if (burst_idx & 3) == 0 { 0 } else { mv_pick_parent(margins[..], visits[..], n_snaps, rng) };
        burst_idx += 1;
        visits[best_si] += 1;
        let parent_m = margins[best_si];
        var cur = snaps[best_si];
        var cur_pct = pcts[best_si];
        var prev_pc = prev_pcs[best_si];
        var cur_depth = depths[best_si];
        var cur_head = snap_head[best_si];

        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(swarms[..], best_si, rng);
        // Root forks always draw a fresh PCT(d) schedule. Deep snapshot forks only re-roll remaining
        // preemption budget `rem_depth = pct_depth - prev_pre` when budget remains (`rem_depth >= 2`),
        // keeping `prev_last` at maximum priority so re-rolling NEVER violates the `pct_depth - 1` bound!
        if best_si == 0 {
            let _ = sim::pct_init(cur_pct, n_tasks, pct_depth, pct_horizon, rng);
        } else {
            let prev_pre = cur_pct.preemptions;
            let rem_depth = pct_depth - prev_pre;
            if rem_depth >= 2 && ((rng & 1) != 0 || cur_pct.step >= cur_pct.max_steps) {
                let prev_last = cur_pct.last_task;
                let _ = sim::pct_init(cur_pct, n_tasks, rem_depth, pct_horizon, rng);
                cur_pct.preemptions = prev_pre;
                cur_pct.last_task = prev_last;
                if prev_last >= 0 && prev_last < n_tasks {
                    var max_t = prev_last;
                    for ti in 0..n_tasks {
                        if cur_pct.priorities[ti] > cur_pct.priorities[max_t] { max_t = ti; }
                    }
                    if max_t != prev_last {
                        let tmp = cur_pct.priorities[prev_last];
                        cur_pct.priorities[prev_last] = cur_pct.priorities[max_t];
                        cur_pct.priorities[max_t] = tmp;
                    }
                }
            }
        }

        var burst_rng = mix64(rng ^ ((steps as! u64) * 0x9E3779B97F4A7C15));
        let run_k = min(blen, max_steps - steps);
        let steps_before = steps;
        for _ in 0..run_k {
            let rmask = RunnableFn(cur);
            let pre_before = cur_pct.preemptions;
            let task = sim::pct_next_task(cur_pct, rmask);
            if task < 0 { break; }
            let pc = StepTaskFn(cur, task, burst_rng, swarm_mask);
            steps += 1;
            cur_depth += 1;

            if trace_nodes.len < max_trace_nodes {
                let ni = trace_nodes.len as! i32;
                trace_nodes.push(PctTraceNode {
                    parent:   cur_head,
                    task:     task as! i32,
                    pc:       pc,
                    step_idx: cur_depth as! i32,
                    preempt:  if cur_pct.preemptions > pre_before { 1 } else { 0 },
                });
                cur_head = ni;
            }

            let edge = (((prev_pc >> 1) ^ pc ^ ((task as! u32) << 5)) & 16383) as i64;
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
                rep.preemptions = cur_pct.preemptions;
                mv_emit_pct_trace(trace_nodes[..], cur_head, seed, cur_depth, cur_pct.preemptions, trace_jsonl_out);
                return rep;
            }

            let tighter = m + 1e-9 < parent_m;
            if (new_cov || tighter) && (RunnableFn(cur) & valid_mask) != 0 {
                let dst = mv_pick_slot(margins[..], visits[..], n_snaps, best_si, m, new_cov);
                if dst >= 0 {
                    snaps[dst] = cur;
                    pcts[dst] = cur_pct;
                    margins[dst] = m;
                    depths[dst] = cur_depth;
                    visits[dst] = 0;
                    prev_pcs[dst] = prev_pc;
                    swarms[dst] = swarm_mask;
                    snap_head[dst] = cur_head;
                    rep.frontier_inserts += 1;
                }
            }
            if m > parent_m + 1.5 { break; }
        }
        if steps == steps_before {
            idle_bursts += 1;
            if best_si == 0 || idle_bursts >= 16 { break; }
        } else {
            idle_bursts = 0;
        }
    }
    rep.total_steps = steps;
    return rep;
}
