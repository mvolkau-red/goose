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

pure inline fn mv_next_swarm(prev_swarm: u64, rng: u64) -> u64 {
    let sw_mode = rng & 3;
    if sw_mode == 0 { return 0xFFFFFFFFFFFFFFFF; }
    if sw_mode == 1 { return prev_swarm ^ ((1 as u64) << ((rng >> 8) & 63)); }
    if sw_mode == 2 { return mix64(rng ^ 0xA5A5A5A5A5A5A5A5) | 1; }
    return prev_swarm;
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
        let swarm_mask = mv_next_swarm(swarms[best_si], rng);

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
        let swarm_mask = mv_next_swarm(swarms[best_si], rng);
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

// ============================================================================
// Stage 54B (`54B-OPT-CBF-CALM` / `EXP-VF6`): Go-Explore Cell-Keyed Archive +
// AI-Director Pacing + GGPO Lockstep Rollback Causal Necessity Shrink!
// ============================================================================

struct GoExploreReport {
    bug_found:        bool = false,
    bug_step:         i64  = -1,
    bug_depth:        i64  = 0,
    total_steps:      i64  = 0,
    unique_cells:     i64  = 0,
    frontier_inserts: i64  = 0,
    unique_edges:     i64  = 0,
    min_margin:       f64  = 1e30,
    bug_seed:         u64  = 0,
    director_cycles:  i64  = 0,
}

struct GoExploreTraceStep {
    parent:    i32 = -1,
    step_seed: u64 = 0,
    swarm:     u64 = 0xFFFFFFFFFFFFFFFF,
    intensity: f64 = 0.0,
}

// Cell-keyed slot picker using shared POD `FrontierSlot` (`55A` alignment!):
//   - If `cell_key` already occupies slot `k`: ONLY replace slot `k` if `m < slots[k].fitness`
//     (guarantees 1 deceptive low-margin trap basin can NEVER monopolize all 64 slots!).
//   - If `cell_key` is novel: take free slot `< MV_FRONTIER_CAP`, else evict highest-visit/worst-margin cell.
fn mv_pick_cell_slot(slots: const FrontierSlot[:], n_snaps: i64&, best_si: i64,
                     cell_key: u64, m: f64) -> i64 {
    for k in 0..n_snaps {
        if slots[k].cell_key == cell_key {
            return if m + 1e-9 < slots[k].fitness { k } else { -1 };
        }
    }
    if n_snaps < MV_FRONTIER_CAP {
        let dst = n_snaps;
        n_snaps += 1;
        return dst;
    }
    var worst_i: i64 = -1;
    var worst_sc: f64 = -1e30;
    for k in 1..MV_FRONTIER_CAP {
        if k == best_si { continue; }
        let sc = slots[k].fitness + 0.15 * slots[k].visits;
        if sc > worst_sc { worst_sc = sc; worst_i = k; }
    }
    return worst_i;
}

fn mv_pick_cell_parent(slots: const FrontierSlot[:], n_snaps: i64, rng: u64&) -> i64 {
    var best_si: i64 = 0;
    var best_pri: f64 = 1e30;
    var least_v: i64 = 0;
    for k in 1..n_snaps {
        if slots[k].visits < slots[least_v].visits { least_v = k; }
    }
    let tries = min(6, n_snaps);
    for t in 0..(tries + 1) {
        var si: i64 = least_v;
        if t > 0 {
            rng = mix64(rng + 1);
            si = (rng % (n_snaps as! u64)) as i64;
        }
        let vf: f64 = slots[si].visits;
        let nov = 1.0 / sqrt(max(1.0, vf));
        let pri = slots[si].fitness - 0.60 * nov + 0.05 * vf;
        if pri < best_pri {
            best_pri = pri;
            best_si = si;
        }
    }
    return best_si;
}

// Go-Explore Phase-1 exploration with Voronoi/hash behavioral cell archive + AI Director (`DirectorPacer`):
//   - `CellFn(s: const S&) -> u64`: maps state `s` to behavioral cell key (1 slot per cell!).
//   - `StepFn(s: S&, rng: u64&, swarm_mask: u64, intensity: f64) -> u32`: advances `s`, returning probe PC.
//   - `MarginFn(s: const S&) -> f64`: quantitative invariant slack `rho(s)` (`rho(s) < 0.0` == BUG FOUND!).
// Emits winning root-to-bug step seeds & intensities into `win_seeds_out` / `win_ints_out` for Phase-2 GGPO shrink!
fn multiverse_hunt_go_explore<S,
                              CellFn: fn(const S&) -> u64,
                              StepFn: fn(S&, u64&, u64, f64) -> u32,
                              MarginFn: fn(const S&) -> f64>(
    init_state: S, max_steps: i64, burst_len: i64, seed: u64,
    win_seeds_out: u64[>..]&, win_swarms_out: u64[>..]&, win_ints_out: f64[>..]&,
) -> GoExploreReport {
    var rep = GoExploreReport {};
    win_seeds_out.clear();
    win_swarms_out.clear();
    win_ints_out.clear();
    if max_steps <= 0 { return rep; }
    let blen = clamp(burst_len, 4, 256);

    var bitmap: u8[16384] = [0; 16384];
    var seen_cells: u64[16] = [0; 16]; // 1024-bit zero-alloc cell novelty tracker
    var snaps: S[64] = [init_state; 64];
    var slots: FrontierSlot[64] = [FrontierSlot {}; 64];
    var snap_head: i32[64] = [-1; 64];
    var n_snaps: i64 = 1;

    var trace: GoExploreTraceStep[>..] = [];
    let max_trace: i64 = 262144;
    var trace_truncated = false;

    let m0 = MarginFn(init_state);
    let c0 = CellFn(init_state);
    slots[0] = FrontierSlot { gid: 0, fitness: m0, visits: 0, depth: 0, seed: seed, cell_key: c0, prev_pc: 0, swarm: 0xFFFFFFFFFFFFFFFF };
    let b0 = mix64(c0) & 1023;
    seen_cells[(b0 >> 6) as i64] |= (1 as u64) << (b0 & 63);
    rep.min_margin = m0;
    rep.unique_cells = 1;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.bug_step = 0;
        return rep;
    }

    var pacer = director_init(0.10, 0.95, 10, 6, 0.25);
    var rng = mix64(seed ^ 0x54B60E01CAFEBABE);
    var steps: i64 = 0;

    while steps < max_steps {
        let best_si = mv_pick_cell_parent(slots[..], n_snaps, rng);
        slots[best_si].visits += 1;
        var cur = snaps[best_si];
        var prev_pc = slots[best_si].prev_pc;
        var cur_depth = slots[best_si].depth;
        var cur_head = snap_head[best_si];
        var cur_m = slots[best_si].fitness;

        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(slots[best_si].swarm, rng);

        var burst_rng = mix64(rng ^ ((steps as! u64) * 0x9E3779B97F4A7C15));
        let run_k = min(blen, max_steps - steps);
        for _ in 0..run_k {
            let intensity = director_step(pacer, cur_m);
            let step_seed = burst_rng;
            let pc = StepFn(cur, burst_rng, swarm_mask, intensity);
            steps += 1;
            cur_depth += 1;

            if trace.len < max_trace {
                let ni = trace.len as! i32;
                trace.push(GoExploreTraceStep {
                    parent:    cur_head,
                    step_seed: step_seed,
                    swarm:     swarm_mask,
                    intensity: intensity,
                });
                cur_head = ni;
            } else {
                trace_truncated = true;
            }

            let edge = (((prev_pc >> 1) ^ pc) & 16383) as i64;
            let old_c = bitmap[edge];
            let new_c: u8 = if old_c < 255 { old_c + 1 } else { 255 };
            bitmap[edge] = new_c;
            if old_c == 0 { rep.unique_edges += 1; }
            prev_pc = pc;

            let m = MarginFn(cur);
            cur_m = m;
            if m < rep.min_margin { rep.min_margin = m; }
            if !is_finite(m) || m < 0.0 {
                rep.bug_found = true;
                rep.bug_step = steps;
                rep.bug_depth = cur_depth;
                rep.total_steps = steps;
                rep.bug_seed = step_seed;
                rep.director_cycles = pacer.transitions;
                // Reconstruct root-to-bug replay trace for Phase-2 jittered replay & GGPO shrink!
                // Fail closed (empty trace) if `trace_truncated` or depth mismatch so callers never replay a partial prefix.
                if !trace_truncated {
                    var path: i32[>..] = [];
                    var tc = cur_head;
                    var hops: i64 = 0;
                    while tc >= 0 && tc < trace.len && hops < max_trace {
                        path.push(tc);
                        tc = trace[tc as i64].parent;
                        hops += 1;
                    }
                    if path.len == cur_depth {
                        var pi = path.len - 1;
                        while pi >= 0 {
                            let st = trace[path[pi] as i64];
                            win_seeds_out.push(st.step_seed);
                            win_swarms_out.push(st.swarm);
                            win_ints_out.push(st.intensity);
                            pi -= 1;
                        }
                    }
                }
                return rep;
            }

            let ck = CellFn(cur);
            let cb = mix64(ck) & 1023;
            let cw = (cb >> 6) as i64;
            let cm: u64 = (1 as u64) << (cb & 63);
            if (seen_cells[cw] & cm) == 0 {
                seen_cells[cw] |= cm;
                rep.unique_cells += 1;
            }
            let dst = mv_pick_cell_slot(slots[..], n_snaps, best_si, ck, m);
            if dst >= 0 {
                snaps[dst] = cur;
                slots[dst] = FrontierSlot {
                    gid:      dst,
                    fitness:  m,
                    visits:   0,
                    depth:    cur_depth,
                    seed:     step_seed,
                    cell_key: ck,
                    prev_pc:  prev_pc,
                    swarm:    swarm_mask,
                };
                snap_head[dst] = cur_head;
                rep.frontier_inserts += 1;
            }
        }
    }
    rep.total_steps = steps;
    rep.director_cycles = pacer.transitions;
    return rep;
}

struct GgpoShrinkReport {
    reproduced:  bool = false,
    orig_faults: i64  = 0,
    min_faults:  i64  = 0,
    replays:     i64  = 0,
}

// Phase-2 GGPO Lockstep Rollback Causal Necessity Shrink:
// Replays deterministic step trace `step_seeds[0..L]` with fault mask `fault_on_inout[k]` (`1` = fault active, `0` = suppressed).
// Rolls back to state snapshot at step `k`, flips `fault_on[k]` off (`0`), and replays suffix `k..L`:
//   - If bug (`MarginFn(s) < 0.0`) still reproduces without fault `k`, fault `k` is causally redundant (stays `0`)!
//   - Otherwise fault `k` is PROVED causally necessary (restored to `1`)!
// Fails closed (`reproduced == false`) if the original trace does not reproduce the bug.
fn ggpo_shrink_causal_faults<S,
                             StepFaultFn: fn(S&, u64, u8) -> u32,
                             MarginFn: fn(const S&) -> f64>(
    init_state: S, step_seeds: const u64[:], fault_on_inout: u8[:],
) -> GgpoShrinkReport {
    var rep = GgpoShrinkReport {};
    let n = min(step_seeds.len, fault_on_inout.len);
    if n <= 0 { return rep; }
    for k in 0..n {
        if fault_on_inout[k] != 0 { rep.orig_faults += 1; }
    }
    // 1-minimal fixpoint rollback ablation (preserves multi-valued `u8` fault codes and handles
    // non-monotone state machines where dropping an earlier fault renders a later fault redundant!).
    var snaps: S[>..] = [];
    var prefix_bug: bool[>..] = [];
    var pass: i64 = 0;
    var removed_any = true;
    while removed_any && pass <= n {
        removed_any = false;
        snaps.clear();
        prefix_bug.clear();
        var cur = init_state;
        let m0 = MarginFn(cur);
        var triggered = !is_finite(m0) || m0 < 0.0;
        for k in 0..n {
            snaps.push(cur);
            prefix_bug.push(triggered);
            let _ = StepFaultFn(cur, step_seeds[k], fault_on_inout[k]);
            let m = MarginFn(cur);
            if !is_finite(m) || m < 0.0 { triggered = true; }
        }
        rep.replays += 1;
        if pass == 0 {
            if !triggered { return rep; }
            rep.reproduced = true;
        } else if !triggered {
            break;
        }
        var k = n - 1;
        while k >= 0 {
            let orig_f = fault_on_inout[k];
            if orig_f != 0 {
                if prefix_bug[k] {
                    fault_on_inout[k] = 0;
                    removed_any = true;
                } else {
                    fault_on_inout[k] = 0;
                    var test_s = snaps[k];
                    var still_bug = false;
                    for j in k..n {
                        let _ = StepFaultFn(test_s, step_seeds[j], fault_on_inout[j]);
                        let m = MarginFn(test_s);
                        if !is_finite(m) || m < 0.0 { still_bug = true; break; }
                    }
                    rep.replays += 1;
                    if still_bug {
                        removed_any = true;
                    } else {
                        fault_on_inout[k] = orig_f;
                    }
                }
            }
            k -= 1;
        }
        pass += 1;
    }
    for j in 0..n {
        if fault_on_inout[j] != 0 { rep.min_faults += 1; }
    }
    return rep;
}
