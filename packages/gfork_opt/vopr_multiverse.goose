// Stage 51B (`CP-197c`): VOPR 2.0 Coverage-Guided Multiverse Snapshot DST (`0` C++, `0` VM hypervisor!).
// Antithesis-class microsecond/KiB multiverse branching directly over value-struct state snapshots:
//   - 64-snapshot value-struct frontier (O(1) struct-copy fork, zero VM/process overhead!)
//   - 16 KiB AFL probe-edge hit-count bucket bitmap (`edge = ((prev >> 1) ^ cur) & 16383`)
//   - Quantitative invariant margin `rho(s)` priority (smaller `rho(s)` = closer to safety breach!)
//   - Groce Stratified Swarm per-snapshot fault/feature toggle masks
// Empirically verified in Exp 8 `J4a`: `4.46/6` deep bugs vs `0.00/6` Uniform/Stratified (`Welch t=12.49`)!
namespace gfork_opt;

import std, math, sim, checks;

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

pure inline fn mv_next_swarm(prev_swarm: u64, rng: u64) -> u64 {
    let sw_mode = rng & 3;
    if sw_mode == 0 { return 0xFFFFFFFFFFFFFFFF; }
    if sw_mode == 1 { return prev_swarm ^ ((1 as u64) << ((rng >> 8) & 63)); }
    if sw_mode == 2 { return mix64(rng ^ 0xA5A5A5A5A5A5A5A5) | 1; }
    return prev_swarm;
}

// Runs coverage-guided Multiverse Snapshot DST over any copyable value-struct state `S`
// backed by the unified 1-POD `SearchFrontier` (`55A-FRONTIER-4TO1-FUSION`):
//   - `StepFn(s: S&, rng: u64&, swarm_mask: u64) -> u32`: advances `s` by 1 deterministic step, returning probe PC
//   - `MarginFn(s: const S&) -> f64`: quantitative invariant slack `rho(s)` (`rho(s) < 0.0` == BUG FOUND!)
// Returns `MultiverseReport` with `bug_found == true` and minimal `min_margin` observed.
fn multiverse_hunt<S, StepFn: fn(S&, u64&, u64) -> u32, MarginFn: fn(const S&) -> f64>(
    init_state: S, max_steps: i64 = 50000, burst_len: i64 = 32, seed: u64 = 1,
) -> MultiverseReport {
    var rep = MultiverseReport {};
    if max_steps <= 0 { return rep; }
    let blen = clamp(burst_len, 4, 256);

    var bitmap: u8[16384] = [0; 16384];
    var snaps: S[64] = [init_state; 64];
    var front = SearchFrontier {};
    frontier_init(front, MV_FRONTIER_CAP, seed ^ 0x51B197C0FFEE1234, 0.05);

    let m0 = MarginFn(init_state);
    rep.min_margin = m0;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.bug_step = 0;
        return rep;
    }
    let _ = frontier_upsert(front, FrontierSlot { gid: 0, fitness: m0, seed: seed, .. }, false);

    var rng = mix64(seed ^ 0x51B197C0FFEE1234);
    var steps: i64 = 0;

    while steps < max_steps {
        let best_si = frontier_pick_parent(front, FRONTIER_PICK_NOVELTY);
        if best_si < 0 { break; }
        let parent_m = front.slots[best_si].fitness;
        var cur = snaps[best_si];
        var prev_pc = front.slots[best_si].prev_pc;
        var cur_depth = front.slots[best_si].depth;
        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(front.slots[best_si].swarm, rng);

        var burst_rng = mix64(rng ^ ((steps as! u64) * 0x9E3779B97F4A7C15));
        let run_k = min(blen, max_steps - steps);
        for _ in 0..run_k {
            let pc = StepFn(cur, burst_rng, swarm_mask);
            steps += 1;
            cur_depth += 1;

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

            let tighter = m + 1e-9 < parent_m;
            if new_cov || tighter {
                let dst = frontier_upsert(front, FrontierSlot {
                    fitness: m, depth: cur_depth, seed: burst_rng, prev_pc: prev_pc, swarm: swarm_mask, ..
                }, false, best_si, new_cov, 0.05);
                if dst >= 0 {
                    snaps[dst] = cur;
                    front.slots[dst].gid = dst;
                    rep.frontier_inserts += 1;
                }
            }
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
    var snap_head: i32[64]               = [-1; 64];
    var front = SearchFrontier {};
    frontier_init(front, MV_FRONTIER_CAP, seed ^ 0x53CD57C0FFEE1234, 0.05);

    var trace_nodes: PctTraceNode[>..] = [];
    let max_trace_nodes: i64 = 262144;

    let m0 = MarginFn(init_state);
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
    let _ = frontier_upsert(front, FrontierSlot { gid: 0, fitness: m0, seed: seed, .. }, false);

    var rng = mix64(seed ^ 0x53CD57C0FFEE1234);
    let _ = sim::pct_init(pcts[0], n_tasks, pct_depth, pct_horizon, rng);
    var steps: i64 = 0;
    var burst_idx: i64 = 0;
    var idle_bursts: i64 = 0;

    while steps < max_steps {
        // Every 4th burst restarts from root with a fresh PCT(d) schedule (preserving PCT(d)'s
        // 1/(n*k^(d-1)) guarantee against trap basins); remaining 75% fork from tightest frontier snapshots!
        var best_si: i64 = 0;
        if (burst_idx & 3) == 0 {
            front.slots[0].visits += 1;
            front.total_visits += 1;
        } else {
            best_si = frontier_pick_parent(front, FRONTIER_PICK_NOVELTY);
            if best_si < 0 { break; }
        }
        burst_idx += 1;
        let parent_m = front.slots[best_si].fitness;
        var cur = snaps[best_si];
        var cur_pct = pcts[best_si];
        var prev_pc = front.slots[best_si].prev_pc;
        var cur_depth = front.slots[best_si].depth;
        var cur_head = snap_head[best_si];

        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(front.slots[best_si].swarm, rng);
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
                let dst = frontier_upsert(front, FrontierSlot {
                    fitness: m, depth: cur_depth, seed: burst_rng, prev_pc: prev_pc, swarm: swarm_mask, ..
                }, false, best_si, new_cov, 0.05);
                if dst >= 0 {
                    snaps[dst] = cur;
                    pcts[dst] = cur_pct;
                    front.slots[dst].gid = dst;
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

// Go-Explore Phase-1 exploration backed by unified 1-POD `SearchFrontier` (`FRONTIER_PICK_CELL` +
// `dedup_by_cell = true`) + AI Director (`DirectorPacer`):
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
    var snap_head: i32[64] = [-1; 64];
    var front = SearchFrontier {};
    frontier_init(front, MV_FRONTIER_CAP, seed ^ 0x54B60E01CAFEBABE, 0.05);

    var trace: GoExploreTraceStep[>..] = [];
    let max_trace: i64 = 262144;
    var trace_truncated = false;

    let m0 = MarginFn(init_state);
    let c0 = CellFn(init_state);
    let b0 = mix64(c0) & 1023;
    seen_cells[(b0 >> 6) as i64] |= (1 as u64) << (b0 & 63);
    rep.min_margin = m0;
    rep.unique_cells = 1;
    if !is_finite(m0) || m0 < 0.0 {
        rep.bug_found = true;
        rep.bug_step = 0;
        return rep;
    }
    let _ = frontier_upsert(front, FrontierSlot { gid: 0, fitness: m0, seed: seed, cell_key: c0, .. }, true);

    var pacer = director_init(0.10, 0.95, 10, 6, 0.25);
    var rng = mix64(seed ^ 0x54B60E01CAFEBABE);
    var steps: i64 = 0;

    while steps < max_steps {
        let best_si = frontier_pick_parent(front, FRONTIER_PICK_CELL);
        if best_si < 0 { break; }
        var cur = snaps[best_si];
        var prev_pc = front.slots[best_si].prev_pc;
        var cur_depth = front.slots[best_si].depth;
        var cur_head = snap_head[best_si];
        var cur_m = front.slots[best_si].fitness;

        rng = mix64(rng + 1);
        let swarm_mask = mv_next_swarm(front.slots[best_si].swarm, rng);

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
            let dst = frontier_upsert(front, FrontierSlot {
                fitness: m, depth: cur_depth, seed: step_seed, cell_key: ck, prev_pc: prev_pc, swarm: swarm_mask, ..
            }, true, best_si, true, 0.15);
            if dst >= 0 {
                snaps[dst] = cur;
                front.slots[dst].gid = dst;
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

// ============================================================================
// Stage 55A (`55A-FRONTIER-4TO1-FUSION`): Antithesis `sometimes_dist`,
// Markov `FaultRegime` & `ChoiceTape` `ddmin` Minimizer
// ============================================================================

const SOMETIMES_MAX_TARGETS: i64 = 32;

// Antithesis-style multi-target `@sometimes` quantitative reachability tracker:
// Guides `SearchFrontier` toward unreached targets (`dist <= 0.0` == REACHED), ignoring already-hit targets!
struct SometimesTracker {
    n_targets:  i64     = 0,
    n_reached:  i64     = 0,
    min_dist:   f64[32] = [1e30; 32],
    reached:    u8[32]  = [0; 32],
    reach_step: i64[32] = [-1; 32],
}

pure fn sometimes_init(n_targets: i64) -> SometimesTracker {
    return SometimesTracker { n_targets: clamp(n_targets, 1, SOMETIMES_MAX_TARGETS), .. };
}

// Observes quantitative distance `dist` for target `tid` at `step` (`dist <= 0.0` marks target reached!).
// Fails closed on out-of-range `tid` or non-finite `dist` (never marks NaN as reached!).
fn sometimes_observe_dist(st: SometimesTracker&, tid: i64, dist: f64, step: i64) -> bool {
    let nt = clamp(st.n_targets, 0, SOMETIMES_MAX_TARGETS);
    if tid < 0 || tid >= nt || !is_finite(dist) { return false; }
    var improved = false;
    if dist < st.min_dist[tid] {
        st.min_dist[tid] = dist;
        improved = true;
    }
    if dist <= 0.0 && st.reached[tid] == 0 {
        st.reached[tid] = 1;
        st.reach_step[tid] = step;
        st.n_reached += 1;
        improved = true;
    }
    return improved;
}

pure fn sometimes_all_reached(st: const SometimesTracker&) -> bool {
    let nt = clamp(st.n_targets, 0, SOMETIMES_MAX_TARGETS);
    return nt > 0 && st.n_reached >= nt;
}

// Returns guiding frontier margin = smallest distance among UNREACHED targets (`0.0` iff all reached,
// `1e30` if no finite distance observed yet on unreached targets).
pure fn sometimes_frontier_margin(st: const SometimesTracker&) -> f64 {
    if sometimes_all_reached(st) { return 0.0; }
    let nt = clamp(st.n_targets, 0, SOMETIMES_MAX_TARGETS);
    var best: f64 = 1e30;
    for i in 0..nt {
        if st.reached[i] == 0 && st.min_dist[i] < best {
            best = st.min_dist[i];
        }
    }
    return best;
}

// 4-state Markov `FaultRegime` scheduler producing correlated bursty partitions, storms & recovery windows!
const REGIME_CALM:      i64 = 0;
const REGIME_PARTITION: i64 = 1;
const REGIME_STORM:     i64 = 2;
const REGIME_RECOVERY:  i64 = 3;

struct FaultRegime {
    state:         i64     = REGIME_CALM,
    rng_s:         u64     = 0x55A4E61012345678,
    steps:         i64     = 0,
    transitions:   i64     = 0,
    state_ticks:   i64[4]  = [0; 4],
    p_trans:       f64[16] = [
        0.82, 0.10, 0.08, 0.00, // Calm -> Calm/Partition/Storm
        0.05, 0.70, 0.10, 0.15, // Partition -> Calm/Partition/Storm/Recovery
        0.05, 0.10, 0.65, 0.20, // Storm -> Calm/Partition/Storm/Recovery
        0.35, 0.05, 0.05, 0.55, // Recovery -> Calm/Partition/Storm/Recovery
    ],
    fault_rate:    f64[4]  = [0.02, 0.45, 0.85, 0.15],
}

pure fn fault_regime_init(seed: u64 = 1, custom_trans: const f64[:] = []) -> FaultRegime, bool {
    var fr = FaultRegime { rng_s: mix64(seed ^ 0x55A4E610CAFEBABE), .. };
    if custom_trans.len > 0 {
        if custom_trans.len != 16 { return fr, false; }
        for r in 0..4 {
            var row_sum: f64 = 0.0;
            for c in 0..4 {
                let v = custom_trans[r * 4 + c];
                if !is_finite(v) || v < 0.0 { return fr, false; }
                row_sum += v;
            }
            if !(row_sum > 0.0) || !is_finite(row_sum) { return fr, false; }
            for c in 0..4 { fr.p_trans[r * 4 + c] = custom_trans[r * 4 + c] / row_sum; }
        }
    }
    return fr, true;
}

// Advances Markov `FaultRegime` by 1 step and returns `(state, fault_rate_01)`.
// Strictly skips 0-probability transitions (`p <= 0.0`) and falls back to `last_pos` on FP rounding tail!
fn fault_regime_step(fr: FaultRegime&) -> i64, f64 {
    let cur = clamp(fr.state, 0, 3);
    fr.rng_s = mix64(fr.rng_s + 1);
    let u = ((fr.rng_s >> 11) as f64) * (1.0 / 9007199254740992.0);
    var acc: f64 = 0.0;
    var nxt: i64 = -1;
    var last_pos: i64 = cur;
    let base = cur * 4;
    for c in 0..4 {
        let p = fr.p_trans[base + c];
        if !(p > 0.0) { continue; }
        last_pos = c;
        acc += p;
        if u < acc { nxt = c; break; }
    }
    if nxt < 0 { nxt = last_pos; }
    if nxt != cur { fr.transitions += 1; }
    fr.state = nxt;
    fr.steps += 1;
    fr.state_ticks[nxt] += 1;
    return nxt, clamp(fr.fault_rate[nxt], 0.0, 1.0);
}

// `ChoiceTape` `ddmin` + shortlex minimizer (`checks::ChoiceTape` + `checks::tape_shrink`):
//   1. Verifies `orig` reproduces `Oracle(tape) == true` with `checks::tape_ok(tape)` fail-closed!
//   2. Runs Zeller `ddmin` chunk-deletion (`gran = 2, 4, ...`) to rapidly drop large irrelevant spans.
//   3. Finishes with `checks::tape_shrink` for exact shortlex `(len, lex)` byte minimization!
struct ChoiceTapeDdminRes {
    reproduced: bool     = false,
    orig_len:   i64      = 0,
    min_len:    i64      = 0,
    calls:      i64      = 0,
    best:       u8[>..]  = [],
}

fn choice_tape_ddmin<Oracle: fn(checks::ChoiceTape&) -> bool>(
    orig: const u8[:], max_calls: i64 = 512,
) -> ChoiceTapeDdminRes {
    var res = ChoiceTapeDdminRes { orig_len: orig.len, min_len: orig.len, .. };
    if orig.len <= 0 || max_calls <= 0 { return res; }
    var tape = checks::ChoiceTape {};
    checks::tape_init_replay(tape, orig);
    let ok0 = Oracle(tape) && checks::tape_ok(tape);
    res.calls += 1;
    if !ok0 { return res; }
    res.reproduced = true;
    let eff0 = clamp(tape.pos, 0, orig.len);
    if eff0 > 0 { res.best.append(orig[0..eff0]); } else { res.best.append(orig); }

    let dd_budget = max(1, (max_calls * 2) / 3);
    var cand: u8[>..] = [];
    var gran: i64 = 2;
    while res.best.len >= 2 && res.calls < dd_budget {
        let sz = res.best.len;
        if gran > sz { gran = sz; }
        let chunk = (sz + gran - 1) / gran;
        var reduced = false;
        // Try single-chunk complements (deleting chunk `ci`) for `ci in 0..gran`.
        for ci in 0..gran {
            if res.calls >= dd_budget { break; }
            let lo = ci * chunk;
            if lo >= sz { break; }
            let hi = min(sz, lo + chunk);
            cand.clear();
            if lo > 0 { cand.append(res.best[0..lo]); }
            if hi < sz { cand.append(res.best[hi..sz]); }
            if cand.len == 0 || cand.len >= sz { continue; }
            checks::tape_init_replay(tape, cand[..]);
            let hit = Oracle(tape) && checks::tape_ok(tape);
            res.calls += 1;
            if hit {
                let eff = clamp(tape.pos, 1, cand.len);
                res.best.clear();
                res.best.append(cand[0..eff]);
                gran = max(2, gran - 1);
                reduced = true;
                break;
            }
        }
        if !reduced {
            if gran >= sz { break; }
            gran = min(sz, gran * 2);
        }
    }

    let rem_calls = max_calls - res.calls;
    if rem_calls > 1 {
        let sr = checks::tape_shrink(res.best[..], rem_calls) { t => Oracle(t) };
        res.calls += sr.oracle_calls;
        if sr.shrunk.len <= res.best.len && sr.steps_accepted > 0 {
            res.best.clear();
            res.best.append(sr.shrunk[..]);
        }
    }
    res.min_len = res.best.len;
    return res;
}
