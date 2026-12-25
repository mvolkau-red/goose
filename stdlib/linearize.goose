// Phase 33B: Porcupine-class Linearizability Checker (`stdlib/linearize.goose`).
//
// Features:
//   - Reuses pure Goose `@spec` sequential models directly: `Step(state: S, op: Op) -> StepRes<S, Res>`
//   - Supports up to 256 concurrent operations via 256-bit (`u64[4]`) bitmask Wing-Gong / Lowe search
//   - First-class indeterminate / crashed / timed-out operations (may either take effect at any
//     point `>= call_t` with any model-legal result, OR never take effect at all!)
//   - Minimal conflicting sub-history shrinker (`shrink_counterexample`)
//   - ASCII and standalone SVG timeline renderers for counterexample diagnosis
import std;
import dictionary;

namespace linearize;

const MAX_OPS: i64 = 256;

struct StepRes<S, Res> {
    next: S,
    res:  Res,
    ok:   bool = true,
}

struct OpEvent<Op, Res> {
    client:        i64,
    call_t:        i64,
    ret_t:         i64,
    op:            Op,
    res:           Res,
    indeterminate: bool = false,
}

struct History<Op, Res> {
    events: OpEvent<Op, Res>[>..] = [],
}

struct CheckReport {
    linearizable: bool = false,
    budget_hit:   bool = false,
    states_seen:  i64  = 0,
}

fn history_clear<Op, Res>(h: History<Op, Res>&) {
    h.events.clear();
}

fn record<Op, Res>(h: History<Op, Res>&, client: i64, call_t: i64, ret_t: i64, op: Op, res: Res) {
    assert(ret_t >= call_t);
    h.events.push(OpEvent<Op, Res> {
        client: client, call_t: call_t, ret_t: ret_t, op: op, res: res, indeterminate: false,
    });
}

// Record an operation that timed out or straddled a crash boundary:
// it may legally linearize at any point `>= call_t` (with any legal model result) OR be omitted.
fn record_indeterminate<Op, Res>(h: History<Op, Res>&, client: i64, call_t: i64, op: Op, dummy_res: Res) {
    h.events.push(OpEvent<Op, Res> {
        client: client, call_t: call_t, ret_t: call_t, op: op, res: dummy_res, indeterminate: true,
    });
}

// 256-bit mask helpers (`u64[4]`).
struct Mask256 {
    w: u64[4] = [0, 0, 0, 0],
}

// Exact mask + caller state-hash key for Wing-Gong memoization.
// shortcut: relies on caller-supplied `StateHash(S)` being collision-free for distinct reachable states.
struct VisitKey {
    w0: u64,
    w1: u64,
    w2: u64,
    w3: u64,
    sh: u64,
}

pure fn mask_zero() -> Mask256 = Mask256 { w: [0, 0, 0, 0] };

pure fn mask_has(m: Mask256, idx: i64) -> bool {
    let wi = idx >> 6;
    let bi = (idx & 63) as u64;
    return ((m.w[wi] >> bi) & 1) != 0;
}

pure fn mask_set(m: Mask256, idx: i64) -> Mask256 {
    var out = m;
    let wi = idx >> 6;
    let bi = (idx & 63) as u64;
    out.w[wi] |= (1 as u64) << bi;
    return out;
}

pure fn mask_covers(m: Mask256, req: Mask256) -> bool {
    return (m.w[0] & req.w[0]) == req.w[0]
        && (m.w[1] & req.w[1]) == req.w[1]
        && (m.w[2] & req.w[2]) == req.w[2]
        && (m.w[3] & req.w[3]) == req.w[3];
}

// Verify whether concurrent history `h` (<= 256 ops, including indeterminate/crashed ops)
// is linearizable against pure sequential model `Step(S, Op) -> StepRes<S, Res>` and
// equality comparator `ResEq(Res, Res) -> bool` + state hash `StateHash(S) -> u64`.
// On success, writes the linearization order (indices into `h.events`) into `order_out`.
fn check_bounded<S, Op, Res,
                 Step: fn(S, Op) -> StepRes<S, Res>,
                 ResEq: fn(Res, Res) -> bool,
                 StateHash: fn(S) -> u64>(
    h: const History<Op, Res>&,
    init: S,
    order_out: i64[>..]&,
    max_states: i64
) -> CheckReport {
    order_out.clear();
    let n = h.events.len;
    if n == 0 { return CheckReport { linearizable: true, budget_hit: false, states_seen: 1 }; }
    assert(n <= MAX_OPS);

    // Required mask = all completed (non-indeterminate) operations.
    var req_mask = mask_zero();
    for i in 0..n {
        if !h.events[i].indeterminate {
            req_mask = mask_set(req_mask, i);
        }
    }

    var visited = dictionary<VisitKey, empty> {};
    var st_mask:   Mask256[>..] = [];
    var st_val:    S[>..]       = [];
    var st_cand:   i64[>..]     = [];
    var st_chosen: i64[>..]     = [];

    st_mask.push(mask_zero());
    st_val.push(init);
    st_cand.push(0);
    st_chosen.push(-1);
    var states_seen: i64 = 1;

    while st_mask.len > 0 {
        let top = st_mask.len - 1;
        let mask = st_mask[top];
        if mask_covers(mask, req_mask) {
            for k in 1..st_chosen.len { order_out.push(st_chosen[k]); }
            return CheckReport { linearizable: true, budget_hit: false, states_seen: states_seen };
        }
        // Wing-Gong rule: earliest return timestamp among all unlinearized COMPLETED ops.
        var has_fin = false;
        var min_fin: i64 = 0;
        for i in 0..n {
            if !mask_has(mask, i) && !h.events[i].indeterminate {
                if !has_fin || h.events[i].ret_t < min_fin {
                    min_fin = h.events[i].ret_t;
                    has_fin = true;
                }
            }
        }

        var found = false;
        var cand = st_cand[top];
        while cand < n {
            let i = cand;
            cand += 1;
            if mask_has(mask, i) { continue; }
            let ev = h.events[i];
            // Only operations invoked at or before `min_fin` may legally linearize next.
            if has_fin && ev.call_t > min_fin { continue; }
            let step = Step(st_val[top], ev.op);
            if !step.ok { continue; }
            // Completed ops must match their observed return; indeterminate ops accept any legal return!
            if !ev.indeterminate && !ResEq(step.res, ev.res) { continue; }

            let nmask = mask_set(mask, i);
            let vkey = VisitKey {
                w0: nmask.w[0], w1: nmask.w[1], w2: nmask.w[2], w3: nmask.w[3],
                sh: StateHash(step.next),
            };
            if !visited.insert(vkey, empty {}) { continue; }
            states_seen += 1;
            if max_states > 0 && states_seen > max_states {
                return CheckReport { linearizable: false, budget_hit: true, states_seen: states_seen };
            }
            st_cand[top] = cand;
            st_mask.push(nmask);
            st_val.push(step.next);
            st_cand.push(0);
            st_chosen.push(i);
            found = true;
            break;
        }
        if !found {
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
            st_chosen.pop();
        }
    }
    return CheckReport { linearizable: false, budget_hit: false, states_seen: states_seen };
}

fn check<S, Op, Res,
         Step: fn(S, Op) -> StepRes<S, Res>,
         ResEq: fn(Res, Res) -> bool,
         StateHash: fn(S) -> u64>(
    h: const History<Op, Res>&,
    init: S,
    order_out: i64[>..]&
) -> CheckReport {
    return check_bounded(h, init, order_out, 250000, Step, ResEq, StateHash);
}

// Exact-equality Wing-Gong checker: uses `StateHash(S)` buckets + exact `StateEq(S, S)` verification
// so 64-bit hash collisions can NEVER cause false negatives or missed linearizations!
fn check_exact_bounded<S, Op, Res,
                       Step: fn(S, Op) -> StepRes<S, Res>,
                       ResEq: fn(Res, Res) -> bool,
                       StateHash: fn(S) -> u64,
                       StateEq: fn(S, S) -> bool>(
    h: const History<Op, Res>&,
    init: S,
    order_out: i64[>..]&,
    max_states: i64
) -> CheckReport {
    order_out.clear();
    let n = h.events.len;
    if n == 0 { return CheckReport { linearizable: true, budget_hit: false, states_seen: 1 }; }
    if n > MAX_OPS { return CheckReport { linearizable: false, budget_hit: true, states_seen: 0 }; }

    var req_mask = mask_zero();
    for i in 0..n {
        if !h.events[i].indeterminate {
            req_mask = mask_set(req_mask, i);
        }
    }

    // Hash-bucket chaining over `(mask, StateHash)` storing exact states for collision-proof `StateEq`!
    var bucket_head = dictionary<VisitKey, i64> {};
    var seen_vals: S[>..]   = [];
    var seen_next: i64[>..] = [];

    var st_mask:   Mask256[>..] = [];
    var st_val:    S[>..]       = [];
    var st_cand:   i64[>..]     = [];
    var st_chosen: i64[>..]     = [];

    st_mask.push(mask_zero());
    st_val.push(init);
    st_cand.push(0);
    st_chosen.push(-1);
    var states_seen: i64 = 1;

    while st_mask.len > 0 {
        let top = st_mask.len - 1;
        let mask = st_mask[top];
        if mask_covers(mask, req_mask) {
            for k in 1..st_chosen.len { order_out.push(st_chosen[k]); }
            return CheckReport { linearizable: true, budget_hit: false, states_seen: states_seen };
        }
        var has_fin = false;
        var min_fin: i64 = 0;
        for i in 0..n {
            if !mask_has(mask, i) && !h.events[i].indeterminate {
                if !has_fin || h.events[i].ret_t < min_fin {
                    min_fin = h.events[i].ret_t;
                    has_fin = true;
                }
            }
        }

        var found = false;
        var cand = st_cand[top];
        while cand < n {
            let i = cand;
            cand += 1;
            if mask_has(mask, i) { continue; }
            let ev = h.events[i];
            if has_fin && ev.call_t > min_fin { continue; }
            let step = Step(st_val[top], ev.op);
            if !step.ok { continue; }
            if !ev.indeterminate && !ResEq(step.res, ev.res) { continue; }

            let nmask = mask_set(mask, i);
            let vkey = VisitKey {
                w0: nmask.w[0], w1: nmask.w[1], w2: nmask.w[2], w3: nmask.w[3],
                sh: StateHash(step.next),
            };
            let head = bucket_head.get(vkey) ?? -1;
            var dup = false;
            var cur = head;
            while cur >= 0 {
                if StateEq(seen_vals[cur], step.next) { dup = true; break; }
                cur = seen_next[cur];
            }
            if dup { continue; }
            let ni = seen_vals.len;
            seen_vals.push(step.next);
            seen_next.push(head);
            let _ = bucket_head.insert(vkey, ni);

            states_seen += 1;
            if max_states > 0 && states_seen > max_states {
                return CheckReport { linearizable: false, budget_hit: true, states_seen: states_seen };
            }
            st_cand[top] = cand;
            st_mask.push(nmask);
            st_val.push(step.next);
            st_cand.push(0);
            st_chosen.push(i);
            found = true;
            break;
        }
        if !found {
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
            st_chosen.pop();
        }
    }
    return CheckReport { linearizable: false, budget_hit: false, states_seen: states_seen };
}

// Collects all deduplicated reachable final states of a bounded quiescent segment (`<= MAX_OPS`)
// starting from a set of input states `in_states`, so concurrent writes before a cut NEVER cause false negatives!
fn collect_segment_finals<S, Op, Res,
                          Step: fn(S, Op) -> StepRes<S, Res>,
                          ResEq: fn(Res, Res) -> bool,
                          StateHash: fn(S) -> u64,
                          StateEq: fn(S, S) -> bool>(
    h: const History<Op, Res>&,
    in_states: const S[:],
    out_states: S[>..]&,
    max_states: i64
) -> CheckReport {
    out_states.clear();
    let n = h.events.len;
    if n == 0 {
        for s0 in in_states { out_states.push(s0); }
        return CheckReport { linearizable: in_states.len > 0, budget_hit: false, states_seen: in_states.len };
    }
    if n > MAX_OPS { return CheckReport { linearizable: false, budget_hit: true, states_seen: 0 }; }

    var req_mask = mask_zero();
    for i in 0..n {
        if !h.events[i].indeterminate { req_mask = mask_set(req_mask, i); }
    }

    var bucket_head = dictionary<VisitKey, i64> {};
    var seen_vals: S[>..]   = [];
    var seen_next: i64[>..] = [];
    var fin_hashes: u64[>..] = [];

    var st_mask: Mask256[>..] = [];
    var st_val:  S[>..]       = [];
    var st_cand: i64[>..]     = [];
    var states_seen: i64 = 0;
    var truncated: bool = false;

    for s0 in in_states {
        st_mask.push(mask_zero());
        st_val.push(s0);
        st_cand.push(0);
        states_seen += 1;
    }

    while st_mask.len > 0 {
        let top = st_mask.len - 1;
        let mask = st_mask[top];
        if mask_covers(mask, req_mask) {
            let fs = st_val[top];
            let fh = StateHash(fs);
            var dup_f = false;
            for fi in 0..out_states.len {
                if fin_hashes[fi] == fh && StateEq(out_states[fi], fs) { dup_f = true; break; }
            }
            if !dup_f {
                if out_states.len < 64 {
                    out_states.push(fs);
                    fin_hashes.push(fh);
                } else {
                    truncated = true;
                }
            }
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
            continue;
        }
        var has_fin = false;
        var min_fin: i64 = 0;
        for i in 0..n {
            if !mask_has(mask, i) && !h.events[i].indeterminate {
                if !has_fin || h.events[i].ret_t < min_fin {
                    min_fin = h.events[i].ret_t;
                    has_fin = true;
                }
            }
        }
        var found = false;
        var cand = st_cand[top];
        while cand < n {
            let i = cand;
            cand += 1;
            if mask_has(mask, i) { continue; }
            let ev = h.events[i];
            if has_fin && ev.call_t > min_fin { continue; }
            let step = Step(st_val[top], ev.op);
            if !step.ok { continue; }
            if !ev.indeterminate && !ResEq(step.res, ev.res) { continue; }
            let nmask = mask_set(mask, i);
            let vkey = VisitKey {
                w0: nmask.w[0], w1: nmask.w[1], w2: nmask.w[2], w3: nmask.w[3],
                sh: StateHash(step.next),
            };
            let head = bucket_head.get(vkey) ?? -1;
            var dup = false;
            var cur = head;
            while cur >= 0 {
                if StateEq(seen_vals[cur], step.next) { dup = true; break; }
                cur = seen_next[cur];
            }
            if dup { continue; }
            let ni = seen_vals.len;
            seen_vals.push(step.next);
            seen_next.push(head);
            let _ = bucket_head.insert(vkey, ni);
            states_seen += 1;
            if max_states > 0 && states_seen > max_states {
                return CheckReport { linearizable: out_states.len > 0, budget_hit: true, states_seen: states_seen };
            }
            st_cand[top] = cand;
            st_mask.push(nmask);
            st_val.push(step.next);
            st_cand.push(0);
            found = true;
            break;
        }
        if !found {
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
        }
    }
    return CheckReport { linearizable: out_states.len > 0, budget_hit: truncated, states_seen: states_seen };
}

// Partitioned Porcupine checker: lifts `MAX_OPS = 256` to 4,096+ op histories by partitioning
// independent keys (`KeyOf(Op) -> i64`) AND splitting each key history at quiescent cuts
// (`max_ret_so_far < next_call_t`, propagating the FULL deduplicated reachable post-state set across cuts)!
fn check_partitioned<S, Op, Res,
                     Step: fn(S, Op) -> StepRes<S, Res>,
                     ResEq: fn(Res, Res) -> bool,
                     StateHash: fn(S) -> u64,
                     StateEq: fn(S, S) -> bool,
                     KeyOf: fn(Op) -> i64>(
    h: const History<Op, Res>&,
    init: S,
    max_states_per_seg: i64 = 100000
) -> CheckReport {
    let n = h.events.len;
    if n == 0 { return CheckReport { linearizable: true, budget_hit: false, states_seen: 1 }; }

    var key_map = dictionary<i64, i64> {};
    var key_cnts: i64[>..] = [];
    var ev_kid: i64[>..] = [];
    for i in 0..n {
        let k = KeyOf(h.events[i].op);
        let kid = key_map.get(k) ?? -1;
        if kid < 0 {
            let nk = key_cnts.len;
            let _ = key_map.insert(k, nk);
            key_cnts.push(1);
            ev_kid.push(nk);
        } else {
            key_cnts[kid] += 1;
            ev_kid.push(kid);
        }
    }
    let nkeys = key_cnts.len;
    var k_off: i64[>..] = [];
    var cur: i64 = 0;
    for c in key_cnts { k_off.push(cur); cur += c; }
    k_off.push(cur);
    var k_fill: i64[>..] = [];
    for i in 0..nkeys { k_fill.push(k_off[i]); }
    var k_evs: i64[>..] = [];
    k_evs.resize(n, 0);
    for i in 0..n {
        let kid = ev_kid[i];
        k_evs[k_fill[kid]] = i;
        k_fill[kid] += 1;
    }

    var total_seen: i64 = 0;
    var seg = History<Op, Res> {};
    var cur_frontier: S[>..] = [];
    var nxt_frontier: S[>..] = [];
    for kid in 0..nkeys {
        let lo = k_off[kid];
        let hi = k_off[kid + 1];
        var idxs: i64[>..] = [];
        for p in lo..hi { idxs.push(k_evs[p]); }
        sort(idxs[..]) { a, b =>
            h.events[a].call_t < h.events[b].call_t ||
            (h.events[a].call_t == h.events[b].call_t && h.events[a].ret_t < h.events[b].ret_t)
        };
        cur_frontier.clear();
        cur_frontier.push(init);
        var any_trunc = false;
        var s0: i64 = 0;
        while s0 < idxs.len {
            var s1 = s0;
            var max_ret = h.events[idxs[s0]].ret_t;
            var has_indet = h.events[idxs[s0]].indeterminate;
            s1 += 1;
            while s1 < idxs.len {
                let ev = h.events[idxs[s1]];
                if !has_indet && ev.call_t > max_ret { break; }
                if ev.indeterminate { has_indet = true; }
                else if ev.ret_t > max_ret { max_ret = ev.ret_t; }
                s1 += 1;
            }
            if s1 - s0 > MAX_OPS {
                return CheckReport { linearizable: false, budget_hit: true, states_seen: total_seen };
            }
            seg.events.clear();
            for j in s0..s1 { seg.events.push(h.events[idxs[j]]); }
            let rep = collect_segment_finals(seg, cur_frontier[..], nxt_frontier, max_states_per_seg,
                                             Step, ResEq, StateHash, StateEq);
            total_seen += rep.states_seen;
            if !rep.linearizable {
                return CheckReport { linearizable: false, budget_hit: rep.budget_hit || any_trunc, states_seen: total_seen };
            }
            if rep.budget_hit { any_trunc = true; }
            cur_frontier.clear();
            for fs in nxt_frontier { cur_frontier.push(fs); }
            s0 = s1;
        }
    }
    return CheckReport { linearizable: true, budget_hit: false, states_seen: total_seen };
}

// Delta-shrink (`ddmin` binary-chunking + 1-minimal pass) a failing history down to a minimal counterexample.
// Scans in reverse chronological order so dependent readers are removed before their writers.
fn shrink_counterexample<S, Op, Res,
                         Step: fn(S, Op) -> StepRes<S, Res>,
                         ResEq: fn(Res, Res) -> bool,
                         StateHash: fn(S) -> u64>(
    src: const History<Op, Res>&,
    init: S,
    out_min: History<Op, Res>&,
    max_states: i64 = 50000
) -> bool {
    out_min.events.clear();
    for ev in src.events { out_min.events.push(ev); }
    var ord: i64[>..] = [];
    let r0 = check_bounded(out_min, init, ord, max_states, Step, ResEq, StateHash);
    if r0.linearizable || r0.budget_hit { return false; }

    var trial = History<Op, Res> { .. };
    // Phase 1: Zeller `ddmin` granularity-2..N chunk deletion (`O(log N)` coarse shrink!).
    var gran: i64 = 2;
    while out_min.events.len > 2 && gran <= out_min.events.len {
        let cur_n = out_min.events.len;
        let chunk = (cur_n + gran - 1) / gran;
        var reduced = false;
        var ci: i64 = gran - 1;
        while ci >= 0 {
            let c0 = ci * chunk;
            let c1 = min(cur_n, c0 + chunk);
            if c0 < c1 && (c1 - c0) < cur_n {
                trial.events.clear();
                for j in 0..cur_n {
                    if j < c0 || j >= c1 { trial.events.push(out_min.events[j]); }
                }
                let rt = check_bounded(trial, init, ord, max_states, Step, ResEq, StateHash);
                if !rt.linearizable && !rt.budget_hit {
                    out_min.events.clear();
                    for ev in trial.events { out_min.events.push(ev); }
                    gran = max(2, gran - 1);
                    reduced = true;
                    break;
                }
            }
            ci -= 1;
        }
        if !reduced {
            if gran >= cur_n { break; }
            gran = min(cur_n, gran * 2);
        }
    }
    // Phase 2: 1-minimal single-element polish.
    var progress = true;
    while progress && out_min.events.len > 1 {
        progress = false;
        let cur_n = out_min.events.len;
        for rskip in 0..cur_n {
            let skip = cur_n - 1 - rskip;
            trial.events.clear();
            for j in 0..cur_n {
                if j != skip { trial.events.push(out_min.events[j]); }
            }
            let rt = check_bounded(trial, init, ord, max_states, Step, ResEq, StateHash);
            if !rt.linearizable && !rt.budget_hit {
                out_min.events.clear();
                for ev in trial.events { out_min.events.push(ev); }
                progress = true;
                break;
            }
        }
    }
    return true;
}

struct TimeBounds {
    min_t: i64 = 0,
    max_t: i64 = 1,
    span:  f64 = 1.0,
}

fn history_time_bounds<Op, Res>(h: const History<Op, Res>&) -> TimeBounds {
    let n = h.events.len;
    if n == 0 { return TimeBounds { .. }; }
    var min_t = h.events[0].call_t;
    var max_t = if h.events[0].indeterminate { h.events[0].call_t } else { h.events[0].ret_t };
    for i in 1..n {
        let ev = h.events[i];
        if ev.call_t < min_t { min_t = ev.call_t; }
        let ef = if ev.indeterminate { ev.call_t } else { ev.ret_t };
        if ef > max_t { max_t = ef; }
    }
    let diff = ((max_t as! u64) - (min_t as! u64)) as f64;
    let span = if diff > 1.0 { diff } else { 1.0 };
    return TimeBounds { min_t: min_t, max_t: max_t, span: span };
}

fn append_xml_escaped(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c == '&' { out.append("&amp;"); }
        else if c == '<' { out.append("&lt;"); }
        else if c == '>' { out.append("&gt;"); }
        else { out.push(c); }
    }
}

// Formats an ASCII concurrency timeline diagram for quick terminal inspection.
fn format_timeline<Op, Res, FmtOp: fn(Op, Res, bool, u8[>..]&)>(
    h: const History<Op, Res>&, out: u8[>..]&
) {
    let n = h.events.len;
    if n == 0 { out.append("(empty history)\n"); return; }
    let tb = history_time_bounds(h);
    let min_u = tb.min_t as! u64;
    let width: i64 = 40;
    format(out, "Linearizability Timeline (", n, " ops, t=", tb.min_t, "..", tb.max_t, "):\n");
    var lbl: u8[>..] = [];
    for i in 0..n {
        let ev = h.events[i];
        let s = (((((ev.call_t as! u64) - min_u) as f64) * (width as f64)) / tb.span) as! i64;
        let e = if ev.indeterminate { width }
                else { max(s, (((((ev.ret_t as! u64) - min_u) as f64) * (width as f64)) / tb.span) as! i64) };
        format(out, "  #", i, " c", ev.client, " [", ev.call_t, "..");
        if ev.indeterminate { out.append("?]"); } else { format(out, ev.ret_t, "]"); }
        out.push(' ');
        for col in 0..(width + 1) {
            if col < s || col > e { out.push(' '); }
            else if ev.indeterminate && col == e { out.push('?'); }
            else if col == s && col == e { out.push('*'); }
            else if col == s { out.push('['); }
            else if col == e { out.push(']'); }
            else { out.push('-'); }
        }
        out.push(' ');
        lbl.clear();
        FmtOp(ev.op, ev.res, ev.indeterminate, lbl);
        out.append(lbl[..]);
        out.push('\n');
    }
}

// Formats a standalone SVG concurrency timeline (blue = completed, orange dashed = indeterminate).
fn format_svg_timeline<Op, Res, FmtOp: fn(Op, Res, bool, u8[>..]&)>(
    h: const History<Op, Res>&, out: u8[>..]&
) {
    let n = h.events.len;
    let row_h: i64 = 28;
    let pad_l: i64 = 70;
    let bar_w: i64 = 520;
    let svg_w: i64 = 840;
    let svg_h: i64 = 40 + n * row_h;
    let tb = history_time_bounds(h);
    let min_u = tb.min_t as! u64;
    format(out, "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"", svg_w, "\" height=\"", svg_h,
           "\" viewBox=\"0 0 ", svg_w, " ", svg_h, "\">\n");
    out.append("<rect width=\"100%\" height=\"100%\" fill=\"#0f172a\"/>\n");
    var lbl: u8[>..] = [];
    for i in 0..n {
        let ev = h.events[i];
        let y = 20 + i * row_h;
        let x1 = pad_l + (((((ev.call_t as! u64) - min_u) as f64) * (bar_w as f64)) / tb.span) as! i64;
        let x2 = if ev.indeterminate { pad_l + bar_w }
                 else { max(x1 + 6, pad_l + (((((ev.ret_t as! u64) - min_u) as f64) * (bar_w as f64)) / tb.span) as! i64) };
        let w = max(6, x2 - x1);
        format(out, "<text x=\"8\" y=\"", y + 14, "\" fill=\"#cbd5e1\" font-family=\"monospace\" font-size=\"11\">c",
               ev.client, " #", i, "</text>\n");
        if ev.indeterminate {
            format(out, "<rect x=\"", x1, "\" y=\"", y + 2, "\" width=\"", w,
                   "\" height=\"16\" rx=\"3\" fill=\"#f97316\" fill-opacity=\"0.35\" stroke=\"#fb923c\" stroke-dasharray=\"4,2\"/>\n");
        } else {
            format(out, "<rect x=\"", x1, "\" y=\"", y + 2, "\" width=\"", w,
                   "\" height=\"16\" rx=\"3\" fill=\"#38bdf8\" fill-opacity=\"0.35\" stroke=\"#38bdf8\"/>\n");
        }
        lbl.clear();
        FmtOp(ev.op, ev.res, ev.indeterminate, lbl);
        format(out, "<text x=\"", pad_l + bar_w + 12, "\" y=\"", y + 14,
               "\" fill=\"#e2e8f0\" font-family=\"monospace\" font-size=\"11\">");
        append_xml_escaped(out, lbl[..]);
        out.append("</text>\n");
    }
    out.append("</svg>\n");
}
