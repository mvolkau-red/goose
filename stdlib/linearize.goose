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
import sim;

namespace linearize;

const MAX_OPS: i64 = 256;

struct StepRes<S, Res> {
    next:      S,
    res:       Res,
    ok:        bool = true,
    // Global purity contract for Lowe/Wing-Gong τ-reduction: set `true` ONLY if `op` NEVER mutates
    // state in ANY reachable state (`forall s: Step(s, op).next == s`), never for locally no-op writes!
    read_only: bool = false,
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

pure fn mask_eq(a: Mask256, b: Mask256) -> bool {
    return a.w[0] == b.w[0] && a.w[1] == b.w[1] && a.w[2] == b.w[2] && a.w[3] == b.w[3];
}

// 53B-VERIF-UNIFY + 53C-CAUSAL-CEX-V2: Unified Wing-Gong / Lowe DFS core with:
//   - `ctz(~m)` bitmask `min_fin`/`cand` scan (Zen2 163x)
//   - Sound post-`req_mask` indeterminate exploration under `collect_all` (explores both omitted & post-`req` indeterminate ops!)
//   - Lowe/Wing-Gong τ-reduction (2^K -> K): forces state-preserving completed ops when either `step.read_only`
//     or no concurrent unlinearized op (`call_t <= ev.ret_t`) can mutate `S`!
fn wing_gong_core<S, Op, Res,
                  Step: fn(S, Op) -> StepRes<S, Res>,
                  ResEq: fn(Res, Res) -> bool,
                  StateHash: fn(S) -> u64,
                  StateEq: fn(S, S) -> bool>(
    h: const History<Op, Res>&,
    in_states: const S[:],
    exact_eq: bool,
    collect_all: bool,
    collect_masks: bool,
    order_out: i64[>..]&,
    out_states: S[>..]&,
    out_masks: Mask256[>..]&,
    max_states: i64
) -> CheckReport {
    order_out.clear();
    out_states.clear();
    out_masks.clear();
    let n = h.events.len;
    if n == 0 {
        if collect_all {
            for s0 in in_states {
                out_states.push(s0);
                if collect_masks { out_masks.push(mask_zero()); }
            }
            return CheckReport { linearizable: in_states.len > 0, budget_hit: false, states_seen: in_states.len };
        }
        return CheckReport { linearizable: in_states.len > 0, budget_hit: false, states_seen: 1 };
    }
    if n > MAX_OPS { return CheckReport { linearizable: false, budget_hit: true, states_seen: 0 }; }

    let nwords = (n + 63) >> 6;
    var active_mask = mask_zero();
    var req_mask = mask_zero();
    for i in 0..n {
        active_mask = mask_set(active_mask, i);
        if !h.events[i].indeterminate { req_mask = mask_set(req_mask, i); }
    }

    var visited = dictionary<VisitKey, empty> {};
    var bucket_head = dictionary<VisitKey, i64> {};
    var seen_vals: S[>..]    = [];
    var seen_next: i64[>..]  = [];
    var fin_hashes: u64[>..] = [];

    var st_mask:   Mask256[>..] = [];
    var st_val:    S[>..]       = [];
    var st_cand:   i64[>..]     = [];
    var st_chosen: i64[>..]     = [];
    var states_seen: i64 = 0;
    var truncated = false;

    for s0 in in_states {
        st_mask.push(mask_zero());
        st_val.push(s0);
        st_cand.push(0);
        if !collect_all { st_chosen.push(-1); }
        states_seen += 1;
    }

    while st_mask.len > 0 {
        let top = st_mask.len - 1;
        let mask = st_mask[top];
        let req_done = mask_covers(mask, req_mask);
        if req_done {
            if !collect_all {
                for k in 1..st_chosen.len { order_out.push(st_chosen[k]); }
                return CheckReport { linearizable: true, budget_hit: false, states_seen: states_seen };
            }
            if st_cand[top] == 0 {
                let fs = st_val[top];
                let fh = StateHash(fs);
                var dup_f = false;
                for fi in 0..out_states.len {
                    if fin_hashes[fi] == fh && StateEq(out_states[fi], fs) &&
                       (!collect_masks || mask_eq(out_masks[fi], mask)) {
                        dup_f = true;
                        break;
                    }
                }
                if !dup_f {
                    if out_states.len < 64 {
                        out_states.push(fs);
                        fin_hashes.push(fh);
                        if collect_masks { out_masks.push(mask); }
                    } else {
                        truncated = true;
                    }
                }
            }
            // Only pop immediately if NO unlinearized indeterminate ops remain; otherwise
            // fall through to explore post-`req_mask` indeterminate linearizations!
            if mask_covers(mask, active_mask) {
                st_mask.pop();
                st_val.pop();
                st_cand.pop();
                continue;
            }
        }
        // Wing-Gong rule via `ctz`: scan ONLY unlinearized completed ops (`req_mask & ~mask`).
        var has_fin = false;
        var min_fin: i64 = 0;
        if !req_done {
            for wi in 0..nwords {
                var rw = req_mask.w[wi] & ~mask.w[wi];
                while rw != 0 {
                    let i = (wi << 6) + ctz(rw);
                    rw &= rw - 1;
                    let rt = h.events[i].ret_t;
                    if !has_fin || rt < min_fin { min_fin = rt; has_fin = true; }
                }
            }
        }

        // Lowe/Wing-Gong τ-reduction (`2^K -> K`): on first entry into a non-terminal frame (`!collect_all`),
        // force any eligible completed state-preserving op `i` that either declares `read_only` OR has
        // zero concurrent state-mutating ops (`call_t <= ev[i].ret_t`), pruning all sibling branches!
        if !collect_all && !req_done && st_cand[top] == 0 {
            let cur_s = st_val[top];
            let cur_sh = StateHash(cur_s);
            var forced_idx: i64 = -1;
            var forced_next = cur_s;
            var forced_sh: u64 = cur_sh;
            for wi in 0..nwords {
                var rw = req_mask.w[wi] & ~mask.w[wi];
                while rw != 0 {
                    let i = (wi << 6) + ctz(rw);
                    rw &= rw - 1;
                    let ev = h.events[i];
                    if has_fin && ev.call_t > min_fin { continue; }
                    let step = Step(cur_s, ev.op);
                    if !step.ok || !ResEq(step.res, ev.res) { continue; }
                    let nsh = StateHash(step.next);
                    if nsh != cur_sh || (exact_eq && !StateEq(step.next, cur_s)) { continue; }
                    var can_force = step.read_only;
                    if !can_force {
                        can_force = true;
                        for wj in 0..nwords {
                            var aw = active_mask.w[wj] & ~mask.w[wj];
                            while aw != 0 {
                                let j = (wj << 6) + ctz(aw);
                                aw &= aw - 1;
                                if j == i || h.events[j].call_t > ev.ret_t { continue; }
                                let sj = Step(cur_s, h.events[j].op);
                                if sj.ok {
                                    let jsh = StateHash(sj.next);
                                    if jsh != cur_sh || (exact_eq && !StateEq(sj.next, cur_s)) {
                                        can_force = false;
                                        break;
                                    }
                                }
                            }
                            if !can_force { break; }
                        }
                    }
                    if can_force {
                        forced_idx = i;
                        forced_next = step.next;
                        forced_sh = nsh;
                        break;
                    }
                }
                if forced_idx >= 0 { break; }
            }
            if forced_idx >= 0 {
                // Prune all siblings on backtrack: `forced_idx` strictly dominates every sibling ordering.
                st_cand[top] = n;
                let nmask = mask_set(mask, forced_idx);
                let vkey = VisitKey {
                    w0: nmask.w[0], w1: nmask.w[1], w2: nmask.w[2], w3: nmask.w[3],
                    sh: forced_sh,
                };
                var dup_tau = false;
                if exact_eq {
                    let head = bucket_head.get(vkey) ?? -1;
                    var cur = head;
                    while cur >= 0 {
                        if StateEq(seen_vals[cur], forced_next) { dup_tau = true; break; }
                        cur = seen_next[cur];
                    }
                    if !dup_tau {
                        let ni = seen_vals.len;
                        seen_vals.push(forced_next);
                        seen_next.push(head);
                        let _ = bucket_head.insert(vkey, ni);
                    }
                } else {
                    if !visited.insert(vkey, empty {}) { dup_tau = true; }
                }
                if dup_tau {
                    st_mask.pop();
                    st_val.pop();
                    st_cand.pop();
                    st_chosen.pop();
                    continue;
                }
                states_seen += 1;
                if max_states > 0 && states_seen > max_states {
                    return CheckReport { linearizable: false, budget_hit: true, states_seen: states_seen };
                }
                st_mask.push(nmask);
                st_val.push(forced_next);
                st_cand.push(0);
                st_chosen.push(forced_idx);
                continue;
            }
        }

        // Candidate loop via `ctz`: jump directly to set bits of `active_mask & ~mask` at `>= cand`.
        var found = false;
        var cand = st_cand[top];
        while cand < n {
            let wi = cand >> 6;
            let bi = (cand & 63) as! u64;
            let avail = (active_mask.w[wi] & ~mask.w[wi]) & (~(0 as u64) << bi);
            if avail == 0 {
                cand = (wi + 1) << 6;
                continue;
            }
            let i = (wi << 6) + ctz(avail);
            cand = i + 1;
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
            if exact_eq {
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
            } else {
                if !visited.insert(vkey, empty {}) { continue; }
            }

            states_seen += 1;
            if max_states > 0 && states_seen > max_states {
                return CheckReport { linearizable: collect_all && out_states.len > 0, budget_hit: true, states_seen: states_seen };
            }
            st_cand[top] = cand;
            st_mask.push(nmask);
            st_val.push(step.next);
            st_cand.push(0);
            if !collect_all { st_chosen.push(i); }
            found = true;
            break;
        }
        if !found {
            st_mask.pop();
            st_val.pop();
            st_cand.pop();
            if !collect_all { st_chosen.pop(); }
        }
    }
    return CheckReport {
        linearizable: collect_all && out_states.len > 0,
        budget_hit: collect_all && truncated,
        states_seen: states_seen,
    };
}

// Verify whether concurrent history `h` (<= 256 ops, including indeterminate/crashed ops)
// is linearizable against pure sequential model `Step(S, Op) -> StepRes<S, Res>` and
// equality comparator `ResEq(Res, Res) -> bool` + state hash `StateHash(S) -> u64`.
// On success, writes the linearization order (indices into `h.events`) into `order_out`.
pure fn linearize_eq_any<S>(a: S, b: S) -> bool { let _ = a; let _ = b; return true; }

fn check_bounded<S, Op, Res,
                 Step: fn(S, Op) -> StepRes<S, Res>,
                 ResEq: fn(Res, Res) -> bool,
                 StateHash: fn(S) -> u64>(
    h: const History<Op, Res>&,
    init: S,
    order_out: i64[>..]&,
    max_states: i64
) -> CheckReport {
    let in_s: S[1] = [init];
    var dummy_out: S[>..] = [];
    var dummy_masks: Mask256[>..] = [];
    return wing_gong_core(h, in_s[..], false, false, false, order_out, dummy_out, dummy_masks, max_states,
                          Step, ResEq, StateHash, linearize_eq_any);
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
    let in_s: S[1] = [init];
    var dummy_out: S[>..] = [];
    var dummy_masks: Mask256[>..] = [];
    return wing_gong_core(h, in_s[..], true, false, false, order_out, dummy_out, dummy_masks, max_states,
                          Step, ResEq, StateHash, StateEq);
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
    var dummy_ord: i64[>..] = [];
    var dummy_masks: Mask256[>..] = [];
    return wing_gong_core(h, in_states, true, true, false, dummy_ord, out_states, dummy_masks, max_states,
                          Step, ResEq, StateHash, StateEq);
}

// 53B-VERIF-UNIFY: Brute-force `N <= 6` (`<= 720` permutations) exhaustive small-model oracle.
// Zero bitmask/memoization/Wing-Gong pruning: checks every legal happens-before total order of
// all completed ops plus any subset of indeterminate ops directly against `Step` & `ResEq`!
fn check_oracle_small<S, Op, Res,
                      Step: fn(S, Op) -> StepRes<S, Res>,
                      ResEq: fn(Res, Res) -> bool>(
    h: const History<Op, Res>&,
    init: S
) -> bool {
    let n = h.events.len;
    assert(n <= 6);
    if n == 0 { return true; }
    // Iterative DFS over subsets of ops (all completed ops required; indeterminate ops optional),
    // enforcing real-time happens-before: `ev[a].ret_t < ev[b].call_t => a` cannot appear after `b`.
    var used:    u8[6] = [0; 6];
    var st_val:  S[7]  = [init; 7];
    var st_next: i64[7] = [0; 7];
    var st_pick: i64[7] = [-1; 7];
    var depth: i64 = 0;
    while depth >= 0 {
        // Check if every completed op has been placed.
        var all_comp = true;
        for i in 0..n {
            if !h.events[i].indeterminate && used[i] == 0 { all_comp = false; break; }
        }
        if all_comp { return true; }
        var advanced = false;
        while st_next[depth] < n {
            let i = st_next[depth];
            st_next[depth] = i + 1;
            if used[i] != 0 { continue; }
            // Real-time happens-before check: no unplaced completed op `j` finished strictly before `i` was called.
            let ci = h.events[i].call_t;
            var hb_ok = true;
            for j in 0..n {
                if used[j] == 0 && !h.events[j].indeterminate && h.events[j].ret_t < ci {
                    hb_ok = false;
                    break;
                }
            }
            if !hb_ok { continue; }
            let step = Step(st_val[depth], h.events[i].op);
            if !step.ok { continue; }
            if !h.events[i].indeterminate && !ResEq(step.res, h.events[i].res) { continue; }
            used[i] = 1;
            st_pick[depth] = i;
            depth += 1;
            st_val[depth] = step.next;
            st_next[depth] = 0;
            advanced = true;
            break;
        }
        if !advanced {
            depth -= 1;
            if depth >= 0 { used[st_pick[depth]] = 0; }
        }
    }
    return false;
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
        var cur_used: u64[>..] = [0];
        var nxt_used: u64[>..] = [];
        var nxt_hashes: u64[>..] = [];
        var pending_indet: i64[>..] = [];
        var seg_indet_bit: i64[>..] = [];
        var seg_out_s: S[>..] = [];
        var seg_out_m: Mask256[>..] = [];
        var dummy_ord: i64[>..] = [];
        var any_trunc = false;
        var s0: i64 = 0;
        while s0 < idxs.len {
            // Quiescent cut over COMPLETED ops (`call_t > max_ret`), tracking unresolved indeterminate
            // ops in `(state, used_indet_mask)` across cuts so a single crashed op NEVER disables cutting!
            var s1 = s0;
            var has_comp_ret = false;
            var max_ret: i64 = 0;
            if !h.events[idxs[s0]].indeterminate {
                max_ret = h.events[idxs[s0]].ret_t;
                has_comp_ret = true;
            }
            s1 += 1;
            while s1 < idxs.len {
                let ev = h.events[idxs[s1]];
                if has_comp_ret && ev.call_t > max_ret { break; }
                if !ev.indeterminate {
                    if !has_comp_ret || ev.ret_t > max_ret { max_ret = ev.ret_t; has_comp_ret = true; }
                }
                s1 += 1;
            }
            // Register any newly started indeterminate ops in `[s0..s1)` (up to 64 per key).
            let prev_pending = pending_indet.len;
            for j in s0..s1 {
                if h.events[idxs[j]].indeterminate {
                    if pending_indet.len >= 64 {
                        return CheckReport { linearizable: false, budget_hit: true, states_seen: total_seen };
                    }
                    pending_indet.push(idxs[j]);
                }
            }

            if pending_indet.len == 0 {
                // Fast path: zero indeterminate ops on this key so far.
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
                cur_used.clear();
                for fs in nxt_frontier {
                    cur_frontier.push(fs);
                    cur_used.push(0);
                }
            } else {
                // Carry unused indeterminate ops across quiescent cuts without ever allowing double-execution!
                nxt_frontier.clear();
                nxt_used.clear();
                nxt_hashes.clear();
                var seg_budget_hit = false;
                for fi in 0..cur_frontier.len {
                    let u_prev = cur_used[fi];
                    seg.events.clear();
                    seg_indet_bit.clear();
                    // Add completed ops in `[s0..s1)`.
                    for j in s0..s1 {
                        if !h.events[idxs[j]].indeterminate { seg.events.push(h.events[idxs[j]]); }
                    }
                    // Add still-unused indeterminate ops from earlier segments + new ones in `[s0..s1)`.
                    for b in 0..pending_indet.len {
                        let already_used = b < prev_pending && ((u_prev >> (b as! u64)) & 1) != 0;
                        if !already_used {
                            seg_indet_bit.push(b);
                            seg.events.push(h.events[pending_indet[b]]);
                        }
                    }
                    if seg.events.len > MAX_OPS {
                        seg_budget_hit = true;
                        continue;
                    }
                    let indet_base = seg.events.len - seg_indet_bit.len;
                    let in1: S[1] = [cur_frontier[fi]];
                    let rep = wing_gong_core(seg, in1[..], true, true, true, dummy_ord, seg_out_s, seg_out_m,
                                             max_states_per_seg, Step, ResEq, StateHash, StateEq);
                    total_seen += rep.states_seen;
                    if rep.budget_hit { seg_budget_hit = true; }
                    for oi in 0..seg_out_s.len {
                        let fs = seg_out_s[oi];
                        let fm = seg_out_m[oi];
                        var u_next = u_prev;
                        for bi in 0..seg_indet_bit.len {
                            if mask_has(fm, indet_base + bi) {
                                u_next |= (1 as u64) << (seg_indet_bit[bi] as! u64);
                            }
                        }
                        let fh = StateHash(fs);
                        var dup = false;
                        for ni in 0..nxt_frontier.len {
                            if nxt_used[ni] == u_next && nxt_hashes[ni] == fh && StateEq(nxt_frontier[ni], fs) {
                                dup = true;
                                break;
                            }
                        }
                        if !dup {
                            if nxt_frontier.len < 64 {
                                nxt_frontier.push(fs);
                                nxt_used.push(u_next);
                                nxt_hashes.push(fh);
                            } else {
                                any_trunc = true;
                            }
                        }
                    }
                }
                if nxt_frontier.len == 0 {
                    return CheckReport { linearizable: false, budget_hit: seg_budget_hit || any_trunc, states_seen: total_seen };
                }
                if seg_budget_hit { any_trunc = true; }
                cur_frontier.clear();
                cur_used.clear();
                for ni in 0..nxt_frontier.len {
                    cur_frontier.push(nxt_frontier[ni]);
                    cur_used.push(nxt_used[ni]);
                }
            }
            s0 = s1;
        }
    }
    return CheckReport { linearizable: true, budget_hit: false, states_seen: total_seen };
}

// Delta-shrink (`ddmin`) a failing history down to a 1-minimal counterexample via `sim::shrink_ops_ddmin`.
fn shrink_counterexample<S, Op, Res,
                         Step: fn(S, Op) -> StepRes<S, Res>,
                         ResEq: fn(Res, Res) -> bool,
                         StateHash: fn(S) -> u64>(
    src: const History<Op, Res>&,
    init: S,
    out_min: History<Op, Res>&,
    max_states: i64 = 50000
) -> bool {
    var ord: i64[>..] = [];
    var trial = History<Op, Res> { .. };
    return sim::shrink_ops_ddmin(src.events[..], out_min.events, false) { cand =>
        trial.events.clear();
        for ev in cand { trial.events.push(ev); }
        let rt = check_bounded(trial, init, ord, max_states, Step, ResEq, StateHash);
        rt.linearizable || rt.budget_hit
    };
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

// ============================================================================
// 54B-LAMPORT-REGISTERS-AND-PROOFS: Lamport (1986) SWMR Register Hierarchy
// Sweep-Line Verifier (`Safe < Regular < Atomic` + Sequential Consistency)
// ============================================================================
// Closed intervals `[call_t, ret_t]`:
//   - Fails closed on `ret_t < call_t`, `>1` SWMR writer client, or overlapping writes (`w[k].call_t <= w[k-1].ret_t`).
//   - Exact `O(N log N + N * active)` sweep-line: tracks global `max_seen_write_ord` updated strictly at `READ_END`
//     (processed AFTER `READ_START` at equal timestamps so closed-interval overlaps `[a, t]` & `[t, b]` do not false-trip).
//   - Classifies every history into `REG_CLS_{INVALID, BROKEN, SAFE, REGULAR, ATOMIC}` with first failing op index
//     and human-readable triage (`new_old_inversion` vs `non_concurrent_val` vs `stale_read`).

const REG_READ:  u8 = 0;
const REG_WRITE: u8 = 1;

const REG_CLS_INVALID: u8 = 0;
const REG_CLS_BROKEN:  u8 = 1;
const REG_CLS_SAFE:    u8 = 2;
const REG_CLS_REGULAR: u8 = 3;
const REG_CLS_ATOMIC:  u8 = 4;

struct RegOp {
    client: i64 = 0,
    call_t: i64 = 0,
    ret_t:  i64 = 0,
    kind:   u8  = REG_READ,
    val:    i64 = 0,
}

struct RegCheckReport {
    valid_input:    bool        = false,
    safe:           bool        = false,
    regular:        bool        = false,
    atomic:         bool        = false,
    seq_consistent: bool        = false,
    cls:            u8          = REG_CLS_INVALID,
    first_fail_idx: i64         = -1,
    max_seen_w_ord: i64         = 0,
    ops_checked:    i64         = 0,
    diag:           const u8[:] = "invalid",
}

struct RegSweepEv {
    t:      i64 = 0,
    ev_typ: u8  = 0, // 0 = READ_START, 1 = READ_END (START before END at equal `t` for closed `[call_t, ret_t]`!)
    r_idx:  i64 = 0, // index into `r_orig` array
}

// Binary search: largest write ordinal `k in 0..m` with `w_call[k] <= t` (`k == 0` is virtual `init_val`).
pure fn reg_last_write_started(w_call: const i64[:], t: i64) -> i64 {
    let m = w_call.len - 1;
    if m <= 0 { return 0; }
    var lo: i64 = 1;
    var hi: i64 = m + 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if w_call[mid] <= t { lo = mid + 1; } else { hi = mid; }
    }
    return lo - 1;
}

// O(N log N + N * active) Lamport SWMR Register Hierarchy Sweep-Line Verifier (`Safe < Regular < Atomic` + SC).
fn sweep_line_reg(ops: const RegOp[:], init_val: i64 = 0) -> RegCheckReport {
    let n = ops.len;
    if n == 0 {
        return RegCheckReport {
            valid_input: true, safe: true, regular: true, atomic: true, seq_consistent: true,
            cls: REG_CLS_ATOMIC, first_fail_idx: -1, max_seen_w_ord: 0, ops_checked: 0, diag: "atomic",
        };
    }

    // 1. Validate intervals `[call_t, ret_t]`, enforce SWMR (<=1 writer client), and partition writes vs reads.
    var has_writer = false;
    var writer_client: i64 = 0;
    var w_orig: i64[>..] = [];
    var r_orig: i64[>..] = [];
    for i in 0..n {
        let op = ops[i];
        if op.ret_t < op.call_t {
            return RegCheckReport { first_fail_idx: i, ops_checked: i + 1, diag: "invalid:ret_before_call", .. };
        }
        if op.kind == REG_WRITE {
            if has_writer && op.client != writer_client {
                return RegCheckReport { first_fail_idx: i, ops_checked: i + 1, diag: "invalid:multi_writer", .. };
            }
            has_writer = true;
            writer_client = op.client;
            w_orig.push(i);
        } else if op.kind == REG_READ {
            r_orig.push(i);
        } else {
            return RegCheckReport { first_fail_idx: i, ops_checked: i + 1, diag: "invalid:unknown_kind", .. };
        }
    }

    // 2. Sort writes chronologically via `std::sort` & reject overlapping SWMR writes (closed `[call_t, ret_t]`!).
    sort(w_orig[..]) { a, b =>
        ops[a].call_t < ops[b].call_t || (ops[a].call_t == ops[b].call_t && ops[a].ret_t < ops[b].ret_t)
    };
    let m = w_orig.len;
    for i in 1..m {
        if ops[w_orig[i]].call_t <= ops[w_orig[i - 1]].ret_t {
            return RegCheckReport {
                first_fail_idx: w_orig[i], ops_checked: n, diag: "invalid:overlapping_writes", ..
            };
        }
    }

    // Prepend virtual initial write `0` (`init_val`) at ordinal 0 so `1..m` are actual writes.
    var w_call: i64[>..] = [];
    var w_ret:  i64[>..] = [];
    var w_val:  i64[>..] = [];
    w_call.push(-9223372036854775807 - 1);
    w_ret.push(-9223372036854775807 - 1);
    w_val.push(init_val);
    for wi in w_orig {
        w_call.push(ops[wi].call_t);
        w_ret.push(ops[wi].ret_t);
        w_val.push(ops[wi].val);
    }

    // 3. Build 2*R sweep-line events (`READ_START` before `READ_END` at equal `t`; tie-break starts by `ret_t`!).
    let nr = r_orig.len;
    var evs: RegSweepEv[>..] = [];
    for ri in 0..nr {
        let rop = ops[r_orig[ri]];
        evs.push(RegSweepEv { t: rop.call_t, ev_typ: 0, r_idx: ri });
        evs.push(RegSweepEv { t: rop.ret_t,  ev_typ: 1, r_idx: ri });
    }
    sort(evs[..]) { a, b =>
        if a.t != b.t { a.t < b.t }
        else if a.ev_typ != b.ev_typ { a.ev_typ < b.ev_typ }
        else if a.ev_typ == 0 && ops[r_orig[a.r_idx]].ret_t != ops[r_orig[b.r_idx]].ret_t {
            ops[r_orig[a.r_idx]].ret_t < ops[r_orig[b.r_idx]].ret_t
        } else {
            a.r_idx < b.r_idx
        }
    };

    // 4. Single sweep-line pass evaluating Safe, Regular, and Atomic simultaneously!
    var safe_ok = true;
    var reg_ok = true;
    var atom_ok = true;
    var safe_fail: i64 = -1;
    var reg_fail: i64 = -1;
    var atom_fail: i64 = -1;
    var max_seen: i64 = 0;
    var r_assigned: i64[>..] = [];
    r_assigned.resize(nr, -1);

    // Monotonic sweep pointer `w_fin` tracks largest `k` with `w_ret[k] < cur_t` in O(1) amortized!
    var w_fin: i64 = 0;
    for ev in evs {
        if ev.ev_typ == 0 {
            // READ_START at `ev.t`
            while w_fin < m && w_ret[w_fin + 1] < ev.t { w_fin += 1; }
            let ri = ev.r_idx;
            let oi = r_orig[ri];
            let rop = ops[oi];
            let lo = w_fin;
            let hi = reg_last_write_started(w_call[..], rop.ret_t);

            // Safe: when NO write overlaps `[call_t, ret_t]` (`lo == hi`), MUST read `w_val[lo]`!
            if lo == hi && rop.val != w_val[lo] {
                if safe_ok { safe_ok = false; safe_fail = oi; }
            }

            // Regular: MUST match `w_val[k]` for some `k in [lo..hi]`!
            var reg_match: i64 = -1;
            var k = lo;
            while k <= hi {
                if w_val[k] == rop.val { reg_match = k; break; }
                k += 1;
            }
            if reg_match < 0 {
                if reg_ok { reg_ok = false; reg_fail = oi; }
                if atom_ok { atom_ok = false; atom_fail = oi; }
                r_assigned[ri] = -1;
            } else {
                // Atomic: MUST match `w_val[k]` for some `k in [max(lo, max_seen) .. hi]` (no new-old inversion!).
                let min_ord = if max_seen > lo { max_seen } else { lo };
                var atom_match: i64 = -1;
                var ak = min_ord;
                while ak <= hi {
                    if w_val[ak] == rop.val { atom_match = ak; break; }
                    ak += 1;
                }
                if atom_match < 0 {
                    if atom_ok { atom_ok = false; atom_fail = oi; }
                    r_assigned[ri] = reg_match;
                } else {
                    r_assigned[ri] = atom_match;
                }
            }
        } else {
            // READ_END at `ev.t`: publish observed write ordinal for strictly subsequent reads (`call_t > ev.t`)!
            let ord = r_assigned[ev.r_idx];
            if ord > max_seen { max_seen = ord; }
        }
    }

    // 5. Sequential Consistency (SWMR): exists per-client program-order monotonic assignment `sc_ord in 0..m`.
    var sc_ok = atom_ok;
    if !sc_ok {
        // Check per-client monotonic write-ordinal progression in `call_t` order (respecting writer's own writes).
        var cli_ord = dictionary<i64, i64> {};
        sc_ok = true;
        var w_prog: i64 = 0;
        for ev in evs {
            if ev.ev_typ != 0 { continue; }
            let oi = r_orig[ev.r_idx];
            let rop = ops[oi];
            var min_k: i64 = cli_ord.get(rop.client) ?? 0;
            if has_writer && rop.client == writer_client {
                while w_prog < m && w_ret[w_prog + 1] < rop.call_t { w_prog += 1; }
                if w_prog > min_k { min_k = w_prog; }
            }
            let max_k: i64 = if has_writer && rop.client == writer_client {
                reg_last_write_started(w_call[..], rop.ret_t)
            } else {
                m
            };
            var found_sc: i64 = -1;
            var k = min_k;
            while k <= max_k {
                if w_val[k] == rop.val { found_sc = k; break; }
                k += 1;
            }
            if found_sc < 0 { sc_ok = false; break; }
            let _ = cli_ord.insert(rop.client, found_sc);
        }
    }

    // Enforce Lamport hierarchy invariants (`Atomic => Regular => Safe`).
    if !safe_ok { reg_ok = false; atom_ok = false; }
    if !reg_ok { atom_ok = false; }

    var cls = REG_CLS_BROKEN;
    var fidx = safe_fail;
    var diag: const u8[:] = "violates_safe:stale_read";
    if atom_ok {
        cls = REG_CLS_ATOMIC;
        fidx = -1;
        diag = "atomic";
    } else if reg_ok {
        cls = REG_CLS_REGULAR;
        fidx = atom_fail;
        diag = "regular_not_atomic:new_old_inversion";
    } else if safe_ok {
        cls = REG_CLS_SAFE;
        fidx = reg_fail;
        diag = "safe_not_regular:non_concurrent_val";
    }
    return RegCheckReport {
        valid_input: true, safe: safe_ok, regular: reg_ok, atomic: atom_ok, seq_consistent: sc_ok,
        cls, first_fail_idx: fidx, max_seen_w_ord: max_seen, ops_checked: n, diag,
    };
}

fn check_safe(ops: const RegOp[:], init_val: i64 = 0) -> bool { return sweep_line_reg(ops, init_val).safe; }
fn check_regular(ops: const RegOp[:], init_val: i64 = 0) -> bool { return sweep_line_reg(ops, init_val).regular; }
fn check_atomic(ops: const RegOp[:], init_val: i64 = 0) -> bool { return sweep_line_reg(ops, init_val).atomic; }
