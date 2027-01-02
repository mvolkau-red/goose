// Native Goose `@spec` verification & refinement library (Phase 31C).
//
// Zero new keywords — uses Goose's `@` verification-only notes (`@spec::model`,
// `@spec::action`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`,
// `@spec::refines`), host `sealed struct invariant` types, 0-collision exact
// byte-packed BFS, O(V+E) CTL/LeadsTo temporal checking, zero-JSON in-memory
// `sim` trace conformance, Stage 2/3 Z3 refinement injection, and LSP inline badges.
namespace spec;

import std, os, binary, comptime, sim, trace_ir, app, json, cas, fs, metrics, derive, checks;

// ---- Declarative `@spec::*` typed verification note descriptors ----
struct ModelNote {
    name: const u8[:] = "",
}

struct ActionNote {
    fault:  bool = false,
    weight: i64  = 1,
}

struct InvariantNote {
    name: const u8[:] = "",
}

struct SometimesNote {
    name: const u8[:] = "",
}

struct TemporalNote {
    kind:     const u8[:] = "LeadsTo",
    fairness: const u8[:] = "Weak",
    name:     const u8[:] = "",
}

struct RefinesNote {
    target: const u8[:] = "",
    view:   const u8[:] = "",
    req:    const u8[:] = "",
    ens:    const u8[:] = "",
    hook:   const u8[:] = "",
}

pure fn model(name: const u8[:] = "") -> ModelNote = ModelNote { name }
pure fn action(fault: bool = false, weight: i64 = 1) -> ActionNote = ActionNote { fault, weight }
pure fn invariant(name: const u8[:] = "") -> InvariantNote = InvariantNote { name }
pure fn sometimes(name: const u8[:] = "") -> SometimesNote = SometimesNote { name }
pure fn temporal(kind: const u8[:] = "LeadsTo", fairness: const u8[:] = "Weak",
                 name: const u8[:] = "") -> TemporalNote =
    TemporalNote { kind, fairness, name }
pure fn refines(target: const u8[:] = "", view: const u8[:] = "",
                req: const u8[:] = "", ens: const u8[:] = "",
                hook: const u8[:] = "") -> RefinesNote =
    RefinesNote { target, view, req, ens, hook }

// ---- Temporal property kinds & fairness (CTL + LeadsTo over exact state graph) ----
const TEMP_POSSIBLE:   i64 = 1; // CTL: EF p (at least one reachable state satisfies p)
const TEMP_INEVITABLE: i64 = 2; // CTL: AF p (every path from every initial state reaches p)
const TEMP_RESETTABLE: i64 = 3; // CTL: AG EF p (from every reachable state, p is reachable)
const TEMP_LEADSTO:    i64 = 4; // LTL/CTL safety-liveness: AG (p => AF q)

const FAIR_UNFAIR: i64 = 0; // Unfair paths (including single-state stutter self-loops)
const FAIR_WEAK:   i64 = 1; // Weak fairness (continuously enabled progress beats single-state self-loops)
const FAIR_STRONG: i64 = 2; // Unsupported (fail-closed)

struct TemporalDesc {
    name:     const u8[:],
    kind:     i64,
    fairness: i64 = FAIR_UNFAIR,
}

struct VerifyOpts {
    select:          const u8[:] = "",   // "" = .All, or comma-separated names e.g. "durability,monotonic_wal"
    max_states:      i64         = 0,    // <= 0 = unlimited
    check_deadlock:  bool        = false,
    check_coverage:  bool        = false,
    check_temporal:  bool        = true,
    progress_every:  i64         = 65536,
    allow_truncated: bool        = false, // 5% opt-in for bounded smoke runs (default fail-closed!)
}

// Successor collector passed to a model's transition expander.
root struct Emitter<M> {
    states:  M[>..]   = [],
    actions: i32[>..] = [],
    weights: f64[>..] = [],   // G4: empty when all emitted edges have default weight 1.0 (0 cost!)
}

fn emit<M>(em: Emitter<M>&, act_id: i32, nxt: M) {
    em.states.push(nxt);
    em.actions.push(act_id);
    if em.weights.len > 0 { em.weights.push(1.0); }
}

fn emit_weighted<M>(em: Emitter<M>&, act_id: i32, nxt: M, weight: f64) {
    if em.weights.len == 0 && weight != 1.0 {
        em.weights.resize(em.states.len, 1.0);
    }
    em.states.push(nxt);
    em.actions.push(act_id);
    if em.weights.len > 0 || weight != 1.0 { em.weights.push(weight); }
}

pure fn edge_weight<M>(em: const Emitter<M>&, k: i64) -> f64 {
    return if k >= 0 && k < em.weights.len { em.weights[k] } else { 1.0 };
}

fn clear_emitter<M>(em: Emitter<M>&) {
    em.states.clear();
    em.actions.clear();
    em.weights.clear();
}

root struct VerifyReport {
    ok:             bool       = true,
    truncated:      bool       = false,
    states:         i64        = 0,
    transitions:    i64        = 0,
    max_depth:      i64        = 0,
    elapsed_ms:     f64        = 0.0,
    failed_kind:    u8[>..]    = [],
    failed_name:    u8[>..]    = [],
    detail:         u8[>..]    = [],
    trace_states:   i64[>..]   = [],
    trace_actions:  i32[>..]   = [],
    action_hits:    i64[>..]   = [],
    sometimes_hits: i64[>..]   = [],
}

// Structural hash over any fixed-size Goose state (scalars, enums, fixed arrays `T[N]`, structs & `sealed struct`).
pure fn hash_state<T>(v: const T&) -> u64 {
    #if is_struct<T> {
        var h: u64 = 14695981039346656037;
        #for <_, FA, FTy> in fields<T> {
            h = hash_combine(h, hash_state(v.FA));
        }
        return h;
    } else #if is_array<T> {
        var h: u64 = 14695981039346656037;
        for &e in v { h = hash_combine(h, hash_state(e)); }
        return h;
    } else #if is_enum<T> {
        var h: u64 = 14695981039346656037;
        match v {
            #for <VN, VV> in variants<T> {
                VV p => {
                    h = hash_combine(h, hash(VN));
                    #for <_, FA, FT> in fields<VV> {
                        h = hash_combine(h, hash_state(p.FA));
                    }
                },
            }
        }
        return h;
    } else {
        return hash(v);
    }
}

pure fn is_selected(select: const u8[:], name: const u8[:]) -> bool {
    if select.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < select.len {
        let rel = find_byte(select[pos..], ',');
        let end = if rel < 0 { select.len } else { pos + rel };
        if trim(select[pos..end]) == name { return true; }
        pos = if end < select.len { end + 1 } else { end };
    }
    return false;
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T2): `1–2 B/state` Varint Delta `StopPath` Lineage Log
// Replaces 16 B/state (`parents: i64` + `act_in: i32` + `depths: i32`) with ~1.05 B/state:
//   - Fast 1-byte code (MSB=0): `dp = parent - last_parent` in `0..1`, `act` in `0..63` -> `(dp << 6) | act`.
//   - Escaped code (MSB=1): `0x80` = root (`parent=-1, act=-1`), `0x81` = zigzag-LEB128 `dp` + LEB128 `act+1`.
//   - Checkpoint every `1024` states (`0.012 B/state`) -> O(1) parent lookup (`<= 1023` bytes scanned).
const LINEAGE_CKPT_SHIFT: i64 = 10;
const LINEAGE_CKPT_MASK:  i64 = 1023;

root struct StopPathLineage {
    bytes:       u8[>..]  = [],
    ckpt_off:    u32[>..] = [],
    ckpt_parent: i64[>..] = [],
    count:       i64      = 0,
    last_parent: i64      = 0,
}

fn lineage_clear_parts(bytes: u8[>..]&, ckpt_off: u32[>..]&, ckpt_parent: i64[>..]&,
                       count: i64&, last_parent: i64&) {
    bytes.clear();
    ckpt_off.clear();
    ckpt_parent.clear();
    count = 0;
    last_parent = 0;
}

fn lineage_clear(lin: StopPathLineage&) {
    lineage_clear_parts(lin.bytes, lin.ckpt_off, lin.ckpt_parent, lin.count, lin.last_parent);
}

fn lineage_push_parts(bytes: u8[>..]&, ckpt_off: u32[>..]&, ckpt_parent: i64[>..]&,
                      count: i64&, last_parent: i64&, parent: i64, act: i32) {
    if (count & LINEAGE_CKPT_MASK) == 0 {
        ckpt_off.push(bytes.len as! u32);
        ckpt_parent.push(last_parent);
    }
    if parent < 0 && act < 0 {
        bytes.push(0x80);
    } else {
        let dp = parent - last_parent;
        if parent >= 0 && dp >= 0 && dp <= 1 && act >= 0 && act < 64 {
            bytes.push((((dp as! u32) << 6) | (act as! u32)) as! u8);
        } else {
            bytes.push(0x81);
            // Zigzag encode signed `dp`, bias `act + 1` to unsigned.
            let zz: u64 = if dp >= 0 { (dp as! u64) << 1 } else { (((0 - dp) as! u64) << 1) - 1 };
            let au: u64 = if act >= -1 { (act as i64 + 1) as! u64 } else { 0 };
            binary::write_uleb128(bytes, zz);
            binary::write_uleb128(bytes, au);
        }
        if parent >= 0 { last_parent = parent; }
    }
    count += 1;
}

fn lineage_push(lin: StopPathLineage&, parent: i64, act: i32) {
    lineage_push_parts(lin.bytes, lin.ckpt_off, lin.ckpt_parent, lin.count, lin.last_parent, parent, act);
}

fn lineage_get_parts(bytes: const u8[:], ckpt_off: const u32[:], ckpt_parent: const i64[:],
                     count: i64, state_idx: i64) -> i64, i32 {
    if state_idx < 0 || state_idx >= count { return -1, -1; }
    let ci = state_idx >> LINEAGE_CKPT_SHIFT;
    if ci >= ckpt_off.len { return -1, -1; }
    var pos = ckpt_off[ci] as i64;
    var last_p = ckpt_parent[ci];
    let steps = state_idx & LINEAGE_CKPT_MASK;
    var cur_p: i64 = -1;
    var cur_a: i32 = -1;
    for _ in 0..steps + 1 {
        if pos >= bytes.len { return -1, -1; }
        let tag = bytes[pos];
        pos += 1;
        if (tag & 0x80) == 0 {
            let dp = ((tag >> 6) & 1) as i64;
            cur_p = last_p + dp;
            cur_a = tag & 63;
            last_p = cur_p;
        } else if tag == 0x80 {
            cur_p = -1;
            cur_a = -1;
        } else {
            let zz, n1, ok1 = binary::read_uleb128(bytes, pos);
            if !ok1 { return -1, -1; }
            pos += n1;
            let au, n2, ok2 = binary::read_uleb128(bytes, pos);
            if !ok2 { return -1, -1; }
            pos += n2;
            let dp: i64 = if (zz & 1) == 0 { (zz >> 1) as! i64 } else { 0 - (((zz >> 1) + 1) as! i64) };
            cur_p = last_p + dp;
            cur_a = (au as! i64 - 1) as! i32;
            if cur_p >= 0 { last_p = cur_p; }
        }
    }
    return cur_p, cur_a;
}

fn lineage_get(lin: const StopPathLineage&, state_idx: i64) -> i64, i32 {
    return lineage_get_parts(lin.bytes[..], lin.ckpt_off[..], lin.ckpt_parent[..], lin.count, state_idx);
}

root struct ExactStateSet<M> {
    states:          M[>..]   = [],
    hashes:          u64[>..] = [],
    lin_bytes:       u8[>..]  = [],
    lin_ckpt_off:    u32[>..] = [],
    lin_ckpt_parent: i64[>..] = [],
    lin_count:       i64      = 0,
    lin_last_parent: i64      = 0,
    ht:              i64[>..] = [], // open-addressed table storing state_idx + 1 (0 = empty)
}

fn exact_init<M>(ss: ExactStateSet<M>&, cap_pow2: i64 = 1024) {
    var c: i64 = 16;
    while c < cap_pow2 { c *= 2; }
    ss.states.clear();
    ss.hashes.clear();
    lineage_clear_parts(ss.lin_bytes, ss.lin_ckpt_off, ss.lin_ckpt_parent, ss.lin_count, ss.lin_last_parent);
    ss.ht.clear();
    ss.ht.resize(c, 0);
}

fn exact_rehash<M>(ss: ExactStateSet<M>&) {
    let ncap = ss.ht.len * 2;
    ss.ht.clear();
    ss.ht.resize(ncap, 0);
    let mask = (ncap - 1) as u64;
    for i in 0..ss.states.len {
        var slot = (ss.hashes[i] & mask) as i64;
        while ss.ht[slot] != 0 {
            slot = (slot + 1) & (ncap - 1);
        }
        ss.ht[slot] = i + 1;
    }
}

fn exact_parent_act<M>(ss: const ExactStateSet<M>&, state_idx: i64) -> i64, i32 {
    return lineage_get_parts(ss.lin_bytes[..], ss.lin_ckpt_off[..], ss.lin_ckpt_parent[..], ss.lin_count, state_idx);
}

// Returns `(state_idx, inserted)` with 0 hash-collision risk (full structural equality on match).
fn exact_insert<M>(ss: ExactStateSet<M>&, s: M, parent: i64, act: i32, _depth: i32 = 0) -> i64, bool {
    if (ss.states.len + 1) * 10 >= ss.ht.len * 7 {
        exact_rehash(ss);
    }
    let h = hash_state(s);
    let ncap = ss.ht.len;
    let mask = (ncap - 1) as u64;
    var slot = (h & mask) as i64;
    while true {
        let e = ss.ht[slot];
        if e == 0 {
            let idx = ss.states.len;
            ss.states.push(s);
            ss.hashes.push(h);
            lineage_push_parts(ss.lin_bytes, ss.lin_ckpt_off, ss.lin_ckpt_parent,
                               ss.lin_count, ss.lin_last_parent, parent, act);
            ss.ht[slot] = idx + 1;
            return idx, true;
        }
        let idx = e - 1;
        if ss.hashes[idx] == h && ss.states[idx] == s {
            return idx, false;
        }
        slot = (slot + 1) & (ncap - 1);
    }
    return 0, false;
}

fn reconstruct_trace<M>(ss: const ExactStateSet<M>&, target_idx: i64, rep: VerifyReport&) {
    var rev_st:  i64[>..] = [];
    var rev_act: i32[>..] = [];
    var cur = target_idx;
    var steps: i64 = 0;
    while cur >= 0 && steps <= ss.states.len {
        let p, a = exact_parent_act(ss, cur);
        rev_st.push(cur);
        rev_act.push(a);
        cur = p;
        steps += 1;
    }
    rep.trace_states.clear();
    rep.trace_actions.clear();
    var i = rev_st.len - 1;
    while i >= 0 {
        rep.trace_states.push(rev_st[i]);
        rep.trace_actions.push(rev_act[i]);
        i -= 1;
    }
}

// O(V+E) CTL & LeadsTo verification over the exact CSR state graph.
// Dispatches temporal predicates via Goose ADL `::spec_temp(state, idx, is_q)`.
fn check_temporals_csr<M>(ss: const ExactStateSet<M>&,
                          g_off: const i64[:], g_dst: const i64[:],
                          n_init: i64,
                          temps: const TemporalDesc[:],
                          select: const u8[:],
                          rep: VerifyReport&) {
    let n = ss.states.len;
    if n == 0 || temps.len == 0 { return; }
    // Build reverse CSR graph `rg_off`/`rg_dst` + out-degrees (total and non-self for weak fairness).
    var indeg: i64[>..] = [];
    indeg.resize(n + 1, 0);
    var outdeg: i64[>..] = [];
    outdeg.resize(n, 0);
    var non_self_outdeg: i64[>..] = [];
    non_self_outdeg.resize(n, 0);
    for u in 0..n {
        outdeg[u] = g_off[u + 1] - g_off[u];
        for e in g_off[u]..g_off[u + 1] {
            let v = g_dst[e];
            if v != u { non_self_outdeg[u] += 1; }
            indeg[v + 1] += 1;
        }
    }
    for i in 1..n + 1 { indeg[i] += indeg[i - 1]; }
    var rg_off: i64[>..] = [];
    rg_off.resize(n + 1, 0);
    for i in 0..n + 1 { rg_off[i] = indeg[i]; }
    var rg_dst: i64[>..] = [];
    rg_dst.resize(g_dst.len, 0);
    var cursor: i64[>..] = [];
    cursor.resize(n, 0);
    for i in 0..n { cursor[i] = rg_off[i]; }
    for u in 0..n {
        for e in g_off[u]..g_off[u + 1] {
            let v = g_dst[e];
            let p = cursor[v];
            rg_dst[p] = u;
            cursor[v] = p + 1;
        }
    }

    var sat: bool[>..] = [];
    var rem: i64[>..]  = [];
    var q:   i64[>..]  = [];
    sat.resize(n, false);
    rem.resize(n, 0);

    for ti in 0..temps.len {
        let tc = temps[ti];
        if !is_selected(select, tc.name) { continue; }
        if tc.fairness != FAIR_UNFAIR && tc.fairness != FAIR_WEAK {
            rep.ok = false;
            rep.failed_kind.clear(); rep.failed_kind.append("temporal_unsupported_fairness");
            rep.failed_name.clear(); rep.failed_name.append(tc.name);
            rep.detail.clear(); format(rep.detail, "unsupported temporal fairness mode: ", tc.fairness);
            return;
        }
        if tc.kind == TEMP_POSSIBLE || tc.kind == TEMP_RESETTABLE {
            // Backward BFS from {u : p(u)}: EF p requires every initial state `0..n_init` to reach p;
            // AG EF p requires every reachable state `0..n` to reach p.
            q.clear();
            for u in 0..n {
                let b = ::spec_temp(ss.states[u], ti, false);
                sat[u] = b;
                if b { q.push(u); }
            }
            var hd: i64 = 0;
            while hd < q.len {
                let v = q[hd]; hd += 1;
                for e in rg_off[v]..rg_off[v + 1] {
                    let u = rg_dst[e];
                    if !sat[u] { sat[u] = true; q.push(u); }
                }
            }
            let check_lim = if tc.kind == TEMP_POSSIBLE { n_init } else { n };
            for u in 0..check_lim {
                if !sat[u] {
                    rep.ok = false;
                    rep.failed_kind.clear();
                    rep.failed_kind.append(if tc.kind == TEMP_POSSIBLE { "ctl_possible" } else { "ctl_resettable" });
                    rep.failed_name.clear(); rep.failed_name.append(tc.name);
                    rep.detail.clear();
                    format(rep.detail, if tc.kind == TEMP_POSSIBLE { "EF " } else { "AG EF " },
                           tc.name, " violated at state #", u);
                    reconstruct_trace(ss, u, rep);
                    return;
                }
            }
        } else if tc.kind == TEMP_INEVITABLE || tc.kind == TEMP_LEADSTO {
            let weak_fair = tc.fairness == FAIR_WEAK;
            // Compute AF target (target = p for INEVITABLE, q for LEADSTO) via backward worklist:
            // Under unfair semantics: u in AF(T) iff u in T OR (outdeg[u] > 0 && all successors in AF(T)).
            // Under weak fairness: a single-state stutter self-loop u -> u cannot block continuously enabled
            // progress edges u -> v (v != u); multi-state cycles in V \ T still fail soundly!
            q.clear();
            for u in 0..n {
                let b = ::spec_temp(ss.states[u], ti, tc.kind == TEMP_LEADSTO);
                sat[u] = b;
                rem[u] = if weak_fair && non_self_outdeg[u] > 0 { non_self_outdeg[u] } else { outdeg[u] };
                if b { q.push(u); }
            }
            var hd: i64 = 0;
            while hd < q.len {
                let v = q[hd]; hd += 1;
                for e in rg_off[v]..rg_off[v + 1] {
                    let u = rg_dst[e];
                    if weak_fair && u == v && non_self_outdeg[u] > 0 { continue; }
                    if !sat[u] {
                        rem[u] -= 1;
                        if rem[u] == 0 {
                            sat[u] = true;
                            q.push(u);
                        }
                    }
                }
            }
            if tc.kind == TEMP_INEVITABLE {
                for u in 0..n_init {
                    if !sat[u] {
                        rep.ok = false;
                        rep.failed_kind.clear(); rep.failed_kind.append("ctl_inevitable");
                        rep.failed_name.clear(); rep.failed_name.append(tc.name);
                        rep.detail.clear(); format(rep.detail, "AF ", tc.name, " violated from initial state #", u);
                        reconstruct_trace(ss, u, rep);
                        return;
                    }
                }
            } else {
                for u in 0..n {
                    if ::spec_temp(ss.states[u], ti, false) && !sat[u] {
                        rep.ok = false;
                        rep.failed_kind.clear(); rep.failed_kind.append("temporal_leadsto");
                        rep.failed_name.clear(); rep.failed_name.append(tc.name);
                        rep.detail.clear(); format(rep.detail, tc.name, " (P ~> Q) violated from state #", u);
                        reconstruct_trace(ss, u, rep);
                        return;
                    }
                }
            }
        } else {
            rep.ok = false;
            rep.failed_kind.clear(); rep.failed_kind.append("temporal_unknown");
            rep.failed_name.clear(); rep.failed_name.append(tc.name);
            rep.detail.clear(); format(rep.detail, "unknown temporal property kind: ", tc.kind);
            return;
        }
    }
}

pure fn exact_find<M>(ss: const ExactStateSet<M>&, st: const M&) -> i64 {
    let ncap = ss.ht.len;
    if ncap == 0 { return -1; }
    let h = hash_state(st);
    let mask = (ncap - 1) as u64;
    var slot = (h & mask) as i64;
    while ss.ht[slot] != 0 {
        let idx = ss.ht[slot] - 1;
        if ss.hashes[idx] == h && ss.states[idx] == st { return idx; }
        slot = (slot + 1) & (ncap - 1);
    }
    return -1;
}

// Exhaustive 0-collision exact BFS model checker for any fixed-size Goose `@spec::model` struct `M`.
// Dispatches model hooks via zero-overhead Goose ADL on `M`:
//   `fn spec_step(cur: const M&, em: spec::Emitter<M>&)`
//   `pure fn spec_inv(cur: const M&, idx: i64) -> bool`
//   `pure fn spec_wit(cur: const M&, idx: i64) -> bool`
//   `pure fn spec_temp(cur: const M&, idx: i64, is_q: bool) -> bool`
fn verify_exact<M>(inits: const M[:],
                   action_names: const (const u8[:])[:],
                   inv_names: const (const u8[:])[:],
                   sometimes_names: const (const u8[:])[:],
                   temporals: const TemporalDesc[:],
                   opts: VerifyOpts,
                   rep: VerifyReport&) {
    let t0 = clock();
    let n_actions = action_names.len;
    rep.ok = true;
    rep.truncated = false;
    rep.states = 0;
    rep.transitions = 0;
    rep.max_depth = 0;
    rep.failed_kind.clear();
    rep.failed_name.clear();
    rep.detail.clear();
    rep.trace_states.clear();
    rep.trace_actions.clear();
    rep.action_hits.clear();
    rep.action_hits.resize(n_actions, 0);
    rep.sometimes_hits.clear();
    rep.sometimes_hits.resize(sometimes_names.len, 0);

    var ss = ExactStateSet<M> {};
    exact_init(ss, 1024);
    for init_s in inits {
        if opts.max_states > 0 && ss.states.len >= opts.max_states {
            if exact_find(ss, init_s) < 0 { rep.truncated = true; break; }
            continue;
        }
        let _, _ = exact_insert(ss, init_s, -1, -1, 0);
    }
    let n_init = ss.states.len;
    let rec_graph = opts.check_temporal && temporals.len > 0;
    var g_off: i64[>..] = [];
    var g_dst: i64[>..] = [];
    if rec_graph { g_off.push(0); }

    var em = Emitter<M> {};
    var head: i64 = 0;
    var cur_depth: i32 = 0;
    var level_end: i64 = ss.states.len;
    while head < ss.states.len {
        if head >= level_end {
            cur_depth += 1;
            level_end = ss.states.len;
        }
        let cur_idx = head;
        head += 1;
        if cur_depth > rep.max_depth { rep.max_depth = cur_depth; }
        if opts.progress_every > 0 && (head % opts.progress_every) == 0 {
            progress("spec::verify_exact", head, ss.states.len);
        }

        // Check selected safety invariants on every queued state (even after `max_states` truncation).
        for ii in 0..inv_names.len {
            if !is_selected(opts.select, inv_names[ii]) { continue; }
            if !::spec_inv(ss.states[cur_idx], ii) {
                rep.ok = false;
                rep.states = ss.states.len;
                rep.elapsed_ms = (clock() - t0) * 1000.0;
                rep.failed_kind.append("invariant");
                rep.failed_name.append(inv_names[ii]);
                format(rep.detail, "invariant `", inv_names[ii], "` violated at depth ", cur_depth);
                reconstruct_trace(ss, cur_idx, rep);
                return;
            }
        }
        // Record `@sometimes` witnesses.
        for si in 0..sometimes_names.len {
            if ::spec_wit(ss.states[cur_idx], si) {
                rep.sometimes_hits[si] += 1;
            }
        }

        // If already truncated by `max_states`, skip expanding successors (keep draining queued states for safety & deadlock).
        if rep.truncated && !opts.check_deadlock { continue; }

        // Expand enabled actions.
        clear_emitter(em);
        ::spec_step(ss.states[cur_idx], em);
        if opts.check_deadlock && em.states.len == 0 {
            rep.ok = false;
            rep.states = ss.states.len;
            rep.elapsed_ms = (clock() - t0) * 1000.0;
            rep.failed_kind.append("deadlock");
            rep.failed_name.append("Deadlock");
            format(rep.detail, "deadlock (no enabled action) at depth ", cur_depth);
            reconstruct_trace(ss, cur_idx, rep);
            return;
        }
        if rep.truncated { continue; }
        for k in 0..em.states.len {
            let aid = em.actions[k];
            if aid >= 0 && aid < rep.action_hits.len {
                rep.action_hits[aid] += 1;
            }
            rep.transitions += 1;
            if opts.max_states > 0 && ss.states.len >= opts.max_states {
                // Only mark truncated if this successor is actually unseen.
                let found_idx = exact_find(ss, em.states[k]);
                if found_idx < 0 { rep.truncated = true; break; }
                else if rec_graph { g_dst.push(found_idx); }
                continue;
            }
            let dst_idx, _ = exact_insert(ss, em.states[k], cur_idx, aid, cur_depth + 1);
            if rec_graph { g_dst.push(dst_idx); }
        }
        if rec_graph { g_off.push(g_dst.len); }
    }

    rep.states = ss.states.len;
    if rep.truncated {
        if !opts.allow_truncated {
            rep.ok = false;
            rep.failed_kind.append("budget_exceeded");
            rep.failed_name.append("max_states");
            format(rep.detail, "state exploration truncated at max_states=", opts.max_states,
                   " (set allow_truncated: true for bounded smoke runs)");
        }
    } else {
        // Check `@sometimes` witnesses.
        for si in 0..sometimes_names.len {
            if !is_selected(opts.select, sometimes_names[si]) { continue; }
            if rep.sometimes_hits[si] == 0 {
                rep.ok = false;
                rep.elapsed_ms = (clock() - t0) * 1000.0;
                rep.failed_kind.append("sometimes");
                rep.failed_name.append(sometimes_names[si]);
                format(rep.detail, "@sometimes witness `", sometimes_names[si], "` was never reached");
                return;
            }
        }
        // Check action coverage (dead-action detection).
        if opts.check_coverage {
            for ai in 0..n_actions {
                if rep.action_hits[ai] == 0 {
                    let anm = action_names[ai];
                    rep.ok = false;
                    rep.elapsed_ms = (clock() - t0) * 1000.0;
                    rep.failed_kind.append("dead_action");
                    rep.failed_name.append(anm);
                    format(rep.detail, "DEAD ACTION: ", anm, " (0 firings)");
                    return;
                }
            }
        }
        // Check CTL & LeadsTo temporal properties on the complete exact state graph.
        if rec_graph {
            while g_off.len <= ss.states.len { g_off.push(g_dst.len); }
            check_temporals_csr(ss, g_off[..], g_dst[..], n_init, temporals, opts.select, rep);
        }
    }
    rep.elapsed_ms = (clock() - t0) * 1000.0;
}

// ---- Zero-JSON In-Memory `sim` Trace Conformance Monitor (caller reuses `Emitter<M>` — 0 allocs/step) ----
root struct TraceMonitor<M> {
    cur:      M,
    steps:    i64     = 0,
    stutters: i64     = 0,
    ok:       bool    = true,
    err:      u8[>..] = [],
}

fn trace_init<M>(mon: TraceMonitor<M>&, init: M, inv_names: const (const u8[:])[:]) {
    mon.cur = init;
    mon.steps = 0;
    mon.stutters = 0;
    mon.ok = true;
    mon.err.clear();
    for ii in 0..inv_names.len {
        if !::spec_inv(mon.cur, ii) {
            mon.ok = false;
            format(mon.err, "initial state violates invariant `", inv_names[ii], "`");
            break;
        }
    }
}

// Verifies a single observed implementation state directly in memory (zero JSON serialization!).
// Pass `action_filter >= 0` to require a specific action id, or `-1` for any enabled action.
fn trace_step<M>(mon: TraceMonitor<M>&, em: Emitter<M>&, observed: M, action_filter: i32,
                 inv_names: const (const u8[:])[:],
                 allow_stutter: bool = true) -> bool {
    if !mon.ok { return false; }
    mon.steps += 1;
    var matched = false;
    if allow_stutter && action_filter < 0 && mon.cur == observed {
        matched = true;
        mon.stutters += 1;
    } else {
        clear_emitter(em);
        ::spec_step(mon.cur, em);
        for k in 0..em.states.len {
            if action_filter >= 0 && em.actions[k] != action_filter { continue; }
            if em.states[k] == observed {
                matched = true;
                break;
            }
        }
    }
    if !matched {
        mon.ok = false;
        mon.err.clear();
        format(mon.err, "step ", mon.steps, ": observed state does not match any enabled transition");
        if action_filter >= 0 { format(mon.err, " for action #", action_filter); }
        return false;
    }
    mon.cur = observed;
    for ii in 0..inv_names.len {
        if !::spec_inv(mon.cur, ii) {
            mon.ok = false;
            mon.err.clear();
            format(mon.err, "step ", mon.steps, ": invariant `", inv_names[ii], "` violated");
            return false;
        }
    }
    return true;
}

// ---- Unified `text` / `json` / `sarif` verdict formatting ----
fn json_esc_into(out: u8[>..]&, s: const u8[:]) {
    json::format_escaped(out, s);
}

fn format_verdict(out: u8[>..]&, model_name: const u8[:], rep: const VerifyReport&, fmt: const u8[:]) {
    let is_trunc_fail = !rep.ok && rep.failed_kind[..] == "budget_exceeded";
    let vstr = if rep.ok { "PASS" } else if is_trunc_fail { "INCONCLUSIVE" } else { "FAIL" };
    if fmt == "json" {
        out.append("{\"spec\":\"");
        json_esc_into(out, model_name);
        format(out, "\",\"verdict\":\"", vstr,
               "\",\"exact\":", if rep.truncated { "false" } else { "true" },
               ",\"states\":", rep.states,
               ",\"transitions\":", rep.transitions,
               ",\"max_depth\":", rep.max_depth,
               ",\"truncated\":", if rep.truncated { "true" } else { "false" });
        if !rep.ok {
            out.append(",\"failed_kind\":\"");
            json_esc_into(out, rep.failed_kind[..]);
            out.append("\",\"failed_name\":\"");
            json_esc_into(out, rep.failed_name[..]);
            out.append("\",\"detail\":\"");
            json_esc_into(out, rep.detail[..]);
            out.push('"');
        }
        out.append("}\n");
    } else if fmt == "sarif" {
        out.append("{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"goose-spec\"}},\"results\":[");
        if !rep.ok {
            out.append("{\"ruleId\":\"goose/spec/");
            json_esc_into(out, rep.failed_kind[..]);
            out.append("\",\"level\":\"error\",\"message\":{\"text\":\"");
            json_esc_into(out, rep.detail[..]);
            out.append("\"}}");
        }
        out.append("]}]}\n");
    } else {
        if rep.ok {
            format(out, "spec ", model_name, ": OK (", rep.states,
                   if rep.truncated { " bounded states, " } else { " exact states, " },
                   rep.transitions, " transitions, depth ", rep.max_depth, ")\n");
        } else {
            format(out, "spec ", model_name, ": ", vstr, " [", rep.failed_kind[..], "] ",
                   rep.detail[..], " (", rep.states, " states)\n");
        }
    }
}

// ---- Stage 2/3 `#check #run` `@spec` Reflection, Z3 Refinement Injection & LSP Badges ----
pure fn sym_matches(full: const u8[:], qname: const u8[:]) -> bool {
    if qname.len == 0 { return false; }
    if full == qname { return true; }
    return full.len > qname.len + 2 && full[full.len - qname.len..] == qname &&
           full[full.len - qname.len - 2..full.len - qname.len] == "::";
}

fn has_fn(pool: const u8[:], fns: const DeclFn[:], qname: const u8[:]) -> bool {
    for f in fns { if sym_matches(decl_str(pool, f.name), qname) { return true; } }
    return false;
}

fn has_struct(pool: const u8[:], sts: const DeclStruct[:], qname: const u8[:]) -> bool {
    for st in sts { if sym_matches(decl_str(pool, st.name), qname) { return true; } }
    return false;
}

fn has_enum_variant(pool: const u8[:], vars: const DeclVariant[:],
                    ename: const u8[:], vname: const u8[:]) -> bool {
    for v in vars {
        if sym_matches(decl_str(pool, v.owner), ename) && decl_str(pool, v.name) == vname {
            return true;
        }
    }
    return false;
}

pure fn find_last_sep(s: const u8[:]) -> i64 {
    var last: i64 = -1;
    var i: i64 = 0;
    while i + 1 < s.len {
        if s[i] == ':' && s[i + 1] == ':' { last = i; i += 2; continue; }
        i += 1;
    }
    return last;
}

fn find_fn_loc(pool: const u8[:], fns: const DeclFn[:], locs: const FnLocRow[:],
               owner: const u8[:]) -> const u8[:], i64 {
    for loc in locs {
        if loc.fn_ >= 0 && loc.fn_ < fns.len && decl_str(pool, fns[loc.fn_].name) == owner {
            return decl_str(pool, loc.file), loc.line;
        }
    }
    return "<spec>", 1;
}

// Emits an inline LSP inlay badge on a `@spec::model` struct from a `VerifyReport`.
fn emit_report_badge(model_qname: const u8[:], rep: const VerifyReport&) {
    var b: u8[>..] = [];
    if rep.ok {
        if rep.truncated {
            format(b, "@spec ", rep.states, " bounded states (truncated, depth ", rep.max_depth, ")");
        } else {
            format(b, "@spec ", rep.states, " exact states (depth ", rep.max_depth, ")");
        }
    } else if rep.failed_kind[..] == "budget_exceeded" {
        format(b, "⚠ @spec INCONCLUSIVE: ", rep.failed_name[..]);
    } else {
        format(b, "⚠ @spec FAIL: ", rep.failed_name[..]);
    }
    ct_badge_sym(model_qname, b[..]);
}

// Stage 2/3 `#check #run` validator & Z3 refinement injector for `@spec::*` annotations.
// - Validates every `@spec::refines` target (`Model::act` or `act`) and `view` function exists.
// - Injects Z3 `requires`/`ensures` clauses from `@spec::refines(..., req=..., ens=...)`.
// - Optionally injects Stage 3 zero-JSON trace-conformance hooks when `enable_hooks = true`.
// - Emits LSP inline badges on `@spec::model` structs and refined functions.
fn check_annotations(badge_summary: const u8[:] = "", enable_hooks: bool = false) {
    let pool = decl_pool();
    let fns = decl_fns();
    let sts = decl_structs();
    let locs = decl_fn_locs();

    // 1. Validate `@spec::model` declarations & emit badge if provided.
    let models = notes<ModelNote>(pool[..]);
    for m in models {
        if badge_summary.len > 0 {
            ct_badge_sym(m.owner, badge_summary);
        }
    }

    // 2. Validate `@spec::refines` notes, inject Z3 refinement contracts & optional Stage 3 trace hooks.
    let params = decl_params();
    let rets = decl_rets();
    let vars = decl_variants();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], [], fns[..], params[..], rets[..]);
    let refs = notes<RefinesNote>(pool[..]);
    for r in refs {
        let fpath, fline = find_fn_loc(pool[..], fns[..], locs[..], r.owner);
        if r.val.target.len == 0 {
            check_error(fpath, fline, str("@spec::refines on `", r.owner, "` missing target action"));
            continue;
        }
        // Accept a direct fn target (`ns::act`), `@spec::model` (`Model::act`), or `tla::emit_skeleton` (`Mod_TraceMonitor` + `Mod_Action.Act`).
        var abs_fn: const u8[:] = r.val.target;
        var is_skeleton_target = false;
        if !has_fn(pool[..], fns[..], r.val.target) {
            let sep = find_last_sep(r.val.target);
            if sep > 0 {
                let mname = r.val.target[..sep];
                let aname = r.val.target[sep + 2..];
                let sk_mon = str(mname, "_TraceMonitor");
                let sk_act = str(mname, "_Action");
                if has_struct(pool[..], sts[..], sk_mon[..]) &&
                   has_enum_variant(pool[..], vars[..], sk_act[..], aname) {
                    is_skeleton_target = true;
                } else {
                    if !has_struct(pool[..], sts[..], mname) {
                        check_error(fpath, fline,
                                    str("@spec::refines on `", r.owner, "` references unknown model `", mname, "`"));
                        continue;
                    }
                    if !has_fn(pool[..], fns[..], aname) {
                        check_error(fpath, fline,
                                    str("@spec::refines on `", r.owner, "` references unknown action `", aname, "`"));
                        continue;
                    }
                    abs_fn = aname;
                }
            } else {
                check_error(fpath, fline,
                            str("@spec::refines on `", r.owner, "` references unknown action `", r.val.target, "`"));
                continue;
            }
        }
        if r.val.view.len > 0 && !has_fn(pool[..], fns[..], r.val.view) {
            check_error(fpath, fline,
                        str("@spec::refines on `", r.owner, "` references unknown view `", r.val.view, "`"));
            continue;
        }
        if r.val.req.len > 0 {
            ct_add_requires(r.owner, r.val.req);
        }
        var auto_verdi = false;
        if r.val.ens.len > 0 {
            ct_add_ensures(r.owner, r.val.ens);
        } else if r.val.view.len > 0 && !is_skeleton_target {
            // Stage 43E (`CP-140b`): Auto-emit Verdi commuting-diagram Z3 `ensures`:
            //   `view(result) == abs_step(view(c))` when impl, abs, and view are total 1-arg -> 1-ret fns!
            var impl_fi = di_find_fn_exact(di, pool[..], fns[..], r.owner);
            var abs_fi  = di_find_fn_exact(di, pool[..], fns[..], abs_fn);
            var view_fi = di_find_fn_exact(di, pool[..], fns[..], r.val.view);
            if impl_fi < 0 || abs_fi < 0 || view_fi < 0 {
                for fi in 0..fns.len {
                    let nm = decl_str(pool[..], fns[fi].name);
                    if impl_fi < 0 && sym_matches(nm, r.owner) { impl_fi = fi; }
                    if abs_fi < 0 && sym_matches(nm, abs_fn) { abs_fi = fi; }
                    if view_fi < 0 && sym_matches(nm, r.val.view) { view_fi = fi; }
                }
            }
            if impl_fi >= 0 && abs_fi >= 0 && view_fi >= 0 {
                let ip0, ip1 = di_fn_params(di, impl_fi);
                let ap0, ap1 = di_fn_params(di, abs_fi);
                let vp0, vp1 = di_fn_params(di, view_fi);
                let ir0, ir1 = di_fn_rets(di, impl_fi);
                let ar0, ar1 = di_fn_rets(di, abs_fi);
                let vr0, vr1 = di_fn_rets(di, view_fi);
                if (ip1 - ip0) == 1 && (ir1 - ir0) == 1 &&
                   (ap1 - ap0) == 1 && (ar1 - ar0) == 1 &&
                   (vp1 - vp0) == 1 && (vr1 - vr0) == 1 {
                    let impl_pr = params[di.prm_idx[ip0]];
                    let abs_pr  = params[di.prm_idx[ap0]];
                    let view_pr = params[di.prm_idx[vp0]];
                    if (impl_pr.isvar & 1) == 0 && (abs_pr.isvar & 1) == 0 && (view_pr.isvar & 1) == 0 {
                        let impl_p0 = decl_str(pool[..], impl_pr.name);
                        if impl_p0.len > 0 {
                            let verdi_ens = str(r.val.view, "(result) == ", abs_fn, "(", r.val.view, "(", impl_p0, "))");
                            ct_add_ensures(r.owner, verdi_ens[..]);
                            auto_verdi = true;
                        }
                    }
                }
            }
        }
        if enable_hooks && r.val.hook.len > 0 {
            ct_wrap_fn(r.owner, "", r.val.hook);
        }
        if r.val.req.len > 0 || r.val.ens.len > 0 || auto_verdi {
            ct_badge_sym(r.owner, str("refines ", r.val.target, if auto_verdi { " (Verdi Z3)" } else { " (contract)" })[..]);
        } else if enable_hooks && r.val.hook.len > 0 {
            ct_badge_sym(r.owner, str("refines ", r.val.target, " (hook)")[..]);
        } else {
            ct_badge_sym(r.owner, str("refines ", r.val.target, " (declared)")[..]);
        }
    }

    // 3. Fail-closed validation of `@spec::temporal` kind & fairness.
    let temps = notes<TemporalNote>(pool[..]);
    for tp in temps {
        let fpath, fline = find_fn_loc(pool[..], fns[..], locs[..], tp.owner);
        if ct_temp_kind_const(tp.val.kind).len == 0 {
            check_error(fpath, fline,
                        str("@spec::temporal on `", tp.owner, "` has unknown kind `", tp.val.kind,
                            "` (expected Possible|Inevitable|Resettable|LeadsTo)"));
        }
        let fc = ct_temp_fairness_const(tp.val.fairness);
        if fc.len == 0 || fc == "spec::FAIR_STRONG" {
            check_error(fpath, fline,
                        str("@spec::temporal on `", tp.owner, "` has unsupported fairness `", tp.val.fairness,
                            "` (supported: None|Unfair|Weak)"));
        }
    }

    // 4. Validate `@spec::scenario` metadata & emit LSP inlay badges.
    let scens = notes<ScenarioNote>(pool[..]);
    var seen_scens: (const u8[:])[>..] = [];
    for sc in scens {
        let fpath, fline = find_fn_loc(pool[..], fns[..], locs[..], sc.owner);
        let lbl = if sc.val.name.len > 0 { sc.val.name } else { sc.owner };
        if !valid_tier_str(sc.val.tier) {
            check_error(fpath, fline,
                        str("@spec::scenario on `", sc.owner, "` has invalid tier `", sc.val.tier,
                            "` (expected all|model|sim|live|browser)"));
        }
        if sc.val.seeds < 1 {
            check_error(fpath, fline,
                        str("@spec::scenario on `", sc.owner, "` requires seeds >= 1 (got ", sc.val.seeds, ")"));
        }
        if sc.val.model.len > 0 && !has_struct(pool[..], sts[..], sc.val.model) &&
           !has_struct(pool[..], sts[..], str(sc.val.model, "_TraceMonitor")[..]) {
            check_error(fpath, fline,
                        str("@spec::scenario on `", sc.owner, "` references unknown model `", sc.val.model, "`"));
        }
        var dup_sc = false;
        for ss in seen_scens { if ss == lbl { dup_sc = true; break; } }
        if dup_sc {
            check_error(fpath, fline, str("duplicate @spec::scenario name `", lbl, "`"));
        } else {
            seen_scens.push(lbl);
        }
        let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], sc.owner);
        let p0_ok = npar == 0 || ct_is_mut_scenario_ctx(p0, npar);
        if !p0_ok {
            check_error(fpath, fline,
                        str("@spec::scenario fn `", sc.owner, "` must take () or (ctx: spec::ScenarioCtx&)"));
        }
        var badge: u8[>..] = [];
        format(badge, "@scenario(", lbl, ", tier=", sc.val.tier);
        if sc.val.seeds > 1 { format(badge, ", seeds=", sc.val.seeds); }
        badge.push(')');
        ct_badge_sym(sc.owner, badge[..]);
    }
}

// ============================================================================
// Stage 42B Seam 1: 4-Sigil-Compliant `spec::wire_models()` & `spec::p()`
//   `@spec::*` stays strictly verification-only; ADL synthesis (`::spec_step`,
//   `::spec_inv`, `::spec_wit`, `::spec_temp`, `::<M>_verify`) runs ONLY via
//   explicit `#insert(whole_program, assemble) #run spec::wire_models();` or
//   `app::wire([spec::p(), ...], BUILD_MODE)`. Hand-written ADL hooks are
//   skipped for 100% backward compatibility.
// ============================================================================

pure fn ct_strip_ref_ty(raw: const u8[:]) -> const u8[:] {
    let s0 = ct_trim(raw);
    let s1 = if s0.len >= 6 && s0[..6] == "const " { ct_trim(s0[6..]) } else { s0 };
    if s1.len > 0 && s1[s1.len - 1] == '&' { return ct_trim(s1[..s1.len - 1]); }
    return s1;
}

pure fn ct_is_mut_scenario_ctx(raw: const u8[:], npar: i64) -> bool {
    if npar != 1 { return false; }
    let s0 = ct_trim(raw);
    if s0.len == 0 || s0[s0.len - 1] != '&' { return false; }
    if s0.len >= 6 && s0[..6] == "const " { return false; }
    return sym_matches(ct_strip_ref_ty(s0), "ScenarioCtx");
}

pure fn ct_ty_matches_model(fn_owner: const u8[:], param_ty: const u8[:], model_qname: const u8[:]) -> bool {
    let base = ct_strip_ref_ty(param_ty);
    if base == model_qname { return true; }
    if ct_ns_prefix(fn_owner) == ct_ns_prefix(model_qname) && base == ct_short_name(model_qname) {
        return true;
    }
    return false;
}

fn ct_fn_param0_ty(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:], params: const DeclParam[:],
                   qname: const u8[:]) -> const u8[:], i64 {
    let fi = di_find_fn_exact(di, pool, fns, qname);
    if fi < 0 { return pool[0..0], -1; }
    let p0, p1 = di_fn_params(di, fi);
    if p0 == p1 { return pool[0..0], 0; }
    return decl_str(pool, params[di.prm_idx[p0]].ty), p1 - p0;
}

// Matches ONLY root-namespace ADL hooks (`fn ::spec_step`, stored with empty ns -> `fnm == hook_name`).
// Never skips emission for unrelated namespaced functions like `mymod::spec_step`.
fn ct_has_adl_hook(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:], params: const DeclParam[:],
                   hook_name: const u8[:], model_qname: const u8[:]) -> bool {
    if di.fn_head.len == 0 { return false; }
    var fi = di.fn_head[(ptrhash_fnv1a(hook_name) & di.fn_mask) as i64];
    while fi >= 0 {
        let fnm = decl_str(pool, fns[fi].name);
        if fnm == hook_name {
            let p0, p1 = di_fn_params(di, fi);
            if p0 < p1 && ct_ty_matches_model(fnm, decl_str(pool, params[di.prm_idx[p0]].ty), model_qname) {
                return true;
            }
        }
        fi = di.fn_next[fi];
    }
    return false;
}

pure fn ct_strip_prefix(s: const u8[:], pfx: const u8[:]) -> const u8[:] {
    if s.len > pfx.len && s[..pfx.len] == pfx { return s[pfx.len..]; }
    return s;
}

pure fn ct_temp_kind_const(kind: const u8[:]) -> const u8[:] {
    if kind == "Possible" { return "spec::TEMP_POSSIBLE"; }
    if kind == "Inevitable" { return "spec::TEMP_INEVITABLE"; }
    if kind == "Resettable" { return "spec::TEMP_RESETTABLE"; }
    if kind == "LeadsTo" { return "spec::TEMP_LEADSTO"; }
    return "";
}

pure fn ct_temp_fairness_const(fairness: const u8[:]) -> const u8[:] {
    if fairness.len == 0 || fairness == "None" || fairness == "Unfair" { return "spec::FAIR_UNFAIR"; }
    if fairness == "Weak" { return "spec::FAIR_WEAK"; }
    if fairness == "Strong" { return "spec::FAIR_STRONG"; }
    return "";
}

fn ct_fn_returns_bool(di: const DeclIndex&, pool: const u8[:], fns: const DeclFn[:], rets: const DeclRet[:], qname: const u8[:]) -> bool {
    let fi = di_find_fn_exact(di, pool, fns, qname);
    if fi < 0 { return false; }
    let r0, r1 = di_fn_rets(di, fi);
    return r0 < r1 && decl_str(pool, rets[di.ret_idx[r0]].ty) == "bool";
}

fn wire_models() {
    let pool = decl_pool();
    let sts = decl_structs();
    let fns = decl_fns();
    let params = decl_params();
    let rets = decl_rets();
    var di = DeclIndex {};
    decl_index_build(di, pool[..], sts[..], [], fns[..], params[..], rets[..]);
    let models = notes<ModelNote>(pool[..]);
    let acts = notes<ActionNote>(pool[..]);
    let invs = notes<InvariantNote>(pool[..]);
    let wits = notes<SometimesNote>(pool[..]);
    let temps = notes<TemporalNote>(pool[..]);
    let scens = notes<ScenarioNote>(pool[..]);

    var out: u8[>..] = [];
    out.append("#import spec;\n");
    var seen_models: (const u8[:])[>..] = [];
    var seen_vnames: u8[>..] = [];

    for m in models {
        let mq = m.owner;
        if mq.len == 0 { continue; }
        var dup = false;
        for sm in seen_models { if sm == mq { dup = true; break; } }
        if dup { continue; }
        seen_models.push(mq);

        var m_acts: i64[>..] = [];
        for i in 0..acts.len {
            let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], acts[i].owner);
            if npar == 1 && ct_ty_matches_model(acts[i].owner, p0, mq) { m_acts.push(i); }
        }
        var m_invs: i64[>..] = [];
        for i in 0..invs.len {
            let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], invs[i].owner);
            if npar == 1 && ct_ty_matches_model(invs[i].owner, p0, mq) { m_invs.push(i); }
        }
        var m_wits: i64[>..] = [];
        for i in 0..wits.len {
            let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], wits[i].owner);
            if npar == 1 && ct_ty_matches_model(wits[i].owner, p0, mq) { m_wits.push(i); }
        }
        var m_temps: i64[>..] = [];
        var m_temp_npars: i64[>..] = [];
        for i in 0..temps.len {
            let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], temps[i].owner);
            if (npar == 1 || npar == 2) && ct_ty_matches_model(temps[i].owner, p0, mq) {
                m_temps.push(i);
                m_temp_npars.push(npar);
            }
        }
        if m_acts.len == 0 { continue; }

        let m_si = di_find_struct_exact(di, pool[..], sts[..], mq);
        if m_si >= 0 { emit_line_dir(out, decl_str(pool[..], sts[m_si].file), sts[m_si].line); }

        if !ct_has_adl_hook(di, pool[..], fns[..], params[..], "spec_step", mq) {
            format(out, "fn ::spec_step(s: const ", mq, "&, em: spec::Emitter<", mq, ">&) {\n");
            for k in 0..m_acts.len {
                let a = acts[m_acts[k]];
                if a.val.weight != 1 {
                    format(out, "    var n", k, " = s; if ", a.owner, "(n", k, ") { spec::emit_weighted(em, ",
                           k, ", n", k, ", ", a.val.weight, ".0); }\n");
                } else {
                    format(out, "    var n", k, " = s; if ", a.owner, "(n", k, ") { spec::emit(em, ",
                           k, ", n", k, "); }\n");
                }
            }
            out.append("}\n");
        }

        if !ct_has_adl_hook(di, pool[..], fns[..], params[..], "spec_inv", mq) {
            format(out, "pure fn ::spec_inv(s: const ", mq, "&, idx: i64) -> bool {\n");
            for k in 0..m_invs.len {
                format(out, "    if idx == ", k, " { return ", invs[m_invs[k]].owner, "(s); }\n");
            }
            out.append("    return true;\n}\n");
        }

        if !ct_has_adl_hook(di, pool[..], fns[..], params[..], "spec_wit", mq) {
            format(out, "pure fn ::spec_wit(s: const ", mq, "&, idx: i64) -> bool {\n");
            for k in 0..m_wits.len {
                format(out, "    if idx == ", k, " { return ", wits[m_wits[k]].owner, "(s); }\n");
            }
            out.append("    return false;\n}\n");
        }

        if !ct_has_adl_hook(di, pool[..], fns[..], params[..], "spec_temp", mq) {
            format(out, "pure fn ::spec_temp(s: const ", mq, "&, idx: i64, is_q: bool) -> bool {\n");
            for k in 0..m_temps.len {
                if m_temp_npars[k] == 2 {
                    format(out, "    if idx == ", k, " { return ", temps[m_temps[k]].owner, "(s, is_q); }\n");
                } else {
                    format(out, "    if idx == ", k, " { return ", temps[m_temps[k]].owner, "(s); }\n");
                }
            }
            out.append("    return false;\n}\n");
        }

        let mshort = ct_short_name(mq);
        var short_dups: i64 = 0;
        for om in models {
            if om.owner.len > 0 && om.owner != mq && ct_short_name(om.owner) == mshort {
                short_dups += 1;
                break;
            }
        }
        var vname = str(mshort, "_verify");
        let v_needle = str("\n", vname, "\n");
        let v_taken_in_run = find_bytes(seen_vnames[..], v_needle[..]) >= 0;
        if short_dups > 0 || v_taken_in_run {
            // Disambiguate cross-namespace same-short-name models deterministically (`ns_a__State_verify` & `ns_b__State_verify`).
            vname.clear();
            ct_sanitize_ident(mq, vname);
            vname.append("_verify");
        }
        if seen_vnames.len == 0 { seen_vnames.push('\n'); }
        seen_vnames.append(vname[..]);
        seen_vnames.push('\n');
        if di_find_fn_exact(di, pool[..], fns[..], vname[..]) < 0 {
            format(out, "fn ::", vname, "(rep: spec::VerifyReport&) {\n");
            format(out, "    let inits: ", mq, "[1] = [", mq, " {}];\n");
            format(out, "    let acts: (const u8[:])[", m_acts.len, "] = [");
            for k in 0..m_acts.len {
                if k > 0 { out.append(", "); }
                let anm = ct_strip_prefix(ct_short_name(acts[m_acts[k]].owner), "act_");
                out.push('"'); ct_escape_quoted(anm, out); out.push('"');
            }
            out.append("];\n");
            format(out, "    let invs: (const u8[:])[", m_invs.len, "] = [");
            for k in 0..m_invs.len {
                if k > 0 { out.append(", "); }
                let iv = invs[m_invs[k]];
                let inm = if iv.val.name.len > 0 { iv.val.name } else { ct_short_name(iv.owner) };
                out.push('"'); ct_escape_quoted(inm, out); out.push('"');
            }
            out.append("];\n");
            format(out, "    let wits: (const u8[:])[", m_wits.len, "] = [");
            for k in 0..m_wits.len {
                if k > 0 { out.append(", "); }
                let wv = wits[m_wits[k]];
                let wnm = if wv.val.name.len > 0 { wv.val.name } else { ct_short_name(wv.owner) };
                out.push('"'); ct_escape_quoted(wnm, out); out.push('"');
            }
            out.append("];\n");
            format(out, "    let temps: spec::TemporalDesc[", m_temps.len, "] = [");
            for k in 0..m_temps.len {
                if k > 0 { out.append(", "); }
                let tv = temps[m_temps[k]];
                let tnm = if tv.val.name.len > 0 { tv.val.name } else { ct_short_name(tv.owner) };
                let kc = ct_temp_kind_const(tv.val.kind);
                let fc = ct_temp_fairness_const(tv.val.fairness);
                if kc.len == 0 {
                    fail(str("@spec::temporal on `", tv.owner, "` has unknown kind `", tv.val.kind, "`"), "<spec::wire_models>", 1);
                }
                if fc.len == 0 || fc == "spec::FAIR_STRONG" {
                    fail(str("@spec::temporal on `", tv.owner, "` has unsupported fairness `", tv.val.fairness, "`"), "<spec::wire_models>", 1);
                }
                out.append("spec::TemporalDesc { name: \"");
                ct_escape_quoted(tnm, out);
                format(out, "\", kind: ", kc, ", fairness: ", fc, " }");
            }
            out.append("];\n");
            format(out, "    spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..],\n");
            format(out, "        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: ",
                   if m_temps.len > 0 { "true" } else { "false" }, ", progress_every: 0, .. }, rep);\n}\n");
        }
        if m_si >= 0 { emit_line_reset(out); }
    }

    // Synthesize zero-C++ `@spec::scenario` runner (`::spec_run_scenarios` + `::test_spec_scenarios`).
    // Guarded with `#if !BUILD_RELEASE` so `--release` pays 0.0% code/runtime tax.
    // Fail closed on invalid tier, seeds < 1, duplicate names, or unsupported fn signatures!
    if di_find_fn_exact(di, pool[..], fns[..], "spec_run_scenarios") < 0 {
        out.append("fn ::spec_run_scenarios(filter: const u8[:] = \"\", tier_filter: const u8[:] = \"\", trace_dir: const u8[:] = \"\") -> bool {\n");
        out.append("    let _ = filter; let _ = tier_filter; let _ = trace_dir;\n");
        out.append("    #if !BUILD_RELEASE {\n");
        if scens.len > 0 {
            out.append("        var __all_ok = true;\n");
            var seen_wm_scens: (const u8[:])[>..] = [];
            for si in 0..scens.len {
                let sc = scens[si];
                let lbl = if sc.val.name.len > 0 { sc.val.name } else { sc.owner };
                let sc_fi = di_find_fn_exact(di, pool[..], fns[..], sc.owner);
                let sc_file: const u8[:] = if sc_fi >= 0 { decl_str(pool[..], fns[sc_fi].file) } else { "<spec::wire_models>" };
                let sc_line: i64 = if sc_fi >= 0 { fns[sc_fi].line } else { 1 };
                if !valid_tier_str(sc.val.tier) {
                    fail(str("@spec::scenario on `", sc.owner, "` has invalid tier `", sc.val.tier,
                             "` (expected all|model|sim|live|browser)"), sc_file, sc_line);
                }
                if sc.val.seeds < 1 {
                    fail(str("@spec::scenario on `", sc.owner, "` requires seeds >= 1 (got ", sc.val.seeds, ")"),
                         sc_file, sc_line);
                }
                var dup_w = false;
                for sw in seen_wm_scens { if sw == lbl { dup_w = true; break; } }
                if dup_w {
                    fail(str("duplicate @spec::scenario name `", lbl, "`"), sc_file, sc_line);
                }
                seen_wm_scens.push(lbl);
                let seeds = sc.val.seeds;
                let p0, npar = ct_fn_param0_ty(di, pool[..], fns[..], params[..], sc.owner);
                let is_ctx = ct_is_mut_scenario_ctx(p0, npar);
                let is_legacy = npar == 0;
                if !is_ctx && !is_legacy {
                    fail(str("@spec::scenario fn `", sc.owner, "` must take () or (ctx: spec::ScenarioCtx&)"),
                         sc_file, sc_line);
                }
                if sc_fi >= 0 { emit_line_dir(out, sc_file, sc_line); }
                out.append("        if (filter.len == 0 || find(\"");
                ct_escape_quoted(lbl, out);
                out.append("\", filter) >= 0) && (tier_filter.len == 0 || tier_filter == \"all\" || \"");
                ct_escape_quoted(sc.val.tier, out);
                out.append("\" == \"all\" || \"");
                ct_escape_quoted(sc.val.tier, out);
                out.append("\" == tier_filter) {\n");
                if is_ctx {
                    out.append("            var __ap: u8[>..] = []; var __ao: i64[>..] = []; var __al: i64[>..] = []; var __ah: i64[>..] = [];\n");
                    out.append("            var __sc_ok = true; var __ctx = spec::ScenarioCtx {};\n");
                    format(out, "            for __sd in 0..", seeds, " {\n");
                    out.append("                spec::scenario_begin(__ctx, \"");
                    ct_escape_quoted(lbl, out);
                    out.append("\", spec::parse_tier(\"");
                    ct_escape_quoted(sc.val.tier, out);
                    out.append("\"), (1 + __sd) as! u64, \"");
                    ct_escape_quoted(sc.val.req, out);
                    out.append("\");\n");
                    format(out, "                ", sc.owner, "(__ctx);\n");
                    out.append("                spec::scenario_merge_sometimes(__ap, __ao, __al, __ah, __ctx);\n");
                    out.append("                if !spec::scenario_ok(__ctx) { __sc_ok = false; if __ctx.fail_msg.len > 0 { print(\"SCENARIO FAIL: \", __ctx.fail_msg[..]); } else { print(\"SCENARIO FAIL: ");
                    ct_escape_quoted(lbl, out);
                    out.append(" (0 assertions passed)\"); } break; }\n");
                    out.append("            }\n");
                    out.append("            var __serr: u8[>..] = [];\n");
                    out.append("            if __sc_ok && !spec::scenario_check_sometimes_agg(__ap[..], __ao[..], __al[..], __ah[..], \"");
                    ct_escape_quoted(lbl, out);
                    out.append("\", __serr) { __sc_ok = false; print(\"SCENARIO FAIL: \", __serr[..]); }\n");
                    out.append("            spec::scenario_write_trace_if_requested(__ctx, trace_dir, 0, if __sc_ok { 1 } else { 0 });\n");
                    out.append("            spec::scenario_write_receipt_if_requested(__ctx, \"");
                    ct_escape_quoted(sc.val.req, out);
                    out.append("\", __sc_ok, trace_dir);\n");
                    out.append("            if !__sc_ok { __all_ok = false; }\n");
                } else {
                    if ct_fn_returns_bool(di, pool[..], fns[..], rets[..], sc.owner) {
                        format(out, "            if !", sc.owner, "() { __all_ok = false; }\n");
                    } else {
                        format(out, "            ", sc.owner, "();\n");
                    }
                }
                out.append("        }\n");
                if sc_fi >= 0 { emit_line_reset(out); }
            }
            out.append("        return __all_ok;\n");
        }
        out.append("    }\n    return true;\n}\n");
    }
    if di_find_fn_exact(di, pool[..], fns[..], "test_spec_scenarios") < 0 {
        out.append("fn ::test_spec_scenarios() { #if !BUILD_RELEASE { assert(::spec_run_scenarios()); } }\n");
    }

    // Auto-invoke `doc::verify()` at most once when `doc` is imported (idempotent across multiple `wire_models()` calls).
    if di_find_fn_exact(di, pool[..], fns[..], "doc::verify") >= 0 &&
       di_find_fn_exact(di, pool[..], fns[..], "__spec_doc_wired") < 0 {
        out.append("pure fn ::__spec_doc_wired() -> bool = true;\n#import doc;\n#check #run doc::verify();\n");
    }
    ::emit(out);
}

pure fn p() -> app::Plugin {
    return app::Plugin {
        name:          "spec",
        import_mod:    "spec",
        assemble_call: "spec::wire_models()",
        check_call:    "spec::check_annotations()",
        test_call:     "::test_spec_scenarios()",
        sim_call:      "assert(::spec_run_scenarios(\"\", \"sim\"))",
    };
}

// ============================================================================
// Stage 38B + 53C-SCENARIO-SINGULARITY: Executable `@spec::scenario`
//   Flat TraceEvent+ev_pool in `ScenarioCtx` (no nested `root struct`), 1-ctx
//   ergonomic verbs (10L -> 3L), `ScenarioTier.Browser`, Antithesis `always`/
//   `sometimes` + `sim::swarm_init`, Reynard `cause_lsn` + `fault_after`,
//   auto `elapsed_ms`/`rss_delta_kib`, `TraceMonitor<M>` bridge, Mermaid
//   living contract `scenario_then_sequence`, `gfork.trace.v1` + `gfork.receipt.v1`.
// ============================================================================

struct ScenarioNote {
    name:  const u8[:] = "",
    tier:  const u8[:] = "all",
    seeds: i64         = 1,
    req:   const u8[:] = "",
    model: const u8[:] = "",
}

pure fn scenario(name: const u8[:] = "", tier: const u8[:] = "all", seeds: i64 = 1,
                 req: const u8[:] = "", model: const u8[:] = "") -> ScenarioNote {
    return ScenarioNote { name: name, tier: tier, seeds: seeds, req: req, model: model };
}

enum ScenarioTier {
    Model,
    Sim,
    Live,
    Browser,
}

pure fn tier_name(t: ScenarioTier) -> const u8[:] = match t {
    .Model   => "model",
    .Sim     => "sim",
    .Live    => "live",
    .Browser => "browser",
};

pure fn parse_tier(s: const u8[:]) -> ScenarioTier {
    if s == "model" { return ScenarioTier.Model; }
    if s == "live" { return ScenarioTier.Live; }
    if s == "browser" { return ScenarioTier.Browser; }
    return ScenarioTier.Sim;
}

pure fn valid_tier_str(s: const u8[:]) -> bool {
    return s == "all" || s == "model" || s == "sim" || s == "live" || s == "browser";
}

// Deterministic fault/latency chaos driver layered directly over F2 `sim::SimFaultClock`.
struct ChaosDriver {
    fc:           sim::SimFaultClock = sim::SimFaultClock {},
    drop_ppm:     i64                = 0,
    delay_min_ms: i64                = 0,
    delay_max_ms: i64                = 0,
    crash_ppm:    i64                = 0,
    drops:        i64                = 0,
    crashes:      i64                = 0,
}

fn chaos_init(cd: ChaosDriver&, seed: u64 = 1, drop_ppm: i64 = 0,
              delay_min_ms: i64 = 0, delay_max_ms: i64 = 0, crash_ppm: i64 = 0) {
    sim::fault_clock_init(cd.fc, seed, 0);
    cd.drop_ppm = drop_ppm;
    cd.delay_min_ms = delay_min_ms;
    cd.delay_max_ms = delay_max_ms;
    cd.crash_ppm = crash_ppm;
    cd.drops = 0;
    cd.crashes = 0;
}

// Rolls one network step under `ChaosDriver`: returns `(dropped, delay_ms)`.
fn chaos_step_net(cd: ChaosDriver&) -> bool, i64 {
    let dropped, delay = sim::fault_and_delay(cd.fc, cd.drop_ppm, cd.delay_min_ms, cd.delay_max_ms);
    if dropped { cd.drops += 1; }
    return dropped, delay;
}

fn chaos_should_crash(cd: ChaosDriver&) -> bool {
    let crashed = sim::fault_roll(cd.fc, cd.crash_ppm);
    if crashed { cd.crashes += 1; }
    return crashed;
}

// Resource/latency budget snapshot & optional upper-bound caps (`< 0` = unchecked).
struct BudgetSnapshot {
    s3_gets:         i64 = 0,
    fsyncs:          i64 = 0,
    alloc_bytes:     i64 = 0,
    elapsed_ms:      i64 = 0,
    // Stage 41D: DR GameDay Two-Number RTO & RPO telemetry (default 0 => 100% legacy compatible).
    rto_writable_ms: i64 = 0,
    rto_hydrated_ms: i64 = 0,
    rpo_lost_lsns:   i64 = 0,
    rpo_lost_bytes:  i64 = 0,
    rpo_lost_ms:     i64 = 0,
    // Stage 53C: Process peak-RSS delta telemetry (KiB).
    rss_delta_kib:   i64 = 0,
}

struct BudgetLimits {
    max_s3_gets:         i64 = -1,
    max_fsyncs:          i64 = -1,
    max_alloc_bytes:     i64 = -1,
    max_elapsed_ms:      i64 = -1,
    max_rto_writable_ms: i64 = -1,
    max_rto_hydrated_ms: i64 = -1,
    max_rpo_lost_lsns:   i64 = -1,
    max_rpo_lost_bytes:  i64 = -1,
    max_rpo_lost_ms:     i64 = -1,
    max_rss_delta_kib:   i64 = -1,
}

pure fn budget_within(snap: BudgetSnapshot, lim: BudgetLimits) -> bool {
    if lim.max_s3_gets >= 0 && (snap.s3_gets < 0 || snap.s3_gets > lim.max_s3_gets) { return false; }
    if lim.max_fsyncs >= 0 && (snap.fsyncs < 0 || snap.fsyncs > lim.max_fsyncs) { return false; }
    if lim.max_alloc_bytes >= 0 && (snap.alloc_bytes < 0 || snap.alloc_bytes > lim.max_alloc_bytes) { return false; }
    if lim.max_elapsed_ms >= 0 && (snap.elapsed_ms < 0 || snap.elapsed_ms > lim.max_elapsed_ms) { return false; }
    if lim.max_rto_writable_ms >= 0 && (snap.rto_writable_ms < 0 || snap.rto_writable_ms > lim.max_rto_writable_ms) { return false; }
    if lim.max_rto_hydrated_ms >= 0 && (snap.rto_hydrated_ms < 0 || snap.rto_hydrated_ms > lim.max_rto_hydrated_ms) { return false; }
    if lim.max_rpo_lost_lsns >= 0 && (snap.rpo_lost_lsns < 0 || snap.rpo_lost_lsns > lim.max_rpo_lost_lsns) { return false; }
    if lim.max_rpo_lost_bytes >= 0 && (snap.rpo_lost_bytes < 0 || snap.rpo_lost_bytes > lim.max_rpo_lost_bytes) { return false; }
    if lim.max_rpo_lost_ms >= 0 && (snap.rpo_lost_ms < 0 || snap.rpo_lost_ms > lim.max_rpo_lost_ms) { return false; }
    if lim.max_rss_delta_kib >= 0 && (snap.rss_delta_kib < 0 || snap.rss_delta_kib > lim.max_rss_delta_kib) { return false; }
    return true;
}

// Executable 4-tier `@scenario` runner context unifying Given/When/Then assertions,
// `ChaosDriver` fault schedules, `BudgetSnapshot` gates, Antithesis `always`/`sometimes`,
// Reynard `cause_lsn` lineage, and flat embedded `trace_ir::TraceEvent` capture (0 nested `root struct`!).
root struct ScenarioCtx {
    tier:          ScenarioTier          = ScenarioTier.Sim,
    name:          u8[>..]               = [],
    chaos:         ChaosDriver           = ChaosDriver {},
    steps:         i64                   = 0,
    passed:        i64                   = 0,
    failed:        i64                   = 0,
    fail_msg:      u8[>..]               = [],
    // Flat embedded trace buffer (POD `TraceEvent` + byte pool — never nested `root struct`).
    events:        trace_ir::TraceEvent[>..] = [],
    ev_pool:       u8[>..]               = [],
    ev_extra_off:  i64[>..]              = [],
    ev_extra_len:  i64[>..]              = [],
    last_lsn:      u64                   = 0,
    trace_id:      u64                   = 1,
    seed:          u64                   = 1,
    swarm_mask:    u64                   = 0,
    start_ns:      i64                   = 0,
    start_rss_kib: i64                   = 0,
    req_id:        u8[>..]               = [],
    // Antithesis `sometimes` probe hits for this run.
    some_pool:     u8[>..]               = [],
    some_off:      i64[>..]              = [],
    some_len:      i64[>..]              = [],
    some_hits:     i64[>..]              = [],
}

fn ctx_pool_add(pool: u8[>..]&, s: const u8[:]) -> i64, i64 {
    if s.len == 0 { return 0, 0; }
    let off = pool.len;
    pool.append(s);
    return off, s.len;
}

fn ctx_record(ctx: ScenarioCtx&, kind: trace_ir::EventKind, actor: const u8[:],
              peer: const u8[:], label: const u8[:], cause_override: u64 = 0,
              extra_json: const u8[:] = "") -> u64 {
    ctx.steps += 1;
    let lsn = ctx.steps as! u64;
    let cause = if cause_override > 0 { cause_override } else { ctx.last_lsn };
    let tid: u64 = if ctx.trace_id > 0 { ctx.trace_id } else { 1 };
    var ts_ms: u64 = 0;
    if ctx.chaos.fc.now_ms > 0 {
        ts_ms = ctx.chaos.fc.now_ms as! u64;
    } else if ctx.start_ns > 0 {
        let dt = clock_ns() - ctx.start_ns;
        ts_ms = if dt > 0 { (dt / 1000000) as! u64 } else { lsn };
    } else {
        ts_ms = lsn;
    }
    let ao, al = ctx_pool_add(ctx.ev_pool, actor);
    let po, pl = ctx_pool_add(ctx.ev_pool, peer);
    let lo, ll = ctx_pool_add(ctx.ev_pool, label);
    let eo, el = ctx_pool_add(ctx.ev_pool, extra_json);
    ctx.events.push(trace_ir::TraceEvent {
        ts: ts_ms,
        lsn: lsn,
        trace_id: tid,
        span_id: lsn,
        cause_lsn: cause,
        kind: kind,
        actor_off: ao,
        actor_len: al,
        peer_off: po,
        peer_len: pl,
        label_off: lo,
        label_len: ll,
    });
    ctx.ev_extra_off.push(eo);
    ctx.ev_extra_len.push(el);
    ctx.last_lsn = lsn;
    return lsn;
}

fn ctx_append_fail(ctx: ScenarioCtx&, msg: const u8[:]) {
    if ctx.fail_msg.len > 0 { ctx.fail_msg.append("; "); }
    ctx.fail_msg.append(msg);
}

fn scenario_begin(ctx: ScenarioCtx&, name: const u8[:], tier: ScenarioTier = ScenarioTier.Sim,
                  seed: u64 = 1, req: const u8[:] = "") {
    ctx.tier = tier;
    ctx.name.clear();
    ctx.name.append(name);
    chaos_init(ctx.chaos, seed);
    ctx.steps = 0;
    ctx.passed = 0;
    ctx.failed = 0;
    ctx.fail_msg.clear();
    ctx.events.clear();
    ctx.ev_pool.clear();
    ctx.ev_extra_off.clear();
    ctx.ev_extra_len.clear();
    ctx.last_lsn = 0;
    ctx.seed = seed;
    let eff_seed: u64 = if seed > 0 { seed } else { 1 };
    ctx.trace_id = eff_seed;
    var sw = sim::Sim {};
    sim::init_seed(sw, eff_seed, 1000);
    ctx.swarm_mask = sim::swarm_init(sw, 8);
    ctx.start_ns = clock_ns();
    ctx.start_rss_kib = proc_peak_rss_kib_raw(pid());
    ctx.req_id.clear();
    ctx.req_id.append(req);
    ctx.some_pool.clear();
    ctx.some_off.clear();
    ctx.some_len.clear();
    ctx.some_hits.clear();
}

// 1-handle ergonomic verbs (preferred: 10L -> 3L, flat TraceEvent capture + Reynard cause_lsn).
fn scenario_given(ctx: ScenarioCtx&, actor: const u8[:], label: const u8[:]) {
    let _ = ctx_record(ctx, trace_ir::EventKind.Checkpoint, actor, "", label);
}

fn scenario_when(ctx: ScenarioCtx&, actor: const u8[:], peer: const u8[:], label: const u8[:]) {
    let _ = ctx_record(ctx, trace_ir::EventKind.Call, actor, peer, label);
}

fn scenario_fault(ctx: ScenarioCtx&, actor: const u8[:], label: const u8[:]) {
    let _ = ctx_record(ctx, trace_ir::EventKind.Fault, actor, "", label);
}

// Legacy 2-handle overloads (100% backward compatible, now with real cause_lsn + non-zero ts/trace_id!).
fn scenario_given(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], label: const u8[:]) {
    let prev = ctx.last_lsn;
    let lsn = ctx_record(ctx, trace_ir::EventKind.Checkpoint, actor, "", label);
    let ev = ctx.events[ctx.events.len - 1];
    trace_ir::record(tlog, ev.ts, lsn, ev.trace_id, lsn, trace_ir::EventKind.Checkpoint, actor, "", label, 0, prev);
}

fn scenario_when(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], peer: const u8[:], label: const u8[:]) {
    let prev = ctx.last_lsn;
    let lsn = ctx_record(ctx, trace_ir::EventKind.Call, actor, peer, label);
    let ev = ctx.events[ctx.events.len - 1];
    trace_ir::record(tlog, ev.ts, lsn, ev.trace_id, lsn, trace_ir::EventKind.Call, actor, peer, label, 0, prev);
}

fn scenario_fault(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], label: const u8[:]) {
    let prev = ctx.last_lsn;
    let lsn = ctx_record(ctx, trace_ir::EventKind.Fault, actor, "", label);
    let ev = ctx.events[ctx.events.len - 1];
    trace_ir::record(tlog, ev.ts, lsn, ev.trace_id, lsn, trace_ir::EventKind.Fault, actor, "", label, 0, prev);
}

fn scenario_then(ctx: ScenarioCtx&, prop: const u8[:], cond: bool) -> bool {
    let lbl = str("then ", prop, if cond { " [PASS]" } else { " [FAIL]" });
    let _ = ctx_record(ctx, if cond { trace_ir::EventKind.Commit } else { trace_ir::EventKind.Fault },
                       "assert", "", lbl[..]);
    if cond {
        ctx.passed += 1;
        return true;
    }
    ctx.failed += 1;
    var fm: u8[>..] = [];
    format(fm, "scenario `", ctx.name[..], "` [", tier_name(ctx.tier),
           "] failed `", prop, "` at step ", ctx.steps);
    ctx_append_fail(ctx, fm[..]);
    return false;
}

// Antithesis-style `always` (must hold on every step & every seed).
fn scenario_always(ctx: ScenarioCtx&, prop: const u8[:], cond: bool) -> bool {
    return scenario_then(ctx, str("always:", prop)[..], cond);
}

// Antithesis-style `sometimes` (anti-vacuity: must be true at least once across the multi-seed sweep!).
fn scenario_sometimes(ctx: ScenarioCtx&, prop: const u8[:], cond: bool) {
    let _ = ctx_record(ctx, trace_ir::EventKind.Note, "sometimes", "",
                       str(prop, if cond { " [HIT]" } else { " [MISS]" })[..]);
    for i in 0..ctx.some_off.len {
        let nm = ctx.some_pool[ctx.some_off[i]..ctx.some_off[i] + ctx.some_len[i]];
        if nm == prop {
            if cond { ctx.some_hits[i] += 1; }
            return;
        }
    }
    let off = ctx.some_pool.len;
    ctx.some_pool.append(prop);
    ctx.some_off.push(off);
    ctx.some_len.push(prop.len);
    ctx.some_hits.push(if cond { 1 } else { 0 });
}

fn scenario_merge_sometimes(agg_pool: u8[>..]&, agg_off: i64[>..]&, agg_len: i64[>..]&,
                            agg_hits: i64[>..]&, ctx: const ScenarioCtx&) {
    for i in 0..ctx.some_off.len {
        let nm = ctx.some_pool[ctx.some_off[i]..ctx.some_off[i] + ctx.some_len[i]];
        let hits = ctx.some_hits[i];
        var found: i64 = -1;
        for j in 0..agg_off.len {
            if agg_pool[agg_off[j]..agg_off[j] + agg_len[j]] == nm { found = j; break; }
        }
        if found >= 0 {
            agg_hits[found] += hits;
        } else {
            let off = agg_pool.len;
            agg_pool.append(nm);
            agg_off.push(off);
            agg_len.push(nm.len);
            agg_hits.push(hits);
        }
    }
}

fn scenario_check_sometimes_agg(agg_pool: const u8[:], agg_off: const i64[:],
                                agg_len: const i64[:], agg_hits: const i64[:],
                                scen_name: const u8[:], out_err: u8[>..]&) -> bool {
    var ok = true;
    for i in 0..agg_off.len {
        if agg_hits[i] == 0 {
            ok = false;
            if out_err.len > 0 { out_err.append("; "); }
            let nm = agg_pool[agg_off[i]..agg_off[i] + agg_len[i]];
            format(out_err, "scenario `", scen_name, "` sometimes property `", nm, "` was never reached (0 hits)");
        }
    }
    return ok;
}

fn scenario_verify_sometimes(ctx: ScenarioCtx&) -> bool {
    var err: u8[>..] = [];
    if !scenario_check_sometimes_agg(ctx.some_pool[..], ctx.some_off[..], ctx.some_len[..],
                                     ctx.some_hits[..], ctx.name[..], err) {
        ctx.failed += 1;
        ctx_append_fail(ctx, err[..]);
        return false;
    }
    return true;
}

fn scenario_then_budget(ctx: ScenarioCtx&, snap: BudgetSnapshot, lim: BudgetLimits) -> bool {
    let ok = budget_within(snap, lim);
    var blbl: u8[>..] = [];
    format(blbl, "budget elapsed_ms=", snap.elapsed_ms, " rss_delta_kib=", snap.rss_delta_kib,
           " s3_gets=", snap.s3_gets, " fsyncs=", snap.fsyncs,
           if ok { " [PASS]" } else { " [FAIL]" });
    let _ = ctx_record(ctx, if ok { trace_ir::EventKind.Commit } else { trace_ir::EventKind.Fault },
                       "budget", "", blbl[..]);
    if ok {
        ctx.passed += 1;
        return true;
    }
    ctx.failed += 1;
    var fm: u8[>..] = [];
    format(fm, "scenario `", ctx.name[..], "` [", tier_name(ctx.tier),
           "] budget exceeded (s3_gets=", snap.s3_gets, ", fsyncs=", snap.fsyncs,
           ", alloc_bytes=", snap.alloc_bytes, ", elapsed_ms=", snap.elapsed_ms,
           ", rss_delta_kib=", snap.rss_delta_kib,
           ", rto_writable_ms=", snap.rto_writable_ms, ", rto_hydrated_ms=", snap.rto_hydrated_ms,
           ", rpo_lost_lsns=", snap.rpo_lost_lsns, ", rpo_lost_bytes=", snap.rpo_lost_bytes,
           ", rpo_lost_ms=", snap.rpo_lost_ms, ")");
    ctx_append_fail(ctx, fm[..]);
    return false;
}

// Auto-captures `elapsed_ms` (`clock_ns()`) & `rss_delta_kib` (`proc_peak_rss_kib_raw(pid())`)
// into `BudgetSnapshot`, records a `Budget` trace event, and validates `lim`.
fn scenario_budget_auto(ctx: ScenarioCtx&, lim: BudgetLimits,
                        s3_gets: i64 = 0, fsyncs: i64 = 0, alloc_bytes: i64 = 0) -> bool {
    let dt_ns = clock_ns() - ctx.start_ns;
    let el_ms = if ctx.start_ns > 0 && dt_ns > 0 { dt_ns / 1000000 } else { 0 };
    let now_rss = proc_peak_rss_kib_raw(pid());
    let d_rss = if now_rss > ctx.start_rss_kib && ctx.start_rss_kib > 0 { now_rss - ctx.start_rss_kib } else { 0 };
    return scenario_then_budget(ctx, BudgetSnapshot {
        s3_gets: s3_gets,
        fsyncs: fsyncs,
        alloc_bytes: alloc_bytes,
        elapsed_ms: el_ms,
        rss_delta_kib: d_rss,
        ..
    }, lim);
}

// Reynard-style causal-lineage fault injection: fires deterministically right after a prior event
// matching `trigger_label`, chaining `cause_lsn` directly to that trigger event's `lsn`.
fn scenario_fault_after(ctx: ScenarioCtx&, actor: const u8[:],
                        trigger_label: const u8[:], fault_label: const u8[:]) -> bool {
    if trigger_label.len == 0 { return false; }
    var i = ctx.events.len - 1;
    while i >= 0 {
        let ev = ctx.events[i];
        let lbl = trace_ir::span_str(ctx.ev_pool[..], ev.label_off, ev.label_len);
        if lbl == trigger_label || (trigger_label.len > 0 && find(lbl, trigger_label) >= 0) {
            let _ = ctx_record(ctx, trace_ir::EventKind.Fault, actor, "", fault_label, ev.lsn);
            ctx.chaos.crashes += 1;
            return true;
        }
        i -= 1;
    }
    return false;
}

// `TraceMonitor<M>` bridge: checks an observed runtime state against an `@spec::model` transition
// and records the step & verdict directly into `ScenarioCtx`.
fn scenario_step_model<M>(ctx: ScenarioCtx&, mon: TraceMonitor<M>&, em: Emitter<M>&,
                          observed: M, actor: const u8[:], label: const u8[:],
                          inv_names: const (const u8[:])[:] = [],
                          action_filter: i32 = -1, allow_stutter: bool = true) -> bool {
    let ok = trace_step(mon, em, observed, action_filter, inv_names, allow_stutter);
    var mlbl: u8[>..] = [];
    if ok { mlbl.append(label); }
    else { format(mlbl, label, ": ", mon.err[..]); }
    let _ = ctx_record(ctx, if ok { trace_ir::EventKind.Call } else { trace_ir::EventKind.Fault },
                       actor, "model", mlbl[..]);
    return scenario_then(ctx, str("model:", label)[..], ok);
}

// Mermaid-as-Living-Contract: verifies that `expected_edges` appear as an ordered subsequence
// of recorded trace events. Edge syntax: `"actor->peer:label"`, `"actor->peer"`, or `"actor:label"`.
fn scenario_then_sequence(ctx: ScenarioCtx&, expected_edges: const (const u8[:])[:]) -> bool {
    var cursor: i64 = 0;
    for ei in 0..expected_edges.len {
        let pat = expected_edges[ei];
        let arrow = find(pat, "->");
        let colon = find(pat, ":");
        var want_a: const u8[:] = pat;
        var want_p: const u8[:] = pat[0..0];
        var want_l: const u8[:] = pat[0..0];
        let has_arrow = arrow >= 0 && (colon < 0 || arrow < colon);
        if has_arrow {
            want_a = pat[..arrow];
            let rest = pat[arrow + 2..];
            let c2 = find(rest, ":");
            if c2 >= 0 { want_p = rest[..c2]; want_l = rest[c2 + 1..]; }
            else { want_p = rest; }
        } else if colon >= 0 {
            want_a = pat[..colon];
            want_l = pat[colon + 1..];
        }
        var matched = false;
        while cursor < ctx.events.len {
            let ev = ctx.events[cursor];
            cursor += 1;
            let a = trace_ir::span_str(ctx.ev_pool[..], ev.actor_off, ev.actor_len);
            let p = trace_ir::span_str(ctx.ev_pool[..], ev.peer_off, ev.peer_len);
            let l = trace_ir::span_str(ctx.ev_pool[..], ev.label_off, ev.label_len);
            let a_ok = want_a.len == 0 || a == want_a;
            let p_ok = !has_arrow || p == want_p;
            let l_ok = want_l.len == 0 || l == want_l || find(l, want_l) >= 0;
            if a_ok && p_ok && l_ok { matched = true; break; }
        }
        if !matched {
            return scenario_then(ctx, str("sequence:", pat)[..], false);
        }
    }
    return scenario_then(ctx, "sequence_contract", true);
}

fn scenario_to_trace_log(ctx: const ScenarioCtx&, tlog: trace_ir::TraceLog&) {
    for ev in ctx.events {
        let a = trace_ir::span_str(ctx.ev_pool[..], ev.actor_off, ev.actor_len);
        let p = trace_ir::span_str(ctx.ev_pool[..], ev.peer_off, ev.peer_len);
        let l = trace_ir::span_str(ctx.ev_pool[..], ev.label_off, ev.label_len);
        trace_ir::record(tlog, ev.ts, ev.lsn, ev.trace_id, ev.span_id,
                         ev.kind, a, p, l, ev.parent_span_id, ev.cause_lsn, ev.trace_id_hi, ev.dur_ns);
    }
}

// Unified `gfork.trace.v1` <-> `goose tla trace` observation verb (`53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`):
// emits optional `"_action"` (omitted when empty so Init/stutter lines validate cleanly!) plus flat TLA+ state
// fields from `S` alongside swimlane `actor`/`peer`/`label`. One run feeds `doc_serve`, `studio --trace`, & `goose tla trace`.
fn scenario_observe<S>(ctx: ScenarioCtx&, actor: const u8[:], peer: const u8[:],
                       tla_action: const u8[:], state: S, label: const u8[:] = "")
#requires is_struct<S> && !holds_note<S, "secret">, "scenario_observe requires a non-#secret struct" {
    var extra: u8[>..] = [];
    if tla_action.len > 0 {
        extra.append(",\"_action\":");
        json::format_string(extra, tla_action);
    }
    const for <F, A> in fields<S> {
        const if F != "schema" && F != "scenario" && F != "tier" && F != "seed" && F != "ok" &&
                 F != "ts" && F != "lsn" && F != "trace_id" && F != "span_id" &&
                 F != "parent_span_id" && F != "cause_lsn" && F != "kind" &&
                 F != "actor" && F != "peer" && F != "label" && F != "_action" {
            extra.append(",\"");
            extra.append(F);
            extra.append("\":");
            json::encode_val(extra, state.A);
        }
    }
    let eff_lbl: const u8[:] = if label.len > 0 { label }
                               else if tla_action.len > 0 { tla_action }
                               else { "observe" };
    let kind = if peer.len > 0 { trace_ir::EventKind.Call } else { trace_ir::EventKind.Checkpoint };
    let _ = ctx_record(ctx, kind, actor, peer, eff_lbl, 0, extra[..]);
}

// Typed BDD Scenario Outlines (`53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`): executes `F(ctx, row)` for
// every statically typed `Row` in `rows` and records per-row `PASS`/`FAIL` trace events (0 regex/.feature glue).
fn scenario_examples<Row, F>(ctx: ScenarioCtx&, rows: const Row[:], table_name: const u8[:] = "examples") {
    let tbl: const u8[:] = if table_name.len > 0 { table_name } else { "examples" };
    var lbl: u8[>..] = [];
    for i in 0..rows.len {
        let before_fail = ctx.failed;
        F(ctx, rows[i]);
        let row_ok = ctx.failed == before_fail;
        lbl.clear();
        format(lbl, tbl, "[", i, "] ", if row_ok { "PASS" } else { "FAIL" });
        let _ = ctx_record(ctx, trace_ir::EventKind.Note, "examples", "", lbl[..]);
    }
}

// Emits `gfork.trace.v1` JSONL compatible with `trace_ir`, `doc_serve --traces`, `goose tla trace`, & `studio --trace`.
fn scenario_emit_jsonl(ctx: const ScenarioCtx&, out: u8[>..]&, ok_override: i64 = -1) {
    let ok = if ok_override >= 0 { ok_override != 0 } else { scenario_ok(ctx) };
    for ei in 0..ctx.events.len {
        let ev = ctx.events[ei];
        out.append("{\"schema\":\"gfork.trace.v1\",\"scenario\":");
        json::format_string(out, ctx.name[..]);
        out.append(",\"tier\":");
        json::format_string(out, tier_name(ctx.tier));
        format(out, ",\"seed\":", ctx.seed, ",\"ok\":", if ok { "true" } else { "false" },
               ",\"ts\":", ev.ts, ",\"lsn\":", ev.lsn, ",\"trace_id\":", ev.trace_id,
               ",\"span_id\":", ev.span_id, ",\"parent_span_id\":", ev.parent_span_id,
               ",\"cause_lsn\":", ev.cause_lsn, ",\"kind\":");
        json::format_string(out, trace_ir::kind_name(ev.kind));
        out.append(",\"actor\":");
        json::format_string(out, trace_ir::span_str(ctx.ev_pool[..], ev.actor_off, ev.actor_len));
        out.append(",\"peer\":");
        json::format_string(out, trace_ir::span_str(ctx.ev_pool[..], ev.peer_off, ev.peer_len));
        out.append(",\"label\":");
        json::format_string(out, trace_ir::span_str(ctx.ev_pool[..], ev.label_off, ev.label_len));
        if ei < ctx.ev_extra_len.len && ctx.ev_extra_len[ei] > 0 {
            out.append(trace_ir::span_str(ctx.ev_pool[..], ctx.ev_extra_off[ei], ctx.ev_extra_len[ei]));
        }
        out.append("}\n");
    }
}

fn scenario_receipt_key(req_id: const u8[:], scen_name: const u8[:], tier_s: const u8[:], out_key: u8[>..]&) {
    if req_id.len > 0 {
        cas::key_hex2("spec_scenario_req1", req_id, scen_name, out_key);
    } else {
        cas::key_hex2("spec_scenario1", scen_name, tier_s, out_key);
    }
}

// Publishes a canonical `gfork.receipt.v1` CAS receipt for a scenario execution (`cas::put_receipt`).
fn scenario_put_receipt(ctx: const ScenarioCtx&, req_id: const u8[:], out_key: u8[>..]&,
                        cas_dir: const u8[:] = "", ok_override: i64 = -1) -> bool {
    let eff_req = if req_id.len > 0 { req_id } else { ctx.req_id[..] };
    let ok = if ok_override >= 0 { ok_override != 0 } else { scenario_ok(ctx) };
    scenario_receipt_key(eff_req, ctx.name[..], tier_name(ctx.tier), out_key);
    var pay: u8[>..] = [];
    pay.append("{\"scenario\":");
    json::format_string(pay, ctx.name[..]);
    pay.append(",\"tier\":");
    json::format_string(pay, tier_name(ctx.tier));
    pay.append(",\"req\":");
    json::format_string(pay, eff_req);
    format(pay, ",\"seed\":", ctx.seed, ",\"steps\":", ctx.steps,
           ",\"passed\":", ctx.passed, ",\"failed\":", ctx.failed, "}");
    return cas::put_receipt(out_key[..], "spec_scenario", ok, pay[..], cas_dir);
}

fn scenario_write_trace_if_requested(ctx: const ScenarioCtx&, trace_dir: const u8[:],
                                     seed_idx: i64, ok_override: i64 = -1) {
    var dir: u8[>..] = [];
    if trace_dir.len > 0 {
        dir.append(trace_dir);
    } else {
        let env_d = env("GOOSE_SCENARIO_TRACE_DIR");
        if env_d.len > 0 { dir.append(env_d); }
    }
    if dir.len == 0 { return; }
    let _ = fs::make_dirs(dir[..]);
    var clean: u8[>..] = [];
    for b in ctx.name {
        if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-' {
            clean.push(b);
        } else {
            clean.push('_');
        }
    }
    if clean.len == 0 { clean.append("scenario"); }
    var p: u8[>..] = [];
    if seed_idx == 0 {
        fs::join(p, dir[..], str(clean[..], ".jsonl")[..]);
    } else {
        fs::join(p, dir[..], str(clean[..], "_s", seed_idx, ".jsonl")[..]);
    }
    var js: u8[>..] = [];
    scenario_emit_jsonl(ctx, js, ok_override);
    let _ = write_file(p[..], js[..]);
}

fn scenario_write_receipt_if_requested(ctx: const ScenarioCtx&, req_id: const u8[:],
                                       sc_ok: bool, trace_dir: const u8[:]) {
    let want_env = env("GOOSE_SCENARIO_RECEIPTS");
    if req_id.len == 0 && trace_dir.len == 0 && want_env != "1" { return; }
    var rk: u8[>..] = [];
    let _ = scenario_put_receipt(ctx, req_id, rk, "", if sc_ok { 1 } else { 0 });
}

pure fn scenario_ok(ctx: const ScenarioCtx&) -> bool {
    return ctx.failed == 0 && ctx.passed > 0;
}

// `#extract` projection views over `trace_ir::TraceLog` (flight-ring safe via `event_count`/`event_at`!).
fn extract_by_kind(log: const trace_ir::TraceLog&, kind: trace_ir::EventKind, out_idxs: i64[>..]&) {
    out_idxs.clear();
    let n = trace_ir::event_count(log);
    let want = trace_ir::kind_name(kind);
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        if trace_ir::kind_name(ev.kind) == want {
            out_idxs.push(i);
        }
    }
}

fn extract_by_actor(log: const trace_ir::TraceLog&, actor: const u8[:], out_idxs: i64[>..]&) {
    out_idxs.clear();
    let n = trace_ir::event_count(log);
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        if trace_ir::span_str(log.pool, ev.actor_off, ev.actor_len) == actor {
            out_idxs.push(i);
        }
    }
}

pure fn extract_fault_count(log: const trace_ir::TraceLog&) -> i64 {
    var cnt: i64 = 0;
    let n = trace_ir::event_count(log);
    for i in 0..n {
        let ev = trace_ir::event_at(log, i);
        let kn = trace_ir::kind_name(ev.kind);
        if kn == "fault" || kn == "crash" { cnt += 1; }
    }
    return cnt;
}

// ============================================================================
// 54A-SIMPLEX-RV-DRIFT: Simplex Architecture Runtime Self-Heal + Online RV
// ============================================================================
// Plain value struct (NEVER embeds `root struct trace_ir::TraceLog` — callers pass
// `flight: trace_ir::TraceLog&` by reference!) with atomic circuit breaker, lock-free
// `metrics::Counter` telemetry, 0% hot-path tax when disarmed (`!armed`), and 0-alloc
// flight-ring freeze on trip.

struct SimplexMonitor<S> {
    armed:          bool             = true,
    freeze_on_trip: bool             = true,
    breaker:        u64              = 0, // atomic: 0 = healthy, 1 = tripped (degraded -> safe fallback)
    epoch_faults:   u64              = 0, // atomic: faults since init or last `simplex_reset` (enforces `trip_threshold`)
    flight_lock:    u64              = 0, // atomic cold-path spinlock serializing concurrent fault ring writes
    trip_threshold: u64              = 1, // fail-closed default: latch breaker on 1st invariant failure
    fast_ok:        metrics::Counter = metrics::Counter { val: CachePadded<u64> { val: 0 } },
    fallbacks:      metrics::Counter = metrics::Counter { val: CachePadded<u64> { val: 0 } },
    faults:         metrics::Counter = metrics::Counter { val: CachePadded<u64> { val: 0 } },
    trips:          metrics::Counter = metrics::Counter { val: CachePadded<u64> { val: 0 } },
    safe_default:   S,
}

fn simplex_init<S>(safe_default: S, armed: bool = true, trip_threshold: u64 = 1,
                   freeze_on_trip: bool = true) -> SimplexMonitor<S> {
    return SimplexMonitor<S> {
        armed: armed,
        freeze_on_trip: freeze_on_trip,
        breaker: 0,
        epoch_faults: 0,
        flight_lock: 0,
        trip_threshold: if trip_threshold == 0 { 1 } else { trip_threshold },
        fast_ok: metrics::counter_init(0),
        fallbacks: metrics::counter_init(0),
        faults: metrics::counter_init(0),
        trips: metrics::counter_init(0),
        safe_default: safe_default,
    };
}

fn simplex_is_degraded<S>(mon: const SimplexMonitor<S>&) -> bool {
    return atomic_detail::load_u64(mon.breaker) != 0;
}

// Total calls derived from `fast_ok + fallbacks` (1 atomic RMW on armed clean hot path, 0 scrape skew).
fn simplex_calls<S>(mon: const SimplexMonitor<S>&) -> u64 {
    return metrics::counter_get(mon.fast_ok) + metrics::counter_get(mon.fallbacks);
}

fn simplex_reset<S>(mon: SimplexMonitor<S>&, flight: trace_ir::TraceLog&) {
    // Acquire `flight_lock` and unfreeze `flight` BEFORE opening `breaker` so concurrent
    // post-reset faults cannot race on `flight.enabled` or drop their triggering event.
    while atomic_detail::cas_u64(mon.flight_lock, 0, 1) != 0 {}
    if mon.freeze_on_trip { flight.enabled = true; }
    atomic_detail::store_u64(mon.epoch_faults, 0);
    atomic_detail::store_u64(mon.breaker, 0);
    atomic_detail::store_u64(mon.flight_lock, 0);
}

// Cold fault handler shared by `simplex_step` and `simplex_check_value`:
// increments lifetime `faults` & `fallbacks`, latches the atomic breaker once `epoch_faults >= trip_threshold`,
// and serializes cold flight-ring mutation via `flight_lock` (`0` hot-path tax).
fn simplex_record_fault<S>(mon: SimplexMonitor<S>&, flight: trace_ir::TraceLog&,
                           actor: const u8[:], label: const u8[:]) {
    let f_tot = atomic_detail::fetch_add_u64(mon.faults.val.val, 1) + 1;
    let f_ep = atomic_detail::fetch_add_u64(mon.epoch_faults, 1) + 1;
    metrics::counter_inc(mon.fallbacks);
    let thresh: u64 = if mon.trip_threshold == 0 { 1 } else { mon.trip_threshold };
    let tripped_now = f_ep >= thresh && atomic_detail::cas_u64(mon.breaker, 0, 1) == 0;
    if tripped_now { metrics::counter_inc(mon.trips); }
    while atomic_detail::cas_u64(mon.flight_lock, 0, 1) != 0 {}
    if flight.enabled {
        trace_ir::record(flight, 0, f_tot, 0, 0, trace_ir::EventKind.Fault, actor, "simplex_fallback", label);
        if tripped_now && mon.freeze_on_trip && atomic_detail::load_u64(mon.breaker) != 0 {
            flight.enabled = false;
        }
    }
    atomic_detail::store_u64(mon.flight_lock, 0);
}

// Executes `Fast(cur)` guarded by online RV predicate `Inv(cur, cand)`.
// On violation (or once breaker is latched), returns verified `Safe(cur)` immediately (`0` corrupted outputs!).
// Returns `(output_state, used_fast_path)`.
inline fn simplex_step<S, Fast, Inv, Safe>(
    mon: SimplexMonitor<S>&, flight: trace_ir::TraceLog&,
    actor: const u8[:], label: const u8[:], cur: S
) -> S, bool {
    if !mon.armed { return Fast(cur), true; }
    if atomic_detail::load_u64(mon.breaker) != 0 {
        metrics::counter_inc(mon.fallbacks);
        return Safe(cur), false;
    }
    let cand = Fast(cur);
    if Inv(cur, cand) {
        metrics::counter_inc(mon.fast_ok);
        return cand, true;
    }
    simplex_record_fault(mon, flight, actor, label);
    return Safe(cur), false;
}

// Value-level Simplex guard when caller already holds `(cand, fallback)` and checks `Inv(cand)`.
inline fn simplex_check_value<S, Inv: fn(S) -> bool>(
    mon: SimplexMonitor<S>&, flight: trace_ir::TraceLog&,
    actor: const u8[:], label: const u8[:], cand: S, fallback: S
) -> S, bool {
    if !mon.armed { return cand, true; }
    if atomic_detail::load_u64(mon.breaker) != 0 {
        metrics::counter_inc(mon.fallbacks);
        return fallback, false;
    }
    if Inv(cand) {
        metrics::counter_inc(mon.fast_ok);
        return cand, true;
    }
    simplex_record_fault(mon, flight, actor, label);
    return fallback, false;
}

// Formats Prometheus 0.0.4 telemetry for `SimplexMonitor<S>` reusing `stdlib/metrics.goose`.
fn simplex_format_prometheus<S>(mon: const SimplexMonitor<S>&, prefix: const u8[:],
                                out: u8[>..]&, labels: const u8[:] = "") {
    let pfx: const u8[:] = if prefix.len > 0 { prefix } else { "gfork_simplex" };
    let fast_n = metrics::counter_get(mon.fast_ok);
    let fb_n = metrics::counter_get(mon.fallbacks);
    let calls_nm = str(pfx, "_calls_total");
    metrics::append_prom_header(out, calls_nm[..], "Total calls observed by SimplexMonitor", "counter");
    metrics::format_prometheus_counter_value(out, calls_nm[..], fast_n + fb_n, labels);
    let fast_nm = str(pfx, "_fast_ok_total");
    metrics::append_prom_header(out, fast_nm[..], "Calls accepted on the fast path by SimplexMonitor", "counter");
    metrics::format_prometheus_counter_value(out, fast_nm[..], fast_n, labels);
    let fb_nm = str(pfx, "_fallbacks_total");
    metrics::append_prom_header(out, fb_nm[..], "Calls served by the verified safe fallback", "counter");
    metrics::format_prometheus_counter_value(out, fb_nm[..], fb_n, labels);
    metrics::format_prometheus_counter(out, str(pfx, "_faults_total")[..],
        "Invariant mismatches detected by SimplexMonitor", mon.faults, labels);
    metrics::format_prometheus_counter(out, str(pfx, "_trips_total")[..],
        "SimplexMonitor circuit-breaker trip transitions", mon.trips, labels);
    let deg_nm = str(pfx, "_degraded");
    metrics::append_prom_header(out, deg_nm[..],
        "Whether SimplexMonitor circuit breaker is currently latched (1=degraded, 0=healthy)", "gauge");
    metrics::format_prometheus_gauge_value(out, deg_nm[..],
        if simplex_is_degraded(mon) { 1 } else { 0 }, labels);
}

// ============================================================================
// 54B-PBT-TLA-SIM: Turnkey Stateful PBT (`run_stateful_pbt`) & ChoiceTape PBT
// ============================================================================
// Fuses `derive::arb_any<Cmd>` + `sim::shrink_ops_ddmin` + `derive::shrink_any<Cmd>`
// (and `checks::ChoiceTape` + `checks::tape_shrink` for state-dependent generators)
// with fail-closed pre- and post-shrink deterministic replay verification & step caps.

struct StatefulPbtOpts {
    seed:          u64  = 1,
    trials:        i64  = 200,
    max_steps:     i64  = 32,
    shrink_budget: i64  = 512,
    shrink_values: bool = true,
    use_ddmin:     bool = true,
}

root struct StatefulPbtReport<Cmd> {
    ok:               bool     = true,
    trials_run:       i64      = 0,
    total_steps:      i64      = 0,
    failing_trial:    i64      = -1,
    failing_seed:     u64      = 0,
    orig_len:         i64      = 0,
    shrunk_len:       i64      = 0,
    failing_step:     i64      = -1,
    shrink_calls:     i64      = 0,
    replay_verified:  bool     = false,
    nondeterministic: bool     = false,
    orig_cmds:        Cmd[>..] = [],
    shrunk_cmds:      Cmd[>..] = [],
}

// Replays `cmds` from fresh `ResetFn(m, s)`. Returns `-1` if all steps pass, or the 0-based failing step index.
fn pbt_replay_cmds<Model, Sut, Cmd, ResetFn: fn(Model&, Sut&), StepFn: fn(Model&, Sut&, const Cmd&) -> bool>(
    m: Model&, s: Sut&, cmds: const Cmd[:]
) -> i64 {
    ResetFn(m, s);
    for i in 0..cmds.len {
        if !StepFn(m, s, cmds[i]) { return i; }
    }
    return -1;
}

// 1-call Model-vs-SUT stateful property-based tester over arbitrary Goose `Cmd` structs/enums/scalars.
// Generates deterministic command sequences via `derive::arb_any<Cmd>`, verifies pre-shrink replay
// determinism, shrinks sequence length (`sim::shrink_ops_ddmin`) and command payloads (`derive::shrink_any`),
// enforces `opts.shrink_budget`, and fail-closed verifies post-shrink replay reproduction.
fn run_stateful_pbt<Model, Sut, Cmd, ResetFn: fn(Model&, Sut&), StepFn: fn(Model&, Sut&, const Cmd&) -> bool>(
    m: Model&, s: Sut&, opts: StatefulPbtOpts, rep: StatefulPbtReport<Cmd>&
) -> bool {
    rep.ok = true;
    rep.trials_run = 0;
    rep.total_steps = 0;
    rep.failing_trial = -1;
    rep.failing_seed = 0;
    rep.orig_len = 0;
    rep.shrunk_len = 0;
    rep.failing_step = -1;
    rep.shrink_calls = 0;
    rep.replay_verified = false;
    rep.nondeterministic = false;
    rep.orig_cmds.clear();
    rep.shrunk_cmds.clear();

    if opts.trials <= 0 || opts.max_steps <= 0 {
        rep.ok = false;
        return false;
    }

    let base_seed: u64 = if opts.seed != 0 { opts.seed } else { 0x9E3779B97F4A7C15 };
    var seq: Cmd[>..] = [];
    for tr in 0..opts.trials {
        rep.trials_run += 1;
        let tseed = mix64(base_seed ^ (((tr as! u64) + 1) * 0x9E3779B97F4A7C15));
        var rng: u64 = if tseed != 0 { tseed } else { 1 };
        ResetFn(m, s);
        seq.clear();
        var failed_at: i64 = -1;
        for step in 0..opts.max_steps {
            var cmd = default<Cmd>();
            derive::arb_any(rng, cmd);
            seq.push(cmd);
            rep.total_steps += 1;
            if !StepFn(m, s, cmd) {
                failed_at = step;
                break;
            }
        }
        if failed_at < 0 { continue; }

        rep.ok = false;
        rep.failing_trial = tr;
        rep.failing_seed = tseed;
        for i in 0..failed_at + 1 { rep.orig_cmds.push(seq[i]); }
        rep.orig_len = rep.orig_cmds.len;

        // Pre-shrink determinism check (fail-closed on flaky or state-leaking SUT!).
        let pre_fail = pbt_replay_cmds(m, s, rep.orig_cmds[..], ResetFn, StepFn);
        if pre_fail != failed_at {
            for x in rep.orig_cmds { rep.shrunk_cmds.push(x); }
            rep.shrunk_len = rep.shrunk_cmds.len;
            rep.failing_step = failed_at;
            rep.nondeterministic = true;
            rep.replay_verified = false;
            return false;
        }

        let budget = if opts.shrink_budget > 0 { opts.shrink_budget } else { 0 };
        if opts.use_ddmin && budget > 0 && rep.orig_cmds.len > 1 {
            if rep.orig_cmds.len > 64 && budget < rep.orig_cmds.len {
                // Bounded binary chunk/prefix trim when `budget << orig_len` avoids O(N^2) post-budget ddmin spin.
                for x in rep.orig_cmds { rep.shrunk_cmds.push(x); }
                while rep.shrunk_cmds.len > 1 && rep.shrink_calls < budget {
                    let half = rep.shrunk_cmds.len / 2;
                    rep.shrink_calls += 1;
                    if pbt_replay_cmds(m, s, rep.shrunk_cmds[..half], ResetFn, StepFn) >= 0 {
                        rep.shrunk_cmds.pop_n(rep.shrunk_cmds.len - half);
                    } else if rep.shrink_calls < budget {
                        rep.shrink_calls += 1;
                        if pbt_replay_cmds(m, s, rep.shrunk_cmds[half..], ResetFn, StepFn) >= 0 {
                            let rem_n = rep.shrunk_cmds.len - half;
                            for j in 0..rem_n { rep.shrunk_cmds[j] = rep.shrunk_cmds[half + j]; }
                            rep.shrunk_cmds.pop_n(half);
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
            } else {
                let dd_ok = sim::shrink_ops_ddmin(rep.orig_cmds[..], rep.shrunk_cmds, true) { cand =>
                    var pass = true;
                    if cand.len == rep.orig_cmds.len {
                        // Baseline already verified by `pre_fail == failed_at`; avoid burning a budget unit.
                        pass = false;
                    } else if rep.shrink_calls < budget {
                        rep.shrink_calls += 1;
                        pass = pbt_replay_cmds(m, s, cand, ResetFn, StepFn) < 0;
                    }
                    pass
                };
                if !dd_ok || rep.shrunk_cmds.len == 0 || rep.shrunk_cmds.len > rep.orig_cmds.len {
                    rep.shrunk_cmds.clear();
                    for x in rep.orig_cmds { rep.shrunk_cmds.push(x); }
                }
            }
        } else {
            for x in rep.orig_cmds { rep.shrunk_cmds.push(x); }
        }

        // Phase 2: Shrink each surviving `Cmd` payload via comptime `derive::shrink_any<Cmd>`.
        if opts.shrink_values && rep.shrink_calls < budget {
            for ci in 0..rep.shrunk_cmds.len {
                if rep.shrink_calls >= budget { break; }
                let rem = budget - rep.shrink_calls;
                var cur_cmd = rep.shrunk_cmds[ci];
                var first_base = true;
                let _ = derive::shrink_any(cur_cmd, rem + 1) { cand_cmd =>
                    var keep = false;
                    if first_base {
                        // Skip redundant baseline check on unchanged `cur_cmd` (already known failing).
                        first_base = false;
                        keep = true;
                    } else if rep.shrink_calls < budget {
                        rep.shrink_calls += 1;
                        let saved = rep.shrunk_cmds[ci];
                        rep.shrunk_cmds[ci] = cand_cmd;
                        keep = pbt_replay_cmds(m, s, rep.shrunk_cmds[..], ResetFn, StepFn) >= 0;
                        if !keep { rep.shrunk_cmds[ci] = saved; }
                    }
                    keep
                };
                rep.shrunk_cmds[ci] = cur_cmd;
            }
        }

        // Post-shrink deterministic replay verification (fail-closed!).
        var post_fail = pbt_replay_cmds(m, s, rep.shrunk_cmds[..], ResetFn, StepFn);
        if post_fail >= 0 && post_fail + 1 < rep.shrunk_cmds.len {
            rep.shrunk_cmds.pop_n(rep.shrunk_cmds.len - (post_fail + 1));
            post_fail = pbt_replay_cmds(m, s, rep.shrunk_cmds[..], ResetFn, StepFn);
        }
        let post_fail2 = if post_fail >= 0 { pbt_replay_cmds(m, s, rep.shrunk_cmds[..], ResetFn, StepFn) } else { -1 };
        if post_fail >= 0 && post_fail == rep.shrunk_cmds.len - 1 && post_fail == post_fail2 &&
           rep.shrunk_cmds.len <= rep.orig_cmds.len {
            rep.shrunk_len = rep.shrunk_cmds.len;
            rep.failing_step = post_fail;
            rep.replay_verified = true;
        } else {
            // Fail-closed fallback to verified original trace when post-shrink replay is non-deterministic.
            rep.shrunk_cmds.clear();
            for x in rep.orig_cmds { rep.shrunk_cmds.push(x); }
            rep.shrunk_len = rep.shrunk_cmds.len;
            rep.failing_step = pre_fail;
            rep.nondeterministic = true;
            rep.replay_verified = false;
        }
        return false;
    }
    return true;
}

// ChoiceTape-backed adaptive PBT driver (`checks::ChoiceTape` + `checks::tape_shrink`).
// Fail-closed: rejects `TAPE_OVERRUN`/`TAPE_INVALID` as bugs, fails if 0 valid trials completed,
// verifies deterministic pre- and post-shrink replay, and enforces `opts.shrink_budget`.
struct TapePbtOpts {
    seed:           u64 = 1,
    trials:         i64 = 200,
    max_steps:      i64 = 64,   // caller/harness step-cap convention (e.g. `sm::flow_harness_pbt`); ignored directly by `run_tape_pbt`
    max_tape_bytes: i64 = 4096,
    shrink_budget:  i64 = 512,
}

root struct TapePbtReport {
    ok:               bool    = true,
    trials_run:       i64     = 0,
    valid_trials:     i64     = 0,
    overruns:         i64     = 0,
    invalid_draws:    i64     = 0,
    failing_trial:    i64     = -1,
    failing_seed:     u64     = 0,
    orig_len:         i64     = 0,
    shrunk_len:       i64     = 0,
    shrink_calls:     i64     = 0,
    replay_verified:  bool    = false,
    nondeterministic: bool    = false,
    orig_tape:        u8[>..] = [],
    shrunk_tape:      u8[>..] = [],
}

fn run_tape_pbt<TrialFn: fn(checks::ChoiceTape&) -> bool>(
    opts: TapePbtOpts, rep: TapePbtReport&
) -> bool {
    rep.ok = true;
    rep.trials_run = 0;
    rep.valid_trials = 0;
    rep.overruns = 0;
    rep.invalid_draws = 0;
    rep.failing_trial = -1;
    rep.failing_seed = 0;
    rep.orig_len = 0;
    rep.shrunk_len = 0;
    rep.shrink_calls = 0;
    rep.replay_verified = false;
    rep.nondeterministic = false;
    rep.orig_tape.clear();
    rep.shrunk_tape.clear();

    if opts.trials <= 0 || opts.max_tape_bytes <= 0 {
        rep.ok = false;
        return false;
    }

    let base_seed: u64 = if opts.seed != 0 { opts.seed } else { 0x9E3779B97F4A7C15 };
    var tape = checks::ChoiceTape {};
    for tr in 0..opts.trials {
        rep.trials_run += 1;
        let tseed = mix64(base_seed ^ (((tr as! u64) + 1) * 0x9E3779B97F4A7C15));
        checks::tape_init_record(tape, tseed, opts.max_tape_bytes);
        let ok = TrialFn(tape);
        if tape.status == checks::TAPE_OVERRUN {
            rep.overruns += 1;
            continue;
        }
        if tape.status != checks::TAPE_VALID {
            rep.invalid_draws += 1;
            continue;
        }
        rep.valid_trials += 1;
        if ok { continue; }

        rep.ok = false;
        rep.failing_trial = tr;
        rep.failing_seed = tseed;
        let used = if tape.pos < tape.bytes.len { tape.pos } else { tape.bytes.len };
        if used > 0 { rep.orig_tape.append(tape.bytes[..used]); }
        rep.orig_len = rep.orig_tape.len;

        // Pre-shrink deterministic replay check (fail-closed: MUST consume identical `used` prefix!).
        checks::tape_init_replay(tape, rep.orig_tape[..]);
        let re_ok = TrialFn(tape);
        if re_ok || !checks::tape_ok(tape) || tape.pos != used {
            rep.shrunk_tape.append(rep.orig_tape[..]);
            rep.shrunk_len = rep.shrunk_tape.len;
            rep.nondeterministic = true;
            rep.replay_verified = false;
            return false;
        }

        let budget = if opts.shrink_budget > 0 { opts.shrink_budget } else { 0 };
        if budget > 0 && rep.orig_tape.len > 0 {
            let sr = checks::tape_shrink(rep.orig_tape[..], budget) { t =>
                !TrialFn(t) && checks::tape_ok(t)
            };
            rep.shrink_calls = sr.oracle_calls;
            // Double-replay post-shrink verification (fail-closed: exact consumed prefix & determinism!).
            checks::tape_init_replay(tape, sr.shrunk[..]);
            let p1 = !TrialFn(tape) && checks::tape_ok(tape);
            let pos1 = tape.pos;
            checks::tape_init_replay(tape, sr.shrunk[..]);
            let p2 = !TrialFn(tape) && checks::tape_ok(tape);
            let pos2 = tape.pos;
            if sr.strict_descent_ok && p1 && p2 && pos1 == sr.shrunk.len && pos1 == pos2 &&
               sr.shrunk.len <= rep.orig_tape.len {
                rep.shrunk_tape.append(sr.shrunk[..]);
                rep.shrunk_len = rep.shrunk_tape.len;
                rep.replay_verified = true;
            } else {
                rep.shrunk_tape.append(rep.orig_tape[..]);
                rep.shrunk_len = rep.shrunk_tape.len;
                rep.nondeterministic = true;
                rep.replay_verified = false;
            }
        } else {
            rep.shrunk_tape.append(rep.orig_tape[..]);
            rep.shrunk_len = rep.shrunk_tape.len;
            rep.replay_verified = true;
        }
        return false;
    }

    // Fail-closed: if every trial hit TAPE_OVERRUN / TAPE_INVALID, NEVER report vacuous PASS!
    if rep.valid_trials == 0 {
        rep.ok = false;
        return false;
    }
    return true;
}
