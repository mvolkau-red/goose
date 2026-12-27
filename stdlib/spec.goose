// Native Goose `@spec` verification & refinement library (Phase 31C).
//
// Zero new keywords — uses Goose's `@` verification-only notes (`@spec::model`,
// `@spec::action`, `@spec::invariant`, `@spec::sometimes`, `@spec::temporal`,
// `@spec::refines`), host `sealed struct invariant` types, 0-collision exact
// byte-packed BFS, O(V+E) CTL/LeadsTo temporal checking, zero-JSON in-memory
// `sim` trace conformance, Stage 2/3 Z3 refinement injection, and LSP inline badges.
namespace spec;

import std, os, comptime, sim, trace_ir, app;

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

// ---- Temporal property kinds (CTL + LeadsTo over exact state graph) ----
const TEMP_POSSIBLE:   i64 = 1; // CTL: EF p (at least one reachable state satisfies p)
const TEMP_INEVITABLE: i64 = 2; // CTL: AF p (every path from every initial state reaches p)
const TEMP_RESETTABLE: i64 = 3; // CTL: AG EF p (from every reachable state, p is reachable)
const TEMP_LEADSTO:    i64 = 4; // LTL/CTL safety-liveness: AG (p => AF q)

struct TemporalDesc {
    name: const u8[:],
    kind: i64,
}

struct VerifyOpts {
    select:         const u8[:] = "",   // "" = .All, or comma-separated names e.g. "durability,monotonic_wal"
    max_states:     i64         = 0,
    check_deadlock: bool        = false,
    check_coverage: bool        = false,
    check_temporal: bool        = true,
    progress_every: i64         = 65536,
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

root struct ExactStateSet<M> {
    states:  M[>..]   = [],
    hashes:  u64[>..] = [],
    parents: i64[>..] = [],
    act_in:  i32[>..] = [],
    depths:  i32[>..] = [],
    ht:      i64[>..] = [], // open-addressed table storing state_idx + 1 (0 = empty)
}

fn exact_init<M>(ss: ExactStateSet<M>&, cap_pow2: i64 = 1024) {
    var c: i64 = 16;
    while c < cap_pow2 { c *= 2; }
    ss.states.clear();
    ss.hashes.clear();
    ss.parents.clear();
    ss.act_in.clear();
    ss.depths.clear();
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

// Returns `(state_idx, inserted)` with 0 hash-collision risk (full structural equality on match).
fn exact_insert<M>(ss: ExactStateSet<M>&, s: M, parent: i64, act: i32, depth: i32) -> i64, bool {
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
            ss.parents.push(parent);
            ss.act_in.push(act);
            ss.depths.push(depth);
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
    while cur >= 0 {
        rev_st.push(cur);
        rev_act.push(ss.act_in[cur]);
        cur = ss.parents[cur];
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
    // Build reverse CSR graph `rg_off`/`rg_dst` + out-degrees once.
    var indeg: i64[>..] = [];
    indeg.resize(n + 1, 0);
    var outdeg: i64[>..] = [];
    outdeg.resize(n, 0);
    for u in 0..n {
        outdeg[u] = g_off[u + 1] - g_off[u];
        for e in g_off[u]..g_off[u + 1] {
            let v = g_dst[e];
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
            // Compute AF target (target = p for INEVITABLE, q for LEADSTO) via backward worklist:
            // u in AF(T) iff u in T OR (outdeg[u] > 0 && all successors of u are in AF(T)).
            q.clear();
            for u in 0..n {
                let b = ::spec_temp(ss.states[u], ti, tc.kind == TEMP_LEADSTO);
                sat[u] = b;
                rem[u] = outdeg[u];
                if b { q.push(u); }
            }
            var hd: i64 = 0;
            while hd < q.len {
                let v = q[hd]; hd += 1;
                for e in rg_off[v]..rg_off[v + 1] {
                    let u = rg_dst[e];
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
        let _, _ = exact_insert(ss, init_s, -1, -1, 0);
    }
    let n_init = ss.states.len;
    let rec_graph = opts.check_temporal && temporals.len > 0;
    var g_off: i64[>..] = [];
    var g_dst: i64[>..] = [];
    if rec_graph { g_off.push(0); }

    var em = Emitter<M> {};
    var truncated = false;
    var head: i64 = 0;
    while head < ss.states.len {
        let cur_idx = head;
        head += 1;
        let cur_depth = ss.depths[cur_idx];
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

        // If already truncated by `max_states`, skip expanding successors but keep draining queued states for safety.
        if truncated { continue; }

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
        for k in 0..em.states.len {
            let aid = em.actions[k];
            if aid >= 0 && aid < rep.action_hits.len {
                rep.action_hits[aid] += 1;
            }
            rep.transitions += 1;
            if opts.max_states > 0 && ss.states.len >= opts.max_states {
                // Only mark truncated if this successor is actually unseen.
                let h = hash_state(em.states[k]);
                let ncap = ss.ht.len;
                let mask = (ncap - 1) as u64;
                var slot = (h & mask) as i64;
                var found_idx: i64 = -1;
                while ss.ht[slot] != 0 {
                    let idx = ss.ht[slot] - 1;
                    if ss.hashes[idx] == h && ss.states[idx] == em.states[k] { found_idx = idx; break; }
                    slot = (slot + 1) & (ncap - 1);
                }
                if found_idx < 0 { truncated = true; }
                else if rec_graph { g_dst.push(found_idx); }
                continue;
            }
            let dst_idx, _ = exact_insert(ss, em.states[k], cur_idx, aid, cur_depth + 1);
            if rec_graph { g_dst.push(dst_idx); }
        }
        if rec_graph { g_off.push(g_dst.len); }
    }

    rep.states = ss.states.len;
    if !truncated {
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
    for c in s {
        if c == '"' { out.append("\\\""); }
        else if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\r' { out.append("\\r"); }
        else if c == '\t' { out.append("\\t"); }
        else if c < 32 {
            let hex = "0123456789abcdef";
            out.append("\\u00");
            out.push(hex[(c >> 4) & 15]);
            out.push(hex[c & 15]);
        } else { out.push(c); }
    }
}

fn format_verdict(out: u8[>..]&, model_name: const u8[:], rep: const VerifyReport&, fmt: const u8[:]) {
    if fmt == "json" {
        out.append("{\"spec\":\"");
        json_esc_into(out, model_name);
        format(out, "\",\"verdict\":\"", if rep.ok { "PASS" } else { "FAIL" },
               "\",\"exact\":true,\"states\":", rep.states,
               ",\"transitions\":", rep.transitions,
               ",\"max_depth\":", rep.max_depth);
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
            format(out, "spec ", model_name, ": OK (", rep.states, " exact states, ",
                   rep.transitions, " transitions, depth ", rep.max_depth, ")\n");
        } else {
            format(out, "spec ", model_name, ": FAIL [", rep.failed_kind[..], "] ",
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
        format(b, "@spec ", rep.states, " exact states (depth ", rep.max_depth, ")");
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
    let refs = notes<RefinesNote>(pool[..]);
    for r in refs {
        let fpath, fline = find_fn_loc(pool[..], fns[..], locs[..], r.owner);
        if r.val.target.len == 0 {
            check_error(fpath, fline, str("@spec::refines on `", r.owner, "` missing target action"));
            continue;
        }
        // Accept either a direct function target (`ns::act` / `act`) or `Model::action` (`ns::Model::action`).
        var abs_fn: const u8[:] = r.val.target;
        if !has_fn(pool[..], fns[..], r.val.target) {
            let sep = find_last_sep(r.val.target);
            if sep > 0 {
                let mname = r.val.target[..sep];
                let aname = r.val.target[sep + 2..];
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
        } else if r.val.view.len > 0 {
            // Stage 43E (`CP-140b`): Auto-emit Verdi commuting-diagram Z3 `ensures`:
            //   `view(result) == abs_step(view(c))` when impl, abs, and view are total 1-arg -> 1-ret fns!
            var impl_fi: i64 = -1;
            var abs_fi: i64 = -1;
            var view_fi: i64 = -1;
            for fi in 0..fns.len {
                let nm = decl_str(pool[..], fns[fi].name);
                if nm == r.owner { impl_fi = fi; }
                else if impl_fi < 0 && sym_matches(nm, r.owner) { impl_fi = fi; }
                if nm == abs_fn { abs_fi = fi; }
                else if abs_fi < 0 && sym_matches(nm, abs_fn) { abs_fi = fi; }
                if nm == r.val.view { view_fi = fi; }
                else if view_fi < 0 && sym_matches(nm, r.val.view) { view_fi = fi; }
            }
            if impl_fi >= 0 && abs_fi >= 0 && view_fi >= 0 {
                var impl_np: i64 = 0; var impl_p0_idx: i64 = -1; var impl_has_var = false;
                var abs_np: i64 = 0; var abs_has_var = false;
                var view_np: i64 = 0; var view_has_var = false;
                for pi in 0..params.len {
                    let pr = params[pi];
                    if pr.fn_ == impl_fi { impl_np += 1; impl_p0_idx = pi; if (pr.isvar & 1) != 0 { impl_has_var = true; } }
                    if pr.fn_ == abs_fi { abs_np += 1; if (pr.isvar & 1) != 0 { abs_has_var = true; } }
                    if pr.fn_ == view_fi { view_np += 1; if (pr.isvar & 1) != 0 { view_has_var = true; } }
                }
                var impl_nr: i64 = 0; var abs_nr: i64 = 0; var view_nr: i64 = 0;
                for rt in rets {
                    if rt.fn_ == impl_fi { impl_nr += 1; }
                    if rt.fn_ == abs_fi { abs_nr += 1; }
                    if rt.fn_ == view_fi { view_nr += 1; }
                }
                if impl_np == 1 && !impl_has_var && impl_nr == 1 && impl_p0_idx >= 0 &&
                   abs_np == 1 && !abs_has_var && abs_nr == 1 &&
                   view_np == 1 && !view_has_var && view_nr == 1 {
                    let impl_p0 = decl_str(pool[..], params[impl_p0_idx].name);
                    if impl_p0.len > 0 {
                        let verdi_ens = str(r.val.view, "(result) == ", abs_fn, "(", r.val.view, "(", impl_p0, "))");
                        ct_add_ensures(r.owner, verdi_ens[..]);
                        auto_verdi = true;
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

    // 3. Emit LSP inlay badges on `@spec::scenario` functions.
    let scens = notes<ScenarioNote>(pool[..]);
    for sc in scens {
        let lbl = if sc.val.name.len > 0 { sc.val.name } else { sc.owner };
        ct_badge_sym(sc.owner, str("@scenario(", lbl, ", tier=", sc.val.tier, ")")[..]);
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

pure fn ct_ty_matches_model(fn_owner: const u8[:], param_ty: const u8[:], model_qname: const u8[:]) -> bool {
    let base = ct_strip_ref_ty(param_ty);
    if base == model_qname { return true; }
    if ct_ns_prefix(fn_owner) == ct_ns_prefix(model_qname) && base == ct_short_name(model_qname) {
        return true;
    }
    return false;
}

fn ct_fn_param0_ty(pool: const u8[:], fns: const DeclFn[:], params: const DeclParam[:],
                   qname: const u8[:]) -> const u8[:], i64 {
    for fi in 0..fns.len {
        if decl_str(pool, fns[fi].name) != qname { continue; }
        var cnt: i64 = 0;
        var p0: const u8[:] = pool[0..0];
        for p in params {
            if p.fn_ == fi {
                if cnt == 0 { p0 = decl_str(pool, p.ty); }
                cnt += 1;
            }
        }
        return p0, cnt;
    }
    return pool[0..0], -1;
}

// Matches ONLY root-namespace ADL hooks (`fn ::spec_step`, stored with empty ns -> `fnm == hook_name`).
// Never skips emission for unrelated namespaced functions like `mymod::spec_step`.
fn ct_has_adl_hook(pool: const u8[:], fns: const DeclFn[:], params: const DeclParam[:],
                   hook_name: const u8[:], model_qname: const u8[:]) -> bool {
    for fi in 0..fns.len {
        let fnm = decl_str(pool, fns[fi].name);
        if fnm != hook_name { continue; }
        for p in params {
            if p.fn_ == fi {
                if ct_ty_matches_model(fnm, decl_str(pool, p.ty), model_qname) { return true; }
                break;
            }
        }
    }
    return false;
}

fn ct_has_root_fn(pool: const u8[:], fns: const DeclFn[:], root_name: const u8[:]) -> bool {
    for f in fns {
        if decl_str(pool, f.name) == root_name { return true; }
    }
    return false;
}

fn ct_sanitize_qname(q: const u8[:], out: u8[>..]&) {
    for b in q {
        if b == ':' { out.push('_'); } else { out.push(b); }
    }
}

pure fn ct_strip_prefix(s: const u8[:], pfx: const u8[:]) -> const u8[:] {
    if s.len > pfx.len && s[..pfx.len] == pfx { return s[pfx.len..]; }
    return s;
}

pure fn ct_temp_kind_const(kind: const u8[:]) -> const u8[:] {
    if kind == "Possible" { return "spec::TEMP_POSSIBLE"; }
    if kind == "Inevitable" { return "spec::TEMP_INEVITABLE"; }
    if kind == "Resettable" { return "spec::TEMP_RESETTABLE"; }
    return "spec::TEMP_LEADSTO";
}

fn wire_models() {
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    let models = notes<ModelNote>(pool[..]);
    let acts = notes<ActionNote>(pool[..]);
    let invs = notes<InvariantNote>(pool[..]);
    let wits = notes<SometimesNote>(pool[..]);
    let temps = notes<TemporalNote>(pool[..]);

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
            let p0, npar = ct_fn_param0_ty(pool[..], fns[..], params[..], acts[i].owner);
            if npar == 1 && ct_ty_matches_model(acts[i].owner, p0, mq) { m_acts.push(i); }
        }
        var m_invs: i64[>..] = [];
        for i in 0..invs.len {
            let p0, npar = ct_fn_param0_ty(pool[..], fns[..], params[..], invs[i].owner);
            if npar == 1 && ct_ty_matches_model(invs[i].owner, p0, mq) { m_invs.push(i); }
        }
        var m_wits: i64[>..] = [];
        for i in 0..wits.len {
            let p0, npar = ct_fn_param0_ty(pool[..], fns[..], params[..], wits[i].owner);
            if npar == 1 && ct_ty_matches_model(wits[i].owner, p0, mq) { m_wits.push(i); }
        }
        var m_temps: i64[>..] = [];
        var m_temp_npars: i64[>..] = [];
        for i in 0..temps.len {
            let p0, npar = ct_fn_param0_ty(pool[..], fns[..], params[..], temps[i].owner);
            if (npar == 1 || npar == 2) && ct_ty_matches_model(temps[i].owner, p0, mq) {
                m_temps.push(i);
                m_temp_npars.push(npar);
            }
        }
        if m_acts.len == 0 { continue; }

        if !ct_has_adl_hook(pool[..], fns[..], params[..], "spec_step", mq) {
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

        if !ct_has_adl_hook(pool[..], fns[..], params[..], "spec_inv", mq) {
            format(out, "pure fn ::spec_inv(s: const ", mq, "&, idx: i64) -> bool {\n");
            for k in 0..m_invs.len {
                format(out, "    if idx == ", k, " { return ", invs[m_invs[k]].owner, "(s); }\n");
            }
            out.append("    return true;\n}\n");
        }

        if !ct_has_adl_hook(pool[..], fns[..], params[..], "spec_wit", mq) {
            format(out, "pure fn ::spec_wit(s: const ", mq, "&, idx: i64) -> bool {\n");
            for k in 0..m_wits.len {
                format(out, "    if idx == ", k, " { return ", wits[m_wits[k]].owner, "(s); }\n");
            }
            out.append("    return false;\n}\n");
        }

        if !ct_has_adl_hook(pool[..], fns[..], params[..], "spec_temp", mq) {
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
        var vname = str(mshort, "_verify");
        let v_needle = str("\n", vname, "\n");
        let v_taken_in_run = find_bytes(seen_vnames[..], v_needle[..]) >= 0;
        let v_already_def  = ct_has_root_fn(pool[..], fns[..], vname[..]);
        if v_taken_in_run {
            // Disambiguate cross-namespace same-short-name models (`ns_a::State` vs `ns_b::State`).
            vname.clear();
            ct_sanitize_qname(mq, vname);
            vname.append("_verify");
        }
        if !v_already_def && !ct_has_root_fn(pool[..], fns[..], vname[..]) {
            if seen_vnames.len == 0 { seen_vnames.push('\n'); }
            seen_vnames.append(vname[..]);
            seen_vnames.push('\n');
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
                out.append("spec::TemporalDesc { name: \"");
                ct_escape_quoted(tnm, out);
                format(out, "\", kind: ", ct_temp_kind_const(tv.val.kind), " }");
            }
            out.append("];\n");
            format(out, "    spec::verify_exact(inits[..], acts[..], invs[..], wits[..], temps[..],\n");
            format(out, "        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: ",
                   if m_temps.len > 0 { "true" } else { "false" }, ", progress_every: 0, .. }, rep);\n}\n");
        }
    }

    // Auto-invoke `doc::verify()` at most once when `doc` is imported (idempotent across multiple `wire_models()` calls).
    if has_fn(pool[..], fns[..], "doc::verify") && !ct_has_root_fn(pool[..], fns[..], "__spec_doc_wired") {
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
    };
}

// ============================================================================
// Stage 38B: 3-Tier `@scenario` Over Single `Model` Protocol (Axiom A4)
//            + `ChaosDriver` (F2 `SimFaultClock`) + `BudgetSnapshot` + `#extract`
// ============================================================================

struct ScenarioNote {
    name: const u8[:] = "",
    tier: const u8[:] = "all",
}

pure fn scenario(name: const u8[:] = "", tier: const u8[:] = "all") -> ScenarioNote {
    return ScenarioNote { name: name, tier: tier };
}

enum ScenarioTier {
    Model,
    Sim,
    Live,
}

pure fn tier_name(t: ScenarioTier) -> const u8[:] = match t {
    .Model => "model",
    .Sim   => "sim",
    .Live  => "live",
};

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
    return true;
}

// Executable 3-tier `@scenario` runner context unifying Given/When/Then assertions,
// `ChaosDriver` fault schedules, `BudgetSnapshot` gates, and `trace_ir::TraceLog` capture.
root struct ScenarioCtx {
    tier:     ScenarioTier = ScenarioTier.Sim,
    name:     u8[>..]      = [],
    chaos:    ChaosDriver  = ChaosDriver {},
    steps:    i64          = 0,
    passed:   i64          = 0,
    failed:   i64          = 0,
    fail_msg: u8[>..]      = [],
}

fn scenario_begin(ctx: ScenarioCtx&, name: const u8[:], tier: ScenarioTier = ScenarioTier.Sim,
                  seed: u64 = 1) {
    ctx.tier = tier;
    ctx.name.clear();
    ctx.name.append(name);
    chaos_init(ctx.chaos, seed);
    ctx.steps = 0;
    ctx.passed = 0;
    ctx.failed = 0;
    ctx.fail_msg.clear();
}

fn scenario_given(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], label: const u8[:]) {
    ctx.steps += 1;
    trace_ir::record(tlog, ctx.chaos.fc.now_ms as! u64, ctx.steps as! u64, 1, ctx.steps as! u64,
                     trace_ir::EventKind.Checkpoint, actor, "", label);
}

fn scenario_when(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], peer: const u8[:], label: const u8[:]) {
    ctx.steps += 1;
    trace_ir::record(tlog, ctx.chaos.fc.now_ms as! u64, ctx.steps as! u64, 1, ctx.steps as! u64,
                     trace_ir::EventKind.Call, actor, peer, label);
}

fn scenario_fault(ctx: ScenarioCtx&, tlog: trace_ir::TraceLog&, actor: const u8[:], label: const u8[:]) {
    ctx.steps += 1;
    trace_ir::record(tlog, ctx.chaos.fc.now_ms as! u64, ctx.steps as! u64, 1, ctx.steps as! u64,
                     trace_ir::EventKind.Fault, actor, "", label);
}

fn scenario_then(ctx: ScenarioCtx&, prop: const u8[:], cond: bool) -> bool {
    if cond {
        ctx.passed += 1;
        return true;
    }
    ctx.failed += 1;
    if ctx.fail_msg.len == 0 {
        format(ctx.fail_msg, "scenario `", ctx.name[..], "` [", tier_name(ctx.tier),
               "] failed `", prop, "` at step ", ctx.steps);
    }
    return false;
}

fn scenario_then_budget(ctx: ScenarioCtx&, snap: BudgetSnapshot, lim: BudgetLimits) -> bool {
    let ok = budget_within(snap, lim);
    if ok {
        ctx.passed += 1;
        return true;
    }
    ctx.failed += 1;
    if ctx.fail_msg.len == 0 {
        format(ctx.fail_msg, "scenario `", ctx.name[..], "` [", tier_name(ctx.tier),
               "] budget exceeded (s3_gets=", snap.s3_gets, ", fsyncs=", snap.fsyncs,
               ", alloc_bytes=", snap.alloc_bytes, ", elapsed_ms=", snap.elapsed_ms,
               ", rto_writable_ms=", snap.rto_writable_ms, ", rto_hydrated_ms=", snap.rto_hydrated_ms,
               ", rpo_lost_lsns=", snap.rpo_lost_lsns, ", rpo_lost_bytes=", snap.rpo_lost_bytes,
               ", rpo_lost_ms=", snap.rpo_lost_ms, ")");
    }
    return false;
}

pure fn scenario_ok(ctx: const ScenarioCtx&) -> bool {
    return ctx.failed == 0 && ctx.passed > 0;
}

// `#extract` projection views over `trace_ir::TraceLog` (zero copy, index-based).
fn extract_by_kind(log: const trace_ir::TraceLog&, kind: trace_ir::EventKind, out_idxs: i64[>..]&) {
    out_idxs.clear();
    for i in 0..log.events.len {
        if trace_ir::kind_name(log.events[i].kind) == trace_ir::kind_name(kind) {
            out_idxs.push(i);
        }
    }
}

fn extract_by_actor(log: const trace_ir::TraceLog&, actor: const u8[:], out_idxs: i64[>..]&) {
    out_idxs.clear();
    for i in 0..log.events.len {
        let ev = log.events[i];
        if trace_ir::span_str(log.pool, ev.actor_off, ev.actor_len) == actor {
            out_idxs.push(i);
        }
    }
}

pure fn extract_fault_count(log: const trace_ir::TraceLog&) -> i64 {
    var cnt: i64 = 0;
    for ev in log.events {
        let kn = trace_ir::kind_name(ev.kind);
        if kn == "fault" || kn == "crash" { cnt += 1; }
    }
    return cnt;
}
