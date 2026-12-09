// Liveness for the engine: temporal properties under the fairness of the specification, checked after the
// search on the graph the search stored (research_liveness.md). No tableau: every property is one of
//   kind 0   □P ⇒ ◇□Q          violated by a lasso inside the states of P with a ¬Q state on its cycle
//   kind 1   P ~> Q            violated by a lasso inside the states of ¬Q that starts at a state of P ∧ ¬Q
//   kind 2   ◇Q                violated by a lasso inside the states of ¬Q that starts at an initial state
// (□(P ⇒ ◇Q) is kind 1; a ∀ over a constant set is one property per element.) Not the whole of TLC's liveness: no
// tableau, so no formula that nests ◇ and □ deeper, and it runs on one thread (the successors' fingerprints must be
// the main thread's).
//
// What the search records (engine.goose, when live_checks > 0):
//   per state: s_fp, its fingerprint, and s_bits, 2 bits per property from hook_sbits: "sub" (the state may be on the
//              lasso) and "mark" (kind 0: a ¬Q state; kind 1: a P ∧ ¬Q state, where the lasso may start)
//   per edge:  e_src (the state it leaves), e_dst (the fingerprint it reaches), e_bits (bit i: the step takes
//              fairness action i with a change of the variables; hook_ebits), in the order they were generated
//
// A fair cycle lies in a strongly connected component of the subgraph (the sub states, the edges that no ◇□[¬A]_v
// forbids) and needs, for every fairness action: WF_v(A): a step of A inside it, or a state where A is not enabled;
// SF_v(A): a step of A inside it, or no state where A is enabled. When SF is not met and A is enabled somewhere, the
// states where it is enabled cannot be on the cycle: they are left out and the component is split again (Latvala and
// Heljanko's refinement). Every state may also stutter (an edge with no bits), so a single state can be a lasso.
// ENABLED A_v at a state is "an edge leaves it with the bit": A is taken to be an action of Next (shortcut: not
// checked), as TLC's WF and SF are for these specs.

import std;
import vals;
import state;

var live_checks: i64 = 0;        // property instances, at most 32
var live_fair: i64 = 0;          // fairness action instances, at most 32
var live_kind: i64[>..] = [];    // the kind of each property
var live_wf: u32 = 0;            // the bits of the weakly fair actions, the strongly fair, those whose steps leave the cycle
var live_sf: u32 = 0;
var live_forbid: u32 = 0;
var last_sbits: u64 = 0;         // the bits of the state whose invariants were just evaluated
var n_init: i64 = 0;
var e_src: u32[>..] = [];
var e_dst: u64[>..] = [];
var e_bits: u32[>..] = [];
var s_fp: u64[>..] = [];
var s_bits: u64[>..] = [];

// the graph after the search: CSR by state id
var g_off: i64[>..] = [];
var g_dst: u32[>..] = [];
var g_enab: u32[>..] = [];       // the bits of the edges that leave a state, or-ed

fn live_build() {
    let n = s_fp.len;
    let m = e_src.len;
    var size: i64 = 1024;
    while size < n * 2 { size *= 2; }
    var tk: u64[>..] = [];
    var tv: u32[>..] = [];
    tk.resize(size, 0);
    tv.resize(size, 0);
    let mask = (size - 1) as! u64;
    for i in 0..n {
        var j = (s_fp[i] & mask) as! i64;
        while tk[j] != 0 { j = (j + 1) & (mask as! i64); }
        tk[j] = s_fp[i];
        tv[j] = i as! u32;
    }
    g_off.clear();
    g_dst.clear();
    g_enab.clear();
    var ptr: i64 = 0;
    for s in 0..n {
        g_off.push(ptr);
        var en: u32 = 0;
        while ptr < m && e_src[ptr] == s {
            if ptr + 16 < m { prefetch_read(tk[(e_dst[ptr + 16] & mask) as! i64]); }
            var j = (e_dst[ptr] & mask) as! i64;
            while tk[j] != e_dst[ptr] { assert(tk[j] != 0); j = (j + 1) & (mask as! i64); }
            g_dst.push(tv[j]);
            en |= e_bits[ptr] & ~live_forbid;
            ptr += 1;
        }
        g_enab.push(en);
    }
    g_off.push(ptr);
    assert(ptr == m);   // the edges come in the order of their source states
}

fn keep(s: i64, c: i64) -> bool { return (s_bits[s] >> ((2 * c) as! u64)) & 1 == 1; }
fn marked(s: i64, c: i64) -> bool { return (s_bits[s] >> ((2 * c + 1) as! u64)) & 1 == 1; }
// an edge the cycle may use: no ◇□[¬A]_v is broken by it
fn usable(e: i64) -> bool { return e_bits[e] & live_forbid == 0; }

var comp_id: i64[>..] = [];      // the component of a state (while one is looked at), FINAL for the one that is printed
var reg: i64[>..] = [];          // the region a state is in: the states a restricted search may visit
let FINAL: i64 = 1 << 40;

// the components found, one after the other: wl_nodes[wl_off[i]..wl_off[i + 1]]
var wl_nodes: i64[>..] = [];
var wl_off: i64[>..] = [];

// Tarjan's search over the states of region r that are sub states of property c, by the usable edges, from the seeds;
// every component is appended to the worklist.
var t_idx: i64[>..] = [];
var t_low: i64[>..] = [];
var t_stamp: i64[>..] = [];
var t_on: bool[>..] = [];
var t_run: i64 = 0;

fn tarjan_run(c: i64, r: i64, seeds: i64[:]) {
    t_run += 1;
    var counter: i64 = 0;
    var stack: i64[>..] = [];
    var cs_node: i64[>..] = [];
    var cs_edge: i64[>..] = [];
    for seed in seeds {
        if reg[seed] != r || !keep(seed, c) || t_stamp[seed] == t_run { continue; }
        t_stamp[seed] = t_run; t_idx[seed] = counter; t_low[seed] = counter; counter += 1;
        stack.push(seed); t_on[seed] = true;
        cs_node.push(seed); cs_edge.push(g_off[seed]);
        while cs_node.len > 0 {
            let top = cs_node.len - 1;
            let v = cs_node[top];
            let e = cs_edge[top];
            if e < g_off[v + 1] {
                cs_edge[top] = e + 1;
                if !usable(e) { continue; }
                let w = g_dst[e] as i64;
                if reg[w] != r || !keep(w, c) { continue; }
                if t_stamp[w] != t_run {
                    t_stamp[w] = t_run; t_idx[w] = counter; t_low[w] = counter; counter += 1;
                    stack.push(w); t_on[w] = true;
                    cs_node.push(w); cs_edge.push(g_off[w]);
                } else if t_on[w] && t_idx[w] < t_low[v] { t_low[v] = t_idx[w]; }
            } else {
                if t_low[v] == t_idx[v] {
                    var from = stack.len - 1;
                    while stack[from] != v { from -= 1; }
                    for k in from..stack.len { wl_nodes.push(stack[k]); t_on[stack[k]] = false; }
                    wl_off.push(wl_nodes.len);
                    stack.resize(from);
                }
                cs_node.pop();
                cs_edge.pop();
                if cs_node.len > 0 {
                    let u = cs_node[cs_node.len - 1];
                    if t_low[v] < t_low[u] { t_low[u] = t_low[v]; }
                }
            }
        }
    }
}

// The nodes of a shortest path from a to b over the usable edges inside the component FINAL, without a, with b;
// appended to out.
fn leg(a: i64, b: i64, out: i64[>..]&) {
    if a == b { return; }
    let n = s_fp.len;
    var par: i64[>..] = [];
    par.resize(n, -2);
    var q: i64[>..] = [];
    q.push(a);
    par[a] = -1;
    var h: i64 = 0;
    while h < q.len && par[b] == -2 {
        let v = q[h];
        h += 1;
        for e in g_off[v]..g_off[v + 1] {
            let w = g_dst[e] as i64;
            if par[w] != -2 || comp_id[w] != FINAL || !usable(e) { continue; }
            par[w] = v;
            q.push(w);
        }
    }
    assert(par[b] != -2);
    var rev: i64[>..] = [];
    var x = b;
    while x != a { rev.push(x); x = par[x]; }
    var i = rev.len - 1;
    while i >= 0 { out.push(rev[i]); i -= 1; }
}

// Prints the lasso of property c for the fair component mem: a path from an initial state to the component
// (kind 1: through any states to a P ∧ ¬Q state, then inside ¬Q), then a cycle in it that reaches a ¬Q state (kind 0)
// and, for every fairness action, a step that takes it or a state that does not enable it; as TLC prints it (the
// cycle's end is "Back to state k", or "Stuttering").
fn live_print(mem: i64[:], c: i64) {
    let n = s_fp.len;
    let kind = live_kind[c];
    for s in mem { comp_id[s] = FINAL; }
    // the prefix: breadth first over (state, phase 1 = inside the sub states), node = state * 2 + phase
    var par: i64[>..] = [];
    par.resize(n * 2, -2);
    var q: i64[>..] = [];
    for s in 0..n_init {
        if kind == 1 { par[s * 2] = -1; q.push(s * 2); }
        else if keep(s, c) { par[s * 2 + 1] = -1; q.push(s * 2 + 1); }
    }
    var h: i64 = 0;
    var target: i64 = -1;
    while h < q.len && target < 0 {
        let x = q[h];
        h += 1;
        let v = x / 2;
        let ph = x % 2;
        if ph == 0 && marked(v, c) && par[x + 1] == -2 { par[x + 1] = x; q.push(x + 1); }
        if ph == 1 && comp_id[v] == FINAL { target = x; break; }
        for e in g_off[v]..g_off[v + 1] {
            let w = g_dst[e] as i64;
            let y = w * 2 + ph;
            if par[y] != -2 { continue; }
            if ph == 1 && !keep(w, c) { continue; }
            par[y] = x;
            q.push(y);
        }
    }
    assert(target >= 0);
    let entry = target / 2;
    var rev: i64[>..] = [];
    var x = target;
    while x >= 0 { rev.push(x / 2); x = par[x]; }
    var trace: i64[>..] = [];
    var i = rev.len - 1;
    while i >= 0 {
        if trace.len == 0 || trace[trace.len - 1] != rev[i] { trace.push(rev[i]); }   // the switch to phase 1 repeats a state
        i -= 1;
    }
    // the cycle: a witness for ¬Q (kind 0) and for each fairness action, then back to the entry
    var cyc: i64[>..] = [];
    var cur = entry;
    if kind == 0 {
        for s in mem { if marked(s, c) { leg(cur, s, cyc); cur = s; break; } }
    }
    for k in 0..live_fair {
        let bit = (1 as u32) << (k as! u32);
        if (live_forbid & bit) != 0 { continue; }
        var done = false;
        for s in mem {
            for e in g_off[s]..g_off[s + 1] {
                if !done && comp_id[g_dst[e] as i64] == FINAL && usable(e) && (e_bits[e] & bit) != 0 {
                    leg(cur, s, cyc);
                    cyc.push(g_dst[e]);
                    cur = g_dst[e];
                    done = true;
                }
            }
        }
        if done { continue; }
        for s in mem { if (g_enab[s] & bit) == 0 { leg(cur, s, cyc); cur = s; break; } }
    }
    leg(cur, entry, cyc);
    let back = trace.len;   // the cycle's states after the entry, the last one is the entry again
    var j: i64 = 0;
    while j + 1 < cyc.len { trace.push(cyc[j]); j += 1; }
    print("Error: Temporal properties were violated.");
    print("");
    print("Error: The following behavior constitutes a counter-example:");
    print("");
    for t in 0..trace.len {
        print("State ", t + 1, ":");
        print_state(trace[t]);
    }
    if cyc.len == 0 { print("State ", trace.len + 1, ": Stuttering"); }
    else { print("Back to state ", back, ":"); }
    print(generated, " states generated, ", nstates, " distinct states found.");
    exit(12);
}

// Checks every property; prints a lasso and exits 12 for the first that fails.
fn live_check() {
    assert(live_fair <= 32 && live_checks <= 32);
    for i in 0..live_fair {
        let bit = (1 as u32) << (i as! u32);
        assert(((live_wf | live_sf | live_forbid) & bit) != 0);
    }
    live_build();
    let n = s_fp.len;
    comp_id.resize(n, -1);
    reg.resize(n, 0);
    t_idx.resize(n, 0);
    t_low.resize(n, 0);
    t_stamp.resize(n, 0);
    t_on.resize(n, false);
    for c in 0..live_checks {
        let kind = live_kind[c];
        for s in 0..n { reg[s] = 0; comp_id[s] = -1; }
        var seeds: i64[>..] = [];
        if kind == 1 { for s in 0..n { if marked(s, c) { seeds.push(s); } } }
        else { for s in 0..n_init { seeds.push(s); } }
        wl_nodes.clear();
        wl_off.clear();
        wl_off.push(0);
        tarjan_run(c, 0, seeds);
        var next_region: i64 = 1;
        var next_comp: i64 = 1;
        // the fair component whose smallest state is the earliest found: a short lasso
        var best: i64[>..] = [];
        var best_min: i64 = n;
        while wl_off.len > 1 {
            // the last component found
            let hi = wl_off[wl_off.len - 1];
            let lo = wl_off[wl_off.len - 2];
            var mem: i64[>..] = [];
            for k in lo..hi { mem.push(wl_nodes[k]); }
            wl_nodes.resize(lo);
            wl_off.pop();
            let cid = next_comp;
            next_comp += 1;
            for s in mem { comp_id[s] = cid; }
            var ok = true;
            if kind == 0 {
                ok = false;
                for s in mem { if marked(s, c) { ok = true; } }
            }
            var refined = false;
            if ok && live_fair > 0 {
                // Single pass over the SCC accumulates taken/enabled bitmasks for all fairness actions.
                var taken_m: u32 = 0;
                var any_en: u32 = 0;
                var all_en: u32 = ~live_forbid;
                for s in mem {
                    any_en |= g_enab[s];
                    all_en &= g_enab[s];
                    for e in g_off[s]..g_off[s + 1] {
                        if comp_id[g_dst[e] as i64] == cid && usable(e) { taken_m |= e_bits[e]; }
                    }
                }
                for i in 0..live_fair {
                    if !ok || refined { break; }
                    let bit = (1 as u32) << (i as! u32);
                    if (live_forbid & bit) != 0 || (taken_m & bit) != 0 { continue; }
                    if (live_wf & bit) != 0 {
                        if (all_en & bit) != 0 { ok = false; }
                    } else if (any_en & bit) != 0 {
                        // SF: the states that enable the action are not on the cycle; look at what is left of the component
                        let r = next_region;
                        next_region += 1;
                        var rest: i64[>..] = [];
                        for s in mem {
                            if (g_enab[s] & bit) == 0 { reg[s] = r; rest.push(s); } else { reg[s] = -1; }
                        }
                        tarjan_run(c, r, rest);
                        refined = true;
                    }
                }
            }
            if ok && !refined {
                var lowest = n;
                for s in mem { if s < lowest { lowest = s; } }
                if lowest < best_min { best_min = lowest; best.clear(); best.append(mem); }
            }
            for s in mem { comp_id[s] = -1; }
        }
        if best.len > 0 { live_print(best, c); }
    }
}
