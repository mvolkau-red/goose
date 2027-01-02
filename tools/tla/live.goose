// Liveness, CTL, General LTL Büchi Tableau, and DTMC Probabilistic checking for the TLA+ engine.
//
// Runs post-BFS over the CSR state graph (`g_off`, `g_dst`, `rg_off`, `rg_dst`):
//   1. Fast 3-pattern TLA+ liveness (`kind 0: []P => <>[]Q`, `kind 1: P ~> Q`, `kind 2: <>Q`)
//      with unbounded property count (multi-word `s_bits`), Tarjan SCC, and Latvala-Heljanko WF/SF.
//   2. CTL branching-time checking (`EF`/`possible`, `AF`/`inevitable`, `AGEF`/`resettable`,
//      `AG`, `EG`, `EU`, `AU`) in O(V + E) over reverse CSR `rg_off`/`rg_dst`.
//   3. General LTL Büchi tableau (GPVW on-the-fly NNF tableau -> GBA product graph S x B ->
//      Tarjan SCC + WF/SF fairness refinement + lasso counterexample).
//   4. DTMC probabilistic reachability (`P(<> <= K Target)` backward DP & unbounded Gauss-Seidel).

import std;
import vals;

// ---------------------------------------------------------------- shared graph & property state
var live_checks: i64 = 0;        // fast-path temporal property instances (unbounded via live_words)
var live_words: i64 = 1;         // u64 words per state in s_bits: max(1, (2*live_checks + 63)/64)
var live_fair: i64 = 0;          // fairness action instances, at most 64
var live_kind: i64[>..] = [];    // kind of each fast-path property (0, 1, 2)
var live_wf: u64 = 0;            // weakly fair action bits
var live_sf: u64 = 0;            // strongly fair action bits
var live_forbid: u64 = 0;        // []<>~A / <>[][~A]_v forbidden-edge bits
var live_act_ev: u64 = 0;        // M7 (`<><<A>>_v`) & M8 (`InitCond => [][A]_v`) edge bits
var live_prop_bit: u64[>..] = []; // per-property action bit (non-zero for kind == 3 `<><<A>>_v`)
var live_check_mc: bool = false; // M11: machine-closed fairness linter
struct LiveCondProp { init_ap: i64, bad_bit: u64, label_off: i64, label_len: i64 }
var live_cond_props: LiveCondProp[>..] = [];
var last_sbits: u64 = 0;         // fast-path bits (word 0) of state just checked
var last_sbits_ext: u64[>..] = []; // words 0..live_words-1 when live_checks > 32
var n_init: i64 = 0;

// Atomic propositions for CTL / General LTL / DTMC (arbitrary count via ap_words)
var live_naps: i64 = 0;
var live_ap_words: i64 = 0;
var last_apbits: u64[>..] = [];
var s_ap_bits: u64[>..] = [];    // state s, word w -> s_ap_bits[s * live_ap_words + w]

var e_src: u32[>..] = [];
var e_dst: u64[>..] = [];
var e_bits: u64[>..] = [];
var e_weight: f64[>..] = [];     // populated when live_need_actions() (live_probs or live_record_actions)
var e_act: i32[>..] = [];        // G3: optional nondeterministic action IDs aligned 1:1 with g_dst
var live_record_actions = false; // opt-in for MDP/gfork_prism CSR export (0 cost when false)

fn live_need_actions() -> bool {
    return live_record_actions || live_probs.len > 0;
}
var s_fp: u64[>..] = [];
var s_bits: u64[>..] = [];       // state s, word w -> s_bits[s * live_words + w]
var live_dst_is_idx = false;     // true under --exact: e_dst holds exact state indices (0 collision risk)

// Forward and reverse CSR by state id
var g_off: i64[>..] = [];
var g_dst: u32[>..] = [];
var g_enab: u64[>..] = [];       // fairness bits of edges leaving a state, or-ed
var g_enab_true: u64[>..] = [];  // M11/possibly_fair: true ENABLED(<<A>>_v) over ALL states (unconstrained-var safe)
var live_defer_check: bool = false; // allows tlc.goose to populate g_enab_true before live_check() runs
var rg_off: i64[>..] = [];
var rg_dst: u32[>..] = [];

// CTL queries (kinds match front.goose: 0=EF, 1=AF, 2=AGEF, 3=AG, 4=EG, 5=EU, 6=AU, 7=EF_fair/possibly_fair)
struct LiveCtl { kind: i64, p_ap: i64, q_ap: i64, label_off: i64, label_len: i64 }
var live_ctls: LiveCtl[>..] = [];
var live_labels: u8[>..] = [];

// General LTL Büchi queries (NNF AST stored in ltl_nodes)
let LTL_TRUE = 0;
let LTL_FALSE = 1;
let LTL_AP = 2;
let LTL_NAP = 3;
let LTL_AND = 4;
let LTL_OR = 5;
let LTL_X = 6;
let LTL_U = 7;
let LTL_R = 8;
let LTL_EAP = 9;
let LTL_NEAP = 10;
struct LtlNode { k: i64, a: i64, b: i64 }
var ltl_nodes: LtlNode[>..] = [];
struct LiveLtl { root: i64, has_next: bool, label_off: i64, label_len: i64 }
var live_ltls: LiveLtl[>..] = [];
var live_spec_ltls: i64[>..] = []; // arbitrary temporal spec conjuncts accepted under --check-machine-closed
struct LiveWhilePlus { f_root: i64, g_root: i64, has_next: bool, label_off: i64, label_len: i64 }
var live_while_plus: LiveWhilePlus[>..] = [];

// DTMC probabilistic queries (op: 0=<, 1=<=, 2=>, 3=>=; bound_steps < 0 for unbounded/steady)
struct LiveProb { bound_steps: i64, targ_ap: i64, op: i64, threshold: f64, label_off: i64, label_len: i64 }
var live_probs: LiveProb[>..] = [];

var live_force_graph = false;

fn live_need_graph() -> bool {
    return live_force_graph || live_record_actions || live_checks > 0 || live_ctls.len > 0 || live_ltls.len > 0
        || live_while_plus.len > 0 || live_probs.len > 0 || live_cond_props.len > 0
        || (live_check_mc && (live_fair > 0 || live_spec_ltls.len > 0));
}

fn live_add_label(s: const u8[:]) -> i64, i64 {
    let off = live_labels.len;
    live_labels.append(s);
    return off, s.len;
}

fn live_label(off: i64, len: i64) -> const u8[:] {
    return live_labels[off..off + len];
}

fn ltl_mk(k: i64, a: i64, b: i64) -> i64 {
    for i in 0..ltl_nodes.len {
        let nd = ltl_nodes[i];
        if nd.k == k && nd.a == a && nd.b == b { return i; }
    }
    ltl_nodes.push(LtlNode { k: k, a: a, b: b });
    return ltl_nodes.len - 1;
}

recursive fn ltl_neg(id: i64) -> i64 {
    let nd = ltl_nodes[id];
    return match nd.k {
        0 => ltl_mk(LTL_FALSE, 0, 0),
        1 => ltl_mk(LTL_TRUE, 0, 0),
        2 => ltl_mk(LTL_NAP, nd.a, 0),
        3 => ltl_mk(LTL_AP, nd.a, 0),
        4 => ltl_mk(LTL_OR, ltl_neg(nd.a), ltl_neg(nd.b)),
        5 => ltl_mk(LTL_AND, ltl_neg(nd.a), ltl_neg(nd.b)),
        6 => ltl_mk(LTL_X, ltl_neg(nd.a), 0),
        7 => ltl_mk(LTL_R, ltl_neg(nd.a), ltl_neg(nd.b)),
        9 => ltl_mk(LTL_NEAP, nd.a, 0),
        10 => ltl_mk(LTL_EAP, nd.a, 0),
        _ => ltl_mk(LTL_U, ltl_neg(nd.a), ltl_neg(nd.b)),
    };
}

fn ap_holds(s: i64, ap: i64) -> bool {
    let w = ap / 64;
    let b = (ap % 64) as! u64;
    return ((s_ap_bits[s * live_ap_words + w] >> b) & 1) == 1;
}

fn live_build() {
    let n = s_fp.len;
    let m = e_src.len;
    if g_off.len == n + 1 && g_dst.len == m && n > 0 { return; }
    g_off.clear();
    g_dst.clear();
    g_enab.clear();
    if live_dst_is_idx {
        var ptr: i64 = 0;
        for s in 0..n {
            g_off.push(ptr);
            var en: u64 = 0;
            while ptr < m && e_src[ptr] == s {
                g_dst.push(e_dst[ptr] as! u32);
                en |= e_bits[ptr] & ~live_forbid;
                ptr += 1;
            }
            g_enab.push(en);
        }
        g_off.push(ptr);
        assert(ptr == m);
        return;
    }
    var size: i64 = 1024;
    while size < n * 2 { size *= 2; }
    var tk: u64[>..] = [];
    var tv: u32[>..] = [];
    tk.resize(size, 0);
    tv.resize(size, 0);
    let mask = (size - 1) as! u64;
    for i in 0..n {
        if i + 16 < n { prefetch_write(tk[(s_fp[i + 16] & mask) as! i64], 3); }
        var j = (s_fp[i] & mask) as! i64;
        while tk[j] != 0 { j = (j + 1) & (mask as! i64); }
        tk[j] = s_fp[i];
        tv[j] = i as! u32;
    }
    var ptr: i64 = 0;
    for s in 0..n {
        g_off.push(ptr);
        var en: u64 = 0;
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
    assert(ptr == m);
}

fn live_build_reverse() {
    let n = s_fp.len;
    let m = g_dst.len;
    rg_off.clear();
    rg_off.resize(n + 1, 0);
    for e in 0..m { rg_off[(g_dst[e] as i64) + 1] += 1; }
    for s in 0..n { rg_off[s + 1] += rg_off[s]; }
    rg_dst.clear();
    rg_dst.resize(m, 0);
    var fill: i64[>..] = [];
    for s in 0..n { fill.push(rg_off[s]); }
    for s in 0..n {
        for e in g_off[s]..g_off[s + 1] {
            let w = g_dst[e] as i64;
            rg_dst[fill[w]] = s as! u32;
            fill[w] += 1;
        }
    }
}

fn keep(s: i64, c: i64) -> bool {
    let bit = 2 * c;
    return ((s_bits[s * live_words + bit / 64] >> ((bit % 64) as! u64)) & 1) == 1;
}
fn marked(s: i64, c: i64) -> bool {
    let bit = 2 * c + 1;
    return ((s_bits[s * live_words + bit / 64] >> ((bit % 64) as! u64)) & 1) == 1;
}
fn usable(e: i64) -> bool { return (e_bits[e] & live_forbid) == 0; }
fn usable_for(e: i64, forbid_m: u64) -> bool { return (e_bits[e] & forbid_m) == 0; }

// ---------------------------------------------------------------- fast 3-pattern LTL (SCC + WF/SF)
var comp_id: i64[>..] = [];
var reg: i64[>..] = [];
let FINAL: i64 = 1 << 40;
var wl_nodes: i64[>..] = [];
var wl_off: i64[>..] = [];
var t_idx: i64[>..] = [];
var t_low: i64[>..] = [];
var t_stamp: i64[>..] = [];
var t_on: bool[>..] = [];
var t_run: i64 = 0;

fn tarjan_run(c: i64, r: i64, seeds: i64[:], forbid_m: u64 = live_forbid) {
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
                if !usable_for(e, forbid_m) { continue; }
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

fn leg(a: i64, b: i64, out: i64[>..]&, forbid_m: u64 = live_forbid) {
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
            if par[w] != -2 || comp_id[w] != FINAL || !usable_for(e, forbid_m) { continue; }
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

fn live_print(mem: i64[:], c: i64, forbid_m: u64 = live_forbid) {
    let n = s_fp.len;
    let kind = live_kind[c];
    let prop_forbid = if c < live_prop_bit.len { live_prop_bit[c] } else { 0 };
    let use_true = g_enab_true.len == n;
    for s in mem { comp_id[s] = FINAL; }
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
            // `live_forbid` (`<>[]~B`) is forbidden ONLY inside the infinite cycle, NOT in the finite prefix!
            // `prop_forbid` (`<><<A>>_v` violation = `[]~<<A>>_v`) IS forbidden throughout prefix & cycle.
            if ph == 1 && !usable_for(e, prop_forbid) { continue; }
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
        if trace.len == 0 || trace[trace.len - 1] != rev[i] { trace.push(rev[i]); }
        i -= 1;
    }
    var cyc: i64[>..] = [];
    var cur = entry;
    if kind == 0 {
        for s in mem { if marked(s, c) { leg(cur, s, cyc, forbid_m); cur = s; break; } }
    }
    for k in 0..live_fair {
        let bit = (1 as u64) << (k as! u64);
        if ((live_wf | live_sf) & bit) == 0 { continue; }
        var done = false;
        for s in mem {
            for e in g_off[s]..g_off[s + 1] {
                if !done && comp_id[g_dst[e] as i64] == FINAL && usable_for(e, forbid_m) && (e_bits[e] & bit) != 0 {
                    leg(cur, s, cyc, forbid_m);
                    cyc.push(g_dst[e]);
                    cur = g_dst[e];
                    done = true;
                }
            }
        }
        if done { continue; }
        for s in mem {
            let en_s = if use_true { g_enab_true[s] } else { g_enab[s] };
            if (en_s & bit) == 0 { leg(cur, s, cyc, forbid_m); cur = s; break; }
        }
    }
    leg(cur, entry, cyc, forbid_m);
    let back = trace.len;
    var j: i64 = 0;
    while j + 1 < cyc.len { trace.push(cyc[j]); j += 1; }
    if output_format == 0 {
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
    }
    emit_verdict_and_exit(false, "tla/liveness/violated", "Temporal properties were violated.", 12);
}

// ---------------------------------------------------------------- O(V+E) CTL over CSR
fn ctl_eval_ef(p: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    out.clear();
    out.resize(n, false);
    var q: i64[>..] = [];
    for s in 0..n { if p[s] { out[s] = true; q.push(s); } }
    var h: i64 = 0;
    while h < q.len {
        let v = q[h];
        h += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if !out[u] { out[u] = true; q.push(u); }
        }
    }
}

fn ctl_eval_eu(p: bool[:], qset: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    out.clear();
    out.resize(n, false);
    var q: i64[>..] = [];
    for s in 0..n { if qset[s] { out[s] = true; q.push(s); } }
    var h: i64 = 0;
    while h < q.len {
        let v = q[h];
        h += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if p[u] && !out[u] { out[u] = true; q.push(u); }
        }
    }
}

fn ctl_eval_af(p: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    out.clear();
    out.resize(n, false);
    var rem: i64[>..] = [];
    rem.resize(n, 0);
    var q: i64[>..] = [];
    for s in 0..n {
        rem[s] = g_off[s + 1] - g_off[s];
        if p[s] { out[s] = true; q.push(s); }
    }
    var h: i64 = 0;
    while h < q.len {
        let v = q[h];
        h += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if out[u] { continue; }
            rem[u] -= 1;
            if rem[u] == 0 { out[u] = true; q.push(u); }
        }
    }
}

fn ctl_eval_au(p: bool[:], qset: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    out.clear();
    out.resize(n, false);
    var rem: i64[>..] = [];
    rem.resize(n, 0);
    var q: i64[>..] = [];
    for s in 0..n {
        rem[s] = g_off[s + 1] - g_off[s];
        if qset[s] { out[s] = true; q.push(s); }
    }
    var h: i64 = 0;
    while h < q.len {
        let v = q[h];
        h += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if out[u] || !p[u] { continue; }
            rem[u] -= 1;
            if rem[u] == 0 { out[u] = true; q.push(u); }
        }
    }
}

fn ctl_eval_eg(p: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    out.clear();
    out.resize(n, false);
    var alive: i64[>..] = [];
    alive.resize(n, 0);
    var q: i64[>..] = [];
    for s in 0..n {
        if !p[s] { continue; }
        out[s] = true;
        let deg = g_off[s + 1] - g_off[s];
        if deg == 0 {
            alive[s] = 1;   // deadlock/stuttering sink stays in p forever
        } else {
            var c: i64 = 0;
            for e in g_off[s]..g_off[s + 1] { if p[g_dst[e] as i64] { c += 1; } }
            alive[s] = c;
            if c == 0 { out[s] = false; q.push(s); }
        }
    }
    var h: i64 = 0;
    while h < q.len {
        let v = q[h];
        h += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if !out[u] { continue; }
            alive[u] -= 1;
            if alive[u] == 0 { out[u] = false; q.push(u); }
        }
    }
}

fn ctl_eval_ag(p: bool[:], out: bool[>..]&) {
    let n = s_fp.len;
    var np: bool[>..] = [];
    np.resize(n, false);
    for s in 0..n { np[s] = !p[s]; }
    var efnp: bool[>..] = [];
    ctl_eval_ef(np, efnp);
    out.clear();
    out.resize(n, false);
    for s in 0..n { out[s] = !efnp[s]; }
}

fn ctl_shortest_to(start: i64, target_set: bool[:], path: i64[>..]&) {
    path.clear();
    let n = s_fp.len;
    var par: i64[>..] = [];
    par.resize(n, -2);
    var q: i64[>..] = [];
    q.push(start);
    par[start] = -1;
    var h: i64 = 0;
    var hit: i64 = -1;
    while h < q.len && hit < 0 {
        let v = q[h];
        h += 1;
        if target_set[v] { hit = v; break; }
        for e in g_off[v]..g_off[v + 1] {
            let w = g_dst[e] as i64;
            if par[w] == -2 { par[w] = v; q.push(w); }
        }
    }
    if hit < 0 { path.push(start); return; }
    var rev: i64[>..] = [];
    var x = hit;
    while x >= 0 { rev.push(x); x = par[x]; }
    var i = rev.len - 1;
    while i >= 0 { path.push(rev[i]); i -= 1; }
}

fn live_check_ctl() {
    if live_ctls.len == 0 { return; }
    let n = s_fp.len;
    var p: bool[>..] = [];
    var qset: bool[>..] = [];
    var res: bool[>..] = [];
    var mid: bool[>..] = [];
    var has_fair_ctl = false;
    for q in live_ctls { if q.kind == 7 { has_fair_ctl = true; break; } }
    var can_fair: bool[>..] = [];
    if has_fair_ctl { live_compute_can_fair(can_fair); }
    for q in live_ctls {
        p.clear(); p.resize(n, false);
        for s in 0..n { p[s] = ap_holds(s, q.p_ap); }
        if q.q_ap >= 0 {
            qset.clear(); qset.resize(n, false);
            for s in 0..n { qset[s] = ap_holds(s, q.q_ap); }
        }
        if q.kind == 0 { ctl_eval_ef(p, res); }
        else if q.kind == 1 { ctl_eval_af(p, res); }
        else if q.kind == 2 { ctl_eval_ef(p, mid); ctl_eval_ag(mid, res); }
        else if q.kind == 3 { ctl_eval_ag(p, res); }
        else if q.kind == 4 { ctl_eval_eg(p, res); }
        else if q.kind == 5 { ctl_eval_eu(p, qset, res); }
        else if q.kind == 6 { ctl_eval_au(p, qset, res); }
        else {
            // `possibly_fair` (`E_fair F P`): reachable state where `P` holds AND can extend to a fair infinite run!
            mid.clear(); mid.resize(n, false);
            for s in 0..n { mid[s] = p[s] && can_fair[s]; }
            ctl_eval_ef(mid, res);
        }
        for s0 in 0..n_init {
            if !res[s0] {
                let lbl = live_label(q.label_off, q.label_len);
                if output_format == 0 {
                    print("Error: CTL property ", lbl, " was violated.");
                    var wit: i64[>..] = [];
                    if q.kind == 3 {
                        var bad: bool[>..] = []; bad.resize(n, false);
                        for s in 0..n { bad[s] = !p[s]; }
                        ctl_shortest_to(s0, bad, wit);
                    } else if q.kind == 2 {
                        var bad: bool[>..] = []; bad.resize(n, false);
                        for s in 0..n { bad[s] = !mid[s]; }
                        ctl_shortest_to(s0, bad, wit);
                    } else {
                        wit.push(s0);
                    }
                    print("Counterexample witness (", wit.len, " state(s)):");
                    for t in 0..wit.len { print("State ", t + 1, ":"); print_state(wit[t]); }
                    print(generated, " states generated, ", nstates, " distinct states found.");
                }
                emit_verdict_and_exit(false, "tla/ctl/violated", str("CTL property ", lbl, " was violated."), 12);
            }
        }
    }
}

// ---------------------------------------------------------------- General LTL GPVW Büchi Tableau
root struct Buchi {
    nb: i64 = 0,
    ap_w: i64 = 1,
    pos_ap: u64[>..] = [],
    neg_ap: u64[>..] = [],
    pos_eb: u64[>..] = [],
    neg_eb: u64[>..] = [],
    init_st: bool[>..] = [],
    tr_off: i64[>..] = [],
    tr_dst: i64[>..] = [],
    n_acc: i64 = 0,
    acc_bits: u64[>..] = [],   // bit a set iff GBA state q satisfies acceptance set a
}

recursive fn ltl_collect_sub(id: i64, subs: i64[>..]&) {
    for x in subs { if x == id { return; } }
    subs.push(id);
    let nd = ltl_nodes[id];
    if nd.k == LTL_X { ltl_collect_sub(nd.a, subs); }
    else if nd.k == LTL_AND || nd.k == LTL_OR || nd.k == LTL_U || nd.k == LTL_R {
        ltl_collect_sub(nd.a, subs);
        ltl_collect_sub(nd.b, subs);
    }
}

fn ltl_sub_idx(subs: i64[:], id: i64) -> i64 {
    for i in 0..subs.len { if subs[i] == id { return i; } }
    return -1;
}

// Builds a Generalized Büchi Automaton for the negated NNF formula `neg_root` (up to 64 subformulas).
fn buchi_build(neg_root: i64, out: Buchi&) {
    var subs: i64[>..] = [];
    ltl_collect_sub(neg_root, subs);
    assert(subs.len <= 64);
    var u_idx: i64[>..] = [];
    var u_rhs: i64[>..] = [];
    for i in 0..subs.len {
        if ltl_nodes[subs[i]].k == LTL_U {
            u_idx.push(i);
            u_rhs.push(ltl_sub_idx(subs, ltl_nodes[subs[i]].b));
        }
    }
    var g_old: u64[>..] = [];
    var g_nxt: u64[>..] = [];
    var g_inc_off: i64[>..] = [];
    var g_inc_src: i64[>..] = [];   // -1 = init, >= 0 = predecessor GBA state

    // Explicit expansion stack: (inc_id, new_m, old_m, nxt_m)
    var st_inc: i64[>..] = [];
    var st_new: u64[>..] = [];
    var st_old: u64[>..] = [];
    var st_nxt: u64[>..] = [];
    let root_bit: u64 = (1 as u64) << (ltl_sub_idx(subs, neg_root) as! u64);
    st_inc.push(-1); st_new.push(root_bit); st_old.push(0); st_nxt.push(0);

    while st_inc.len > 0 {
        let inc = st_inc.pop();
        let nm = st_new.pop();
        let om = st_old.pop();
        let xm = st_nxt.pop();
        if nm == 0 {
            var found: i64 = -1;
            for i in 0..g_old.len {
                if g_old[i] == om && g_nxt[i] == xm { found = i; break; }
            }
            if found >= 0 {
                g_inc_off.push(found);
                g_inc_src.push(inc);
            } else {
                let qid = g_old.len;
                g_old.push(om);
                g_nxt.push(xm);
                g_inc_off.push(qid);
                g_inc_src.push(inc);
                st_inc.push(qid); st_new.push(xm); st_old.push(0); st_nxt.push(0);
            }
            continue;
        }
        // Pick lowest set bit in nm
        var si: i64 = 0;
        while ((nm >> (si as! u64)) & 1) == 0 { si += 1; }
        let bit: u64 = (1 as u64) << (si as! u64);
        let rest = nm & ~bit;
        let nd = ltl_nodes[subs[si]];
        if nd.k == LTL_FALSE { continue; }
        if nd.k == LTL_TRUE {
            st_inc.push(inc); st_new.push(rest); st_old.push(om | bit); st_nxt.push(xm);
            continue;
        }
        if nd.k == LTL_AP || nd.k == LTL_NAP || nd.k == LTL_EAP || nd.k == LTL_NEAP {
            var clash = false;
            for j in 0..subs.len {
                if ((om >> (j as! u64)) & 1) == 0 { continue; }
                let oj = ltl_nodes[subs[j]];
                if nd.k == LTL_AP && oj.k == LTL_NAP && oj.a == nd.a { clash = true; break; }
                if nd.k == LTL_NAP && oj.k == LTL_AP && oj.a == nd.a { clash = true; break; }
                if nd.k == LTL_EAP && oj.k == LTL_NEAP && oj.a == nd.a { clash = true; break; }
                if nd.k == LTL_NEAP && oj.k == LTL_EAP && oj.a == nd.a { clash = true; break; }
            }
            if !clash { st_inc.push(inc); st_new.push(rest); st_old.push(om | bit); st_nxt.push(xm); }
            continue;
        }
        let om2 = om | bit;
        if nd.k == LTL_AND {
            let ba: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.a) as! u64);
            let bb: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.b) as! u64);
            st_inc.push(inc); st_new.push(rest | ((ba | bb) & ~om2)); st_old.push(om2); st_nxt.push(xm);
            continue;
        }
        if nd.k == LTL_OR {
            let ba: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.a) as! u64);
            let bb: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.b) as! u64);
            st_inc.push(inc); st_new.push(rest | (ba & ~om2)); st_old.push(om2); st_nxt.push(xm);
            st_inc.push(inc); st_new.push(rest | (bb & ~om2)); st_old.push(om2); st_nxt.push(xm);
            continue;
        }
        if nd.k == LTL_X {
            let ba: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.a) as! u64);
            st_inc.push(inc); st_new.push(rest); st_old.push(om2); st_nxt.push(xm | ba);
            continue;
        }
        if nd.k == LTL_U {
            let ba: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.a) as! u64);
            let bb: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.b) as! u64);
            // Branch 1: b holds now
            st_inc.push(inc); st_new.push(rest | (bb & ~om2)); st_old.push(om2); st_nxt.push(xm);
            // Branch 2: a holds now and (a U b) holds next
            st_inc.push(inc); st_new.push(rest | (ba & ~om2)); st_old.push(om2); st_nxt.push(xm | bit);
            continue;
        }
        if nd.k == LTL_R {
            let ba: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.a) as! u64);
            let bb: u64 = (1 as u64) << (ltl_sub_idx(subs, nd.b) as! u64);
            // Branch 1: a and b hold now
            st_inc.push(inc); st_new.push(rest | ((ba | bb) & ~om2)); st_old.push(om2); st_nxt.push(xm);
            // Branch 2: b holds now and (a R b) holds next
            st_inc.push(inc); st_new.push(rest | (bb & ~om2)); st_old.push(om2); st_nxt.push(xm | bit);
            continue;
        }
    }

    let nb = g_old.len;
    let ap_w = max(1, live_ap_words);
    var pos_ap: u64[>..] = []; pos_ap.resize(nb * ap_w, 0);
    var neg_ap: u64[>..] = []; neg_ap.resize(nb * ap_w, 0);
    var pos_eb: u64[>..] = []; pos_eb.resize(nb, 0);
    var neg_eb: u64[>..] = []; neg_eb.resize(nb, 0);
    var init_st: bool[>..] = []; init_st.resize(nb, false);
    var acc_bits: u64[>..] = []; acc_bits.resize(nb, 0);
    for q in 0..nb {
        let om = g_old[q];
        for i in 0..subs.len {
            if ((om >> (i as! u64)) & 1) == 0 { continue; }
            let nd = ltl_nodes[subs[i]];
            if nd.k == LTL_AP {
                let w = nd.a / 64;
                if w < ap_w { pos_ap[q * ap_w + w] |= (1 as u64) << ((nd.a % 64) as! u64); }
            }
            if nd.k == LTL_NAP {
                let w = nd.a / 64;
                if w < ap_w { neg_ap[q * ap_w + w] |= (1 as u64) << ((nd.a % 64) as! u64); }
            }
            if nd.k == LTL_EAP && nd.a >= 0 && nd.a < 64 {
                pos_eb[q] |= (1 as u64) << (nd.a as! u64);
            }
            if nd.k == LTL_NEAP && nd.a >= 0 && nd.a < 64 {
                neg_eb[q] |= (1 as u64) << (nd.a as! u64);
            }
        }
        var ab: u64 = 0;
        for a in 0..u_idx.len {
            let has_u = ((om >> (u_idx[a] as! u64)) & 1) != 0;
            let has_b = ((om >> (u_rhs[a] as! u64)) & 1) != 0;
            if !has_u || has_b { ab |= (1 as u64) << (a as! u64); }
        }
        acc_bits[q] = ab;
    }
    var tr_off: i64[>..] = []; tr_off.resize(nb + 1, 0);
    for k in 0..g_inc_src.len {
        let src_q = g_inc_src[k];
        if src_q < 0 { init_st[g_inc_off[k]] = true; }
        else { tr_off[src_q + 1] += 1; }
    }
    for q in 0..nb { tr_off[q + 1] += tr_off[q]; }
    var tr_dst: i64[>..] = []; tr_dst.resize(tr_off[nb], 0);
    var fill: i64[>..] = [];
    for q in 0..nb { fill.push(tr_off[q]); }
    for k in 0..g_inc_src.len {
        let src_q = g_inc_src[k];
        if src_q >= 0 {
            let dst_q = g_inc_off[k];
            // Dedup parallel edges from src_q to dst_q
            var dup = false;
            for p in tr_off[src_q]..fill[src_q] { if tr_dst[p] == dst_q { dup = true; break; } }
            if !dup { tr_dst[fill[src_q]] = dst_q; fill[src_q] += 1; }
        }
    }
    // Compact tr_dst after dedup
    var ctr_off: i64[>..] = [];
    var ctr_dst: i64[>..] = [];
    for q in 0..nb {
        ctr_off.push(ctr_dst.len);
        for p in tr_off[q]..fill[q] { ctr_dst.push(tr_dst[p]); }
    }
    ctr_off.push(ctr_dst.len);
    out.nb = nb;
    out.ap_w = ap_w;
    out.pos_ap.clear(); out.pos_ap.append(pos_ap);
    out.neg_ap.clear(); out.neg_ap.append(neg_ap);
    out.pos_eb.clear(); out.pos_eb.append(pos_eb);
    out.neg_eb.clear(); out.neg_eb.append(neg_eb);
    out.init_st.clear(); out.init_st.append(init_st);
    out.tr_off.clear(); out.tr_off.append(ctr_off);
    out.tr_dst.clear(); out.tr_dst.append(ctr_dst);
    out.n_acc = u_idx.len;
    out.acc_bits.clear(); out.acc_bits.append(acc_bits);
}

fn live_check_ltl_one(ltl: LiveLtl, rule_id: const u8[:] = "tla/ltl/violated") {
    let n = s_fp.len;
    let neg = ltl_neg(ltl.root);
    var b = Buchi { .. };
    buchi_build(neg, b);
    if b.nb == 0 { return; }
    // Build reachable product graph P = S x Q. Node id = compact index 0..np-1.
    let total_pairs = n * b.nb;
    var pair_id: i64[>..] = [];
    pair_id.resize(total_pairs, -1);
    var p_state: i64[>..] = [];
    var p_buchi: i64[>..] = [];
    var p_par: i64[>..] = [];
    var qbfs: i64[>..] = [];

    for s0 in 0..n_init {
        for q0 in 0..b.nb {
            if !b.init_st[q0] || !buchi_state_ok(b, s0, q0) { continue; }
            let k = s0 * b.nb + q0;
            if pair_id[k] < 0 {
                let pid = p_state.len;
                pair_id[k] = pid;
                p_state.push(s0);
                p_buchi.push(q0);
                p_par.push(-1);
                qbfs.push(pid);
            }
        }
    }
    if p_state.len == 0 { return; }

    var pe_off: i64[>..] = [];
    var pe_dst: i64[>..] = [];
    var pe_ebits: u64[>..] = [];
    var h: i64 = 0;
    while h < qbfs.len {
        let u = qbfs[h];
        h += 1;
        let s = p_state[u];
        let bq = p_buchi[u];
        pe_off.push(pe_dst.len);
        let deg = g_off[s + 1] - g_off[s];
        // Model transitions (DO NOT drop `live_forbid` in prefix BFS — `<>[]~B` forbids `B` only in the SCC!)
        for e in g_off[s]..g_off[s + 1] {
            let eb = e_bits[e];
            if !buchi_edge_ok(b, eb, bq) { continue; }
            let w = g_dst[e] as i64;
            for bi in b.tr_off[bq]..b.tr_off[bq + 1] {
                let bq2 = b.tr_dst[bi];
                if !buchi_state_ok(b, w, bq2) { continue; }
                let k = w * b.nb + bq2;
                var v = pair_id[k];
                if v < 0 {
                    v = p_state.len;
                    pair_id[k] = v;
                    p_state.push(w);
                    p_buchi.push(bq2);
                    p_par.push(u);
                    qbfs.push(v);
                }
                pe_dst.push(v);
                pe_ebits.push(eb);
            }
        }
        // Stuttering self-loop on s -> s (always allowed in TLA+ stutter-free formulas or deadlock sinks; eb = 0)
        if (!ltl.has_next || deg == 0) && buchi_edge_ok(b, 0, bq) {
            for bi in b.tr_off[bq]..b.tr_off[bq + 1] {
                let bq2 = b.tr_dst[bi];
                if !buchi_state_ok(b, s, bq2) { continue; }
                let k = s * b.nb + bq2;
                var v = pair_id[k];
                if v < 0 {
                    v = p_state.len;
                    pair_id[k] = v;
                    p_state.push(s);
                    p_buchi.push(bq2);
                    p_par.push(u);
                    qbfs.push(v);
                }
                pe_dst.push(v);
                pe_ebits.push(0);
            }
        }
    }
    pe_off.push(pe_dst.len);

    // Iterative Tarjan SCC + WF/SF refinement over product graph
    let np = p_state.len;
    var p_reg: i64[>..] = []; p_reg.resize(np, 0);
    var p_cid: i64[>..] = []; p_cid.resize(np, -1);
    var pi_idx: i64[>..] = []; pi_idx.resize(np, 0);
    var pi_low: i64[>..] = []; pi_low.resize(np, 0);
    var pi_st: i64[>..] = []; pi_st.resize(np, 0);
    var pi_on: bool[>..] = []; pi_on.resize(np, false);
    var run_id: i64 = 0;
    var pwl_n: i64[>..] = [];
    var pwl_o: i64[>..] = [];
    pwl_o.push(0);

    fn p_tarjan(r: i64, seeds: i64[:]) {
        run_id += 1;
        var ctr: i64 = 0;
        var st: i64[>..] = [];
        var cn: i64[>..] = [];
        var ce: i64[>..] = [];
        for sd in seeds {
            if p_reg[sd] != r || pi_st[sd] == run_id { continue; }
            pi_st[sd] = run_id; pi_idx[sd] = ctr; pi_low[sd] = ctr; ctr += 1;
            st.push(sd); pi_on[sd] = true;
            cn.push(sd); ce.push(pe_off[sd]);
            while cn.len > 0 {
                let top = cn.len - 1;
                let v = cn[top];
                let e = ce[top];
                if e < pe_off[v + 1] {
                    ce[top] = e + 1;
                    if (pe_ebits[e] & live_forbid) != 0 { continue; }
                    let w = pe_dst[e];
                    if p_reg[w] != r { continue; }
                    if pi_st[w] != run_id {
                        pi_st[w] = run_id; pi_idx[w] = ctr; pi_low[w] = ctr; ctr += 1;
                        st.push(w); pi_on[w] = true;
                        cn.push(w); ce.push(pe_off[w]);
                    } else if pi_on[w] && pi_idx[w] < pi_low[v] { pi_low[v] = pi_idx[w]; }
                } else {
                    if pi_low[v] == pi_idx[v] {
                        var fr = st.len - 1;
                        while st[fr] != v { fr -= 1; }
                        for k in fr..st.len { pwl_n.push(st[k]); pi_on[st[k]] = false; }
                        pwl_o.push(pwl_n.len);
                        st.resize(fr);
                    }
                    cn.pop(); ce.pop();
                    if cn.len > 0 {
                        let u = cn[cn.len - 1];
                        if pi_low[v] < pi_low[u] { pi_low[u] = pi_low[v]; }
                    }
                }
            }
        }
    }

    var all_seeds: i64[>..] = [];
    for u in 0..np { all_seeds.push(u); }
    p_tarjan(0, all_seeds);
    let full_acc: u64 = if b.n_acc == 0 { 0 } else if b.n_acc == 64 { ~0 as u64 } else { ((1 as u64) << (b.n_acc as! u64)) - 1 };
    var next_reg: i64 = 1;
    var next_cid: i64 = 1;
    var bad_scc: i64[>..] = [];

    while pwl_o.len > 1 {
        let hi = pwl_o[pwl_o.len - 1];
        let lo = pwl_o[pwl_o.len - 2];
        var mem: i64[>..] = [];
        for k in lo..hi { mem.push(pwl_n[k]); }
        pwl_n.resize(lo);
        pwl_o.pop();
        let cid = next_cid;
        next_cid += 1;
        for u in mem { p_cid[u] = cid; }

        // Check non-triviality (at least one internal edge) & all Büchi acceptance sets
        var has_edge = false;
        var seen_acc: u64 = 0;
        var taken_m: u64 = 0;
        var any_en: u64 = 0;
        var all_en: u64 = live_wf | live_sf;
        let use_true_en = g_enab_true.len == n;
        for u in mem {
            seen_acc |= b.acc_bits[p_buchi[u]];
            let ms = p_state[u];
            let en_ms = if use_true_en { g_enab_true[ms] } else { g_enab[ms] };
            any_en |= en_ms;
            all_en &= en_ms;
            for e in pe_off[u]..pe_off[u + 1] {
                if (pe_ebits[e] & live_forbid) != 0 { continue; }
                if p_cid[pe_dst[e]] == cid {
                    has_edge = true;
                    taken_m |= pe_ebits[e];
                }
            }
        }
        var ok = has_edge && (seen_acc & full_acc) == full_acc;
        var refined = false;
        if ok && live_fair > 0 {
            for i in 0..live_fair {
                if !ok || refined { break; }
                let bit = (1 as u64) << (i as! u64);
                // P0 fix (52A-1): ONLY enforce WF/SF fairness bits! Never treat `live_forbid` or `live_act_ev` (M7/M8) as SF!
                if ((live_wf | live_sf) & bit) == 0 || (taken_m & bit) != 0 { continue; }
                if (live_wf & bit) != 0 {
                    if (all_en & bit) != 0 { ok = false; }
                } else if (any_en & bit) != 0 {
                    let r = next_reg;
                    next_reg += 1;
                    var rest: i64[>..] = [];
                    for u in mem {
                        let ms = p_state[u];
                        let en_ms = if use_true_en { g_enab_true[ms] } else { g_enab[ms] };
                        if (en_ms & bit) == 0 { p_reg[u] = r; rest.push(u); } else { p_reg[u] = -1; }
                    }
                    p_tarjan(r, rest);
                    refined = true;
                }
            }
        }
        if ok && !refined {
            bad_scc.clear();
            bad_scc.append(mem);
            break;
        }
        for u in mem { p_cid[u] = -1; }
    }

    if bad_scc.len > 0 {
        let lbl = live_label(ltl.label_off, ltl.label_len);
        // Extract prefix to entry + cycle inside bad_scc
        let entry = bad_scc[0];
        var rev: i64[>..] = [];
        var x = entry;
        while x >= 0 { rev.push(p_state[x]); x = p_par[x]; }
        var trace: i64[>..] = [];
        var ri = rev.len - 1;
        while ri >= 0 { trace.push(rev[ri]); ri -= 1; }
        let back = trace.len;
        // Append one loop step from entry back to entry inside bad_scc
        for u in bad_scc { p_cid[u] = FINAL; }
        var par2: i64[>..] = []; par2.resize(np, -2);
        var q2: i64[>..] = [];
        var cyc_end: i64 = -1;
        for e in pe_off[entry]..pe_off[entry + 1] {
            if (pe_ebits[e] & live_forbid) != 0 { continue; }
            let w = pe_dst[e];
            if p_cid[w] != FINAL { continue; }
            if w == entry { cyc_end = entry; break; }
            if par2[w] == -2 { par2[w] = entry; q2.push(w); }
        }
        var h2: i64 = 0;
        while cyc_end < 0 && h2 < q2.len {
            let u = q2[h2]; h2 += 1;
            for e in pe_off[u]..pe_off[u + 1] {
                if (pe_ebits[e] & live_forbid) != 0 { continue; }
                let w = pe_dst[e];
                if p_cid[w] != FINAL { continue; }
                if w == entry { cyc_end = u; break; }
                if par2[w] == -2 { par2[w] = u; q2.push(w); }
            }
        }
        if cyc_end >= 0 && cyc_end != entry {
            var crev: i64[>..] = [];
            var cx = cyc_end;
            while cx != entry { crev.push(p_state[cx]); cx = par2[cx]; }
            var ci = crev.len - 1;
            while ci >= 0 { trace.push(crev[ci]); ci -= 1; }
        }
        if output_format == 0 {
            print("Error: LTL property ", lbl, " was violated.");
            print("Error: The following behavior constitutes a counter-example:");
            for t in 0..trace.len { print("State ", t + 1, ":"); print_state(trace[t]); }
            print("Back to state ", back, ":");
            print(generated, " states generated, ", nstates, " distinct states found.");
        }
        emit_verdict_and_exit(false, rule_id, str("LTL property ", lbl, " was violated."), 12);
    }
}

fn live_check_ltl() {
    for ltl in live_ltls { live_check_ltl_one(ltl); }
}

// ---------------------------------------------------------------- Lamport §16.2.4 Full 2-Clause `F -+-> G`
// `sigma |= F -+-> G` iff:
//   Clause A: `sigma |= F => G` (checked via full GPVW Büchi automaton + WF/SF fairness)
//   Clause B: `forall n >= 0 : PrefixSat(n, F) => PrefixSat(n + 1, G)` (exact safety-closure +1-step latch
//             with exact `n = 0` satisfiability — fixes Hillel's `TRUE -+-> <>P` AND `FALSE -+-> FALSE`!)
fn buchi_state_ok(b: const Buchi&, s: i64, q: i64) -> bool {
    let sb = s * live_ap_words;
    let qb = q * b.ap_w;
    for w in 0..live_ap_words {
        let bits = s_ap_bits[sb + w];
        if (bits & b.pos_ap[qb + w]) != b.pos_ap[qb + w] || (bits & b.neg_ap[qb + w]) != 0 { return false; }
    }
    return true;
}

// Marks `alive[q] = true` iff GBA state `q` can reach a non-trivial accepting SCC in `b` (language non-empty).
fn buchi_compute_alive(b: const Buchi&, alive: bool[>..]&) {
    let nb = b.nb;
    alive.clear();
    alive.resize(nb, false);
    if nb == 0 { return; }
    let full_acc: u64 = if b.n_acc == 0 { 0 } else if b.n_acc == 64 { ~0 as u64 } else { ((1 as u64) << (b.n_acc as! u64)) - 1 };
    var idx: i64[>..] = []; idx.resize(nb, -1);
    var low: i64[>..] = []; low.resize(nb, 0);
    var on_s: bool[>..] = []; on_s.resize(nb, false);
    var cid: i64[>..] = []; cid.resize(nb, -1);
    var stk: i64[>..] = [];
    var cn: i64[>..] = [];
    var ce: i64[>..] = [];
    var ctr: i64 = 0;
    var next_cid: i64 = 1;
    for sd in 0..nb {
        if idx[sd] >= 0 { continue; }
        idx[sd] = ctr; low[sd] = ctr; ctr += 1;
        stk.push(sd); on_s[sd] = true;
        cn.push(sd); ce.push(b.tr_off[sd]);
        while cn.len > 0 {
            let top = cn.len - 1;
            let v = cn[top];
            let e = ce[top];
            if e < b.tr_off[v + 1] {
                ce[top] = e + 1;
                let w = b.tr_dst[e];
                if idx[w] < 0 {
                    idx[w] = ctr; low[w] = ctr; ctr += 1;
                    stk.push(w); on_s[w] = true;
                    cn.push(w); ce.push(b.tr_off[w]);
                } else if on_s[w] && idx[w] < low[v] { low[v] = idx[w]; }
            } else {
                if low[v] == idx[v] {
                    let my_cid = next_cid; next_cid += 1;
                    var fr = stk.len - 1;
                    while stk[fr] != v { fr -= 1; }
                    for k in fr..stk.len { cid[stk[k]] = my_cid; on_s[stk[k]] = false; }
                    var has_edge = false;
                    var seen_acc: u64 = 0;
                    for k in fr..stk.len {
                        let u = stk[k];
                        seen_acc |= b.acc_bits[u];
                        for ei in b.tr_off[u]..b.tr_off[u + 1] {
                            if cid[b.tr_dst[ei]] == my_cid { has_edge = true; }
                        }
                    }
                    if has_edge && (seen_acc & full_acc) == full_acc {
                        for k in fr..stk.len { alive[stk[k]] = true; }
                    }
                    stk.resize(fr);
                }
                cn.pop(); ce.pop();
                if cn.len > 0 {
                    let u = cn[cn.len - 1];
                    if low[v] < low[u] { low[u] = low[v]; }
                }
            }
        }
    }
    // Backward reachability in `b` from all accepting SCCs.
    var roff: i64[>..] = []; roff.resize(nb + 1, 0);
    for u in 0..nb {
        for e in b.tr_off[u]..b.tr_off[u + 1] { roff[b.tr_dst[e] + 1] += 1; }
    }
    for u in 0..nb { roff[u + 1] += roff[u]; }
    var rdst: i64[>..] = []; rdst.resize(roff[nb], 0);
    var rfill: i64[>..] = [];
    for u in 0..nb { rfill.push(roff[u]); }
    for u in 0..nb {
        for e in b.tr_off[u]..b.tr_off[u + 1] {
            let w = b.tr_dst[e];
            rdst[rfill[w]] = u;
            rfill[w] += 1;
        }
    }
    var rq: i64[>..] = [];
    for u in 0..nb { if alive[u] { rq.push(u); } }
    var rh: i64 = 0;
    while rh < rq.len {
        let v = rq[rh]; rh += 1;
        for e in roff[v]..roff[v + 1] {
            let u = rdst[e];
            if !alive[u] { alive[u] = true; rq.push(u); }
        }
    }
}

fn buchi_edge_ok(b: const Buchi&, eb: u64, q: i64) -> bool {
    return (eb & b.pos_eb[q]) == b.pos_eb[q] && (eb & b.neg_eb[q]) == 0;
}

fn buchi_step_mask(b: const Buchi&, alive: const bool[:], cur_mask: u64, s: i64, eb: u64 = 0) -> u64 {
    var out: u64 = 0;
    var m = cur_mask;
    while m != 0 {
        let q = ctz(m);
        m &= m - 1;
        if !buchi_edge_ok(b, eb, q) { continue; }
        for e in b.tr_off[q]..b.tr_off[q + 1] {
            let q2 = b.tr_dst[e];
            if alive[q2] && buchi_state_ok(b, s, q2) {
                out |= (1 as u64) << (q2 as! u64);
            }
        }
    }
    return out;
}

fn live_check_while_plus_one(wp: LiveWhilePlus) {
    // Clause A: `sigma |= F => G` via GPVW Büchi + WF/SF fairness.
    let impl_root = ltl_mk(LTL_OR, ltl_neg(wp.f_root), wp.g_root);
    live_check_ltl_one(LiveLtl { root: impl_root, has_next: wp.has_next, label_off: wp.label_off, label_len: wp.label_len }, "tla/while_plus/violated");
    if batch_capture_exit && batch_exit_code >= 0 { return; }

    // Clause B: `forall n >= 0 : PrefixSat(n, F) => PrefixSat(n + 1, G)` over all fair-extensible prefixes.
    var b_f = Buchi { .. };
    var b_g = Buchi { .. };
    buchi_build(wp.f_root, b_f);
    buchi_build(wp.g_root, b_g);
    if b_f.nb > 64 || b_g.nb > 64 {
        emit_verdict_and_exit(false, "tla/while_plus/automaton_limit", "F -+-> G automaton exceeds 64 states (fail-closed).", 2);
        return;
    }
    var alive_f: bool[>..] = [];
    var alive_g: bool[>..] = [];
    buchi_compute_alive(b_f, alive_f);
    buchi_compute_alive(b_g, alive_g);
    var f_init_alive = false;
    for q in 0..b_f.nb {
        if b_f.init_st[q] && alive_f[q] { f_init_alive = true; break; }
    }
    // Exact `n = 0` satisfiability: if `F` is unsatisfiable (`FALSE -+-> FALSE`, `FALSE -+-> G`), Clause B holds vacuously!
    if !f_init_alive { return; }

    var can_fair: bool[>..] = [];
    live_compute_can_fair(can_fair);

    // Deduped BFS over reachable `(s, mf, mg)` tuples where `mf != 0`.
    var q_s: i64[>..] = [];
    var q_mf: u64[>..] = [];
    var q_mg: u64[>..] = [];
    var q_par: i64[>..] = [];
    var ht_cap: i64 = 256;
    var ht_idx: i64[>..] = []; ht_idx.resize(ht_cap, -1);

    fn wp_hash(s: i64, mf: u64, mg: u64) -> u64 {
        var h: u64 = (s as! u64) * 0x9e3779b97f4a7c15;
        h ^= mf * 0xbf58476d1ce4e5b9;
        h ^= mg * 0x94d049bb133111eb;
        h ^= h >> 30;
        h *= 0xbf58476d1ce4e5b9;
        h ^= h >> 27;
        return h;
    }
    fn wp_push(s: i64, mf: u64, mg: u64, par: i64) {
        if (q_s.len + 1) * 10 >= ht_cap * 7 {
            ht_cap *= 2;
            ht_idx.clear();
            ht_idx.resize(ht_cap, -1);
            let mask = (ht_cap - 1) as! u64;
            for i in 0..q_s.len {
                var p = (wp_hash(q_s[i], q_mf[i], q_mg[i]) & mask) as! i64;
                while ht_idx[p] >= 0 { p = (((p + 1) as! u64) & mask) as! i64; }
                ht_idx[p] = i;
            }
        }
        let mask = (ht_cap - 1) as! u64;
        var p = (wp_hash(s, mf, mg) & mask) as! i64;
        while ht_idx[p] >= 0 {
            let k = ht_idx[p];
            if q_s[k] == s && q_mf[k] == mf && q_mg[k] == mg { return; }
            p = (((p + 1) as! u64) & mask) as! i64;
        }
        let id = q_s.len;
        ht_idx[p] = id;
        q_s.push(s); q_mf.push(mf); q_mg.push(mg); q_par.push(par);
    }
    fn wp_fail(par_idx: i64, bad_s: i64) {
        let lbl = live_label(wp.label_off, wp.label_len);
        var rev: i64[>..] = [];
        rev.push(bad_s);
        var x = par_idx;
        while x >= 0 { rev.push(q_s[x]); x = q_par[x]; }
        if output_format == 0 {
            print("Error: While-plus property ", lbl, " was violated (Clause B safety-closure +1-step latch).");
            print("Error: The following finite prefix constitutes a counter-example:");
            var t: i64 = 0;
            var ri = rev.len - 1;
            while ri >= 0 { t += 1; print("State ", t, ":"); print_state(rev[ri]); ri -= 1; }
            print(generated, " states generated, ", nstates, " distinct states found.");
        }
        emit_verdict_and_exit(false, "tla/while_plus/violated", str("While-plus property ", lbl, " was violated (Clause B +1-step latch)."), 12);
    }

    // Exact `n = 0` check on every fair-extensible initial state `s0`.
    for s0 in 0..n_init {
        if !can_fair[s0] { continue; }
        var mg0: u64 = 0;
        for q in 0..b_g.nb {
            if b_g.init_st[q] && alive_g[q] && buchi_state_ok(b_g, s0, q) { mg0 |= (1 as u64) << (q as! u64); }
        }
        if mg0 == 0 { wp_fail(-1, s0); return; }
        var mf0: u64 = 0;
        for q in 0..b_f.nb {
            if b_f.init_st[q] && alive_f[q] && buchi_state_ok(b_f, s0, q) { mf0 |= (1 as u64) << (q as! u64); }
        }
        if mf0 != 0 { wp_push(s0, mf0, mg0, -1); }
    }

    var qh: i64 = 0;
    while qh < q_s.len {
        let ci = qh;
        qh += 1;
        let s = q_s[ci];
        let mf = q_mf[ci];
        let mg = q_mg[ci];
        let deg = g_off[s + 1] - g_off[s];
        for e in g_off[s]..g_off[s + 1] {
            let w = g_dst[e] as i64;
            if !can_fair[w] { continue; }
            let eb = e_bits[e];
            let mg2 = buchi_step_mask(b_g, alive_g[..], mg, w, eb);
            if mg2 == 0 { wp_fail(ci, w); return; }
            let mf2 = buchi_step_mask(b_f, alive_f[..], mf, w, eb);
            if mf2 != 0 { wp_push(w, mf2, mg2, ci); }
        }
        if !wp.has_next || deg == 0 {
            if can_fair[s] {
                let mg2 = buchi_step_mask(b_g, alive_g[..], mg, s, 0);
                if mg2 == 0 { wp_fail(ci, s); return; }
                let mf2 = buchi_step_mask(b_f, alive_f[..], mf, s, 0);
                if mf2 != 0 { wp_push(s, mf2, mg2, ci); }
            }
        }
    }
}

fn live_check_while_plus() {
    for wp in live_while_plus {
        live_check_while_plus_one(wp);
        if batch_capture_exit && batch_exit_code >= 0 { return; }
    }
}

// ---------------------------------------------------------------- DTMC Probabilistic Checking
fn live_check_prob() {
    if live_probs.len == 0 { return; }
    let n = s_fp.len;
    if n == 0 || n_init == 0 { return; }
    let m = g_dst.len;
    // Normalize outgoing edge weights into transition probabilities
    var e_prob: f64[>..] = [];
    e_prob.resize(m, 0.0);
    for s in 0..n {
        var sum: f64 = 0.0;
        for e in g_off[s]..g_off[s + 1] { sum += e_weight[e]; }
        if sum > 0.0 {
            for e in g_off[s]..g_off[s + 1] { e_prob[e] = e_weight[e] / sum; }
        }
    }
    var cur_p: f64[>..] = [];
    var nxt_p: f64[>..] = [];
    var lo_p: f64[>..] = [];
    var hi_p: f64[>..] = [];
    var targ: bool[>..] = [];
    var not_targ: bool[>..] = [];
    var can_reach: bool[>..] = [];
    var zero_set: bool[>..] = [];
    var reach_zero: bool[>..] = [];
    for pq in live_probs {
        targ.clear(); targ.resize(n, false);
        for s in 0..n { targ[s] = ap_holds(s, pq.targ_ap); }
        var p_lo: f64 = 0.0;
        var p_hi: f64 = 1.0;
        let fp_eps: f64 = 1e-12;
        if pq.bound_steps >= 0 {
            cur_p.clear(); cur_p.resize(n, 0.0);
            for s in 0..n { if targ[s] { cur_p[s] = 1.0; } }
            nxt_p.clear(); nxt_p.resize(n, 0.0);
            for _ in 0..pq.bound_steps {
                for s in 0..n {
                    if targ[s] { nxt_p[s] = 1.0; continue; }
                    var acc: f64 = 0.0;
                    for e in g_off[s]..g_off[s + 1] { acc += e_prob[e] * cur_p[g_dst[e] as i64]; }
                    nxt_p[s] = acc;
                }
                for s in 0..n { cur_p[s] = nxt_p[s]; }
            }
            var pv = cur_p[0];
            for s0 in 1..n_init {
                if pq.op <= 1 { if cur_p[s0] > pv { pv = cur_p[s0]; } }
                else { if cur_p[s0] < pv { pv = cur_p[s0]; } }
            }
            let margin = if pq.bound_steps == 0 { 0.0 } else { fp_eps * pq.bound_steps };
            p_lo = if pv > margin { pv - margin } else { 0.0 };
            p_hi = if pv + margin < 1.0 { pv + margin } else { 1.0 };
        } else {
            // Stage 36B: Sound two-sided DTMC Interval Iteration with outward IEEE-754 ULP margin.
            // Exact S_>0 = EF(targ); exact S_0 = ~can_reach; exact S_1 = ~EU(~targ, S_0).
            ctl_eval_ef(targ, can_reach);
            not_targ.clear(); not_targ.resize(n, false);
            zero_set.clear(); zero_set.resize(n, false);
            for s in 0..n {
                not_targ[s] = !targ[s];
                zero_set[s] = !can_reach[s];
            }
            ctl_eval_eu(not_targ, zero_set, reach_zero);
            lo_p.clear(); lo_p.resize(n, 0.0);
            hi_p.clear(); hi_p.resize(n, 0.0);
            for s in 0..n {
                let is_one = targ[s] || !reach_zero[s];
                lo_p[s] = if is_one { 1.0 } else { 0.0 };
                hi_p[s] = if can_reach[s] { 1.0 } else { 0.0 };
            }
            for _ in 0..10000 {
                var max_gap: f64 = 0.0;
                for s in 0..n {
                    if lo_p[s] >= hi_p[s] { continue; }
                    var acc_lo: f64 = 0.0;
                    var acc_hi: f64 = 0.0;
                    for e in g_off[s]..g_off[s + 1] {
                        let d = g_dst[e] as i64;
                        let ep = e_prob[e];
                        acc_lo += ep * lo_p[d];
                        acc_hi += ep * hi_p[d];
                    }
                    // Outward rounding guard: prevent round-to-nearest drift from ever crossing p*.
                    let cand_lo = if acc_lo > fp_eps { acc_lo - fp_eps } else { 0.0 };
                    let cand_hi = if acc_hi + fp_eps < 1.0 { acc_hi + fp_eps } else { 1.0 };
                    if cand_lo > lo_p[s] && cand_lo <= hi_p[s] { lo_p[s] = cand_lo; }
                    if cand_hi < hi_p[s] && cand_hi >= lo_p[s] { hi_p[s] = cand_hi; }
                    let gap = hi_p[s] - lo_p[s];
                    if gap > max_gap { max_gap = gap; }
                }
                p_lo = lo_p[0];
                p_hi = hi_p[0];
                for s0 in 1..n_init {
                    if pq.op <= 1 {
                        if lo_p[s0] > p_lo { p_lo = lo_p[s0]; }
                        if hi_p[s0] > p_hi { p_hi = hi_p[s0]; }
                    } else {
                        if lo_p[s0] < p_lo { p_lo = lo_p[s0]; }
                        if hi_p[s0] < p_hi { p_hi = hi_p[s0]; }
                    }
                }
                let decided_pass = match pq.op {
                    0 => p_hi < pq.threshold,
                    1 => p_hi <= pq.threshold,
                    2 => p_lo > pq.threshold,
                    _ => p_lo >= pq.threshold,
                };
                let decided_fail = match pq.op {
                    0 => p_lo >= pq.threshold,
                    1 => p_lo > pq.threshold,
                    2 => p_hi <= pq.threshold,
                    _ => p_hi < pq.threshold,
                };
                if decided_pass || decided_fail || max_gap < 1e-10 { break; }
            }
        }
        let cert_pass = match pq.op {
            0 => p_hi < pq.threshold,
            1 => p_hi <= pq.threshold,
            2 => p_lo > pq.threshold,
            _ => p_lo >= pq.threshold,
        };
        let cert_fail = match pq.op {
            0 => p_lo >= pq.threshold,
            1 => p_lo > pq.threshold,
            2 => p_hi <= pq.threshold,
            _ => p_hi < pq.threshold,
        };
        let lbl = live_label(pq.label_off, pq.label_len);
        if output_format == 0 {
            let tag = if cert_pass { " (PASS)" } else if cert_fail { " (FAIL)" } else { " (INCONCLUSIVE)" };
            print("Probabilistic check ", lbl, ": P in [", p_lo, ", ", p_hi, "]", tag);
        }
        if cert_fail {
            emit_verdict_and_exit(false, "tla/prob/violated", str("Probabilistic bound violated: ", lbl, " (certified P in [", p_lo, ", ", p_hi, "])"), 12);
        }
        if !cert_pass {
            verdict_status_override.clear();
            verdict_status_override.append("INCONCLUSIVE");
            emit_verdict_and_exit(false, "tla/prob/inconclusive", str("Probabilistic bound inconclusive: ", lbl, " (interval [", p_lo, ", ", p_hi, "] straddles threshold ", pq.threshold, ")"), 2);
        }
    }
}

// M8: Check conditional step properties `InitCond => [][A]_v` strictly from initial states where `InitCond` holds!
fn live_check_cond_props() {
    if live_cond_props.len == 0 { return; }
    let n = s_fp.len;
    var par: i64[>..] = [];
    var q: i64[>..] = [];
    for cp in live_cond_props {
        par.clear(); par.resize(n, -2);
        q.clear();
        for s in 0..n_init {
            if ap_holds(s, cp.init_ap) { par[s] = -1; q.push(s); }
        }
        var h: i64 = 0;
        while h < q.len {
            let v = q[h];
            h += 1;
            for e in g_off[v]..g_off[v + 1] {
                let w = g_dst[e] as i64;
                if (e_bits[e] & cp.bad_bit) != 0 {
                    let lbl = live_label(cp.label_off, cp.label_len);
                    if output_format == 0 {
                        print("Error: Conditional action property ", lbl, " is violated.");
                        var rev: i64[>..] = [];
                        var x = v;
                        while x >= 0 { rev.push(x); x = par[x]; }
                        var t: i64 = 0;
                        var ri = rev.len - 1;
                        while ri >= 0 { t += 1; print("State ", t, ":"); print_state(rev[ri]); ri -= 1; }
                        t += 1; print("State ", t, ":"); print_state(w);
                    }
                    emit_verdict_and_exit(false, "tla/property/violated", str("Conditional action property ", lbl, " is violated."), 12);
                    return;
                }
                if par[w] == -2 { par[w] = v; q.push(w); }
            }
        }
    }
}

// Shared exact fair-extension set: `can_fair[s]` is true iff state `s` can extend to an infinite behavior
// satisfying all WF/SF fairness AND `<>[]~B` (`live_forbid`) constraints (including stuttering self-loops when
// no WF/SF action is enabled at `s`, using true `ENABLED(<<A>>_v)` `g_enab_true` when populated!).
// Powers BOTH M11 (`live_check_machine_closed`) AND `possibly_fair` (`E_fair F P`)!
fn live_compute_can_fair(can_fair: bool[>..]&) {
    let n = s_fp.len;
    can_fair.clear();
    can_fair.resize(n, false);
    let wf_sf = live_wf | live_sf;
    let use_true = g_enab_true.len == n;
    for s in 0..n {
        let en_s = if use_true { g_enab_true[s] } else { g_enab[s] };
        // Stuttering self-loop s -> s never takes `live_forbid` `<<B>>_v` and satisfies WF/SF iff no WF/SF action is enabled!
        if (en_s & wf_sf) == 0 { can_fair[s] = true; }
    }
    if wf_sf == 0 && live_forbid == 0 { return; }
    // Iterative Tarjan + SF SCC refinement over the `~live_forbid` edge subgraph (since `<>[]~B` forbids `B` in the cycle!).
    comp_id.resize(n, -1);
    reg.resize(n, 0);
    t_idx.resize(n, 0);
    t_low.resize(n, 0);
    t_stamp.resize(n, 0);
    t_on.resize(n, false);
    for s in 0..n { reg[s] = 0; comp_id[s] = -1; }
    var all_seeds: i64[>..] = [];
    for s in 0..n { all_seeds.push(s); }
    wl_nodes.clear();
    wl_off.clear();
    wl_off.push(0);
    fn mc_tarjan(r: i64, seeds: i64[:]) {
        t_run += 1;
        var counter: i64 = 0;
        var stack: i64[>..] = [];
        var cs_node: i64[>..] = [];
        var cs_edge: i64[>..] = [];
        for seed in seeds {
            if reg[seed] != r || t_stamp[seed] == t_run { continue; }
            t_stamp[seed] = t_run; t_idx[seed] = counter; t_low[seed] = counter; counter += 1;
            stack.push(seed); t_on[seed] = true;
            cs_node.push(seed); cs_edge.push(g_off[seed]);
            while cs_node.len > 0 {
                let top = cs_node.len - 1;
                let v = cs_node[top];
                let e = cs_edge[top];
                if e < g_off[v + 1] {
                    cs_edge[top] = e + 1;
                    if (e_bits[e] & live_forbid) != 0 { continue; }
                    let w = g_dst[e] as i64;
                    if reg[w] != r { continue; }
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
                    cs_node.pop(); cs_edge.pop();
                    if cs_node.len > 0 {
                        let u = cs_node[cs_node.len - 1];
                        if t_low[v] < t_low[u] { t_low[u] = t_low[v]; }
                    }
                }
            }
        }
    }
    mc_tarjan(0, all_seeds[..]);
    var next_region: i64 = 1;
    var next_comp: i64 = 1;
    while wl_off.len > 1 {
        let hi = wl_off[wl_off.len - 1];
        let lo = wl_off[wl_off.len - 2];
        var mem: i64[>..] = [];
        for k in lo..hi { mem.push(wl_nodes[k]); }
        wl_nodes.resize(lo);
        wl_off.pop();
        let cid = next_comp; next_comp += 1;
        for s in mem { comp_id[s] = cid; }
        var has_edge = false;
        var taken: u64 = 0;
        var any_e: u64 = 0;
        var all_e: u64 = wf_sf;
        for s in mem {
            let en_s = if use_true { g_enab_true[s] } else { g_enab[s] };
            any_e |= en_s;
            all_e &= en_s;
            for ei in g_off[s]..g_off[s + 1] {
                if (e_bits[ei] & live_forbid) != 0 { continue; }
                if comp_id[g_dst[ei] as i64] == cid { has_edge = true; taken |= e_bits[ei]; }
            }
        }
        var ok_f = has_edge;
        var refined = false;
        if ok_f {
            for bi in 0..live_fair {
                if !ok_f || refined { break; }
                let bit = (1 as u64) << (bi as! u64);
                if (wf_sf & bit) == 0 || (taken & bit) != 0 { continue; }
                if (live_wf & bit) != 0 {
                    if (all_e & bit) != 0 { ok_f = false; }
                } else if (any_e & bit) != 0 {
                    let r = next_region; next_region += 1;
                    var rest: i64[>..] = [];
                    for s in mem {
                        let en_s = if use_true { g_enab_true[s] } else { g_enab[s] };
                        if (en_s & bit) == 0 { reg[s] = r; rest.push(s); } else { reg[s] = -1; }
                    }
                    mc_tarjan(r, rest[..]);
                    refined = true;
                }
            }
        }
        if ok_f && !refined {
            for s in mem { can_fair[s] = true; }
        }
        for s in mem { comp_id[s] = -1; }
    }
    var rq: i64[>..] = [];
    for s in 0..n { if can_fair[s] { rq.push(s); } }
    var rh: i64 = 0;
    while rh < rq.len {
        let v = rq[rh]; rh += 1;
        for e in rg_off[v]..rg_off[v + 1] {
            let u = rg_dst[e] as i64;
            if !can_fair[u] { can_fair[u] = true; rq.push(u); }
        }
    }
}

// M11: Abadi-Lamport Machine-Closed Fairness Linter!
// Every reachable state must be able to extend to a fair infinite behavior (honoring `live_forbid`,
// true `g_enab_true`, AND any arbitrary temporal spec conjuncts in `live_spec_ltls`).
fn live_check_machine_closed() {
    if !live_check_mc || (live_fair == 0 && live_spec_ltls.len == 0) { return; }
    let n = s_fp.len;
    var can_fair: bool[>..] = [];
    if live_spec_ltls.len == 0 {
        live_compute_can_fair(can_fair);
    } else {
        can_fair.resize(n, false);
        var spec_root = live_spec_ltls[0];
        for i in 1..live_spec_ltls.len { spec_root = ltl_mk(LTL_AND, spec_root, live_spec_ltls[i]); }
        var b = Buchi { .. };
        buchi_build(spec_root, b);
        if b.nb > 0 {
            let total_pairs = n * b.nb;
            var pair_id: i64[>..] = []; pair_id.resize(total_pairs, -1);
            var p_state: i64[>..] = [];
            var p_buchi: i64[>..] = [];
            var qbfs: i64[>..] = [];
            for s0 in 0..n_init {
                for q0 in 0..b.nb {
                    if !b.init_st[q0] || !buchi_state_ok(b, s0, q0) { continue; }
                    let k = s0 * b.nb + q0;
                    if pair_id[k] < 0 {
                        let pid = p_state.len;
                        pair_id[k] = pid;
                        p_state.push(s0); p_buchi.push(q0); qbfs.push(pid);
                    }
                }
            }
            var pe_off: i64[>..] = [];
            var pe_dst: i64[>..] = [];
            var pe_ebits: u64[>..] = [];
            var h: i64 = 0;
            while h < qbfs.len {
                let u = qbfs[h]; h += 1;
                let s = p_state[u];
                let bq = p_buchi[u];
                pe_off.push(pe_dst.len);
                for e in g_off[s]..g_off[s + 1] {
                    let eb = e_bits[e];
                    if !buchi_edge_ok(b, eb, bq) { continue; }
                    let w = g_dst[e] as i64;
                    for bi in b.tr_off[bq]..b.tr_off[bq + 1] {
                        let bq2 = b.tr_dst[bi];
                        if !buchi_state_ok(b, w, bq2) { continue; }
                        let k = w * b.nb + bq2;
                        var v = pair_id[k];
                        if v < 0 {
                            v = p_state.len; pair_id[k] = v;
                            p_state.push(w); p_buchi.push(bq2); qbfs.push(v);
                        }
                        pe_dst.push(v); pe_ebits.push(eb);
                    }
                }
                if buchi_edge_ok(b, 0, bq) {
                    for bi in b.tr_off[bq]..b.tr_off[bq + 1] {
                        let bq2 = b.tr_dst[bi];
                        if !buchi_state_ok(b, s, bq2) { continue; }
                        let k = s * b.nb + bq2;
                        var v = pair_id[k];
                        if v < 0 {
                            v = p_state.len; pair_id[k] = v;
                            p_state.push(s); p_buchi.push(bq2); qbfs.push(v);
                        }
                        pe_dst.push(v); pe_ebits.push(0);
                    }
                }
            }
            pe_off.push(pe_dst.len);
            let np = p_state.len;
            if np > 0 {
                var p_reg: i64[>..] = []; p_reg.resize(np, 0);
                var p_cid: i64[>..] = []; p_cid.resize(np, -1);
                var pi_idx: i64[>..] = []; pi_idx.resize(np, 0);
                var pi_low: i64[>..] = []; pi_low.resize(np, 0);
                var pi_st: i64[>..] = []; pi_st.resize(np, 0);
                var pi_on: bool[>..] = []; pi_on.resize(np, false);
                var run_id: i64 = 0;
                var pwl_n: i64[>..] = [];
                var pwl_o: i64[>..] = []; pwl_o.push(0);
                fn smc_tarjan(r: i64, seeds: i64[:]) {
                    run_id += 1;
                    var ctr: i64 = 0;
                    var st: i64[>..] = []; var cn: i64[>..] = []; var ce: i64[>..] = [];
                    for sd in seeds {
                        if p_reg[sd] != r || pi_st[sd] == run_id { continue; }
                        pi_st[sd] = run_id; pi_idx[sd] = ctr; pi_low[sd] = ctr; ctr += 1;
                        st.push(sd); pi_on[sd] = true; cn.push(sd); ce.push(pe_off[sd]);
                        while cn.len > 0 {
                            let top = cn.len - 1;
                            let v = cn[top]; let e = ce[top];
                            if e < pe_off[v + 1] {
                                ce[top] = e + 1;
                                if (pe_ebits[e] & live_forbid) != 0 { continue; }
                                let w = pe_dst[e];
                                if p_reg[w] != r { continue; }
                                if pi_st[w] != run_id {
                                    pi_st[w] = run_id; pi_idx[w] = ctr; pi_low[w] = ctr; ctr += 1;
                                    st.push(w); pi_on[w] = true; cn.push(w); ce.push(pe_off[w]);
                                } else if pi_on[w] && pi_idx[w] < pi_low[v] { pi_low[v] = pi_idx[w]; }
                            } else {
                                if pi_low[v] == pi_idx[v] {
                                    var fr = st.len - 1;
                                    while st[fr] != v { fr -= 1; }
                                    for k in fr..st.len { pwl_n.push(st[k]); pi_on[st[k]] = false; }
                                    pwl_o.push(pwl_n.len); st.resize(fr);
                                }
                                cn.pop(); ce.pop();
                                if cn.len > 0 {
                                    let u = cn[cn.len - 1];
                                    if pi_low[v] < pi_low[u] { pi_low[u] = pi_low[v]; }
                                }
                            }
                        }
                    }
                }
                var all_p: i64[>..] = [];
                for u in 0..np { all_p.push(u); }
                smc_tarjan(0, all_p);
                let full_acc: u64 = if b.n_acc == 0 { 0 } else if b.n_acc == 64 { ~0 as u64 } else { ((1 as u64) << (b.n_acc as! u64)) - 1 };
                let use_true_en = g_enab_true.len == n;
                var p_good: bool[>..] = []; p_good.resize(np, false);
                var next_reg: i64 = 1; var next_cid: i64 = 1;
                while pwl_o.len > 1 {
                    let hi = pwl_o[pwl_o.len - 1]; let lo = pwl_o[pwl_o.len - 2];
                    var mem: i64[>..] = [];
                    for k in lo..hi { mem.push(pwl_n[k]); }
                    pwl_n.resize(lo); pwl_o.pop();
                    let cid = next_cid; next_cid += 1;
                    for u in mem { p_cid[u] = cid; }
                    var has_edge = false; var seen_acc: u64 = 0; var taken_m: u64 = 0;
                    var any_en: u64 = 0; var all_en: u64 = live_wf | live_sf;
                    for u in mem {
                        seen_acc |= b.acc_bits[p_buchi[u]];
                        let ms = p_state[u];
                        let en_ms = if use_true_en { g_enab_true[ms] } else { g_enab[ms] };
                        any_en |= en_ms; all_en &= en_ms;
                        for e in pe_off[u]..pe_off[u + 1] {
                            if (pe_ebits[e] & live_forbid) != 0 { continue; }
                            if p_cid[pe_dst[e]] == cid { has_edge = true; taken_m |= pe_ebits[e]; }
                        }
                    }
                    var ok = has_edge && (seen_acc & full_acc) == full_acc;
                    var refined = false;
                    if ok && live_fair > 0 {
                        for i in 0..live_fair {
                            if !ok || refined { break; }
                            let bit = (1 as u64) << (i as! u64);
                            if ((live_wf | live_sf) & bit) == 0 || (taken_m & bit) != 0 { continue; }
                            if (live_wf & bit) != 0 {
                                if (all_en & bit) != 0 { ok = false; }
                            } else if (any_en & bit) != 0 {
                                let r = next_reg; next_reg += 1;
                                var rest: i64[>..] = [];
                                for u in mem {
                                    let ms = p_state[u];
                                    let en_ms = if use_true_en { g_enab_true[ms] } else { g_enab[ms] };
                                    if (en_ms & bit) == 0 { p_reg[u] = r; rest.push(u); } else { p_reg[u] = -1; }
                                }
                                smc_tarjan(r, rest);
                                refined = true;
                            }
                        }
                    }
                    if ok && !refined { for u in mem { p_good[u] = true; } }
                    for u in mem { p_cid[u] = -1; }
                }
                // Reverse BFS on product graph `P` to mark every `(s, q)` that can reach an accepting fair SCC.
                var rpoff: i64[>..] = []; rpoff.resize(np + 1, 0);
                for u in 0..np { for e in pe_off[u]..pe_off[u + 1] { rpoff[pe_dst[e] + 1] += 1; } }
                for u in 0..np { rpoff[u + 1] += rpoff[u]; }
                var rpdst: i64[>..] = []; rpdst.resize(rpoff[np], 0);
                var rpfill: i64[>..] = [];
                for u in 0..np { rpfill.push(rpoff[u]); }
                for u in 0..np {
                    for e in pe_off[u]..pe_off[u + 1] {
                        let w = pe_dst[e];
                        rpdst[rpfill[w]] = u; rpfill[w] += 1;
                    }
                }
                var prq: i64[>..] = [];
                for u in 0..np { if p_good[u] { prq.push(u); } }
                var prh: i64 = 0;
                while prh < prq.len {
                    let v = prq[prh]; prh += 1;
                    for e in rpoff[v]..rpoff[v + 1] {
                        let u = rpdst[e];
                        if !p_good[u] { p_good[u] = true; prq.push(u); }
                    }
                }
                for u in 0..np { if p_good[u] { can_fair[p_state[u]] = true; } }
            }
        }
    }
    for s in 0..n {
        if !can_fair[s] {
            if output_format == 0 {
                print("Error: Specification is not machine-closed (state ", s, " cannot extend to any fair infinite behavior).");
                print_state(s);
            }
            emit_verdict_and_exit(false, "tla/fairness/not_machine_closed", "Reachable state cannot extend to any fair behavior (not machine-closed).", 12);
            return;
        }
    }
}

// ---------------------------------------------------------------- master entry point
fn live_check() {
    assert(live_fair <= 64);
    for i in 0..live_fair {
        let bit = (1 as u64) << (i as! u64);
        assert(((live_wf | live_sf | live_forbid | live_act_ev) & bit) != 0);
    }
    live_build();
    if live_ctls.len > 0 || live_probs.len > 0 || live_while_plus.len > 0 || (live_check_mc && (live_fair > 0 || live_spec_ltls.len > 0)) { live_build_reverse(); }
    live_check_cond_props();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    live_check_machine_closed();
    if batch_capture_exit && batch_exit_code >= 0 { return; }
    let n = s_fp.len;
    let use_true_en = g_enab_true.len == n;
    if live_checks > 0 {
        comp_id.resize(n, -1);
        reg.resize(n, 0);
        t_idx.resize(n, 0);
        t_low.resize(n, 0);
        t_stamp.resize(n, 0);
        t_on.resize(n, false);
        var pvis: bool[>..] = [];
        pvis.resize(n, false);
        for c in 0..live_checks {
            let kind = live_kind[c];
            let prop_forbid = if c < live_prop_bit.len { live_prop_bit[c] } else { 0 };
            let forbid_m = live_forbid | prop_forbid;
            for s in 0..n { reg[s] = 0; comp_id[s] = -1; pvis[s] = false; }
            // Collect ALL states reachable via a finite prefix (allowing `live_forbid` edges in prefix,
            // since `<>[]~B` forbids `B` only in the infinite cycle; `prop_forbid` IS forbidden in prefix!).
            var seeds: i64[>..] = [];
            if kind == 1 {
                for s in 0..n { if marked(s, c) && keep(s, c) && !pvis[s] { pvis[s] = true; seeds.push(s); } }
            } else {
                for s in 0..n_init { if keep(s, c) && !pvis[s] { pvis[s] = true; seeds.push(s); } }
            }
            var sh: i64 = 0;
            while sh < seeds.len {
                let u = seeds[sh]; sh += 1;
                for e in g_off[u]..g_off[u + 1] {
                    if !usable_for(e, prop_forbid) { continue; }
                    let w = g_dst[e] as i64;
                    if !pvis[w] && keep(w, c) { pvis[w] = true; seeds.push(w); }
                }
            }
            wl_nodes.clear();
            wl_off.clear();
            wl_off.push(0);
            tarjan_run(c, 0, seeds, forbid_m);
            var next_region: i64 = 1;
            var next_comp: i64 = 1;
            var best: i64[>..] = [];
            var best_min: i64 = n;
            while wl_off.len > 1 {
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
                    var taken_m: u64 = 0;
                    var any_en: u64 = 0;
                    var all_en: u64 = live_wf | live_sf;
                    for s in mem {
                        let en_s = if use_true_en { g_enab_true[s] } else { g_enab[s] };
                        any_en |= en_s;
                        all_en &= en_s;
                        for e in g_off[s]..g_off[s + 1] {
                            if comp_id[g_dst[e] as i64] == cid && usable_for(e, forbid_m) { taken_m |= e_bits[e]; }
                        }
                    }
                    for i in 0..live_fair {
                        if !ok || refined { break; }
                        let bit = (1 as u64) << (i as! u64);
                        if ((live_wf | live_sf) & bit) == 0 || (taken_m & bit) != 0 { continue; }
                        if (live_wf & bit) != 0 {
                            if (all_en & bit) != 0 { ok = false; }
                        } else if (any_en & bit) != 0 {
                            let r = next_region;
                            next_region += 1;
                            var rest: i64[>..] = [];
                            for s in mem {
                                let en_s = if use_true_en { g_enab_true[s] } else { g_enab[s] };
                                if (en_s & bit) == 0 { reg[s] = r; rest.push(s); } else { reg[s] = -1; }
                            }
                            tarjan_run(c, r, rest, forbid_m);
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
            if best.len > 0 { live_print(best, c, forbid_m); }
        }
    }
    live_check_ctl();
    live_check_ltl();
    live_check_while_plus();
    live_check_prob();
}
