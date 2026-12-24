// CPU Sparse-CSR MDP & Interval MDP (IMDP) Graph Representation (`packages/gfork_prism/mdp.goose`).
// Flat contiguous arrays: State -> Choice (nondeterministic action) -> Edge (dst, [p_lo, p_hi]).
namespace gfork_prism;

import interval;

root struct MdpGraph {
    n_states:  i64      = 0,
    n_init:    i64      = 1,
    s_off:     i64[>..] = [],   // len = n_states + 1: state s owns choices [s_off[s]..s_off[s+1])
    c_act:     i32[>..] = [],   // len = n_choices: action ID per choice
    c_off:     i64[>..] = [],   // len = n_choices + 1: choice c owns edges [c_off[c]..c_off[c+1])
    e_dst:     u32[>..] = [],   // len = n_edges: target state index (< n_states)
    e_prob_lo: f64[>..] = [],   // len = n_edges: lower transition probability in [0, 1]
    e_prob_hi: f64[>..] = [],   // len = n_edges: upper transition probability in [0, 1]
    is_exact:  bool     = true, // conservative fast-path flag (true => every edge has e_prob_lo == e_prob_hi)
}

fn mdp_reset(m: MdpGraph&, n_states: i64, n_init: i64 = 1) {
    m.n_states = n_states;
    m.n_init = n_init;
    m.s_off.clear();
    m.c_act.clear();
    m.c_off.clear();
    m.e_dst.clear();
    m.e_prob_lo.clear();
    m.e_prob_hi.clear();
    m.is_exact = true;
}

fn mdp_begin_state(m: MdpGraph&) {
    m.s_off.push(m.c_act.len);
}

// Appends one nondeterministic choice with exact point probabilities (dsts[k], probs[k]).
fn mdp_add_choice_exact(m: MdpGraph&, act_id: i32, dsts: const u32[:], probs: const f64[:]) {
    assert(dsts.len == probs.len && dsts.len > 0);
    m.c_off.push(m.e_dst.len);
    m.c_act.push(act_id);
    for k in 0..dsts.len {
        m.e_dst.push(dsts[k]);
        m.e_prob_lo.push(probs[k]);
        m.e_prob_hi.push(probs[k]);
    }
}

// Appends one nondeterministic IMDP choice with transition probability intervals [lo[k], hi[k]].
fn mdp_add_choice_imdp(m: MdpGraph&, act_id: i32, dsts: const u32[:],
                       lo: const f64[:], hi: const f64[:]) {
    assert(dsts.len == lo.len && dsts.len == hi.len && dsts.len > 0);
    m.c_off.push(m.e_dst.len);
    m.c_act.push(act_id);
    for k in 0..dsts.len {
        m.e_dst.push(dsts[k]);
        m.e_prob_lo.push(lo[k]);
        m.e_prob_hi.push(hi[k]);
        if lo[k] != hi[k] { m.is_exact = false; }
    }
}

fn mdp_finalize(m: MdpGraph&) {
    m.s_off.push(m.c_act.len);
    m.c_off.push(m.e_dst.len);
    m.n_states = m.s_off.len - 1;
}

// Strict structural & simplex feasibility validator (fail-closed before solving).
fn mdp_validate(m: const MdpGraph&) -> bool {
    if m.n_states <= 0 || m.n_init <= 0 || m.n_init > m.n_states { return false; }
    if m.s_off.len != m.n_states + 1 { return false; }
    let nc = m.c_act.len;
    if m.c_off.len != nc + 1 { return false; }
    let ne = m.e_dst.len;
    if m.e_prob_lo.len != ne || m.e_prob_hi.len != ne { return false; }
    if m.s_off[0] != 0 || m.s_off[m.n_states] != nc { return false; }
    if m.c_off[0] != 0 || m.c_off[nc] != ne { return false; }
    for s in 0..m.n_states {
        // Every state must own >= 1 choice (deadlocks use canonical self-loop choice).
        if m.s_off[s] < 0 || m.s_off[s] >= m.s_off[s + 1] { return false; }
    }
    for c in 0..nc {
        let e0 = m.c_off[c];
        let e1 = m.c_off[c + 1];
        if e0 < 0 || e0 >= e1 || e1 > ne { return false; }
        var sum_lo_dn: f64 = 0.0;
        var sum_hi_up: f64 = 0.0;
        for e in e0..e1 {
            if m.e_dst[e] >= m.n_states { return false; }
            let lo = m.e_prob_lo[e];
            let hi = m.e_prob_hi[e];
            if !is_finite_f64(lo) || !is_finite_f64(hi) { return false; }
            if lo < 0.0 || hi > 1.0 || lo > hi { return false; }
            if m.is_exact && lo != hi { return false; }
            sum_lo_dn = add_dn(sum_lo_dn, lo);
            sum_hi_up = add_up(sum_hi_up, hi);
        }
        // Feasible simplex requires sum(lo) <= 1.0 <= sum(hi) under outward rounding.
        if sum_lo_dn > 1.0 || sum_hi_up < 1.0 { return false; }
    }
    return true;
}

// Groups flat CSR outgoing edges `(g_off, g_dst, e_act, e_weight)` by `e_act` per state
// and normalizes each `(s, act)` group with outward-rounded probability intervals.
// Deadlock states (0 outgoing edges) receive a canonical self-loop choice `(act = -1, p = 1.0)`.
fn mdp_from_flat_edges(n_states: i64, n_init: i64,
                       g_off: const i64[:], g_dst: const u32[:],
                       e_act: const i32[:], e_weight: const f64[:],
                       out_mdp: MdpGraph&) -> bool {
    if n_states <= 0 || n_init <= 0 || n_init > n_states { return false; }
    if g_off.len != n_states + 1 { return false; }
    let ne = g_dst.len;
    if g_off[0] != 0 || g_off[n_states] != ne { return false; }
    if e_act.len != 0 && e_act.len != ne { return false; }
    if e_weight.len != 0 && e_weight.len != ne { return false; }

    mdp_reset(out_mdp, n_states, n_init);
    var acts_seen: i32[>..] = [];
    var c_dsts: u32[>..] = [];
    var c_ws_dn: f64[>..] = [];
    var c_ws_up: f64[>..] = [];
    var c_lo: f64[>..] = [];
    var c_hi: f64[>..] = [];

    for s in 0..n_states {
        mdp_begin_state(out_mdp);
        let e0 = g_off[s];
        let e1 = g_off[s + 1];
        if e0 < 0 || e0 > e1 || e1 > ne { return false; }
        if e0 == e1 {
            let sl_d: u32[1] = [s as! u32];
            let sl_p: f64[1] = [1.0];
            mdp_add_choice_exact(out_mdp, -1, sl_d[..], sl_p[..]);
            continue;
        }
        acts_seen.clear();
        for e in e0..e1 {
            let a: i32 = if e_act.len > 0 { e_act[e] } else { 0 };
            var dup = false;
            for k in 0..acts_seen.len {
                if acts_seen[k] == a { dup = true; break; }
            }
            if !dup { acts_seen.push(a); }
        }
        for ai in 0..acts_seen.len {
            let act = acts_seen[ai];
            c_dsts.clear();
            c_ws_dn.clear();
            c_ws_up.clear();
            for e in e0..e1 {
                let a: i32 = if e_act.len > 0 { e_act[e] } else { 0 };
                if a != act { continue; }
                let d = g_dst[e];
                if d >= n_states { return false; }
                let w: f64 = if e_weight.len > 0 { e_weight[e] } else { 1.0 };
                if !is_finite_f64(w) || w < 0.0 { return false; }
                // Merge duplicate edges to the same destination with outward-rounded weight intervals.
                var found: i64 = -1;
                for k in 0..c_dsts.len {
                    if c_dsts[k] == d { found = k; break; }
                }
                if found >= 0 {
                    c_ws_dn[found] = add_dn(c_ws_dn[found], w);
                    c_ws_up[found] = add_up(c_ws_up[found], w);
                } else {
                    c_dsts.push(d);
                    c_ws_dn.push(w);
                    c_ws_up.push(w);
                }
            }
            var sum_dn: f64 = 0.0;
            var sum_up: f64 = 0.0;
            for k in 0..c_ws_dn.len {
                sum_dn = add_dn(sum_dn, c_ws_dn[k]);
                sum_up = add_up(sum_up, c_ws_up[k]);
            }
            if !(sum_dn > 0.0) || !is_finite_f64(sum_up) { return false; }
            c_lo.clear();
            c_hi.clear();
            for k in 0..c_ws_dn.len {
                let p_lo = clamp01(div_dn(c_ws_dn[k], sum_up));
                let p_hi = clamp01(div_up(c_ws_up[k], sum_dn));
                c_lo.push(p_lo);
                c_hi.push(if p_hi < p_lo { p_lo } else { p_hi });
            }
            mdp_add_choice_imdp(out_mdp, act, c_dsts[..], c_lo[..], c_hi[..]);
        }
    }
    mdp_finalize(out_mdp);
    return mdp_validate(out_mdp);
}
