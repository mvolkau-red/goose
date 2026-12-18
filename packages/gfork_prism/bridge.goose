// Bridges from `tools/tla/live.goose` (G3 `e_act`+`e_weight` CSR) and `stdlib/spec.goose`
// (G4 `Emitter<M>.weights`) into `gfork_prism::MdpGraph` (`packages/gfork_prism/bridge.goose`).
namespace gfork_prism;

import spec, mdp, solver;

// Adapts a TLA+ CSR state graph (populated with G3 `e_act` and `e_weight`) directly into `MdpGraph`.
fn build_mdp_from_tla_csr(n_states: i64, n_init: i64,
                          g_off: const i64[:], g_dst: const u32[:],
                          e_act: const i32[:], e_weight: const f64[:],
                          out_mdp: MdpGraph&) -> bool {
    return mdp_from_flat_edges(n_states, n_init, g_off, g_dst, e_act, e_weight, out_mdp);
}

// Generic `@spec::model` BFS extractor -> `MdpGraph` + `targets` bitmask.
// Uses G4 `spec::Emitter<M>` (action IDs + optional weights) and `spec::ExactStateSet<M>`
// with zero duplicate state storage or hashing.
// Caller supplies trailing function values `STEP(s: const M&, em: spec::Emitter<M>&)` and `TARG(s: const M&) -> bool`.
fn build_mdp_from_spec<M, STEP, TARG>(inits: const M[:], max_states: i64,
                                      out_mdp: MdpGraph&, out_targets: u8[>..]&) -> i64, bool {
    out_targets.clear();
    if inits.len == 0 || max_states <= 0 { return 0, false; }

    var seen = spec::ExactStateSet<M> {};
    spec::exact_init(seen, 1024);

    for i in 0..inits.len {
        let _, _ = spec::exact_insert(seen, inits[i], -1, -1, 0);
        if seen.states.len > max_states { return seen.states.len, false; }
    }
    let n_init = seen.states.len;
    if n_init == 0 { return 0, false; }

    var g_off: i64[>..] = [];
    var g_dst: u32[>..] = [];
    var e_act: i32[>..] = [];
    var e_weight: f64[>..] = [];
    var em = spec::Emitter<M> {};

    var head: i64 = 0;
    while head < seen.states.len {
        g_off.push(g_dst.len);
        let cur = seen.states[head];
        out_targets.push(if TARG(cur) { 1 } else { 0 });
        spec::clear_emitter(em);
        STEP(cur, em);
        for k in 0..em.states.len {
            let nxt = em.states[k];
            let idx, is_new = spec::exact_insert(seen, nxt, head, em.actions[k], 0);
            if is_new && seen.states.len > max_states { return seen.states.len, false; }
            g_dst.push(idx as! u32);
            e_act.push(em.actions[k]);
            e_weight.push(spec::edge_weight(em, k));
        }
        head += 1;
    }
    g_off.push(g_dst.len);

    let ok = mdp_from_flat_edges(seen.states.len, n_init, g_off[..], g_dst[..], e_act[..], e_weight[..], out_mdp);
    return seen.states.len, ok;
}

// 95/5 1-line `@spec::model` probabilistic reachability wrapper (`PrismConfig {}`, `max_states = 65536`).
// Caller supplies trailing function values `STEP(s: const M&, em: spec::Emitter<M>&)` and `TARG(s: const M&) -> bool`.
fn prism_check_spec<M, STEP, TARG>(inits: const M[:], mode: PrismMode) -> PrismResult {
    return prism_check_spec_cfg(inits, mode, PrismConfig {}, 65536, STEP, TARG);
}

// Configurable `@spec::model` probabilistic reachability wrapper with explicit `PrismConfig` & `max_states`.
fn prism_check_spec_cfg<M, STEP, TARG>(inits: const M[:], mode: PrismMode,
                                       cfg: PrismConfig, max_states: i64) -> PrismResult {
    var m = MdpGraph {};
    var tg: u8[>..] = [];
    let _, ok = build_mdp_from_spec(inits, max_states, m, tg, STEP, TARG);
    if !ok { return PrismResult {}; }
    return prism_reach(m, tg[..], mode, cfg);
}
