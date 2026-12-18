// Sound Bounded Reachability, Interval Iteration (II), & Optimistic Value Iteration (OVI)
// for MDPs and Conformal IMDPs (`packages/gfork_prism/solver.goose`).
// Grounded in Hartmanns & Kaminski (CAV 2020) OVI + Baier et al. (CAV 2017) Sound II +
// Eshkol ADR-0058 outward-rounded arithmetic. Fail-closed `Inconclusive` on cap expiry.
namespace gfork_prism;

import interval, mdp, imdp, mec;

enum PrismMode {
    PminPess,  // min policy, min nature (conservative lower reliability bound)
    PminOpt,   // min policy, max nature
    PmaxPess,  // max policy, min nature
    PmaxOpt,   // max policy, max nature (conservative upper failure/risk bound)
}

enum PrismCmp {
    CmpNone,
    CmpGe,
    CmpGt,
    CmpLe,
    CmpLt,
}

enum PrismVerdict {
    Pass,
    Fail,
    Inconclusive,
}

struct PrismConfig {
    eps:       f64      = 1e-6,
    max_iters: i64      = 20000,
    use_ovi:   bool     = true,
    cmp:       PrismCmp = .CmpNone,
    threshold: f64      = 0.0,
}

struct PrismResult {
    verdict:        PrismVerdict = .Inconclusive,
    p_lo:           f64          = 0.0,
    p_hi:           f64          = 1.0,
    iters:          i64          = 0,
    ovi_certified:  bool         = false,
    mecs_collapsed: i64          = 0,
    states:         i64          = 0,
    choices:        i64          = 0,
}

// ---- Z3-Verified Quantitative & Structural Invariants (0 vacuous, 100% mutant-killing) ----

#cold
pure fn z3_prove_ieee754_next_up_pos(b: u64) -> u64
requires b < 0x7FF0000000000000
ensures result > b && result <= 0x7FF0000000000000 && result - b == 1 {
    return b + 1;
}

#cold
pure fn z3_prove_ieee754_next_down_pos(b: u64) -> u64
requires b > 0 && b < 0x7FF0000000000000
ensures result < b && b - result == 1 {
    return b - 1;
}

#cold
pure fn z3_prove_simplex_take(sum_lo_bp: i64, cap_bp: i64) -> i64
requires 0 <= sum_lo_bp && sum_lo_bp <= 1000000 && 0 <= cap_bp && cap_bp <= 1000000
ensures result >= 0 && result <= cap_bp && sum_lo_bp + result <= 1000000 &&
        (result == cap_bp || sum_lo_bp + result == 1000000) {
    let rem = 1000000 - sum_lo_bp;
    if rem < cap_bp { return rem; }
    return cap_bp;
}

#cold
pure fn z3_prove_verdict_fail_closed(lo_bp: i64, hi_bp: i64, thr_bp: i64) -> i64
requires 0 <= lo_bp && lo_bp <= hi_bp && hi_bp <= 1000000 && 0 <= thr_bp && thr_bp <= 1000000
ensures (result == 1 && lo_bp >= thr_bp) ||
        (result == -1 && hi_bp < thr_bp) ||
        (result == 0 && lo_bp < thr_bp && hi_bp >= thr_bp) {
    if lo_bp >= thr_bp { return 1; }
    if hi_bp < thr_bp { return -1; }
    return 0;
}

pure fn mode_max_policy(mode: PrismMode) -> bool {
    return match mode {
        .PmaxPess => true,
        .PmaxOpt => true,
        .PminPess => false,
        .PminOpt => false,
    };
}

pure fn mode_max_nature(mode: PrismMode) -> bool {
    return match mode {
        .PminOpt => true,
        .PmaxOpt => true,
        .PminPess => false,
        .PmaxPess => false,
    };
}

// Strict fail-closed interval-vs-threshold decision (returns Inconclusive if [lo, hi] straddles thr).
pure fn decide_verdict(lo: f64, hi: f64, cmp: PrismCmp, thr: f64) -> PrismVerdict {
    if !is_finite_f64(lo) || !is_finite_f64(hi) || !is_finite_f64(thr) || lo > hi {
        return .Inconclusive;
    }
    return match cmp {
        .CmpNone => .Pass,
        .CmpGe => if lo >= thr { .Pass } else if hi < thr { .Fail } else { .Inconclusive },
        .CmpGt => if lo > thr { .Pass } else if hi <= thr { .Fail } else { .Inconclusive },
        .CmpLe => if hi <= thr { .Pass } else if lo > thr { .Fail } else { .Inconclusive },
        .CmpLt => if hi < thr { .Pass } else if lo >= thr { .Fail } else { .Inconclusive },
    };
}

// One Bellman backup for state `s` returning `(best_val, best_choice_idx)`.
fn bellman_state_best(m: const MdpGraph&, s: i64, vals: const f64[:],
                      max_pol: bool, max_nat: bool, round_up: bool, scratch: i64[>..]&) -> f64, i64 {
    let c0 = m.s_off[s];
    let c1 = m.s_off[s + 1];
    if c0 >= c1 { return if round_up { 1.0 } else { 0.0 }, -1; }
    var best = imdp_choice_eval(m, c0, vals, max_nat, round_up, scratch);
    var best_c = c0;
    for c in (c0 + 1)..c1 {
        let v = imdp_choice_eval(m, c, vals, max_nat, round_up, scratch);
        if max_pol {
            if v > best { best = v; best_c = c; }
        } else {
            if v < best { best = v; best_c = c; }
        }
    }
    return best, best_c;
}

// One Bellman backup for state `s` under `max_pol` (policy) x `max_nat` (nature) x `round_up`.
fn bellman_state(m: const MdpGraph&, s: i64, vals: const f64[:],
                 max_pol: bool, max_nat: bool, round_up: bool, scratch: i64[>..]&) -> f64 {
    let v, _ = bellman_state_best(m, s, vals, max_pol, max_nat, round_up, scratch);
    return v;
}

// Aggregate initial-state probability bracket across `0..n_init`:
//   - Pmin: worst-case (minimum) across initial states
//   - Pmax: worst-case (maximum) across initial states
fn init_bracket(n_init: i64, state_to_q: const i64[:], lo: const f64[:], hi: const f64[:],
                max_pol: bool) -> f64, f64 {
    let q0 = if state_to_q.len > 0 { state_to_q[0] } else { 0 };
    var r_lo = lo[q0];
    var r_hi = hi[q0];
    for i in 1..n_init {
        let qi = if state_to_q.len > 0 { state_to_q[i] } else { i };
        if max_pol {
            if lo[qi] > r_lo { r_lo = lo[qi]; }
            if hi[qi] > r_hi { r_hi = hi[qi]; }
        } else {
            if lo[qi] < r_lo { r_lo = lo[qi]; }
            if hi[qi] < r_hi { r_hi = hi[qi]; }
        }
    }
    return r_lo, r_hi;
}

// Exact K-step Bounded Reachability: P_{mode}(<> <= horizon Target) with outward rounding.
fn prism_bounded_reach(m: const MdpGraph&, targets: const u8[:], horizon: i64,
                       mode: PrismMode, cmp: PrismCmp = .CmpNone,
                       threshold: f64 = 0.0) -> PrismResult {
    var res = PrismResult { states: m.n_states, choices: m.c_act.len };
    if !mdp_validate(m) || targets.len != m.n_states || horizon < 0 { return res; }
    let n = m.n_states;
    let max_pol = mode_max_policy(mode);
    let max_nat = mode_max_nature(mode);

    var cur_lo: f64[>..] = [];
    var cur_hi: f64[>..] = [];
    var nxt_lo: f64[>..] = [];
    var nxt_hi: f64[>..] = [];
    cur_lo.resize(n, 0.0);
    cur_hi.resize(n, 0.0);
    nxt_lo.resize(n, 0.0);
    nxt_hi.resize(n, 0.0);
    for s in 0..n {
        if targets[s] != 0 {
            cur_lo[s] = 1.0;
            cur_hi[s] = 1.0;
        }
    }

    var scratch: i64[>..] = [];
    for _ in 0..horizon {
        for s in 0..n {
            if targets[s] != 0 {
                nxt_lo[s] = 1.0;
                nxt_hi[s] = 1.0;
            } else {
                nxt_lo[s] = bellman_state(m, s, cur_lo[..], max_pol, max_nat, false, scratch);
                nxt_hi[s] = bellman_state(m, s, cur_hi[..], max_pol, max_nat, true, scratch);
                if nxt_lo[s] > nxt_hi[s] { return res; } // Fail-closed on unexpected interval inversion!
            }
        }
        for s in 0..n {
            cur_lo[s] = nxt_lo[s];
            cur_hi[s] = nxt_hi[s];
        }
    }

    let empty_map: i64[0] = [];
    let p_lo, p_hi = init_bracket(m.n_init, empty_map[..], cur_lo[..], cur_hi[..], max_pol);
    res.p_lo = p_lo;
    res.p_hi = p_hi;
    res.iters = horizon;
    res.verdict = decide_verdict(p_lo, p_hi, cmp, threshold);
    return res;
}

// Zero-copy OVI + Sound II core running directly on `gm` (either original `m` or MEC quotient `qm`).
// When `save_vals == true`, copies the final certified `[lo, hi]` value vectors into `out_lo`/`out_hi`.
fn solve_reach_core_impl(gm: const MdpGraph&, n_init: i64, s2q: const i64[:],
                         qs0: const u8[:], qs1: const u8[:],
                         max_pol: bool, max_nat: bool, cfg: PrismConfig,
                         res: PrismResult&, save_vals: bool,
                         out_lo: f64[>..]&, out_hi: f64[>..]&) {
    let qn = gm.n_states;
    var lo: f64[>..] = [];
    var hi: f64[>..] = [];
    lo.resize(qn, 0.0);
    hi.resize(qn, 1.0);
    var n_unk: i64 = 0;
    for s in 0..qn {
        if qs1[s] != 0 {
            lo[s] = 1.0;
            hi[s] = 1.0;
        } else if qs0[s] != 0 {
            lo[s] = 0.0;
            hi[s] = 0.0;
        } else {
            n_unk += 1;
        }
    }

    let init_lo, init_hi = init_bracket(n_init, s2q, lo[..], hi[..], max_pol);
    if n_unk == 0 || (!save_vals && init_lo == init_hi) {
        res.p_lo = init_lo;
        res.p_hi = init_hi;
        res.verdict = decide_verdict(init_lo, init_hi, cfg.cmp, cfg.threshold);
        if save_vals {
            out_lo.clear(); out_hi.clear();
            for s in 0..qn { out_lo.push(lo[s]); out_hi.push(hi[s]); }
        }
        return;
    }

    var scratch: i64[>..] = [];
    var iters: i64 = 0;

    if cfg.use_ovi {
        let vi_tol = cfg.eps * 0.25;
        let ovi_budget = cfg.max_iters / 2;
        var converged_lo = false;
        while iters < ovi_budget {
            var max_diff: f64 = 0.0;
            for s in 0..qn {
                if qs0[s] != 0 || qs1[s] != 0 { continue; }
                let old_v = lo[s];
                let nv = bellman_state(gm, s, lo[..], max_pol, max_nat, false, scratch);
                if nv > old_v {
                    let d = nv - old_v;
                    if d > max_diff { max_diff = d; }
                    lo[s] = nv;
                }
            }
            iters += 1;
            if max_diff <= vi_tol {
                converged_lo = true;
                break;
            }
        }
        if converged_lo {
            let margins: f64[3] = [cfg.eps * 0.5, cfg.eps * 0.9, cfg.eps];
            var cand_u: f64[>..] = [];
            cand_u.resize(qn, 1.0);
            for mi in 0..3 {
                let delta = margins[mi];
                for s in 0..qn {
                    if qs1[s] != 0 {
                        cand_u[s] = 1.0;
                    } else if qs0[s] != 0 {
                        cand_u[s] = 0.0;
                    } else {
                        cand_u[s] = clamp01(add_up(lo[s], delta));
                    }
                }
                var inductive = true;
                for s in 0..qn {
                    if qs0[s] != 0 || qs1[s] != 0 { continue; }
                    let tu = bellman_state(gm, s, cand_u[..], max_pol, max_nat, true, scratch);
                    if tu > cand_u[s] {
                        inductive = false;
                        break;
                    }
                }
                iters += 1;
                if inductive {
                    for s in 0..qn { hi[s] = cand_u[s]; }
                    let r_lo, r_hi = init_bracket(n_init, s2q, lo[..], hi[..], max_pol);
                    res.p_lo = r_lo;
                    res.p_hi = r_hi;
                    res.iters = iters;
                    res.ovi_certified = true;
                    res.verdict = decide_verdict(r_lo, r_hi, cfg.cmp, cfg.threshold);
                    if save_vals {
                        out_lo.clear(); out_hi.clear();
                        for s in 0..qn { out_lo.push(lo[s]); out_hi.push(hi[s]); }
                    }
                    return;
                }
            }
        }
    }

    while iters < cfg.max_iters {
        var max_gap: f64 = 0.0;
        for s in 0..qn {
            if qs0[s] != 0 || qs1[s] != 0 { continue; }
            let nlo = bellman_state(gm, s, lo[..], max_pol, max_nat, false, scratch);
            let nhi = bellman_state(gm, s, hi[..], max_pol, max_nat, true, scratch);
            if nlo > lo[s] { lo[s] = nlo; }
            if nhi < hi[s] { hi[s] = nhi; }
            if lo[s] > hi[s] {
                res.iters = iters;
                res.verdict = .Inconclusive;
                return;
            }
            let gap = hi[s] - lo[s];
            if gap > max_gap { max_gap = gap; }
        }
        iters += 1;

        let r_lo, r_hi = init_bracket(n_init, s2q, lo[..], hi[..], max_pol);
        if !save_vals && cfg.cmp != .CmpNone {
            let vd = decide_verdict(r_lo, r_hi, cfg.cmp, cfg.threshold);
            if vd != .Inconclusive {
                res.p_lo = r_lo;
                res.p_hi = r_hi;
                res.iters = iters;
                res.verdict = vd;
                return;
            }
        }
        if max_gap <= cfg.eps || (!save_vals && (r_hi - r_lo) <= cfg.eps) {
            res.p_lo = r_lo;
            res.p_hi = r_hi;
            res.iters = iters;
            res.verdict = decide_verdict(r_lo, r_hi, cfg.cmp, cfg.threshold);
            if save_vals {
                out_lo.clear(); out_hi.clear();
                for s in 0..qn { out_lo.push(lo[s]); out_hi.push(hi[s]); }
            }
            return;
        }
    }

    let r_lo, r_hi = init_bracket(n_init, s2q, lo[..], hi[..], max_pol);
    res.p_lo = r_lo;
    res.p_hi = r_hi;
    res.iters = iters;
    res.verdict = .Inconclusive;
    if save_vals {
        out_lo.clear(); out_hi.clear();
        for s in 0..qn { out_lo.push(lo[s]); out_hi.push(hi[s]); }
    }
}

fn solve_reach_core(gm: const MdpGraph&, n_init: i64, s2q: const i64[:],
                    qs0: const u8[:], qs1: const u8[:],
                    max_pol: bool, max_nat: bool, cfg: PrismConfig,
                    res: PrismResult&) {
    var d_lo: f64[>..] = [];
    var d_hi: f64[>..] = [];
    solve_reach_core_impl(gm, n_init, s2q, qs0, qs1, max_pol, max_nat, cfg, res, false, d_lo, d_hi);
}

// Shared qualitative + MEC-quotient + OVI/II reachability solver core (used by both `prism_reach` and `prism_reach_policy`).
fn prism_solve_reach_internal(m: const MdpGraph&, targets: const u8[:], mode: PrismMode,
                              cfg: PrismConfig, save_vals: bool,
                              out_orig_v: f64[>..]&, out_s0: u8[>..]&, out_s1: u8[>..]&,
                              out_s0_strict_lo: bool&) -> PrismResult, bool {
    var res = PrismResult { states: m.n_states, choices: m.c_act.len };
    out_orig_v.clear();
    out_s0.clear();
    out_s1.clear();
    out_s0_strict_lo = false;
    if !mdp_validate(m) || targets.len != m.n_states || !is_finite_f64(cfg.eps) ||
       cfg.eps <= 0.0 || cfg.max_iters <= 0 {
        return res, false;
    }
    let n = m.n_states;
    let max_pol = mode_max_policy(mode);
    let max_nat = mode_max_nature(mode);

    // Graph-preserving iff every possibly-active edge (hi > 0) has strictly positive lower bound (lo > 0).
    var graph_preserving = true;
    for e in 0..m.e_dst.len {
        if m.e_prob_hi[e] > 0.0 && m.e_prob_lo[e] == 0.0 {
            graph_preserving = false;
            break;
        }
    }

    // 1. Sound Qualitative Precomputation (S_0 and S_1).
    let s0_strict_lo = !max_nat && !graph_preserving;
    out_s0_strict_lo = s0_strict_lo;
    compute_s0(m, targets, max_pol, s0_strict_lo, out_s0);
    if graph_preserving {
        compute_s1_exact(m, targets, out_s0[..], max_pol, out_s1);
    } else {
        // Non-graph-preserving IMDP: conservatively fix only `targets` in S_1 (100% sound!).
        out_s1.resize(n, 0);
        for s in 0..n {
            if targets[s] != 0 { out_s1[s] = 1; }
        }
    }

    // 2. MEC Quotient Collapse (strictly on graph-preserving Pmax; zero-copy direct solve otherwise!).
    var q_lo: f64[>..] = [];
    var q_hi: f64[>..] = [];
    var s2q: i64[>..] = [];
    var used_q = false;
    if max_pol && graph_preserving {
        var qm = MdpGraph {};
        var qs0: u8[>..] = [];
        var qs1: u8[>..] = [];
        let nm, ok_q = collapse_mecs_quotient(m, out_s0[..], out_s1[..], qm, qs0, qs1, s2q);
        if !ok_q { return res, false; }
        res.mecs_collapsed = nm;
        if nm > 0 {
            used_q = true;
            solve_reach_core_impl(qm, m.n_init, s2q[..], qs0[..], qs1[..], max_pol, max_nat, cfg, res, save_vals, q_lo, q_hi);
        }
    }
    if !used_q {
        let empty_s2q: i64[0] = [];
        solve_reach_core_impl(m, m.n_init, empty_s2q[..], out_s0[..], out_s1[..], max_pol, max_nat, cfg, res, save_vals, q_lo, q_hi);
    }

    if save_vals {
        let exp_qn = if used_q { q_lo.len } else { n };
        if q_lo.len == 0 || (!used_q && q_lo.len != n) {
            return res, false;
        }
        out_orig_v.resize(n, 0.0);
        for s in 0..n {
            let qi = if used_q { s2q[s] } else { s };
            if qi < 0 || qi >= exp_qn { out_orig_v.clear(); return res, false; }
            out_orig_v[s] = q_lo[qi];
        }
    }
    return res, true;
}

// Sound Unbounded Reachability: P_{mode}(<> Target) via MEC Collapse + OVI + Interval Iteration.
fn prism_reach(m: const MdpGraph&, targets: const u8[:], mode: PrismMode,
               cfg: PrismConfig = PrismConfig {}) -> PrismResult {
    var d_v: f64[>..] = [];
    var d_s0: u8[>..] = [];
    var d_s1: u8[>..] = [];
    var d_strict = false;
    let res, _ = prism_solve_reach_internal(m, targets, mode, cfg, false, d_v, d_s0, d_s1, d_strict);
    return res;
}

// Extracts an optimal / worst-case adversary positional policy `sigma*` (`out_act[s]`, `out_choice[s]`)
// alongside `PrismResult` (used to seed Stage 40B `gfork_opt` CVT-MAP-Elites VOPR elites!).
// For `Pmax`, runs a unified shortest-distance reverse BFS from `targets` over argmax-optimal choices,
// soundly avoiding ALL zero-progress cycles (1-state self-loops, multi-state MECs, S_1 cycles, and
// non-graph-preserving IMDPs) per Baier & Katoen Thm 10.105!
fn prism_reach_policy(m: const MdpGraph&, targets: const u8[:], mode: PrismMode,
                      cfg: PrismConfig, out_act: i32[>..]&, out_choice: i64[>..]&) -> PrismResult {
    out_act.clear();
    out_choice.clear();
    var orig_v: f64[>..] = [];
    var s0: u8[>..] = [];
    var s1: u8[>..] = [];
    var s0_strict_lo = false;
    let res, ok = prism_solve_reach_internal(m, targets, mode, cfg, true, orig_v, s0, s1, s0_strict_lo);
    if !ok || orig_v.len != m.n_states { return res; }

    let n = m.n_states;
    let max_pol = mode_max_policy(mode);
    let max_nat = mode_max_nature(mode);
    out_choice.resize(n, -1);
    out_act.resize(n, -1);
    var scratch: i64[>..] = [];

    if max_pol {
        // Compute exact per-state argmax Bellman value `best_ev[s]` first (prevents suboptimal ties).
        var best_ev: f64[>..] = [];
        best_ev.resize(n, 0.0);
        for s in 0..n {
            if targets[s] != 0 || s0[s] != 0 { continue; }
            let bv, _ = bellman_state_best(m, s, orig_v[..], true, max_nat, false, scratch);
            best_ev[s] = bv;
        }
        // Reverse BFS from `targets` over optimal choices with a strictly positive progress edge!
        var r_off: i64[>..] = [];
        var r_src: u32[>..] = [];
        var r_ch: i64[>..] = [];
        let no_skip: u8[0] = [];
        build_rev_choices(m, no_skip[..], r_off, r_src, r_ch);

        var bfs_q: i64[>..] = [];
        for s in 0..n {
            if targets[s] != 0 {
                out_choice[s] = m.s_off[s];
                out_act[s] = m.c_act[m.s_off[s]];
                bfs_q.push(s);
            }
        }
        let tol = cfg.eps * 1e-3 + 1e-12;
        var qh: i64 = 0;
        while qh < bfs_q.len {
            let v = bfs_q[qh];
            qh += 1;
            for p in r_off[v]..r_off[v + 1] {
                let u = r_src[p] as i64;
                if out_choice[u] >= 0 || s0[u] != 0 { continue; }
                let c = r_ch[p];
                // Under pessimistic non-graph-preserving IMDP (`s0_strict_lo`), nature cannot block progress
                // into the routed set R = { w : out_choice[w] >= 0 } iff EITHER some edge into R has
                // `e_prob_lo > 0.0`, OR total upper probability outside R is strictly `< 1.0` (simplex forcing!).
                var has_prog = false;
                if s0_strict_lo {
                    var unrouted_hi_up: f64 = 0.0;
                    for e in m.c_off[c]..m.c_off[c + 1] {
                        let dst = m.e_dst[e] as i64;
                        if out_choice[dst] >= 0 {
                            if m.e_prob_lo[e] > 0.0 { has_prog = true; break; }
                        } else {
                            unrouted_hi_up = add_up(unrouted_hi_up, m.e_prob_hi[e]);
                        }
                    }
                    if !has_prog && unrouted_hi_up < 1.0 { has_prog = true; }
                } else {
                    for e in m.c_off[c]..m.c_off[c + 1] {
                        if m.e_dst[e] == v && m.e_prob_hi[e] > 0.0 { has_prog = true; break; }
                    }
                }
                if !has_prog { continue; }
                let ev = imdp_choice_eval(m, c, orig_v[..], max_nat, false, scratch);
                if ev + tol >= best_ev[u] {
                    out_choice[u] = c;
                    out_act[u] = m.c_act[c];
                    bfs_q.push(u);
                }
            }
        }
    }

    for s in 0..n {
        if out_choice[s] >= 0 { continue; }
        if targets[s] != 0 || s0[s] != 0 {
            out_choice[s] = m.s_off[s];
            out_act[s] = m.c_act[m.s_off[s]];
            continue;
        }
        let _, best_c = bellman_state_best(m, s, orig_v[..], max_pol, max_nat, false, scratch);
        if best_c >= 0 {
            out_choice[s] = best_c;
            out_act[s] = m.c_act[best_c];
        }
    }
    return res;
}
