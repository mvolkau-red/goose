// Stage 50A-2 (`CP-186c` + `CP-191`): TLA+ -> Certified Outward-Rounded IMDP Bridge (`packages/gfork_tla/imdp.goose`).
// Parses `\* @prob_range <Action> [p_lo, p_hi]` and `\* @prob_conformal <Action> <k>/<n> <alpha>`
// annotations from a TLA+ spec, extracts the exact state transition graph via `tlc --dump-graph dot`,
// builds a certified `gfork_prism::MdpGraph`, and runs `par simd for` outward-rounded IMDP reachability!
namespace gfork_tla;

import std, os, proc, json, csr, core, gfork_prism;

struct ProbRangeRule {
    act_idx: i64 = -1,
    p_lo:    f64 = 0.0,
    p_hi:    f64 = 1.0,
}

fn imdp_trim(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n') { b -= 1; }
    return s[a..b];
}

// Parse `\* @prob_range ActName [lo, hi]` and `\* @prob_conformal ActName k/n alpha` from TLA+ text.
fn parse_prob_annotations(src: const u8[:], pool: csr::CsrBytes&, rules: ProbRangeRule[>..]&) {
    rules.clear();
    var pos: i64 = 0;
    while pos < src.len {
        let rel = find_byte(src[pos..], '\n');
        let eol = if rel < 0 { src.len } else { pos + rel };
        let ln = imdp_trim(src[pos..eol]);
        pos = if eol < src.len { eol + 1 } else { eol };

        let p_rng = find_bytes(ln, "@prob_range");
        if p_rng >= 0 {
            let rest = imdp_trim(ln[p_rng + 11..]);
            let lb = find_byte(rest, '[');
            let rb = find_byte(rest, ']');
            if lb > 0 && rb > lb {
                let act = imdp_trim(rest[..lb]);
                let body = imdp_trim(rest[lb + 1..rb]);
                let cm = find_byte(body, ',');
                if act.len > 0 && cm > 0 {
                    let lo, ok1 = parse_flt(imdp_trim(body[..cm]));
                    let hi, ok2 = parse_flt(imdp_trim(body[cm + 1..]));
                    if ok1 && ok2 && lo >= 0.0 && hi <= 1.0 && lo <= hi {
                        let aidx = csr::csr_push(pool, act);
                        rules.push(ProbRangeRule { act_idx: aidx, p_lo: lo, p_hi: hi });
                    }
                }
            }
            continue;
        }
        let p_cf = find_bytes(ln, "@prob_conformal");
        if p_cf >= 0 {
            let rest = imdp_trim(ln[p_cf + 15..]);
            let sp1 = find_byte(rest, ' ');
            if sp1 > 0 {
                let act = imdp_trim(rest[..sp1]);
                let r2 = imdp_trim(rest[sp1 + 1..]);
                let sl = find_byte(r2, '/');
                let sp2 = find_byte(r2, ' ');
                if sl > 0 && sp2 > sl {
                    let kh, okk = parse_int(imdp_trim(r2[..sl]));
                    let nt, okn = parse_int(imdp_trim(r2[sl + 1..sp2]));
                    let al, oka = parse_flt(imdp_trim(r2[sp2 + 1..]));
                    if okk && okn && oka && nt > 0 && kh >= 0 && kh <= nt && al > 0.0 && al < 1.0 && (al == al) {
                        let iv = gfork_prism::conformal_prob_interval(kh, nt, al);
                        let aidx = csr::csr_push(pool, act);
                        rules.push(ProbRangeRule { act_idx: aidx, p_lo: iv.lo, p_hi: iv.hi });
                    }
                }
            }
        }
    }
}

fn find_prob_rule(pool: const csr::CsrBytes&, rules: const ProbRangeRule[:], act: const u8[:]) -> f64, f64, bool {
    for r in rules {
        if csr::csr_get(pool, r.act_idx) == act { return r.p_lo, r.p_hi, true; }
    }
    return 0.0, 1.0, false;
}

// Parse DOT graph output from `tlc --dump-graph dot` into a certified `gfork_prism::MdpGraph`
// and target-state bitmap (matching `target_substr` in node labels).
fn build_imdp_from_dot(dot: const u8[:], pool: const csr::CsrBytes&, rules: const ProbRangeRule[:],
                       target_substr: const u8[:], m: gfork_prism::MdpGraph&, targets: u8[>..]&) -> bool {
    // 1. Collect node IDs (`s0`, `s1`, ...) and target matches from DOT node declarations `sN [label="..."];`
    var max_id: i64 = -1;
    var edge_src: i64[>..] = [];
    var edge_dst: i64[>..] = [];
    var edge_lo:  f64[>..] = [];
    var edge_hi:  f64[>..] = [];
    var edge_has_prob: u8[>..] = [];
    var tgt_ids: i64[>..] = [];

    var pos: i64 = 0;
    while pos < dot.len {
        let rel = find_byte(dot[pos..], '\n');
        let eol = if rel < 0 { dot.len } else { pos + rel };
        let ln = imdp_trim(dot[pos..eol]);
        pos = if eol < dot.len { eol + 1 } else { eol };
        if ln.len < 2 || ln[0] != 's' { continue; }
        let arr = find_bytes(ln, "->");
        if arr > 0 {
            let lhs = imdp_trim(ln[1..arr]);
            let rhs0 = imdp_trim(ln[arr + 2..]);
            var r_end: i64 = 0;
            if r_end < rhs0.len && rhs0[r_end] == 's' { r_end += 1; }
            let d_start = r_end;
            while r_end < rhs0.len && rhs0[r_end] >= '0' && rhs0[r_end] <= '9' { r_end += 1; }
            let u, ok1 = parse_int(lhs);
            let v, ok2 = parse_int(rhs0[d_start..r_end]);
            if ok1 && ok2 && u >= 0 && v >= 0 {
                if u > 2000000 || v > 2000000 { return false; }
                if u > max_id { max_id = u; }
                if v > max_id { max_id = v; }
                var plo: f64 = 1.0;
                var phi: f64 = 1.0;
                var hp: u8 = 0;
                let lp = find_bytes(ln, "label=\"");
                if lp >= 0 {
                    let s0 = lp + 7;
                    let q1 = find_byte(ln[s0..], '"');
                    if q1 > 0 {
                        let lbl = ln[s0..s0 + q1];
                        let rl, rh, ok_r = find_prob_rule(pool, rules, lbl);
                        if ok_r { plo = rl; phi = rh; hp = 1; }
                    }
                }
                edge_src.push(u);
                edge_dst.push(v);
                edge_lo.push(plo);
                edge_hi.push(phi);
                edge_has_prob.push(hp);
            }
        } else {
            var e_end: i64 = 1;
            while e_end < ln.len && ln[e_end] >= '0' && ln[e_end] <= '9' { e_end += 1; }
            let uid, oku = parse_int(ln[1..e_end]);
            if oku && uid >= 0 {
                if uid > 2000000 { return false; }
                if uid > max_id { max_id = uid; }
                if target_substr.len > 0 && find_bytes(ln, target_substr) >= 0 {
                    tgt_ids.push(uid);
                }
            }
        }
    }
    let n = max_id + 1;
    if n <= 0 { return false; }
    targets.clear();
    targets.resize(n, 0);
    for tid in tgt_ids { if tid >= 0 && tid < n { targets[tid] = 1; } }

    // 53B-VERIF-UNIFY: Single strictly O(V + E) CSR bucket build for both deterministic & probabilistic graphs!
    let ne = edge_src.len;
    var g_off: i64[>..] = [];
    g_off.resize(n + 1, 0);
    for ei in 0..ne { g_off[edge_src[ei] + 1] += 1; }
    for s in 0..n { g_off[s + 1] += g_off[s]; }
    var g_fill: i64[>..] = [];
    g_fill.resize(n, 0);
    for s in 0..n { g_fill[s] = g_off[s]; }
    var g_ord: i64[>..] = [];
    g_ord.resize(ne, 0);
    for ei in 0..ne {
        let s = edge_src[ei];
        g_ord[g_fill[s]] = ei;
        g_fill[s] += 1;
    }

    gfork_prism::mdp_reset(m, n, 1);
    var pdsts: u32[>..] = [];
    var plos:  f64[>..] = [];
    var phis:  f64[>..] = [];
    for s in 0..n {
        gfork_prism::mdp_begin_state(m);
        pdsts.clear(); plos.clear(); phis.clear();
        var added_any = false;
        for p in g_off[s]..g_off[s + 1] {
            let ei = g_ord[p];
            if edge_has_prob[ei] != 0 {
                pdsts.push(edge_dst[ei] as! u32);
                plos.push(edge_lo[ei]);
                phis.push(edge_hi[ei]);
            } else {
                let d1: u32[1] = [edge_dst[ei] as! u32];
                let p1: f64[1] = [1.0];
                gfork_prism::mdp_add_choice_exact(m, ei as! i32, d1[..], p1[..]);
                added_any = true;
            }
        }
        if pdsts.len > 0 {
            var sum_lo: f64 = 0.0;
            var sum_hi: f64 = 0.0;
            for k in 0..pdsts.len {
                sum_lo = gfork_prism::add_dn(sum_lo, plos[k]);
                sum_hi = gfork_prism::add_up(sum_hi, phis[k]);
            }
            if sum_hi < 1.0 {
                let r_lo0 = gfork_prism::sub_dn(1.0, sum_hi);
                let r_hi0 = gfork_prism::sub_up(1.0, sum_lo);
                pdsts.push(s as! u32);
                plos.push(if r_lo0 > 0.0 { r_lo0 } else { 0.0 });
                phis.push(if r_hi0 > 1.0 { 1.0 } else if r_hi0 > 0.0 { r_hi0 } else { 0.0 });
            }
            gfork_prism::mdp_add_choice_imdp(m, 0, pdsts[..], plos[..], phis[..]);
            added_any = true;
        }
        if !added_any {
            let d0: u32[1] = [s as! u32];
            let p0: f64[1] = [1.0];
            gfork_prism::mdp_add_choice_exact(m, 0, d0[..], p0[..]);
        }
    }
    gfork_prism::mdp_finalize(m);
    return gfork_prism::mdp_validate(m);
}

// Shared helper loading a TLA+ spec + `@prob_range`/`@prob_conformal` annotations into a certified `MdpGraph`.
fn load_tla_imdp(spec: const u8[:], cfg: const u8[:], target_substr: const u8[:],
                 m: gfork_prism::MdpGraph&, targets: u8[>..]&,
                 tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    let t = resolve_target(spec, cfg);
    if t.err.len > 0 { return 2, copy(t.err); }
    var spec_src: u8[>..] = [];
    if !read_file(t.spec, spec_src) { return 2, str("cannot read ", t.spec); }
    var pool = csr::CsrBytes {};
    var rules: ProbRangeRule[>..] = [];
    parse_prob_annotations(spec_src[..], pool, rules);
    let rc_g, dot = dump_graph(t.spec, t.cfg, "dot", tlc_bin, timeout_ms);
    if rc_g != 0 { return rc_g, dot; }
    if !build_imdp_from_dot(dot[..], pool, rules[..], target_substr, m, targets) {
        return 2, "tla imdp: failed to construct certified IMDP from TLA+ state graph";
    }
    return 0, "";
}

// Run certified outward-rounded IMDP reachability on a TLA+ spec with `@prob_range` / `@prob_conformal`.
fn tla_imdp_check(spec: const u8[:], cfg: const u8[:], target_substr: const u8[:],
                  mode: gfork_prism::PrismMode, threshold: f64, cmp: gfork_prism::PrismCmp,
                  tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, u8[] {
    var m = gfork_prism::MdpGraph {};
    var targets: u8[>..] = [];
    let rc_l, err_l = load_tla_imdp(spec, cfg, target_substr, m, targets, tlc_bin, timeout_ms);
    if rc_l != 0 { return rc_l, err_l; }
    let pcfg = gfork_prism::PrismConfig { cmp: cmp, threshold: threshold, eps: 1e-6, max_iters: 20000, use_ovi: true };
    let res = gfork_prism::prism_reach(m, targets[..], mode, pcfg);
    var out: u8[>..] = [];
    let vs: const u8[:] = match res.verdict { .Pass => "PASS", .Fail => "FAIL", .Inconclusive => "INCONCLUSIVE" };
    format(out, "{\"verdict\":\"", vs, "\",\"p_lo\":", res.p_lo, ",\"p_hi\":", res.p_hi,
           ",\"states\":", res.states, ",\"choices\":", res.choices,
           ",\"iters\":", res.iters, ",\"ovi_certified\":", if res.ovi_certified { "true" } else { "false" }, "}");
    return if res.verdict == .Pass { 0 } else if res.verdict == .Fail { 1 } else { 3 }, out[..];
}

// 53B-VERIF-UNIFY: Extract worst-case TLA+ IMDP adversary policy directly for `gfork_opt::falsify_campaign_seed_policy`!
// Populates `out_policy_acts` (`state -> optimal action_id`) and returns `(rc, max_act_id, reach_result)`.
fn tla_imdp_policy_seed(spec: const u8[:], cfg: const u8[:], target_substr: const u8[:],
                        mode: gfork_prism::PrismMode, out_policy_acts: i32[>..]&,
                        tlc_bin: const u8[:] = "", timeout_ms: i64 = 0) -> i64, i32, gfork_prism::PrismResult {
    out_policy_acts.clear();
    var m = gfork_prism::MdpGraph {};
    var targets: u8[>..] = [];
    let rc_l, _ = load_tla_imdp(spec, cfg, target_substr, m, targets, tlc_bin, timeout_ms);
    if rc_l != 0 { return rc_l, 0, gfork_prism::PrismResult {}; }
    var out_ch: i64[>..] = [];
    let pcfg = gfork_prism::PrismConfig { eps: 1e-6, max_iters: 20000, use_ovi: true, .. };
    let res = gfork_prism::prism_reach_policy(m, targets[..], mode, pcfg, out_policy_acts, out_ch);
    var max_act: i32 = 1;
    for a in out_policy_acts { if a > max_act { max_act = a; } }
    return 0, max_act, res;
}
