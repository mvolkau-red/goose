// Sound Maximal End Component (MEC) Decomposition, Quotient Collapse & Qualitative
// Precomputation (`Prob0` / `Prob1`) for MDPs & IMDPs (`packages/gfork_prism/mec.goose`).
// Zero recursion (iterative Tarjan SCC), eliminating Haddad-Monmege / Baier CAV '17 cycles.
namespace gfork_prism;

import interval, mdp;

// Builds reverse choice-edge CSR over all `hi > 0` transitions, skipping states in `skip_mask`.
fn build_rev_choices(m: const MdpGraph&, skip_mask: const u8[:],
                     r_off: i64[>..]&, r_src: u32[>..]&, r_ch: i64[>..]&) {
    let n = m.n_states;
    let has_skip = skip_mask.len > 0;
    r_off.clear();
    r_off.resize(n + 1, 0);
    for s in 0..n {
        if has_skip && skip_mask[s] != 0 { continue; }
        for c in m.s_off[s]..m.s_off[s + 1] {
            for e in m.c_off[c]..m.c_off[c + 1] {
                if m.e_prob_hi[e] > 0.0 {
                    r_off[m.e_dst[e] + 1] += 1;
                }
            }
        }
    }
    for s in 0..n { r_off[s + 1] += r_off[s]; }
    let tot = r_off[n];
    r_src.clear();
    r_ch.clear();
    r_src.resize(tot, 0);
    r_ch.resize(tot, 0);
    var cur: i64[>..] = [];
    cur.resize(n, 0);
    for s in 0..n { cur[s] = r_off[s]; }
    for s in 0..n {
        if has_skip && skip_mask[s] != 0 { continue; }
        for c in m.s_off[s]..m.s_off[s + 1] {
            for e in m.c_off[c]..m.c_off[c + 1] {
                if m.e_prob_hi[e] > 0.0 {
                    let v = m.e_dst[e];
                    let p = cur[v];
                    cur[v] = p + 1;
                    r_src[p] = s as! u32;
                    r_ch[p] = c;
                }
            }
        }
    }
}

// Qualitative Prob0E / Prob0A (provable subset of { s : P*(s) == 0 }):
//   - `for_pmax = true`  (Prob0A): states from which NO policy can reach target.
//   - `for_pmax = false` (Prob0E): states from which SOME policy stays outside target forever.
// When `strict_lo_reach` (non-graph-preserving pessimistic IMDP), a choice `c` is forced into
// `can_reach` iff EITHER some edge into `can_reach` has `lo > 0` OR `sum_dn(hi outside can_reach) < 1.0`.
// Because `add_dn` rounds down, `can_reach` is always a sound superset of { s : P*(s) > 0 }, so
// `out_s0` is always a sound subset of { s : P*(s) == 0 }.
fn compute_s0(m: const MdpGraph&, targets: const u8[:], for_pmax: bool,
              strict_lo_reach: bool, out_s0: u8[>..]&) {
    let n = m.n_states;
    out_s0.clear();
    out_s0.resize(n, 0);

    let no_skip: u8[0] = [];
    var r_off: i64[>..] = [];
    var r_src: u32[>..] = [];
    var r_ch: i64[>..] = [];
    build_rev_choices(m, no_skip[..], r_off, r_src, r_ch);

    var can_reach: u8[>..] = [];
    can_reach.resize(n, 0);
    var q: i64[>..] = [];
    for s in 0..n {
        if targets[s] != 0 {
            can_reach[s] = 1;
            q.push(s);
        }
    }

    let nc = m.c_act.len;
    var ch_hit: u8[>..] = [];
    ch_hit.resize(nc, 0);
    var rem_ch: i64[>..] = [];
    rem_ch.resize(n, 0);
    for s in 0..n {
        rem_ch[s] = if for_pmax { 1 } else { m.s_off[s + 1] - m.s_off[s] };
    }
    var qh: i64 = 0;
    while qh < q.len {
        let v = q[qh];
        qh += 1;
        for p in r_off[v]..r_off[v + 1] {
            let c = r_ch[p];
            if ch_hit[c] != 0 { continue; }
            var forced = true;
            if strict_lo_reach {
                forced = false;
                var out_hi_dn: f64 = 0.0;
                for e in m.c_off[c]..m.c_off[c + 1] {
                    if can_reach[m.e_dst[e]] != 0 {
                        if m.e_prob_lo[e] > 0.0 { forced = true; break; }
                    } else {
                        out_hi_dn = add_dn(out_hi_dn, m.e_prob_hi[e]);
                    }
                }
                if !forced && out_hi_dn < 1.0 { forced = true; }
            }
            if forced {
                ch_hit[c] = 1;
                let u = r_src[p];
                if can_reach[u] == 0 {
                    rem_ch[u] -= 1;
                    if rem_ch[u] == 0 {
                        can_reach[u] = 1;
                        q.push(u);
                    }
                }
            }
        }
    }

    for s in 0..n {
        if can_reach[s] == 0 { out_s0[s] = 1; }
    }
}

// Qualitative Prob1 for exact MDPs / strict-support IMDPs:
//   - `for_pmax = true`  (Prob1E): exists policy reaching target with prob 1
//   - `for_pmax = false` (Prob1A): forall policies reach target with prob 1
// Only called when every edge with hi > 0 also has lo > 0 (or conservative subset: targets only).
fn compute_s1_exact(m: const MdpGraph&, targets: const u8[:], s0: const u8[:],
                    for_pmax: bool, out_s1: u8[>..]&) {
    let n = m.n_states;
    out_s1.clear();
    out_s1.resize(n, 0);
    for s in 0..n {
        if targets[s] != 0 { out_s1[s] = 1; }
    }
    if !for_pmax {
        // Prob1A (Baier-Katoen Alg. 46): s in Prob1A iff NO policy can reach S_0(Prob0E) with >0 prob.
        var bad: u8[>..] = [];
        bad.resize(n, 0);
        var q: i64[>..] = [];
        for s in 0..n {
            if s0[s] != 0 {
                bad[s] = 1;
                q.push(s);
            }
        }
        var r_off: i64[>..] = [];
        var r_src: u32[>..] = [];
        var r_ch: i64[>..] = [];
        build_rev_choices(m, targets, r_off, r_src, r_ch);
        var qh: i64 = 0;
        while qh < q.len {
            let v = q[qh];
            qh += 1;
            for p in r_off[v]..r_off[v + 1] {
                let u = r_src[p] as i64;
                if bad[u] == 0 && targets[u] == 0 {
                    bad[u] = 1;
                    q.push(u);
                }
            }
        }
        for s in 0..n {
            if bad[s] == 0 { out_s1[s] = 1; }
        }
        return;
    }

    // Prob1E (Baier-Katoen Alg. 46): greatest fixpoint R of states that can reach target using
    // ONLY choices staying inside R. Inner reachability uses O(V + E) backward BFS over `r_off`.
    let no_skip: u8[0] = [];
    var r_off: i64[>..] = [];
    var r_src: u32[>..] = [];
    var r_ch: i64[>..] = [];
    build_rev_choices(m, no_skip[..], r_off, r_src, r_ch);

    var in_r: u8[>..] = [];
    in_r.resize(n, 0);
    for s in 0..n {
        if s0[s] == 0 { in_r[s] = 1; }
    }
    var ch_in_r: u8[>..] = [];
    ch_in_r.resize(m.c_act.len, 1);
    var reach: u8[>..] = [];
    reach.resize(n, 0);
    var q: i64[>..] = [];

    var changed = true;
    while changed {
        changed = false;
        for s in 0..n {
            if in_r[s] == 0 { continue; }
            for c in m.s_off[s]..m.s_off[s + 1] {
                if ch_in_r[c] == 0 { continue; }
                for e in m.c_off[c]..m.c_off[c + 1] {
                    if m.e_prob_hi[e] > 0.0 && in_r[m.e_dst[e]] == 0 {
                        ch_in_r[c] = 0;
                        break;
                    }
                }
            }
        }
        for s in 0..n { reach[s] = 0; }
        q.clear();
        for s in 0..n {
            if in_r[s] != 0 && targets[s] != 0 {
                reach[s] = 1;
                q.push(s);
            }
        }
        var qh: i64 = 0;
        while qh < q.len {
            let v = q[qh];
            qh += 1;
            for p in r_off[v]..r_off[v + 1] {
                let c = r_ch[p];
                if ch_in_r[c] == 0 { continue; }
                let u = r_src[p] as i64;
                if in_r[u] != 0 && reach[u] == 0 {
                    reach[u] = 1;
                    q.push(u);
                }
            }
        }
        for s in 0..n {
            if in_r[s] != 0 && reach[s] == 0 {
                in_r[s] = 0;
                changed = true;
            }
        }
    }
    for s in 0..n {
        if in_r[s] != 0 { out_s1[s] = 1; }
    }
}

// Iterative Tarjan SCC over active states (`alive_s[s] != 0`) and active choices (`alive_c[c] != 0`).
// Outputs component ID `comp[s]` (-1 if dead) and total component count.
fn tarjan_scc_active(m: const MdpGraph&, alive_s: const u8[:], alive_c: const u8[:],
                     comp: i64[>..]&) -> i64 {
    let n = m.n_states;
    comp.clear();
    comp.resize(n, -1);
    var disc: i64[>..] = [];
    var low: i64[>..] = [];
    var on_stk: u8[>..] = [];
    disc.resize(n, -1);
    low.resize(n, 0);
    on_stk.resize(n, 0);

    var t_stk: i64[>..] = [];
    var dfs_s: i64[>..] = [];
    var dfs_c: i64[>..] = [];
    var dfs_e: i64[>..] = [];
    var timer: i64 = 0;
    var n_comp: i64 = 0;

    for root in 0..n {
        if alive_s[root] == 0 || disc[root] >= 0 { continue; }
        disc[root] = timer;
        low[root] = timer;
        timer += 1;
        t_stk.push(root);
        on_stk[root] = 1;
        dfs_s.push(root);
        dfs_c.push(m.s_off[root]);
        dfs_e.push(if m.s_off[root] < m.s_off[root + 1] { m.c_off[m.s_off[root]] } else { 0 });

        while dfs_s.len > 0 {
            let top = dfs_s.len - 1;
            let u = dfs_s[top];
            var ci = dfs_c[top];
            var ei = dfs_e[top];
            let c_end = m.s_off[u + 1];
            var pushed = false;

            while ci < c_end {
                if alive_c[ci] == 0 {
                    ci += 1;
                    if ci < c_end { ei = m.c_off[ci]; }
                    continue;
                }
                let e_end = m.c_off[ci + 1];
                while ei < e_end {
                    let e = ei;
                    ei += 1;
                    if m.e_prob_hi[e] <= 0.0 { continue; }
                    let v = m.e_dst[e] as i64;
                    if alive_s[v] == 0 { continue; }
                    if disc[v] < 0 {
                        dfs_c[top] = ci;
                        dfs_e[top] = ei;
                        disc[v] = timer;
                        low[v] = timer;
                        timer += 1;
                        t_stk.push(v);
                        on_stk[v] = 1;
                        dfs_s.push(v);
                        dfs_c.push(m.s_off[v]);
                        dfs_e.push(if m.s_off[v] < m.s_off[v + 1] { m.c_off[m.s_off[v]] } else { 0 });
                        pushed = true;
                        break;
                    } else if on_stk[v] != 0 {
                        if disc[v] < low[u] { low[u] = disc[v]; }
                    }
                }
                if pushed { break; }
                ci += 1;
                if ci < c_end { ei = m.c_off[ci]; }
            }

            if !pushed {
                dfs_s.pop();
                dfs_c.pop();
                dfs_e.pop();
                if low[u] == disc[u] {
                    while t_stk.len > 0 {
                        let w = t_stk.pop();
                        on_stk[w] = 0;
                        comp[w] = n_comp;
                        if w == u { break; }
                    }
                    n_comp += 1;
                }
                if dfs_s.len > 0 {
                    let p = dfs_s[dfs_s.len - 1];
                    if low[u] < low[p] { low[p] = low[u]; }
                }
            }
        }
    }
    return n_comp;
}

// Maximal End Component (MEC) decomposition on non-fixed states (`fixed[s] == 0`).
// Outputs `mec_id[s]` (>= 0 for each state belonging to a non-trivial or self-loop MEC, -1 otherwise)
// and returns the number of MECs found.
fn find_mecs(m: const MdpGraph&, fixed: const u8[:], mec_id: i64[>..]&) -> i64 {
    let n = m.n_states;
    let nc = m.c_act.len;
    mec_id.clear();
    mec_id.resize(n, -1);

    var alive_s: u8[>..] = [];
    var alive_c: u8[>..] = [];
    alive_s.resize(n, 0);
    alive_c.resize(nc, 0);
    for s in 0..n {
        if fixed[s] == 0 {
            alive_s[s] = 1;
            for c in m.s_off[s]..m.s_off[s + 1] {
                var stays = true;
                for e in m.c_off[c]..m.c_off[c + 1] {
                    if m.e_prob_hi[e] > 0.0 && fixed[m.e_dst[e] as i64] != 0 {
                        stays = false;
                        break;
                    }
                }
                if stays { alive_c[c] = 1; }
            }
        }
    }

    var comp: i64[>..] = [];
    var changed = true;
    while changed {
        changed = false;
        // Drop states with 0 remaining internal choices (attractor pruning).
        var attr = true;
        while attr {
            attr = false;
            for s in 0..n {
                if alive_s[s] == 0 { continue; }
                var has_c = false;
                for c in m.s_off[s]..m.s_off[s + 1] {
                    if alive_c[c] != 0 {
                        var ok = true;
                        for e in m.c_off[c]..m.c_off[c + 1] {
                            if m.e_prob_hi[e] > 0.0 && alive_s[m.e_dst[e] as i64] == 0 {
                                ok = false;
                                break;
                            }
                        }
                        if !ok {
                            alive_c[c] = 0;
                            changed = true;
                            attr = true;
                        } else {
                            has_c = true;
                        }
                    }
                }
                if !has_c {
                    alive_s[s] = 0;
                    changed = true;
                    attr = true;
                }
            }
        }

        let _ = tarjan_scc_active(m, alive_s[..], alive_c[..], comp);
        for s in 0..n {
            if alive_s[s] == 0 { continue; }
            let my_c = comp[s];
            for c in m.s_off[s]..m.s_off[s + 1] {
                if alive_c[c] == 0 { continue; }
                var stays_in_scc = true;
                for e in m.c_off[c]..m.c_off[c + 1] {
                    if m.e_prob_hi[e] > 0.0 && comp[m.e_dst[e] as i64] != my_c {
                        stays_in_scc = false;
                        break;
                    }
                }
                if !stays_in_scc {
                    alive_c[c] = 0;
                    changed = true;
                }
            }
        }
    }

    // Remaining SCCs with >= 1 active choice are exact Maximal End Components!
    let n_comp = tarjan_scc_active(m, alive_s[..], alive_c[..], comp);
    var remap: i64[>..] = [];
    remap.resize(n_comp, -1);
    var n_mecs: i64 = 0;
    for s in 0..n {
        if alive_s[s] != 0 && comp[s] >= 0 {
            let cid = comp[s];
            if remap[cid] < 0 {
                remap[cid] = n_mecs;
                n_mecs += 1;
            }
            mec_id[s] = remap[cid];
        }
    }
    return n_mecs;
}

// Builds the MEC-collapsed quotient MDP for graph-preserving `Pmax` reachability:
// Precondition: `m` is graph-preserving (every edge with `hi > 0` has `lo > 0`).
// Every MEC `k` is collapsed into one quotient state keeping ONLY choices that have >= 1 edge
// leaving MEC `k`. If a MEC has NO exiting choice, its quotient state becomes a `S_0` sink!
// Returns `(n_mecs_collapsed, ok)`.
fn collapse_mecs_quotient(m: const MdpGraph&, s0: const u8[:], s1: const u8[:],
                          out_q: MdpGraph&, out_s0: u8[>..]&, out_s1: u8[>..]&,
                          state_to_q: i64[>..]&) -> i64, bool {
    let n = m.n_states;
    var fixed: u8[>..] = [];
    fixed.resize(n, 0);
    for s in 0..n {
        if s0[s] != 0 || s1[s] != 0 { fixed[s] = 1; }
    }
    var mec_id: i64[>..] = [];
    let n_mecs = find_mecs(m, fixed[..], mec_id);
    state_to_q.clear();
    if n_mecs == 0 { return 0, true; }

    state_to_q.resize(n, -1);
    var q_n: i64 = 0;
    var mec_to_q: i64[>..] = [];
    mec_to_q.resize(n_mecs, -1);

    // Assign quotient state IDs: every state in MEC k maps to mec_to_q[k]; non-MEC states get 1:1 IDs.
    var mec_members_off: i64[>..] = [];
    mec_members_off.resize(n_mecs + 1, 0);
    for s in 0..n {
        let mid = mec_id[s];
        if mid >= 0 {
            if mec_to_q[mid] < 0 {
                mec_to_q[mid] = q_n;
                q_n += 1;
            }
            state_to_q[s] = mec_to_q[mid];
            mec_members_off[mid + 1] += 1;
        } else {
            state_to_q[s] = q_n;
            q_n += 1;
        }
    }
    for k in 0..n_mecs { mec_members_off[k + 1] += mec_members_off[k]; }
    var mec_members: i64[>..] = [];
    mec_members.resize(mec_members_off[n_mecs], 0);
    var mcur: i64[>..] = [];
    mcur.resize(n_mecs, 0);
    for k in 0..n_mecs { mcur[k] = mec_members_off[k]; }
    for s in 0..n {
        let mid = mec_id[s];
        if mid >= 0 {
            mec_members[mcur[mid]] = s;
            mcur[mid] += 1;
        }
    }

    // Reverse lookup: for each quotient state qs, either original state (>= 0) or MEC (-1 - mid).
    var q_kind: i64[>..] = [];
    q_kind.resize(q_n, 0);
    for s in 0..n {
        let mid = mec_id[s];
        if mid >= 0 {
            q_kind[state_to_q[s]] = -1 - mid;
        } else {
            q_kind[state_to_q[s]] = s;
        }
    }

    mdp_reset(out_q, q_n, 1);
    out_s0.clear();
    out_s1.clear();
    out_s0.resize(q_n, 0);
    out_s1.resize(q_n, 0);

    var c_dsts: u32[>..] = [];
    var c_lo: f64[>..] = [];
    var c_hi: f64[>..] = [];

    for qs in 0..q_n {
        mdp_begin_state(out_q);
        let kind = q_kind[qs];
        if kind >= 0 {
            let s = kind;
            out_s0[qs] = s0[s];
            out_s1[qs] = s1[s];
            if s0[s] != 0 || s1[s] != 0 {
                let d1: u32[1] = [qs as! u32];
                let p1: f64[1] = [1.0];
                mdp_add_choice_exact(out_q, -1, d1[..], p1[..]);
                continue;
            }
            for c in m.s_off[s]..m.s_off[s + 1] {
                // Push remapped edges verbatim without merging: preserves exact simplex polytope & `is_exact`!
                c_dsts.clear();
                c_lo.clear();
                c_hi.clear();
                for e in m.c_off[c]..m.c_off[c + 1] {
                    c_dsts.push(state_to_q[m.e_dst[e]] as! u32);
                    c_lo.push(m.e_prob_lo[e]);
                    c_hi.push(m.e_prob_hi[e]);
                }
                mdp_add_choice_imdp(out_q, m.c_act[c], c_dsts[..], c_lo[..], c_hi[..]);
            }
        } else {
            let mid = -1 - kind;
            var added: i64 = 0;
            for mi in mec_members_off[mid]..mec_members_off[mid + 1] {
                let s = mec_members[mi];
                for c in m.s_off[s]..m.s_off[s + 1] {
                    var exits_mec = false;
                    for e in m.c_off[c]..m.c_off[c + 1] {
                        if m.e_prob_hi[e] > 0.0 && state_to_q[m.e_dst[e]] != qs {
                            exits_mec = true;
                            break;
                        }
                    }
                    if !exits_mec { continue; }
                    c_dsts.clear();
                    c_lo.clear();
                    c_hi.clear();
                    for e in m.c_off[c]..m.c_off[c + 1] {
                        c_dsts.push(state_to_q[m.e_dst[e]] as! u32);
                        c_lo.push(m.e_prob_lo[e]);
                        c_hi.push(m.e_prob_hi[e]);
                    }
                    mdp_add_choice_imdp(out_q, m.c_act[c], c_dsts[..], c_lo[..], c_hi[..]);
                    added += 1;
                }
            }
            if added == 0 {
                // Bottom MEC with no exit -> unreachable target -> exact S_0!
                out_s0[qs] = 1;
                let d1: u32[1] = [qs as! u32];
                let p1: f64[1] = [1.0];
                mdp_add_choice_exact(out_q, -1, d1[..], p1[..]);
            }
        }
    }
    mdp_finalize(out_q);
    return n_mecs, mdp_validate(out_q);
}
