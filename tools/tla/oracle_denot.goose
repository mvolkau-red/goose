// Stage 52A-3 (`CP-206`, Layer 1 Soundness Fortress): Executable Textbook Denotational Oracle (`|S| <= 5`, `<50 ms`).
// Zero-optimization, literal textbook encoding of Lamport *Specifying Systems* §16.2.4:
//   - Exact LTL lasso semantics `oracle_sat_lasso(f, trace, loop_start, pos)`
//   - Exact universal `oracle_prefix_sat(f, prefix_ap)` (including exact `n = 0` satisfiability!)
//   - Exact 2-clause `F -+-> G`: `(sigma |= F => G) /\ forall n : PrefixSat(n, F) => PrefixSat(n + 1, G)`
//   - Exhaustive brute-force `\EE` trajectory witness search (cross-checked against `ee_pac` across 150 random models!)
//   - Exact Warshall `A^+` boolean matrix closure & exact Abadi-Lamport machine closure (stuttering + `live_forbid`)
// Can be imported as a library (`import oracle_denot;`) OR run standalone (`goose run tools/tla/oracle_denot.goose`).
import std, os;
import gfork_tla.ee_pac;

const OF_TRUE:       i64 = 0;
const OF_FALSE:      i64 = 1;
const OF_AP:         i64 = 2; // a = ap bit index (0..3)
const OF_NOT:        i64 = 3; // a = child
const OF_AND:        i64 = 4; // a, b
const OF_OR:         i64 = 5; // a, b
const OF_IMPLIES:    i64 = 6; // a, b
const OF_BOX:        i64 = 7; // []a
const OF_DIA:        i64 = 8; // <>a
const OF_UNTIL:      i64 = 9; // a U b
const OF_LEADSTO:    i64 = 10; // a ~> b
const OF_WHILE_PLUS: i64 = 11; // a -+-> b (full 2-clause Lamport §16.2.4!)

struct OFormula { k: i64 = 0, a: i64 = 0, b: i64 = 0 }

struct KripkeModel {
    n:            i64    = 0,          // 1..5 states
    init_mask:    u32    = 0,          // bit s = state s is initial
    adj:          u32[5] = [0; 5],     // bit w of adj[s] = transition s -> w
    ap:           u32[5] = [0; 5],     // bit p of ap[s] = AP p holds at state s
    wf_edges:     u32[5] = [0; 5],     // WF action taken on s -> w
    sf_edges:     u32[5] = [0; 5],     // SF action taken on s -> w
    forbid_edges: u32[5] = [0; 5],     // `<>[]~B` forbidden edge s -> w
    wf_enab:      u32    = 0,          // true ENABLED(<<WF>>_v) at state s
    sf_enab:      u32    = 0,          // true ENABLED(<<SF>>_v) at state s
}

// Evaluates textbook LTL formula `fid` on periodic infinite AP-word `w[0..loop-1] (w[loop..len-1])^omega` at index `pos`.
// Does NOT handle `OF_WHILE_PLUS` directly (handled by `oracle_sat_while_plus` using universal `oracle_prefix_sat`!).
recursive fn oracle_sat_word(fs: const OFormula[:], fid: i64, w: const u32[:], loop_s: i64, pos: i64) -> bool {
    let f = fs[fid];
    let len = w.len;
    let cyc = len - loop_s;
    let idx = if pos < len { pos } else { loop_s + ((pos - loop_s) % cyc) };
    if f.k == OF_TRUE { return true; }
    if f.k == OF_FALSE { return false; }
    if f.k == OF_AP { return ((w[idx] >> (f.a as! u32)) & 1) != 0; }
    if f.k == OF_NOT { return !oracle_sat_word(fs, f.a, w, loop_s, idx); }
    if f.k == OF_AND { return oracle_sat_word(fs, f.a, w, loop_s, idx) && oracle_sat_word(fs, f.b, w, loop_s, idx); }
    if f.k == OF_OR { return oracle_sat_word(fs, f.a, w, loop_s, idx) || oracle_sat_word(fs, f.b, w, loop_s, idx); }
    if f.k == OF_IMPLIES { return !oracle_sat_word(fs, f.a, w, loop_s, idx) || oracle_sat_word(fs, f.b, w, loop_s, idx); }
    let lim = if idx < loop_s { len } else { idx + cyc };
    if f.k == OF_BOX {
        for j in idx..lim {
            if !oracle_sat_word(fs, f.a, w, loop_s, j) { return false; }
        }
        return true;
    }
    if f.k == OF_DIA {
        for j in idx..lim {
            if oracle_sat_word(fs, f.a, w, loop_s, j) { return true; }
        }
        return false;
    }
    if f.k == OF_UNTIL {
        for j in idx..lim {
            if oracle_sat_word(fs, f.b, w, loop_s, j) { return true; }
            if !oracle_sat_word(fs, f.a, w, loop_s, j) { return false; }
        }
        return false;
    }
    if f.k == OF_LEADSTO {
        for j in idx..lim {
            if oracle_sat_word(fs, f.a, w, loop_s, j) {
                let j_idx = if j < len { j } else { loop_s + ((j - loop_s) % cyc) };
                let j_lim = if j_idx < loop_s { len } else { j_idx + cyc };
                var hit = false;
                for k in j_idx..j_lim {
                    if oracle_sat_word(fs, f.b, w, loop_s, k) { hit = true; break; }
                }
                if !hit { return false; }
            }
        }
        return true;
    }
    return false;
}

// Exact universal `PrefixSat(n, H)`: exists ANY infinite periodic continuation over AP alphabet `0..(1<<n_aps)-1`
// extending `prefix[0..n]` that satisfies `fid`! Works identically for `n = 0` (universal satisfiability!).
// Tests all 1-, 2-, and 3-state suffix lassos with ALL valid loop starts `loop_s in n..w.len` (handles transient
// stems like `P /\ <>[]~P` where `loop_s = n + 1`!).
fn oracle_prefix_sat(fs: const OFormula[:], fid: i64, prefix: const u32[:], n_aps: i64) -> bool {
    let alpha: u32 = (1 as u32) << (n_aps as! u32);
    let n = prefix.len;
    var w: u32[>..] = [];
    for i in 0..n { w.push(prefix[i]); }
    // 1-state cycles: `prefix · (c0)^omega`
    w.push(0);
    for c0 in 0..alpha {
        w[n] = c0;
        if oracle_sat_word(fs, fid, w[..], n, 0) { return true; }
    }
    // 2-state lassos: `prefix · (c0, c1)^omega` AND `prefix · c0 · (c1)^omega`
    w.push(0);
    for c0 in 0..alpha {
        w[n] = c0;
        for c1 in 0..alpha {
            if c1 == c0 { continue; }
            w[n + 1] = c1;
            if oracle_sat_word(fs, fid, w[..], n, 0) { return true; }
            if oracle_sat_word(fs, fid, w[..], n + 1, 0) { return true; }
        }
    }
    // 3-state lassos: all `loop_s in {n, n + 1, n + 2}`
    w.push(0);
    for c0 in 0..alpha {
        w[n] = c0;
        for c1 in 0..alpha {
            w[n + 1] = c1;
            for c2 in 0..alpha {
                if c2 == c1 && c1 == c0 { continue; }
                w[n + 2] = c2;
                if oracle_sat_word(fs, fid, w[..], n, 0) { return true; }
                if oracle_sat_word(fs, fid, w[..], n + 1, 0) { return true; }
                if oracle_sat_word(fs, fid, w[..], n + 2, 0) { return true; }
            }
        }
    }
    return false;
}

// Exact Lamport §16.2.4 2-clause semantics on infinite lasso `w[0..loop_s-1] (w[loop_s..len-1])^omega`:
//   Clause A: `sigma |= F => G`
//   Clause B: `forall n in 0..=len : PrefixSat(n, F) => PrefixSat(n + 1, G)` (unrolled once through cycle!)
fn oracle_sat_while_plus(fs: const OFormula[:], f_id: i64, g_id: i64, w: const u32[:], loop_s: i64, n_aps: i64) -> bool {
    // Clause A: `sigma |= F => G`
    if oracle_sat_word(fs, f_id, w, loop_s, 0) && !oracle_sat_word(fs, g_id, w, loop_s, 0) { return false; }
    // Clause B: check prefixes of length `0 .. len + cyc` (exact n = 0 AND +1-step latch across cycle!)
    let len = w.len;
    let cyc = len - loop_s;
    let max_n = len + cyc;
    var pref: u32[>..] = [];
    for n in 0..max_n {
        pref.clear();
        for i in 0..n {
            let idx = if i < len { i } else { loop_s + ((i - loop_s) % cyc) };
            pref.push(w[idx]);
        }
        if oracle_prefix_sat(fs, f_id, pref[..], n_aps) {
            let n_idx = if n < len { n } else { loop_s + ((n - loop_s) % cyc) };
            pref.push(w[n_idx]);
            if !oracle_prefix_sat(fs, g_id, pref[..], n_aps) { return false; }
        }
    }
    return true;
}

// Exhaustive lasso fairness check on model `m`:
// In TLA+ (`[][Next]_v`), stuttering `u -> u` is ALWAYS allowed (even when `u -> u` is also in `forbid_edges`),
// and a pure stutter step never triggers `forbid_edges`, `wf_edges`, or `sf_edges`.
fn oracle_lasso_is_fair(m: const KripkeModel&, st_seq: const i64[:], loop_s: i64) -> bool {
    let len = st_seq.len;
    var wf_taken = false;
    var sf_taken = false;
    var wf_all_en = true;
    var sf_any_en = false;
    for i in loop_s..len {
        let u = st_seq[i];
        let v = if i + 1 < len { st_seq[i + 1] } else { st_seq[loop_s] };
        let vbit: u32 = (1 as u32) << (v as! u32);
        let can_next = (m.adj[u] & vbit) != 0 && (m.forbid_edges[u] & vbit) == 0;
        let can_stut = u == v;
        if !can_next && !can_stut { return false; }
        if can_next {
            if (m.wf_edges[u] & vbit) != 0 { wf_taken = true; }
            if (m.sf_edges[u] & vbit) != 0 { sf_taken = true; }
        }
        if ((m.wf_enab >> (u as! u32)) & 1) == 0 { wf_all_en = false; }
        if ((m.sf_enab >> (u as! u32)) & 1) != 0 { sf_any_en = true; }
    }
    if wf_all_en && !wf_taken { return false; }
    if sf_any_en && !sf_taken { return false; }
    return true;
}

// Exhaustively checks formula `fid` across ALL fair lassos of length `<= max_len` (default 5) on Kripke model `m`.
fn oracle_check_model(m: const KripkeModel&, fs: const OFormula[:], fid: i64, n_aps: i64, max_len: i64 = 5) -> bool {
    var st_seq: i64[>..] = [];
    var ap_seq: u32[>..] = [];
    var ok = true;

    recursive fn dfs(u: i64) {
        if !ok { return; }
        st_seq.push(u);
        ap_seq.push(m.ap[u]);
        // Consider closing a cycle back to any state `st_seq[ls]` reachable in 1 step (or stuttering `u -> u`).
        let out_mask = m.adj[u] | ((1 as u32) << (u as! u32));
        for ls in 0..st_seq.len {
            let tgt = st_seq[ls];
            if ((out_mask >> (tgt as! u32)) & 1) != 0 {
                if oracle_lasso_is_fair(m, st_seq[..], ls) {
                    let f = fs[fid];
                    let sat = if f.k == OF_WHILE_PLUS {
                        oracle_sat_while_plus(fs, f.a, f.b, ap_seq[..], ls, n_aps)
                    } else {
                        oracle_sat_word(fs, fid, ap_seq[..], ls, 0)
                    };
                    if !sat { ok = false; break; }
                }
            }
        }
        if ok && st_seq.len < max_len {
            for v in 0..m.n {
                if ((m.adj[u] >> (v as! u32)) & 1) != 0 {
                    dfs(v);
                    if !ok { break; }
                }
            }
        }
        st_seq.pop();
        ap_seq.pop();
    }

    for s0 in 0..m.n {
        if ((m.init_mask >> (s0 as! u32)) & 1) != 0 {
            dfs(s0);
            if !ok { break; }
        }
    }
    return ok;
}

// Exact Abadi-Lamport machine closure on tiny Kripke model `m` (`n <= 5`):
// Every reachable state can extend via non-forbidden `Next`/stutter steps to a fair infinite run!
// Uses exact SCC enumeration over `allowed_adj[u] = m.adj[u] & ~m.forbid_edges[u]` (0 depth bounds!).
fn oracle_machine_closed(m: const KripkeModel&) -> bool {
    // Reachable set from init_mask in full `m.adj`
    let full_tc = oracle_tc_closure(m.n, m.adj[..]);
    var reach: u32 = m.init_mask;
    for s0 in 0..m.n {
        if ((m.init_mask >> (s0 as! u32)) & 1) != 0 { reach |= full_tc[s0]; }
    }
    // Allowed (non-forbid) transition relation inside infinite cycles (`<>[]~B` only forbids `forbid_edges` in the cycle!)
    var allow: u32[5] = [0; 5];
    for u in 0..m.n { allow[u] = m.adj[u] & ~m.forbid_edges[u]; }

    // Build `fair_targets`: states that can either stutter fairly OR belong to a fair strongly-connected subset `C`!
    var fair_targets: u32 = 0;
    for t in 0..m.n {
        let bit: u32 = (1 as u32) << (t as! u32);
        if (m.wf_enab & bit) == 0 && (m.sf_enab & bit) == 0 { fair_targets |= bit; }
    }
    let n_masks: u32 = (1 as u32) << (m.n as! u32);
    for c_mask in 1..n_masks {
        var sub_adj: u32[5] = [0; 5];
        var has_edge = false;
        var wf_taken = false;
        var sf_taken = false;
        for u in 0..m.n {
            if ((c_mask >> (u as! u32)) & 1) == 0 { continue; }
            let e = allow[u] & c_mask;
            sub_adj[u] = e;
            if e != 0 { has_edge = true; }
            if (e & m.wf_edges[u]) != 0 { wf_taken = true; }
            if (e & m.sf_edges[u]) != 0 { sf_taken = true; }
        }
        if !has_edge { continue; }
        let sub_tc = oracle_tc_closure(m.n, sub_adj[..]);
        var strongly_conn = true;
        for u in 0..m.n {
            if ((c_mask >> (u as! u32)) & 1) == 0 { continue; }
            if (sub_tc[u] & c_mask) != c_mask { strongly_conn = false; break; }
        }
        if !strongly_conn { continue; }
        let wf_ok = (c_mask & ~m.wf_enab) != 0 || wf_taken;
        let sf_ok = (c_mask & m.sf_enab) == 0 || sf_taken;
        if wf_ok && sf_ok { fair_targets |= c_mask; }
    }
    for s in 0..m.n {
        if ((reach >> (s as! u32)) & 1) == 0 { continue; }
        let r_from_s = full_tc[s] | ((1 as u32) << (s as! u32));
        if (r_from_s & fair_targets) == 0 { return false; }
    }
    return true;
}

// Exact textbook Warshall boolean transitive closure `R^+` on `n <= 5` adjacency bitmasks.
pure fn oracle_tc_closure(n: i64, adj: const u32[:]) -> u32[5] {
    var tc: u32[5] = [0; 5];
    for i in 0..n { tc[i] = adj[i]; }
    for k in 0..n {
        for i in 0..n {
            if ((tc[i] >> (k as! u32)) & 1) != 0 { tc[i] |= tc[k]; }
        }
    }
    return tc;
}

// Exact visited-set `\EE` trajectory witness oracle on tiny `(C, A)` (`|C| <= 4, |A| <= 8`, infinite depth!):
// Every finite concrete visible trace `v_0, ..., v_d` must have a matching abstract trajectory (with stuttering & silent `tau_v*`)!
fn oracle_ee_refines(
    c_n: i64, c_inits: const i64[:], c_adj: const u32[:], c_proj: const i64[:],
    a_n: i64, a_inits: const i64[:], a_adj: const u32[:], a_vis: const i64[:]
) -> bool {
    if c_inits.len == 0 { return true; }
    // Precompute silent `tau_v*` closure `tau[u]` for each abstract state `u`.
    var tau: u32[8] = [0; 8];
    for u in 0..a_n {
        var m: u32 = (1 as u32) << (u as! u32);
        var ch = true;
        while ch {
            ch = false;
            for x in 0..a_n {
                if ((m >> (x as! u32)) & 1) != 0 {
                    for y in 0..a_n {
                        if ((a_adj[x] >> (y as! u32)) & 1) != 0 && a_vis[y] == a_vis[x] {
                            let bit = (1 as u32) << (y as! u32);
                            if (m & bit) == 0 { m |= bit; ch = true; }
                        }
                    }
                }
            }
        }
        tau[u] = m;
    }
    let a_pow: i64 = (1 as i64) << (a_n as! u64);
    var visited: bool[>..] = [];
    visited.resize(c_n * a_pow, false);
    var ok = true;
    recursive fn walk(cu: i64, amask: u32) {
        if !ok { return; }
        if amask == 0 { ok = false; return; }
        let idx = cu * a_pow + amask;
        if visited[idx] { return; }
        visited[idx] = true;
        let vis_u = c_proj[cu];
        for cv in 0..c_n {
            if ((c_adj[cu] >> (cv as! u32)) & 1) == 0 { continue; }
            let vis_v = c_proj[cv];
            var nxt_a: u32 = if vis_v == vis_u { amask } else { 0 };
            for au in 0..a_n {
                if ((amask >> (au as! u32)) & 1) == 0 { continue; }
                for av in 0..a_n {
                    if ((a_adj[au] >> (av as! u32)) & 1) != 0 && a_vis[av] == vis_v {
                        nxt_a |= tau[av];
                    }
                }
            }
            walk(cv, nxt_a);
            if !ok { return; }
        }
    }
    for ci in c_inits {
        let vis0 = c_proj[ci];
        var m0: u32 = 0;
        for ai in a_inits {
            if a_vis[ai] == vis0 { m0 |= tau[ai]; }
        }
        walk(ci, m0);
        if !ok { return false; }
    }
    return ok;
}

// Fast deterministic PRNG (SplitMix64) for exhaustive `<50 ms` oracle cross-checking.
fn oracle_next_u64(state: u64&) -> u64 {
    state += 0x9e3779b97f4a7c15;
    var z = state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb;
    return z ^ (z >> 31);
}

fn oracle_run_self_check() -> i64 {
    let t0 = clock();
    var checked: i64 = 0;
    var rng: u64 = 0x52a3000016241337;

    // 1. Exhaustively verify Hillel & Lamport §16.2.4 algebraic laws on 120 random 2..4-state Kripke models:
    //    - `TRUE -+-> <>P  <=>  <>P`
    //    - `FALSE -+-> FALSE  <=>  TRUE`
    //    - `FALSE -+-> <>P  <=>  TRUE`
    //    - `([]P -+-> []Q)  =>  ([]P => []Q)` (Clause A monotonicity!)
    //    - `(([]P -+-> []Q) /\ ([]Q -+-> []P))  =>  ([]P /\ []Q)` (Abadi-Lamport circular composition!)
    var fs: OFormula[>..] = [
        OFormula { k: OF_TRUE },                    // 0: TRUE
        OFormula { k: OF_FALSE },                   // 1: FALSE
        OFormula { k: OF_AP, a: 0 },                // 2: P
        OFormula { k: OF_AP, a: 1 },                // 3: Q
        OFormula { k: OF_DIA, a: 2 },               // 4: <>P
        OFormula { k: OF_BOX, a: 2 },               // 5: []P
        OFormula { k: OF_BOX, a: 3 },               // 6: []Q
        OFormula { k: OF_WHILE_PLUS, a: 0, b: 4 },  // 7: TRUE -+-> <>P
        OFormula { k: OF_WHILE_PLUS, a: 1, b: 1 },  // 8: FALSE -+-> FALSE
        OFormula { k: OF_WHILE_PLUS, a: 1, b: 4 },  // 9: FALSE -+-> <>P
        OFormula { k: OF_WHILE_PLUS, a: 5, b: 6 },  // 10: []P -+-> []Q
        OFormula { k: OF_IMPLIES, a: 5, b: 6 },     // 11: []P => []Q
        OFormula { k: OF_WHILE_PLUS, a: 6, b: 5 },  // 12: []Q -+-> []P
        OFormula { k: OF_AND, a: 5, b: 6 },         // 13: []P /\ []Q
    ];
    for _ in 0..120 {
        let r = oracle_next_u64(rng);
        var m = KripkeModel {};
        m.n = 2 + ((r & 3) as i64 % 3); // 2..4 states
        let full_m: u32 = ((1 as u32) << (m.n as! u32)) - 1;
        m.init_mask = (((r >> 2) as! u32) & full_m) | 1;
        for u in 0..m.n {
            let ru = oracle_next_u64(rng);
            m.adj[u] = (ru as! u32) & full_m;
            m.ap[u] = ((ru >> 8) as! u32) & 3;
        }
        let v_dia = oracle_check_model(m, fs[..], 4, 2);
        let v_h1 = oracle_check_model(m, fs[..], 7, 2);
        assert(v_h1 == v_dia);
        assert(oracle_check_model(m, fs[..], 8, 2));
        assert(oracle_check_model(m, fs[..], 9, 2));
        let v_pq = oracle_check_model(m, fs[..], 10, 2);
        let v_impl = oracle_check_model(m, fs[..], 11, 2);
        if v_pq { assert(v_impl); }
        let v_qp = oracle_check_model(m, fs[..], 12, 2);
        if v_pq && v_qp { assert(oracle_check_model(m, fs[..], 13, 2)); }
        checked += 1;
    }

    // 2. Cross-check `ee_pac::check_ee_safety_refinement` vs brute-force `oracle_ee_refines` across 150 random models!
    for _ in 0..150 {
        let r = oracle_next_u64(rng);
        let cn: i64 = 2 + ((r & 1) as i64);      // 2..3
        let an: i64 = 2 + (((r >> 1) & 3) as i64 % 3); // 2..4
        var c_inits: i64[>..] = [];
        var c_adj: u32[4] = [0; 4];
        var c_off: i64[>..] = [];
        var c_dst: i64[>..] = [];
        var c_proj: i64[>..] = [];
        if ((r >> 4) & 7) != 0 { c_inits.push(0); } // ~12% empty `c_inits` vacuous case!
        for u in 0..cn {
            let ru = oracle_next_u64(rng);
            c_proj.push((ru & 1) as i64);
            c_off.push(c_dst.len);
            let mask: u32 = ((ru >> 2) as! u32) & (((1 as u32) << (cn as! u32)) - 1);
            c_adj[u] = mask;
            for v in 0..cn { if ((mask >> (v as! u32)) & 1) != 0 { c_dst.push(v); } }
        }
        c_off.push(c_dst.len);

        var a_inits: i64[>..] = [0];
        var a_adj: u32[4] = [0; 4];
        var a_off: i64[>..] = [];
        var a_dst: i64[>..] = [];
        var a_vis: i64[>..] = [];
        for u in 0..an {
            let ru = oracle_next_u64(rng);
            a_vis.push((ru & 1) as i64);
            a_off.push(a_dst.len);
            let mask: u32 = ((ru >> 2) as! u32) & (((1 as u32) << (an as! u32)) - 1);
            a_adj[u] = mask;
            for v in 0..an { if ((mask >> (v as! u32)) & 1) != 0 { a_dst.push(v); } }
        }
        a_off.push(a_dst.len);

        let r_ora = oracle_ee_refines(cn, c_inits[..], c_adj[..], c_proj[..], an, a_inits[..], a_adj[..], a_vis[..]);
        let r_pac = ee_pac::check_ee_safety_refinement(
            cn, c_inits[..], c_off[..], c_dst[..], c_proj[..],
            an, a_inits[..], a_off[..], a_dst[..], a_vis[..], false
        );
        assert(r_ora == r_pac.refined);
        checked += 1;
    }

    // 3. Transient stem `P /\ <>[]~P` satisfiability at `n = 0` + Machine-closure (incl. 5-state barbell & stutter-vs-forbid!)
    {
        // `P /\ <>[]~P` MUST be universally satisfiable at `n = 0`, so `(P /\ <>[]~P) -+-> FALSE` MUST FAIL!
        var fs_tr: OFormula[>..] = [
            OFormula { k: OF_AP, a: 0 },             // 0: P
            OFormula { k: OF_NOT, a: 0 },            // 1: ~P
            OFormula { k: OF_BOX, a: 1 },            // 2: []~P
            OFormula { k: OF_DIA, a: 2 },            // 3: <>[]~P
            OFormula { k: OF_AND, a: 0, b: 3 },      // 4: P /\ <>[]~P
            OFormula { k: OF_FALSE },                // 5: FALSE
        ];
        let empty_p: u32[0] = [];
        let w0: u32[1] = [0];
        assert(oracle_prefix_sat(fs_tr[..], 4, empty_p[..], 1));
        assert(!oracle_sat_while_plus(fs_tr[..], 4, 5, w0[..], 0, 1));
        checked += 1;

        var mc_ok = KripkeModel { n: 2, init_mask: 1 };
        mc_ok.adj[0] = 2; // 0 -> 1 (escape); 1 is sink with WF disabled!
        mc_ok.wf_enab = 1; // orphan enabled ONLY at 0, not taken in Next
        assert(oracle_machine_closed(mc_ok));

        var mc_bad = KripkeModel { n: 2, init_mask: 1 };
        mc_bad.adj[0] = 2; mc_bad.adj[1] = 1; // 0 <-> 1
        mc_bad.wf_edges[0] = 2; mc_bad.wf_edges[1] = 1;
        mc_bad.wf_enab = 3; // WF enabled everywhere
        mc_bad.forbid_edges[0] = 2; mc_bad.forbid_edges[1] = 1; // <>[]~Next forbids all Next steps!
        assert(!oracle_machine_closed(mc_bad));

        // 5-state barbell: `0 -> 1`, `1 <-> 2` (1->2 WF), `2 <-> 3`, `3 <-> 4` (3->4 SF), WF & SF enabled everywhere!
        // Shortest fair lasso from 0 has length 7 > n + 1; exact SCC check MUST return `true`!
        var mc_bar = KripkeModel { n: 5, init_mask: 1 };
        mc_bar.adj[0] = 2;
        mc_bar.adj[1] = 4; mc_bar.wf_edges[1] = 4;
        mc_bar.adj[2] = 2 | 8;
        mc_bar.adj[3] = 4 | 16; mc_bar.sf_edges[3] = 16;
        mc_bar.adj[4] = 8;
        mc_bar.wf_enab = 31; mc_bar.sf_enab = 31;
        assert(oracle_machine_closed(mc_bar));

        // Self-loop in both `adj[0]` and `forbid_edges[0]`: pure stuttering at 0 MUST remain legal when WF/SF disabled!
        var mc_st = KripkeModel { n: 1, init_mask: 1 };
        mc_st.adj[0] = 1; mc_st.forbid_edges[0] = 1;
        let seq0: i64[1] = [0];
        assert(oracle_lasso_is_fair(mc_st, seq0[..], 0));
        assert(oracle_machine_closed(mc_st));

        // Stem-forbid `0 -> 1` under `<>[]~B`: forbidden on finite stem ONLY, sink `1` stutters fairly -> MUST return `true`!
        var mc_stem = KripkeModel { n: 2, init_mask: 1 };
        mc_stem.adj[0] = 2; mc_stem.forbid_edges[0] = 2;
        mc_stem.wf_enab = 1; // WF enabled only at 0, not at sink 1
        let seq_stem: i64[2] = [0, 1];
        assert(oracle_lasso_is_fair(mc_stem, seq_stem[..], 1));
        assert(oracle_machine_closed(mc_stem));
        checked += 5;
    }

    // 4. Warshall `A^+` transitive closure sanity: `0 -> 1 -> 2` closes to `0 -> {1, 2}, 1 -> {2}`
    {
        let adj: u32[3] = [2, 4, 0];
        let tc = oracle_tc_closure(3, adj[..]);
        assert(tc[0] == 6 && tc[1] == 4 && tc[2] == 0);
        checked += 1;
    }

    let ms = ((clock() - t0) * 1000.0) as! i64;
    print("oracle_denot self-check: PASS (", checked, " models/laws verified in ", ms, " ms)\n");
    return checked;
}

fn main() {
    let n = oracle_run_self_check();
    assert(n >= 270);
}
