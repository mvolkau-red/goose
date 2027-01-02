// Stage 54B (`54B-DATALOG-EGGLOG-V3`) Verification Gate (`test/phase54b_datalog_egglog_verify.goose`):
//   1. Futamura-1 `#insert #run` comptime Datalog compiler (0 runtime VM, Dilworth minimal covering indexes, fail-closed cyclic negation & unsafe head vars)
//   2. `pac::datalog_stratify` (1-node self-loop `is_rec=1`, mutual cycles, cyclic negation rejection, multi-strata ordering)
//   3. Incremental `PAC` + DRed cyclic Zanzibar ReBAC (`<10 ns` checks, diamond alt-derivation preservation, cycle/self-loop revoke, 200-step randomized BFS parity on `N=80 > 64`)
//   4. Standalone flat-`u32` `eqrel` Union-Find (`N=5,000` entity resolution + BFS component parity + OOB fail-closed)
//   5. Monotonic lattice semirings (`MIN_ADD`, `MAX_MIN`, `MAX_MUL`) + fail-closed non-monotone (`w < 0`, `w > 1`, `NaN`) & cap rejection
//   6. Egglog WCOJ relational e-matching (`n >= 192`: distributive `Add(Mul(x,y),Mul(x,z))` & 3-atom cyclic triangle parity + node relabeling)
//   7. `ee_pac` static silent `tau_v*` SCC condensation via `csr::csr_tarjan_scc` (strictly iff `!has_liveness`; `a_n=120 > 64` cycle parity)
//   8. `tools/tla/front.goose` stack-safe iterative `csr_tarjan_scc` + explicit 1-node `v -> v` self-loop `is_rec=true` & 250-def chain
import std, csr, test;
import gfork_pack.pac;
import gfork_pack.free_join;
import gfork_tla.ee_pac;
import front from "../tools/tla";

// Stub required by `tools/tla/interp.goose` when importing `front.goose` directly without `engine.goose`.
fn enabled_hook(a: i64, env: i64) -> bool { let _ = a; let _ = env; return false; }

// Live Futamura-1 `#insert #run` comptime Datalog compilation (zero runtime VM!):
#insert #run free_join::emit_datalog("ct_tri", "tri(x, y, z) :- edge(x, y), edge(y, z), edge(x, z).");
#insert #run free_join::emit_datalog("ct_rebac", """
reach(u, v) :- grant(u, v).
reach(u, w) :- reach(u, v), grant(v, w).
allow(u, d) :- reach(u, d), !revoked(u, d).
""");

fn bfs_reach_pac(g: const pac::PacDredGraph&, src: i64, out: pac::Pac&) {
    pac::pac_clear(out);
    let n = g.n_nodes;
    var vis: u8[>..] = [];
    vis.resize(n, 0);
    var q: i64[>..] = [];
    var tmp: u32[>..] = [];
    var fp = pac::Pac {};
    pac::dred_load_fwd(g, src, fp);
    pac::pac_to_u32s(fp, tmp);
    for wu in tmp {
        let w: i64 = wu;
        if vis[w] == 0 { vis[w] = 1; q.push(w); }
    }
    var qh: i64 = 0;
    while qh < q.len {
        let cur = q[qh];
        qh += 1;
        pac::dred_load_fwd(g, cur, fp);
        pac::pac_to_u32s(fp, tmp);
        for wu in tmp {
            let w: i64 = wu;
            if vis[w] == 0 { vis[w] = 1; q.push(w); }
        }
    }
    var res: u32[>..] = [];
    for v in 0..n {
        if vis[v] != 0 { res.push(v as! u32); }
    }
    pac::pac_from_sorted(res[..], out);
}

fn main() {
    var t = test::begin();

    // =========================================================================
    // 1. Futamura-1 `#insert #run` Comptime Datalog + Fail-Closed Spec Checks
    // =========================================================================
    {
        let tri_preds, tri_strata, tri_idx, tri_rec = ct_tri_meta();
        let eu: u32[6] = [0, 1, 0, 1, 2, 0];
        let ev: u32[6] = [1, 2, 2, 3, 3, 3];
        let k3 = ct_tri_count_wcoj(4, eu[..], ev[..]);
        test::check(t, "Futamura-1 comptime WCOJ triangle rule executes with 0 VM & exact K4 count=4",
                    tri_preds == 2 && tri_strata == 1 && tri_idx == 1 && !tri_rec && k3 == 4,
                    str("preds=", tri_preds, " strata=", tri_strata, " idx=", tri_idx, " rec=", tri_rec, " k3=", k3));

        let rb_preds, rb_strata, rb_idx, rb_rec = ct_rebac_meta();
        // Cyclic group graph: 0->1->2->0, 2->3, 3->4; revoke (0, 4)
        let gu: u32[5] = [0, 1, 2, 2, 3];
        let gv: u32[5] = [1, 2, 0, 3, 4];
        let nu: u32[1] = [0];
        let nv: u32[1] = [4];
        var ct_out = pac::PacBank {};
        let tot_allow = ct_rebac_eval(5, gu[..], gv[..], nu[..], nv[..], ct_out);
        let ok_rebac = rb_preds == 4 && rb_strata == 2 && rb_idx == 2 && rb_rec &&
                       ct_out.len.len == 5 &&
                       pac::pac_bank_contains(ct_out, 0, 3) && !pac::pac_bank_contains(ct_out, 0, 4) &&
                       pac::pac_bank_contains(ct_out, 1, 4) && tot_allow > 0;
        test::check(t, "Futamura-1 comptime stratified cyclic ReBAC enforces !revoked with 0 VM",
                    ok_rebac,
                    str("preds=", rb_preds, " strata=", rb_strata, " idx=", rb_idx, " tot=", tot_allow));

        // Fail-closed compile-plan checks: cyclic negation (direct + mutual), unsafe head/negated vars,
        // leading-digit prefix, false triangle self-loop, and Dilworth reverse index.
        var code_tmp: u8[>..] = [];
        let p_self_neg = free_join::datalog_compile_plan("bad1", "p(x, y) :- e(x, y), !p(x, y).", code_tmp);
        let p_mut_neg = free_join::datalog_compile_plan("bad2", "p(x, y) :- q(x, y). q(x, y) :- e(x, y), !p(x, y).", code_tmp);
        let p_unsafe = free_join::datalog_compile_plan("bad3", "bad(x, z) :- e(x, y).", code_tmp);
        let p_unsafe_neg = free_join::datalog_compile_plan("bad4", "p(x) :- e(x, y), !bad(z).", code_tmp);
        let p_bad_pfx = free_join::datalog_compile_plan("1bad", "p(x, y) :- e(x, y).", code_tmp);
        let p_false_tri = free_join::datalog_compile_plan("ftri", "tri(x, x, x) :- e(x, x), e(x, x), e(x, x).", code_tmp);
        let p_dilworth = free_join::datalog_compile_plan("bi", "out(x, z) :- r(x, y), s(z, y).", code_tmp);
        test::check(t, "datalog_compile_plan rejects cyclic neg, unsafe head/neg, digit prefix & false tri + Dilworth rev",
                    !p_self_neg.ok && p_self_neg.err_code == free_join::DL_COMPILE_ERR_CYCLIC &&
                    !p_mut_neg.ok && p_mut_neg.err_code == free_join::DL_COMPILE_ERR_CYCLIC &&
                    !p_unsafe.ok && p_unsafe.err_code == free_join::DL_COMPILE_ERR_UNSAFE &&
                    !p_unsafe_neg.ok && p_unsafe_neg.err_code == free_join::DL_COMPILE_ERR_UNSAFE &&
                    !p_bad_pfx.ok && p_bad_pfx.err_code == free_join::DL_COMPILE_ERR_SYNTAX &&
                    p_false_tri.ok && !p_false_tri.is_triangle &&
                    p_dilworth.ok && p_dilworth.min_indexes == 3,
                    str("sn=", p_self_neg.err_code, " mn=", p_mut_neg.err_code,
                        " un=", p_unsafe.err_code, " ung=", p_unsafe_neg.err_code,
                        " bp=", p_bad_pfx.err_code, " ft=", p_false_tri.is_triangle,
                        " dw=", p_dilworth.min_indexes));
    }

    // =========================================================================
    // 2. `pac::datalog_stratify`: 1-Node Self-Loop, Multi-Strata & Cyclic Negation
    // =========================================================================
    {
        // Hazard #1: 1-node self-loop `p0 -> p0` (`comp_sizes == 1`) MUST set `is_rec[0] == 1`!
        let h1: u32[2] = [0, 0];
        let b1: u32[2] = [0, 1];
        let n1: u8[2] = [0, 0];
        var st1 = pac::DatalogStrata {};
        let ok1 = pac::datalog_stratify(2, h1[..], b1[..], n1[..], st1);
        test::check(t, "datalog_stratify detects 1-node v->v self-loop as recursive (is_rec[0]==1)",
                    ok1 && st1.is_rec[0] == 1 && st1.is_rec[1] == 0 && st1.n_strata == 1,
                    str("ok=", ok1, " rec0=", st1.is_rec[0], " rec1=", st1.is_rec[1]));

        // Multi-strata DAG: p2 -> !p1, p1 -> !p0, p3 <-> p4 (mutual positive cycle in stratum 0)
        let h2: u32[4] = [2, 1, 3, 4];
        let b2: u32[4] = [1, 0, 4, 3];
        let n2: u8[4] = [1, 1, 0, 0];
        var st2 = pac::DatalogStrata {};
        let ok2 = pac::datalog_stratify(5, h2[..], b2[..], n2[..], st2);
        test::check(t, "datalog_stratify computes exact topological strata & mutual SCC recursion",
                    ok2 && st2.n_strata == 3 && st2.stratum[0] == 0 && st2.stratum[1] == 1 && st2.stratum[2] == 2 &&
                    st2.is_rec[3] == 1 && st2.is_rec[4] == 1 && st2.is_rec[2] == 0,
                    str("ok=", ok2, " ns=", st2.n_strata, " s=", st2.stratum[0], ",", st2.stratum[1], ",", st2.stratum[2]));

        // Direct self-negation + mutual cyclic negation MUST fail-closed with `DATALOG_ERR_CYCLIC_NEGATION`.
        let h3: u32[1] = [0]; let b3: u32[1] = [0]; let n3: u8[1] = [1];
        var st3 = pac::DatalogStrata {};
        let ok3 = pac::datalog_stratify(1, h3[..], b3[..], n3[..], st3);
        let h4: u32[2] = [0, 1]; let b4: u32[2] = [1, 0]; let n4: u8[2] = [0, 1];
        var st4 = pac::DatalogStrata {};
        let ok4 = pac::datalog_stratify(2, h4[..], b4[..], n4[..], st4);
        test::check(t, "datalog_stratify rejects direct & mutual cyclic negation fail-closed",
                    !ok3 && st3.err_code == pac::DATALOG_ERR_CYCLIC_NEGATION &&
                    !ok4 && st4.err_code == pac::DATALOG_ERR_CYCLIC_NEGATION,
                    str("e3=", st3.err_code, " e4=", st4.err_code));
    }

    // =========================================================================
    // 3. Incremental `PAC` + DRed Cyclic ReBAC (Hazard #2 + 200-Step Fuzz Parity)
    // =========================================================================
    {
        // Hazard #2: Diamond alternative-derivation preservation (`0->1->3` & `0->2->3`)!
        var dg = pac::PacDredGraph {};
        assert(pac::dred_init(dg, 16));
        assert(pac::dred_insert_edge(dg, 0, 1));
        assert(pac::dred_insert_edge(dg, 1, 3));
        assert(pac::dred_insert_edge(dg, 0, 2));
        assert(pac::dred_insert_edge(dg, 2, 3));
        let pre_ok = pac::dred_rebac_allow(dg, 0, 3);
        assert(pac::dred_delete_edge(dg, 0, 1));
        let mid_ok = pac::dred_rebac_allow(dg, 0, 3) && !pac::dred_check_reach(dg, 0, 1);
        assert(pac::dred_delete_edge(dg, 0, 2));
        let post_ok = !pac::dred_rebac_allow(dg, 0, 3);
        test::check(t, "DRed preserves alternative diamond derivation on delete and revokes when last path gone",
                    pre_ok && mid_ok && post_ok,
                    str("pre=", pre_ok, " mid=", mid_ok, " post=", post_ok));

        // Cyclic group membership + shortcut + self-loop strip (no ghost self-supporting cycles!).
        var cg = pac::PacDredGraph {};
        assert(pac::dred_init(cg, 12));
        assert(pac::dred_insert_edge(cg, 0, 1));
        assert(pac::dred_insert_edge(cg, 1, 2));
        assert(pac::dred_insert_edge(cg, 2, 0));
        assert(pac::dred_insert_edge(cg, 2, 10));
        assert(pac::dred_insert_edge(cg, 0, 2));
        assert(pac::dred_insert_edge(cg, 0, 0));
        assert(pac::dred_delete_edge(cg, 0, 0)); // still reaches 0 via 0->1->2->0 and 0->2->0
        let cyc1 = pac::dred_check_reach(cg, 0, 0) && pac::dred_rebac_allow(cg, 0, 10);
        assert(pac::dred_delete_edge(cg, 0, 1)); // still reaches 0, 2, 10 via 0->2->0, but NOT 1!
        let cyc2 = pac::dred_check_reach(cg, 0, 0) && !pac::dred_check_reach(cg, 0, 1) &&
                   pac::dred_check_reach(cg, 0, 2) && pac::dred_rebac_allow(cg, 0, 10);
        assert(pac::dred_delete_edge(cg, 0, 2)); // 0 now has 0 outgoing edges -> must NOT reach 0/1/2/10!
        let cyc3 = !pac::dred_check_reach(cg, 0, 0) && !pac::dred_check_reach(cg, 0, 2) &&
                   !pac::dred_rebac_allow(cg, 0, 10) && pac::dred_check_reach(cg, 1, 0) &&
                   pac::dred_rebac_allow(cg, 1, 10);
        test::check(t, "DRed strips unsupported self-cycles & self-loops cleanly while preserving surviving cycle paths",
                    cyc1 && cyc2 && cyc3,
                    str("cyc1=", cyc1, " cyc2=", cyc2, " cyc3=", cyc3));

        // 200-step randomized insert/delete fuzz parity against from-scratch BFS on `N=80` (>64 chunked PAC!).
        var fg = pac::PacDredGraph {};
        let fn_n: i64 = 80;
        assert(pac::dred_init(fg, fn_n));
        var rng: u64 = 0x54B0D8ED12345679;
        var eu_list: i64[>..] = [];
        var ev_list: i64[>..] = [];
        var bfs_p = pac::Pac {};
        var parity_ok = true;
        for step in 0..200 {
            rng = rng * 6364136223846793005 + 1442695040888963407;
            let do_del = eu_list.len > 16 && ((rng >> 60) & 3) == 0;
            if do_del {
                let idx = ((rng >> 16) as! i64) % eu_list.len;
                let du = eu_list[idx];
                let dv = ev_list[idx];
                let _ = pac::dred_delete_edge(fg, du, dv);
                let last = eu_list.len - 1;
                eu_list[idx] = eu_list[last];
                ev_list[idx] = ev_list[last];
                let _ = eu_list.pop();
                let _ = ev_list.pop();
            } else {
                // Bias into dense 0..24 core + 64..79 tail to exercise BOTH Inline64 and chunked PAC + cycles!
                let u = ((rng >> 12) as! i64) % fn_n;
                let v = if ((rng >> 28) & 1) == 0 { ((rng >> 32) as! i64) % 24 } else { 64 + (((rng >> 32) as! i64) % 16) };
                if pac::dred_insert_edge(fg, u, v) {
                    eu_list.push(u);
                    ev_list.push(v);
                }
            }
            if (step & 15) == 15 || step == 199 {
                var dr_p = pac::Pac {};
                for u in 0..fn_n {
                    bfs_reach_pac(fg, u, bfs_p);
                    pac::dred_load_reach(fg, u, dr_p);
                    if !pac::pac_eq(dr_p, bfs_p) {
                        parity_ok = false;
                        break;
                    }
                }
                if !parity_ok { break; }
            }
        }
        var oob_p = pac::Pac {};
        pac::dred_load_fwd(fg, fn_n, oob_p);
        let oob_fwd_empty = pac::pac_is_empty(oob_p);
        pac::dred_load_reach(fg, -1, oob_p);
        let oob_reach_empty = pac::pac_is_empty(oob_p);
        let oob_ok = !pac::dred_insert_edge(fg, -1, 0) && !pac::dred_delete_edge(fg, 0, 999) &&
                     !pac::dred_rebac_allow(fg, 999, 0) && oob_fwd_empty && oob_reach_empty;
        test::check(t, "DRed 200-step cyclic/diamond fuzz (N=80 > 64) matches scratch BFS bit-exactly + OOB fail-closed",
                    parity_ok && oob_ok,
                    str("parity=", parity_ok, " oob=", oob_ok));
    }

    // =========================================================================
    // 4. Standalone Flat-`u32` `eqrel` Union-Find (`N=5,000` Entity Resolution)
    // =========================================================================
    {
        let n_uf: i64 = 5000;
        var uf = pac::EqRel {};
        assert(pac::eqrel_init(uf, n_uf));
        // Deterministic graph with known components (7,652 unions)
        var rng: u64 = 0xE98E100054B;
        for _ in 0..7652 {
            rng = rng * 6364136223846793005 + 1442695040888963407;
            let a = (((rng >> 16) as! i64) % n_uf) as! u32;
            let b = (((rng >> 32) as! i64) % n_uf) as! u32;
            let _ = pac::eqrel_union(uf, a, b);
        }
        var seen_r: u8[>..] = [];
        seen_r.resize(n_uf, 0);
        var distinct_r: i64 = 0;
        var min_inv_ok = true;
        for i in 0..n_uf {
            let u = i as! u32;
            let r = pac::eqrel_find(uf, u);
            let mn = pac::eqrel_min_root(uf, u);
            if r >= (n_uf as! u32) || mn > u || !pac::eqrel_same(uf, u, mn) {
                min_inv_ok = false;
                break;
            }
            if seen_r[r] == 0 {
                seen_r[r] = 1;
                distinct_r += 1;
            }
        }
        let oob_uf = pac::eqrel_find(uf, 99999) == 0xFFFFFFFF &&
                     !pac::eqrel_union(uf, 0, 99999) &&
                     !pac::eqrel_same(uf, 0, 99999);
        test::check(t, "eqrel Union-Find (N=5000, 7652 unions) exact clusters, min_root invariant & OOB fail-closed",
                    min_inv_ok && distinct_r == uf.clusters && uf.clusters > 0 && uf.clusters < n_uf && oob_uf,
                    str("clusters=", uf.clusters, " distinct=", distinct_r, " inv=", min_inv_ok));
    }

    // =========================================================================
    // 5. Monotonic Lattice Semirings + Fail-Closed Non-Monotone Rejection
    // =========================================================================
    {
        // Cyclic weighted graph (grouped by source `u` matching CSR row order):
        //   u=0: 0->1(2), 0->2(10)
        //   u=1: 1->2(3), 1->3(9)
        //   u=2: 2->1(1), 2->3(4)
        var lg = csr::CsrSlice<u32> {};
        var lsc = csr::GraphScratch {};
        let ls: u32[6] = [0, 0, 1, 1, 2, 2];
        let ld: u32[6] = [1, 2, 2, 3, 1, 3];
        assert(csr::csr_build_directed(lg, lsc, 4, ls[..], ld[..]));

        // Tropical `MIN_ADD`: dist(0)=0, dist(1)=2, dist(2)=5, dist(3)=9
        let w_add: f64[6] = [2.0, 10.0, 3.0, 9.0, 1.0, 4.0];
        var r_add = pac::LatticeResult {};
        let ok_add = pac::lattice_semiring_fixpoint(pac::LATTICE_MIN_ADD, lg, w_add[..], 0, 32, r_add);
        test::check(t, "lattice MIN_ADD tropical shortest paths converge on cyclic graph (0,2,5,9)",
                    ok_add && r_add.vals[0] == 0.0 && r_add.vals[1] == 2.0 &&
                    r_add.vals[2] == 5.0 && r_add.vals[3] == 9.0,
                    str("ok=", ok_add, " v=", r_add.vals[0], ",", r_add.vals[1], ",", r_add.vals[2], ",", r_add.vals[3]));

        // Widest-path `MAX_MIN`: cap(1)=2, cap(2)=10, cap(3)=4 (via 0->2->3=min(10,4)=4 vs 0->1->3=min(2,9)=2)
        var r_mm = pac::LatticeResult {};
        let ok_mm = pac::lattice_semiring_fixpoint(pac::LATTICE_MAX_MIN, lg, w_add[..], 0, 32, r_mm);
        test::check(t, "lattice MAX_MIN widest-path bottleneck selects exact max-min path (4.0)",
                    ok_mm && r_mm.vals[2] == 10.0 && r_mm.vals[3] == 4.0,
                    str("ok=", ok_mm, " v2=", r_mm.vals[2], " v3=", r_mm.vals[3]));

        // Reliability `MAX_MUL`: 0->1(0.9), 0->2(0.5), 1->2(0.8), 1->3(0.4), 2->1(0.5), 2->3(0.7) => p(2)=0.72, p(3)=0.504
        let w_mul: f64[6] = [0.9, 0.5, 0.8, 0.4, 0.5, 0.7];
        var r_mul = pac::LatticeResult {};
        let ok_mul = pac::lattice_semiring_fixpoint(pac::LATTICE_MAX_MUL, lg, w_mul[..], 0, 32, r_mul);
        let d2 = r_mul.vals[2] - 0.72;
        let d3 = r_mul.vals[3] - 0.504;
        test::check(t, "lattice MAX_MUL reliability product converges on cyclic graph (0.72, 0.504)",
                    ok_mul && d2 > -1.0e-9 && d2 < 1.0e-9 && d3 > -1.0e-9 && d3 < 1.0e-9,
                    str("ok=", ok_mul, " v2=", r_mul.vals[2], " v3=", r_mul.vals[3]));

        // Fail-closed non-monotone rejections: negative MIN_ADD, w>1.0 MAX_MUL, NaN, overflow->Inf, and cap.
        let w_neg: f64[6] = [2.0, -1.0, 3.0, 9.0, 1.0, 4.0];
        let w_gt1: f64[6] = [0.9, 1.2, 0.8, 0.4, 0.5, 0.7];
        let nan_v = 0.0 / 0.0;
        let w_nan: f64[6] = [2.0, nan_v, 3.0, 9.0, 1.0, 4.0];
        let w_ovf: f64[6] = [1.0e308, 1.0e308, 1.0e308, 1.0e308, 1.0e308, 1.0e308];
        var r_b1 = pac::LatticeResult {};
        var r_b2 = pac::LatticeResult {};
        var r_b3 = pac::LatticeResult {};
        var r_b4 = pac::LatticeResult {};
        var r_b5 = pac::LatticeResult {};
        let b1 = pac::lattice_semiring_fixpoint(pac::LATTICE_MIN_ADD, lg, w_neg[..], 0, 32, r_b1);
        let b2 = pac::lattice_semiring_fixpoint(pac::LATTICE_MAX_MUL, lg, w_gt1[..], 0, 32, r_b2);
        let b3 = pac::lattice_semiring_fixpoint(pac::LATTICE_MAX_MIN, lg, w_nan[..], 0, 32, r_b3);
        let b4 = pac::lattice_semiring_fixpoint(pac::LATTICE_MIN_ADD, lg, w_add[..], 0, 1, r_b4);
        let b5 = pac::lattice_semiring_fixpoint(pac::LATTICE_MIN_ADD, lg, w_ovf[..], 0, 32, r_b5);
        test::check(t, "lattice_semiring_fixpoint rejects negative, >1.0, NaN, +Inf overflow & cap fail-closed",
                    !b1 && r_b1.err_code == pac::LATTICE_ERR_NON_MONOTONE &&
                    !b2 && r_b2.err_code == pac::LATTICE_ERR_NON_MONOTONE &&
                    !b3 && r_b3.err_code == pac::LATTICE_ERR_NON_MONOTONE &&
                    !b4 && r_b4.err_code == pac::LATTICE_ERR_NON_CONVERGENT &&
                    !b5 && r_b5.err_code == pac::LATTICE_ERR_NON_MONOTONE,
                    str("e1=", r_b1.err_code, " e2=", r_b2.err_code, " e3=", r_b3.err_code,
                        " e4=", r_b4.err_code, " e5=", r_b5.err_code));
    }

    // =========================================================================
    // 6. Egglog WCOJ Relational E-Matching (`n >= 192` Distributive + Cyclic)
    // =========================================================================
    {
        let nc: i64 = 64;
        let op_add: u8 = 1;
        let op_mul: u8 = 2;
        let op_f:   u8 = 3;
        var ops:   u8[>..]  = [];
        var a_cls: u32[>..] = [];
        var b_cls: u32[>..] = [];
        var p_cls: u32[>..] = [];

        // Populate >= 240 e-nodes (`>= EGGLOG_WCOJ_THRESHOLD = 192`) including hubs, duplicates & cycles!
        for i in 0..160 {
            let pc = (16 + (i % 11)) as! u32;
            let x = (i % 12) as! u32;
            let y = ((i * 5 + 3) % 16) as! u32;
            ops.push(op_mul); a_cls.push(x); b_cls.push(y); p_cls.push(pc);
        }
        // Duplicate Mul node to verify exact set deduplication
        ops.push(op_mul); a_cls.push(0); b_cls.push(3); p_cls.push(16);
        // Add(m1, m2) outer nodes linking pairs of Mul classes (+ intentional duplicate outer node!)
        for j in 0..48 {
            let m1 = (16 + (j % 11)) as! u32;
            let m2 = (16 + ((j * 3 + 1) % 11)) as! u32;
            let po = (32 + (j % 16)) as! u32;
            ops.push(op_add); a_cls.push(m1); b_cls.push(m2); p_cls.push(po);
        }
        ops.push(op_add); a_cls.push(16); b_cls.push(17); p_cls.push(32); // duplicate outer Add(16,17) in class 32!
        // Extra op_mul(y in 16..26, z in 0..15) + op_f(x in 16..26, z in 0..15) for 3-atom cyclic triangle match
        for k in 0..48 {
            let x = (16 + (k % 11)) as! u32;
            let z = ((k * 7 + 2) % 12) as! u32;
            ops.push(op_mul); a_cls.push(x); b_cls.push(z); p_cls.push(47);
            ops.push(op_f); a_cls.push(x); b_cls.push(z); p_cls.push(48);
        }
        assert(free_join::egglog_should_use_wcoj(ops.len, 10));

        var out_p: u32[>..] = []; var out_x: u32[>..] = []; var out_y: u32[>..] = []; var out_z: u32[>..] = [];
        let wcoj_dist = free_join::egglog_wcoj_distributive_match(
            nc, ops[..], a_cls[..], b_cls[..], p_cls[..], op_add, op_mul,
            out_p, out_x, out_y, out_z
        );
        // Brute-force reference over deduplicated (p, x, y) Mul AND deduplicated (po, m1, m2) Add tuples:
        var mul_keys: u64[>..] = [];
        var add_keys: u64[>..] = [];
        for i in 0..ops.len {
            let key = ((p_cls[i] as u64) << 32) | ((a_cls[i] as u64) << 16) | b_cls[i];
            if ops[i] == op_mul {
                var dup = false;
                for mk in mul_keys { if mk == key { dup = true; break; } }
                if !dup { mul_keys.push(key); }
            } else if ops[i] == op_add {
                var dup = false;
                for ak in add_keys { if ak == key { dup = true; break; } }
                if !dup { add_keys.push(key); }
            }
        }
        var brute_dist: i64 = 0;
        var brute_xor: u64 = 0;
        for ak in add_keys {
            let po = (ak >> 32) as! u32;
            let m1 = ((ak >> 16) & 0xFFFF) as! u32;
            let m2 = (ak & 0xFFFF) as! u32;
            for k1 in mul_keys {
                if ((k1 >> 32) as! u32) != m1 { continue; }
                let x1 = ((k1 >> 16) & 0xFFFF) as! u32;
                let y1 = (k1 & 0xFFFF) as! u32;
                for k2 in mul_keys {
                    if ((k2 >> 32) as! u32) != m2 { continue; }
                    let x2 = ((k2 >> 16) & 0xFFFF) as! u32;
                    if x1 == x2 {
                        let z2 = (k2 & 0xFFFF) as! u32;
                        brute_dist += 1;
                        brute_xor ^= ((po as u64) << 48) ^ ((x1 as u64) << 32) ^ ((y1 as u64) << 16) ^ z2;
                    }
                }
            }
        }
        var wcoj_xor: u64 = 0;
        for i in 0..wcoj_dist {
            wcoj_xor ^= ((out_p[i] as u64) << 48) ^ ((out_x[i] as u64) << 32) ^
                        ((out_y[i] as u64) << 16) ^ out_z[i];
        }
        test::check(t, "Egglog WCOJ distributive match (n>=192) is 100% bit-exact with brute-force e-matching",
                    wcoj_dist > 0 && wcoj_dist == brute_dist && wcoj_xor == brute_xor,
                    str("wcoj=", wcoj_dist, " brute=", brute_dist));

        // 3-atom cyclic relational e-match brute-force parity + class-ID permutation invariance!
        var tx: u32[>..] = []; var ty: u32[>..] = []; var tz: u32[>..] = [];
        let wcoj_tri = free_join::egglog_wcoj_triangle_match(
            nc, ops[..], a_cls[..], b_cls[..], op_add, op_mul, op_f, tx, ty, tz
        );
        var e1_set: u64[>..] = []; var e2_set: u64[>..] = []; var e3_set: u64[>..] = [];
        for i in 0..ops.len {
            let ek = ((a_cls[i] as u64) << 32) | b_cls[i];
            if ops[i] == op_add {
                var d = false; for v in e1_set { if v == ek { d = true; break; } }
                if !d { e1_set.push(ek); }
            } else if ops[i] == op_mul {
                var d = false; for v in e2_set { if v == ek { d = true; break; } }
                if !d { e2_set.push(ek); }
            } else if ops[i] == op_f {
                var d = false; for v in e3_set { if v == ek { d = true; break; } }
                if !d { e3_set.push(ek); }
            }
        }
        var brute_tri: i64 = 0;
        var brute_tri_xor: u64 = 0;
        for k1 in e1_set {
            let x = (k1 >> 32) as! u32; let y = (k1 & 0xFFFFFFFF) as! u32;
            for k2 in e2_set {
                if ((k2 >> 32) as! u32) != y { continue; }
                let z = (k2 & 0xFFFFFFFF) as! u32;
                let k3 = ((x as u64) << 32) | z;
                for v3 in e3_set {
                    if v3 == k3 {
                        brute_tri += 1;
                        brute_tri_xor ^= ((x as u64) << 32) ^ ((y as u64) << 16) ^ z;
                        break;
                    }
                }
            }
        }
        var wcoj_tri_xor: u64 = 0;
        for i in 0..wcoj_tri {
            wcoj_tri_xor ^= ((tx[i] as u64) << 32) ^ ((ty[i] as u64) << 16) ^ tz[i];
        }
        // Permute class IDs by bijection `c -> (c * 13 + 7) % 64` (gcd(13,64)=1)
        var pa: u32[>..] = []; var pb: u32[>..] = [];
        for i in 0..ops.len {
            pa.push((((a_cls[i] as i64) * 13 + 7) % nc) as! u32);
            pb.push((((b_cls[i] as i64) * 13 + 7) % nc) as! u32);
        }
        var ptx: u32[>..] = []; var pty: u32[>..] = []; var ptz: u32[>..] = [];
        let perm_tri = free_join::egglog_wcoj_triangle_match(
            nc, ops[..], pa[..], pb[..], op_add, op_mul, op_f, ptx, pty, ptz
        );
        test::check(t, "Egglog WCOJ 3-atom cyclic triangle match is bit-exact with brute-force & permutation invariant",
                    wcoj_tri > 0 && wcoj_tri == brute_tri && wcoj_tri_xor == brute_tri_xor && wcoj_tri == perm_tri,
                    str("tri=", wcoj_tri, " brute=", brute_tri, " perm=", perm_tri));
    }

    // =========================================================================
    // 7. `ee_pac` Static Silent `tau_v*` SCC Condensation (Strictly `!has_liveness`)
    // =========================================================================
    {
        // Build abstract LTS with `a_n = 120 > 64`:
        //   - States 0..39: 40-node silent cycle (vis=1) + bridge 39->40 (silent vis=1)
        //   - States 40..79: 40-node silent cycle (vis=1) + visible step 79->80 (vis=2)
        //   - States 80..119: 40-node silent cycle (vis=2)
        let a_n: i64 = 120;
        var a_vis: i64[>..] = [];
        var a_off: i64[>..] = [];
        var a_dst: i64[>..] = [];
        for u in 0..a_n {
            a_vis.push(if u < 80 { 1 } else { 2 });
        }
        for u in 0..a_n {
            a_off.push(a_dst.len);
            if u < 40 {
                a_dst.push((u + 1) % 40);
                if u == 39 { a_dst.push(40); }
            } else if u < 80 {
                a_dst.push(40 + ((u - 40 + 1) % 40));
                if u == 79 { a_dst.push(80); }
            } else {
                a_dst.push(80 + ((u - 80 + 1) % 40));
            }
        }
        a_off.push(a_dst.len);

        // Fail-closed: `ee_build_tau_scc(..., has_liveness=true)` MUST refuse!
        var bad_idx = ee_pac::TauSccIndex {};
        let live_ok = ee_pac::ee_build_tau_scc(a_n, a_off[..], a_dst[..], a_vis[..], true, bad_idx);
        var idx = ee_pac::TauSccIndex {};
        let safe_ok = ee_pac::ee_build_tau_scc(a_n, a_off[..], a_dst[..], a_vis[..], false, idx);
        test::check(t, "ee_build_tau_scc refuses has_liveness=true fail-closed and condenses 120-state silent cycles to 3 SCCs",
                    !live_ok && !bad_idx.valid && safe_ok && idx.valid && idx.n_scc == 3,
                    str("live=", live_ok, " safe=", safe_ok, " n_scc=", idx.n_scc));

        // Bit-exact `pac_eq` parity between condensed SCC closure and direct BFS closure!
        let seeds: u32[1] = [0];
        var seen_ref: i32[>..] = []; seen_ref.resize(a_n, 0);
        var gen_ref: i32 = 0; var q_ref: u32[>..] = []; var p_ref = pac::Pac {};
        ee_pac::ee_tau_closure_pac(seeds[..], a_n, a_off[..], a_dst[..], a_vis[..], seen_ref[..], gen_ref, q_ref, p_ref);

        var seen_scc: i32[>..] = []; seen_scc.resize(idx.n_scc, 0);
        var gen_scc: i32 = 0; var sq: u32[>..] = []; var uq: u32[>..] = []; var p_scc = pac::Pac {};
        ee_pac::ee_tau_closure_pac_scc(seeds[..], idx, seen_scc[..], gen_scc, sq, uq, p_scc);

        var src_ref: u32[>..] = []; var step_ref = pac::Pac {};
        ee_pac::ee_step_image_pac(p_ref, 1, 2, a_n, a_off[..], a_dst[..], a_vis[..], seen_ref[..], gen_ref, src_ref, q_ref, step_ref);
        var src_scc: u32[>..] = []; var step_scc = pac::Pac {};
        ee_pac::ee_step_image_pac_scc(p_scc, 1, 2, idx, a_off[..], a_dst[..], a_vis[..], seen_scc[..], gen_scc, src_scc, sq, uq, step_scc);
        // Stuttering step (`vis_from == vis_target == 1`) parity check!
        var stut_ref = pac::Pac {}; var stut_scc = pac::Pac {};
        ee_pac::ee_step_image_pac(p_ref, 1, 1, a_n, a_off[..], a_dst[..], a_vis[..], seen_ref[..], gen_ref, src_ref, q_ref, stut_ref);
        ee_pac::ee_step_image_pac_scc(p_scc, 1, 1, idx, a_off[..], a_dst[..], a_vis[..], seen_scc[..], gen_scc, src_scc, sq, uq, stut_scc);
        test::check(t, "ee_pac condensed tau_v* SCC closure, visible & stuttering steps match direct BFS bit-exactly",
                    pac::pac_eq(p_ref, p_scc) && pac::pac_card(p_scc) == 80 &&
                    pac::pac_eq(step_ref, step_scc) && pac::pac_card(step_scc) == 40 &&
                    pac::pac_eq(stut_ref, stut_scc) && pac::pac_card(stut_scc) == 80,
                    str("c0=", pac::pac_card(p_scc), " c1=", pac::pac_card(step_scc), " stut=", pac::pac_card(stut_scc)));

        // End-to-end `check_ee_safety_refinement`: concrete `0(vis=1) -> 1(vis=2)` passes; liveness refused (`reason=3`); bad step fails (`reason=2`).
        let c_inits: i64[1] = [0];
        let c_off: i64[3] = [0, 1, 1];
        let c_dst: i64[1] = [1];
        let c_proj: i64[2] = [1, 2];
        let a_inits: i64[1] = [0];
        let r_ok = ee_pac::check_ee_safety_refinement(2, c_inits[..], c_off[..], c_dst[..], c_proj[..],
                                                      a_n, a_inits[..], a_off[..], a_dst[..], a_vis[..], false);
        let r_lv = ee_pac::check_ee_safety_refinement(2, c_inits[..], c_off[..], c_dst[..], c_proj[..],
                                                      a_n, a_inits[..], a_off[..], a_dst[..], a_vis[..], true);
        let bad_proj: i64[2] = [1, 99];
        let r_m2 = ee_pac::check_ee_safety_refinement(2, c_inits[..], c_off[..], c_dst[..], bad_proj[..],
                                                      a_n, a_inits[..], a_off[..], a_dst[..], a_vis[..], false);
        test::check(t, "check_ee_safety_refinement passes with condensed tau SCC, refuses liveness (rc=3) & catches M2 (rc=2)",
                    r_ok.refined && r_ok.reason_code == 0 &&
                    !r_lv.refined && r_lv.refused_liveness && r_lv.reason_code == 3 &&
                    !r_m2.refined && r_m2.reason_code == 2,
                    str("ok=", r_ok.refined, " lv=", r_lv.reason_code, " m2=", r_m2.reason_code));
    }

    // =========================================================================
    // 8. `tools/tla/front.goose` Stack-Safe `csr_tarjan_scc` + 1-Node Self-Loop
    // =========================================================================
    {
        // Construct synthetic `defs[]` + `nodes[]` directly covering:
        //   - Def 0: direct 1-node self-loop (`D0 -> D0`, Hazard #1!)
        //   - Defs 1 <-> 2: mutual 2-node recursion
        //   - Defs 3..252: 250-node linear non-recursive chain (`D3 -> D4 -> ... -> D252`, stack-safe!)
        defs.clear();
        nodes.clear();
        let total_d: i64 = 253;
        for i in 0..total_d {
            defs.push(Def { name: i, p0: 0, np: 0, body: -1, .. });
        }
        // Node 0: N_DEF referencing def 0 (self-loop on def 0)
        nodes.push(Node { k: N_DEF, a: 0, .. });
        defs[0].body = 0;
        // Node 1: N_DEF referencing def 2 (def 1 -> def 2)
        nodes.push(Node { k: N_DEF, a: 2, .. });
        defs[1].body = 1;
        // Node 2: N_DEF referencing def 1 (def 2 -> def 1)
        nodes.push(Node { k: N_DEF, a: 1, .. });
        defs[2].body = 2;
        // Chain 3 -> 4 -> ... -> 252 -> leaf
        for d in 3..total_d - 1 {
            let nid = nodes.len;
            nodes.push(Node { k: N_DEF, a: (d + 1) as! i32, .. });
            defs[d].body = nid;
        }
        let leaf_nid = nodes.len;
        nodes.push(Node { k: N_NUM, a: 42, .. });
        defs[total_d - 1].body = leaf_nid;

        // Defs 253..254: `has_ho = true` (self-ref body skipped) & `body = -1` (null body skipped)
        defs.push(Def { name: 253, p0: 0, np: 0, body: 0, has_ho: true, .. });
        defs.push(Def { name: 254, p0: 0, np: 0, body: -1, .. });

        mark_recursive_defs();
        var chain_clean = true;
        for d in 3..total_d {
            if defs[d].is_rec { chain_clean = false; break; }
        }
        test::check(t, "front::mark_recursive_defs detects 1-node v->v self-loop, mutual SCC, HO/null skip & 250-def chain",
                    defs[0].is_rec && defs[1].is_rec && defs[2].is_rec &&
                    !defs[253].is_rec && !defs[254].is_rec && chain_clean,
                    str("d0=", defs[0].is_rec, " d1=", defs[1].is_rec,
                        " d2=", defs[2].is_rec, " ho=", defs[253].is_rec, " chain_clean=", chain_clean));
    }

    let rc = test::finish(t, "phase54b_datalog_egglog_verify");
    if rc != 0 { exit(rc); }
}
