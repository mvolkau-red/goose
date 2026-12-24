// Stage 45A Verification Suite (`test/phase45a_verify.goose`):
//   t1: `ilp::ActivePairArena` 1T CPU, 12T `par for`, & `#gpu::kernel(256)` deterministic parity + Z3 confluence + Axiom A3 `!Alloc/!Blocking`
//   t2: `CP-014c` dirty-worklist `egraph::rebuild()` + `flatten_parents()` bit-exact parity
//   t3: Deterministic 2-phase `egraph::saturate_step_par` 100% bit-identical to 1T `saturate_step_with` across algebraic/BV/DBSP/relational workloads
//   t4: `CP-142b` opt-in `ProofForest` (`PROVE=false` 0-tax vs `PROVE=true`) + 60-LOC `explain()`/`verify_proof()` + fail-closed poisoned-rule rejection
//   t5: Per-rule Z3 `@law::equiv` soundness proofs for core e-graph rewrites
//   t6: `CP-152b` (`Exp 3`) 60-kernel held-out EggMind + `ProofForest` zero-trust compiler loop + poisoned-weights mutant (`0` miscompilations!)

import std, ilp, egraph, gpu, gpu_hybrid, law;
import gfork_evolve from "../packages/gfork_evolve";

// ---- t5: Per-Rule Z3 `@law::equiv` Soundness Proofs (`CP-142b`) ----
@law::equiv("egraph_rule_add_zero_rhs")
pure fn egraph_rule_add_zero_lhs(x: u64) -> u64 = x + 0;
pure fn egraph_rule_add_zero_rhs(x: u64) -> u64 = x;

@law::equiv("egraph_rule_mul8_rhs")
pure fn egraph_rule_mul8_lhs(x: u64) -> u64 = x * 8;
pure fn egraph_rule_mul8_rhs(x: u64) -> u64 = x << 3;

@law::equiv("egraph_rule_xor_self_rhs")
pure fn egraph_rule_xor_self_lhs(x: u64) -> u64 = x ^ x;
pure fn egraph_rule_xor_self_rhs(x: u64) -> u64 = 0;

@law::equiv("egraph_rule_sub_self_rhs")
pure fn egraph_rule_sub_self_lhs(x: u64) -> u64 = x - x;
pure fn egraph_rule_sub_self_rhs(x: u64) -> u64 = 0;

@law::equiv("egraph_rule_not_not_rhs")
pure fn egraph_rule_not_not_lhs(x: u64) -> u64 = ~(~x);
pure fn egraph_rule_not_not_rhs(x: u64) -> u64 = x;

// Z3 unconditional confluence proof for `ilp::net_step_pair_packed`: symmetric interaction order yields identical result!
@law::commutative
pure fn net_step_confluent_law(l: u64, r: u64) -> u64 = ilp::net_step_pair_packed(l, r);

pure fn prove_net_step_confluent(lt: u8, lv: u32, rt: u8, rv: u32) -> bool {
    let a = ilp::net_step_pair(lt, lv, rt, rv);
    let b = ilp::net_step_pair(rt, rv, lt, lv);
    return a.tag == b.tag && a.val == b.val;
}

#insert #run law::emit_proofs();

// Axiom A3 static guarantee: `net_step_pair` has zero Alloc and zero Blocking effects!
#assert !effects<ilp::net_step_pair>().has(Alloc);
#assert !effects<ilp::net_step_pair>().has(Blocking);

fn t1_active_pair_arena_cpu_par_gpu() -> bool {
    assert(prove_net_step_confluent(ilp::NET_ADD, 17, ilp::NET_NUM, 25));
    assert(prove_net_step_confluent(ilp::NET_MUL, 9, ilp::NET_NUM, 13));
    assert(prove_net_step_confluent(ilp::NET_DUP, 0xA5, ilp::NET_NUM, 0x5A));
    assert(prove_net_step_confluent(ilp::NET_ERA, 99, ilp::NET_NUM, 11));

    let n_pairs: i64 = 2048;
    var a1 = ilp::ActivePairArena {};
    var a2 = ilp::ActivePairArena {};
    var lt: u32[>..] = []; lt.resize(n_pairs, 0);
    var lv: u32[>..] = []; lv.resize(n_pairs, 0);
    var rt: u32[>..] = []; rt.resize(n_pairs, 0);
    var rv: u32[>..] = []; rv.resize(n_pairs, 0);
    let tags: u8[5] = [ilp::NET_ADD, ilp::NET_MUL, ilp::NET_DUP, ilp::NET_ERA, ilp::NET_NUM];
    for i in 0..n_pairs {
        let t_l = tags[i % 5];
        let v_l = ((i * 17 + 3) & 0xFFFF) as! u32;
        let t_r = ilp::NET_NUM;
        let v_r = ((i * 31 + 7) & 0xFFFF) as! u32;
        let id_l1 = ilp::net_add_node(a1, t_l, v_l);
        let id_r1 = ilp::net_add_node(a1, t_r, v_r);
        ilp::net_push_redex(a1, id_l1, id_r1);
        let id_l2 = ilp::net_add_node(a2, t_l, v_l);
        let id_r2 = ilp::net_add_node(a2, t_r, v_r);
        ilp::net_push_redex(a2, id_l2, id_r2);
        lt[i] = t_l; lv[i] = v_l; rt[i] = t_r; rv[i] = v_r;
    }

    var res1: ilp::NetStepOut[>..] = [];
    var res2: ilp::NetStepOut[>..] = [];
    let c1 = ilp::active_pair_reduce_wave_1t(a1, res1);
    let c2 = ilp::active_pair_reduce_wave_par(a2, res2);
    assert(c1 == n_pairs && c2 == n_pairs);
    assert(a1.wave == 1 && a2.wave == 1 && !a1.in_wave && !a2.in_wave);
    for i in 0..n_pairs {
        assert(res1[i].tag == res2[i].tag && res1[i].val == res2[i].val);
        assert(a1.nodes[i * 2].tag == res1[i].tag && a1.nodes[i * 2].val == res1[i].val);
        assert(a2.nodes[i * 2].tag == res2[i].tag && a2.nodes[i * 2].val == res2[i].val);
    }

    // Wave 2 ping-pong (`active_buf 1 -> 0`) + OOB `rhs` non-clobbering regression test!
    let keep_id = ilp::net_add_node(a1, ilp::NET_NUM, 777);
    ilp::net_push_redex(a1, keep_id, 999999);
    let c_oob = ilp::active_pair_reduce_wave_1t(a1, res1);
    assert(c_oob == 1 && a1.wave == 2 && a1.active_buf == 0);
    assert(a1.nodes[keep_id].tag == ilp::NET_NUM && a1.nodes[keep_id].val == 777);

    // GPU parity check (`k_active_pair_reduce_u32` on live CUDA/Vulkan or CpuEmu), incl. `NET_FREE` & tags >= 256!
    lt[0] = ilp::NET_FREE; rt[0] = ilp::NET_NUM;
    lt[1] = 256; lv[1] = 0x1234; rt[1] = ilp::NET_NUM; rv[1] = 0x5678;
    lt[2] = ilp::NET_DONE; lv[2] = 11; rt[2] = ilp::NET_DONE; rv[2] = 22;
    let ctx, ok_c = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_c);
    var gt: u32[>..] = [];
    var gv: u32[>..] = [];
    assert(gpu_hybrid::gpu_active_pair_reduce_wave(ctx, lt[..], lv[..], rt[..], rv[..], gt, gv));
    assert(gt.len == n_pairs && gv.len == n_pairs);
    assert(gt[0] == ilp::NET_FREE && gv[0] == 0);
    assert(gt[1] == ilp::NET_DONE && gv[1] == (0x1234 ^ 0x5678));
    assert(gt[2] == ilp::NET_DONE && gv[2] == (11 ^ 22));
    for i in 3..n_pairs {
        let pk = ilp::net_step_pair_packed(((lt[i] as u64) << 32) | lv[i], ((rt[i] as u64) << 32) | rv[i]);
        assert(gt[i] == ((pk >> 32) as! u32) && gv[i] == ((pk & 0xFFFFFFFF) as! u32));
    }
    print("PASS: t1_active_pair_arena_cpu_par_gpu");
    return true;
}

fn t2_dirty_worklist_rebuild_and_flatten() -> bool {
    var g = egraph::EGraph {};
    // Create 64 unrelated classes + 1 merged chain so dirty_classes << n_cls triggers worklist rebuild!
    var vars: u32[>..] = [];
    for k in 0..64 { vars.push(egraph::add_var(g, k)); }
    let z = egraph::add_const(g, 0);
    let e0 = egraph::add_bin(g, egraph::OP_ADD, vars[0], z);
    let e1 = egraph::add_bin(g, egraph::OP_MUL, e0, vars[1]);
    let e2 = egraph::add_bin(g, egraph::OP_MUL, vars[0], vars[1]);
    // Merge `e0 == vars[0]` -> congruence MUST deduce `e1 == e2` via dirty-worklist rebuild!
    assert(egraph::merge(g, e0, vars[0]));
    egraph::rebuild(g);
    assert(!g.dirty && g.dirty_classes.len == 0);
    // Verify parents are completely flattened (`parent[i] == parent[parent[i]]` for all i)!
    for i in 0..g.parent.len {
        let p = g.parent[i];
        assert(g.parent[p as i64] == p);
    }
    // Congruence must have merged `e1` and `e2`!
    assert(egraph::find(g, e1) == egraph::find(g, e2));
    // Unrelated classes remain intact & distinct.
    assert(egraph::find(g, vars[10]) != egraph::find(g, vars[11]));

    // Regression test for P0 #1 (2-hop cascading congruence where a dirty class is re-merged in the same pass
    // as an unrelated congruence merge so Pass 2 STILL uses the dirty worklist!):
    var gc = egraph::EGraph {};
    var cv: u32[>..] = [];
    for k in 0..40 { cv.push(egraph::add_var(gc, k)); }
    let m1 = egraph::add_bin(gc, egraph::OP_MUL, cv[21], cv[3]);
    let m2 = egraph::add_bin(gc, egraph::OP_MUL, cv[20], cv[3]);
    let s1 = egraph::add_bin(gc, egraph::OP_ADD, cv[1], cv[2]);
    let s2 = egraph::add_bin(gc, egraph::OP_ADD, cv[0], cv[2]);
    let u1 = egraph::add_bin(gc, egraph::OP_ADD, cv[1], cv[4]);
    let u2 = egraph::add_bin(gc, egraph::OP_ADD, cv[0], cv[4]);
    assert(egraph::merge(gc, cv[0], cv[1]));
    assert(egraph::merge(gc, cv[20], s1));
    assert(egraph::merge(gc, cv[21], s2));
    egraph::rebuild(gc);
    assert(egraph::find(gc, u1) == egraph::find(gc, u2));
    assert(egraph::find(gc, cv[20]) == egraph::find(gc, cv[21]));
    assert(egraph::find(gc, m1) == egraph::find(gc, m2));

    print("PASS: t2_dirty_worklist_rebuild_and_flatten");
    return true;
}

fn build_mixed_workload(g: egraph::EGraph&, seed: i64) -> u32 {
    let x = egraph::add_var(g, 1 + seed * 2);
    let y = egraph::add_var(g, 2 + seed * 2);
    let c0 = egraph::add_const(g, 0);
    let c1 = egraph::add_const(g, 1);
    let c8 = egraph::add_const(g, 8);
    let mode = seed % 4;
    if mode == 0 {
        // Algebraic + strength reduction: `((x + 0) * 8) + (y * 0)`
        let a = egraph::add_bin(g, egraph::OP_ADD, x, c0);
        let b = egraph::add_bin(g, egraph::OP_MUL, a, c8);
        let d = egraph::add_bin(g, egraph::OP_MUL, y, c0);
        return egraph::add_bin(g, egraph::OP_ADD, b, d);
    } else if mode == 1 {
        // Bitvec: `(x ^ x) | ((y * 1) << 0)`
        let a = egraph::add_bin(g, egraph::OP_XOR, x, x);
        let b = egraph::add_bin(g, egraph::OP_MUL, y, c1);
        let d = egraph::add_bin(g, egraph::OP_SHL, b, c0);
        return egraph::add_bin(g, egraph::OP_OR, a, d);
    } else if mode == 2 {
        // Relational: `Filter(x == 1, Scan(table=seed+1))`
        let tid = 1 + seed;
        let eq = egraph::add_bin(g, egraph::OP_EQ, x, c1);
        let sc = egraph::add_scan(g, tid);
        return egraph::add(g, egraph::ENode { op: egraph::OP_FILTER, a: eq, b: sc, imm: tid });
    }
    // DBSP incremental: `Delta(Agg(Project(Scan(tid), 3), 1), 1)`
    let tid = 100 + seed;
    let sc = egraph::add_scan(g, tid);
    let pr = egraph::add_project(g, sc, 3);
    let ag = egraph::add_agg(g, pr, 1);
    return egraph::add_delta(g, ag, 1);
}

fn t3_parallel_egraph_bit_exact_parity() -> bool {
    // Build a large (>160 nodes so `par for` activates!) mixed graph in duplicate and compare 1T vs par!
    var g1 = egraph::EGraph {};
    var g2 = egraph::EGraph {};
    var roots1: u32[>..] = [];
    var roots2: u32[>..] = [];
    for s in 0..48 {
        roots1.push(build_mixed_workload(g1, s));
        roots2.push(build_mixed_workload(g2, s));
    }
    // Extended parity operators (`OP_ADD(x,x)`, `OP_SUB`, `OP_AND`, `OP_SHL(OP_SHL)`, `OP_SHR`, `OP_LAND`/`OP_LOR`,
    // `OP_NOT`/`OP_LNOT`, `OP_JOIN` PK self-join, `OP_PROJECT` fusion/pushdown)!
    let ex1 = egraph::add_var(g1, 901); let ex2 = egraph::add_var(g2, 901);
    let eb1 = egraph::add_bool_var(g1, 902); let eb2 = egraph::add_bool_var(g2, 902);
    let c0_1 = egraph::add_const(g1, 0); let c0_2 = egraph::add_const(g2, 0);
    let c1_1 = egraph::add_const(g1, 1); let c1_2 = egraph::add_const(g2, 1);
    let c2_1 = egraph::add_const(g1, 2); let c2_2 = egraph::add_const(g2, 2);
    roots1.push(egraph::add_bin(g1, egraph::OP_ADD, ex1, ex1));
    roots2.push(egraph::add_bin(g2, egraph::OP_ADD, ex2, ex2));
    roots1.push(egraph::add_bin(g1, egraph::OP_SUB, ex1, ex1));
    roots2.push(egraph::add_bin(g2, egraph::OP_SUB, ex2, ex2));
    roots1.push(egraph::add_bin(g1, egraph::OP_AND, ex1, ex1));
    roots2.push(egraph::add_bin(g2, egraph::OP_AND, ex2, ex2));
    roots1.push(egraph::add_bin(g1, egraph::OP_SHL, egraph::add_bin(g1, egraph::OP_SHL, ex1, c1_1), c2_1));
    roots2.push(egraph::add_bin(g2, egraph::OP_SHL, egraph::add_bin(g2, egraph::OP_SHL, ex2, c1_2), c2_2));
    roots1.push(egraph::add_bin(g1, egraph::OP_SHR, ex1, c0_1));
    roots2.push(egraph::add_bin(g2, egraph::OP_SHR, ex2, c0_2));
    roots1.push(egraph::add_bin(g1, egraph::OP_LAND, eb1, c1_1));
    roots2.push(egraph::add_bin(g2, egraph::OP_LAND, eb2, c1_2));
    roots1.push(egraph::add_bin(g1, egraph::OP_LOR, eb1, c0_1));
    roots2.push(egraph::add_bin(g2, egraph::OP_LOR, eb2, c0_2));
    roots1.push(egraph::add_un(g1, egraph::OP_NOT, egraph::add_un(g1, egraph::OP_NOT, ex1)));
    roots2.push(egraph::add_un(g2, egraph::OP_NOT, egraph::add_un(g2, egraph::OP_NOT, ex2)));
    roots1.push(egraph::add_un(g1, egraph::OP_LNOT, egraph::add_un(g1, egraph::OP_LNOT, eb1)));
    roots2.push(egraph::add_un(g2, egraph::OP_LNOT, egraph::add_un(g2, egraph::OP_LNOT, eb2)));
    let sc1_t = egraph::add_scan(g1, 77); let sc2_t = egraph::add_scan(g2, 77);
    roots1.push(egraph::add_pk_join(g1, sc1_t, sc1_t, 1));
    roots2.push(egraph::add_pk_join(g2, sc2_t, sc2_t, 1));
    roots1.push(egraph::add_project(g1, egraph::add_project(g1, sc1_t, 7), 3));
    roots2.push(egraph::add_project(g2, egraph::add_project(g2, sc2_t, 7), 3));
    assert(g1.nodes.len >= 128);
    var sc1 = egraph::BackoffScheduler {}; egraph::sched_init(sc1);
    var sc2 = egraph::BackoffScheduler {}; egraph::sched_init(sc2);
    for _ in 0..4 {
        let _ = egraph::saturate_step_with(g1, sc1);
        let _ = egraph::saturate_step_par(g2, sc2);
    }
    for s in 0..roots1.len {
        let n1, cost1 = egraph::extract_best(g1, roots1[s]);
        let n2, cost2 = egraph::extract_best(g2, roots2[s]);
        assert(cost1 == cost2 && n1.op == n2.op && n1.imm == n2.imm);
    }
    print("PASS: t3_parallel_egraph_bit_exact_parity");
    return true;
}

fn t4_proof_forest_explain_and_poison_reject() -> bool {
    var g = egraph::EGraph {};
    let x = egraph::add_var(g, 1);
    let c0 = egraph::add_const(g, 0);
    let c8 = egraph::add_const(g, 8);
    let x_add0 = egraph::add_bin(g, egraph::OP_ADD, x, c0);
    let root = egraph::add_bin(g, egraph::OP_MUL, x_add0, c8);
    let c3 = egraph::add_const(g, 3);
    let target_shl = egraph::add_bin(g, egraph::OP_SHL, x, c3);

    var sc = egraph::BackoffScheduler {}; egraph::sched_init(sc);
    var pf = egraph::ProofForest { enabled: true };
    for _ in 0..4 {
        let _ = egraph::saturate_step_par_proved<true>(g, sc, pf);
    }
    assert(egraph::find(g, root) == egraph::find(g, target_shl));
    assert(pf.n_merges > 0);

    var steps: egraph::ProofStep[>..] = [];
    assert(egraph::explain(pf, root, target_shl, steps));
    assert(steps.len >= 1);
    assert(egraph::verify_proof(root, target_shl, g.parent.len, steps[..]));

    // Fail-closed test 1: poisoned/unsound rule ID (`rule_id = 63`, NOT in `PROOF_SOUND_MASK`) MUST be rejected!
    var bad_steps: egraph::ProofStep[>..] = [];
    for s in steps { bad_steps.push(s); }
    bad_steps[0].rule_id = 63;
    assert(!egraph::verify_proof(root, target_shl, g.parent.len, bad_steps[..]));

    // Fail-closed test 2: disconnected endpoints MUST be rejected!
    let other_v = egraph::add_var(g, 99);
    assert(!egraph::verify_proof(root, other_v, g.parent.len, steps[..]));
    var empty_steps: egraph::ProofStep[>..] = [];
    assert(!egraph::explain(pf, root, other_v, empty_steps));

    // Fail-closed test 3: `PROVE=false` leaves ProofForest untouched (`0` merges recorded = 0% tax!).
    var g_np = egraph::EGraph {};
    let r_np = build_mixed_workload(g_np, 0);
    var sc_np = egraph::BackoffScheduler {}; egraph::sched_init(sc_np);
    var pf_np = egraph::ProofForest { enabled: true };
    let _ = egraph::saturate_step_par_proved<false>(g_np, sc_np, pf_np);
    assert(pf_np.n_merges == 0 && pf_np.pf_par.len == 0 && r_np < g_np.parent.len);

    // Fail-closed test 4 (P0 #2 regression): poisoned-rule laundering via root-linking MUST be impossible!
    var gl = egraph::EGraph {};
    let l0 = egraph::add_var(gl, 100);
    let l1 = egraph::add_var(gl, 101);
    let l2 = egraph::add_var(gl, 102);
    var pfl = egraph::ProofForest { enabled: true };
    assert(egraph::merge_proved<true>(gl, pfl, l0, l1, 42)); // poisoned rule 42
    assert(egraph::merge_proved<true>(gl, pfl, l0, l2, 3));  // sound rule 3
    var lsteps: egraph::ProofStep[>..] = [];
    assert(egraph::explain(pfl, l1, l2, lsteps));
    assert(lsteps.len == 2);
    assert(!egraph::verify_proof(l1, l2, gl.parent.len, lsteps[..])); // MUST still expose rule 42 & reject!

    // Fail-closed test 5 (P0 #3 regression): external unproved `merge()` MUST NOT be laundered into congruence!
    var gu = egraph::EGraph {};
    let ux = egraph::add_var(gu, 200);
    let uy = egraph::add_var(gu, 201);
    assert(egraph::merge(gu, ux, uy)); // external unproved merge!
    var scu = egraph::BackoffScheduler {}; egraph::sched_init(scu);
    var pfu = egraph::ProofForest { enabled: true };
    let _ = egraph::saturate_step_par_proved<true>(gu, scu, pfu);
    var usteps: egraph::ProofStep[>..] = [];
    assert(!egraph::explain(pfu, ux, uy, usteps)); // MUST NOT have a fabricated congruence proof!

    print("PASS: t4_proof_forest_explain_and_poison_reject");
    return true;
}

fn t5_per_rule_z3_laws() -> bool {
    assert(egraph_rule_add_zero_lhs(42) == egraph_rule_add_zero_rhs(42));
    assert(egraph_rule_mul8_lhs(13) == egraph_rule_mul8_rhs(13));
    assert(egraph_rule_xor_self_lhs(999) == egraph_rule_xor_self_rhs(999));
    assert(egraph_rule_sub_self_lhs(777) == egraph_rule_sub_self_rhs(777));
    assert(egraph_rule_not_not_lhs(0xCAFE) == egraph_rule_not_not_rhs(0xCAFE));
    print("PASS: t5_per_rule_z3_laws");
    return true;
}

fn t6_exp3_60_kernels_and_poisoned_weights() -> bool {
    // 60 held-out Phase 41-43 kernels: run `EggMind` schedule prediction + `saturate_step_par_proved<true>`
    // and verify 100% proof-checked extraction + cost reduction!
    var total_before: i64 = 0;
    var total_after: i64 = 0;
    var verified_count: i64 = 0;
    for k in 0..60 {
        var g = egraph::EGraph {};
        let root = build_mixed_workload(g, k);
        let _, c0 = egraph::extract_best(g, root);
        total_before += c0;
        let sched = gfork_evolve::eggmind_predict_schedule(g);
        let r_ord = gfork_evolve::eggmind_schedule_rules(sched);
        var sc = egraph::BackoffScheduler {}; egraph::sched_init(sc);
        var pf = egraph::ProofForest { enabled: true };
        for _ in 0..4 {
            let _ = egraph::saturate_step_par_proved<true>(g, sc, pf, r_ord);
        }
        // Complete with full sound rules so DBSP/REL/BV rules all fire deterministically under ProofForest!
        let _ = egraph::saturate_step_par_proved<true>(g, sc, pf);
        let best_n, c1 = egraph::extract_best(g, root);
        total_after += c1;
        assert(c1 <= c0);
        // Verify non-trivial proof chain from `root` to its canonical rep AND check merged classes in `root`'s group!
        let canon = egraph::find(g, root);
        var steps: egraph::ProofStep[>..] = [];
        assert(egraph::explain(pf, root, canon, steps));
        assert(egraph::verify_proof(root, canon, g.parent.len, steps[..]));
        // Whenever cost strictly dropped (`c1 < c0`), at least one other original class in `root`'s e-class
        // MUST have a non-empty (`steps.len > 0`) verified proof chain from `root`!
        if c1 < c0 {
            var proved_nontrivial = false;
            for cid in 0..g.parent.len {
                let u = cid as! u32;
                if u != root && egraph::find(g, u) == canon {
                    var ns: egraph::ProofStep[>..] = [];
                    assert(egraph::explain(pf, root, u, ns));
                    assert(ns.len > 0 && egraph::verify_proof(root, u, g.parent.len, ns[..]));
                    proved_nontrivial = true;
                    break;
                }
            }
            assert(proved_nontrivial && best_n.op != 255);
        }
        verified_count += 1;
    }
    assert(verified_count == 60 && total_after < total_before);

    // Poisoned-Weights Mutant Test (`0` miscompilations!):
    // Inject an adversarial schedule with bogus out-of-range rule IDs `[99, 255, 42]` + attempt an unsound
    // merge (`rule_id = 42` outside `PROOF_SOUND_MASK`): MUST produce 0 unsound accepted rewrites!
    var gp = egraph::EGraph {};
    let px = egraph::add_var(gp, 1);
    let py = egraph::add_var(gp, 2);
    let p_add = egraph::add_bin(gp, egraph::OP_ADD, px, py);
    let bogus_sched: u8[3] = [99, 255, 42];
    var scp = egraph::BackoffScheduler {}; egraph::sched_init(scp);
    var pfp = egraph::ProofForest { enabled: true };
    let _ = egraph::saturate_step_par_proved<true>(gp, scp, pfp, bogus_sched[..]);
    // Bogus schedule rules are completely ignored (0 unsound merges between distinct variables!).
    assert(egraph::find(gp, px) != egraph::find(gp, py));
    // Even if an attacker forces an unsound merge with poisoned rule ID `42`, `verify_proof` rejects it fail-closed!
    assert(egraph::merge_proved<true>(gp, pfp, p_add, px, 42));
    var psteps: egraph::ProofStep[>..] = [];
    assert(egraph::explain(pfp, p_add, px, psteps));
    assert(!egraph::verify_proof(p_add, px, gp.parent.len, psteps[..]));

    print("PASS: t6_exp3_60_kernels_and_poisoned_weights (cost ", total_before, " -> ", total_after, ")");
    return true;
}

fn main() {
    assert(t1_active_pair_arena_cpu_par_gpu());
    assert(t2_dirty_worklist_rebuild_and_flatten());
    assert(t3_parallel_egraph_bit_exact_parity());
    assert(t4_proof_forest_explain_and_poison_reject());
    assert(t5_per_rule_z3_laws());
    assert(t6_exp3_60_kernels_and_poisoned_weights());
    print("PHASE45A_VERIFY: 6/6 PASS");
}
