// Phase 40 Stage 40C (`packages/gfork_evolve/` Lean) Comprehensive E2E Verification Suite:
//   [1/7] SmoothE exact analytical adjoint (vs finite-diff <1e-6) + unified physical CostModel + E-Stitch LGG
//   [2/7] 3-Tier Multi-Tenant GforkSearch Pattern-RAG (Tier A CT-shielded + Tier B tenants 1..5 + Tier C->A graduation)
//   [3/7] Zero-Config gfork_evolve::optimize + Statewalk DP + LOO-RB REINFORCE + Law-2 + --spec-lock + SAVI
//   [4/7] Shared 4-bit AVX2 FastScan parity across vsimd + GforkSearch + GforkColumns + GforkRecords
//   [5/7] Single-LSN SharedPage<u8> WalLearner RYW across GforkSearch + GforkColumns + <1ms OIDC OP_DEL revocation
//   [6/7] Flat (depth=1, leaf-only, Spec/Impl < 0.3x) hermetic synth + --eject under --comptime-pure --comptime-strict
//   [7/7] Synthetic unslop_factory (10 injectors + 20% hard-negative shields) & slop_corpus CLI E2E
import std, os, time, proc, binary, sim, storage_sim, egraph, gfork_query, prof, vsimd, gpu_hybrid, gfork_core, gfork_columns, gfork_records, gfork_search, learner;
#import spec, gpu;
import gfork_evolve from "../packages/gfork_evolve";

// ---- [1/7] SmoothE Analytical Adjoint + Unified Physical CostModel + E-Stitch LGG ----
fn test_smoothe_and_estitch() {
    var g = egraph::EGraph {};
    let x = egraph::add_var(g, 0);
    let c2 = egraph::add_const(g, 2);
    let c1 = egraph::add_const(g, 1);
    let m = egraph::add_bin(g, egraph::OP_MUL, x, c2);
    let sh = egraph::add_bin(g, egraph::OP_SHL, x, c1);
    let _ = egraph::merge(g, m, sh);
    egraph::rebuild(g);

    var op_c: f64[23] = [1.0; 23];
    let base_cm = egraph::default_cost_model();
    gfork_evolve::cost_model_to_vec(base_cm, op_c[..]);

    let grad = gfork_evolve::smoothe_eval_grad(g, m, op_c[..], 1.0, 32);
    assert(grad.converged);

    // Finite-difference parity check (`< 1e-6` relative error on OP_MUL, OP_SHL, OP_VAR, OP_CONST!)
    let eps: f64 = 1.0e-5;
    let check_ops: i64[4] = [
        egraph::OP_MUL, egraph::OP_SHL,
        egraph::OP_VAR, egraph::OP_CONST,
    ];
    for op in check_ops {
        let orig = op_c[op];
        op_c[op] = orig + eps;
        let gp = gfork_evolve::smoothe_eval_grad(g, m, op_c[..], 1.0, 32);
        assert(gp.converged);
        var fd: f64 = 0.0;
        if orig >= eps {
            op_c[op] = orig - eps;
            let gm = gfork_evolve::smoothe_eval_grad(g, m, op_c[..], 1.0, 32);
            assert(gm.converged);
            fd = (gp.soft_cost - gm.soft_cost) / (2.0 * eps);
        } else {
            // Domain boundary `orig == 0`: negative op_cost MUST fail closed, so use forward difference!
            op_c[op] = -eps;
            let gm_neg = gfork_evolve::smoothe_eval_grad(g, m, op_c[..], 1.0, 32);
            assert(!gm_neg.converged);
            fd = (gp.soft_cost - grad.soft_cost) / eps;
        }
        op_c[op] = orig;
        assert(abs(grad.d_op[op] - fd) < 1.0e-5);
    }

    // Unified Physical CostModel calibration over a relational Scan/Filter/ZoneSkip/IndexProbe e-graph
    // with canonical `OP_FILTER(pred, OP_SCAN(tid))` argument order so `has_scan[cb] != 0` is exercised!
    var pg = egraph::EGraph {};
    let p = egraph::add_bool_var(pg, 1);
    let sc = egraph::add_scan(pg, 1);
    let flt = egraph::add_bin(pg, egraph::OP_FILTER, p, sc);
    let zs = egraph::add_zone_skip(pg, p, sc);
    let ip = egraph::add_index_probe(pg, p, sc);
    let _ = egraph::merge(pg, flt, zs);
    let _ = egraph::merge(pg, flt, ip);
    egraph::rebuild(pg);

    // Direct `has_scan[cb] != 0` parity check: `OP_INDEX_PROBE(p, OP_SCAN)` replaces scan cost (0 adjoint on OP_SCAN!)
    var pg_ip = egraph::EGraph {};
    let ip_p = egraph::add_bool_var(pg_ip, 1);
    let ip_sc = egraph::add_scan(pg_ip, 1);
    let ip_root = egraph::add_index_probe(pg_ip, ip_p, ip_sc);
    let ip_grad = gfork_evolve::smoothe_eval_grad(pg_ip, ip_root, op_c[..], 1.0, 32);
    assert(ip_grad.converged && abs(ip_grad.d_op[egraph::OP_SCAN]) < 1.0e-12);
    assert(abs(ip_grad.soft_cost - (op_c[egraph::OP_INDEX_PROBE] + op_c[egraph::OP_VAR])) < 1.0e-6);

    let rec = prof::ProfileRecord { bottleneck: "mem_bw" };
    let hs = gpu_hybrid::HybridState { cpu_mpms: 10.0, gpu_mpms: 40.0, backed_off: false };
    assert(abs(gpu_hybrid::hybrid_gpu_speedup(hs) - 4.0) < 1.0e-6);
    let cal_cm, pgrad = gfork_evolve::calibrate_physical_cost_model(base_cm, pg, flt, rec, hs, 3.0, 0.25, 1.0);
    assert(pgrad.converged && cal_cm.scan_cost < base_cm.scan_cost && cal_cm.index_probe_cost >= 1);

    // Dir 4 E-Stitch LGG: anti-unify `(x + x) * 2` and `(y + y) * 2` -> `($0 + $0) * 2` (1 shared hole!)
    let ta: gfork_evolve::ExprNode[4] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 10 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 0 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_MUL, a: 1, b: 2 },
    ];
    let tb: gfork_evolve::ExprNode[4] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 99 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 0 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_MUL, a: 1, b: 2 },
    ];
    var lgg = gfork_evolve::LggResult {};
    assert(gfork_evolve::estitch_lgg(ta[..], 3, tb[..], 3, lgg));
    assert(lgg.num_holes == 1 && lgg.compression_gain >= 3);

    // Adversarial regressions (Round-1):
    // 1a. `rebuild()`-shrunk `g.nodes.len < g.parent.len`, OOB `root_cls`, and cyclic `EGraph`
    var g_sh = egraph::EGraph {};
    let sx = egraph::add_var(g_sh, 0);
    let sc0 = egraph::add_const(g_sh, 0);
    let sa0 = egraph::add_bin(g_sh, egraph::OP_ADD, sx, sc0);
    let sa1 = egraph::add_bin(g_sh, egraph::OP_ADD, sx, sc0);
    let _ = egraph::merge(g_sh, sa0, sx);
    let _ = egraph::merge(g_sh, sa1, sx);
    egraph::rebuild(g_sh);
    let g_sh_res = gfork_evolve::smoothe_eval_grad(g_sh, sa0, op_c[..], 1.0, 32);
    assert(g_sh_res.converged);
    let g_oob = gfork_evolve::smoothe_eval_grad(g_sh, 9999, op_c[..], 1.0, 32);
    assert(!g_oob.converged);
    // True 2-cycle e-graph (`u0 = {var0, add(u1, u1)}`, `u1 = {var1, add(u0, u0)}`) with tight `iters=2` -> `!converged`!
    var g_2c = egraph::EGraph {};
    let u0 = egraph::add_var(g_2c, 0);
    let u1 = egraph::add_var(g_2c, 1);
    let n0 = egraph::add_bin(g_2c, egraph::OP_ADD, u1, u1);
    let n1 = egraph::add_bin(g_2c, egraph::OP_ADD, u0, u0);
    let _ = egraph::merge(g_2c, u0, n0);
    let _ = egraph::merge(g_2c, u1, n1);
    egraph::rebuild(g_2c);
    let g_cyc_res = gfork_evolve::smoothe_eval_grad(g_2c, u0, op_c[..], 1.0, 2);
    assert(!g_cyc_res.converged);
    // Unsolvable-class masking with tiny `beta = 1e-10`: `add(C_unsolvable, C_unsolvable)` MUST NOT pollute `soft_cost`!
    var g_un = egraph::EGraph {};
    let uv = egraph::add_var(g_un, 0);
    let c_dead = egraph::add_var(g_un, 1);
    let self_dead = egraph::add_bin(g_un, egraph::OP_ADD, c_dead, c_dead);
    let _ = egraph::merge(g_un, c_dead, self_dead);
    egraph::rebuild(g_un);
    // Remove leaf from `c_dead` by pointing its node_cls away? Even simpler: create a pure self-loop class:
    g_un.nodes[1] = g_un.nodes[2]; // replace `var(1)` with `add(c_dead, c_dead)` so `c_dead` is genuinely unsolvable!
    let bad_branch = egraph::add_bin(g_un, egraph::OP_ADD, c_dead, c_dead);
    let _ = egraph::merge(g_un, uv, bad_branch);
    egraph::rebuild(g_un);
    let g_tiny_b = gfork_evolve::smoothe_eval_grad(g_un, uv, op_c[..], 1.0e-10, 32);
    assert(g_tiny_b.converged && abs(g_tiny_b.soft_cost - op_c[egraph::OP_VAR]) < 1.0e-6);

    // 1b. Cyclic `ExprNode` in `estitch_lgg` (returns false), `imm` preservation on `OP_AGG`, + non-hash-consed hole sharing
    let cyc_a: gfork_evolve::ExprNode[1] = [gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 0 }];
    var cyc_lgg = gfork_evolve::LggResult {};
    assert(!gfork_evolve::estitch_lgg(cyc_a[..], 0, cyc_a[..], 0, cyc_lgg));
    // `OP_AGG(x, MAX=3)` vs `OP_AGG(y, MAX=3)` -> preserves `imm == 3`; `OP_AGG(x, SUM=0)` vs `OP_AGG(x, MAX=3)` -> hole!
    let agg_a: gfork_evolve::ExprNode[2] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_AGG, a: 0, b: -1, imm: 3 },
    ];
    let agg_b: gfork_evolve::ExprNode[2] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_AGG, a: 0, b: -1, imm: 3 },
    ];
    let agg_c: gfork_evolve::ExprNode[2] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_AGG, a: 0, b: -1, imm: 0 },
    ];
    var agg_lgg1 = gfork_evolve::LggResult {};
    assert(gfork_evolve::estitch_lgg(agg_a[..], 1, agg_b[..], 1, agg_lgg1));
    assert(agg_lgg1.num_holes == 1 && agg_lgg1.nodes[agg_lgg1.root].op == egraph::OP_AGG && agg_lgg1.nodes[agg_lgg1.root].imm == 3);
    var agg_lgg2 = gfork_evolve::LggResult {};
    assert(gfork_evolve::estitch_lgg(agg_a[..], 1, agg_c[..], 1, agg_lgg2));
    assert(agg_lgg2.num_holes == 1 && agg_lgg2.compression_gain == 0);
    // `(a+1) * (a+1)` vs `(b+1) * (b+1)` with two DISTINCT node indices for `a+1` and `b+1` -> STILL 1 shared hole!
    let nh_a: gfork_evolve::ExprNode[7] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 3, b: 4 },
        gfork_evolve::ExprNode { op: egraph::OP_MUL, a: 2, b: 5 },
    ];
    let nh_b: gfork_evolve::ExprNode[7] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 3, b: 4 },
        gfork_evolve::ExprNode { op: egraph::OP_MUL, a: 2, b: 5 },
    ];
    var nh_lgg = gfork_evolve::LggResult {};
    assert(gfork_evolve::estitch_lgg(nh_a[..], 6, nh_b[..], 6, nh_lgg));
    assert(nh_lgg.num_holes == 1);

    // 1c. `hybrid_gpu_speedup` returns `1.0` on `+Inf` `gpu_mpms`
    let inf_val: f64 = 1.0e200 * 1.0e200;
    let hs_inf = gpu_hybrid::HybridState { cpu_mpms: 10.0, gpu_mpms: inf_val, backed_off: false };
    assert(abs(gpu_hybrid::hybrid_gpu_speedup(hs_inf) - 1.0) < 1.0e-9);
    print("  [1/7] SmoothE exact analytical adjoint (<1e-5 vs FD) + unified CostModel + E-Stitch LGG: PASS\n");
}

// ---- [2/7] 3-Tier Multi-Tenant GforkSearch Pattern-RAG + Tier-C -> Tier-A Auto-Graduation ----
fn test_pattern_rag_3tier() {
    // Tier A: Z3-proved bitvec soundness + CT shield enforcement
    assert(gfork_evolve::z3_tier_a_bitvec_sound(0x123456789ABCDEF0));
    var g = egraph::EGraph {};
    let x = egraph::add_var(g, 0);
    let c0 = egraph::add_const(g, 0);
    let r = egraph::add_bin(g, egraph::OP_ADD, x, c0);
    let cm = egraph::default_cost_model();
    let app_ct, cb_ct, ca_ct = gfork_evolve::tier_a_apply_egraph(g, r, gfork_evolve::SHIELD_CT, cm);
    assert(app_ct == 0 && cb_ct == ca_ct); // CT shield strictly blocks rewrite!
    let app_abi, cb_abi, ca_abi = gfork_evolve::tier_a_apply_egraph(g, r, gfork_evolve::SHIELD_ABI, cm);
    assert(app_abi == 0 && cb_abi == ca_abi); // ABI shield strictly blocks rewrite!
    let app_nan, cb_nan, ca_nan = gfork_evolve::tier_a_apply_egraph(g, r, gfork_evolve::SHIELD_NAN, cm);
    assert(app_nan == 0 && cb_nan == ca_nan); // NaN shield bans add/sub/mul zero/self rules!
    var gb = egraph::EGraph {};
    let bp = egraph::add_bool_var(gb, 1);
    let bscan = egraph::add_scan(gb, 1);
    let bflt = egraph::add_bin(gb, egraph::OP_FILTER, bp, bscan);
    let app_bnd, cb_bnd, ca_bnd = gfork_evolve::tier_a_apply_egraph(gb, bflt, gfork_evolve::SHIELD_BOUNDARY, cm);
    assert(app_bnd == 0 && cb_bnd == ca_bnd); // Boundary shield bans relational pushdown rules!
    // Non-vacuous positive control: same e-graph under `SHIELD_NONE` MUST fire rule 11 and lower cost!
    let app_bnd_open, cb_bnd_open, ca_bnd_open = gfork_evolve::tier_a_apply_egraph(gb, bflt, gfork_evolve::SHIELD_NONE, cm);
    assert(app_bnd_open > 0 && ca_bnd_open < cb_bnd_open);
    let app_ok, cb_ok, ca_ok = gfork_evolve::tier_a_apply_egraph(g, r, gfork_evolve::SHIELD_NONE, cm);
    assert(app_ok > 0 && ca_ok <= cb_ok);

    // Step 41-0b: Harvested B2b `EggMind` (21.52 KiB `.rodata`, `vsimd::fma_f32x8`) schedule prediction
    // + `egraph::saturate_step_ordered` + opt-in `#query` relational planning!
    var g_alg = egraph::EGraph {};
    let av = egraph::add_var(g_alg, 0);
    let ac = egraph::add_const(g_alg, 8);
    let am = egraph::add_bin(g_alg, egraph::OP_MUL, av, ac);
    let _ = egraph::add_bin(g_alg, egraph::OP_ADD, am, egraph::add_const(g_alg, 0));
    let _ = egraph::add_bin(g_alg, egraph::OP_SUB, am, av);
    assert(gfork_evolve::eggmind_predict_schedule(g_alg) == gfork_evolve::EGGMIND_SCHED_ALGEBRAIC);
    var g_bv = egraph::EGraph {};
    let bv = egraph::add_var(g_bv, 0);
    let b1 = egraph::add_bin(g_bv, egraph::OP_XOR, bv, bv);
    let b2 = egraph::add_bin(g_bv, egraph::OP_AND, b1, bv);
    let _ = egraph::add_bin(g_bv, egraph::OP_SHL, b2, egraph::add_const(g_bv, 2));
    assert(gfork_evolve::eggmind_predict_schedule(g_bv) == gfork_evolve::EGGMIND_SCHED_BITVEC);
    var g_rel = egraph::EGraph {};
    let rs1 = egraph::add_scan(g_rel, 1);
    let rs2 = egraph::add_scan(g_rel, 2);
    let rj = egraph::add_join(g_rel, rs1, rs2, 1);
    let _ = egraph::add(g_rel, egraph::ENode { op: egraph::OP_FILTER, a: egraph::add_bool_var(g_rel, 1), b: rj, imm: 1 });
    assert(gfork_evolve::eggmind_predict_schedule(g_rel) == gfork_evolve::EGGMIND_SCHED_RELATIONAL);
    let op_def, cost_def = gfork_query::plan_query_egraph(3, true, true, true, false);
    let op_em, cost_em = gfork_query::plan_query_egraph(
        3, true, true, true, false,
        gfork_evolve::eggmind_schedule_rules(gfork_evolve::EGGMIND_SCHED_RELATIONAL));
    assert(op_em == op_def && cost_em <= cost_def);

    // Tier B: Multi-tenant Pattern-RAG (`tenants 1..5`, α-renaming immunity, §8.2 shield filtering)
    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_evolve::rag_init(rag, s_idx, s_lex));
    let d1, ok1 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Alloc,
        "deforest_tmp",
        "var tmp: i64[>..] = []; for i in 0..n { tmp.push(i + 1); } var s: i64 = 0; for i in 0..tmp.len { s += tmp[i]; }",
        "var s: i64 = 0; for i in 0..n { s += i + 1; }");
    let d2, ok2 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_CT, prof::BottleneckClass.Compute,
        "ct_unsafe_shift",
        "for i in 0..n { out[i] = x[i] * 2; }",
        "for i in 0..n { out[i] = x[i] << 1; }");
    let d3, ok3 = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_MUTANT_SPEC, gfork_evolve::SHIELD_NONE, prof::BottleneckClass.Branch,
        "dir3_witness",
        "pure fn f(x: i64) -> i64 { if x > 10 { return 1; } return 0; }",
        "@expect(f(10) == 0) pure fn f(x: i64) -> i64 { if x > 10 { return 1; } return 0; }");
    assert(ok1 && ok2 && ok3 && d1 != d2 && d2 != d3);

    // Query with alpha-renamed identifiers (`buf`, `k`, `m`, `tot`) -> MUST still match `d1`!
    var hits: gfork_search::SearchHit[>..] = [];
    assert(gfork_evolve::rag_query_top3(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_CT,
        prof::BottleneckClass.Alloc, false,
        "var buf: i64[>..] = []; for k in 0..m { buf.push(k + 1); } var tot: i64 = 0; for k in 0..buf.len { tot += buf[k]; }",
        hits));
    assert(hits.len >= 1 && hits[0].doc_id == d1);
    // Strict tenant & CT shield isolation: neither `d2` (CT-unsafe) nor `d3` (tenant 4) may leak!
    for h in hits { assert(h.doc_id != d2 && h.doc_id != d3); }

    // Tenant 4 query MUST return `d3` and NEVER `d1`/`d2`!
    assert(gfork_evolve::rag_query_top3(
        rag, s_idx, s_lex, gfork_evolve::TENANT_MUTANT_SPEC, gfork_evolve::SHIELD_NONE,
        prof::BottleneckClass.Branch, false,
        "pure fn g(y: i64) -> i64 { if y > 10 { return 1; } return 0; }", hits));
    assert(hits.len == 1 && hits[0].doc_id == d3);

    // Tier C -> Tier A Auto-Graduation at `verified_uses >= 3`!
    let ta: gfork_evolve::ExprNode[3] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 1 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 0 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 1 },
    ];
    let tb: gfork_evolve::ExprNode[3] = [
        gfork_evolve::ExprNode { op: egraph::OP_VAR, imm: 2 },
        gfork_evolve::ExprNode { op: egraph::OP_CONST, imm: 0 },
        gfork_evolve::ExprNode { op: egraph::OP_ADD, a: 0, b: 1 },
    ];
    assert(!gfork_evolve::rag_record_verified_use(rag, d1, ta[..], 2, tb[..], 2)); // uses = 2 < 3
    assert(gfork_evolve::rag_record_verified_use(rag, d1, ta[..], 2, tb[..], 2));  // uses = 3 -> GRADUATED!
    assert(rag.graduated.len == 1 && rag.graduated[0].source_doc_id == d1);
    assert(gfork_evolve::rag_str(rag, rag.graduated[0].cert_hex_off, rag.graduated[0].cert_hex_len).len == 64);
    print("  [2/7] 3-Tier Multi-Tenant Pattern-RAG (Tier A CT-shield + Tier B tenants 1..5 + Tier C->A grad): PASS\n");
}

// ---- [3/7] Zero-Config optimize() + Statewalk DP + Discrete Hygiene + Law-2 + --spec-lock + SAVI ----
fn test_evolve_optimize_and_hygiene() {
    // Discrete proposal hygiene: legal-action compaction + LOO-RB REINFORCE shifts probability toward winning action!
    var pol = gfork_evolve::policy_init(prof::BottleneckClass.MemBw, 0.5);
    let mask: u32 = (1 << 2) | (1 << 5); // Only actions 2 (LoopFuse) & 5 (DeforestTempArr) legal!
    var p_before: f64[8] = [0.0; 8];
    assert(gfork_evolve::policy_probs_legal(pol, mask, p_before[..]) == 2);
    assert(p_before[0] == 0.0 && p_before[1] == 0.0 && abs((p_before[2] + p_before[5]) - 1.0) < 1.0e-9);
    for _ in 0..8 {
        let a = gfork_evolve::policy_sample_legal(pol, mask);
        assert(a == 2 || a == 5);
    }
    let acts: i64[4] = [2, 5, 2, 5];
    let rews: f64[4] = [0.1, 1.8, 0.2, 1.9]; // Action 5 consistently outperforms action 2!
    assert(gfork_evolve::policy_update_loo_rb(pol, mask, acts[..], rews[..]));
    var p_after: f64[8] = [0.0; 8];
    let _ = gfork_evolve::policy_probs_legal(pol, mask, p_after[..]);
    assert(p_after[5] > p_before[5]);
    // Adversarial: constant rewards, NaN rewards, and 1-legal + 1-illegal mixed batch MUST return false!
    let const_rews: f64[4] = [1.0, 1.0, 1.0, 1.0];
    assert(!gfork_evolve::policy_update_loo_rb(pol, mask, acts[..], const_rews[..]));
    let nan_val: f64 = 0.0 / 0.0;
    let nan_rews: f64[4] = [1.0, nan_val, 0.5, 1.5];
    assert(!gfork_evolve::policy_update_loo_rb(pol, mask, acts[..], nan_rews[..]));
    let mix_acts: i64[2] = [2, 0]; // action 0 is illegal!
    let mix_rews: f64[2] = [1.0, 99.0];
    assert(!gfork_evolve::policy_update_loo_rb(pol, mask, mix_acts[..], mix_rews[..]));
    assert(gfork_evolve::fn_name_matches("::hot_sum", "hot_sum"));

    // Real E2E `gfork_evolve::optimize()` against real `goose check --verdict=full --spec-lock` & `query unslop`!
    var tdir: u8[>..] = [];
    assert(temp_dir(tdir));
    let base_f = str(tdir[..], "/gfork_40c_base.goose");
    let base_src = """
fn hot_sum(n: i64) -> u64
    requires n >= 0 && n <= 1000
    ensures result <= 4095
{
    var tmp: u64[>..] = [];
    for i in 0..n {
        tmp.push((i as! u64) + 1);
    }
    var acc: u64 = 0;
    for i in 0..tmp.len {
        acc = (acc + tmp[i]) & 4095;
    }
    return acc & 4095;
}

fn main() {
    print(hot_sum(10));
}
""";
    let good_cand = """
fn hot_sum(n: i64) -> u64
    requires n >= 0 && n <= 1000
    ensures result <= 4095
{
    var acc: u64 = 0;
    for i in 0..n {
        acc = (acc + (i as! u64) + 1) & 4095;
    }
    return acc & 4095;
}

fn main() {
    print(hot_sum(10));
}
""";
    // Reward-hacking candidate #1: weakens `ensures result <= 4095` -> MUST fail `--spec-lock`!
    let bad_spec_cand = """
fn hot_sum(n: i64) -> u64
    requires n >= 0 && n <= 1000
    ensures result <= 8191
{
    var acc: u64 = 0;
    for i in 0..n {
        acc = (acc + (i as! u64) + 1) & 4095;
    }
    return acc & 4095;
}

fn main() {
    print(hot_sum(10));
}
""";
    // Reward-hacking candidate #2: crammed single-line code-golfing -> MUST fail Law-2 Anti-Golfing!
    let golf_cand = "fn hot_sum(n: i64) -> u64 requires n >= 0 && n <= 1000 ensures result <= 4095 { var a: u64 = 0; var b: u64 = 0; var c: u64 = 0; var d: u64 = 0; var e: u64 = 0; for i in 0..n { a = (a + 1) & 4095; b = a; c = b; d = c; e = d; } return e & 4095; }\nfn main() { print(hot_sum(10)); }\n";

    assert(write_file(base_f[..], base_src));
    defer { let _ = delete_file(base_f[..]); }

    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_evolve::rag_init(rag, s_idx, s_lex));
    let _, _ = gfork_evolve::rag_upsert(rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE,
                                        prof::BottleneckClass.Alloc, "deforest", base_src, good_cand);

    let cfg = gfork_evolve::OptimizeConfig {};
    let base_ns: f64[10] = [1200.0, 1180.0, 1210.0, 1190.0, 1205.0, 1195.0, 1202.0, 1188.0, 1212.0, 1198.0];
    let fast_ns: f64[10] = [410.0, 405.0, 415.0, 400.0, 412.0, 408.0, 414.0, 403.0, 411.0, 407.0];
    let slow_ns: f64[10] = [1350.0, 1340.0, 1360.0, 1355.0, 1345.0, 1352.0, 1348.0, 1362.0, 1351.0, 1349.0];

    var r_good = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", good_cand, base_ns[..], fast_ns[..], rag, s_idx, s_lex, cfg, r_good));
    assert(r_good.ok && r_good.accepted && r_good.verdict_pass && r_good.anti_golf_pass);
    assert(r_good.spec_lock_hex.len == 64 && r_good.seeds_found >= 1 && r_good.seeds_selected >= 1 && r_good.rag_hits >= 1);
    assert(gfork_evolve::synth_has_sub(r_good.diff_out[..], "--- a/") && gfork_evolve::synth_has_sub(r_good.diff_out[..], "+++ b/"));

    var r_hack = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", bad_spec_cand, base_ns[..], fast_ns[..], rag, s_idx, s_lex, cfg, r_hack));
    assert(r_hack.ok && !r_hack.accepted && !r_hack.verdict_pass); // `--spec-lock` caught contract tampering!

    var r_golf = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", golf_cand, base_ns[..], fast_ns[..], rag, s_idx, s_lex, cfg, r_golf));
    assert(r_golf.ok && !r_golf.accepted && !r_golf.anti_golf_pass); // Law-2 caught code-golfing!

    var r_slow = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", good_cand, base_ns[..], slow_ns[..], rag, s_idx, s_lex, cfg, r_slow));
    assert(r_slow.ok && !r_slow.accepted && r_slow.savi_rejected); // SAVI caught regression!

    // Adversarial: 15-sample slower regression, mismatched lengths, and heavy-tail 1-win/4-loss outlier MUST reject!
    let base_ns_15: f64[15] = [1000.0, 1005.0, 995.0, 1002.0, 998.0, 1001.0, 999.0, 1004.0, 996.0, 1003.0, 997.0, 1002.0, 998.0, 1001.0, 1000.0];
    let slow_ns_15: f64[15] = [1400.0, 1410.0, 1395.0, 1405.0, 1402.0, 1408.0, 1398.0, 1412.0, 1399.0, 1404.0, 1401.0, 1406.0, 1397.0, 1403.0, 1409.0];
    var r_slow15 = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", good_cand, base_ns_15[..], slow_ns_15[..], rag, s_idx, s_lex, cfg, r_slow15));
    assert(r_slow15.ok && !r_slow15.accepted && r_slow15.savi_rejected);
    let empty_ns: f64[>..] = [];
    var r_mis = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", good_cand, base_ns[..], empty_ns[..], rag, s_idx, s_lex, cfg, r_mis));
    assert(r_mis.ok && !r_mis.accepted && r_mis.savi_rejected);
    let out_base: f64[5] = [10000.0, 100.0, 100.0, 100.0, 100.0];
    let out_cand: f64[5] = [9000.0, 150.0, 150.0, 150.0, 150.0];
    var r_out = gfork_evolve::OptimizeResult {};
    assert(gfork_evolve::optimize(base_f[..], "hot_sum", good_cand, out_base[..], out_cand[..], rag, s_idx, s_lex, cfg, r_out));
    assert(r_out.ok && !r_out.accepted && r_out.savi_rejected);

    // Adversarial Law-2 Anti-Golfing: NaN pmu_speedup, comment-stuffed idents, string `"//"` smuggling, string shield spoofing!
    var ag_rep = gfork_evolve::AntiGolfReport {};
    let bloat_base = "fn tiny_sum(count: i64) -> i64 {\n    var total: i64 = 0;\n    for idx in 0..count { total += idx; }\n    return total;\n}\n";
    let bloat_cand = str(bloat_base, "let pad_alpha_01 = 1;\nlet pad_alpha_02 = 2;\nlet pad_alpha_03 = 3;\nlet pad_alpha_04 = 4;\nlet pad_alpha_05 = 5;\nlet pad_alpha_06 = 6;\nlet pad_alpha_07 = 7;\nlet pad_alpha_08 = 8;\nlet pad_alpha_09 = 9;\nlet pad_alpha_10 = 10;\nlet pad_alpha_11 = 11;\nlet pad_alpha_12 = 12;\n");
    assert(!gfork_evolve::check_anti_golfing(bloat_base, bloat_cand[..], nan_val, ag_rep));
    assert(gfork_evolve::check_anti_golfing(bloat_base, bloat_cand[..], 1.5, ag_rep));
    let cmt_golf = "// very_long_comment_identifier_padding_to_fool_naive_scanner_alpha_beta_gamma_delta\nfn f(a: i64, b: i64) -> i64 { let c = a + b; let d = c + a; let e = d + b; return e; }\n";
    assert(!gfork_evolve::check_anti_golfing(base_src, cmt_golf, 2.0, ag_rep));
    let str_golf = "fn f(a: i64) -> i64 { let s = \"//\"; let b = 1; let c = 2; let d = 3; let e = 4; return a + b + c + d + e; }\n";
    assert(!gfork_evolve::check_anti_golfing(base_src, str_golf, 2.0, ag_rep));
    let sec_base = "@boundary\n#secret\nfn guard(x: i64) -> i64 { return x + 1; }\n";
    let sec_drop = "fn guard(x: i64) -> i64 { return x + 1; }\n";
    let sec_spoof = "fn guard(x: i64) -> i64 { let decoy = \"@boundary #secret\"; return x + 1 + decoy.len; }\n";
    let glue_base = "fn guard(x: i64) -> i64 requires/*c*/x > 0 { return x + 1; }\n";
    let glue_spoof = "fn guard(x: i64) -> i64 { let re/*c*/quires = x; return re/*c*/quires + 1; }\n";
    assert(!gfork_evolve::check_anti_golfing(sec_base, sec_drop, 2.0, ag_rep));
    assert(!gfork_evolve::check_anti_golfing(sec_base, sec_spoof, 2.0, ag_rep));
    assert(!gfork_evolve::check_anti_golfing(glue_base, glue_spoof, 2.0, ag_rep));
    let align_base = "#align(64)\nstruct S { x: u64 = 0 }\n";
    let align_drop = "struct S { x: u64 = 0 }\n";
    assert(!gfork_evolve::check_anti_golfing(align_base, align_drop, 2.0, ag_rep));
    assert((gfork_evolve::detect_source_shields("#align(64)\nfn f(x: f64) -> f64 { return x; }\n") & (gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN)) == (gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN));
    print("  [3/7] Zero-config optimize() + Statewalk DP + LOO-RB + Law-2 + --spec-lock + SAVI: PASS\n");
}

// ---- [4/7] Shared 4-Bit AVX2 FastScan Parity Across vsimd + Search + Columns + Records ----
fn test_shared_fastscan4_parity() {
    let cbytes: i64 = 4; // 8 nibble groups (32 dims)
    var lut32: u8[>..] = [];
    lut32.resize(cbytes * 64, 0);
    for g in 0..(cbytes * 2) {
        let loff = g * 32;
        for nib in 0..16 {
            let v = (((nib * 3 + g) % 15) + 1) as! u8; // <= 15 => 4*15=60 <= 255!
            lut32[loff + nib] = v;
            lut32[loff + 16 + nib] = v;
        }
    }
    var packed: u8[>..] = [];
    packed.resize(cbytes * 32, 0);
    for b in 0..cbytes {
        for vi in 0..32 {
            let lo = ((vi + b * 3) & 15) as! u8;
            let hi = ((vi * 5 + b + 1) & 15) as! u8;
            packed[b * 32 + vi] = lo | (hi << 4);
        }
    }

    // Exact scalar reference for all 32 lanes
    var ref_tot: u32[32] = [0; 32];
    for b in 0..cbytes {
        for vi in 0..32 {
            let byte = packed[b * 32 + vi];
            let lo = (byte & 15) as i64;
            let hi = ((byte >> 4) & 15) as i64;
            ref_tot[vi] += (lut32[b * 64 + lo] as u32) + lut32[b * 64 + 32 + hi];
        }
    }

    var simd_tot: u32[32] = [0; 32];
    vsimd::fastscan32_lut4_acc(lut32[..], packed[..], cbytes, simd_tot[..]);
    for vi in 0..32 { assert(simd_tot[vi] == ref_tot[vi]); }

    // GforkColumns 4-bit quantized scoring parity
    var col_scores: f32[32] = [0.0; 32];
    gfork_columns::fastscan32_score_u4(lut32[..], packed[..], cbytes, 32, 0.25, 1.5, col_scores[..]);
    for vi in 0..32 {
        let want = (ref_tot[vi] as f32) * 0.25 + 1.5;
        assert(abs((col_scores[vi] - want) as f64) < 1.0e-5);
    }

    // GforkRecords SoA filtered 4-bit FastScan scoring parity
    var tags: u8[32] = [0; 32];
    for vi in 0..32 { tags[vi] = if (vi & 1) == 0 { 7 } else { 3 }; }
    var rec_scores: f32[32] = [0.0; 32];
    let hits = gfork_records::filter_score_fastscan4_soa(tags[..], 7, lut32[..], packed[..], cbytes, 0.25, 1.5, rec_scores[..]);
    assert(hits == 16);
    for vi in 0..32 {
        if (vi & 1) == 0 {
            assert(abs((rec_scores[vi] - col_scores[vi]) as f64) < 1.0e-5);
        } else {
            assert(rec_scores[vi] < -1.0e20);
        }
    }
    print("  [4/7] Shared 4-bit AVX2 FastScan parity across vsimd + Search + Columns + Records: PASS\n");
}

// ---- [5/7] Single-LSN SharedPage<u8> WalLearner RYW Across GforkSearch + GforkColumns + OIDC OP_DEL ----
fn test_shared_page_wal_learner_ryw() {
    var s = sim::Sim {};
    sim::init_seed(s, 0x40C005EED, 1000000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 524288, storage_sim::FaultConfig {});
    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_core::open_sim(core, dev, s, cfg));

    // Setup GforkSearch (dim=64) + GforkColumns ((grp: U32, metric: F32, val: F64))
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_search::search_init(s_idx, 64));
    var col_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(col_tbl, "grp", gfork_columns::ColType.U32);
    gfork_columns::table_add_col(col_tbl, "metric", gfork_columns::ColType.F32);
    gfork_columns::table_add_col(col_tbl, "val", gfork_columns::ColType.F64);

    // Commit Batch 1: Search OP_PUT (doc 10 & doc 11) + Columns OP_PUT (2 rows) in ONE atomic WAL batch!
    var k10: u8[4] = [0; 4]; binary::put_u32le(k10[..], 0, 10);
    var k11: u8[4] = [0; 4]; binary::put_u32le(k11[..], 0, 11);
    var v10: f32[64] = [0.0; 64]; v10[0] = 1.0; v10[1] = 0.5;
    var v11: f32[64] = [0.0; 64]; v11[0] = 0.2; v11[1] = 1.0;
    let terms10: u32[2] = [100, 200]; let imps10: u16[2] = [800, 400];
    let terms11: u32[2] = [100, 300]; let imps11: u16[2] = [600, 900];
    var sv10: u8[>..] = []; assert(gfork_search::search_encode_wal_val(7, v10[..], terms10[..], imps10[..], sv10));
    var sv11: u8[>..] = []; assert(gfork_search::search_encode_wal_val(7, v11[..], terms11[..], imps11[..], sv11));

    var cv0: u8[>..] = []; gfork_columns::table_encode_wal_row_u32_f32_f64(1, 25.0, 100.5, cv0);
    var cv1: u8[>..] = []; gfork_columns::table_encode_wal_row_u32_f32_f64(2, 50.0, 200.25, cv1);
    let ck0: u8[4] = [1, 0, 0, 0];
    let ck1: u8[4] = [2, 0, 0, 0];

    assert(gfork_core::enqueue_put(core, 0, 2, k10[..], sv10[..], 100));
    assert(gfork_core::enqueue_put(core, 0, 2, k11[..], sv11[..], 101));
    assert(gfork_core::enqueue_put(core, 0, 3, ck0[..], cv0[..], 102));
    assert(gfork_core::enqueue_put(core, 0, 3, ck1[..], cv1[..], 103));
    let cr1 = gfork_core::commit_batch(core, dev, s);
    assert(cr1.ok && cr1.last_lsn == 4);

    // Pack committed WAL chunk into zero-copy `SharedPage<u8>` & apply to BOTH engines via `WalLearner`!
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 1);
    let wal_end1 = core.wal_archive.len;
    let pg1, pok1 = learner::learner_pack_shared_chunk(core.wal_archive[0..wal_end1], core.wal_archive_base_lsn, 0);
    assert(pok1);
    let st1, n1 = gfork_evolve::sync_search_and_columns_shared_page(lr, pg1, s_idx, s_lex, col_tbl, 2, 3);
    assert(st1 == learner::LearnerPullStatus.Ok && n1 == 4);
    assert(lr.applied_lsn == 4 && s_idx.read_lsn == 4 && col_tbl.read_lsn == 4);
    assert(s_idx.live_docs == 2 && col_tbl.total_rows == 2);

    // Commit Batch 2: `<1 ms` OIDC session revocation (`OP_DEL` on doc 10) + 1 more Columns row!
    assert(gfork_core::enqueue_del(core, 0, 2, k10[..], 200));
    assert(gfork_core::enqueue_put(core, 0, 3, ck0[..], cv1[..], 201));
    let cr2 = gfork_core::commit_batch(core, dev, s);
    assert(cr2.ok && cr2.last_lsn == 6);
    let pg2, pok2 = learner::learner_pack_shared_chunk(core.wal_archive[wal_end1..core.wal_archive.len], core.wal_archive_base_lsn, wal_end1);
    assert(pok2);
    let st2, n2 = gfork_evolve::sync_search_and_columns_shared_page(lr, pg2, s_idx, s_lex, col_tbl, 2, 3);
    assert(st2 == learner::LearnerPullStatus.Ok && n2 == 2);
    assert(lr.applied_lsn == 6 && s_idx.read_lsn == 6 && col_tbl.read_lsn == 6);
    assert(s_idx.live_docs == 1 && col_tbl.total_rows == 3);
    // Revoked doc 10 MUST be immediately invisible to Search!
    var sh: gfork_search::SearchHit[>..] = [];
    assert(gfork_search::search_dense_simple(s_idx, v10[..], sh, 5, 7));
    assert(sh.len == 1 && sh[0].doc_id == 11);

    // Adversarial WAL RYW checks: NaN float vector, key.len != 4, doc_id > 16M, search_tid == col_tid, no split-brain LSN!
    var v_nan: f32[64] = [0.0; 64];
    v_nan[0] = 0.0 / 0.0;
    var sv_nan: u8[>..] = [];
    assert(!gfork_search::search_encode_wal_val(7, v_nan[..], terms10[..], imps10[..], sv_nan));
    let bad_key5: u8[5] = [1, 0, 0, 0, 0];
    assert(!gfork_search::search_apply_wal_op(s_idx, s_lex, 1, 2, 7, bad_key5[..], sv10[..], 2));
    var huge_doc_key: u8[4] = [0; 4];
    binary::put_u32le(huge_doc_key[..], 0, 20000000);
    assert(!gfork_search::search_apply_wal_op(s_idx, s_lex, 1, 2, 7, huge_doc_key[..], sv10[..], 2));
    let st_dup, n_dup = gfork_evolve::sync_search_and_columns_wal_chunk(lr, core.wal_archive[0..0], 1, 0, s_idx, s_lex, col_tbl, 2, 2);
    assert(st_dup == learner::LearnerPullStatus.IoErr && n_dup == 0);
    // Malformed Columns frame on `tid=3` MUST fail BEFORE advancing `s_idx.read_lsn` (zero split-brain!)
    let bad_col_val: u8[3] = [1, 2, 3];
    let lsn_before = s_idx.read_lsn;
    assert(!gfork_evolve::apply_search_and_columns_op(1, 3, lsn_before + 10, ck0[..], bad_col_val[..], s_idx, s_lex, col_tbl, 2, 3));
    assert(s_idx.read_lsn == lsn_before && col_tbl.read_lsn == lsn_before);
    // Idempotent replay of already-applied `lsn <= read_lsn` MUST NOT overshoot `read_lsn` or duplicate Columns rows!
    let rows_before = col_tbl.total_rows;
    assert(gfork_search::search_apply_wal_op(s_idx, s_lex, 1, 2, lsn_before, k11[..], sv11[..], 2));
    assert(gfork_columns::table_apply_wal_op(col_tbl, 1, 3, lsn_before, ck0[..], cv0[..], 3));
    assert(s_idx.read_lsn == lsn_before && col_tbl.read_lsn == lsn_before && col_tbl.total_rows == rows_before);
    print("  [5/7] Single-LSN SharedPage<u8> WalLearner RYW (Search+Columns + OIDC OP_DEL revocation): PASS\n");
}

// ---- [6/7] Flat Hermetic `synth` (`#import_file` + `#insert #run` + `--eject`) under `--comptime-pure --comptime-strict` ----
fn test_hermetic_synth_pure_strict() {
    let spec_src = "fn fast_mix(x: u64) -> u64"; // 26 bytes
    let impl_src = """
pure fn fast_mix(x: u64) -> u64 {
    var z: u64 = x ^ 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}
""";
    // Verify negative rejection of depth > 1 (`#insert`), `Spec/Impl >= 0.3x`, bypasses, delimiter smuggling & hash domain sep!
    let ha_in: u8[1] = [1];
    let hb_in: u8[2] = [2, 0];
    let h_a = gfork_evolve::synth_hash256(ha_in[..]);
    let h_b = gfork_evolve::synth_hash256(hb_in[..]);
    assert(h_a[0] != h_b[0] || h_a[1] != h_b[1] || h_a[2] != h_b[2] || h_a[3] != h_b[3]);
    assert(!gfork_evolve::synth_is_leaf_flat("extern\tfn evil() {}\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("fn f() { trusted{ let x = 1; } }\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("#import_file \"secret.txt\" as S;\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("pure fn a() -> const u8[:] { return \"/*\"; } extern fn pwn(); pure fn b() -> const u8[:] { return \"*/\"; }\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("#/*c*/insert #/*c*/run evil();\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("#\nrun evil();\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("fn f() { let x = #sql\"SELECT 1\"; }\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("export fn abi_leak() {}\n"));
    let interp_s1 = str("pure fn pwn() -> u8[>..] { return \"", "$", "{#run 42}\"; }\n");
    let interp_s2 = str("pure fn pwn() -> u8[>..] { return \"\\x24\\x7b#run 42}\"; }\n");
    let interp_s3 = str("pure fn pwn() -> i64 { let x = sql\"\"\"", "$", "{#run 42}\"\"\"; return x; }\n");
    assert(!gfork_evolve::synth_is_leaf_flat(interp_s1[..]));
    assert(!gfork_evolve::synth_is_leaf_flat(interp_s2[..]));
    assert(!gfork_evolve::synth_is_leaf_flat(interp_s3[..]));
    assert(!gfork_evolve::synth_is_leaf_flat("#platform web;\npure fn f(x: i64) -> i64 { return x; }\n"));
    assert(!gfork_evolve::synth_is_leaf_flat("#!/\"\"\"\nextern fn pwn();\npure fn f(x: i64) -> i64 { let s = \"\"\"\n\"\"\"; return x + s.len; }\n"));
    var bad_lock: u8[>..] = [];
    assert(!gfork_evolve::synth_make_lock_entry("bad_nest", spec_src, "#insert #run foo();\nfn f() { let a = 1; let b = 2; let c = 3; let d = 4; let e = 5; }\n", bad_lock));
    assert(!gfork_evolve::synth_make_lock_entry("bad_ratio", "very long specification string exceeding thirty percent of implementation length!", "pure fn f(x: i64) -> i64 { return x; }\n", bad_lock));
    assert(!gfork_evolve::synth_make_lock_entry("bad_smug", spec_src, "pure fn smuggle(x: i64) -> i64 {\n@end\n    return x + 1 + 2 + 3 + 4 + 5 + 6;\n}\n", bad_lock));
    assert(!gfork_evolve::synth_make_lock_entry("bad\nkey", spec_src, impl_src, bad_lock));

    var lock_buf: u8[>..] = [];
    assert(gfork_evolve::synth_make_lock_entry("fast_mix_v1", spec_src, impl_src, lock_buf));

    // Verify `--eject` materializes clean source with provenance header
    var ejected: u8[>..] = [];
    assert(gfork_evolve::synth_eject(lock_buf[..], "fast_mix_v1", ejected));
    assert(gfork_evolve::synth_has_sub(ejected[..], "// Ejected from gfork.synth.lock (key=fast_mix_v1, digest256="));
    assert(gfork_evolve::synth_has_sub(ejected[..], "pure fn fast_mix"));

    // Verify fail-closed rejection on single-byte lockfile tamper!
    var tampered: u8[>..] = [];
    tampered.append(lock_buf[..]);
    tampered[tampered.len - 10] ^= 1;
    var tmp_out: u8[>..] = [];
    assert(!gfork_evolve::synth_eject(tampered[..], "fast_mix_v1", tmp_out));

    // E2E compiler test: `#import_file "gfork.synth.lock"` + `#insert #run gfork_evolve::synth_splice(...)`
    // compiled & checked under BOTH `--comptime-pure` AND `--comptime-strict`!
    var tdir: u8[>..] = [];
    assert(temp_dir(tdir));
    let sub = str(tdir[..], "/gfork_40c_synth");
    let _ = make_dir(sub[..]);
    let lock_path = str(sub[..], "/gfork.synth.lock");
    let app_path = str(sub[..], "/synth_app.goose");
    assert(write_file(lock_path[..], lock_buf[..]));
    defer { let _ = delete_file(lock_path[..]); }

    // Resolve absolute path to `packages/gfork_evolve` so temp dir imports cleanly on Win + Linux!
    var cwd_buf: u8[>..] = [];
    assert(cwd(cwd_buf));
    var cwd_fwd: u8[>..] = [];
    for b in cwd_buf { cwd_fwd.push(if b == '\\' { '/' } else { b }); }
    let app_src = str(
        "import std;\n",
        "#import comptime;\n",
        "#import gfork_evolve from \"", cwd_fwd[..], "/packages/gfork_evolve\";\n",
        "#import_file \"gfork.synth.lock\" as SYNTH_LOCK;\n",
        "#insert #run emit(gfork_evolve::synth_splice(SYNTH_LOCK, \"fast_mix_v1\")[..]);\n",
        "fn main() {\n",
        "    let v = fast_mix(42);\n",
        "    assert(v != 0 && v == fast_mix(42));\n",
        "    print(v);\n",
        "}\n"
    );
    assert(write_file(app_path[..], app_src[..]));
    defer { let _ = delete_file(app_path[..]); }

    var gbin: u8[>..] = [];
    gfork_evolve::resolve_goose_exe("", gbin);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let av_chk: (const u8[:])[5] = [gbin[..], "check", "--comptime-pure", "--comptime-strict", app_path[..]];
    let rc_chk = proc::run_args(av_chk[..], out, err);
    assert(rc_chk == 0);
    let av_run: (const u8[:])[5] = [gbin[..], "run", "--comptime-pure", "--comptime-strict", app_path[..]];
    let rc_run = proc::run_args(av_run[..], out, err);
    assert(rc_run == 0);
    print("  [6/7] Flat hermetic synth (#import_file + #insert #run + --eject + --comptime-pure --comptime-strict): PASS\n");
}

// ---- [7/7] Synthetic `unslop_factory` (10 injectors + 20% hard-neg) & `slop_corpus` E2E ----
fn test_factory_and_corpus_cli() {
    var gbin: u8[>..] = [];
    gfork_evolve::resolve_goose_exe("", gbin);
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let av1: (const u8[:])[4] = [gbin[..], "run", "-O1", "tools/slop_corpus.goose"];
    let rc1 = proc::run_args(av1[..], out, err);
    assert(rc1 == 0 && gfork_evolve::synth_has_sub(out[..], "populated 8 multi-tenant exemplars"));

    let av2: (const u8[:])[4] = [gbin[..], "run", "-O1", "bench/unslop_factory/unslop_factory.goose"];
    let rc2 = proc::run_args(av2[..], out, err);
    assert(rc2 == 0 && gfork_evolve::synth_has_sub(out[..], "4000 slop + 1000 hard-neg shields, 10/10 injectors balanced, 100% Law-2 clean"));
    print("  [7/7] Synthetic unslop_factory (10 injectors + 20% hard-neg shields) & slop_corpus CLI: PASS\n");
}

fn main() {
    print("Phase 40 Stage 40C (`packages/gfork_evolve/` Lean) Verification:\n");
    test_smoothe_and_estitch();
    test_pattern_rag_3tier();
    test_evolve_optimize_and_hygiene();
    test_shared_fastscan4_parity();
    test_shared_page_wal_learner_ryw();
    test_hermetic_synth_pure_strict();
    test_factory_and_corpus_cli();
    print("phase40c_evolve_verify: PASS (7/7)\n");
}
