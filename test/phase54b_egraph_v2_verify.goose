// Phase 54B (`54B-UNSLOP-CALM-CLP-V2`) Verification Suite:
//   1. Bug #1 (`eggmind_export_gfm_v2` ReLU2 preservation): 64/64 exact class parity vs SIMD
//      `eggmind_predict_from_features`, explicit ReLU2-divergent input check, BLAKE3 tamper fail-closed,
//      truncated/bad-header fail-closed, and NaN input safe fallback.
//   2. Bug #2 (`mine_and_graduate_rewrites` fail-closed): unproved mined candidates NEVER merge into
//      live `EGraph`/`ProofForest`; `apply_verified_rewrite` rejects unverified & accepts Z3-promoted
//      64-hex rewrites; direct `z3_smt_hash` merges & verifies cleanly.
//   3. Bug #3 (`ir_egraph::ml_fuse_and_extract_proved` phantom `-20` cost fix + unified extractor):
//      honest `ML_OP_MATMUL` operand cost prevents phantom preference for `FusedMatMulBias` over
//      cheaper `Add(FusedQMatMul(heavy_x, qw), b)`, while plain `Relu(Add(MatMul, b))` still fuses!
//   4. Bug #4 (`smoothe::vec_to_cost_model`): projects all 9 `CostModel` fields incl. `project_cost`
//      (`OP_PROJECT`) and `delta_cost` (`OP_DELTA`) with clamp/NaN guards.
//   5. Unified `DiscretePolicy == DynPolicy` (`driver.goose`): 8-action bottleneck prior & 24-action
//      extended masks share one LOO-RB/Welford engine with fail-closed NaN/constant/illegal guards.
//   6. Opcode-indexed dirty-class worklist saturation (`stdlib/egraph.goose`): exact fixpoint parity
//      across arithmetic/bitwise/boolean/relational/DBSP graphs + worklist node-visit reduction & speed.
//   7. Destroy-and-Repair LNS (`egraph::extract_lns_repair`): escapes tree-cost local minimum on a
//      shared-subexpression DAG with `ProofForest` verification + fail-closed invalid/cyclic guards.
import std, math, test, egraph, prof;
import gfork_ml.ir_egraph;
import gfork_evolve;

fn main() {
    var t = test::begin();

    // =========================================================================
    // 1. Bug #1: `eggmind_export_gfm_v2` preserves ReLU2 (64/64 exact parity!)
    // =========================================================================
    {
        var blob: u8[>..] = [];
        let exp_ok = gfork_evolve::eggmind_export_gfm_v2(blob);
        test::check(t, "eggmind_export_gfm_v2 emits full 2-hidden-layer .gfm v2 blob",
                    exp_ok && blob.len == 28 + (64 * 16 + 64 + 64 * 64 + 64 + 4 * 64 + 4) * 4 + 32,
                    str("ok=", exp_ok, " len=", blob.len));

        // Sweep 64 diverse inputs (including negative/high-magnitude vectors exercising ReLU2 clipping).
        var parity_hits: i64 = 0;
        var seen_mask: u32 = 0;
        for s in 0..64 {
            var x: f32[16] = [0.0; 16];
            for k in 0..16 {
                let raw = (((s * 37 + k * 17 + 11) % 21) - 10) as f32;
                x[k] = raw * 0.35;
            }
            let c_ref = gfork_evolve::eggmind_predict_from_features(x);
            let c_gfm, ok_gfm = gfork_evolve::eggmind_predict_from_gfm_v2(blob[..], x);
            if ok_gfm && c_gfm == c_ref { parity_hits += 1; }
            if c_ref >= 0 && c_ref < 4 { seen_mask |= (1 as u32) << (c_ref as! u32); }
        }
        test::check(t, "eggmind_predict_from_gfm_v2 matches SIMD 2-layer ReLU2 on 64/64 diverse inputs",
                    parity_hits == 64 && seen_mask != 0,
                    str("hits=", parity_hits, " seen_mask=", seen_mask));

        // Explicit anti-vacuity proof: compare against linear-folded (no-ReLU2) head on the same 64 inputs
        // to confirm ReLU2 actually changes outputs on live `EGGMIND_W1/W2/W3` weights!
        var linear_diffs: i64 = 0;
        for s in 0..64 {
            var x: f32[16] = [0.0; 16];
            for k in 0..16 {
                let raw = (((s * 37 + k * 17 + 11) % 21) - 10) as f32;
                x[k] = raw * 0.35;
            }
            var h1: f32[64] = [0.0; 64];
            for o in 0..64 {
                var a: f32 = gfork_evolve::EGGMIND_B1[o];
                for k in 0..16 { a += gfork_evolve::EGGMIND_W1[o * 16 + k] * x[k]; }
                h1[o] = if a > 0.0 { a } else { 0.0 };
            }
            var h2_lin: f32[64] = [0.0; 64];
            for o in 0..64 {
                var a: f32 = gfork_evolve::EGGMIND_B2[o];
                for k in 0..64 { a += gfork_evolve::EGGMIND_W2[o * 64 + k] * h1[k]; }
                h2_lin[o] = a; // deliberately omit ReLU2!
            }
            var best_lin: i64 = 3;
            var best_v: f32 = -1.0e30 as f32;
            for c in 0..4 {
                var a: f32 = gfork_evolve::EGGMIND_B3[c];
                for h in 0..64 { a += gfork_evolve::EGGMIND_W3[c * 64 + h] * h2_lin[h]; }
                if a > best_v { best_v = a; best_lin = c; }
            }
            let c_gfm, _ = gfork_evolve::eggmind_predict_from_gfm_v2(blob[..], x);
            if best_lin != c_gfm { linear_diffs += 1; }
        }
        test::check(t, "anti-vacuity: ReLU2 preservation disagrees with buggy linear-folded head on live weights",
                    linear_diffs > 0, str("linear_diffs=", linear_diffs));

        // BLAKE3 tamper detection & truncated/NaN fail-closed guards.
        var bad_blob: u8[>..] = [];
        bad_blob.append(blob[..]);
        bad_blob[40] ^= 1;
        let x0: f32[16] = [0.1; 16];
        let _, ok_tamper = gfork_evolve::eggmind_predict_from_gfm_v2(bad_blob[..], x0);
        let _, ok_trunc = gfork_evolve::eggmind_predict_from_gfm_v2(blob[..64], x0);
        var x_nan: f32[16] = [0.1; 16];
        x_nan[3] = (0.0 as f32) / 0.0;
        let c_nan, ok_nan = gfork_evolve::eggmind_predict_from_gfm_v2(blob[..], x_nan);
        test::check(t, "eggmind_predict_from_gfm_v2 rejects tampered/truncated blobs & handles NaN safely",
                    !ok_tamper && !ok_trunc && ok_nan && c_nan == gfork_evolve::EGGMIND_SCHED_FULL,
                    str("tamper=", ok_tamper, " trunc=", ok_trunc, " nan=", c_nan, "/", ok_nan));
    }

    // =========================================================================
    // 2. Bug #2: `mine_and_graduate_rewrites` NEVER merges unproved into live `g`
    // =========================================================================
    {
        var g = egraph::EGraph {};
        var pf = egraph::ProofForest { enabled: true, .. };
        let x = egraph::add_var(g, 0);
        let a = egraph::add_bin(g, egraph::OP_ADD, x, x);
        let b = egraph::add_bin(g, egraph::OP_MUL, x, egraph::add_const(g, 2));
        var mined: egraph::MinedRewrite[>..] = [];
        let n_cand = egraph::mine_and_graduate_rewrites(g, pf, 1, 16, egraph::PROOF_RULE_ADD_IDENT, mined);
        var psteps: egraph::ProofStep[>..] = [];
        let unproved_isolated = n_cand >= 1 && !mined[0].verified &&
                                mined[0].rule_id == egraph::PROOF_RULE_MINED_UNPROVED &&
                                egraph::find(g, a) != egraph::find(g, b) &&
                                !egraph::explain(pf, a, b, psteps) && pf.n_merges == 0;
        test::check(t, "mine_and_graduate_rewrites without Z3 hash mines candidate WITHOUT mutating live g/pf",
                    unproved_isolated,
                    str("n_cand=", n_cand, " same_cls=", egraph::find(g, a) == egraph::find(g, b),
                        " pf_merges=", pf.n_merges));

        // `apply_verified_rewrite` MUST fail closed on unverified rewrite, and succeed after Z3 promotion.
        let bad_apply = egraph::apply_verified_rewrite(g, pf, mined[0]);
        let still_sep = egraph::find(g, a) != egraph::find(g, b);
        let z3_h = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let bad_prom = egraph::promote_mined_rewrite_z3(mined[0], "too_short");
        let good_prom = egraph::promote_mined_rewrite_z3(mined[0], z3_h);
        let good_apply = egraph::apply_verified_rewrite(g, pf, mined[0]);
        let exp_ok = egraph::explain(pf, a, b, psteps);
        let ver_no_h = egraph::verify_proof(a, b, g.parent.len, psteps[..]);
        let ver_with_h = egraph::verify_proof(a, b, g.parent.len, psteps[..], egraph::PROOF_SOUND_MASK, z3_h);
        test::check(t, "apply_verified_rewrite gates live merge on valid 64-hex Z3 hash",
                    !bad_apply && still_sep && !bad_prom && good_prom && good_apply &&
                    egraph::find(g, a) == egraph::find(g, b) && exp_ok && !ver_no_h && ver_with_h,
                    str("bad_ap=", bad_apply, " good_ap=", good_apply, " ver_no=", ver_no_h, " ver_ok=", ver_with_h));

        // Direct Z3-proved call graduates and merges into live `g`/`pf` cleanly.
        var g2 = egraph::EGraph {};
        var pf2 = egraph::ProofForest { enabled: true, .. };
        let x2 = egraph::add_var(g2, 0);
        let a2 = egraph::add_bin(g2, egraph::OP_ADD, x2, x2);
        let b2 = egraph::add_bin(g2, egraph::OP_MUL, x2, egraph::add_const(g2, 2));
        var mined2: egraph::MinedRewrite[>..] = [];
        let ng2 = egraph::mine_and_graduate_rewrites(g2, pf2, 1, 16, 0, mined2, z3_h);
        test::check(t, "mine_and_graduate_rewrites WITH valid 64-hex Z3 hash merges & marks verified=true",
                    ng2 >= 1 && mined2[0].verified && egraph::find(g2, a2) == egraph::find(g2, b2),
                    str("ng2=", ng2, " same=", egraph::find(g2, a2) == egraph::find(g2, b2)));
    }

    // =========================================================================
    // 3. Bug #3: `ir_egraph::ml_fuse_and_extract_proved` honest operand cost
    // =========================================================================
    {
        // 3a. Plain `Relu(Add(MatMul(x, w), b))` still fuses to `ML_OP_FUSED_MM_BIAS_RELU` (exact cost 25).
        var g1 = egraph::EGraph {};
        var pf1 = egraph::ProofForest { enabled: true, .. };
        let x1 = gfork_ml::ml_add_tensor(g1, 0);
        let w1 = gfork_ml::ml_add_tensor(g1, 1);
        let b1 = gfork_ml::ml_add_tensor(g1, 2);
        let mm1 = gfork_ml::ml_add_matmul(g1, x1, w1, 1);
        let ab1 = gfork_ml::ml_add_bias(g1, mm1, b1);
        let rl1 = gfork_ml::ml_add_unary(g1, gfork_ml::ML_TAG_RELU, ab1);
        let bn1, bc1, fus1 = gfork_ml::ml_fuse_and_extract_proved<true>(g1, pf1, rl1, 4);
        test::check(t, "ir_egraph fuses Relu(Add(MatMul(x,w),b)) with exact cost 25",
                    bn1.op == gfork_ml::ML_OP_FUSED_MM_BIAS_RELU && bc1 == 25 && fus1 >= 2,
                    str("op=", bn1.op, " cost=", bc1, " fus=", fus1));

        // 3b. Phantom `-20` regression killer: `Add(MatMul(heavy_x, Dequant(qw)), b)`.
        //     `heavy_x = RMSNorm(RMSNorm(x))` costs `6 + 6 + 1 = 13`.
        //     `ca` holds BOTH `MatMul(heavy_x, Dequant(qw))` (cost `20 + 13 + 9 = 42`) AND
        //     `FusedQMatMul(heavy_x, qw)` (cost `14 + 13 + 1 = 28`).
        //     True cost of `Add(FusedQMatMul, b)` = `4 + 28 + 1 = 33`.
        //     True cost of `FusedMatMulBias(ca, b)` = `21 + (13 + 9) + 1 = 44`.
        //     (Old buggy `best_c[ca] - 20` computed `21 + (28 - 20) + 1 = 30 < 33` and picked WRONG op!)
        var g2 = egraph::EGraph {};
        let x2 = gfork_ml::ml_add_tensor(g2, 0);
        let rn1 = gfork_ml::ml_add_unary(g2, gfork_ml::ML_TAG_RMSNORM, x2);
        let heavy_x = gfork_ml::ml_add_unary(g2, gfork_ml::ML_TAG_RMSNORM, rn1);
        let qw = gfork_ml::ml_add_tensor(g2, 1);
        let dq = gfork_ml::ml_add_unary(g2, gfork_ml::ML_TAG_DEQUANT, qw);
        let b2 = gfork_ml::ml_add_tensor(g2, 2);
        let mm2 = gfork_ml::ml_add_matmul(g2, heavy_x, dq, 1);
        let root2 = gfork_ml::ml_add_bias(g2, mm2, b2);
        let bn2, bc2, fus2 = gfork_ml::ml_fuse_and_extract(g2, root2, 4);
        test::check(t, "ir_egraph rejects phantom -20 FusedMatMulBias when ca holds FusedQMatMul (exact cost 33)",
                    bn2.op == gfork_ml::ML_OP_ADD && bc2 == 33 && fus2 >= 2,
                    str("op=", bn2.op, " cost=", bc2, " fus=", fus2));
    }

    // =========================================================================
    // 4. Bug #4: `smoothe::vec_to_cost_model` projects `OP_PROJECT` & `OP_DELTA`
    // =========================================================================
    {
        var v: f64[23] = [1.0; 23];
        v[egraph::OP_MUL]         = 7.0;
        v[egraph::OP_FILTER]      = 11.0;
        v[egraph::OP_SCAN]        = 75.0;
        v[egraph::OP_JOIN]        = 55.0;
        v[egraph::OP_INDEX_PROBE] = 6.0;
        v[egraph::OP_ZONE_SKIP]   = 15.0;
        v[egraph::OP_AGG]         = 9.0;
        v[egraph::OP_PROJECT]     = 19.0;
        v[egraph::OP_DELTA]       = 23.0;
        let base = egraph::default_cost_model();
        let cm = gfork_evolve::vec_to_cost_model(v[..], base);
        test::check(t, "smoothe::vec_to_cost_model projects all 9 fields including project_cost & delta_cost",
                    cm.mul_cost == 7 && cm.filter_cost == 11 && cm.scan_cost == 75 &&
                    cm.join_cost == 55 && cm.index_probe_cost == 6 && cm.zone_skip_cost == 15 &&
                    cm.agg_cost == 9 && cm.project_cost == 19 && cm.delta_cost == 23,
                    str("proj=", cm.project_cost, " delta=", cm.delta_cost));

        // Fail-closed clamps: NaN -> 1, negative -> 1, >10000 -> 10000.
        v[egraph::OP_PROJECT] = 0.0 / 0.0;
        v[egraph::OP_DELTA]   = 999999.0;
        let cm_cl = gfork_evolve::vec_to_cost_model(v[..], base);
        test::check(t, "smoothe::vec_to_cost_model clamps NaN->1 and >10000->10000 on project/delta",
                    cm_cl.project_cost == 1 && cm_cl.delta_cost == 10000,
                    str("proj=", cm_cl.project_cost, " delta=", cm_cl.delta_cost));

        // SmoothE OP_DELTA(OP_SCAN) parity: incremental WAL delta replaces scan cost -> soft_cost==delta & d_scan==0!
        var gd_sm = egraph::EGraph {};
        let sc_sm = egraph::add_scan(gd_sm, 1);
        let dl_sm = egraph::add_delta(gd_sm, sc_sm, 1);
        var opc_sm: f64[23] = [1.0; 23];
        gfork_evolve::cost_model_to_vec(base, opc_sm[..]);
        let g_sm = gfork_evolve::smoothe_eval_grad(gd_sm, dl_sm, opc_sm[..], 1.0, 32);
        test::check(t, "smoothe OP_DELTA(OP_SCAN) replaces scan cost & emits zero scan adjoint",
                    g_sm.converged && abs(g_sm.soft_cost - base.delta_cost) < 1.0e-9 &&
                    abs(g_sm.d_op[egraph::OP_SCAN]) < 1.0e-9 && abs(g_sm.d_op[egraph::OP_DELTA] - 1.0) < 1.0e-9,
                    str("conv=", g_sm.converged, " sc=", g_sm.soft_cost, " d_scan=", g_sm.d_op[egraph::OP_SCAN]));
    }

    // =========================================================================
    // 5. Upgrade #5: Unified `DiscretePolicy == DynPolicy` (`driver.goose`)
    // =========================================================================
    {
        var pol = gfork_evolve::policy_init(prof::BottleneckClass.MemBw, 0.5);
        let mask: u32 = (1 << 2) | (1 << 5);
        var pb: f64[8] = [0.0; 8];
        let nl = gfork_evolve::policy_probs_legal(pol, mask, pb[..]);
        let acts: i64[4] = [2, 5, 2, 5];
        let rews: f64[4] = [0.1, 2.0, 0.2, 2.1];
        let upd_ok = gfork_evolve::policy_update_loo_rb(pol, mask, acts[..], rews[..]);
        var pa: f64[8] = [0.0; 8];
        let _ = gfork_evolve::policy_probs_legal(pol, mask, pa[..]);
        let samp = gfork_evolve::policy_sample_legal(pol, mask);
        // Extended 24-action `DynPolicy` via the exact same unified engine:
        var dp = gfork_evolve::dyn_policy_init(24, 0.5, 9);
        let dmask: u64 = ((1 as u64) << 18) | ((1 as u64) << 23);
        let dacts: i64[4] = [18, 23, 18, 23];
        let drews: f64[4] = [0.2, 3.0, 0.3, 3.1];
        let dupd = gfork_evolve::dyn_policy_update_loo_rb(dp, dmask, dacts[..], drews[..]);
        var dprobs: f64[24] = [0.0; 24];
        let dnl = gfork_evolve::dyn_policy_probs_legal(dp, dmask, dprobs[..]);
        let nan_rews: f64[4] = [1.0, 0.0 / 0.0, 0.5, 1.5];
        let nan_rej = !gfork_evolve::policy_update_loo_rb(pol, mask, acts[..], nan_rews[..]);
        test::check(t, "unified DiscretePolicy -> DynPolicy passes 8-act, 24-act & NaN rejection",
                    nl == 2 && upd_ok && pa[5] > pb[5] && (samp == 2 || samp == 5) &&
                    dnl == 2 && dupd && dprobs[23] > dprobs[18] && nan_rej,
                    str("nl=", nl, " pa5=", pa[5], " pb5=", pb[5], " dp23=", dprobs[23]));
    }

    // =========================================================================
    // 6. Upgrade #6: Dirty-Class Worklist Saturation (Exact Parity + Reduction)
    // =========================================================================
    {
        // 6a. Exact algebraic + bitwise + boolean + DBSP fixpoint parity.
        var g = egraph::EGraph {};
        let x = egraph::add_var(g, 0);
        let c0 = egraph::add_const(g, 0);
        let c1 = egraph::add_const(g, 1);
        let c8 = egraph::add_const(g, 8);
        let e1 = egraph::add_bin(g, egraph::OP_ADD, egraph::add_bin(g, egraph::OP_MUL, x, c8), c0);
        let e2 = egraph::add_bin(g, egraph::OP_XOR, x, x);
        let bvar = egraph::add_bool_var(g, 1);
        let e3 = egraph::add_un(g, egraph::OP_LNOT, egraph::add_un(g, egraph::OP_LNOT, bvar));
        let e4 = egraph::add_bin(g, egraph::OP_MUL, egraph::add_bin(g, egraph::OP_ADD, x, c0), c1);
        let _ = egraph::saturate(g, 8);
        let n1, c_e1 = egraph::extract_best(g, e1);
        let n2, _ = egraph::extract_best(g, e2);
        let _ = egraph::extract_best(g, e3);
        let _ = egraph::extract_best(g, e4);
        test::check(t, "worklist saturate preserves exact algebraic/bitwise/bool fixpoint",
                    n1.op == egraph::OP_SHL && c_e1 <= 2 &&
                    n2.op == egraph::OP_CONST && n2.imm == 0 &&
                    egraph::find(g, e3) == egraph::find(g, bvar) &&
                    egraph::find(g, e4) == egraph::find(g, x),
                    str("n1=", n1.op, " c1=", c_e1, " n2=", n2.op, " imm=", n2.imm));

        // 6b. Relational + DBSP (`OP_FILTER`/`OP_JOIN`/`OP_SCAN`/`OP_PROJECT`/`OP_DELTA`) parity.
        var gr = egraph::EGraph {};
        let scan1 = egraph::add_scan(gr, 1);
        let scan2 = egraph::add_scan(gr, 2);
        let pred_eq = egraph::add_bin(gr, egraph::OP_EQ, egraph::add_var(gr, 0), egraph::add_const(gr, 42));
        let jn = egraph::add_join(gr, scan1, scan2, 0);
        let flt = egraph::add(gr, egraph::ENode { op: egraph::OP_FILTER, a: pred_eq, b: jn, imm: 1 });
        let _ = egraph::saturate(gr, 6);
        let bn_r, cost_r = egraph::extract_best(gr, flt);
        test::check(t, "worklist saturate preserves OP_FILTER pushdown + index probe fusion",
                    bn_r.op == egraph::OP_JOIN && cost_r < 100,
                    str("op=", bn_r.op, " cost=", cost_r));

        // 6c. Large multi-expression graph (`N >= 2000` nodes, including `OP_SHL` in `op_mask`):
        //     dirty-worklist skips `cls_csr` on non-multihop updates & visits << total nodes (>10x reduction)!
        var gl = egraph::EGraph {};
        var sc = egraph::BackoffScheduler {};
        egraph::sched_init(sc, 8192, 4);
        let z0 = egraph::add_const(gl, 0);
        let sh_seed = egraph::add_bin(gl, egraph::OP_SHL, egraph::add_var(gl, 999), egraph::add_const(gl, 1));
        let _ = sh_seed;
        for k in 0..700 {
            let vk = egraph::add_var(gl, k);
            let _ = egraph::add_bin(gl, egraph::OP_ADD, vk, egraph::add_const(gl, k + 1));
            let _ = egraph::add_bin(gl, egraph::OP_SUB, vk, egraph::add_const(gl, k + 2));
        }
        // Saturate base 2,100+ nodes to fixpoint and build intrusive use-list before localized update.
        let _ = egraph::saturate_step_with(gl, sc);
        let _ = egraph::saturate_step_with(gl, sc);
        // Inject a tiny localized dirty subgraph (`10` classes) and run incremental waves.
        var loc_roots: u32[>..] = [];
        for j in 0..10 {
            let vj = egraph::add_var(gl, j);
            let t0 = egraph::add_bin(gl, egraph::OP_ADD, vj, z0);
            let t1 = egraph::add_bin(gl, egraph::OP_ADD, t0, z0);
            loc_roots.push(t1);
        }
        let v_before = gl.worklist_visited;
        let t_before = gl.worklist_total;
        let m1 = egraph::saturate_step_with(gl, sc);
        let m2 = egraph::saturate_step_with(gl, sc);
        let v_delta = gl.worklist_visited - v_before;
        let t_delta = gl.worklist_total - t_before;
        var all_collapsed = true;
        for j in 0..10 {
            if egraph::find(gl, loc_roots[j]) != egraph::find(gl, egraph::add_var(gl, j)) {
                all_collapsed = false;
            }
        }
        test::check(t, "dirty-worklist visits << total nodes on localized updates (>10x visit reduction)",
                    all_collapsed && m1 > 0 && t_delta >= 4000 && v_delta * 10 < t_delta,
                    str("all_ok=", all_collapsed, " m1=", m1, " m2=", m2,
                        " visited=", v_delta, " total=", t_delta));

        // 6d. Dirty-worklist soundness stress: 2-hop `SHL(SHL(x, y), 2)`, `add_bool_var` -> `LNOT(LNOT(v))`,
        //     chained rebuild `c5 -> c3 -> c0` (`use_head` link), and `saturate_step_ordered` -> `saturate_step_with`!
        var gs = egraph::EGraph {};
        var scs = egraph::BackoffScheduler {};
        egraph::sched_init(scs, 4096, 4);
        let sx = egraph::add_var(gs, 0);
        let sy = egraph::add_var(gs, 1);
        let sv = egraph::add_var(gs, 2);
        let inner_sh = egraph::add_bin(gs, egraph::OP_SHL, sx, sy);
        let outer_sh = egraph::add_bin(gs, egraph::OP_SHL, inner_sh, egraph::add_const(gs, 2));
        let dbl_lnot = egraph::add_un(gs, egraph::OP_LNOT, egraph::add_un(gs, egraph::OP_LNOT, sv));
        // Pad graph so `ndirty * 4 < ncls` triggers the fast worklist path!
        for pk in 10..60 { let _ = egraph::add_var(gs, pk); }
        let _ = egraph::saturate_step_with(gs, scs); // sets `sat_ready = true`
        // Now merge `sy == 1` (2 hops under `outer_sh`) and mark `sv` bool via `add_bool_var`!
        let _ = egraph::merge(gs, sy, egraph::add_const(gs, 1));
        egraph::rebuild(gs);
        let _ = egraph::add_bool_var(gs, 2);
        let _ = egraph::saturate_step_with(gs, scs);
        let _ = egraph::saturate_step_with(gs, scs);
        let sh_n, _ = egraph::extract_best(gs, outer_sh);
        let sh_ok = sh_n.op == egraph::OP_SHL && egraph::find(gs, sh_n.b) == egraph::find(gs, egraph::add_const(gs, 3));
        let lnot_ok = egraph::find(gs, dbl_lnot) == egraph::find(gs, sv);
        // `saturate_step_ordered` with subset [0] on newly added `OP_XOR(v, v)` MUST NOT block later full `saturate_step_with`!
        let new_xor = egraph::add_bin(gs, egraph::OP_XOR, sx, sx);
        let only_cf: u8[1] = [0];
        let _ = egraph::saturate_step_ordered(gs, scs, only_cf[..]);
        let _ = egraph::saturate_step_with(gs, scs);
        let xor_ok = egraph::find(gs, new_xor) == egraph::find(gs, egraph::add_const(gs, 0));
        // Chained merge `c5 -> c3 -> c0` while `use_valid == true`: `OP_ADD(c1, c2)` in `c5` stays live!
        let a_v = egraph::add_var(gs, 100);
        let b_v = egraph::add_var(gs, 101);
        let c_mid = egraph::add_var(gs, 102);
        let c_hi = egraph::add_bin(gs, egraph::OP_ADD, a_v, b_v);
        let _ = egraph::saturate_step_with(gs, scs);
        let _ = egraph::merge(gs, c_hi, c_mid);
        egraph::rebuild(gs);
        let _ = egraph::merge(gs, c_mid, egraph::add_const(gs, 0));
        egraph::rebuild(gs);
        let chain_ok = egraph::find(gs, c_hi) == egraph::find(gs, egraph::add_const(gs, 0));
        // Unmerged intermediate node created during Wave 1 (`OP_DELTA(OP_PROJECT(OP_AGG(OP_SCAN)))`):
        // `add()` MUST mark its class dirty so Wave 2 pushes `OP_DELTA` all the way to `OP_SCAN` (cost 11)!
        var gdb = egraph::EGraph {};
        for pk in 0..60 { let _ = egraph::add_var(gdb, pk); }
        let db_sc = egraph::add_scan(gdb, 1);
        let db_ag = egraph::add_agg(gdb, db_sc, 0);
        let db_pr = egraph::add_project(gdb, db_ag, 3);
        let db_dl = egraph::add_delta(gdb, db_pr, 0);
        let _ = egraph::saturate(gdb, 8);
        let _, db_cost = egraph::extract_best(gdb, db_dl);
        test::check(t, "dirty-worklist handles 2-hop SHL/LNOT, add_bool_var, ordered->full, chained & DBSP multi-wave",
                    sh_ok && lnot_ok && xor_ok && chain_ok && db_cost == 11,
                    str("sh=", sh_ok, " lnot=", lnot_ok, " xor=", xor_ok,
                        " chain=", chain_ok, " db_cost=", db_cost));
    }

    // =========================================================================
    // 7. Upgrade #7: Destroy-and-Repair LNS (`egraph::extract_lns_repair`)
    // =========================================================================
    {
        // Shared-subexpression DAG trap:
        //   `x` (cost 0), `shared = OP_AGG(x)` (cost 6, shared in BOTH arms of `root`!).
        //   `left = OP_FILTER(x, shared)` (tree-cost 5 + 6 = 11)
        //   `right = OP_FILTER(x, shared)` -> Wait: make two distinct uses of `shared`:
        //     `root` has 2 equivalent representations:
        //       Alt 1 (unshared, cheaper TREE cost, HIGHER DAG cost):
        //         `OP_ADD(OP_PROJECT(x, 1), OP_PROJECT(x, 2))` -> cm.project_cost=4:
        //         tree cost = 1 + 4 + 4 = 9; DAG cost = 1 + 4 + 4 = 9!
        //       Alt 2 (shared sub-DAG, HIGHER tree cost, LOWER DAG cost):
        //         `OP_ADD(shared, shared)` where `shared = OP_AGG(x)` (cm.agg_cost=5):
        //         tree cost = 1 + 5 + 5 = 11 (> 9, so greedy tree DP picks Alt 1!),
        //         DAG cost  = 1 + 5     = 6  (< 9, so LNS banning Alt 1's root repairs to Alt 2!).
        var gd = egraph::EGraph {};
        var pfd = egraph::ProofForest { enabled: true, .. };
        let x = egraph::add_var(gd, 0);
        let p1 = egraph::add_project(gd, x, 1);
        let p2 = egraph::add_project(gd, x, 2);
        let alt1 = egraph::add_bin(gd, egraph::OP_ADD, p1, p2);
        let sh = egraph::add_agg(gd, x, 0);
        let alt2 = egraph::add_bin(gd, egraph::OP_ADD, sh, sh);
        assert(egraph::merge_proved<true>(gd, pfd, alt1, alt2, egraph::PROOF_RULE_ADD_IDENT));
        egraph::rebuild_proved<true>(gd, pfd);

        var cm = egraph::default_cost_model();
        cm.project_cost = 4;
        cm.agg_cost = 5;
        let greedy_n, greedy_tree_c = egraph::extract_best_with(gd, alt1, cm);
        let lns = egraph::extract_lns_repair(gd, pfd, alt1, cm, 8);
        test::check(t, "extract_lns_repair escapes tree-cost local minimum (DAG 9 -> 6) with ProofForest OK",
                    greedy_tree_c == 9 && greedy_n.a != greedy_n.b &&
                    lns.improved && lns.orig_dag_cost == 9 && lns.best_dag_cost == 6 &&
                    lns.best_node.a == lns.best_node.b && lns.proof_ok,
                    str("greedy_c=", greedy_tree_c, " orig_dag=", lns.orig_dag_cost,
                        " best_dag=", lns.best_dag_cost, " imp=", lns.improved, " pf=", lns.proof_ok));

        // Non-vacuous ProofForest check: poisoned `PROOF_RULE_MINED_UNPROVED` merge MUST be rejected
        // by `extract_lns_repair` even when `root_cls == rc` (`!improved && !proof_ok`)!
        var gp = egraph::EGraph {};
        var pfp = egraph::ProofForest { enabled: true, .. };
        let xp = egraph::add_var(gp, 0);
        let pp1 = egraph::add_project(gp, xp, 1);
        let pp2 = egraph::add_project(gp, xp, 2);
        let p_alt1 = egraph::add_bin(gp, egraph::OP_ADD, pp1, pp2);
        let p_sh = egraph::add_agg(gp, xp, 0);
        let p_alt2 = egraph::add_bin(gp, egraph::OP_ADD, p_sh, p_sh);
        assert(egraph::merge_proved<true>(gp, pfp, p_alt1, p_alt2, egraph::PROOF_RULE_MINED_UNPROVED));
        egraph::rebuild_proved<true>(gp, pfp);
        let lns_poison = egraph::extract_lns_repair(gp, pfp, p_alt1, cm, 8);
        test::check(t, "extract_lns_repair rejects poisoned PROOF_RULE_MINED_UNPROVED merge fail-closed",
                    !lns_poison.improved && !lns_poison.proof_ok && lns_poison.best_dag_cost == 9,
                    str("imp=", lns_poison.improved, " pf=", lns_poison.proof_ok, " cost=", lns_poison.best_dag_cost));

        // Non-invertible `POL_REFINES` edge (`alt2 -> alt1`) MUST NOT be inverted by `extract_lns_repair`!
        var grf = egraph::EGraph {};
        var pfrf = egraph::ProofForest { enabled: true, .. };
        let xrf = egraph::add_var(grf, 0);
        let rp1 = egraph::add_project(grf, xrf, 1);
        let rp2 = egraph::add_project(grf, xrf, 2);
        let r_alt1 = egraph::add_bin(grf, egraph::OP_ADD, rp1, rp2);
        let r_sh = egraph::add_agg(grf, xrf, 0);
        let r_alt2 = egraph::add_bin(grf, egraph::OP_ADD, r_sh, r_sh);
        assert(egraph::merge_proved<true>(grf, pfrf, r_alt2, r_alt1, egraph::PROOF_RULE_ADD_IDENT,
                                          0xFFFFFFFF, 0xFFFFFFFF, egraph::POL_REFINES));
        egraph::rebuild_proved<true>(grf, pfrf);
        let lns_ref = egraph::extract_lns_repair(grf, pfrf, r_alt1, cm, 8);
        test::check(t, "extract_lns_repair refuses to invert non-invertible POL_REFINES edge",
                    !lns_ref.improved && !lns_ref.proof_ok && lns_ref.best_dag_cost == 9,
                    str("imp=", lns_ref.improved, " pf=", lns_ref.proof_ok, " cost=", lns_ref.best_dag_cost));

        // Forward-direction `POL_REFINES` edge (`r_alt1 -> r_alt2`): `explain(pf, r_alt1, r_alt2)`
        // succeeds upward, so ONLY `verify_eq_exact_pair`'s strict `s.pol != POL_EQ_EXACT` rejects it!
        var grf2 = egraph::EGraph {};
        var pfrf2 = egraph::ProofForest { enabled: true, .. };
        let xrf2 = egraph::add_var(grf2, 0);
        let rp21 = egraph::add_project(grf2, xrf2, 1);
        let rp22 = egraph::add_project(grf2, xrf2, 2);
        let r2_alt1 = egraph::add_bin(grf2, egraph::OP_ADD, rp21, rp22);
        let r2_sh = egraph::add_agg(grf2, xrf2, 0);
        let r2_alt2 = egraph::add_bin(grf2, egraph::OP_ADD, r2_sh, r2_sh);
        assert(egraph::merge_proved<true>(grf2, pfrf2, r2_alt1, r2_alt2, egraph::PROOF_RULE_ADD_IDENT,
                                          0xFFFFFFFF, 0xFFFFFFFF, egraph::POL_REFINES));
        egraph::rebuild_proved<true>(grf2, pfrf2);
        let lns_ref_fwd = egraph::extract_lns_repair(grf2, pfrf2, r2_alt1, cm, 8);
        test::check(t, "extract_lns_repair rejects forward POL_REFINES edge via strict POL_EQ_EXACT",
                    !lns_ref_fwd.improved && !lns_ref_fwd.proof_ok && lns_ref_fwd.best_dag_cost == 9,
                    str("imp=", lns_ref_fwd.improved, " pf=", lns_ref_fwd.proof_ok, " cost=", lns_ref_fwd.best_dag_cost));

        // Non-vacuous check for canonical child marking on scan-replaced `OP_DELTA(OP_SCAN)` child:
        // `eval_extracted_dag_cost` skips `rel` when `has_scan[rel] != 0`, so only child-class
        // proof marking in `verify_extracted_dag_proof` catches the poisoned merge `rel <-> sc`.
        var gsc = egraph::EGraph {};
        var pfsc = egraph::ProofForest { enabled: true, .. };
        let rel_sc = egraph::add_var(gsc, 0);
        let scan_sc = egraph::add_scan(gsc, 1);
        let dl_sc = egraph::add_delta(gsc, rel_sc, 0);
        assert(egraph::merge_proved<true>(gsc, pfsc, rel_sc, scan_sc, egraph::PROOF_RULE_MINED_UNPROVED));
        egraph::rebuild_proved<true>(gsc, pfsc);
        let lns_scan_poison = egraph::extract_lns_repair(gsc, pfsc, dl_sc, cm, 4);
        test::check(t, "extract_lns_repair catches poisoned merge on scan-replaced OP_DELTA child",
                    !lns_scan_poison.improved && !lns_scan_poison.proof_ok,
                    str("imp=", lns_scan_poison.improved, " pf=", lns_scan_poison.proof_ok, " cost=", lns_scan_poison.best_dag_cost));

        // Fail-closed on invalid root class / negative max_rounds.
        let bad_lns = egraph::extract_lns_repair(gd, pfd, 99999, cm, 4);
        let neg_lns = egraph::extract_lns_repair(gd, pfd, alt1, cm, -1);
        test::check(t, "extract_lns_repair fails closed on OOB root and negative max_rounds",
                    !bad_lns.improved && bad_lns.best_dag_cost == 1000000000 &&
                    !neg_lns.improved && neg_lns.best_dag_cost == 1000000000,
                    str("bad=", bad_lns.best_dag_cost, " neg=", neg_lns.best_dag_cost));
    }

    let rc = test::finish(t, "phase54b_egraph_v2_verify");
    if rc != 0 { exit(rc); }
}
