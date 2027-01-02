// Stage 53A Wave 5A Verification Suite (`53A-FASTCHECK` + `53A-SPILL-GUARD`):
//   1. `egraph`: `PROOF_RULE_MINED_UNPROVED` + `z3_smt_hash` (kills 64-sample soundness laundering),
//      `POL_REFINES` non-invertibility, `MAX_WITNESS_STEPS` DoS cap, 16-pt `i64` refuter (`EXP-Z5`),
//      `<1 us` `U128` `check_blocked_accum_law` (`ACCUM_EXACT_I128` & `ACCUM_WRAP_U64`).
//   2. `gfork_prism` + `gfork_decide` + `gfork_ml`: outward-rounded `banach_certify_mat_inf_up` (1-layer
//      non-underestimation!), `banach_certify_weights`, fail-closed `trm_contractive_step4_f64` contraction &
//      convergence gates, & `bake()` live `ml_fuse_and_extract_proved<true>` wiring.
//   3. `cas` + `mem_store` + `tune`: canonical BLAKE3 `gfork.receipt.v1` + `cas::verify_receipt` closing
//      ASI06 `VerifierProved` forgery, false-green tamper rejection, `tune --demo` atomic `.tmp->rename`,
//      & `--replay-only` `(obl_hash, sig_hash)` verification.
//   4. `53A-SPILL-GUARD`: `SymbolSpillBloom` (144 B, `k=4`, `50%` saturation fuse), `pack_zoom_budget_checked`
//      with `gfork_pack::Pac` exact evicted tracking, `gmem wake` `WITHIN_CAPACITY` vs `CAPACITY_EXCEEDED`,
//      50/50 length-invariant LR + Frobenius clamp in `continual.goose`, & `code_index` `H0`/minified/hex
//      noise gate + `<=16`-slot `dirty_fids` warm sync bypass!

import std, os, fs, proc, math, egraph, cas, blake3;
import gfork_prism, gfork_decide, gfork_ml, gfork_pack.pac;
import gfork_mem.sketch, gfork_mem.mem_store, gfork_mem.ppr_graph, gfork_mem.code_index;

fn pass(name: const u8[:]) {
    print("  PASS: ", name);
}

fn test_1_fastcheck_egraph_polarity_refuter_and_u128() {
    // 1a. `POL_REFINES` non-invertibility: `a -> b` explains cleanly, `b -> a` MUST fail closed!
    var g = egraph::EGraph {};
    var pf = egraph::ProofForest { enabled: true, .. };
    let a = egraph::add_var(g, 0);
    let b = egraph::add_var(g, 1);
    assert(egraph::merge_proved<true>(g, pf, a, b, egraph::PROOF_RULE_ADD_IDENT, 0xFFFFFFFF, 0xFFFFFFFF, egraph::POL_REFINES));
    var fwd: egraph::ProofStep[>..] = [];
    var rev: egraph::ProofStep[>..] = [];
    assert(egraph::explain(pf, a, b, fwd) && fwd.len == 1 && fwd[0].pol == egraph::POL_REFINES);
    assert(egraph::verify_proof(a, b, g.parent.len, fwd[..]));
    assert(!egraph::explain(pf, b, a, rev)); // Reversing `POL_REFINES` MUST fail!
    // `POL_EQ_EXACT` reroot fallback & non-divergence: `c` merges symmetrically with `a` (which sits under `POL_REFINES`)
    // by falling back to rerooting `c`; a second `POL_REFINES` from `a -> d` fails cleanly without mutating `g`!
    let c = egraph::add_var(g, 2);
    assert(egraph::merge_proved<true>(g, pf, a, c, egraph::PROOF_RULE_ADD_IDENT, 0xFFFFFFFF, 0xFFFFFFFF, egraph::POL_EQ_EXACT));
    assert(egraph::explain(pf, c, b, fwd) && egraph::verify_proof(c, b, g.parent.len, fwd[..]));
    let d = egraph::add_var(g, 3);
    assert(!egraph::merge_proved<true>(g, pf, a, d, egraph::PROOF_RULE_ADD_IDENT, 0xFFFFFFFF, 0xFFFFFFFF, egraph::POL_REFINES));
    assert(egraph::find(g, a) != egraph::find(g, d)); // `EGraph` did NOT diverge from `ProofForest`!

    // 1b. `MAX_WITNESS_STEPS` DoS cap enforced in `verify_proof`:
    var huge_steps: egraph::ProofStep[>..] = [];
    huge_steps.resize(egraph::MAX_WITNESS_STEPS + 1, egraph::ProofStep { lhs_cls: 0, rhs_cls: 0, rule_id: 0, .. });
    assert(!egraph::verify_proof(0, 0, 2, huge_steps[..]));

    // 1c. 16-pt boundary+random `i64` fast refuter (`EXP-Z5`): catches wrapping/bitwise traps!
    var gr = egraph::EGraph {};
    let x = egraph::add_var(gr, 0);
    let c2 = egraph::add_const(gr, 2);
    let x_plus_x = egraph::add_bin(gr, egraph::OP_ADD, x, x);
    let x_mul_2 = egraph::add_bin(gr, egraph::OP_MUL, x, c2);
    // `x ^ 1` vs `x + 1`: agrees for x=0 but disagrees for x=1!
    let x_xor_1 = egraph::add_bin(gr, egraph::OP_XOR, x, egraph::add_const(gr, 1));
    let x_add_1 = egraph::add_bin(gr, egraph::OP_ADD, x, egraph::add_const(gr, 1));
    // `(x & 0x7FFFFFFF)` vs `x`: agrees on small positive ints, refuted at `-1` / `0x7FFFFFFFFFFFFFFF`!
    let x_mask31 = egraph::add_bin(gr, egraph::OP_AND, x, egraph::add_const(gr, 0x7FFFFFFF));
    assert(egraph::refute_equiv_16pt_i64(gr, x_plus_x, x_mul_2, 1));
    assert(!egraph::refute_equiv_16pt_i64(gr, x_xor_1, x_add_1, 1));
    assert(!egraph::refute_equiv_16pt_i64(gr, x_mask31, x, 1));

    // 1d. Soundness laundering killed: mined rewrite gets `PROOF_RULE_MINED_UNPROVED`, rejected without Z3 hash!
    var pfr = egraph::ProofForest { enabled: true, .. };
    var mined: egraph::MinedRewrite[>..] = [];
    let ng = egraph::mine_and_graduate_rewrites(gr, pfr, 1, 16, egraph::PROOF_RULE_ADD_IDENT, mined);
    assert(ng >= 1 && !mined[0].verified && mined[0].rule_id == egraph::PROOF_RULE_MINED_UNPROVED);
    var msteps: egraph::ProofStep[>..] = [];
    assert(egraph::explain(pfr, x_plus_x, x_mul_2, msteps));
    assert(!egraph::verify_proof(x_plus_x, x_mul_2, gr.parent.len, msteps[..]));
    let z3_ok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert(egraph::verify_proof(x_plus_x, x_mul_2, gr.parent.len, msteps[..], egraph::PROOF_SOUND_MASK, z3_ok));
    assert(!egraph::promote_mined_rewrite_z3(mined[0], "short_hex"));
    assert(egraph::promote_mined_rewrite_z3(mined[0], z3_ok) && mined[0].verified);

    // 1e. `<1 us` `U128` `check_blocked_accum_law` across extreme signed i64 overflow boundaries!
    let ext_vals: i64[8] = [
        0x7FFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF, -9223372036854775807 - 1, 123456789,
        -9223372036854775807, 42, -42, 0x7FFFFFFFFFFFFFFF,
    ];
    assert(egraph::check_blocked_accum_law(ext_vals[..], 3, egraph::ACCUM_EXACT_I128));
    assert(egraph::check_blocked_accum_law(ext_vals[..], 3, egraph::ACCUM_WRAP_U64));
    assert(!egraph::check_blocked_accum_law(ext_vals[..], 0, egraph::ACCUM_EXACT_I128));

    pass("1_fastcheck_egraph_polarity_refuter_and_u128");
}

fn test_2_fastcheck_banach_weight_cert_trm_and_bake_ir() {
    // 2a. 1-layer `banach_gamma_eff_up` MUST NOT underestimate via `spec_cap^2`!
    // With `spec_cap = 0.8`, `km_alpha = 1.0`, exact 1-layer gamma >= 0.8 (squaring would wrongly give 0.64!).
    let g1, ok1 = gfork_prism::banach_gamma_eff_up(0.8, 1.0, 1);
    assert(ok1 && g1 >= 0.8 && g1 < 0.800001);

    // 2b. Weight-verified `banach_certify_weights` passes contractive `||W||_inf = 0.6 < 1.0`,
    //     and FAILS CLOSED on expansive `||W||_inf = 1.2 >= 1.0`!
    let w_good: f64[16] = [
        0.2, 0.1, -0.2, 0.1,
        0.1, 0.2, 0.1, -0.1,
        -0.1, 0.2, 0.2, 0.1,
        0.1, -0.1, 0.1, 0.2,
    ];
    let w_bad: f64[16] = [
        0.5, 0.4, 0.3, 0.0, // row sum = 1.2 >= 1.0 (non-contractive!)
        0.0, 0.2, 0.0, 0.0,
        0.0, 0.0, 0.2, 0.0,
        0.0, 0.0, 0.0, 0.2,
    ];
    let c_good = gfork_decide::banach_certify_weights(w_good, 0.8, 0.1);
    let c_bad = gfork_decide::banach_certify_weights(w_bad, 0.8, 0.1);
    assert(c_good.certified && c_good.gamma_eff_up >= 0.68 && c_good.rad_star_up > 0.3);
    assert(!c_bad.certified);

    // 2c. `trm_contractive_step4_f64` fail-closed contraction & convergence gates!
    let x: f64[4] = [0.5, -0.2, 0.1, 0.3];
    let w_head: f64[16] = [
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ];
    let _, conf_ok, st_ok = gfork_ml::trm_contractive_step4_f64(x, w_good, w_head, 0.8, 32, 1e-4);
    assert(conf_ok > 0.0 && st_ok > 0 && st_ok <= 32);
    // Non-contractive weights MUST fail closed (`conf == 0.0`, `steps == 0`)!
    let _, conf_bad, st_bad = gfork_ml::trm_contractive_step4_f64(x, w_bad, w_head, 0.8, 32, 1e-4);
    assert(conf_bad == 0.0 && st_bad == 0);
    // Non-converged (`max_steps = 1`, tiny `halt_eps = 1e-12`) MUST fail closed (`conf == 0.0`)!
    let _, conf_nc, _ = gfork_ml::trm_contractive_step4_f64(x, w_good, w_head, 0.8, 1, 1e-12);
    assert(conf_nc == 0.0);

    // 2d. `bake()` live `ml_fuse_and_extract_proved<true>` wiring:
    var gfm_blob: u8[>..] = [];
    let w1: f64[8] = [0.2, -0.1, 0.1, 0.3, -0.2, 0.2, 0.1, -0.1];
    let b1: f64[4] = [0.0, 0.0, 0.0, 0.0];
    let w2: f64[8] = [0.5, -0.2, 0.3, 0.1, -0.4, 0.6, -0.1, 0.2];
    let b2: f64[2] = [0.1, -0.1];
    assert(gfork_ml::gfm_encode_mlp(2, 4, 2, gfork_ml::ACT_RELU, w1[..], b1[..], w2[..], b2[..], gfm_blob));
    let baked = gfork_ml::bake(gfm_blob[..], "DemoNet");
    assert(baked.len > 100 && find(baked[..], "fusions: 3") >= 0);
    let ef_r, ok_er = gfork_ml::bake_prove_mlp_fusion_egraph(gfork_ml::ACT_RELU);
    let ef_t, ok_et = gfork_ml::bake_prove_mlp_fusion_egraph(gfork_ml::ACT_TANH);
    assert(ok_er && ef_r == 3 && ok_et && ef_t == 2);

    pass("2_fastcheck_banach_weight_cert_trm_and_bake_ir");
}

fn test_3_fastcheck_canonical_receipts_and_tune_replay() {
    let key_h = "1111111111111111111111111111111111111111111111111111111111111111";
    let src_h = "2222222222222222222222222222222222222222222222222222222222222222";
    var rcpt: u8[>..] = [];
    assert(cas::format_receipt(key_h, "verify_claims", true, "{\"claims\":4}", rcpt, src_h, 0));
    assert(cas::verify_receipt(rcpt[..], true));

    // Tamper 1 byte in payload -> `cas::verify_receipt` MUST reject (false-green tamper mutant killed)!
    var tampered = copy(rcpt);
    let p4 = find(tampered[..], "claims\":4");
    assert(p4 >= 0);
    tampered[p4 + 8] = '9';
    assert(!cas::verify_receipt(tampered[..], true));

    // Non-zero `refused_count` MUST fail `require_pass = true`!
    var ref_rcpt: u8[>..] = [];
    assert(cas::format_receipt(key_h, "verify_claims", true, "{\"claims\":4}", ref_rcpt, src_h, 1));
    assert(!cas::verify_receipt(ref_rcpt[..], true));
    assert(cas::verify_receipt(ref_rcpt[..], false));

    // Nested `"schema"`/`"verdict"`/`"digest"` inside `payload` MUST pass (required for `tune --replay-only`!),
    // while trailing duplicate keys, unknown keys, & unwrapped `gfork.review.v1` MUST be rejected!
    var nest_rcpt: u8[>..] = [];
    let nest_pay = "{\"schema\":\"gfork.superopt.v1\",\"verdict\":\"PASS\",\"digest\":\"aaaa\"}";
    assert(cas::format_receipt(key_h, "tune|x", true, nest_pay, nest_rcpt, key_h, 0));
    assert(cas::verify_receipt(nest_rcpt[..], true, key_h));
    assert(!cas::verify_receipt(nest_rcpt[..], true,
           "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"));
    // Forged unknown top-level key MUST fail!
    var unk_rcpt: u8[>..] = [];
    unk_rcpt.append(nest_rcpt[..nest_rcpt.len - 2]);
    unk_rcpt.append(",\"extra\":1}\n");
    assert(!cas::verify_receipt(unk_rcpt[..], false));

    // OWASP ASI06 closure in `mem_store::mem_ingest_receipt` (incl. unwrapped `gfork.review.v1` rejection!):
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, ".work/w5a_mem");
    let _, ok_forged = gfork_mem::mem_ingest_receipt(
        st, 1, "{\"schema\":\"gfork.receipt.v1\",\"tool\":\"z3\",\"verdict\":\"PASS\",\"key_hex\":\"abcd\"}", 1, 100);
    assert(!ok_forged && st.rejected_trust >= 1);
    let _, ok_rev_bypass = gfork_mem::mem_ingest_receipt(
        st, 1, "{\"schema\":\"gfork.review.v1\",\"tool\":\"evil\",\"verdict\":\"PASS\",\"digest\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}", 1, 100);
    assert(!ok_rev_bypass);
    let _, ok_tamp = gfork_mem::mem_ingest_receipt(st, 1, tampered[..], 1, 101);
    assert(!ok_tamp);
    let nid, ok_real = gfork_mem::mem_ingest_receipt(st, 1, rcpt[..], 1, 102);
    assert(ok_real && st.spans[nid].trust == 3);

    // `tune --demo --out=...` atomic `.tmp->rename` + `--replay-only` MISS and positive HIT!
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let _ = fs::make_dirs(".work");
    let prof_out = ".work/w5a_tune_prof.goose";
    let r_demo = proc::run([exe_s, "run", "--cache", "tools/tune.goose", "--", "--demo", "--budget=4", "--json", "--out=.work/w5a_tune_prof.goose"]);
    assert(r_demo.code == 0 && file_exists(prof_out));
    let _ = delete_file(prof_out);
    let r_rmiss = proc::run([exe_s, "run", "--cache", "tools/tune.goose", "--", "--replay-only", "--obl-hash=aaaa", "--sig-hash=bbbb", "--json"]);
    assert(r_rmiss.code != 0 && find(r_rmiss.out[..], "\"ok\":false") >= 0);
    // Seed a valid canonical `tune_replay` receipt (with nested `"schema":"gfork.superopt.v1"`) and verify HIT!
    var cas_d: u8[>..] = [];
    cas::discover_base_dir(".", cas_d);
    var rpre: u8[>..] = [];
    rpre.append("gfork.tune.replay.v1|obl_hit_test|sig_hit_test");
    let rdig = blake3::hash(rpre[..]);
    var rkey: u8[>..] = [];
    blake3::to_hex(rdig, rkey);
    assert(cas::put_receipt(rkey[..], "tune_replay", true, nest_pay, cas_d[..], key_h, 0));
    let r_rhit = proc::run([exe_s, "run", "--cache", "tools/tune.goose", "--", "--replay-only", "--obl-hash=obl_hit_test", "--sig-hash=sig_hit_test", "--json"]);
    assert(r_rhit.code == 0 && find(r_rhit.out[..], "\"ok\":true") >= 0);

    pass("3_fastcheck_canonical_receipts_and_tune_replay");
}

fn test_4_spill_guard_bloom_pac_continual_and_code_index() {
    // 4a. `SymbolSpillBloom`: `144 B`, `k=4`, exact hit + fail-closed `50%` saturation fuse!
    var bf = gfork_mem::SymbolSpillBloom {};
    gfork_mem::spill_bloom_insert(bf, "alpha_symbol");
    gfork_mem::spill_bloom_insert(bf, "beta_symbol");
    assert(gfork_mem::spill_bloom_may_contain(bf, "alpha_symbol"));
    assert(gfork_mem::spill_bloom_may_contain(bf, "beta_symbol"));
    assert(!bf.saturated);
    // Saturate past 50% (512 bits) -> fail-closed `saturated == true` & `may_contain == true` for any symbol!
    for i in 0..300 {
        let s = str("sym_sat_", i, "_xyz");
        gfork_mem::spill_bloom_insert(bf, s[..]);
    }
    assert(bf.saturated && gfork_mem::spill_bloom_may_contain(bf, "never_inserted_sym"));

    // 4b. `pack_zoom_budget_checked` exact `Pac` evicted tracking (`0%` FPR) + `evicted_essential`:
    var st = gfork_mem::MemStore { .. };
    gfork_mem::mem_store_init(st, ".work/w5a_mem");
    var nids: u32[>..] = [];
    var scores: f64[>..] = [];
    for k in 0..6 {
        let title = str("essential_item_", k);
        let body = str("This is a moderately long summary body for essential node number ", k, " to consume wake tokens.");
        let nid, ok = gfork_mem::mem_put_node(st, 1, gfork_mem::TrustTier.UserAuthored,
                                              gfork_mem::MEM_FLAG_ESSENTIAL,
                                              title[..], body[..], body[..], 1, 0, (1000 + k) as! u64, true);
        assert(ok);
        nids.push(nid);
        scores.push(10.0 - k);
    }
    var picks: gfork_mem::ZoomPick[>..] = [];
    var ev_pac = pac::Pac {};
    var spill = gfork_mem::PackSpillReport {};
    // Tight budget (20 tokens) forces evictions of remaining essential nodes!
    let used = gfork_mem::pack_zoom_budget_checked(st, 1, nids[..], scores[..], 20,
                                                   gfork_mem::TrustTier.SessionDraft, picks, ev_pac, spill);
    assert(used <= 20 && picks.len > 0 && spill.evicted_essential > 0 && spill.evicted_total == spill.evicted_essential);
    assert(picks.len + spill.evicted_total == 6);
    // Every evicted essential title MUST hit `spill.spill_bloom` (0% FN)!
    for k in 0..6 {
        let nid = nids[k];
        var was_picked = false;
        for pk in picks { if pk.node_id == nid { was_picked = true; break; } }
        if !was_picked {
            assert(gfork_mem::spill_bloom_may_contain(spill.spill_bloom, gfork_mem::mem_node_l0(st, nid)));
        }
    }

    // 4c. `continual.goose`: 50/50 length-invariant LR + Frobenius clamp (`||W - anchor.W||_F <= tau_f`)!
    var anc = gfork_ml::GfmMlp { in_d: 2, hid_d: 4, out_d: 2, act: gfork_ml::ACT_RELU, .. };
    anc.w1 = [1.0, 0.0, 0.0, 1.0, -1.0, 0.0, 0.0, -1.0];
    anc.b1 = [0.1, 0.1, 0.1, 0.1];
    anc.w2 = [1.0, 0.5, -1.0, -0.5, -1.0, -0.5, 1.0, 0.5];
    anc.b2 = [0.0, 0.0];
    var cand = gfork_ml::GfmMlp {};
    gfork_ml::clone_mlp(anc, cand);
    // Noisy 20-sample burst vs 2 replay anchors: Frobenius clamp `tau_f = 0.25` strictly bounds drift!
    var burst: gfork_ml::ContinualSample[>..] = [];
    for bi in 0..20 {
        burst.push(gfork_ml::ContinualSample { x: [5.0, -5.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], label: bi & 1 });
    }
    let replay: gfork_ml::ContinualSample[2] = [
        gfork_ml::ContinualSample { x: [1.0, 0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], label: 0 },
        gfork_ml::ContinualSample { x: [-1.0, -0.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], label: 1 },
    ];
    let _ = gfork_ml::continual_train_awd_cbp(cand, anc, burst[..], replay[..],
                                              gfork_ml::ContinualTrainCfg { lr: 0.2, tau_f: 0.25, steps: 20, .. });
    var d1_sq: f64 = 0.0;
    for i in 0..cand.w1.len { let d = cand.w1[i] - anc.w1[i]; d1_sq += d * d; }
    var d2_sq: f64 = 0.0;
    for i in 0..cand.w2.len { let d = cand.w2[i] - anc.w2[i]; d2_sq += d * d; }
    assert(sqrt(d1_sq) <= 0.250001 && sqrt(d2_sq) <= 0.250001);
    assert(gfork_ml::continual_eval_acc(cand, replay[..]) == 1.0);
    // Extreme sample gradient overflow (`1.0e300`) + NaN `cfg.lr` MUST stay 100% finite & within `tau_f`!
    let explode: gfork_ml::ContinualSample[1] = [
        gfork_ml::ContinualSample { x: [1.0e300, -1.0e300, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], label: 0 },
    ];
    let _ = gfork_ml::continual_train_awd_cbp(cand, anc, explode[..], replay[..],
                                              gfork_ml::ContinualTrainCfg { lr: 0.0 / 0.0, tau_f: 0.25, steps: 2, .. });
    assert(cand.b1[0] == cand.b1[0] && cand.w1[0] == cand.w1[0] && cand.b2[0] == cand.b2[0] && cand.w2[0] == cand.w2[0]);
    var nan_b: f64[2] = [0.0 / 0.0, 0.0];
    let anc_b: f64[2] = [0.5, -0.5];
    gfork_ml::clamp_frob_ball(nan_b[..], anc_b[..], 0.25);
    assert(nan_b[0] == 0.5 && nan_b[1] == -0.5);

    // 4d. `code_index`: `is_noisy_source_text` (normal Goose + single 64-hex BLAKE3 literal passes;
    //     minified/256-hex-blob/high-entropy gated) + `<=16`-slot `dirty_fids` warm sync bypass + deletion/overflow!
    let clean_code = "fn add(a: i64, b: i64) -> i64 {\n    let h = \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\";\n    return a + b;\n}\nfn sub(a: i64, b: i64) -> i64 {\n    return a - b;\n}\nfn mul(a: i64, b: i64) -> i64 {\n    return a * b;\n}\n";
    assert(!gfork_mem::is_noisy_source_text(clean_code));
    var min_js: u8[>..] = [];
    for _ in 0..40 { min_js.append("a=b+c;fn(x,y);return(z);"); }
    assert(gfork_mem::is_noisy_source_text(min_js[..]));
    var hi_ent: u8[>..] = [];
    for i in 0..512 { hi_ent.push(33 + ((i * 73 + 17) % 90) as! u8); }
    assert(gfork_mem::is_noisy_source_text(hi_ent[..]));
    var hex_blob: u8[>..] = [];
    for _ in 0..10 { hex_blob.append("0123456789abcdef0123456789abcdef"); }
    assert(gfork_mem::is_noisy_source_text(hex_blob[..]));

    // Warm dirty-fid bypass: edit -> dirty-to-noisy eviction -> deletion -> overflow + full `index_sync` reset!
    let _ = fs::make_dirs(".work/w5a_idx");
    assert(write_file(".work/w5a_idx/a.goose", "fn alpha_one() -> i64 { return 1; }\n"));
    assert(write_file(".work/w5a_idx/b.goose", "fn beta_one() -> i64 { return 2; }\n"));
    var widx = gfork_mem::WorkspaceIndex { .. };
    assert(gfork_mem::index_sync(widx, ".work/w5a_idx", 64) == 2);
    assert(write_file(".work/w5a_idx/a.goose", "fn alpha_two() -> i64 { return 2; }\n"));
    gfork_mem::index_mark_dirty(widx, "a.goose", true);
    let n_upd, used_fast = gfork_mem::index_sync_warm_dirty(widx);
    assert(used_fast && n_upd == 1 && widx.dirty_count == 0 && widx.n_files_live == 2);
    // Dirty -> noisy eviction MUST clear `alive` & decrement `n_files_live`!
    assert(write_file(".work/w5a_idx/a.goose", min_js[..]));
    gfork_mem::index_mark_dirty(widx, "a.goose", true);
    let n_ev, uf2 = gfork_mem::index_sync_warm_dirty(widx);
    assert(uf2 && n_ev == 1 && widx.n_files_live == 1 && widx.last_scan_skip >= 1);
    // Dirty -> deletion MUST decrement `n_files_live` to 0!
    let _ = delete_file(".work/w5a_idx/b.goose");
    gfork_mem::index_mark_dirty(widx, "b.goose", true);
    let n_del, uf3 = gfork_mem::index_sync_warm_dirty(widx);
    assert(uf3 && n_del == 1 && widx.n_files_live == 0);
    // Unknown/newly created file sets `dirty_overflow = true`, cleared by full `index_sync`!
    gfork_mem::index_mark_dirty(widx, "brand_new.goose", true);
    let _, uf_ovf = gfork_mem::index_sync_warm_dirty(widx);
    assert(!uf_ovf && widx.dirty_overflow);
    let _ = delete_file(".work/w5a_idx/a.goose");
    let _ = gfork_mem::index_sync(widx, ".work/w5a_idx", 64);
    assert(!widx.dirty_overflow && widx.dirty_count == 0);

    // 4e. `gmem wake` `WITHIN_CAPACITY` (0 extra spill text in clean dir) vs `CAPACITY_EXCEEDED` (live `.gfork/sdlc.jsonl`):
    var exe2: u8[>..] = [];
    assert(env("GOOSE_BIN", exe2) && exe2.len > 0);
    let exe2_s: const u8[:] = exe2[..];
    let _ = fs::make_dirs(".work/w5a_wake_clean");
    let r_w_ok = proc::run([exe2_s, "run", "--cache", "tools/cli/gmem.goose", "--", "wake", "--dir", ".work/w5a_wake_clean"]);
    assert(r_w_ok.code == 0 && find(r_w_ok.out[..], "CAPACITY_EXCEEDED") < 0);
    let r_w_ok_j = proc::run([exe2_s, "run", "--cache", "tools/cli/gmem.goose", "--", "wake", "--json", "--dir", ".work/w5a_wake_clean"]);
    assert(r_w_ok_j.code == 0 && find(r_w_ok_j.out[..], "\"capacity_state\":\"WITHIN_CAPACITY\"") >= 0);
    let r_w_cap = proc::run([exe2_s, "run", "--cache", "tools/cli/gmem.goose", "--", "wake", "--role=implementor", "--dir", "."]);
    assert(r_w_cap.code == 0 && find(r_w_cap.out[..], "CAPACITY_EXCEEDED") >= 0);

    pass("4_spill_guard_bloom_pac_continual_and_code_index");
}

fn main() {
    print("=== Stage 53A Wave 5A Verification (`53A-FASTCHECK` + `53A-SPILL-GUARD`) ===");
    test_1_fastcheck_egraph_polarity_refuter_and_u128();
    test_2_fastcheck_banach_weight_cert_trm_and_bake_ir();
    test_3_fastcheck_canonical_receipts_and_tune_replay();
    test_4_spill_guard_bloom_pac_continual_and_code_index();
    print("=== Stage 53A Wave 5A Verify: 4/4 PASS ===");
}
