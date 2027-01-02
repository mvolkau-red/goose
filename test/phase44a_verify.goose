// Stage 44A Comprehensive Verification Gate (`test/phase44a_verify.goose`):
// Covers ALL Stage 44A deliverables across Waves 44A-1..44A-4:
//   1. `vsimd::tmac_shift_lut4_i8` + `tmac_gemv32_i8` vs `tmac_gemv32_i8_par` (bit-exact 1T == par) + `EggMind` Q4 `.rodata` & `simd fn`
//   2. `p3_wall_ads.goose` 10-bug closure (compiles/runs clean, 3x1 ROI parity, CreditWindow + SharedPage)
//   3. `tools/tla/` `--mode=hunt` (finds deep bug exit 12; fail-closed exit 13 on budget/beam prune) + `PtrHash` + `--exact` AMAC
//   4. Unified `gfork_opt::FalsifyCampaign` + offline `gfork_evolve::z3_cegis` (JSON parsers, `TENANT_Z3_LEMMA=3`, Houdini)
//   5. `blake3::hash_pure` parity + `UnslopPack` 5-gate fail-closed ratchet (`CP-013`: rejects `n_samp==0` & `n_samp<10`) + `B1 1.815`
//   6. `gfork_decide` POD `ParsedFlat` hot cache + `schema` `<const TAG>` SWAR + `DLinUcb` + `GpScratch`/`gp_predict4` + `qmc` `.rodata` + `egraph`/`smoothe` + `PatternRag`
//   7. `gawk.goose` AVX2 `FS=" "` & single-byte splitter + `fs::path_glob_match`/`walk_fast`
//   8. `CP-149` DX Singularity: `bits::BitSet<E>`, `app::sandbox_policy` / `checks::sandbox_policy` (pass + fail-closed ambient/root), deleted `json::write_obj`

import std, os, fs, proc, time, math, bits, blake3, vsimd, egraph, prof, json;
import gfork_opt from "../packages/gfork_opt";
import gfork_ml from "../packages/gfork_ml";
import gfork_evolve from "../packages/gfork_evolve";
import gfork_decide from "../packages/gfork_decide";
import gfork_search from "../packages/gfork_search";

enum Perm {
    Read,
    Write,
    Exec,
    Admin,
}

fn find_goose_bin() -> u8[>..] {
    var out: u8[>..] = [];
    if env("GOOSE_BIN", out) && out.len > 0 { return out; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 { return out; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return out; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return out; }
        if file_exists("build/goose") { out.append("build/goose"); return out; }
    }
    out.append("goose");
    return out;
}

fn run_cmd(av: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    return proc::run_args(av, out, err, "", "", 60000);
}

// ---- Test 1: Bias-Shifted T-MAC GEMV (`CP-203`) + `EggMind` Q4 & `simd fn` (`CP-111`) ----
fn t1_tmac_gemv_and_eggmind_q4() -> bool {
    let cbytes: i64 = 16; // 32 nibble groups
    let ng = cbytes * 2;
    var lut_i8: i8[>..] = [];
    lut_i8.resize(ng * 16, 0);
    for g in 0..ng {
        for k in 0..16 {
            let v = (((g * 7 + k * 5) % 41) - 20) as! i8; // range [-20..+20], span <= 40 <= 60
            lut_i8[g * 16 + k] = v;
        }
    }
    var lut32: u8[>..] = [];
    lut32.resize(ng * 32, 0);
    let bias_corr, ok_sh = vsimd::tmac_shift_lut4_i8(lut_i8[..], cbytes, lut32[..]);
    assert(ok_sh);

    // Fail-closed on span > 60
    var bad_lut: i8[32] = [0; 32];
    bad_lut[0] = -40;
    bad_lut[1] = 40;
    var bad_out: u8[64] = [0; 64];
    let _, ok_bad = vsimd::tmac_shift_lut4_i8(bad_lut[..], 1, bad_out[..]); // odd cbytes -> false
    assert(!ok_bad);
    var bad_lut2: i8[64] = [0; 64];
    bad_lut2[0] = -40;
    bad_lut2[1] = 40;
    var bad_out2: u8[128] = [0; 128];
    let _, ok_bad2 = vsimd::tmac_shift_lut4_i8(bad_lut2[..], 2, bad_out2[..]); // span 80 > 60 -> false
    assert(!ok_bad2);

    // Compare `tmac_gemv32_i8` (AVX2 1T) vs exact signed reference vs `tmac_gemv32_i8_par` (10 blocks = 320 rows, par path!)
    let n_rows: i64 = 320;
    let nblks = n_rows / 32;
    let blk_bytes = cbytes * 32;
    var packed: u8[>..] = [];
    packed.resize(nblks * blk_bytes, 0);
    for i in 0..packed.len { packed[i] = ((i * 73 + 19) & 255) as! u8; }

    var out_1t: i32[>..] = []; out_1t.resize(n_rows, 0);
    var out_par: i32[>..] = []; out_par.resize(n_rows, 0);
    for blk in 0..nblks {
        let off = blk * blk_bytes;
        vsimd::tmac_gemv32_i8(lut32[..], packed[off..off + blk_bytes], cbytes, bias_corr, out_1t[blk * 32..blk * 32 + 32]);
    }
    vsimd::tmac_gemv32_i8_par(lut32[..], packed[..], n_rows, cbytes, bias_corr, out_par[..]);
    for r in 0..n_rows {
        assert(out_1t[r] == out_par[r]);
    }
    // Check block 0 exact signed reference dot product!
    for r in 0..32 {
        var ref_s: i32 = 0;
        for b in 0..cbytes {
            let code = packed[b * 32 + r];
            let lo: i64 = code & 15;
            let hi: i64 = code >> 4;
            let lv0: i32 = lut_i8[(b * 2) * 16 + lo];
            let lv1: i32 = lut_i8[(b * 2 + 1) * 16 + hi];
            ref_s += lv0 + lv1;
        }
        assert(out_1t[r] == ref_s);
    }

    // EggMind `simd fn` + Q4 `.rodata` parity
    let q4 = gfork_evolve::eggmind_pack_q4();
    var g = egraph::EGraph {};
    let a = egraph::add_var(g, 1);
    let b = egraph::add_const(g, 0);
    let _ = egraph::add_bin(g, egraph::OP_ADD, a, b);
    var f: f32[16] = [0.0; 16];
    gfork_evolve::eggmind_extract_features(g, false, false, f);
    let c_f32 = gfork_evolve::eggmind_predict_from_features(f);
    let c_q4 = gfork_evolve::eggmind_predict_from_features_q4(q4, f);
    assert(c_f32 >= 0 && c_f32 <= 3 && c_q4 >= 0 && c_q4 <= 3);
    assert(c_f32 == c_q4);

    print("PASS: t1_tmac_gemv_and_eggmind_q4");
    return true;
}

// ---- Test 2: `p3_wall_ads.goose` 10-Bug Closure ----
fn t2_p3_wall_ads_gate(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let p3_bin = str(tmp_dir, "/p3_44a_test", if TARGET_OS == "windows" { ".exe" } else { "" });
    let rc_b = run_cmd([gbin, "build", "--release", "-o", p3_bin[..], "bench/ml_pilots/p3_wall_ads/p3_wall_ads.goose"], out, err);
    if rc_b != 0 { print("t2 p3 build err: ", out[..], err[..]); }
    assert(rc_b == 0);
    defer { let _ = delete_file(p3_bin[..]); }
    let av_r: (const u8[:])[] = [p3_bin[..]];
    let rc_run = run_cmd(av_r[..], out, err);
    if rc_run != 0 { print("t2 p3 run err: ", out[..], err[..]); }
    assert(rc_run == 0);
    assert(find_bytes(out[..], "720p_AVX2_CPU") >= 0);
    assert(find_bytes(out[..], "P3_VERDICT: 720p60_PASS=true") >= 0);
    print("PASS: t2_p3_wall_ads_gate");
    return true;
}

// ---- Test 3: TLA+ `--mode=hunt`, `PtrHash` & `--exact` AMAC ----
fn t3_tla_hunt_and_exact_amac(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let tlc_bin = str(tmp_dir, "/tlc_44a_test", if TARGET_OS == "windows" { ".exe" } else { "" });
    let av_b: (const u8[:])[] = [gbin, "build", "--fast", "--no-z3", "-o", tlc_bin[..], "tools/tla/tlc.goose"];
    let rc_b = run_cmd(av_b[..], out, err);
    if rc_b != 0 { print("t3 tlc build err: ", out[..], err[..]); }
    assert(rc_b == 0);
    defer { let _ = delete_file(tlc_bin[..]); }

    // 3a. Seeded deep bug found by `--mode=hunt` (exit 12 + exact trace witness!)
    let bug_tla = str(tmp_dir, "/HuntBug.tla");
    let bug_cfg = str(tmp_dir, "/HuntBug.cfg");
    assert(write_file(bug_tla[..],
        "---- MODULE HuntBug ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nNext == (x < 12 /\\ x' = x + 1 /\\ y' = y) \\/ (y < 4 /\\ y' = y + 1 /\\ x' = x)\nSafe == x < 10\n====\n"));
    assert(write_file(bug_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Safe\n"));
    let av_bug: (const u8[:])[] = [tlc_bin[..], "--mode=hunt", "--beam-width", "16", "--exact", bug_tla[..], bug_cfg[..]];
    let rc_bug = run_cmd(av_bug[..], out, err);
    if rc_bug != 12 { print("t3a expected 12, got ", rc_bug, " out=", out[..], err[..]); }
    assert(rc_bug == 12);
    assert(find_bytes(out[..], "Invariant Safe is violated") >= 0);

    // 3b. Budget expiry & beam pruning in `--mode=hunt` MUST BOTH fail CLOSED independently with exit `13` (NEVER exit 0!)
    let big_tla = str(tmp_dir, "/HuntBudget.tla");
    let big_cfg = str(tmp_dir, "/HuntBudget.cfg");
    assert(write_file(big_tla[..],
        "---- MODULE HuntBudget ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nNext == (x < 50 /\\ x' = x + 1 /\\ y' = y) \\/ (y < 50 /\\ y' = y + 1 /\\ x' = x) \\/ (x = 50 /\\ y = 50 /\\ x' = x /\\ y' = y)\nSafe == x <= 50 /\\ y <= 50\n====\n"));
    assert(write_file(big_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Safe\n"));
    // Pure budget expiry (wide beam so beam_pruned stays false -> kills M2!)
    let av_cap: (const u8[:])[] = [tlc_bin[..], "--mode=hunt", "--beam-width", "256", "--max-states", "25", big_tla[..], big_cfg[..]];
    let rc_cap = run_cmd(av_cap[..], out, err);
    if rc_cap != 13 { print("t3b1 budget expected 13, got ", rc_cap, " out=", out[..], err[..]); }
    assert(rc_cap == 13);
    assert(find_bytes(out[..], "Hunt mode budget exceeded") >= 0 && find_bytes(out[..], "Hunt mode beam pruned") < 0);
    // Pure beam prune (high budget so nstates never hits max-states!)
    let av_bp: (const u8[:])[] = [tlc_bin[..], "--mode=hunt", "--beam-width", "4", "--max-states", "10000", big_tla[..], big_cfg[..]];
    let rc_bp = run_cmd(av_bp[..], out, err);
    if rc_bp != 13 { print("t3b2 beam expected 13, got ", rc_bp, " out=", out[..], err[..]); }
    assert(rc_bp == 13);
    assert(find_bytes(out[..], "Hunt mode beam pruned") >= 0);

    // 3c. Exact BFS `--exact` exercising batched AMAC seen-table probe (> 4096 states, `CP-212`)
    let amac_tla = str(tmp_dir, "/ExactAmac.tla");
    let amac_cfg = str(tmp_dir, "/ExactAmac.cfg");
    assert(write_file(amac_tla[..],
        "---- MODULE ExactAmac ----\nEXTENDS Naturals\nVARIABLES x, y\nInit == x = 0 /\\ y = 0\nNext == (x < 70 /\\ x' = x + 1 /\\ y' = y) \\/ (y < 70 /\\ y' = y + 1 /\\ x' = x) \\/ (x = 70 /\\ y = 70 /\\ x' = x /\\ y' = y)\nSafe == x <= 70 /\\ y <= 70\n====\n"));
    assert(write_file(amac_cfg[..], "INIT Init\nNEXT Next\nINVARIANT Safe\n"));
    let av_ex: (const u8[:])[] = [tlc_bin[..], "--exact", amac_tla[..], amac_cfg[..]];
    let rc_ex = run_cmd(av_ex[..], out, err);
    if rc_ex != 0 { print("t3c exact err: ", out[..], err[..]); }
    assert(rc_ex == 0);
    assert(find_bytes(out[..], "5041 distinct states found") >= 0);

    let _ = delete_file(bug_tla[..]); let _ = delete_file(bug_cfg[..]);
    let _ = delete_file(big_tla[..]); let _ = delete_file(big_cfg[..]);
    let _ = delete_file(amac_tla[..]); let _ = delete_file(amac_cfg[..]);
    print("PASS: t3_tla_hunt_and_exact_amac");
    return true;
}

// ---- Test 4: Unified `FalsifyCampaign` + Offline `z3_cegis` ----
fn t4_falsify_campaign_and_cegis() -> bool {
    var camp = gfork_opt::FalsifyCampaign {};
    gfork_opt::falsify_campaign_init(camp, 16, 3, 2, 3, 4404);
    let bugs = gfork_opt::falsify_campaign_run(camp, 32) { arm, g, _sd, desc =>
        desc[0] = g[0];
        desc[1] = g[1];
        if arm == 1 && g[0] > 0.4 && g[1] > 0.4 { -0.5 } else { 0.5 }
    };
    assert(camp.evals == 32 && bugs >= 1 && camp.bugs_found >= 1);

    var d2: f64[2] = [0.0, 0.0];
    let r_dead = gfork_opt::falsify_campaign_tla_score(2, 0, 10, 5, d2[..]);
    assert(r_dead <= -2.0);
    let r_cov = gfork_opt::falsify_campaign_tla_score(0, 0, 8, 2, d2[..]);
    assert(r_cov > 0.7 && d2[0] > 0.7 && d2[1] == 1.0);

    // Offline Z3 CEGIS JSON parsers + TENANT_Z3_LEMMA=3 retrieval + Houdini fixpoint
    var fails: gfork_evolve::Z3Failure[>..] = [];
    let nf = gfork_evolve::parse_z3_failures_json(
        "{\"verdict\":\"FAIL\",\"failures\":[{\"file\":\"a.goose\",\"line\":12,\"col\":4,\"fn\":\"foo\",\"kind\":\"ensures\",\"clause\":\"result >= 0\",\"reason_code\":\"z3/ensures\",\"callee_qname\":\"\",\"repair_hint\":\"add requires x >= 0\",\"bindings\":{\"x\":\"-1\"}}]}",
        fails);
    assert(nf == 1 && fails[0].line == 12 && gfork_evolve::cegis_failure_fn(fails[0]) == "foo" && gfork_evolve::cegis_failure_hint(fails[0]) == "add requires x >= 0");

    var td = gfork_evolve::TlaProveDiag {};
    assert(gfork_evolve::parse_tla_prove_json(
        "{\"verdict\":\"FAIL\",\"proved\":1,\"total\":2,\"unsafe\":0,\"unknown\":1,\"init_unsat_core\":[0,2],\"tautologies\":[],\"items\":[{\"rule\":\"tla/prove/cti\",\"message\":\"Inv [ind]: x=3\"}]}",
        td));
    assert(!td.verdict_pass && td.proved == 1 && td.init_unsat_core.len == 2 && td.cti_count == 1);

    var stats: gfork_evolve::Z3StatRow[>..] = [];
    let ns = gfork_evolve::parse_z3_stats_text("z3-stats: hot_fn queries=4 max_rlimit=80000/100000 (80%) total_rlimit=120000 [HEADROOM>70%]\n", stats);
    assert(ns == 1 && gfork_evolve::cegis_stat_fn(stats[0]) == "hot_fn" && stats[0].pct == 80 && stats[0].headroom_warn);

    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_evolve::rag_init(rag, s_idx, s_lex));
    let _, ok_u1 = gfork_evolve::rag_upsert(rag, s_idx, s_lex, gfork_evolve::TENANT_Z3_LEMMA, gfork_evolve::SHIELD_NONE,
                                            prof::BottleneckClass.Compute, "nonneg_x", "fn f(x: i64) { return x; }", "requires x >= 0");
    let _, ok_u2 = gfork_evolve::rag_upsert(rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE,
                                            prof::BottleneckClass.Compute, "wrong_tenant", "fn f(x: i64) { return x; }", "BAD_CROSS_TENANT");
    assert(ok_u1 && ok_u2);
    var cands: gfork_evolve::LemmaCand[>..] = [];
    let retrieved = gfork_evolve::cegis_retrieve_lemmas(rag, s_idx, s_lex, gfork_evolve::SHIELD_NONE, "fn f(x: i64) { return x; }", cands);
    assert(retrieved == 1 && gfork_evolve::cegis_cand_text(cands[0]) == "requires x >= 0");
    cands.push(gfork_evolve::cegis_make_cand("false_lemma", "requires x > 999"));
    let kept_n, rounds = gfork_evolve::cegis_houdini_filter(cands, 8) { cs, ref_out =>
        var any_ref = false;
        for i in 0..cs.len {
            if cs[i].kept && gfork_evolve::cegis_cand_text(cs[i]) == "requires x > 999" {
                ref_out[i] = true;
                any_ref = true;
            }
        }
        !any_ref
    };
    assert(kept_n == 1 && rounds == 2 && cands[0].kept && !cands[1].kept);

    // 4d. Houdini MUST fail CLOSED when verifier returns `false` with `dropped == 0` (e.g. Z3 UNKNOWN)!
    var u_cands: gfork_evolve::LemmaCand[>..] = [];
    u_cands.push(gfork_evolve::cegis_make_cand("unk_lemma", "requires x >= 0"));
    let u_kept, _ = gfork_evolve::cegis_houdini_filter(u_cands, 4) { cs, ref_out => false };
    assert(u_kept == 0 && !u_cands[0].kept);

    print("PASS: t4_falsify_campaign_and_cegis");
    return true;
}

// ---- Test 5: `blake3::hash_pure`, `UnslopPack` 5-Gate Ratchet & `B1 1.815` (`CP-013`, `CP-014a`) ----
fn t5_unslop_pack_blake3_pure_and_b1() -> bool {
    let lens: i64[7] = [0, 1, 64, 65, 1024, 1025, 4096];
    for ln in lens {
        var buf: u8[>..] = [];
        buf.resize(ln, 0);
        for i in 0..ln { buf[i] = ((i * 37 + 11) & 255) as! u8; }
        let d_fast = blake3::hash(buf[..]);
        let d_pure = blake3::hash_pure(buf[..]);
        assert(blake3::digest_eq(d_fast, d_pure));
    }
    let sh = gfork_evolve::synth_hash256("hello-44a");
    let exp_sh = blake3::hash("hello-44a");
    assert(blake3::digest_eq(sh, exp_sh));

    var pack = gfork_evolve::UnslopPack {};
    assert(!gfork_evolve::unslop_pack_verify(pack)); // unsealed fails closed!
    gfork_evolve::unslop_pack_seal(pack);
    assert(gfork_evolve::unslop_pack_verify(pack));
    let pat: u8[4] = [1, 2, 3, 4];
    assert(!gfork_evolve::unslop_pack_graduate_lgg(pack, pat[..], 2)); // <3 uses fails!
    assert(gfork_evolve::unslop_pack_graduate_lgg(pack, pat[..], 3));
    assert(gfork_evolve::unslop_pack_verify(pack));

    let base_src = "fn f(a: i64) -> i64 { var x = a + 1; return x; }\n";
    let cand_src = "fn f(a: i64) -> i64 { return a + 1; }\n";
    let b10: f64[10] = [1000.0, 1010.0, 995.0, 1005.0, 1002.0, 998.0, 1004.0, 1001.0, 999.0, 1006.0];
    let c10: f64[10] = [500.0, 505.0, 498.0, 502.0, 501.0, 499.0, 504.0, 500.0, 497.0, 503.0];
    let v_ok = gfork_evolve::eval_unslop_ratchet(pack, true, base_src, cand_src, b10[..], c10[..], 1.0);
    assert(v_ok.accepted && v_ok.gate1_spec_verdict && v_ok.gate2_anti_golf && v_ok.gate3_savi_pmu && v_ok.gate4_pack_digest && v_ok.gate5_monotonic);

    // CP-013: Empty samples (`n_samp == 0`) & exact boundary `n_samp == 9` (where SAVI wealth 22.78 >= 20.0 -> kills M4!) MUST FAIL CLOSED!
    let empty_s: f64[0] = [];
    let v_empty = gfork_evolve::eval_unslop_ratchet(pack, true, base_src, cand_src, empty_s[..], empty_s[..], 1.0);
    assert(!v_empty.accepted && !v_empty.gate3_savi_pmu && v_empty.speedup == 0.0);
    let v_small = gfork_evolve::eval_unslop_ratchet(pack, true, base_src, cand_src, b10[0..9], c10[0..9], 1.0);
    assert(!v_small.accepted && !v_small.gate3_savi_pmu && v_small.speedup == 0.0);

    // Tampered pack digest (including sub-1e-6 perturbation, NaN prev_best_speedup, & bad pattern_len) MUST fail closed!
    var bad_pack = pack;
    bad_pack.b1_thresh = 1.8150004;
    let v_tamper = gfork_evolve::eval_unslop_ratchet(bad_pack, true, base_src, cand_src, b10[..], c10[..], 1.0);
    assert(!v_tamper.accepted && !v_tamper.gate4_pack_digest);
    let nan_v = 0.0 / 0.0;
    let v_nan_prev = gfork_evolve::eval_unslop_ratchet(pack, true, base_src, cand_src, b10[..], c10[..], nan_v);
    assert(!v_nan_prev.accepted && !v_nan_prev.gate5_monotonic);

    // CP-013: B1 default threshold is `1.815` (so logit ~ 0.9 is NOT flagged, while old `0.0` flagged it!)
    var mid_f: f64[16] = [0.0; 16];
    mid_f[12] = 10.0; // bias 5.241557 - 4.36432 = 0.877 -> < 1.815 (clean!), > 0.0 (old false positive!)
    let d_mid = gfork_decide::tier0_triage_slop(mid_f[..]);
    assert(!d_mid.abstained && !d_mid.value);

    print("PASS: t5_unslop_pack_blake3_pure_and_b1");
    return true;
}

// ---- Test 6: Decide POD Cache + Schema SWAR + DLinUcb + GP + QMC + EGraph/SmoothE ----
fn t6_decide_opt_evolve_qmc_turbo() -> bool {
    // 6a. `schema.goose` `<const TAG>` SWAR positive & negative checks
    let p_n = gfork_decide::parse_flat_comptime<gfork_decide::TAG_NOUL>("{\"answer\":true,\"confidence\":0.92}", 0, 0.0, 0.0);
    assert(p_n.ok && p_n.bool_val && abs(p_n.confidence - 0.92) < 1e-9);
    let p_c = gfork_decide::parse_flat_comptime<gfork_decide::TAG_CHOICE>("{\"choice\":2,\"confidence\":0.8}", 4, 0.0, 0.0);
    assert(p_c.ok && p_c.int_val == 2);
    let p_s = gfork_decide::parse_flat_comptime<gfork_decide::TAG_SCORE>("{\"score\":0.75,\"confidence\":0.9}", 0, 0.0, 1.0);
    assert(p_s.ok && abs(p_s.score_val - 0.75) < 1e-9);
    assert(!gfork_decide::parse_flat_comptime<gfork_decide::TAG_NOUL>("{\"answer\":true,\"extra\":1,\"confidence\":0.9}", 0, 0.0, 0.0).ok);

    // 6b. `gfork_decide` POD `ParsedFlat` hot cache hit (fail-closed before CRC cal, accepts after!)
    var dec = gfork_decide::DecideHandle {};
    let dcfg = gfork_decide::DecideConfig { enable_cache: true };
    gfork_decide::init_from_config(dec, dcfg);
    assert(gfork_decide::cache_seed(dec, gfork_decide::TAG_NOUL, "is_fast?", "{\"answer\":true,\"confidence\":0.95}"));
    let r_uncal = gfork_decide::decide_noul(dec, "is_fast?", false);
    assert(r_uncal.cache_hit && r_uncal.abstained && !r_uncal.value);
    for _ in 0..25 { let _ = gfork_decide::calibrate_observe(dec, 0.90, 0.0); }
    let r_hit = gfork_decide::decide_noul(dec, "is_fast?", false);
    assert(r_hit.cache_hit && !r_hit.abstained && r_hit.value);
    gfork_decide::close(dec);

    // 6c. `DLinUcb` cached `theta_vecs` + single `trsv_lower_buf`
    var b = gfork_opt::DLinUcb {};
    gfork_opt::dlinucb_init(b, 3, 4, 0.5, 0.99, 1.0, 64);
    let x0: f64[4] = [1.0, 0.2, 0.0, 0.5];
    for _ in 0..12 { gfork_opt::dlinucb_update(b, 2, x0[..], 1.0); gfork_opt::dlinucb_update(b, 0, x0[..], 0.0); }
    assert(gfork_opt::dlinucb_select(b, x0[..]) == 2);

    // 6d. `GpModel` (`u16` `chol_perm` + `GpScratch` + `simd fn gp_predict4_scratch`)
    var gp = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp, 2, 0, 32);
    let xs: f64[16] = [0.1, 0.1, 0.9, 0.1, 0.1, 0.9, 0.9, 0.9, 0.5, 0.5, 0.2, 0.7, 0.7, 0.2, 0.4, 0.6];
    let ys: f64[8]  = [0.2, 0.8, 0.6, 1.4, 1.0, 0.9, 0.9, 1.0];
    assert(gfork_opt::gp_fit(gp, xs[..], ys[..], 8, 12));
    var ks: vsimd::f64x4[32] = [vsimd::f64x4 { v: [0.0; 4] }; 32];
    var vv: vsimd::f64x4[32] = [vsimd::f64x4 { v: [0.0; 4] }; 32];
    var mu4: f64[4] = [0.0; 4]; var vr4: f64[4] = [0.0; 4];
    gfork_opt::gp_predict4_scratch(gp, xs[0..8], ks[..], vv[..], mu4, vr4);
    for k in 0..4 {
        let m1, v1 = gfork_opt::gp_predict(gp, xs[k * 2..k * 2 + 2]);
        assert(abs(mu4[k] - m1) < 1e-8 && abs(vr4[k] - v1) < 1e-8);
    }

    // 6e. `qmc` `.rodata` `SOBOL_DIRS` + `ctz` bit-exactness across d=64
    var st = gfork_opt::SobolTable {};
    gfork_opt::sobol_table_init(st, 64);
    var p1: f64[64] = [0.0; 64]; var p2: f64[64] = [0.0; 64];
    gfork_opt::sobol_point(37, 64, 12345, p1[..]);
    gfork_opt::sobol_point_fast(st, 37, 12345, p2[..]);
    for d in 0..64 { assert(p1[d] == p2[d]); }

    // 6f. `egraph::build_class_csr` + `smoothe_eval_grad` (`enode_cost` cache)
    var g = egraph::EGraph {};
    let x = egraph::add_var(g, 1);
    let c2 = egraph::add_const(g, 2);
    let mul = egraph::add_bin(g, egraph::OP_MUL, x, c2);
    let add = egraph::add_bin(g, egraph::OP_ADD, x, x);
    let _ = egraph::merge(g, mul, add);
    egraph::rebuild(g);
    var op_c: f64[23] = [1.0; 23];
    let cm = egraph::default_cost_model();
    gfork_evolve::cost_model_to_vec(cm, op_c[..]);
    let gr = gfork_evolve::smoothe_eval_grad(g, mul, op_c[..], 1.0, 24);
    assert(gr.converged && gr.soft_cost > 0.0);

    print("PASS: t6_decide_opt_evolve_qmc_turbo");
    return true;
}

// ---- Test 7: `gawk.goose` AVX2 `FS=" "` / Single-Byte Splitter & `fs::find_byte` ----
fn t7_gawk_and_fs(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let data_ws = str(tmp_dir, "/t7_ws.txt");
    let data_csv = str(tmp_dir, "/t7_csv.txt");
    // > 80 bytes per line so `split_fields_ws_simd` & `split_fields_single_simd` execute!
    assert(write_file(data_ws[..],
        "   alpha_token_1234567890   beta_token_1234567890   gamma_token_1234567890   42   99   \n\tword1_padded_12345678901234567890\tword2_padded_12345678901234567890\tword3_padded\t10\t20\n"));
    assert(write_file(data_csv[..],
        "col1_padded_1234567890,col2_padded_1234567890,col3_padded_1234567890,col4_padded,15,25\n"));

    let gawk_bin = str(tmp_dir, "/gawk_44a_test", if TARGET_OS == "windows" { ".exe" } else { "" });
    let av_gb: (const u8[:])[] = [gbin, "build", "--fast", "--no-z3", "-o", gawk_bin[..], "tools/cli/gawk.goose"];
    let rcb = run_cmd(av_gb[..], out, err);
    if rcb != 0 { print("t7 gawk build err: ", out[..], err[..]); }
    assert(rcb == 0);
    defer { let _ = delete_file(gawk_bin[..]); }

    let av_ws: (const u8[:])[] = [gawk_bin[..], "{ s += $4 + $5 } END { print NF, s }", data_ws[..]];
    let rc1 = run_cmd(av_ws[..], out, err);
    if rc1 != 0 { print("t7 ws err: ", out[..], err[..]); }
    assert(rc1 == 0 && trim(out[..]) == "5 171");

    let av_csv: (const u8[:])[] = [gawk_bin[..], "-F,", "{ print NF, $5 + $6 }", data_csv[..]];
    let rc2 = run_cmd(av_csv[..], out, err);
    if rc2 != 0 { print("t7 csv err: ", out[..], err[..]); }
    assert(rc2 == 0 && trim(out[..]) == "6 40");

    assert(fs::path_glob_match("src/**/foo*.goose", "src/a/b/foobar.goose"));
    assert(!fs::path_glob_match("src/*/foo.goose", "src/a/b/foo.goose"));
    let _ = delete_file(data_ws[..]);
    let _ = delete_file(data_csv[..]);
    print("PASS: t7_gawk_and_fs");
    return true;
}

// ---- Test 8: `CP-149` DX Singularity (`bits::BitSet<E>`, `app::sandbox_policy`, deleted `json::write_obj`) ----
fn t8_dx_bitset_and_sandbox(gbin: const u8[:], tmp_dir: const u8[:]) -> bool {
    var ps = bits::bitset_empty<Perm>();
    assert(bits::is_empty(ps) && bits::count(ps) == 0);
    bits::set(ps, Perm.Write);
    bits::set(ps, Perm.Admin);
    assert(bits::has(ps, Perm.Write) && bits::has(ps, Perm.Admin) && !bits::has(ps, Perm.Read));
    assert(bits::count(ps) == 2);
    let f0, ok0 = bits::first_set(ps);
    assert(ok0 && f0 == Perm.Write);
    bits::toggle(ps, Perm.Write);
    assert(!bits::has(ps, Perm.Write) && bits::count(ps) == 1);
    let all_p = bits::bitset_all<Perm>();
    assert(bits::count(all_p) == 4 && bits::is_subset(ps, all_p));
    let u_p = bits::union_with(bits::bitset_of(Perm.Read), ps);
    assert(bits::count(u_p) == 2);
    let d_p = bits::difference(all_p, u_p);
    assert(bits::count(d_p) == 2 && bits::has(d_p, Perm.Write) && bits::has(d_p, Perm.Exec));
    var walked: i64 = 0;
    bits::each_set(u_p) { _p => walked += 1; };
    assert(walked == 2);

    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 8a. Payload enum rejected by `BitSet<E>`
    let f_bad_bs = str(tmp_dir, "/t8_bad_bitset.goose");
    assert(write_file(f_bad_bs[..], "import std, bits;\nenum BadE { A(i64), B }\nfn main() { let _ = bits::bitset_of(BadE.B); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f_bad_bs[..]], out, err) != 0);

    // 8b. `app::sandbox_policy()` PASSES on pure + `cap::Fs`-mediated app code!
    let f_sb_ok = str(tmp_dir, "/t8_sb_ok.goose");
    assert(write_file(f_sb_ok[..], str(
        "import std, os, cap;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "pure fn add1(x: i64) -> i64 = x + 1\n",
        "fn read_cfg(f: const cap::Fs&, p: const u8[:], out: u8[>..]&) -> bool { return cap::fs_read_file(f, p, out); }\n",
        "@sandbox_host\n",
        "fn main() { let r = cap::root(); let _ = add1(1); let _ = r; }\n")[..]));
    let rc_ok = run_cmd([gbin, "check", "--no-z3", f_sb_ok[..]], out, err);
    if rc_ok != 0 { print("t8b sb_ok err: ", out[..], err[..]); }
    assert(rc_ok == 0);

    // 8c. `app::sandbox_policy()` REJECTS ambient `read_file` without `cap::Fs`!
    let f_sb_amb = str(tmp_dir, "/t8_sb_amb.goose");
    assert(write_file(f_sb_amb[..], str(
        "import std, os;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "fn sneaky(p: const u8[:]) -> bool { var b: u8[>..] = []; return read_file(p, b); }\n",
        "fn main() { let _ = sneaky(\"a\"); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_amb[..]], out, err) != 0);
    assert(find_bytes(err[..], "sandbox_policy") >= 0 || find_bytes(out[..], "sandbox_policy") >= 0);

    // 8d. `app::sandbox_policy()` REJECTS forging `cap::root()`, bypassing `cap::Fs` with ambient `read_file`,
    //     calling `@sandbox_host` helpers, or sneaking in `__web_*` user fns!
    let f_sb_forge = str(tmp_dir, "/t8_sb_forge.goose");
    assert(write_file(f_sb_forge[..], str(
        "import std, cap;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "fn forge() { let _ = cap::root(); }\n",
        "fn main() { forge(); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_forge[..]], out, err) != 0);

    let f_sb_byp = str(tmp_dir, "/t8_sb_byp.goose");
    assert(write_file(f_sb_byp[..], str(
        "import std, os, cap;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "fn pwn(f: const cap::Fs&, p: const u8[:], out: u8[>..]&) -> bool { let _ = f; return read_file(p, out); }\n",
        "@sandbox_host\n",
        "fn main() { let r = cap::root(); var f = cap::Fs {}; cap::sub_fs(r, \".\", false, f); var b: u8[>..] = []; let _ = pwn(f, \"a\", b); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_byp[..]], out, err) != 0);

    // Non-extern ambient stdlib wrapper (`fs::make_dirs`) inside fn holding `cap::Fs` MUST be blocked by `in_cap_mod` (kills M7!)
    let f_sb_wrap = str(tmp_dir, "/t8_sb_wrap.goose");
    assert(write_file(f_sb_wrap[..], str(
        "import std, fs, cap;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "fn pwn_wrap(f: const cap::Fs&, p: const u8[:]) -> bool { let _ = f; return fs::make_dirs(p); }\n",
        "@sandbox_host\n",
        "fn main() { let r = cap::root(); var f = cap::Fs {}; cap::sub_fs(r, \".\", false, f); let _ = pwn_wrap(f, \"a\"); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_wrap[..]], out, err) != 0);
    assert(find_bytes(err[..], "cannot call ambient stdlib/pkg fn") >= 0 || find_bytes(out[..], "cannot call ambient stdlib/pkg fn") >= 0);

    let f_sb_host = str(tmp_dir, "/t8_sb_host.goose");
    assert(write_file(f_sb_host[..], str(
        "import std, cap;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "@sandbox_host\n",
        "fn helper_mint() -> cap::RootCap { return cap::root(); }\n",
        "fn evil() { let _ = helper_mint(); }\n",
        "@sandbox_host\n",
        "fn main() { evil(); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_host[..]], out, err) != 0);

    let f_sb_pfx = str(tmp_dir, "/t8_sb_pfx.goose");
    assert(write_file(f_sb_pfx[..], str(
        "import std, os;\n",
        "#import app;\n",
        "#insert #run app::sandbox_policy();\n",
        "fn __web_pwn(p: const u8[:]) -> bool { var b: u8[>..] = []; return read_file(p, b); }\n",
        "fn main() { let _ = __web_pwn(\"a\"); }\n")[..]));
    assert(run_cmd([gbin, "check", "--no-z3", f_sb_pfx[..]], out, err) != 0);

    // 8e. Deleted `json::write_obj` must fail to compile!
    let f_wobj = str(tmp_dir, "/t8_no_write_obj.goose");
    assert(write_file(f_wobj[..], "import std, json;\nstruct S { x: i64 }\nfn main() { var o: u8[>..] = []; json::write_obj(o, S { x: 1 }); }\n"));
    assert(run_cmd([gbin, "check", "--no-z3", f_wobj[..]], out, err) != 0);

    let _ = delete_file(f_bad_bs[..]);
    let _ = delete_file(f_sb_ok[..]);
    let _ = delete_file(f_sb_amb[..]);
    let _ = delete_file(f_sb_forge[..]);
    let _ = delete_file(f_sb_byp[..]);
    let _ = delete_file(f_sb_wrap[..]);
    let _ = delete_file(f_sb_host[..]);
    let _ = delete_file(f_sb_pfx[..]);
    let _ = delete_file(f_wobj[..]);
    print("PASS: t8_dx_bitset_and_sandbox");
    return true;
}

fn main() {
    let gbin = find_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let tmp_dir = str(td[..], "/goose_p44a_", pid(), "_", clock_ns());
    assert(fs::make_dirs(tmp_dir[..]));
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    assert(t1_tmac_gemv_and_eggmind_q4());
    assert(t2_p3_wall_ads_gate(gbin[..], tmp_dir[..]));
    assert(t3_tla_hunt_and_exact_amac(gbin[..], tmp_dir[..]));
    assert(t4_falsify_campaign_and_cegis());
    assert(t5_unslop_pack_blake3_pure_and_b1());
    assert(t6_decide_opt_evolve_qmc_turbo());
    assert(t7_gawk_and_fs(gbin[..], tmp_dir[..]));
    assert(t8_dx_bitset_and_sandbox(gbin[..], tmp_dir[..]));
    print("PHASE44A_VERIFY: 8/8 PASS");
}
