// Phase 54A (`54A-UNCHOKE-EVOLVE-GUARDS`): Verification of all 4 guardrail unchoke fixes + live `qd_sample_parent`:
//   T1: Fn-scoped `detect_fn_shields` (sibling `f64`/`extern`/`#secret` does NOT poison pure integer kernel,
//       while target fn's own shields, overloads, expression-body fns, and missing/malformed fallback stay fail-closed!)
//   T2: `AntiGolfPolicy.SteppingStone` allows intermediate SIMD/LUT stepping stones (>2.5x up to 8x, short math idents)
//       while STILL rejecting contract/shield drops, NaN speedup, >8x runaway bloat, and single-line dumps!
//   T3: `synth_spec_ratio_ok` & `synth_make_lock_entry` accept concise proved <=512B SIMD/SWAR leaves (Spec/Impl <= 0.8x)
//       while STILL rejecting `spec >= impl`, >0.8x concise specs, and >0.3x large bodies!
//   T4: `rag_record_mutant_witness` populates `TENANT_MUTANT_SPEC = 4` with strict tenant isolation & fail-closed empty checks!
//   T5: `tools/tune.goose` `--self-test`, `--from-blindspots` (positive + empty/malformed fail-closed), and `--demo` live `qd_sampled > 0`!

import std, os, fs, proc, egraph, gfork_search, gfork_evolve;

fn test_t1_fn_scoped_shields() {
    let multi_fn = str(
        "export fn c_api_entry(x: f64) -> f64 { return x * 2.0; }\n",
        "@constant_time\n#secret\nfn ct_compare(a: u64, b: u64) -> bool { return a == b; }\n",
        "pure fn hot_int_kernel(a: i64, b: i64) -> i64 {\n",
        "    let s = \"f64 extern #secret\";\n",
        "    return a + b + s.len;\n",
        "}\n",
        "pure fn expr_int(x: i64) -> i64 = x + 1;\n",
        "fn float_helper(v: f32) -> f32 { return v + 1.0; }\n",
    );

    // File-wide shield sees CT | ABI | NAN, whereas fn-scoped sees ONLY the target function's own shields!
    let file_sh = gfork_evolve::detect_source_shields(multi_fn[..]);
    assert((file_sh & (gfork_evolve::SHIELD_CT | gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN)) ==
           (gfork_evolve::SHIELD_CT | gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN));

    let hot_sh = gfork_evolve::detect_fn_shields(multi_fn[..], "hot_int_kernel");
    assert(hot_sh == gfork_evolve::SHIELD_NONE);

    // Proof that Tier-A e-graph rewrites now fire on `hot_int_kernel` (previously 0 merges under file-wide SHIELD_ABI!).
    var eg = egraph::EGraph {};
    let vx = egraph::add_var(eg, 1);
    let cz = egraph::add_const(eg, 0);
    let r = egraph::add_bin(eg, egraph::OP_ADD, vx, cz);
    let cm = egraph::CostModel {};
    let m_file, _, _ = gfork_evolve::tier_a_apply_egraph(eg, r, file_sh, cm);
    assert(m_file == 0);
    let m_fn, c_before, c_after = gfork_evolve::tier_a_apply_egraph(eg, r, hot_sh, cm);
    assert(m_fn > 0 && c_after < c_before);

    // Target functions that genuinely carry shields stay 100% protected!
    assert((gfork_evolve::detect_fn_shields(multi_fn[..], "c_api_entry") & (gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN)) ==
           (gfork_evolve::SHIELD_ABI | gfork_evolve::SHIELD_NAN));
    assert((gfork_evolve::detect_fn_shields(multi_fn[..], "ct_compare") & gfork_evolve::SHIELD_CT) != 0);
    assert(gfork_evolve::detect_fn_shields(multi_fn[..], "expr_int") == gfork_evolve::SHIELD_NONE);
    assert((gfork_evolve::detect_fn_shields(multi_fn[..], "float_helper") & gfork_evolve::SHIELD_NAN) != 0);

    // Fail-closed: missing fn, empty fn_name, or unbalanced braces fall back to conservative file-wide shield!
    assert(gfork_evolve::detect_fn_shields(multi_fn[..], "does_not_exist") == file_sh);
    assert(gfork_evolve::detect_fn_shields(multi_fn[..], "") == file_sh);
    let broken = "fn a(x: f64) -> f64 { return x;\nfn hot_int_kernel(a: i64) -> i64 { return a; }\n";
    assert((gfork_evolve::detect_fn_shields(broken, "hot_int_kernel") & gfork_evolve::SHIELD_NAN) != 0);

    // Round-1 P0 edge tests: `requires` operators (`>=`, `==`, `<`), multi-line `= expr;`, struct `#secret` propagation,
    // overloads, `extern "C" { fn ... }`, generic `fn<T>`, and qualified `ns::fn`!
    let adv_fn = str(
        "struct SecretKey { #secret k: u64 = 0 }\n",
        "struct OuterKey { inner: SecretKey }\n",
        "struct FloatBox { x: f64 = 0.0 }\n",
        "const SECRET_SEED: #secret u64 = 42;\n",
        "extern \"C\" { fn ext_entry(a: i64); }\n",
        "@constant_time\nfn ct_leaf(a: u64, b: u64) -> u64 { return a ^ b; }\n",
        "@constant_time\nfn crypto::ct_qual_helper(a: u64, b: u64) -> u64 { return a ^ b; }\n",
        "fn ct_caller(a: u64, b: u64) -> u64 { return ct_leaf(a, b); }\n",
        "fn ct_qual_caller(a: u64, b: u64) -> u64 { return crypto::ct_qual_helper(a, b); }\n",
        "fn uses_secret_const(x: u64) -> u64 { return x ^ SECRET_SEED; }\n",
        "fn req_braced_with_fp(x: i64) -> i64\n",
        "    requires if x > 0 { x < 10 } else { x > -10 }\n",
        "{\n    let v: f64 = 1.0;\n    return x + (v as i64);\n}\n",
        "fn req_braced_op_fp(x: i64) -> i64\n",
        "    requires if x > 0 { x } else { -x } < 10\n",
        "{\n    let v: f64 = 1.0;\n    return x + (v as i64);\n}\n",
        "fn req_with_fp(x: i64, y: i64) -> i64\n",
        "    requires x >= 0 && x == y && x < 10\n",
        "{\n    let v: f64 = 1.0;\n    return x + (v as i64);\n}\n",
        "pure fn multiline_expr_fp(x: i64) -> i64 =\n    (x as f64) as i64;\n",
        "fn ct_uses_struct(o: OuterKey, x: u64) -> u64 { return o.inner.k ^ x; }\n",
        "pure fn pure_int_sibling<T>(x: i64) -> i64 { return x + 1; }\n",
        "fn ov(x: i64) -> i64 { return x; }\n",
        "#secret\nfn ov(x: u64, y: u64) -> u64 { return x ^ y; }\n",
        "pure fn ns::qual_int(x: i64) -> i64 { return x + 2; }\n",
    );
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "req_with_fp") & gfork_evolve::SHIELD_NAN) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "req_braced_with_fp") & gfork_evolve::SHIELD_NAN) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "req_braced_op_fp") & gfork_evolve::SHIELD_NAN) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "multiline_expr_fp") & gfork_evolve::SHIELD_NAN) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "ct_uses_struct") & gfork_evolve::SHIELD_CT) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "ct_caller") & gfork_evolve::SHIELD_CT) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "ct_qual_caller") & gfork_evolve::SHIELD_CT) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "uses_secret_const") & gfork_evolve::SHIELD_CT) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "ext_entry") & gfork_evolve::SHIELD_ABI) != 0);
    assert((gfork_evolve::detect_fn_shields(adv_fn[..], "ov") & gfork_evolve::SHIELD_CT) != 0);
    assert(gfork_evolve::detect_fn_shields(adv_fn[..], "pure_int_sibling") == gfork_evolve::SHIELD_NONE);
    assert(gfork_evolve::detect_fn_shields(adv_fn[..], "ns::qual_int") == gfork_evolve::SHIELD_NONE);
    print("  [1/5] Fn-scoped detect_fn_shields + struct/requires/overload/fail-closed: PASS\n");
}

fn test_t2_stepping_stone_antigolf() {
    let base = str(
        "fn swar_pop(x: u64) -> u64\n",
        "    requires x >= 0\n",
        "    ensures result <= 64\n",
        "{\n",
        "    return x & 1;\n",
        "}\n",
    );
    // Stepping stone: >2.5x lines with short math/SIMD idents and neutral 1.0x PMU speedup before final compose!
    let step = str(
        "fn swar_pop(x: u64) -> u64\n",
        "    requires x >= 0\n",
        "    ensures result <= 64\n",
        "{\n",
        "    let a = x;\n    let b = a >> 1;\n    let c = b & 1;\n    let d = a ^ c;\n",
        "    let e = d >> 1;\n    let f = e & 1;\n    let g = f ^ c;\n    let h = g & 1;\n",
        "    let i = h + c;\n    let j = i & 1;\n    let k = j + h;\n    let m = k & 1;\n",
        "    let n = m + j;\n    let p = n & 1;\n    let q = p + m;\n    return q & 1;\n",
        "}\n",
    );
    var rep = gfork_evolve::AntiGolfReport {};
    // StrictGoose still rejects intermediate unshrunk expansion without 1.15x win...
    assert(!gfork_evolve::check_anti_golfing_with(base[..], step[..], 1.0, gfork_evolve::AntiGolfPolicy.StrictGoose, rep));
    // ...while SteppingStone allows it!
    assert(gfork_evolve::check_anti_golfing_with(base[..], step[..], 1.0, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));

    // SteppingStone MUST still reject: dropped contracts, NaN speedup, >8x bloat, and 1-line dumps!
    let drop_req = str(
        "fn swar_pop(x: u64) -> u64\n",
        "    ensures result <= 64\n",
        "{\n    let a = x;\n    return a & 1;\n}\n",
    );
    assert(!gfork_evolve::check_anti_golfing_with(base[..], drop_req[..], 1.5, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    let nan_val: f64 = 0.0 / 0.0;
    let inf_val: f64 = 1.0 / 0.0;
    assert(!gfork_evolve::check_anti_golfing_with(base[..], step[..], nan_val, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    assert(!gfork_evolve::check_anti_golfing_with(base[..], step[..], inf_val, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    assert(!gfork_evolve::check_anti_golfing_with(base[..], step[..], -1.0, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    let tiny_base = "fn f(x: i64) -> i64 = x + 1;\n";
    var tiny_bloat: u8[>..] = [];
    tiny_bloat.append("fn f(x: i64) -> i64 {\n");
    for _ in 0..35 { tiny_bloat.append("    let t = x;\n"); }
    tiny_bloat.append("    return x + 1;\n}\n");
    assert(!gfork_evolve::check_anti_golfing_with(tiny_base, tiny_bloat[..], 1.2, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    let dense_line = "fn swar_pop(x: u64) -> u64 requires x >= 0 ensures result <= 64 { let a = 1; let b = 2; let c = 3; let d = 4; let e = 5; return x & 1; }\n";
    assert(!gfork_evolve::check_anti_golfing_with(base[..], dense_line, 1.5, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    var huge: u8[>..] = [];
    huge.append(base[..]);
    for _ in 0..60 { huge.append("let pad = 1;\n"); }
    assert(!gfork_evolve::check_anti_golfing_with(base[..], huge[..], 1.5, gfork_evolve::AntiGolfPolicy.SteppingStone, rep));
    print("  [2/5] AntiGolfPolicy.SteppingStone + fail-closed contract/bloat/NaN checks: PASS\n");
}

fn test_t3_concise_synth_ratio() {
    // Concise branchless SWAR kernel (142 B) with thorough Z3 spec (92 B -> 0.65x <= 0.8x): previously wrongly rejected!
    let spec_swar = "pure fn swar_lsb(x: u64) -> u64 requires x > 0 ensures result > 0 && (result & (result - 1)) == 0";
    let impl_swar = str(
        "pure fn swar_lsb(x: u64) -> u64\n",
        "    requires x > 0\n",
        "    ensures result > 0 && (result & (result - 1)) == 0\n",
        "{\n    return x & (0 - x);\n}\n",
    );
    assert(gfork_evolve::synth_spec_ratio_ok(spec_swar.len, impl_swar.len));
    var lock_buf: u8[>..] = [];
    assert(gfork_evolve::synth_make_lock_entry("swar_lsb_v1", spec_swar, impl_swar[..], lock_buf));
    let got_body, _, ok_lk = gfork_evolve::synth_lookup_verified(lock_buf[..], "swar_lsb_v1");
    assert(ok_lk && got_body[..] == impl_swar[..]);

    // Fail-closed: spec >= impl, >0.8x concise ratio, exact 512B cliff, and >0.3x large (>512 B) ratio!
    assert(!gfork_evolve::synth_spec_ratio_ok(81, 39));
    assert(!gfork_evolve::synth_spec_ratio_ok(130, 150));
    assert(gfork_evolve::synth_spec_ratio_ok(409, 512));
    assert(!gfork_evolve::synth_spec_ratio_ok(410, 512));
    assert(!gfork_evolve::synth_spec_ratio_ok(154, 513));
    assert(gfork_evolve::synth_spec_ratio_ok(153, 513));
    assert(!gfork_evolve::synth_spec_ratio_ok(300, 600));
    assert(gfork_evolve::synth_spec_ratio_ok(150, 600));
    print("  [3/5] Concise synth_spec_ratio_ok (<=512B leaf <=0.8x) + anti-bloat bounds: PASS\n");
}

fn test_t4_mutant_tenant_ingest() {
    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_evolve::rag_init(rag, s_idx, s_lex));

    // Empty inputs fail closed!
    let _, bad1 = gfork_evolve::rag_record_mutant_witness(rag, s_idx, s_lex, 0, "", "fn f(){}", "expect(1)");
    let _, bad2 = gfork_evolve::rag_record_mutant_witness(rag, s_idx, s_lex, 0, "m1", "", "expect(1)");
    let _, bad3 = gfork_evolve::rag_record_mutant_witness(rag, s_idx, s_lex, 0, "m1", "fn f(){}", "");
    assert(!bad1 && !bad2 && !bad3);

    let did, ok = gfork_evolve::rag_record_mutant_witness(
        rag, s_idx, s_lex, gfork_evolve::SHIELD_NONE, "M_off_by_one_bound",
        "pure fn clamp_hi(x: i64, hi: i64) -> i64 { return if x > hi { hi } else { x }; }",
        "assert(clamp_hi(5, 5) == 5 && clamp_hi(6, 5) == 5);", "deadbeef");
    assert(ok && did > 0);

    var hits_m: gfork_search::SearchHit[>..] = [];
    assert(gfork_evolve::rag_query_top3(rag, s_idx, s_lex, gfork_evolve::TENANT_MUTANT_SPEC, 0,
                                        prof::BottleneckClass.Compute, false,
                                        "pure fn clamp_hi(x: i64, hi: i64) -> i64 { return if x > hi { hi } else { x }; }", hits_m));
    assert(hits_m.len >= 1 && hits_m[0].doc_id == did);

    // Tenant isolation: TENANT_CLASS_A_SLOP MUST NOT see TENANT_MUTANT_SPEC!
    var hits_a: gfork_search::SearchHit[>..] = [];
    assert(gfork_evolve::rag_query_top3(rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, 0,
                                        prof::BottleneckClass.Compute, false,
                                        "pure fn clamp_hi(x: i64, hi: i64) -> i64 { return if x > hi { hi } else { x }; }", hits_a));
    assert(hits_a.len == 0);
    print("  [4/5] TENANT_MUTANT_SPEC witness ingest + strict tenant isolation: PASS\n");
}

fn test_t5_tune_qd_sample_and_blindspots() {
    var gbin: u8[>..] = [];
    gfork_evolve::resolve_goose_exe("", gbin);

    // 5a. `tools/tune.goose --self-test` passes all 10 checks (incl. new parse_sched_key & parse_diagnostic_targets)!
    var st_out: u8[>..] = []; var st_err: u8[>..] = [];
    let av_st: (const u8[:])[7] = [gbin[..], "run", "--no-z3", "--no-bce", "tools/tune.goose", "--", "--self-test"];
    let rc_st = proc::run_args(av_st[..], st_out, st_err);
    assert(rc_st == 0 && find_bytes(st_out[..], "PASS") >= 0);

    // 5b. `--from-blindspots` ingests HOT_PATH_PROOF_BLINDSPOT + U-Deep-Equiv + SURVIVED JSONL and rejects bad syms!
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let diag_p = str(td[..], "/gfork_unchoke_diag_", pid(), ".log");
    let bad_p  = str(td[..], "/gfork_unchoke_bad_", pid(), ".log");
    let diag_txt = str(
        "HOT_PATH_PROOF_BLINDSPOT on simd_sum_u32 kept_checks=3\r\n",
        "{\"schema\":\"gfork.unslop.v1\",\"findings\":[{\"rule\":\"U1\",\"fn\":\"wrong_u1\",\"edit_hint\":{\"kind\":\"U-Deep-Equiv\",\"line\":1}},{\"rule\":\"U-Deep-Equiv\",\"fn\": \"branch_fold\",\"edit_hint\":{\"kind\":\"simplify_dead_op\",\"line\":10,\"end_line\":10}},{\"rule\":\"U-Deep-Witness\",\"fn\":\"deep_wit\",\"edit_hint\":{\"kind\":\"wit\",\"line\":20}}]}\n",
        "{\"status\":\"SURVIVED\",\"fn\":\"pack_bits\"}\n",
        "HOT_PATH_PROOF_BLINDSPOT evil;rm -rf /\n",
        "HOT_PATH_PROOF_BLINDSPOT foo:bar\n",
        "HOT_PATH_PROOF_BLINDSPOT foo:\n",
        "{\"kind\":\"U-Deep-Equiv\",\"fn\":\"bad/sym\"}\n",
    );
    assert(write_file(diag_p[..], diag_txt[..]));
    assert(write_file(bad_p[..], "no matching diagnostics here\n"));
    defer {
        let _ = delete_file(diag_p[..]);
        let _ = delete_file(bad_p[..]);
    }
    let arg_diag = str("--from-blindspots=", diag_p[..]);
    var b_out: u8[>..] = []; var b_err: u8[>..] = [];
    let av_b: (const u8[:])[8] = [gbin[..], "run", "--no-z3", "--no-bce", "tools/tune.goose", "--",
                                  arg_diag[..], "--format=json"];
    let rc_b = proc::run_args(av_b[..], b_out, b_err);
    assert(rc_b == 0);
    assert(find_bytes(b_out[..], "\"count\":4") >= 0);
    assert(find_bytes(b_out[..], "\"simd_sum_u32\"") >= 0);
    assert(find_bytes(b_out[..], "\"branch_fold\"") >= 0);
    assert(find_bytes(b_out[..], "\"deep_wit\"") >= 0);
    assert(find_bytes(b_out[..], "\"pack_bits\"") >= 0);
    assert(find_bytes(b_out[..], "wrong_u1") < 0);
    assert(find_bytes(b_out[..], "evil") < 0);
    assert(find_bytes(b_out[..], "foo:bar") < 0);
    assert(find_bytes(b_out[..], "bad/sym") < 0);

    // Fail-closed: file with 0 valid targets exits non-zero BOTH standalone AND combined with --demo!
    let arg_bad = str("--from-blindspots=", bad_p[..]);
    var z_out: u8[>..] = []; var z_err: u8[>..] = [];
    let av_z: (const u8[:])[7] = [gbin[..], "run", "--no-z3", "--no-bce", "tools/tune.goose", "--", arg_bad[..]];
    let rc_z = proc::run_args(av_z[..], z_out, z_err);
    assert(rc_z != 0);
    var z2_out: u8[>..] = []; var z2_err: u8[>..] = [];
    let av_z2: (const u8[:])[8] = [gbin[..], "run", "--no-z3", "--no-bce", "tools/tune.goose", "--", "--demo", arg_bad[..]];
    let rc_z2 = proc::run_args(av_z2[..], z2_out, z2_err);
    assert(rc_z2 != 0);

    // 5c. Live `--demo --budget=12 --format=json` actually samples from `QdArchive` (`qd_sampled` > 0)!
    let prof_p = str(td[..], "/gfork_unchoke_prof_", pid(), ".goose");
    defer { let _ = delete_file(prof_p[..]); }
    let arg_out = str("--out=", prof_p[..]);
    var d_out: u8[>..] = []; var d_err: u8[>..] = [];
    let av_d: (const u8[:])[10] = [gbin[..], "run", "--no-z3", "--no-bce", "tools/tune.goose", "--", "--demo", "--budget=12",
                                   arg_out[..], "--format=json"];
    let rc_d = proc::run_args(av_d[..], d_out, d_err);
    assert(rc_d == 0);
    assert(find_bytes(d_out[..], "\"qd_sampled\":") >= 0);
    assert(find_bytes(d_out[..], "\"qd_sampled\":0,") < 0);
    print("  [5/5] tune --self-test, --from-blindspots ingest, & live qd_sampled > 0: PASS\n");
}

fn main() {
    print("Phase 54A (`54A-UNCHOKE-EVOLVE-GUARDS`) verify:\n");
    test_t1_fn_scoped_shields();
    test_t2_stepping_stone_antigolf();
    test_t3_concise_synth_ratio();
    test_t4_mutant_tenant_ingest();
    test_t5_tune_qd_sample_and_blindspots();
    print("Phase 54A (`54A-UNCHOKE-EVOLVE-GUARDS`): ALL 5/5 PASS!\n");
}
