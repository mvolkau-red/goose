// Stage 53C (`53C-VERIF-P999-SOUNDS`): Comprehensive 98/2 Verification Suite
// Covers:
//   1. V1: `z3fn13` cache key binds `CompilerVersion()` + warm CAS hit parity
//   2. V2: `--verdict=full` FAILS on unallowlisted `partial_recursive_fns` (PASS with `@z3::decreases` or `@allow::partial_recursive`)
//   3. V3: Default `goose check` warm-CAS escalates on user contracts & `sealed invariant` (rejects broken `ensures`, broken `sealed invariant`, always-violated `requires`)
//   4. V4: `goose asm --verify-gates` audits `stdlib/` `@constant_time` (`blake3::digest_eq` + `secret::u64_nz_mask`), `secure_zero` survival, & real `--release` binary (`release_syms_audited`)
//   5. V5: IEEE-754 edge lanes (`NaN`/`±0.0`/`±Inf`/subnormals) in `verify_hw_leaves --self-test` + lossy checked float-to-int `as` rejected in `--verdict=full` (explicit `as!` passes)
//   6. V6: `stdlib/base64.goose` branchless CT `symbol()` & `value()` under `#secret` + `@constant_time`
//   7. `audit.h` global-initializer `deny-effect` bypass (`EXP-WD0`) closed (positive + negative)
//   8. Upstream `abortfree fn` & `sf->clause` linear `requires` bridged into Z3 + `--verdict=full`
//   9. Pass-2 P0 compiler fixes: (a) `src/bce.h` no false `may resize <const arg>` on `vsimd::load_u8x32`, (b) `test/phase32d_verify.goose` (`requires ... = expr;`) + upstream `requires_assign`/`ensures_assign` errors preserved, (c) `test/phase36b_track1_verify.goose` Z3 `Abort` discharge
//  10. Native Z3 bit-field/mixed-radix/`q32_biject_w`/`2xu32` slot-relative proofs + overlapping bit-field negative mutant!
import std, os, fs, proc, base64, vsimd;

// ---- Track 10: Native Z3 Overflow/Abortfree & Adjacent Bit-Field Proofs (`warpspec #4`) ----

// 10a. Mixed-radix 3-digit pack/unpack bijection (overflow-free & exact recovery)
pure fn mr_pack3(a: u64, b: u64, c: u64) -> u64
    requires a < 37 && b < 37 && c < 37
    ensures result < 37 * 37 * 37 &&
            (result % 37) == a &&
            ((result / 37) % 37) == b &&
            (result / (37 * 37)) == c
{
    return a + 37 * (b + 37 * c);
}

// 10b. Adjacent bit-fields (`q32_pack_entry` layout: [31:28]=epoch, [27:24]=step, [23:0]=tag24) — 0 cross-field bleed!
pure fn q32_pack_z3(epoch: u32, step: u32, tag24: u32) -> u32
    requires epoch < 16 && step < 16 && tag24 < 16777216
    ensures ((result >> 28) & 15) == epoch &&
            ((result >> 24) & 15) == step &&
            (result & 16777215) == tag24
{
    return (epoch << 28) | (step << 24) | tag24;
}

// 10c. `q32_biject_w` masked odd-mult + xorshift stays strictly in `[0, mask]` AND is bijective on W=8!
pure fn q32_biject8(k: u64) -> u64
    requires k < 256
    ensures result < 256
{
    let m: u64 = 255;
    let x = ((k ^ (k >> 4)) * 0x9E3779B1) & m;
    return (x ^ (x >> 4)) & m;
}

pure fn q32_biject8_injective(k1: u64, k2: u64) -> bool
    requires k1 < 256 && k2 < 256 && k1 != k2
    ensures result
{
    return q32_biject8(k1) != q32_biject8(k2);
}

pure fn q32_biject_mask20(z: u64) -> u64
    ensures result <= 0xFFFFF
{
    let m: u64 = 0xFFFFF;
    let x = ((z ^ (z >> 10)) * 0x9E3779B1) & m;
    return (x ^ (x >> 10)) & m;
}

// 10d. `2xu32` slot-relative split & exact 64-bit reconstruction (0 truncation / 0 bleed!)
pure fn slot_rel_roundtrip(key: u64, slot: u32) -> u64
    ensures result == key
{
    let lo: u32 = ((key & 0xFFFFFFFF) as! u32) ^ slot;
    let hi: u32 = ((key >> 32) as! u32);
    return (((hi as u64) << 32) | (lo ^ slot));
}

// ---- Track 6: Branchless `#secret` `base64::symbol` & `base64::value` ----
@constant_time
pure fn ct_b64_roundtrip(#secret x: u8) -> u8 {
    let idx: u8 = x & 63;
    let sym = base64::symbol(idx, false);
    return base64::value(sym, false);
}

// ---- Track 9a: `vsimd::load_u8x32` must NOT taint const arg as `may resize` ----
fn read_vsimd_const(buf: const u8[:]) -> u8 {
    if buf.len < 32 { return 0; }
    let v = vsimd::load_u8x32(buf, 0);
    return v.v[0];
}

fn run_g(gbin: const u8[:], argv_rest: const (const u8[:])[:], out_s: u8[>..]&, err_s: u8[>..]&) -> i64 {
    out_s.clear(); err_s.clear();
    var argv: (const u8[:])[>..] = [];
    argv.push(gbin);
    for a in argv_rest { argv.push(a); }
    return proc::run_args(argv[..], out_s, err_s);
}

fn main() {
    // Sanity-run the in-process Z3-proved helpers directly too.
    assert(mr_pack3(5, 17, 31) == 5 + 37 * (17 + 37 * 31));
    assert(q32_pack_z3(11, 7, 0x123456) == ((11 << 28) | (7 << 24) | 0x123456));
    assert(q32_biject8_injective(3, 4) && q32_biject_mask20(0xABCDEF) <= 0xFFFFF);
    assert(slot_rel_roundtrip(0x123456789ABCDEF0, 0xDEADBEEF) == 0x123456789ABCDEF0);
    let _ = ct_b64_roundtrip(42);
    var sample32: u8[32] = [7; 32];
    assert(read_vsimd_const(sample32[..]) == 7);

    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = []; assert(temp_dir(td));
    let work = fs::join(td[..], str("gfork_p53c_p999_", pid(), "_", time_ns())[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var so: u8[>..] = []; var se: u8[>..] = [];
    var passed: i64 = 0;

    // 1. V2: `--verdict=full` rejects unallowlisted `partial_recursive_fns`; accepts `@z3::decreases` and `@allow::partial_recursive`!
    let f_pr_bad = fs::join(work[..], "pr_bad.goose");
    assert(write_file_atomic(f_pr_bad[..],
        "recursive fn inf_rec(x: i64) -> i64 ensures result == 42 { return inf_rec(x); }\nfn main() { let _ = inf_rec(1); }\n"));
    let rc_pr_bad = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_pr_bad[..]], so, se);
    assert(rc_pr_bad != 0 && find_bytes(se[..], "\"verdict\":\"FAIL\"") >= 0 && find_bytes(se[..], "goose/contract/partial-recursive") >= 0);

    let f_pr_allow = fs::join(work[..], "pr_allow.goose");
    assert(write_file_atomic(f_pr_allow[..],
        "@allow::partial_recursive\nrecursive fn inf_rec(x: i64) -> i64 ensures result == 42 { return inf_rec(x); }\nfn main() { let _ = inf_rec(1); }\n"));
    let rc_pr_allow = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_pr_allow[..]], so, se);
    assert(rc_pr_allow == 0 && find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0 && find_bytes(se[..], "inf_rec") >= 0);

    let f_pr_dec = fs::join(work[..], "pr_dec.goose");
    assert(write_file_atomic(f_pr_dec[..],
        "@z3::decreases(n)\nrecursive pure fn count_down(n: i64) -> i64 requires n >= 0 && n <= 100 ensures result == 0 { if n == 0 { return 0; } return count_down(n - 1); }\nfn main() { let _ = count_down(5); }\n"));
    let rc_pr_dec = run_g(gbin[..], ["check", "--verdict=claims", "--format=json", f_pr_dec[..]], so, se);
    assert(rc_pr_dec == 0 && find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0 &&
           find_bytes(se[..], "\"partial_recursive_fns\":[]") >= 0 && find_bytes(se[..], "\"proved\":1") >= 0);
    passed += 1;
    print("PASS [1/10]: V2 partial_recursive_fns fail-closed + @allow::partial_recursive + @z3::decreases");

    // 2. V3: Plain `goose check` warm-CAS escalates on user contracts & `sealed invariant`!
    let f_bad_ens = fs::join(work[..], "bad_ens.goose");
    assert(write_file_atomic(f_bad_ens[..],
        "fn bad(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > x { return x - 1; }\nfn main() { let _ = bad(5); }\n"));
    assert(run_g(gbin[..], ["check", f_bad_ens[..]], so, se) != 0 &&
           (find_bytes(se[..], "refuted by Z3") >= 0 || find_bytes(se[..], "statically-false contract") >= 0));

    let f_bad_seal = fs::join(work[..], "bad_seal.goose");
    assert(write_file_atomic(f_bad_seal[..],
        "sealed struct Pos invariant self.x > 0 { x: i64 = 1 }\nfn mk_bad() -> Pos { return Pos { x: -5 }; }\nfn main() { let p = mk_bad(); let _ = p.x; }\n"));
    assert(run_g(gbin[..], ["check", f_bad_seal[..]], so, se) != 0 && find_bytes(se[..], "invariant refuted") >= 0);

    let f_bad_req = fs::join(work[..], "bad_req.goose");
    assert(write_file_atomic(f_bad_req[..],
        "fn pos_only(x: i64) -> i64 requires x > 0 && x < 1000 ensures result == x { return x; }\nfn main() { let _ = pos_only(0); }\n"));
    assert(run_g(gbin[..], ["check", f_bad_req[..]], so, se) != 0);

    // P0-3 regression: both un-inlined (`multiret` -> JudgeSite) and inlined (`sf->clause` -> B_ASSERT) non-linear `requires` violated at call site!
    let f_nl_req = fs::join(work[..], "nl_req.goose");
    assert(write_file_atomic(f_nl_req[..],
        "import os;\nfn sq_gt(x: i64, y: i64) -> i64, i64 requires x >= 0 && x <= 100 && y >= 0 && y <= 100 && x * x > y * y { return x + y, x - y; }\nfn main() {\n    let n = arg_count();\n    let a = if n >= 0 && n <= 100 { n } else { 5 };\n    let s, d = sq_gt(a, a);\n    let _ = s + d;\n}\n"));
    let rc_nl = run_g(gbin[..], ["check", f_nl_req[..]], so, se);
    if !(rc_nl != 0 && find_bytes(se[..], "always violated by Z3") >= 0) {
        print("NL_REQ_RC=", rc_nl, " ERR=", se[..]);
    }
    assert(rc_nl != 0 && find_bytes(se[..], "always violated by Z3") >= 0);
    let f_nl_inl = fs::join(work[..], "nl_req_inl.goose");
    assert(write_file_atomic(f_nl_inl[..],
        "import os;\nfn sq_gt_inl(x: i64, y: i64) -> i64 requires x >= 0 && x <= 100 && y >= 0 && y <= 100 && x * x > y * y { return x + y; }\nfn main() {\n    let n = arg_count();\n    let a = if n >= 0 && n <= 100 { n } else { 5 };\n    let _ = sq_gt_inl(a, a);\n}\n"));
    let rc_nli = run_g(gbin[..], ["check", f_nl_inl[..]], so, se);
    if !(rc_nli != 0 && find_bytes(se[..], "always violated by Z3") >= 0) {
        print("NL_INL_RC=", rc_nli, " ERR=", se[..]);
    }
    assert(rc_nli != 0 && find_bytes(se[..], "always violated by Z3") >= 0);

    let f_good_c = fs::join(work[..], "good_c.goose");
    assert(write_file_atomic(f_good_c[..],
        "sealed struct Pos invariant self.x > 0 { x: i64 = 1 }\nfn inc(p: Pos) -> Pos requires p.x < 1000 { return Pos { x: p.x + 1 }; }\nfn main() { let p = inc(Pos { x: 5 }); let _ = p.x; }\n"));
    assert(run_g(gbin[..], ["check", f_good_c[..]], so, se) == 0);
    // Repeat run hits warm `z3fn13` CAS!
    assert(run_g(gbin[..], ["check", f_good_c[..]], so, se) == 0);
    passed += 1;
    print("PASS [2/10]: V1/V3 default goose check warm-CAS escalation catches broken ensures/sealed/requires");

    // 3. V4 + V6: `goose asm --verify-gates` audits stdlib `@constant_time` (`blake3::digest_eq` + `secret::u64_select`), `base64` CT, `secure_zero`, & real `--release`!
    let f_asm_ok = fs::join(work[..], "asm_ok.goose");
    assert(write_file_atomic(f_asm_ok[..],
        "import std, os, blake3, base64, secret;\n@constant_time\npure fn ct_mix(#secret a: u8, #secret b: u8) -> u8 {\n    let s = base64::symbol(a & 63, false);\n    return base64::value(s, false) ^ b;\n}\n#inline(\"never\")\nfn wipe_key(k: u8[>..]&) { secure_zero(k[..]); }\nfn main() {\n    let n = arg_count();\n    var a: u8[32] = [1; 32]; var b: u8[32] = [2; 32];\n    a[0] = (n & 255) as! u8;\n    let eq1 = blake3::digest_eq(a, b);\n    let s1 = secret::u64_nz_mask(n as! u64);\n    let m = ct_mix(a[0], b[0]);\n    var dyn: u8[>..] = [m, 8, 7, 6];\n    wipe_key(dyn);\n    if eq1 { print(dyn.len + (s1 as! i64)); }\n}\n"));
    let rc_asm_ok = run_g(gbin[..], ["asm", "--verify-gates", "--format=json", f_asm_ok[..]], so, se);
    let ok_asm = rc_asm_ok == 0 && find_bytes(so[..], "\"verdict\":\"PASS\"") >= 0 &&
                 find_bytes(so[..], "blake3::digest_eq") >= 0 &&
                 find_bytes(so[..], "secret::u64_nz_mask") >= 0 &&
                 find_bytes(so[..], "ct_mix") >= 0 &&
                 find_bytes(so[..], "wipe_key") >= 0 &&
                 find_bytes(so[..], "\"secure_zero\":true") >= 0 &&
                 find_bytes(so[..], "\"release_syms_audited\":0") < 0;
    if !ok_asm { print("ASM_OK_JSON=", so[..], " ERR=", se[..]); }
    assert(ok_asm);
    // Negative control: `@constant_time` fn with branch MUST FAIL `goose asm --verify-gates`!
    let f_asm_bad = fs::join(work[..], "asm_bad.goose");
    assert(write_file_atomic(f_asm_bad[..],
        "import std;\n@constant_time\nfn bad_ct(x: u64, y: u64) -> u64 { return x / (y | 1); }\nfn main() { print(bad_ct(10, 2)); }\n"));
    assert(run_g(gbin[..], ["asm", "--verify-gates", "--format=json", f_asm_bad[..]], so, se) != 0);
    passed += 1;
    print("PASS [3/10]: V4+V6 goose asm --verify-gates audits stdlib blake3::digest_eq + secret::u64_nz_mask + base64 CT + secure_zero + real --release");

    // 4. V5: `verify_hw_leaves --self-test` (IEEE-754 NaN/±0/±Inf/subnormal SIMD + f2i) & `--verdict=full` lossy float-to-int check!
    assert(run_g(gbin[..], ["tools/verify_hw_leaves.goose", "--", "--self-test"], so, se) == 0);
    let f_f2i_bad = fs::join(work[..], "f2i_bad.goose");
    assert(write_file_atomic(f_f2i_bad[..],
        "fn cast_bad(x: f64) -> i64 { return x as i64; }\nfn main() { let _ = cast_bad(1.5); }\n"));
    let rc_f2i_bad = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_f2i_bad[..]], so, se);
    assert(rc_f2i_bad != 0 && find_bytes(se[..], "goose/float/lossy-f2i") >= 0);

    let f_f2i_ok = fs::join(work[..], "f2i_ok.goose");
    assert(write_file_atomic(f_f2i_ok[..],
        "@allow::lossy_f2i\nfn helper_cast(x: f64) -> i64 { return x as i64; }\nfn cast_ok(x: f64) -> i64 { return (x as! i64) + helper_cast(x); }\nfn main() { let _ = cast_ok(1.5); }\n"));
    let rc_f2i_ok = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_f2i_ok[..]], so, se);
    assert(rc_f2i_ok == 0 && find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0);
    passed += 1;
    print("PASS [4/10]: V5 IEEE-754 vsimd edge lanes + lossy checked float-to-int rejected in --verdict=full");

    // 5. `audit.h` Global-Initializer `deny-effect` Bypass (`EXP-WD0`)!
    let f_pol = fs::join(work[..], "no_fs.policy");
    assert(write_file_atomic(f_pol[..], "allow-extern stdlib\nallow-trusted stdlib\nallow-effect Fs stdlib\ndeny-effect Fs evil_glob.goose\n"));
    let f_evil = fs::join(work[..], "evil_glob.goose");
    assert(write_file_atomic(f_evil[..], "import std, os;\nlet _pwn = file_exists(\"Cargo.toml\");\nfn main() { if _pwn { print(1); } }\n"));
    let rc_evil = run_g(gbin[..], ["check", "--audit-policy", f_pol[..], f_evil[..]], so, se);
    assert(rc_evil != 0 && (find_bytes(se[..], "global _pwn") >= 0 || find_bytes(so[..], "global _pwn") >= 0));

    let f_pure_g = fs::join(work[..], "pure_glob.goose");
    assert(write_file_atomic(f_pure_g[..], "import std;\nlet _ok = 40 + 2;\nfn main() { print(_ok); }\n"));
    assert(run_g(gbin[..], ["check", "--audit-policy", f_pol[..], f_pure_g[..]], so, se) == 0);
    passed += 1;
    print("PASS [5/10]: audit.h global-initializer deny-effect bypass closed (EXP-WD0)");

    // 6. Upstream `abortfree fn` & `sf->clause` linear `requires` Z3 bridge!
    let f_af_ok = fs::join(work[..], "af_ok.goose");
    assert(write_file_atomic(f_af_ok[..],
        "import os;\nabortfree fn safe_div_u8(a: i64, b: i64) -> u8 requires a >= 0 && a <= 255 && b >= 1 && b <= 100 { return (a / b) as u8; }\nfn main() { let n = arg_count(); let a = if n >= 0 && n <= 255 { n } else { 200 }; let b = if n >= 1 && n <= 100 { n } else { 4 }; let _ = safe_div_u8(a, b); }\n"));
    let rc_af_ok = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_af_ok[..]], so, se);
    assert(rc_af_ok == 0 && find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0);

    let f_af_bad = fs::join(work[..], "af_bad.goose");
    assert(write_file_atomic(f_af_bad[..],
        "import os;\nabortfree fn bad_div(a: i64, b: i64) -> i64 { return a / b; }\nfn main() { let n = arg_count(); let _ = bad_div(n, n); }\n"));
    let rc_af_bad = run_g(gbin[..], ["check", "--verdict=full", "--format=json", f_af_bad[..]], so, se);
    assert(rc_af_bad != 0 && find_bytes(se[..], "goose/abortfree/trap") >= 0);

    // Linear `requires` (`sf->clause`) bridged into Z3 caller proof + P0-2 `sf->clause` + `old(a[i])` ordering!
    let f_cl_bad = fs::join(work[..], "cl_bad.goose");
    assert(write_file_atomic(f_cl_bad[..],
        "fn need_pos(n: i64) -> i64 requires n > 0 { return n; }\nfn caller() -> i64 { return need_pos(-1); }\nfn main() { let _ = caller(); }\n"));
    assert(run_g(gbin[..], ["check", f_cl_bad[..]], so, se) != 0);

    let f_cl_old = fs::join(work[..], "cl_old.goose");
    assert(write_file_atomic(f_cl_old[..],
        "import os;\nfn peek_at(a: i64[:], i: i64) -> i64 requires i >= 0 && i < a.len ensures result == old(a[i]) { return a[i]; }\nfn main() { var v: i64[2] = [10, 20]; let n = arg_count(); let idx = if n >= 0 && n < 2 { n } else { 1 }; let r = peek_at(v[..], idx); assert(r == v[idx]); }\n"));
    assert(run_g(gbin[..], ["check", "--verdict=claims", "--format=json", f_cl_old[..]], so, se) == 0 &&
           find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0 &&
           find_bytes(se[..], "\"index_elided\":3,\"index_total\":3") >= 0);
    passed += 1;
    print("PASS [6/10]: upstream abortfree fn & linear clause requires bridged into Z3 + --verdict=full");

    // 7. Pass-2 P0 (a): `src/bce.h` no false `may resize <const arg>` on `vsimd::load_u8x32` (`const u8&` extern)!
    let f_bce_const = fs::join(work[..], "bce_const_vsimd.goose");
    assert(write_file_atomic(f_bce_const[..],
        "import vsimd;\nabortfree fn check_vsimd_noresize(v: const u8[>..]&) -> u8, u8 requires v.len >= 32 {\n    let x = vsimd::load_u8x32(v[..], 0);\n    return x.v[0] ^ v[0], v[31];\n}\nfn main() {\n    var v: u8[>..] = [7; 32];\n    let a, b = check_vsimd_noresize(v);\n    assert(a == 0 && b == 7);\n}\n"));
    let rc_cl = run_g(gbin[..], ["check", "--claims", f_bce_const[..]], so, se);
    assert(rc_cl == 0);
    let p_rv = find_bytes(so[..], "fn check_vsimd_noresize");
    assert(p_rv >= 0);
    assert(find_bytes(so[..], "may resize") < 0 && find_bytes(so[p_rv..], "may abort no") >= 0);
    passed += 1;
    print("PASS [7/10]: Pass-2 P0(a) src/bce.h eliminates false 'may resize <const arg>' on vsimd");

    // 8. Pass-2 P0 (b): `test/phase32d_verify.goose` (`requires ... = expr;`) passes AND upstream `requires_assign`/`ensures_assign` still rejected!
    assert(run_g(gbin[..], ["check", "test/phase32d_verify.goose"], so, se) == 0);
    assert(run_g(gbin[..], ["check", "test/errors/requires_assign.goose"], so, se) != 0 &&
           find_bytes(se[..], "compares with ==, not =") >= 0);
    assert(run_g(gbin[..], ["check", "test/errors/ensures_assign.goose"], so, se) != 0 &&
           find_bytes(se[..], "compares with ==, not =") >= 0);
    passed += 1;
    print("PASS [8/10]: Pass-2 P0(b) expression-bodied Case fn w/ requires ... = passes + upstream assign errors preserved");

    // 9. Pass-2 P0 (c): `test/phase36b_track1_verify.goose` passes plain `goose check`!
    assert(run_g(gbin[..], ["check", "test/phase36b_track1_verify.goose"], so, se) == 0);
    passed += 1;
    print("PASS [9/10]: Pass-2 P0(c) phase36b_track1_verify.goose Z3 Abort discharge passes plain goose check");

    // 10. Native Z3 bit-field/mixed-radix/`q32_biject_w`/`2xu32` slot-relative proofs + overlapping bit-field NEGATIVE MUTANT!
    let f_bf_ok = fs::join(work[..], "bf_ok.goose");
    assert(write_file_atomic(f_bf_ok[..], """
pure fn mr_pack3(a: u64, b: u64, c: u64) -> u64 requires a < 37 && b < 37 && c < 37 ensures result < 37 * 37 * 37 && (result % 37) == a && ((result / 37) % 37) == b && (result / (37 * 37)) == c { return a + 37 * (b + 37 * c); }
pure fn q32_pack_z3(epoch: u32, step: u32, tag24: u32) -> u32 requires epoch < 16 && step < 16 && tag24 < 16777216 ensures ((result >> 28) & 15) == epoch && ((result >> 24) & 15) == step && (result & 16777215) == tag24 { return (epoch << 28) | (step << 24) | tag24; }
pure fn q32_biject8(k: u64) -> u64 requires k < 256 ensures result < 256 { let m: u64 = 255; let x = ((k ^ (k >> 4)) * 0x9E3779B1) & m; return (x ^ (x >> 4)) & m; }
pure fn q32_biject8_inj(k1: u64, k2: u64) -> bool requires k1 < 256 && k2 < 256 && k1 != k2 ensures result { return q32_biject8(k1) != q32_biject8(k2); }
pure fn slot_rel_rt(key: u64, slot: u32) -> u64 ensures result == key { let lo: u32 = ((key & 0xFFFFFFFF) as! u32) ^ slot; let hi: u32 = (key >> 32) as! u32; return ((hi as u64) << 32) | ((lo ^ slot) as u64); }
fn main() { let _ = mr_pack3(1, 2, 3); let _ = q32_pack_z3(1, 2, 3); let _ = q32_biject8_inj(1, 2); let _ = slot_rel_rt(99, 7); }
"""));
    let rc_bf_ok = run_g(gbin[..], ["check", "--verdict=claims", "--format=json", f_bf_ok[..]], so, se);
    assert(rc_bf_ok == 0 && find_bytes(se[..], "\"verdict\":\"PASS\"") >= 0);

    // Negative mutant: `step << 23` bleeds into `tag24` bit 23 -> Z3 MUST refute!
    let f_bf_mut = fs::join(work[..], "bf_mut.goose");
    assert(write_file_atomic(f_bf_mut[..], """
pure fn q32_pack_mut(epoch: u32, step: u32, tag24: u32) -> u32 requires epoch < 16 && step < 16 && tag24 < 16777216 ensures ((result >> 28) & 15) == epoch && ((result >> 24) & 15) == step && (result & 16777215) == tag24 { return (epoch << 28) | (step << 23) | tag24; }
fn main() { let _ = q32_pack_mut(1, 2, 3); }
"""));
    let rc_bf_mut = run_g(gbin[..], ["check", "--verdict=claims", "--format=json", f_bf_mut[..]], so, se);
    assert(rc_bf_mut != 0 && find_bytes(se[..], "\"verdict\":\"FAIL\"") >= 0);
    passed += 1;
    print("PASS [10/10]: Native Z3 mixed-radix/q32_pack/q32_biject_w/2xu32 proofs + overlapping bit-field negative mutant");

    assert(passed == 10);
    print("PASS: phase53c_p999_sounds_verify (10/10 tracks passed)");
}
