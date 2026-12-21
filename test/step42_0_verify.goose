// Step 42-0 Comprehensive Verification Suite (`test/step42_0_verify.goose`):
//   1. G1: `z3fn8` modular CAS — `@z3::opaque` callee body edit hits caller CAS + bit-identical `--verdict=full`
//   2. G2: Unified `z3fn8` `--verdict=full` & `sealed struct invariant` replay (byte-identical cold vs warm JSON)
//   3. G3: Post-Z3 `checkfree` discharge (`csr_slice_verified` without `trusted`!) + fail-closed unproved caller
//          and unmodeled float `requires` on `checkfree` callee
//   4. G4 & G5a: Structured `failures[]` counterexample JSON (`reason_code`, `bindings`) + named TCB lists
//          (`assumed_extern_fns`, `trusted_fns`, `comptime_tcb_fns`) in `--verdict --format=json`
//   5. G5b: `tools/verify_claims.goose --spec-diff HEAD` clean/changed/injection-rejected receipts
//   6. Linearized `unslop --level=structural` + `unslop1` CAS (cold vs warm parity & speed)
//   7. Per-`test_*` (`test_fn1`) semantic CAS (edit 1 of 10 tests -> 9 cached, 1 ran!)
//   8. G6: `goose asm --verify-gates --format=json` (14 trap symbols + `-DGS_KEEP_VERIFIED_SYMS=1`) +
//          `tools/evidence_bundle.goose --asm-verify` + `--selftest`
import std, os, proc, test;

fn resolve_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

// Positive in-process G3 checkfree dogfood: Z3 discharges slice bounds from caller-discharged `requires`
// WITHOUT needing `trusted` or `#mono`!
checkfree fn csr_slice_verified(offs: const u32[:], data: const u8[:], i: i64) -> const u8[:]
requires i >= 0 && i + 1 < offs.len && offs[i] <= offs[i + 1] && offs[i + 1] <= data.len {
    let lo = offs[i] as i64;
    let hi = offs[i + 1] as i64;
    return data[lo..hi];
}

fn test_1_g1_g2_z3fn8_opaque_and_sealed_verdict_replay(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // Part A (G1): `@z3::opaque` callee body edit hits `z3fn8` CAS on caller & sealed helper under `--verdict=claims`!
    let p = str(wdir, "/gs42_g1_g2_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p[..]); }
    let src1 = """
import std;
sealed struct PosBox invariant self.v > 0 {
    v: u64 = 1,
}
pure fn make_pos(x: u64) -> PosBox {
    return PosBox { v: if x < 1000 { x + 1 } else { 1 } };
}
@z3::opaque
#cold
pure fn opq_inc(a: u64) -> u64 ensures result >= a {
    return if a < 1000 { a + 1 } else { a };
}
#cold
pure fn caller(b: u64) -> u64 ensures result >= 1 {
    let p = make_pos(b);
    return opq_inc(p.v);
}
fn main() {
    let r = caller(5);
    print(r);
}
""";
    assert(write_file(p[..], src1));
    var out1: u8[>..] = []; var err1: u8[>..] = [];
    let rc1 = proc::run_args([gbin, "check", "--verdict=claims", "--format=json", p[..]], out1, err1);
    var out2: u8[>..] = []; var err2: u8[>..] = [];
    let rc2 = proc::run_args([gbin, "check", "--verdict=claims", "--format=json", p[..]], out2, err2);
    // Edit ONLY `@z3::opaque` callee body with a fresh nonce while preserving `ensures result >= a`!
    // `caller` MUST hit `z3fn8` while ONLY `opq_inc` misses (1 miss)!
    let nonce = (time_ns() % 900000) + 1000;
    var src2: u8[>..] = [];
    src2.append("import std;\nsealed struct PosBox invariant self.v > 0 {\n    v: u64 = 1,\n}\n");
    src2.append("pure fn make_pos(x: u64) -> PosBox {\n    return PosBox { v: if x < 1000 { x + 1 } else { 1 } };\n}\n");
    src2.append("@z3::opaque\n#cold\npure fn opq_inc(a: u64) -> u64 ensures result >= a {\n    return if a < ");
    format(src2, nonce, " { a + 2 } else { a };\n}\n");
    src2.append("#cold\npure fn caller(b: u64) -> u64 ensures result >= 1 {\n    let p = make_pos(b);\n    return opq_inc(p.v);\n}\n");
    src2.append("fn main() {\n    let r = caller(5);\n    print(r);\n}\n");
    assert(write_file(p[..], src2[..]));
    var out3: u8[>..] = []; var err3: u8[>..] = [];
    let rc3 = proc::run_args([gbin, "check", "--verdict=claims", "--stats", "--format=json", p[..]], out3, err3);

    // Part B (G2): Unified `z3fn8` under `--verdict=full` with tight `sealed struct` invariant (0 surviving mutants -> PASS)!
    let pf = str(wdir, "/gs42_g2_full_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(pf[..]); }
    let full_src = """
sealed struct UnitBox invariant self.v == 1 {
    v: u64 = 1,
}
#cold
pure fn one_val() -> u64 ensures result == 1 {
    let b = UnitBox { v: 1 };
    return b.v;
}
fn main() { print(one_val()); }
""";
    assert(write_file(pf[..], full_src));
    var fo1: u8[>..] = []; var fe1: u8[>..] = [];
    let frc1 = proc::run_args([gbin, "check", "--verdict=full", "--format=json", pf[..]], fo1, fe1);
    var fo2: u8[>..] = []; var fe2: u8[>..] = [];
    let frc2 = proc::run_args([gbin, "check", "--verdict=full", "--format=json", pf[..]], fo2, fe2);
    var fo3: u8[>..] = []; var fe3: u8[>..] = [];
    let frc3 = proc::run_args([gbin, "check", "--verdict=full", "--stats", "--format=json", pf[..]], fo3, fe3);

    let ok = rc1 == 0 && rc2 == 0 && rc3 == 0 &&
             err1[..] == err2[..] &&
             find(err1[..], "\"verdict\":\"PASS\"") >= 0 &&
             find(err3[..], "\"verdict\":\"PASS\"") >= 0 &&
             find(err1[..], "\"claims\":{\"z3\":[") >= 0 &&
             find(err3[..], "z3fn9: 3 hit, 1 miss") >= 0 &&
             frc1 == 0 && frc2 == 0 && frc3 == 0 &&
             fe1[..] == fe2[..] &&
             find(fe1[..], "\"verdict\":\"PASS\"") >= 0 &&
             find(fe3[..], "z3fn9: 2 hit, 0 miss") >= 0;
    test::check(r, "g1_g2_z3fn8_opaque_and_sealed_verdict_full_replay", ok);
}

fn test_2_g3_post_z3_checkfree_and_caller_requires(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // 2A. Positive in-process non-trusted checkfree CSR slice (caller discharges requires at boundary)!
    let offs_arr: u32[3] = [0, 3, 5];
    let offs_s: const u32[:] = offs_arr[..];
    let data = "hello";
    var pos_ok = false;
    let idx: i64 = 1;
    if idx >= 0 && idx + 1 < offs_s.len && offs_s[idx] <= offs_s[idx + 1] && offs_s[idx + 1] <= data.len {
        let sl = csr_slice_verified(offs_s, data, idx);
        pos_ok = sl == "lo";
    }

    // 2B. Negative: unproved caller to `checkfree requires` MUST fail compilation!
    let p_bad = str(wdir, "/gs42_g3_bad_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p_bad[..]); }
    let bad_src = """
import std, os;
checkfree fn safe_at(a: const u8[:], i: i64) -> u8 requires i >= 0 && i < a.len {
    return a[i];
}
fn main() {
    let s = "abc";
    let k = args().len;
    print(safe_at(s, k));
}
""";
    assert(write_file(p_bad[..], bad_src));
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let rc_bad = proc::run_args([gbin, "check", p_bad[..]], bo, be);

    // 2C. Negative: unmodeled float `requires` on `checkfree` callee MUST fail closed!
    let p_flt = str(wdir, "/gs42_g3_flt_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p_flt[..]); }
    let flt_src = """
import std, os;
checkfree fn bad_flt(x: f64) -> i64 requires x > 0.0 {
    return if x > 0.0 { 1 } else { 0 };
}
fn main() {
    let x = (args().len as f64) + 0.5;
    print(bad_flt(x));
}
""";
    assert(write_file(p_flt[..], flt_src));
    var fo: u8[>..] = []; var fe: u8[>..] = [];
    let rc_flt = proc::run_args([gbin, "check", p_flt[..]], fo, fe);

    let ok = pos_ok && rc_bad != 0 && rc_flt != 0 &&
             (find(be[..], "checkfree") >= 0 || find(bo[..], "checkfree") >= 0) &&
             (find(fe[..], "checkfree") >= 0 || find(fo[..], "checkfree") >= 0);
    test::check(r, "g3_post_z3_checkfree_discharge_and_fail_closed_requires", ok);
}

fn test_3_g4_g5a_structured_failures_and_named_tcb(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let p = str(wdir, "/gs42_g4_g5a_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p[..]); }
    let src = """
import std;
extern fn c_abs(x: i32) -> i32;
trusted fn my_trusted_op(x: i64) -> i64 { return x + 1; }
pure fn broken_post(x: i64) -> i64 ensures result > x {
    return x;
}
fn main() {
    let _ = c_abs(1);
    let _ = my_trusted_op(1);
    let _ = broken_post(5);
}
""";
    assert(write_file(p[..], src));
    var out: u8[>..] = []; var err: u8[>..] = [];
    let rc = proc::run_args([gbin, "check", "--verdict", "--format=json", p[..]], out, err);
    let ok = rc != 0 &&
             find(err[..], "\"failures\":[") >= 0 &&
             find(err[..], "\"reason_code\":\"MISSING_REQUIRES\"") >= 0 &&
             find(err[..], "\"bindings\":{") >= 0 && find(err[..], "\"x\":\"5\"") >= 0 &&
             find(err[..], "\"trusted_fns\":[\"my_trusted_op\"]") >= 0 &&
             find(err[..], "\"assumed_extern_fns\":[\"c_abs\"]") >= 0 &&
             find(err[..], "\"comptime_tcb_fns\":[") >= 0;
    test::check(r, "g4_g5a_structured_failures_json_and_named_tcb_lists", ok);
}

fn test_4_g5b_spec_diff_receipts(r: test::Suite&, gbin: const u8[:]) {
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc1 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "HEAD", "test/phase41c_crdt_verify.goose", "--json"], o1, e1);
    // Changed spec surface against Git empty tree MUST return SPEC_SURFACE_CHANGED & exit 1 under --fail-on-change!
    var oc: u8[>..] = []; var ec: u8[>..] = [];
    let rcc = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff",
                              "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "test/phase41c_crdt_verify.goose",
                              "--json", "--fail-on-change"], oc, ec);
    // Text receipt MUST be <= 40 lines even on a large spec diff!
    var ot: u8[>..] = []; var et: u8[>..] = [];
    let rct = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff",
                              "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "test/phase41c_crdt_verify.goose"], ot, et);
    var nlines: i64 = 0;
    for b in ot[..] { if b == '\n' { nlines += 1; } }
    // Option-injection, range-hijack (`HEAD..HEAD`), JSON-unsafe (`HEAD"x`), and unknown flags MUST exit 2!
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc2 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "--exec=evil"], o2, e2);
    var o3: u8[>..] = []; var e3: u8[>..] = [];
    let rc3 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "HEAD..HEAD"], o3, e3);
    var o4: u8[>..] = []; var e4: u8[>..] = [];
    let rc4 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "HEAD\"x"], o4, e4);
    var o5: u8[>..] = []; var e5: u8[>..] = [];
    let rc5 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "HEAD", "--fail-on-changes"], o5, e5);
    var o6: u8[>..] = []; var e6: u8[>..] = [];
    let rc6 = proc::run_args([gbin, "tools/verify_claims.goose", "--", "--spec-diff", "HEAD^-"], o6, e6);
    let ok = rc1 == 0 && find(o1[..], "\"status\":\"SPEC_SURFACE_CLEAN\"") >= 0 &&
             rcc == 1 && find(oc[..], "\"status\":\"SPEC_SURFACE_CHANGED\"") >= 0 &&
             find(oc[..], "\"added\":0") < 0 &&
             rct == 0 && nlines > 0 && nlines <= 40 &&
             rc2 == 2 && rc3 == 2 && rc4 == 2 && rc5 == 2 && rc6 == 2;
    test::check(r, "g5b_verify_claims_spec_diff_clean_changed_and_guards", ok);
}

fn test_5_unslop_linear_and_cas(r: test::Suite&, gbin: const u8[:]) {
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let t0 = clock_ns();
    let rc1 = proc::run_args([gbin, "query", "unslop", "--level=structural", "--format=json", "test/phase40c_evolve_verify.goose"], o1, e1);
    let cold_ms = (clock_ns() - t0) / 1000000;
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let t1 = clock_ns();
    let rc2 = proc::run_args([gbin, "query", "unslop", "--level=structural", "--format=json", "test/phase40c_evolve_verify.goose"], o2, e2);
    let warm_ms = (clock_ns() - t1) / 1000000;
    print("  [unslop --level=structural phase40c: cold=", cold_ms, " ms, warm=", warm_ms, " ms]");
    let ok = rc1 == 0 && rc2 == 0 && o1.len > 0 &&
             find(o1[..], "\"schema\":\"gfork.unslop.v1\"") >= 0 && o1[..] == o2[..];
    test::check(r, "unslop_structural_linearized_and_unslop1_cas_parity", ok);
}

fn test_6_per_test_fn1_semantic_cas(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let p = str(wdir, "/gs42_t10_cas_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p[..]); }
    var s1: u8[>..] = [];
    s1.append("#platform test;\nimport std;\n");
    for i in 0..10 {
        format(s1, "fn test_case_", i, "() { assert((", i, " + 1) * 2 == ", (i + 1) * 2, "); }\n");
    }
    assert(write_file(p[..], s1[..]));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc1 = proc::run_args([gbin, "test", "--stats", p[..]], o1, e1);
    // Mutate ONLY `test_case_9` with a fresh nonce so it is guaranteed uncached even across repeat runs!
    let nonce = (time_ns() % 900000) + 1000;
    var s2: u8[>..] = [];
    s2.append("#platform test;\nimport std;\n");
    for i in 0..9 {
        format(s2, "fn test_case_", i, "() { assert((", i, " + 1) * 2 == ", (i + 1) * 2, "); }\n");
    }
    format(s2, "fn test_case_9() { assert(", nonce, " + 23 == ", nonce + 23, "); }\n");
    assert(write_file(p[..], s2[..]));
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc2 = proc::run_args([gbin, "test", "--stats", p[..]], o2, e2);
    let ok = rc1 == 0 && rc2 == 0 &&
             (find(e2[..], "test_fn1: 9 cached, 1 ran") >= 0 || find(o2[..], "test_fn1: 9 cached, 1 ran") >= 0);
    test::check(r, "per_test_fn1_semantic_cas_9_of_10_hits", ok);
}

fn test_7_g6_asm_verify_gates_and_evidence_bundle(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let p = str(wdir, "/gs42_g6_gates_", time_ns() % 1000000, ".goose");
    defer { let _ = delete_file(p[..]); }
    let src = """
checkfree fn cf_sum(a: const u64[:]) -> u64 {
    var s: u64 = 0;
    for i in 0..a.len { s = s + a[i]; }
    return s;
}
@constant_time
pure fn ct_mix(a: u64, b: u64) -> u64 {
    return (a ^ b) + (a & b);
}
fn main() {
    let arr: u64[4] = [1, 2, 3, 4];
    print(cf_sum(arr[..]) ^ ct_mix(arr[0], arr[3]));
}
""";
    assert(write_file(p[..], src));
    var ao: u8[>..] = []; var ae: u8[>..] = [];
    let arc = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p[..]], ao, ae);
    // Also verify `tools/evidence_bundle.goose --selftest` and `--asm-verify` E2E emit + verify!
    var so: u8[>..] = []; var se: u8[>..] = [];
    let src_rc = proc::run_args([gbin, "tools/evidence_bundle.goose", "--", "--selftest"], so, se);
    let tag = time_ns() % 1000000;
    let bout = str(wdir, "/gs42_ev_asm_", tag, ".json");
    let pout = str(wdir, "/gs42_ev_asm_", tag, ".pub");
    defer { let _ = delete_file(bout[..]); let _ = delete_file(pout[..]); }
    var eo: u8[>..] = []; var ee: u8[>..] = [];
    let erc = proc::run_args([gbin, "tools/evidence_bundle.goose", "--",
                              "--emit", p[..], "--out", bout[..], "--pub-out", pout[..],
                              "--goose", gbin, "--asm-verify"], eo, ee);
    var vo: u8[>..] = []; var ve: u8[>..] = [];
    let vrc = proc::run_args([gbin, "tools/evidence_bundle.goose", "--",
                              "--verify", bout[..], "--pub", pout[..]], vo, ve);
    let braw, ok_br = read_file(bout[..]);
    let has_non_zero_asm = ok_br && find(braw[..], "asm_verify_blake3") >= 0 &&
                           find(braw[..], "asm_verify_blake3\\\":\\\"0000000000000000") < 0;

    // Negative G6 test: `@constant_time` fn with secret-dependent branch + div MUST FAIL both
    // `goose asm --verify-gates` AND fail-closed `evidence_bundle --asm-verify`!
    let p_bad = str(wdir, "/gs42_g6_bad_", tag, ".goose");
    let b_bad = str(wdir, "/gs42_ev_bad_", tag, ".json");
    let p_bpub = str(wdir, "/gs42_ev_bad_", tag, ".pub");
    defer { let _ = delete_file(p_bad[..]); let _ = delete_file(b_bad[..]); let _ = delete_file(p_bpub[..]); }
    let bad_src = """
import os;
@constant_time
pure fn ct_bad(a: u64, b: u64) -> u64 {
    if b == 0 { return a; }
    return a / b;
}
fn main() {
    let n = (args().len as! u64) + 3;
    print(ct_bad(n * 17, n));
}
""";
    assert(write_file(p_bad[..], bad_src));
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let brc = proc::run_args([gbin, "asm", "--verify-gates", "--format=json", p_bad[..]], bo, be);
    var ebo: u8[>..] = []; var ebe: u8[>..] = [];
    let ebrc = proc::run_args([gbin, "tools/evidence_bundle.goose", "--",
                               "--emit", p_bad[..], "--out", b_bad[..], "--pub-out", p_bpub[..],
                               "--goose", gbin, "--asm-verify"], ebo, ebe);

    let ok = arc == 0 && find(ao[..], "\"verdict\":\"PASS\"") >= 0 &&
             find(ao[..], "\"checked\":2") >= 0 && find(ao[..], "\"failed\":0") >= 0 &&
             src_rc == 0 && erc == 0 && vrc == 0 && find(vo[..], "tree_size=2") >= 0 &&
             has_non_zero_asm &&
             brc == 1 && find(bo[..], "\"verdict\":\"FAIL\"") >= 0 && find(bo[..], "\"failed\":1") >= 0 &&
             ebrc != 0;
    test::check(r, "g6_asm_verify_gates_and_evidence_bundle_asm_verify", ok);
}

fn test_8_bench_fn1_changed_only(r: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    let nonce = (time_ns() % 900000) + 100;
    let p = str(wdir, "/gs42_bench_cas_", nonce, ".goose");
    defer { let _ = delete_file(p[..]); }
    var src: u8[>..] = [];
    src.append("#platform bench;\n#bench\nfn b_fast_add(b: prof::Bench&) {\n    prof::bench_run(b, 2, 10) {\n        var x: u64 = ");
    format(src, nonce, ";\n        for i in 0..16 { x = x * 3 + (i as! u64); }\n        let _ = prof::black_box(x);\n    };\n}\n");
    assert(write_file(p[..], src[..]));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc1 = proc::run_args([gbin, "bench", "--changed-only", p[..]], o1, e1);
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc2 = proc::run_args([gbin, "bench", "--changed-only", p[..]], o2, e2);
    let ok = rc1 == 0 && rc2 == 0 &&
             find(o1[..], "0 cached, 1 ran") >= 0 &&
             find(o2[..], "1/1 cached (0 ran)") >= 0;
    test::check(r, "bench_fn1_changed_only_semantic_cas", ok);
}

fn main() {
    var r = test::Suite {};
    print("=== Step 42-0 Verification Suite (G1-G6, unslop1, Lazy DT, test_fn1, bench_fn1, ASM Gate) ===\n");
    var gbin: u8[>..] = [];
    resolve_goose(gbin);
    let wdir = temp_dir();

    test_1_g1_g2_z3fn8_opaque_and_sealed_verdict_replay(r, gbin[..], wdir[..]);
    test_2_g3_post_z3_checkfree_and_caller_requires(r, gbin[..], wdir[..]);
    test_3_g4_g5a_structured_failures_and_named_tcb(r, gbin[..], wdir[..]);
    test_4_g5b_spec_diff_receipts(r, gbin[..]);
    test_5_unslop_linear_and_cas(r, gbin[..]);
    test_6_per_test_fn1_semantic_cas(r, gbin[..], wdir[..]);
    test_7_g6_asm_verify_gates_and_evidence_bundle(r, gbin[..], wdir[..]);
    test_8_bench_fn1_changed_only(r, gbin[..], wdir[..]);

    if test::finish(r, "step42_0_verify") != 0 {
        abort("step42_0_verify failed");
    }
}
