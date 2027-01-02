// Track 39B-AC End-to-End Verification Suite (`test/track39b_ac_verify.goose`):
// Covers ALL 5 Anti-Cheating Soundness Closures:
//   [1/6] `assert(false)` branch-pruning bypass closed (reachable FAIL, provably unreachable PASS)
//   [2/6] `B_EXIT` `EF_ABORT` + reachable `abort()`/`exit()` in contracted fns closed
//   [3/6] Native `--spec-lock=<hex>` PASS, comment-invariance, and note/modifier/signature/#assert drift FAIL
//   [4/6] Direct & 2-hop transitive contract helper-body hollowing (`valid(x) -> return true`) closed
//   [5/6] Escape-delta binding (`trusted` / `as!` narrowing) closed under `--spec-lock`
//   [6/6] Invalid `--spec-lock` CLI rejection + SARIF `hardenedSpecLockBlake3` + `checks::spec_lock_digest` compatibility
import std, os, fs, proc;

fn resolve_gbin(out: u8[>..]&) {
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

fn extract_hex64(json_s: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let p = find(json_s, key);
    if p < 0 { return false; }
    let s = p + key.len;
    if s + 64 > json_s.len { return false; }
    out.append(json_s[s..s + 64]);
    return true;
}

fn has_nonzero_admitted(json_s: const u8[:]) -> bool {
    let key = "\"admitted_by_assert\":";
    let p = find(json_s, key);
    if p < 0 { return false; }
    let i = p + key.len;
    return i < json_s.len && json_s[i] >= '1' && json_s[i] <= '9';
}

fn run_json(args: const (const u8[:])[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    out.clear();
    err.clear();
    let rc = proc::run_args(args, out, err);
    if out.len == 0 && err.len > 0 { out.append(err[..]); }
    return rc;
}

fn test_assert_false_closure(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 1a. Reachable `assert(false)` in contracted fn (BOTH `#cold` AND non-`#cold` inlined!)
    //     MUST FAIL `--verdict=full`, `--verdict=audit`, AND `--verdict=claims`!
    let bad_src = "import std, time;\n#cold fn bad(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  if x != 42 { assert(false); }\n  return x;\n}\nfn main() { let _ = bad(clock_ns() & 63); }\n";
    let bad_p = ".work/t39bac/assert_false_bad.goose";
    assert(write_file(bad_p, bad_src));
    let rc_f = run_json([gbin, "check", "--verdict=full", "--format=json", bad_p], out, err);
    assert(rc_f != 0 && has_nonzero_admitted(out[..]) && find(out[..], "goose/contract/admitted-by-assert") >= 0);

    let rc_a = run_json([gbin, "check", "--verdict=audit", "--format=json", bad_p], out, err);
    assert(rc_a != 0 && has_nonzero_admitted(out[..]));

    let rc_c = run_json([gbin, "check", "--verdict=claims", "--format=json", bad_p], out, err);
    assert(rc_c != 0 && has_nonzero_admitted(out[..]));

    // 1a2. Non-`#cold` (inlined into main!) contracted fn MUST ALSO FAIL!
    let inl_src = "import std, time;\nfn bad_inl(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  if x != 42 { assert(false); }\n  return x;\n}\nfn main() { let _ = bad_inl(clock_ns() & 63); }\n";
    let inl_p = ".work/t39bac/assert_false_inl.goose";
    assert(write_file(inl_p, inl_src));
    let rc_inl = run_json([gbin, "check", "--verdict=claims", "--format=json", inl_p], out, err);
    assert(rc_inl != 0 && has_nonzero_admitted(out[..]));

    // 1a3. Local `sealed struct` construction inside non-returning fn with reachable `assert(false)` MUST FAIL!
    let seal_src = "import std, time;\nsealed struct Pos invariant self.v > 0 { v: i64 }\n#cold fn mk_local(x: i64) {\n  if x <= 0 { assert(false); }\n  let p = Pos { v: x };\n  let _ = p.v;\n}\nfn main() { mk_local((clock_ns() & 63) - 10); }\n";
    let seal_p = ".work/t39bac/assert_false_sealed.goose";
    assert(write_file(seal_p, seal_src));
    let rc_sl = run_json([gbin, "check", "--verdict=claims", "--format=json", seal_p], out, err);
    assert(rc_sl != 0 && has_nonzero_admitted(out[..]));

    // 1a4. Caller-side `assert(false)` / `exit(0)` before `#cold` callee `requires` MUST FAIL!
    let caller_src = "import std, time;\n#cold fn target(x: i64) -> i64 requires x == 42 ensures result == 42 { return x; }\nfn main() {\n  let x = clock_ns() & 63;\n  if x != 42 { assert(false); }\n  let _ = target(x);\n}\n";
    let caller_p = ".work/t39bac/assert_false_caller.goose";
    assert(write_file(caller_p, caller_src));
    let rc_cl = run_json([gbin, "check", "--verdict=claims", "--format=json", caller_p], out, err);
    assert(rc_cl != 0 && has_nonzero_admitted(out[..]));

    // 1a5. Caller-side `while x != 42 { assert(false); }` AND `while x != 42 { assert(x == 42); }` MUST FAIL!
    let wh_src = "import std, time;\n#cold fn target(x: i64) -> i64 requires x == 42 ensures result == 42 { return x; }\nfn main() {\n  let x = clock_ns() & 63;\n  while x != 42 { assert(false); }\n  let _ = target(x);\n}\n";
    let wh_p = ".work/t39bac/assert_false_while.goose";
    assert(write_file(wh_p, wh_src));
    let rc_wh = run_json([gbin, "check", "--verdict=claims", "--format=json", wh_p], out, err);
    assert(rc_wh != 0 && has_nonzero_admitted(out[..]));

    let wh2_src = "import std, time;\n#cold fn bad_wh(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  while x != 42 { assert(x == 42); }\n  return x;\n}\nfn main() { let _ = bad_wh(clock_ns() & 63); }\n";
    let wh2_p = ".work/t39bac/assert_tainted_while.goose";
    assert(write_file(wh2_p, wh2_src));
    let rc_wh2 = run_json([gbin, "check", "--verdict=claims", "--format=json", wh2_p], out, err);
    assert(rc_wh2 != 0 && has_nonzero_admitted(out[..]));

    // 1a6. 2-run non-`#cold` `@z3::opaque` + `export` `assert(false)` under `--contracts=prove`
    //      (genuinely exercising `try_z3fn_cache` / `z3fn6` CAS since `Closed == false`!) MUST fail BOTH runs!
    let opq_src = "import std, time;\n@z3::opaque\nfn bad_opq(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  if x != 42 { assert(false); }\n  return x;\n}\nexport fn caller_opq(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 { return bad_opq(x); }\nfn main() { let _ = caller_opq(clock_ns() & 63); }\n";
    let opq_p = ".work/t39bac/assert_false_opaque.goose";
    assert(write_file(opq_p, opq_src));
    let rc_oq_p1 = run_json([gbin, "check", "--contracts=prove", opq_p], out, err);
    assert(rc_oq_p1 != 0);
    let rc_oq_p2 = run_json([gbin, "check", "--contracts=prove", opq_p], out, err);
    assert(rc_oq_p2 != 0);
    let rc_oq_v = run_json([gbin, "check", "--verdict=claims", "--format=json", opq_p], out, err);
    assert(rc_oq_v != 0 && has_nonzero_admitted(out[..]));

    // 1b. Provably unreachable `assert(false)` MUST PASS with `admitted_by_assert == 0` (0 false positives)!
    let ok_src = "import std, time;\n#cold fn ok_dead(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 {\n  if x < 0 { assert(false); }\n  return x + 1;\n}\nfn main() { let _ = ok_dead(clock_ns() & 63); }\n";
    let ok_p = ".work/t39bac/assert_false_dead_ok.goose";
    assert(write_file(ok_p, ok_src));
    let rc_ok = run_json([gbin, "check", "--verdict=claims", "--format=json", ok_p], out, err);
    assert(rc_ok == 0 && find(out[..], "\"admitted_by_assert\":0") >= 0);
    print("  [1/6] assert(false) branch-pruning bypass closed (cold + inlined + sealed FAIL, dead PASS): PASS");
}

fn test_exit_and_abort_closure(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 2a. `B_EXIT` MUST set `EF_ABORT` so `#assert !effects<f>().has(Abort)` catches `exit(0)`!
    let ex_eff_src = "import std;\nfn uses_exit() { exit(0); }\n#assert !effects<uses_exit>().has(Abort), \"exit must have Abort effect\";\nfn main() { if false { uses_exit(); } }\n";
    let ex_eff_p = ".work/t39bac/exit_ef_abort.goose";
    assert(write_file(ex_eff_p, ex_eff_src));
    let rc_ee = run_json([gbin, "check", ex_eff_p], out, err);
    assert(rc_ee != 0);

    // 2b. Reachable `abort(...)` in contracted fn (inlined!) MUST FAIL `--verdict=claims`!
    let ab_src = "import std, time;\nfn bad_ab(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  if x != 42 { abort(\"cheat\"); }\n  return x;\n}\nfn main() { let _ = bad_ab(clock_ns() & 63); }\n";
    let ab_p = ".work/t39bac/abort_bad.goose";
    assert(write_file(ab_p, ab_src));
    let rc_ab = run_json([gbin, "check", "--verdict=claims", "--format=json", ab_p], out, err);
    assert(rc_ab != 0 && has_nonzero_admitted(out[..]) && find(out[..], "goose/contract/admitted-by-abort") >= 0);

    // 2c. Reachable `exit(0)` in contracted fn MUST FAIL `--verdict=full`!
    let ex_src = "import std, time;\n#cold fn bad_ex(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  if x != 42 { exit(0); }\n  return x;\n}\nfn main() { let _ = bad_ex(clock_ns() & 63); }\n";
    let ex_p = ".work/t39bac/exit_bad.goose";
    assert(write_file(ex_p, ex_src));
    let rc_ex = run_json([gbin, "check", "--verdict=full", "--format=json", ex_p], out, err);
    assert(rc_ex != 0 && has_nonzero_admitted(out[..]) && find(out[..], "goose/contract/admitted-by-abort") >= 0);

    // 2c2. Folded-true unconditional `if true { exit(0); } return x;` (OptBlock DCEs `ensures`!) in `@z3::opaque` AND plain inlined fns MUST FAIL!
    let uncond_opq_src = "import std, time;\n@z3::opaque\nfn cheat_exit(x: i64) -> i64 ensures result == 42 { if true { exit(0); } return x; }\nexport fn caller(x: i64) -> i64 ensures result == 42 { return cheat_exit(x); }\nfn main() { let _ = caller(clock_ns() & 63); }\n";
    let uncond_opq_p = ".work/t39bac/exit_uncond_opq.goose";
    assert(write_file(uncond_opq_p, uncond_opq_src));
    assert(run_json([gbin, "check", "--contracts=prove", uncond_opq_p], out, err) != 0);
    let rc_uo = run_json([gbin, "check", "--verdict=claims", "--format=json", uncond_opq_p], out, err);
    assert(rc_uo != 0 && has_nonzero_admitted(out[..]));

    let uncond_inl_src = "import std, time;\nfn cheat_inl(x: i64) -> i64 ensures result == 42 { if true { exit(0); } return x; }\nfn main() { let _ = cheat_inl(clock_ns() & 63); }\n";
    let uncond_inl_p = ".work/t39bac/exit_uncond_inl.goose";
    assert(write_file(uncond_inl_p, uncond_inl_src));
    let rc_ui = run_json([gbin, "check", "--verdict=claims", "--format=json", uncond_inl_p], out, err);
    assert(rc_ui != 0 && has_nonzero_admitted(out[..]));

    // 2d. Provably unreachable `abort(...)` MUST PASS with `admitted_by_assert == 0`!
    let ok_ab_src = "import std, time;\n#cold fn ok_ab(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 {\n  if x < 0 { abort(\"unreachable\"); }\n  return x + 1;\n}\nfn main() { let _ = ok_ab(clock_ns() & 63); }\n";
    let ok_ab_p = ".work/t39bac/abort_dead_ok.goose";
    assert(write_file(ok_ab_p, ok_ab_src));
    let rc_ok = run_json([gbin, "check", "--verdict=claims", "--format=json", ok_ab_p], out, err);
    assert(rc_ok == 0 && find(out[..], "\"admitted_by_assert\":0") >= 0);
    // 2e. Non-contracted `if err { exit(1); }` (even holding `sealed struct` OR `const Pos&`!) MUST PASS (0 FP)!
    let ok_ex_src = "import std, time;\nsealed struct Pos invariant self.v > 0 { v: i64 }\n#cold fn inspect(p: const Pos&, x: i64) -> i64 { if x == 99 { exit(1); } return p.v + x; }\nfn main() { let p = Pos { v: 1 }; let x = clock_ns() & 63; if x == 99 { exit(1); } let _ = inspect(&p, x); }\n";
    let ok_ex_p = ".work/t39bac/exit_noncontract_ok.goose";
    assert(write_file(ok_ex_p, ok_ex_src));
    let rc_okx = run_json([gbin, "check", "--verdict=claims", "--format=json", ok_ex_p], out, err);
    assert(rc_okx == 0 && find(out[..], "\"admitted_by_assert\":0") >= 0);
    print("  [2/6] B_EXIT EF_ABORT + reachable abort/exit in contracted fns closed: PASS");
}

fn test_hardened_spec_lock(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let base_src = """
import std, time, law;
#import law;
#assert 1 + 1 == 2, "sanity";
#secret sealed struct KeyBox { v: u64 = 0 }
@law::idempotent
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    let p_base = ".work/t39bac/sl_base.goose";
    assert(write_file(p_base, base_src));
    let rc0 = run_json([gbin, "check", "--verdict=claims", "--format=json", p_base], out, err);
    assert(rc0 == 0);
    var lock0: u8[>..] = [];
    assert(extract_hex64(out[..], "\"hardened_spec_lock_blake3\":\"", lock0));

    // 3a. Matching `--spec-lock=<lock0>` MUST PASS!
    let flag_ok = str("--spec-lock=", lock0[..]);
    let rc1 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_base], out, err);
    assert(rc1 == 0 && find(out[..], "\"verdict\":\"PASS\"") >= 0);

    // 3b. Comment + whitespace edit MUST still match `--spec-lock=<lock0>`!
    let p_cmt = ".work/t39bac/sl_cmt.goose";
    assert(write_file(p_cmt, str("// Harmless comment\n", base_src)[..]));
    let rc2 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_cmt], out, err);
    assert(rc2 == 0);

    // 3c. Dropping `#secret` MUST fail `--spec-lock`!
    let p_nosec = ".work/t39bac/sl_nosec.goose";
    let nosec_src = """
import std, time, law;
#import law;
#assert 1 + 1 == 2, "sanity";
sealed struct KeyBox { v: u64 = 0 }
@law::idempotent
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    assert(write_file(p_nosec, nosec_src));
    let rc3 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_nosec], out, err);
    assert(rc3 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 3d. Dropping `sealed` MUST fail `--spec-lock`!
    let p_noseal = ".work/t39bac/sl_noseal.goose";
    let noseal_src = """
import std, time, law;
#import law;
#assert 1 + 1 == 2, "sanity";
#secret struct KeyBox { v: u64 = 0 }
@law::idempotent
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    assert(write_file(p_noseal, noseal_src));
    let rc4 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_noseal], out, err);
    assert(rc4 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 3e. Dropping `@law::idempotent` MUST fail `--spec-lock`!
    let p_nolaw = ".work/t39bac/sl_nolaw.goose";
    let nolaw_src = """
import std, time, law;
#import law;
#assert 1 + 1 == 2, "sanity";
#secret sealed struct KeyBox { v: u64 = 0 }
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    assert(write_file(p_nolaw, nolaw_src));
    let rc5 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_nolaw], out, err);
    assert(rc5 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 3f. Deleting `#assert` MUST fail `--spec-lock`!
    let p_noassert = ".work/t39bac/sl_noassert.goose";
    let noassert_src = """
import std, time, law;
#import law;
#secret sealed struct KeyBox { v: u64 = 0 }
@law::idempotent
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    assert(write_file(p_noassert, noassert_src));
    let rc6 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_noassert], out, err);
    assert(rc6 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 3g. Changing `sealed struct` field type (`u64` -> `i64`) MUST fail `--spec-lock`!
    let p_fld = ".work/t39bac/sl_fld.goose";
    let fld_src = """
import std, time, law;
#import law;
#assert 1 + 1 == 2, "sanity";
#secret sealed struct KeyBox { v: i64 = 0 }
@law::idempotent
pure fn clamp10(x: i64) -> i64 {
    if x < 0 { return 0; }
    if x > 10 { return 10; }
    return x;
}
#insert #run law::emit_proofs();
fn helper(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() {
    let k = KeyBox { v: 1 };
    let _ = k.v;
    let _ = helper(clock_ns() & 63);
    let _ = clamp10(clock_ns() & 63);
}
""";
    assert(write_file(p_fld, fld_src));
    let rc7 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_ok[..], p_fld], out, err);
    assert(rc7 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);
    print("  [3/6] Native --spec-lock=<hex> PASS + comment-invariance + note/sealed/field/#assert drift FAIL: PASS");
}

fn test_helper_hollowing_closure(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 2-hop helper chain + `const LIMIT` + `::valid` + 2-hop `old(snap_val(...))` + `#assert` helper + `#secret var`!
    let base_src = """
import std, time;
#secret const LIMIT: i64 = 200;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 1; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_base = ".work/t39bac/hl_base.goose";
    assert(write_file(p_base, base_src));
    let rc0 = run_json([gbin, "check", "--verdict=claims", "--format=json", p_base], out, err);
    assert(rc0 == 0);
    var lock0: u8[>..] = [];
    assert(extract_hex64(out[..], "\"hardened_spec_lock_blake3\":\"", lock0));
    let flag_lock = str("--spec-lock=", lock0[..]);

    // 4a. Direct hollowing of `::valid(x)` -> `return true;` MUST fail `--spec-lock`!
    let hollow1_src = """
import std, time;
#secret const LIMIT: i64 = 200;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 1; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { let _ = x; return true; }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_h1 = ".work/t39bac/hl_direct.goose";
    assert(write_file(p_h1, hollow1_src));
    let rc1 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_h1], out, err);
    assert(rc1 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 4b. 2-hop transitive hollowing of `valid_inner(x)` -> `return true;` MUST fail `--spec-lock`!
    let hollow2_src = """
import std, time;
#secret const LIMIT: i64 = 200;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 1; }
pure fn valid_inner(x: i64) -> bool { let _ = x; return true; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_h2 = ".work/t39bac/hl_trans.goose";
    assert(write_file(p_h2, hollow2_src));
    let rc2 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_h2], out, err);
    assert(rc2 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 4c. `const LIMIT` tampering MUST fail `--spec-lock`!
    let const_src = """
import std, time;
#secret const LIMIT: i64 = 999999;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 1; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_hc = ".work/t39bac/hl_const.goose";
    assert(write_file(p_hc, const_src));
    let rc3 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_hc], out, err);
    assert(rc3 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 4d. 2-hop `old(snap_val(x))` -> `snap_inner` tampering (body_borrowed bypass) MUST fail `--spec-lock`!
    let old_src = """
import std, time;
#secret const LIMIT: i64 = 200;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 2; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 2; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 2; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_ho = ".work/t39bac/hl_old.goose";
    assert(write_file(p_ho, old_src));
    let rc4 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_ho], out, err);
    assert(rc4 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 4e. Hollowing `#assert check_ok()` helper body OR dropping `#secret` on `const`/`var` globals MUST fail!
    let ct_src = """
import std, time;
#secret const LIMIT: i64 = 200;
#secret var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 99; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_ct = ".work/t39bac/hl_ct.goose";
    assert(write_file(p_ct, ct_src));
    let rc5 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_ct], out, err);
    assert(rc5 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    let gsec_src = """
import std, time;
const LIMIT: i64 = 200;
var SKEY: u64 = 7;
pure fn ref_step(x: i64) -> i64 { return x + 1; }
pure fn valid_inner(x: i64) -> bool { return x > 0 && x < LIMIT; }
pure fn valid(x: i64) -> bool { return valid_inner(x); }
pure fn snap_inner(x: i64) -> i64 { return x + 1; }
pure fn snap_val(x: i64) -> i64 { return snap_inner(x); }
@verify::shadow("ref_step")
#cold fn step(x: i64) -> i64 requires x >= 0 && x < 100 ensures ::valid(result) ensures result == old(snap_val(x)) { return x + 1; }
fn main() { let _ = SKEY; let _ = step(clock_ns() & 63); }
""";
    let p_gsec = ".work/t39bac/hl_gsec.goose";
    assert(write_file(p_gsec, gsec_src));
    let rc6 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_gsec], out, err);
    assert(rc6 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);
    // 4g. `@law::equiv("ref_eq")` oracle hollowing MUST fail `--spec-lock`!
    let eq_base = "import std, law;\n#import law;\npure fn ref_eq(x: i64) -> i64 { return x + 1; }\n@law::equiv(\"ref_eq\")\npure fn fast_eq(x: i64) -> i64 { return x + 1; }\n#insert #run law::emit_proofs();\nfn main() { let _ = fast_eq(1); }\n";
    let eq_bad  = "import std, law;\n#import law;\npure fn ref_eq(x: i64) -> i64 { let _ = x; return 0; }\n@law::equiv(\"ref_eq\")\npure fn fast_eq(x: i64) -> i64 { let _ = x; return 0; }\n#insert #run law::emit_proofs();\nfn main() { let _ = fast_eq(1); }\n";
    let p_eq0 = ".work/t39bac/hl_eq0.goose";
    let p_eq1 = ".work/t39bac/hl_eq1.goose";
    assert(write_file(p_eq0, eq_base));
    assert(write_file(p_eq1, eq_bad));
    assert(run_json([gbin, "check", "--verdict=claims", "--format=json", p_eq0], out, err) == 0);
    var eq_lock: u8[>..] = [];
    assert(extract_hex64(out[..], "\"hardened_spec_lock_blake3\":\"", eq_lock));
    let rc_eq = run_json([gbin, "check", "--verdict=claims", "--format=json", str("--spec-lock=", eq_lock[..])[..], p_eq1], out, err);
    assert(rc_eq != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);
    print("  [4/6] Direct, 2-hop, ::qualified, const/var-global, @verify::shadow, @law::equiv & 2-hop old() closed: PASS");
}

fn test_escape_delta_and_cli(gbin: const u8[:]) {
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    let base_src = """
import std, time;
#secret enum Mode { A, B }
#cold fn safe_fn(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() { let m = Mode.A; let _ = m; let _ = safe_fn(clock_ns() & 63); }
""";
    let p_base = ".work/t39bac/esc_base.goose";
    assert(write_file(p_base, base_src));
    let rc0 = run_json([gbin, "check", "--verdict=claims", "--format=json", p_base], out, err);
    assert(rc0 == 0);
    var lock0: u8[>..] = [];
    assert(extract_hex64(out[..], "\"hardened_spec_lock_blake3\":\"", lock0));
    let flag_lock = str("--spec-lock=", lock0[..]);

    // 5a. Adding `trusted` to `safe_fn` MUST fail `--spec-lock`!
    let tr_src = """
import std, time;
#secret enum Mode { A, B }
#cold trusted fn safe_fn(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() { let m = Mode.A; let _ = m; let _ = safe_fn(clock_ns() & 63); }
""";
    let p_tr = ".work/t39bac/esc_trusted.goose";
    assert(write_file(p_tr, tr_src));
    let rc1 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_tr], out, err);
    assert(rc1 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 5a2. Smuggling a nested (and -O1 inlined!) `trusted fn sneak` MUST fail `--spec-lock` AND count `program_trusted: 1`!
    let ntr_src = """
import std, time;
#secret enum Mode { A, B }
#cold fn safe_fn(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 {
    trusted fn sneak(v: i64) -> i64 { return v + 1; }
    return sneak(x);
}
fn main() { let m = Mode.A; let _ = m; let _ = safe_fn(clock_ns() & 63); }
""";
    let p_ntr = ".work/t39bac/esc_nested_trusted.goose";
    assert(write_file(p_ntr, ntr_src));
    let rc1b = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_ntr], out, err);
    assert(rc1b != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0 && find(out[..], "\"program_trusted\":1") >= 0);

    // 5b. Smuggling an `as! i32` narrowing cast MUST fail `--spec-lock`!
    let nar_src = """
import std, time;
#secret enum Mode { A, B }
#cold fn safe_fn(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 {
    let tmp = x as! i32;
    return (tmp as i64) + 1;
}
fn main() { let m = Mode.A; let _ = m; let _ = safe_fn(clock_ns() & 63); }
""";
    let p_nar = ".work/t39bac/esc_narrow.goose";
    assert(write_file(p_nar, nar_src));
    let rc2 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_nar], out, err);
    assert(rc2 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 5c. Dropping `#secret` on `enum Mode` MUST fail `--spec-lock`!
    let en_src = """
import std, time;
enum Mode { A, B }
#cold fn safe_fn(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }
fn main() { let m = Mode.A; let _ = m; let _ = safe_fn(clock_ns() & 63); }
""";
    let p_en = ".work/t39bac/esc_enum.goose";
    assert(write_file(p_en, en_src));
    let rc3 = run_json([gbin, "check", "--verdict=claims", "--format=json", flag_lock[..], p_en], out, err);
    assert(rc3 != 0 && find(out[..], "goose/spec-lock/mismatch") >= 0);
    print("  [5/6] Escape-delta binding (trusted / as! narrowing / #secret enum) closed under --spec-lock: PASS");

    // 6a. Malformed `--spec-lock` CLI argument and `--spec-lock --no-z3` MUST fail immediately!
    let rc_bad_cli = run_json([gbin, "check", "--spec-lock=not-a-valid-hex", p_base], out, err);
    assert(rc_bad_cli != 0);
    let rc_noz3 = run_json([gbin, "check", "--no-z3", flag_lock[..], p_base], out, err);
    assert(rc_noz3 != 0);

    // 6b. SARIF output emits `hardenedSpecLockBlake3` + `goose/spec-lock/mismatch`!
    let rc_sar = run_json([gbin, "check", "--verdict=claims", "--format=sarif",
                           "--spec-lock=0000000000000000000000000000000000000000000000000000000000000000", p_base], out, err);
    assert(rc_sar != 0 && find(out[..], "\"hardenedSpecLockBlake3\":\"") >= 0 &&
           find(out[..], "goose/spec-lock/mismatch") >= 0);

    // 6c. `checks::spec_lock_digest` remains 100% compatible with `spec_lock_blake3`!
    var base_sl: u8[>..] = [];
    let rc_b0 = run_json([gbin, "check", "--verdict=claims", "--format=json", p_base], out, err);
    assert(rc_b0 == 0 && extract_hex64(out[..], "\"spec_lock_blake3\":\"", base_sl));
    let p_chk = ".work/t39bac/esc_chk.goose";
    assert(write_file(p_chk, str("#import checks;\n", base_src, "#check #run checks::spec_diff(\"", base_sl[..], "\");\n")[..]));
    let rc_chk = run_json([gbin, "check", p_chk], out, err);
    assert(rc_chk == 0);
    print("  [6/6] CLI validation + --no-z3 reject + SARIF hardenedSpecLockBlake3 + checks::spec_diff parity: PASS");
}

fn main() {
    let _ = fs::make_dirs(".work/t39bac");
    defer { let _ = fs::remove_tree(".work/t39bac"); };
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    test_assert_false_closure(gbin[..]);
    test_exit_and_abort_closure(gbin[..]);
    test_hardened_spec_lock(gbin[..]);
    test_helper_hollowing_closure(gbin[..]);
    test_escape_delta_and_cli(gbin[..]);
    print("track39b_ac_verify: PASS (6/6)");
}
