// Stage 38A Wave 1 Verification Suite:
// 1. Euclidean signed `%` in EvaluateComptimeNotes (`-7 % 4 == 1`, `INT64_MIN % -1 == 0`)
// 2. GPU `VerifyGpuAbortFree` signed `INT_MIN / -1` guard & GLSL `_gs_emod` single-eval helper
// 3. `DylibValueOk` fail-closed on packed by-value structs with aligned fields / `#align(N)`
// 4. `G0006` classification for linear unconsumed `"is still held at"`
// 5. `DT_CLAUSE` emitting `SStruct::invariants` (`CLAUSE_INVARIANT == 2`) + `checks::spec_lock_digest` == `VerdictManifest.spec_lock_blake3` + `checks::spec_diff`
// 6. `--verdict[=audit|claims|full]`, `--spec-audit`, `--audit --verdict --format=json` (no crash), `F5` folded-false, `unbroken` tautology, Z3 unsat-core `core` & `unused_assumptions`

import std, os, fs, proc;

fn run_goose(goose_exe: const u8[:], args: (const u8[:])[:], out: u8[>..]&) -> i64 {
    var argv: (const u8[:])[>..] = [];
    argv.push(goose_exe);
    for a in args { argv.push(a); }
    out.clear();
    let res = proc::run(argv[..]);
    out.append(res.out[..]);
    out.append(res.err[..]);
    return res.code;
}

fn find_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" { out.append("build_win/goose.exe"); } else { out.append("build/goose"); }
}

fn write_tmp(path: const u8[:], content: const u8[:]) {
    let ok = write_file(path, content);
    assert(ok);
}

fn main() {
    var goose: u8[>..] = [];
    find_goose_exe(goose);
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wd_buf: u8[>..] = [];
    fs::join(wd_buf, td, str("goose_p38a_w1_", pid()));
    let _ = fs::remove_tree(wd_buf);
    assert(fs::make_dirs(wd_buf));
    defer { let _ = fs::remove_tree(wd_buf); }
    let workdir: const u8[:] = wd_buf[..];
    var out: u8[>..] = [];

    // 1. Euclidean signed `%` in EvaluateComptimeNotes (`-7 % 4 == 1`, `-7 % -4 == 1`, `INT64_MIN % -1 == 0`)
    {
        let p = str(workdir, "/t1_emod.goose");
        write_tmp(p[..], """
import std;
#import comptime;
struct Pair { a: i64, b: i64, c: i64 }
@Pair { a: -7 % 4, b: -7 % -4, c: (-9223372036854775807 - 1) % -1 }
fn dummy() -> i64 { return 0; }
#check #run {
    let pool = decl_pool();
    let vals = decl_note_vals();
    let flds = decl_note_fields();
    var found = false;
    for nv in vals {
        if decl_str(pool, nv.type_name) == "Pair" {
            found = true;
            assert(note_field_i64(pool, flds, nv, "a", -999) == 1);
            assert(note_field_i64(pool, flds, nv, "b", -999) == 1);
            assert(note_field_i64(pool, flds, nv, "c", -999) == 0);
        }
    }
    assert(found);
};
fn main() { print(dummy()); }
""");
        let rc = run_goose(goose[..], ["--check", p[..]], out);
        if rc != 0 { print("T1 FAIL:\n", out[..]); assert(false); }
        print("[PASS] 1. EvaluateComptimeNotes Euclidean signed % (-7%4==1, -7%-4==1, INT64_MIN%-1==0)");
    }

    // 2. GPU VerifyGpuAbortFree signed INT_MIN/-1 guard + GLSL _gs_emod
    {
        let p_bad = str(workdir, "/t2_gpu_bad.goose");
        write_tmp(p_bad[..], """
import std;
import gpu;
#gpu::kernel(256)
fn k_bad(a: const i32[:], b: const i32[:], dst: i32[:]) {
    let i = gpu::gid_x();
    if i < a.len && i < b.len && i < dst.len {
        let d = b[i];
        if d != 0 {
            dst[i] = a[i] / d;
        }
    }
}
fn main() { let _ = gpu_glsl(k_bad); }
""");
        let rc_bad = run_goose(goose[..], ["--verdict", "--format=json", p_bad[..]], out);
        if rc_bad == 0 || find(out[..], "!= -1") < 0 {
            print("T2a FAIL (rc=", rc_bad, "):\n", out[..]);
            assert(false);
        }

        let p_ok = str(workdir, "/t2_gpu_ok.goose");
        write_tmp(p_ok[..], """
import std;
import gpu;
#gpu::kernel(256)
fn k_ok(a: const i32[:], b: const i32[:], dst: i32[:]) {
    let i = gpu::gid_x();
    if i < a.len && i < b.len && i < dst.len {
        let d = b[i];
        if d > 0 {
            dst[i] = a[i] % d;
        }
    }
}
fn main() { print(gpu_glsl(k_ok)); }
""");
        let rc_ok = run_goose(goose[..], ["--verdict", "--format=json", p_ok[..]], out);
        if rc_ok != 0 || find(out[..], "\"verdict\":\"PASS\"") < 0 {
            print("T2b FAIL (rc=", rc_ok, "):\n", out[..]);
            assert(false);
        }
        let rc_glsl = run_goose(goose[..], ["run", p_ok[..]], out);
        if rc_glsl != 0 || find(out[..], "int _gs_emod(int a, int b)") < 0 || find(out[..], "_gs_emod(") < 0 {
            print("T2c FAIL (rc=", rc_glsl, "):\n", out[..]);
            assert(false);
        }
        print("[PASS] 2. GPU VerifyGpuAbortFree signed INT_MIN/-1 guard & GLSL _gs_emod");
    }

    // 3. DylibValueOk fail-closed on packed structs with aligned fields / #align(N)
    {
        let p_bad1 = str(workdir, "/t3_ffi_bad1.goose");
        write_tmp(p_bad1[..], """
import std;
struct Big { x: i64, y: u8 }
extern "libfoo" { fn take_big(v: Big) -> i32; }
fn main() { if false { let _ = take_big(Big { x: 1, y: 2 }); } }
""");
        let rc1 = run_goose(goose[..], ["--check", p_bad1[..]], out);
        if rc1 == 0 || find(out[..], "#pragma pack(1)") < 0 {
            print("T3a FAIL (rc=", rc1, "):\n", out[..]);
            assert(false);
        }

        let p_bad2 = str(workdir, "/t3_ffi_bad2.goose");
        write_tmp(p_bad2[..], """
import std;
#align(16) struct AlignedBytes { a: u8, b: u8 }
extern "libfoo" { fn take_ab(v: AlignedBytes) -> i32; }
fn main() { if false { let _ = take_ab(AlignedBytes { a: 1, b: 2 }); } }
""");
        let rc2 = run_goose(goose[..], ["--check", p_bad2[..]], out);
        if rc2 == 0 || find(out[..], "#pragma pack(1)") < 0 {
            print("T3b FAIL (rc=", rc2, "):\n", out[..]);
            assert(false);
        }

        let p_ok = str(workdir, "/t3_ffi_ok.goose");
        write_tmp(p_ok[..], """
import std;
struct BytePair { a: u8, b: u8 }
extern "libfoo" { fn take_bp(v: BytePair) -> i32; }
fn main() { if false { let _ = take_bp(BytePair { a: 1, b: 2 }); } }
""");
        let rc3 = run_goose(goose[..], ["--check", p_ok[..]], out);
        if rc3 != 0 {
            print("T3c FAIL (rc=", rc3, "):\n", out[..]);
            assert(false);
        }
        print("[PASS] 3. DylibValueOk rejects packed aligned-field & #align(N) by-value FFI structs");
    }

    // 4. G0006 diagnostic code on linear unconsumed "is still held at"
    {
        let p_lin = str(workdir, "/t4_linear.goose");
        write_tmp(p_lin[..], """
import std;
struct Tok { v: i64 }
trusted fn make_tok() -> linear Tok { return Tok { v: 1 }; }
fn main() { let t = make_tok(); }
""");
        let rc = run_goose(goose[..], ["--check", "--diagnostics", "json", p_lin[..]], out);
        if rc == 0 || find(out[..], "G0006") < 0 || find(out[..], "is still held at") < 0 {
            print("T4 FAIL (rc=", rc, "):\n", out[..]);
            assert(false);
        }
        print("[PASS] 4. G0006 diagnostic classification on linear unconsumed error");
    }

    // 5. DT_CLAUSE struct invariants (ensures==2) + checks::spec_lock_digest == VerdictManifest.spec_lock_blake3 + checks::spec_diff
    {
        let p_spec = str(workdir, "/t5_spec.goose");
        let body_spec = """
import std;
#import comptime;
#import checks;
sealed struct Pos
    invariant self.x > 0 && self.x < 100
{
    x: i64,
}
fn mk_pos(v: i64) -> Pos requires v > 0 && v < 100 {
    return Pos { x: v };
}
fn add1(p: Pos) -> i64 ensures result > p.x {
    return p.x + 1;
}
#check #run {
    let cls = decl_clauses();
    var invs: i64 = 0;
    for c in cls { if c.ensures == CLAUSE_INVARIANT { invs += 1; } }
    assert(invs >= 1);
};
fn main() { let p = mk_pos(5); print(add1(p)); }
""";
        write_tmp(p_spec[..], body_spec);
        let rc = run_goose(goose[..], ["--verdict=full", "--format=json", p_spec[..]], out);
        if rc != 0 {
            print("T5a FAIL (rc=", rc, "):\n", out[..]);
            assert(false);
        }
        let js_pos = find(out[..], "\"spec_lock_blake3\":\"");
        if js_pos < 0 || js_pos + 84 > out.len {
            print("T5a missing spec_lock_blake3:\n", out[..]);
            assert(false);
        }
        var js_hex: u8[>..] = [];
        js_hex.append(out[js_pos + 20..js_pos + 84]);
        if find(out[..], "\"mode\":\"full\"") < 0 || find(out[..], "\"audit\":{") < 0 ||
           find(out[..], "\"claims\":{\"z3\":[") < 0 || find(out[..], "\"spec_audit\":{") < 0 {
            print("T5a missing full VerdictManifest sections:\n", out[..]);
            assert(false);
        }
        // Verify checks::spec_diff(js_hex) PASSES with exact digest from VerdictManifest!
        let p_diff_ok = str(workdir, "/t5_diff_ok.goose");
        write_tmp(p_diff_ok[..], str(body_spec, "\n#check #run checks::spec_diff(\"", js_hex[..], "\");\n")[..]);
        let rc_do = run_goose(goose[..], ["--check", p_diff_ok[..]], out);
        if rc_do != 0 {
            print("T5b-ok FAIL (rc=", rc_do, ", expected=", js_hex[..], "):\n", out[..]);
            assert(false);
        }
        // Verify checks::spec_diff FAILS with wrong digest!
        let p_diff_bad = str(workdir, "/t5_diff_bad.goose");
        write_tmp(p_diff_bad[..], """
import std;
#import checks;
fn f(x: i64) -> i64 requires x > 0 ensures result > 0 { return x; }
#check #run checks::spec_diff("0000000000000000000000000000000000000000000000000000000000000000");
fn main() { print(f(1)); }
""");
        let rc_db = run_goose(goose[..], ["--check", p_diff_bad[..]], out);
        if rc_db == 0 || find(out[..], "spec-lock drift") < 0 {
            print("T5b-bad FAIL (rc=", rc_db, "):\n", out[..]);
            assert(false);
        }
        print("[PASS] 5. DT_CLAUSE struct invariants + spec_lock_digest == VerdictManifest.spec_lock_blake3 + spec_diff");
    }

    // 6. --audit --verdict --format=json (no crash), --verdict=audit unbroken tautology, F5 folded-false, Z3 unsat-core + unused_assumptions
    {
        let p_ok = str(workdir, "/t6_ok.goose");
        write_tmp(p_ok[..], """
import std;
import os;
fn inc(x: i64, unused_y: i64) -> i64 requires x > 0 && x < 100 && unused_y > 5 ensures result > x {
    return x + 1;
}
fn main() {
    let n = args().len;
    if n > 0 && n < 100 { print(inc(n, n + 10)); }
}
""");
        let rc_av = run_goose(goose[..], ["--audit", "--verdict", "--format=json", p_ok[..]], out);
        if rc_av != 0 || find(out[..], "\"verdict\":\"PASS\"") < 0 || find(out[..], "\"audit\":{") < 0 {
            print("T6a FAIL (rc=", rc_av, "):\n", out[..]);
            assert(false);
        }

        let rc_cl = run_goose(goose[..], ["--verdict=claims", "--format=json", p_ok[..]], out);
        if rc_cl != 0 || find(out[..], "\"mode\":\"claims\"") < 0 ||
           find(out[..], "\"smt_hash\":\"") < 0 || find(out[..], "\"core\":[") < 0 {
            print("T6b FAIL (rc=", rc_cl, "):\n", out[..]);
            assert(false);
        }

        let p_ua = str(workdir, "/t6_unused.goose");
        write_tmp(p_ua[..], """
import std;
import os;
fn inc2(x: i64, y: i64) -> i64 requires x > 0 requires x < 100 requires y > 42 ensures result > x {
    return x + 1;
}
fn main() {
    let n = args().len;
    if n > 0 && n < 100 { print(inc2(n, n + 50)); }
}
""");
        let rc_ua = run_goose(goose[..], ["--spec-audit", "--format=json", p_ua[..]], out);
        if rc_ua != 0 || find(out[..], "\"mode\":\"audit\"") < 0 ||
           find(out[..], "\"unused_assumptions\":") < 0 || find(out[..], "\"unused_assumptions\":0") >= 0 {
            print("T6c FAIL (rc=", rc_ua, "):\n", out[..]);
            assert(false);
        }

        let p_taut = str(workdir, "/t6_taut.goose");
        write_tmp(p_taut[..], """
import std;
import os;
fn weak(x: i64) -> i64 requires x > 10 && x < 100 ensures result >= 0 {
    return x + 1;
}
fn main() {
    let n = args().len;
    if n > 10 && n < 100 { print(weak(n)); }
}
""");
        let rc_taut = run_goose(goose[..], ["--verdict=audit", "-O0", "--format=json", p_taut[..]], out);
        if rc_taut == 0 || find(out[..], "\"verdict\":\"FAIL\"") < 0 || find(out[..], "\"unbroken\":0") >= 0 ||
           find(out[..], "goose/mutant/unbroken") < 0 {
            print("T6d FAIL (rc=", rc_taut, "):\n", out[..]);
            assert(false);
        }

        let p_f5 = str(workdir, "/t6_f5.goose");
        write_tmp(p_f5[..], """
import std;
fn impossible(x: i64) -> i64 requires false {
    return x;
}
fn main() { print(impossible(1)); }
""");
        let rc_f5 = run_goose(goose[..], ["--verdict", "--format=json", p_f5[..]], out);
        if rc_f5 == 0 || find(out[..], "\"verdict\":\"FAIL\"") < 0 ||
           find(out[..], "\"folded_false\":0") >= 0 || find(out[..], "goose/contract/folded-false") < 0 {
            print("T6e FAIL (rc=", rc_f5, "):\n", out[..]);
            assert(false);
        }
        print("[PASS] 6. --verdict[=audit|claims|full], --audit --verdict, F5 folded-false, unbroken tautology & Z3 unsat-core");
    }

    print("ALL STAGE 38A WAVE 1 VERIFICATION TESTS PASSED (6/6)!");
}
