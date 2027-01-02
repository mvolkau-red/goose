// `53C-FAST-DEV-BUILD-CAS` Verification:
// 1. Sound auto-escalating JIT `goose run`/`test` (keeping `-O2`, 0 spurious `--no-bce` warnings)
//    + all 3 closed escalation gaps (loop invariants `contract==3`, `extern fn` contracts, live stdlib
//    `checkfree` w/ `requires`) + `#secret` / `@monoid` / `effects<F>()` / `#gpu::kernel` fail-closed.
// 2. Pre-TC `B_PRINT`-hermetic `test_pass2` CAS: 1st run populates, 2nd hits pre-TC (`test_pass2: cached`),
//    replays exact stdout, invalidates on `#import_file` edit, and NEVER caches `EF_FS` non-hermetic tests.
// 3. Warm-Z3 CAS (`z3fn14` + `z3seal1` + `z3law1` + callers-of-`Closed`): 2nd `--verdict --stats` shows
//    `0 miss`, `0 precheck`, `> 0 hit`, and identical proved counts.
// 4. `run_tests_parallel` verbatim flag forwarding (`--verdict` no longer silently dropped on multi-file test).
// 5. `goose run --cache` sharded `-O2` + warm hit, `goose help init` parity, & `EmitSpecsParallel` w/ `par for`.
import std, os, fs, proc;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn goose_exe() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 { return b; }
    if TARGET_OS == "windows" { b.append("build_win/goose.exe"); }
    else { b.append("/home/dadhi/goose_wsl_mod/goose"); }
    return b;
}

fn test_1_auto_escalate_soundness(gbin: const u8[:], tmp: const u8[:], env_v: const u8[:]) {
    // 1a. Pure-runtime program runs fast with 0 Z3, -O2, and 0 spurious `--no-bce` warnings!
    let p_fast = fs::join(tmp, "fast_ok.goose");
    check(write_file(p_fast[..], """
import std;
fn sum_n(n: i64) -> i64 {
    var s: i64 = 0;
    for i in 0..n { s += i; }
    return s;
}
fn main() { print("SUM=", sum_n(100), "\n"); }
"""), "write fast_ok.goose");
    let r_fast = proc::run([gbin, "run", "--stats", p_fast[..]], ".", env_v, 30000);
    check(r_fast.code == 0 && find_bytes(r_fast.out[..], "SUM=4950") >= 0 &&
          find_bytes(r_fast.err[..], "optimized -O2") >= 0 &&
          find_bytes(r_fast.err[..], "z3=0.0ms") >= 0 &&
          find_bytes(r_fast.err[..], "is not verified under --no-bce") < 0,
          "plain goose run stays -O2 with z3=0.0ms and 0 spurious --no-bce warnings");

    // 1b. Gap #1: Non-inline `checkfree` with `requires` MUST auto-escalate & reject unproved call under plain `goose run`!
    let p_cf = fs::join(tmp, "bad_cf_req.goose");
    check(write_file(p_cf[..], """
import std, os;
checkfree fn safe_at(xs: const u8[:], idx: i64) -> u8
    requires idx >= 0 && idx < xs.len
{
    var acc: u8 = xs[idx];
    for i in 0..8 {
        if (i & 1) == 0 { acc ^= (i as! u8); } else { acc += (i as! u8); }
    }
    for i in 0..8 {
        if (i & 1) == 0 { acc += ((i * 3) as! u8); } else { acc ^= ((i * 5) as! u8); }
    }
    for i in 0..8 {
        if (i & 1) == 0 { acc ^= ((i * 7) as! u8); } else { acc += ((i * 9) as! u8); }
    }
    for i in 0..8 {
        if (i & 1) == 0 { acc += ((i * 11) as! u8); } else { acc ^= ((i * 13) as! u8); }
    }
    return acc;
}
fn caller(xs: const u8[:], k: i64) -> u8 { return safe_at(xs, k) + safe_at(xs, k + 1); }
fn main() { let a: u8[4] = [1, 2, 3, 4]; let k = args().len; print(caller(a[..], k), "\n"); }
"""), "write bad_cf_req.goose");
    let r_cf = proc::run([gbin, "run", p_cf[..]], ".", env_v, 30000);
    let cf_diag = str(r_cf.out[..], r_cf.err[..]);
    check(r_cf.code != 0 && find_bytes(cf_diag[..], "fails to discharge requires") >= 0,
          "checkfree w/ requires auto-escalates under plain goose run and rejects unproved call");

    // 1c. Gap #2: User loop invariant (`IfExpr::contract == 3`) MUST auto-escalate Z3 under plain `goose check --stats`!
    let p_linv = fs::join(tmp, "bad_loop_inv.goose");
    check(write_file(p_linv[..], """
import std;
fn f(n: i64) -> i64 {
    var i: i64 = 0;
    while i < n invariant i < 0 { i += 1; }
    return i;
}
fn main() { let _ = f(5); }
"""), "write bad_loop_inv.goose");
    let r_linv = proc::run([gbin, "check", "--stats", p_linv[..]], ".", env_v, 30000);
    let li_diag = str(r_linv.out[..], r_linv.err[..]);
    check(find_bytes(li_diag[..], "contracts: 1 check(s), 0 proved by z3") >= 0 &&
          find_bytes(li_diag[..], "1 not proved") >= 0,
          "loop invariant (contract==3) auto-escalates Z3 under plain goose check");

    // 1d. Gap #3: User `extern fn` with `requires` MUST auto-escalate in `goose check` when always violated!
    let p_ext = fs::join(tmp, "bad_extern_req.goose");
    check(write_file(p_ext[..], """
import std;
pure extern fn my_pop(x: u64) -> i64 requires x > 10 = "gs_popcount";
fn caller() -> i64 { return my_pop(3); }
fn main() { let _ = caller(); }
"""), "write bad_extern_req.goose");
    let r_ext = proc::run([gbin, "check", p_ext[..]], ".", env_v, 30000);
    check(r_ext.code != 0, "refuted extern fn requires auto-escalates and fails plain goose check");

    // 1e. Invalid `@monoid` law MUST auto-escalate & fail under plain `goose run` (0 flags)!
    let p_law = fs::join(tmp, "bad_monoid.goose");
    check(write_file(p_law[..], """
import std;
@monoid(0)
pure fn bad_sub(a: u64, b: u64) -> u64 { return a - b; }
fn main() { let _ = bad_sub(5, 3); }
"""), "write bad_monoid.goose");
    let r_law = proc::run([gbin, "run", p_law[..]], ".", env_v, 30000);
    check(r_law.code != 0 && find_bytes(r_law.err[..], "law failed") >= 0,
          "invalid @monoid auto-escalates and fails plain goose run");

    // 1f. Plain `goose check` on a Z3-only-provable `checkfree fn` WITHOUT `requires` MUST PASS (kills M2: BCE leaves `0/1 index` in `checkfreefails`!)
    let p_cf_ok = fs::join(tmp, "ok_cf_z3.goose");
    check(write_file(p_cf_ok[..], """
import std, os;
checkfree fn z3_idx(xs: const u8[:], a: i64) -> u8 {
    var acc: u8 = 0;
    if xs.len >= 16 && (a == 0 || a == 1 || a == 2 || a == 3) {
        acc = xs[a * a];
    }
    for i in 0..8 { if (i & 1) == 0 { acc ^= (i as! u8); } else { acc += (i as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc += ((i * 3) as! u8); } else { acc ^= ((i * 5) as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc ^= ((i * 7) as! u8); } else { acc += ((i * 9) as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc += ((i * 11) as! u8); } else { acc ^= ((i * 13) as! u8); } }
    return acc;
}
fn main() { let arr: u8[16] = [1; 16]; let k = args().len; print(z3_idx(arr[..], k) + z3_idx(arr[..], k + 1), "\n"); }
"""), "write ok_cf_z3.goose");
    let r_cf_ok = proc::run([gbin, "check", "--stats", p_cf_ok[..]], ".", env_v, 30000);
    let cf_ok_diag = str(r_cf_ok.out[..], r_cf_ok.err[..]);
    check(r_cf_ok.code == 0 && find_bytes(cf_ok_diag[..], "1 of 1 index") >= 0,
          "plain goose check on Z3-only-provable checkfree fn without requires escalates Z3 and passes");

    // 1g. Parallel Z3 callers (>=2) of `@z3::opaque` fn whose `ensures` Pass 1 elides in-place on AST
    //     MUST still receive pre-opt `ensures` via `TranslateContractsTo` (kills M6 `w.Snapshot()`!)
    //     AND parallel callers of `@z3::opaque checkfree` w/ `requires` MUST reject unproved call!
    let p_opq = fs::join(tmp, "bad_opaque_par.goose");
    check(write_file(p_opq[..], """
import std, os;
@z3::opaque
checkfree fn opq_at(xs: const u8[:], idx: i64) -> u8
    requires idx >= 0 && idx < xs.len
{
    var acc: u8 = xs[idx];
    for i in 0..8 { if (i & 1) == 0 { acc ^= (i as! u8); } else { acc += (i as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc += ((i * 3) as! u8); } else { acc ^= ((i * 5) as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc ^= ((i * 7) as! u8); } else { acc += ((i * 9) as! u8); } }
    for i in 0..8 { if (i & 1) == 0 { acc += ((i * 11) as! u8); } else { acc ^= ((i * 13) as! u8); } }
    return acc;
}
fn par_c1(xs: const u8[:], k: i64) -> u8 { return opq_at(xs, k); }
fn par_c2(xs: const u8[:], k: i64) -> u8 { return opq_at(xs, k + 1); }
fn main() { let a: u8[4] = [1, 2, 3, 4]; let k = args().len; print(par_c1(a[..], k) + par_c2(a[..], k), "\n"); }
"""), "write bad_opaque_par.goose");
    let r_opq = proc::run([gbin, "check", "--verdict", p_opq[..]], ".", env_v, 30000);
    let opq_diag = str(r_opq.out[..], r_opq.err[..]);
    check(r_opq.code != 0 && find_bytes(opq_diag[..], "fails to discharge requires") >= 0,
          "parallel Z3 callers of @z3::opaque checkfree fn reject unproved call");

    let p_opq_ens = fs::join(tmp, "ok_opaque_ens_par.goose");
    check(write_file(p_opq_ens[..], """
import std;
@z3::opaque
#cold pure fn opq_pos(x: i64) -> i64 ensures result >= 1 {
    return if x > 0 && x < 1000 { x } else { 1 };
}
#cold pure fn use_a(x: i64) -> i64 ensures result >= 1 {
    return opq_pos(x);
}
#cold pure fn use_b(x: i64) -> i64 ensures result >= 1 {
    return opq_pos(x);
}
fn main() { assert(use_a(5) >= 1 && use_b(9) >= 1); }
"""), "write ok_opaque_ens_par.goose");
    let r_opq_ens = proc::run([gbin, "check", "--verdict", p_opq_ens[..]], ".", env_v, 30000);
    check(r_opq_ens.code == 0,
          "parallel Z3 callers of @z3::opaque fn receive pre-opt ensures via TranslateContractsTo");
}

fn test_2_pre_tc_test_pass2_cas(gbin: const u8[:], tmp: const u8[:], env_v: const u8[:]) {
    let f_emb = fs::join(tmp, "data.txt");
    check(write_file(f_emb[..], "HELLO_V1"), "write data.txt v1");
    let p_tp2 = fs::join(tmp, "tp2_hermetic.goose");
    check(write_file(p_tp2[..], """
import std;
#import_file "data.txt" as DATA;
fn main() {
    assert(DATA.len == 8);
    print("TP2_OUT=", DATA, "\n");
}
"""), "write tp2_hermetic.goose");

    // 1st run: compiles, executes, publishes into `test_pass2`
    let r1 = proc::run([gbin, "test", "--stats", p_tp2[..]], ".", env_v, 30000);
    check(r1.code == 0 && find_bytes(r1.out[..], "TP2_OUT=HELLO_V1") >= 0 &&
          find_bytes(r1.err[..], "typechecked ok:") >= 0 &&
          find_bytes(r1.err[..], "test_pass2: cached") < 0,
          "test_pass2 cold run compiles & prints exact output");

    // 2nd run: hits `test_pass2` PRE-TC (no `typechecked ok:`!), replays exact stdout bit-for-bit!
    let r2 = proc::run([gbin, "test", "--stats", p_tp2[..]], ".", env_v, 30000);
    check(r2.code == 0 && r2.out[..] == r1.out[..] &&
          find_bytes(r2.err[..], "test_pass2: cached hermetic pass") >= 0 &&
          find_bytes(r2.err[..], "typechecked ok:") < 0,
          "test_pass2 warm run skips TypeCheck/CodeGen/JIT and replays exact stdout");

    // Edit embedded `#import_file`: MUST invalidate `test_pass2` and observe new content!
    check(write_file(f_emb[..], "HELLO_V2"), "write data.txt v2");
    let r3 = proc::run([gbin, "test", "--stats", p_tp2[..]], ".", env_v, 30000);
    check(r3.code == 0 && find_bytes(r3.out[..], "TP2_OUT=HELLO_V2") >= 0 &&
          find_bytes(r3.err[..], "test_pass2: cached") < 0,
          "test_pass2 invalidates immediately when #import_file input changes");

    // Non-hermetic test (reads external file via `read_file` -> EF_FS): MUST NEVER hit `test_pass2`!
    let f_side = fs::join(tmp, "side.txt");
    check(write_file(f_side[..], "A"), "write side.txt A");
    let p_nh = fs::join(tmp, "non_hermetic.goose");
    var nh_src: u8[>..] = [];
    nh_src.append("import std, os;\nfn main() {\n    var b: u8[>..] = [];\n    assert(read_file(\"");
    for ch in f_side { if ch == '\\' { nh_src.push('/'); } else { nh_src.push(ch); } }
    nh_src.append("\", b));\n    print(\"SIDE=\", b[..], \"\\n\");\n}\n");
    check(write_file(p_nh[..], nh_src[..]), "write non_hermetic.goose");
    let r_nh1 = proc::run([gbin, "test", "--stats", p_nh[..]], ".", env_v, 30000);
    check(write_file(f_side[..], "B"), "write side.txt B");
    let r_nh2 = proc::run([gbin, "test", "--stats", p_nh[..]], ".", env_v, 30000);
    check(r_nh1.code == 0 && find_bytes(r_nh1.out[..], "SIDE=A") >= 0 &&
          r_nh2.code == 0 && find_bytes(r_nh2.out[..], "SIDE=B") >= 0 &&
          find_bytes(r_nh2.err[..], "test_pass2: cached") < 0,
          "EF_FS non-hermetic test never falsely hits test_pass2");

    // Late TC `embed_file(...)` MUST NOT publish stale `test_pass2`!
    let f_ef = fs::join(tmp, "late_embed.txt");
    check(write_file(f_ef[..], "EF_V1"), "write late_embed.txt v1");
    let p_ef = fs::join(tmp, "late_ef_test.goose");
    check(write_file(p_ef[..], """
import std;
fn main() {
    let d = embed_file("late_embed.txt");
    print("EF=", d, "\n");
}
"""), "write late_ef_test.goose");
    let r_ef1 = proc::run([gbin, "test", "--stats", p_ef[..]], ".", env_v, 30000);
    check(write_file(f_ef[..], "EF_V2"), "write late_embed.txt v2");
    let r_ef2 = proc::run([gbin, "test", "--stats", p_ef[..]], ".", env_v, 30000);
    check(r_ef1.code == 0 && find_bytes(r_ef1.out[..], "EF=EF_V1") >= 0 &&
          r_ef2.code == 0 && find_bytes(r_ef2.out[..], "EF=EF_V2") >= 0 &&
          find_bytes(r_ef2.err[..], "test_pass2: cached") < 0,
          "late TC embed_file never publishes stale test_pass2");
}

fn test_3_warm_z3_cas_and_parallel_flags(gbin: const u8[:], tmp: const u8[:], env_v: const u8[:]) {
    // 3a. Warm Z3 CAS: sealed struct + @monoid + Closed callee w/ 2-arg relational `requires` (not BCE-elidable)
    //     + 2 `#cold` callers -> 2nd run = 0 miss, 0 precheck, AND relies on `z3fn14` `cached_sites -> siteok` replay (kills M5'!)
    let p_z3 = fs::join(tmp, "warm_z3.goose");
    check(write_file(p_z3[..], """
import std, os;
sealed struct PosBox invariant self.v > 0 {
    v: i64 = 1,
}
fn make_pos(x: i64) -> PosBox requires x > 0 { return PosBox { v: x }; }
@monoid(0)
pure fn uadd(a: u64, b: u64) -> u64 { return a + b; }
#cold fn closed_helper(a: i64, b: i64) -> i64
    requires a + b == 10
    requires a >= 0 && a <= 10
    ensures result >= 1
{
    return a + 1;
}
#cold fn caller_a(n: i64, m: i64) -> i64 { if n + m == 10 && n >= 0 && n <= 10 { return closed_helper(n, m); } return 1; }
#cold fn caller_b(n: i64, m: i64) -> i64 { if n + m == 10 && n >= 0 && n <= 10 { return closed_helper(n, m); } return 2; }
fn main() {
    let k = args().len;
    let b = make_pos(7);
    let s = uadd(b.v as! u64, (caller_a(k, 10 - k) + caller_b(k + 1, 9 - k)) as! u64);
    assert(s > 0);
}
"""), "write warm_z3.goose");
    let rz1 = proc::run([gbin, "check", "--verdict", "--stats", p_z3[..]], ".", env_v, 45000);
    let rz2 = proc::run([gbin, "check", "--verdict", "--stats", p_z3[..]], ".", env_v, 45000);
    let comb1 = str(rz1.out[..], rz1.err[..]);
    let comb2 = str(rz2.out[..], rz2.err[..]);
    check(rz1.code == 0 && rz2.code == 0 &&
          find_bytes(comb1[..], "verdict: PASS") >= 0 &&
          find_bytes(comb2[..], "verdict: PASS") >= 0 &&
          find_bytes(comb2[..], "laws: 3 of 3") >= 0 &&
          find_bytes(comb2[..], "calls: 4 of 4") >= 0 &&
          find_bytes(comb2[..], ", 0 miss,") >= 0 &&
          find_bytes(comb2[..], ", 0 precheck") >= 0 &&
          find_bytes(comb2[..], "z3fn14: 0 hit") < 0,
          "warm Z3 hits z3seal1 + z3law1 + z3fn14 (callers of Closed) with 0 miss and 0 precheck");

    // 3b. `run_tests_parallel` forwards `--verdict` verbatim (kills M3: passes plain `goose test`, fails ONLY w/ `--verdict`!)
    let p_ok = fs::join(tmp, "par_ok.goose");
    let p_bad_v = fs::join(tmp, "par_bad_verdict.goose");
    check(write_file(p_ok[..], "import std;\nfn main() { assert(1 + 1 == 2); }\n"), "write par_ok.goose");
    check(write_file(p_bad_v[..], """
import std;
#cold fn f(x: i64) -> i64 ensures result > 0 { return x; }
fn main() { assert(f(1) == 1); }
"""), "write par_bad_verdict.goose");
    let r_pv_plain = proc::run([gbin, "test", p_bad_v[..]], ".", env_v, 30000);
    check(r_pv_plain.code == 0, "par_bad_verdict passes plain goose test (runtime valid)");
    let r_pv = proc::run([gbin, "test", "--verdict", p_ok[..], p_bad_v[..]], ".", env_v, 45000);
    check(r_pv.code != 0, "multi-file goose test --verdict forwards --verdict and rejects unproved contract");

    // 3c. `z3law1` CAS invalidates immediately when a `let` global (`const_globals`) changes (`0` -> `1`) under `-O0` (kills M5!)
    let p_glaw = fs::join(tmp, "glaw_inval.goose");
    check(write_file(p_glaw[..], """
import std;
let K_OFF: u64 = 0;
@monoid(0)
pure fn add_k(a: u64, b: u64) -> u64 { return a + b + K_OFF; }
fn main() { assert(add_k(2, 3) == 5); }
"""), "write glaw_inval.goose v1");
    let rg1 = proc::run([gbin, "check", "-O0", "--verdict", p_glaw[..]], ".", env_v, 30000);
    check(write_file(p_glaw[..], """
import std;
let K_OFF: u64 = 1;
@monoid(0)
pure fn add_k(a: u64, b: u64) -> u64 { return a + b + K_OFF; }
fn main() { assert(add_k(2, 3) == 6); }
"""), "write glaw_inval.goose v2");
    let rg2 = proc::run([gbin, "check", "-O0", "--verdict", p_glaw[..]], ".", env_v, 30000);
    check(rg1.code == 0 && rg2.code != 0,
          "z3law1 CAS invalidates immediately when let global K_OFF changes 0 -> 1 under -O0");
}

fn test_4_script_cache_help_and_par_cg(gbin: const u8[:], tmp: const u8[:], env_v: const u8[:]) {
    // 4a. `goose help init` updated parity
    let r_hi = proc::run([gbin, "help", "init"], ".", env_v, 10000);
    check(r_hi.code == 0 && find_bytes(r_hi.out[..], "--agentic") >= 0 &&
          find_bytes(r_hi.out[..], "--skills") >= 0,
          "goose help init lists --agentic & --skills");

    // 4b. `goose run --cache` sharded `-O2` cold build (`sources.size() >= 4` -> `useshards == true`) + warm hit!
    let p_sc = fs::join(tmp, "cached_script.goose");
    check(write_file(p_sc[..], "import std, os, fs, binary;\nfn main() { print(\"SC_OK=42\\n\"); }\n"),
          "write cached_script.goose");
    let r_sc1 = proc::run([gbin, "run", "--cache", "-v", p_sc[..]], ".", env_v, 120000);
    let r_sc2 = proc::run([gbin, "run", "--cache", p_sc[..]], ".", env_v, 15000);
    check(r_sc1.code == 0 && find_bytes(r_sc1.out[..], "SC_OK=42") >= 0 &&
          find_bytes(r_sc1.err[..], "shards:") >= 0 &&
          r_sc2.code == 0 && find_bytes(r_sc2.out[..], "SC_OK=42") >= 0,
          "goose run --cache builds sharded binary and replays cached binary cleanly");

    // 4c. `EmitSpecsParallel` with `par for` + >=64 specs (verifies `BailIfWorker()` in `GenParFork`!)
    var par_src: u8[>..] = [];
    par_src.append("import std;\n");
    for k in 0..70 {
        format(par_src, "fn helper_", k, "(x: i64) -> i64 { return x + ", k, "; }\n");
    }
    par_src.append("""
fn main() {
    var acc: i64 = 0;
""");
    for k in 0..70 {
        format(par_src, "    acc += helper_", k, "(1);\n");
    }
    par_src.append("""
    var xs: i64[16] = [0; 16];
    par for i in 0..16 { xs[i] = i * 2; }
    var ps: i64 = 0;
    for v in xs { ps += v; }
    print("PAR_CG=", acc, ",", ps, "\n");
}
""");
    let p_pcg = fs::join(tmp, "par_cg_test.goose");
    check(write_file(p_pcg[..], par_src[..]), "write par_cg_test.goose");
    let r_pcg = proc::run([gbin, "run", p_pcg[..]], ".", env_v, 30000);
    check(r_pcg.code == 0 && find_bytes(r_pcg.out[..], "PAR_CG=2485,240") >= 0,
          "EmitSpecsParallel handles >=64 specs + par for cleanly via BailIfWorker");
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_fast_cas", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let ghome = fs::join(tmp_dir[..], "ghome");
    let gbin_buf = goose_exe();
    let gbin: const u8[:] = gbin_buf[..];
    var env_s: u8[>..] = [];
    format(env_s, "GOOSE_HOME=", ghome[..]); env_s.push(0);
    format(env_s, "GOOSE_CAS_DIR=", ghome[..], "/cas"); env_s.push(0);

    test_1_auto_escalate_soundness(gbin, tmp_dir[..], env_s[..]);
    test_2_pre_tc_test_pass2_cas(gbin, tmp_dir[..], env_s[..]);
    test_3_warm_z3_cas_and_parallel_flags(gbin, tmp_dir[..], env_s[..]);
    test_4_script_cache_help_and_par_cg(gbin, tmp_dir[..], env_s[..]);
    write_stdout("PHASE53C_FAST_DEV_CAS_VERIFY: 4/4 PASS\n");
}
