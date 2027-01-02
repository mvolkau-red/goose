// Phase 29A verification suite:
//   1. Bounded mutual k-induction (k=2..4) for non-1-inductive loop invariants + soundness negative guard
//   2. Z3 Spacer CHC loop invariant synthesis for non-k-inductive scalar loops
//   3. `sealed struct ... invariant P`: proved once at construct/mutator exit, granted to callers with 0 checks
//   4. Negative compile-fail & --contracts=prove guards for broken sealed struct invariants
//   5. `tla2goose --chc` + `goose --tla-spacer` + `tools/tla/auto.goose` proving an unbounded TLA+ spec (BFS skipped)
//   6. Unsafe TLA+ spec detected by Spacer and cleanly handed to BFS for a concrete counterexample trace
//   7. `goose format --check` parity on `sealed struct ... invariant`
import std;
import os;
import fs;
import proc;
import test;

fn run_cmd(bin: const u8[:], a1: const u8[:], a2: const u8[:], a3: const u8[:],
           a4: const u8[:], a5: const u8[:], env_s: const u8[:],
           out: u8[>..]&, err: u8[>..]&) -> i64 {
    var cmd: u8[>..] = [];
    cmd.append(bin); cmd.push(0);
    if a1.len > 0 { cmd.append(a1); cmd.push(0); }
    if a2.len > 0 { cmd.append(a2); cmd.push(0); }
    if a3.len > 0 { cmd.append(a3); cmd.push(0); }
    if a4.len > 0 { cmd.append(a4); cmd.push(0); }
    if a5.len > 0 { cmd.append(a5); cmd.push(0); }
    return exec_raw(cmd, "", env_s, 30000, out, err);
}

fn run_cmd_list(bin: const u8[:], argv: const u8[:][:], env_s: const u8[:],
                out: u8[>..]&, err: u8[>..]&) -> i64 {
    var cmd: u8[>..] = [];
    cmd.append(bin); cmd.push(0);
    for a in argv {
        cmd.append(a); cmd.push(0);
    }
    return exec_raw(cmd, "", env_s, 60000, out, err);
}

fn check_prove(exe: const u8[:], wdir: const u8[:], name: const u8[:], src: const u8[:],
               expect_ok: bool, want_substr: const u8[:], env_s: const u8[:]) -> bool {
    let p = fs::join(wdir, str(name, ".goose"));
    assert(write_file(p, src));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = run_cmd(exe, "check", "-O0", "--contracts=prove", "--contracts-report", p, env_s, out, err);
    var both: u8[>..] = [];
    both.append(out); both.append(err);
    let ok_rc = if expect_ok { rc == 0 } else { rc != 0 };
    let ok_sub = want_substr.len == 0 || test::contains(both, want_substr);
    if !ok_rc || !ok_sub {
        eprint("  [", name, "] rc=", rc, " expect_ok=", expect_ok, " out=", both);
    }
    return ok_rc && ok_sub;
}

fn main() {
    var r = test::begin();

    var exe: u8[>..] = [];
    let av = args();
    var ai: i64 = 1;
    while ai < av.len {
        if av[ai] == "--exe" && ai + 1 < av.len {
            exe.clear(); exe.append(av[ai + 1]); ai += 2;
        } else if exe.len == 0 {
            exe.append(av[ai]); ai += 1;
        } else {
            ai += 1;
        }
    }
    if exe.len == 0 && (!env("GOOSE_BIN", exe) || exe.len == 0) {
        exe.clear();
        exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
    }
    assert(file_exists(exe));

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    let wdir = fs::join(td, str("goose_29a_", pid()));
    let _ = fs::remove_tree(wdir);
    assert(fs::make_dirs(wdir));
    defer { let _ = fs::remove_tree(wdir); }
    let home = fs::join(wdir, "ghome");
    assert(fs::make_dirs(home));
    let env_s = str("GOOSE_HOME=", home);

    // ---- 1. Bounded k-induction (k=2, k=3) + negative soundness guard ----
    let ok_k2 = check_prove(exe, wdir, "kind_k2", """
fn swap_k2(n: i64) -> i64
    requires n >= 0 && n <= 1000
    ensures result >= 0 && result <= 1
{
    var a: i64 = 0;
    var b: i64 = 1;
    var i: i64 = 0;
    while i < n
        invariant a >= 0 && a <= 1
    {
        let t = b;
        b = 1 - a;
        a = t;
        i += 1;
    }
    return a;
}
fn main() { let _ = swap_k2(5); }
""", true, "proved", env_s);

    let ok_k3 = check_prove(exe, wdir, "kind_k3", """
fn pipe_k3(n: i64) -> i64
    requires n >= 0 && n <= 1000
    ensures result >= 1 && result <= 3
{
    var a: i64 = 1;
    var b: i64 = 2;
    var c: i64 = 3;
    var i: i64 = 0;
    while i < n
        invariant a >= 1 && a <= 3
    {
        let t = b;
        b = c;
        c = a;
        a = t;
        i += 1;
    }
    return a;
}
fn main() { let _ = pipe_k3(5); }
""", true, "proved", env_s);

    // Holds for steps 0..4, fails on step 5 -> MUST NOT be proved!
    let ok_k_neg = check_prove(exe, wdir, "kind_neg5", """
fn countdown_bug(n: i64) -> i64
    requires n >= 0 && n <= 100
{
    var c: i64 = 4;
    var i: i64 = 0;
    while i < n
        invariant c >= 0
    {
        c -= 1;
        i += 1;
    }
    return c;
}
fn main() { let _ = countdown_bug(10); }
""", false, "kept", env_s);
    test::check(r, "1_bounded_k_induction_and_soundness_guard", ok_k2 && ok_k3 && ok_k_neg);

    // ---- 2. Z3 Spacer CHC loop invariant synthesis ----
    // Non-k-inductive for ANY fixed k (from arbitrary x = -100, y = 50, y stays >= 0 for 50 steps then goes < 0);
    // Spacer synthesizes the inductive strengthening `x >= 0 && y >= 0` and proves overflow-freedom + `y >= 0`!
    let ok_sp1 = check_prove(exe, wdir, "spacer_non_kind", """
fn non_kind_spacer(n: i64) -> i64
    requires n >= 0 && n <= 1000
    ensures result >= 0
{
    var x: i64 = 0;
    var y: i64 = 0;
    while x < n
        invariant y >= 0
    {
        if x >= 0 {
            y += 1;
        } else {
            y -= 1;
        }
        x += 1;
    }
    return y;
}
fn main() { let _ = non_kind_spacer(10); }
""", true, "proved", env_s);

    let ok_sp2 = check_prove(exe, wdir, "spacer_branch", """
fn branch_monotone(n: i64, flag: bool) -> bool
    requires n >= 0 && n <= 1000
    ensures result
{
    var a: i64 = 0;
    var b: i64 = 0;
    var i: i64 = 0;
    while i < n
        invariant a <= b
    {
        if flag {
            a += 1;
            b += 2;
        } else {
            b += 1;
        }
        i += 1;
    }
    return a <= b;
}
fn main() { let _ = branch_monotone(10, true); }
""", true, "proved", env_s);
    test::check(r, "2_spacer_chc_loop_invariant_synthesis", ok_sp1 && ok_sp2);

    // ---- 3. `sealed struct ... invariant P`: proved at construct/mutator, granted to callers ----
    let mod_path = fs::join(wdir, "ring_mod.goose");
    assert(write_file(mod_path, """
namespace ring_mod;

sealed struct Ring
    invariant self.len >= 0 && self.len <= self.cap && self.cap > 0
{
    len: i64,
    cap: i64,
}

sealed struct RangeBox<T>
    invariant self.lo >= 0 && self.lo <= self.hi
{
    lo: i64,
    hi: i64,
    tag: T,
}

fn ring_new(cap: i64) -> Ring
    requires cap > 0
{
    return Ring { len: 0, cap: cap };
}

fn ring_push(r: Ring&) {
    if r.len < r.cap {
        r.len += 1;
    }
}

fn ring_pop(r: Ring&) {
    if r.len > 0 {
        r.len -= 1;
    }
}

fn ring_clear(r: Ring&) {
    r.len = 0;
}

fn box_new<T>(lo: i64, hi: i64, tag: T) -> RangeBox<T>
    requires lo >= 0 && lo <= hi
{
    return RangeBox<T> { lo: lo, hi: hi, tag: tag };
}

fn box_grow<T>(b: RangeBox<T>&, d: i64)
    requires d >= 0 && d <= 1000000
{
    if b.hi <= 1000000 {
        b.hi += d;
    }
}
"""));
    let caller_path = fs::join(wdir, "ring_caller.goose");
    assert(write_file(caller_path, """
import ring_mod;

fn free_slots(r: const ring_mod::Ring&) -> i64
    ensures result >= 0
{
    return r.cap - r.len;
}

fn push_then_free(r: ring_mod::Ring&) -> i64
    ensures result >= 0
{
    ring_mod::ring_push(r);
    return r.cap - r.len;
}

fn span_nonneg(b: const ring_mod::RangeBox<i64>&) -> i64
    ensures result >= 0
{
    return b.hi - b.lo;
}

fn main() {
    var r = ring_mod::ring_new(8);
    let f1 = free_slots(r);
    let f2 = push_then_free(r);
    ring_mod::ring_pop(r);
    ring_mod::ring_clear(r);
    assert(f1 >= 0 && f2 >= 0);
    var bx = ring_mod::box_new<i64>(10, 20, 42);
    ring_mod::box_grow<i64>(bx, 5);
    assert(span_nonneg(bx) >= 0);
}
"""));
    var c_out: u8[>..] = [];
    var c_err: u8[>..] = [];
    let c_rc = run_cmd(exe, "check", "-O0", "--contracts=prove", "--verdict", caller_path, env_s, c_out, c_err);
    var c_both: u8[>..] = [];
    c_both.append(c_out); c_both.append(c_err);
    if c_rc != 0 || !test::contains(c_both, "PASS") {
        eprint("  [3_sealed] rc=", c_rc, " out=", c_both);
    }
    test::check(r, "3_sealed_struct_invariant_proved_and_caller_granted",
                c_rc == 0 && test::contains(c_both, "PASS"));

    // ---- 4. Negative compile-fail & --contracts=prove guards for sealed struct invariant ----
    let neg_unsealed = check_prove(exe, wdir, "neg_unsealed", """
struct Bad invariant self.x >= 0 { x: i64 }
fn main() { let _ = Bad { x: 1 }; }
""", false, "sealed struct", env_s);

    let neg_ctor = check_prove(exe, wdir, "neg_ctor", """
sealed struct Ring invariant self.len >= 0 && self.len <= self.cap { len: i64, cap: i64 }
fn main() { let _ = Ring { len: 5, cap: 3 }; }
""", false, "kept", env_s);

    let neg_mut = check_prove(exe, wdir, "neg_mut", """
sealed struct Ring invariant self.len >= 0 && self.len <= self.cap { len: i64, cap: i64 }
fn bad_push(r: Ring&) { r.len += 1; }
fn main() { var r = Ring { len: 0, cap: 4 }; bad_push(r); }
""", false, "kept", env_s);

    let neg_ret = check_prove(exe, wdir, "neg_ret", """
sealed struct Ring invariant self.len >= 0 && self.len <= self.cap { len: i64, cap: i64 }
fn bad_make() -> Ring {
    var r = Ring { len: 0, cap: 4 };
    r.len = 10;
    return r;
}
fn main() { let _ = bad_make(); }
""", false, "kept", env_s);

    test::check(r, "4_sealed_struct_invariant_negative_guards",
                neg_unsealed && neg_ctor && neg_mut && neg_ret);

    // ---- 5 & 6. TLA+ Spacer CHC (`tla2goose --chc` + `goose --tla-spacer` + `auto.goose`) ----
    let t2g_exe = fs::join(wdir, if TARGET_OS == "windows" { "tla2goose.exe" } else { "tla2goose" });
    let tlc_exe = fs::join(wdir, if TARGET_OS == "windows" { "tlc.exe" } else { "tlc" });
    var bo1: u8[>..] = []; var be1: u8[>..] = [];
    let b1 = run_cmd(exe, "build", "--fast", "-o", t2g_exe, "tools/tla/tla2goose.goose", env_s, bo1, be1);
    assert(b1 == 0);
    var bo2: u8[>..] = []; var be2: u8[>..] = [];
    let b2 = run_cmd(exe, "build", "--fast", "-o", tlc_exe, "tools/tla/tlc.goose", env_s, bo2, be2);
    assert(b2 == 0);

    // 5. Unbounded-integer TLA+ spec (BFS cannot finish; 1-induction fails; Spacer proves safe!)
    let unb_tla = fs::join(wdir, "UnboundedTri.tla");
    let unb_cfg = fs::join(wdir, "UnboundedTri.cfg");
    assert(write_file(unb_tla, """
---- MODULE UnboundedTri ----
EXTENDS Integers
VARIABLES x, y

Init == x = 0 /\ y = 0

Step == x' = x + 1 /\ y' = y + x
Stutter == UNCHANGED <<x, y>>
Next == Step \/ Stutter

InvSafe == y >= 0
====
"""));
    assert(write_file(unb_cfg, """
INIT Init
NEXT Next
CHECK_DEADLOCK FALSE
INVARIANT InvSafe
"""));

    var chc_out: u8[>..] = []; var chc_err: u8[>..] = [];
    let chc_rc = run_cmd(t2g_exe, "--chc", unb_tla, unb_cfg, "", "", env_s, chc_out, chc_err);
    let chc_file = fs::join(wdir, "unb.smt2");
    assert(chc_rc == 0 && write_file(chc_file, chc_out));

    var sp_out: u8[>..] = []; var sp_err: u8[>..] = [];
    let sp_rc = run_cmd(exe, "--tla-spacer", chc_file, "--rlimit", "500000", "", env_s, sp_out, sp_err);

    var auto_out: u8[>..] = []; var auto_err: u8[>..] = [];
    let auto_args: const u8[:][10] = [
        "run", "tools/tla/auto.goose", "--",
        "--tlc", tlc_exe, "--tla2goose", t2g_exe, "--goose", exe, unb_tla
    ];
    let auto_rc = run_cmd_list(exe, auto_args[..], env_s, auto_out, auto_err);
    if sp_rc != 0 || auto_rc != 0 || !test::contains(sp_out, "safe=1/1") || !test::contains(auto_out, "BFS skipped") {
        eprint("  [5_tla_spacer] sp_rc=", sp_rc, " sp_out=", sp_out, sp_err, " auto_rc=", auto_rc, " auto_out=", auto_out, auto_err);
    }
    test::check(r, "5_tla_spacer_proves_unbounded_spec_and_skips_bfs",
                sp_rc == 0 && test::contains(sp_out, "safe=1/1 mask=1") &&
                auto_rc == 0 && test::contains(auto_out, "BFS skipped"));

    // 6. Unsafe TLA+ spec: Spacer returns unsafe=1, auto.goose falls back to BFS for error trace
    let bad_tla = fs::join(wdir, "BadCounter.tla");
    let bad_cfg = fs::join(wdir, "BadCounter.cfg");
    assert(write_file(bad_tla, """
---- MODULE BadCounter ----
EXTENDS Integers
VARIABLES x

Init == x = 0
Next == x < 5 /\ x' = x + 1
InvSmall == x < 3
====
"""));
    assert(write_file(bad_cfg, """
INIT Init
NEXT Next
INVARIANT InvSmall
"""));
    var bchc_out: u8[>..] = []; var bchc_err: u8[>..] = [];
    let bchc_rc = run_cmd(t2g_exe, "--chc", bad_tla, bad_cfg, "", "", env_s, bchc_out, bchc_err);
    let bchc_file = fs::join(wdir, "bad.smt2");
    assert(bchc_rc == 0 && write_file(bchc_file, bchc_out));

    var bsp_out: u8[>..] = []; var bsp_err: u8[>..] = [];
    let bsp_rc = run_cmd(exe, "--tla-spacer", bchc_file, "--rlimit", "500000", "", env_s, bsp_out, bsp_err);

    var bauto_out: u8[>..] = []; var bauto_err: u8[>..] = [];
    let bauto_args: const u8[:][10] = [
        "run", "tools/tla/auto.goose", "--",
        "--tlc", tlc_exe, "--tla2goose", t2g_exe, "--goose", exe, bad_tla
    ];
    let bauto_rc = run_cmd_list(exe, bauto_args[..], env_s, bauto_out, bauto_err);
    var bauto_both: u8[>..] = []; bauto_both.append(bauto_out); bauto_both.append(bauto_err);
    if bsp_rc != 1 || bauto_rc != 12 {
        eprint("  [6_tla_unsafe] bsp_rc=", bsp_rc, " bsp_out=", bsp_out, " bauto_rc=", bauto_rc, " bauto_out=", bauto_both);
    }
    test::check(r, "6_tla_spacer_unsafe_falls_back_to_bfs_trace",
                bsp_rc == 1 && test::contains(bsp_out, "unsafe=1") &&
                bauto_rc == 12 && (test::contains(bauto_both, "Error:") || test::contains(bauto_both, "violated")));

    // ---- 7. Formatter parity on `sealed struct ... invariant` ----
    var fout: u8[>..] = []; var ferr: u8[>..] = [];
    let frc = run_cmd(exe, "format", "--verify", mod_path, "", "", env_s, fout, ferr);
    if frc != 0 { eprint("  [7_fmt] frc=", frc, " err=", ferr); }
    test::check(r, "7_formatter_parity_sealed_struct_invariant", frc == 0);

    let rc = test::finish(r, "phase29a_verify");
    if rc != 0 { exit(rc); }
}
