// Phase 54A (`54A-SHADOW-RELEASE-FALLBACK`) Verification Suite:
//   T1. `--release` sampled `@verify::shadow("ref", "fallback"[, N])`: fast path unsampled,
//       mismatch on sampled call returns `fallback` (no abort) & latches breaker; exercises
//       default `sample_every=64`, `fallback == ref` reuse, & computed `const` note args.
//   T2. `--release` concurrent `par for` (8192 iters) + transitive `pure abortfree` caller:
//       proves zero races, atomic trip latches across threads, zero `GS_PURE`/`GS_CONST`
//       hoisting on both callee & transitive caller, AND `abortfree` compiles in `goose check`.
//   T3. NaN-safe equality on `f64`, `f32`, float-struct `PairF64`, & multi-return `(f64, i64)`:
//       `NaN == NaN` does NOT false-trip in `--release` or debug, while `NaN vs finite` & field
//       divergence DO trip and return `fallback`.
//   T4. Non-release (`goose run`) aborts loudly on mismatch; 1-arg `@verify::shadow("ref")`
//       still elides completely in `--release` (0% tax non-regression).
//   T5. Fail-closed rejections: mutable `T&` & `u8[:]` params, `linear` param & return,
//       non-pow2 `sample_every`, impure/missing/self-ref/empty fallback, duplicate annotation,
//       and raw `SHADOW_CHECK` bad sample & `--release` mutable param.
import std, os, fs, proc, test;

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    resolve_goose_bin(p);
    return p;
}

fn run_g(gbin: const u8[:], args: (const u8[:])[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var av: (const u8[:])[>..] = [];
    av.push(gbin);
    for a in args { av.push(a); }
    let r = proc::run(av[..]);
    out_all.append(r.out[..]);
    out_all.append(r.err[..]);
    return r.code;
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let root = str(td[..], "/gfork_54a_shfb_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }
    let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    // ---- T1: `--release` sampled fallback, latch, default sample=64, fallback==ref, & const note args ----
    {
        let p = str(root[..], "/t1_release_cb.goose");
        let exe = str(root[..], "/t1_release_cb", exe_ext);
        let src = """
import std, checks;
#import comptime;

const REF_NAME: const u8[:] = "calc_ref";
const FB_NAME: const u8[:] = "calc_fb";
const SMP_N: i64 = 1 << 2;

pure fn calc_ref(x: i64) -> i64 { return x * 2; }
pure fn calc_fb(x: i64) -> i64 { return x * 2 + 10000; }

// Computed const args (`SMP_N == 4`): call #2 unsampled, call #4 sampled -> trips & latches!
@verify::shadow(REF_NAME, FB_NAME, SMP_N)
pure fn calc_fast(x: i64) -> i64 {
    if x == 2 { return 777; }
    if x == 4 { return 999; }
    return x * 2;
}

// 2-arg default `sample_every = 64` + `fallback == ref` reuse (`rvars`):
pure fn def_ref(x: i64) -> i64 { return x + 100; }
@verify::shadow("def_ref", "def_ref")
pure fn def_fast(x: i64) -> i64 {
    if x == 10 { return -5; }
    if x == 64 { return -9; }
    return x + 100;
}

#check #run checks::verify_shadow_externs();

fn main() {
    assert(calc_fast(0) == 0);
    assert(calc_fast(1) == 2);
    assert(calc_fast(2) == 777);
    assert(calc_fast(3) == 6);
    assert(calc_fast(4) == 10008);
    assert(calc_fast(5) == 10010);
    assert(calc_fast(6) == 10012);

    // Default sample_every=64: call 0 sampled (ok), calls 1..63 unsampled (x==10 returns -5),
    // call 64 sampled -> mismatches -> returns `def_ref(64) == 164` & latches!
    for i in 0..64 {
        let v = def_fast(i);
        if i == 10 { assert(v == -5); } else { assert(v == i + 100); }
    }
    assert(def_fast(64) == 164);
    assert(def_fast(10) == 110);
    print("T1_OK\n");
}
""";
        assert(write_file(p[..], src));
        var ob: u8[>..] = [];
        var ab: (const u8[:])[7] = ["build", "--release", "--no-z3", "--no-cache", "-o", exe[..], p[..]];
        let rcb = run_g(gbin[..], ab[..], ob);
        var av: (const u8[:])[1] = [exe[..]];
        let rr = proc::run(av[..]);
        test::check(st, "T1_release_sampled_fallback_and_latch",
                    rcb == 0 && rr.code == 0 && find(rr.out[..], "T1_OK") >= 0,
                    str("bld=", rcb, " ", ob[..], " run=", rr.code, " ", rr.out[..], rr.err[..]));
    }

    // ---- T2: `--release` concurrent `par for` (8192 iters) + transitive `pure abortfree` caller ----
    {
        let p = str(root[..], "/t2_par_cb.goose");
        let exe = str(root[..], "/t2_par_cb", exe_ext);
        let src = """
import std, checks;
#import comptime;

pure fn par_ref(x: i64) -> i64 { return x + 10; }
pure fn par_fb(x: i64) -> i64 { return x + 50000; }

@verify::shadow("par_ref", "par_fb", 4)
pure abortfree fn par_fast(x: i64) -> i64 {
    if x >= 8 { return -1; }
    return x + 10;
}

pure abortfree fn par_caller(x: i64) -> i64 {
    return par_fast(x);
}

#check #run checks::verify_shadow_externs();

fn main() {
    // Call BEFORE `par for` via BOTH direct callee & transitive `pure abortfree` caller:
    // proves `-O3` never CSEs/hoists `GS_PURE`/`GS_CONST` across the breaker trip!
    let before_direct = par_fast(1);
    let before_caller = par_caller(1);
    assert(before_direct == 11);
    assert(before_caller == 11);

    var out: i64[8192] = [0; 8192];
    par for i in 0..8192 {
        out[i] = par_caller(i);
    }
    var fb_hits: i64 = 0;
    for i in 0..8192 {
        if out[i] == i + 50000 { fb_hits += 1; }
    }
    let after_direct = par_fast(1);
    let after_caller = par_caller(1);
    assert(fb_hits > 0);
    assert(after_direct == 50001);
    assert(after_caller == 50001);
    print("T2_OK hits=", fb_hits, "\n");
}
""";
        assert(write_file(p[..], src));
        // Also verify an `abortfree` `@verify::shadow` target compiles cleanly in non-release `goose check`!
        let p_af = str(root[..], "/t2_abortfree_chk.goose");
        assert(write_file(p_af[..], """
import std, checks;
#import comptime;
pure fn af_ref(x: i64) -> i64 { return x + 10; }
pure fn af_fb(x: i64) -> i64 { return x + 10; }
@verify::shadow("af_ref", "af_fb", 4)
pure abortfree fn af_fast(x: i64) -> i64 { return x + 10; }
#check #run checks::verify_shadow_externs();
fn main() { assert(af_fast(1) == 11); }
"""));
        var oc: u8[>..] = [];
        var ac: (const u8[:])[3] = ["check", "--no-z3", p_af[..]];
        let rcc = run_g(gbin[..], ac[..], oc);
        var ob: u8[>..] = [];
        var ab: (const u8[:])[7] = ["build", "--release", "--no-z3", "--no-cache", "-o", exe[..], p[..]];
        let rcb = run_g(gbin[..], ab[..], ob);
        var av: (const u8[:])[1] = [exe[..]];
        let rr = proc::run(av[..]);
        test::check(st, "T2_release_par_for_concurrent_trip_and_transitive_pure",
                    rcc == 0 && rcb == 0 && rr.code == 0 && find(rr.out[..], "T2_OK") >= 0,
                    str("chk=", rcc, " ", oc[..], " bld=", rcb, " ", ob[..], " run=", rr.code, " ", rr.out[..], rr.err[..]));
    }

    // ---- T3: NaN-safe `f64`, `f32`, float-struct & multi-return equality (no false trip; mismatches trip) ----
    {
        let p = str(root[..], "/t3_nan_safe.goose");
        let exe = str(root[..], "/t3_nan_safe", exe_ext);
        let src = """
import std, checks;
#import comptime;

struct PairF64 { a: f64, b: f64 }

pure fn f_ref(x: f64) -> f64 {
    if x < 0.0 { return 0.0 / 0.0; }
    return x + 1.0;
}
pure fn f_fb(x: f64) -> f64 { let _ = x; return -999.0; }
@verify::shadow("f_ref", "f_fb", 1)
pure fn f_fast(x: f64) -> f64 {
    if x < 0.0 { return 0.0 / 0.0; }
    if x > 100.0 { return 0.0 / 0.0; }
    return x + 1.0;
}

pure fn f32_ref(x: f32) -> f32 {
    if x < 0.0 { return 0.0 / 0.0; }
    return x + 1.0;
}
pure fn f32_fb(x: f32) -> f32 { let _ = x; return -555.0; }
@verify::shadow("f32_ref", "f32_fb", 1)
pure fn f32_fast(x: f32) -> f32 {
    if x < 0.0 { return 0.0 / 0.0; }
    if x > 100.0 { return 0.0 / 0.0; }
    return x + 1.0;
}

pure fn pair_ref(x: f64) -> PairF64 {
    if x < 0.0 { return PairF64 { a: 0.0 / 0.0, b: 2.0 }; }
    return PairF64 { a: x, b: 2.0 };
}
pure fn pair_fb(x: f64) -> PairF64 { let _ = x; return PairF64 { a: -77.0, b: -77.0 }; }
@verify::shadow("pair_ref", "pair_fb", 1)
pure fn pair_fast(x: f64) -> PairF64 {
    if x < 0.0 { return PairF64 { a: 0.0 / 0.0, b: 2.0 }; }
    if x > 100.0 { return PairF64 { a: 0.0 / 0.0, b: 2.0 }; }
    return PairF64 { a: x, b: 2.0 };
}

pure fn multi_ref(x: f64) -> f64, i64 {
    if x < 0.0 { return 0.0 / 0.0, 7; }
    return x, 7;
}
pure fn multi_fb(x: f64) -> f64, i64 { let _ = x; return -1.0, -1; }
@verify::shadow("multi_ref", "multi_fb", 1)
pure fn multi_fast(x: f64) -> f64, i64 {
    if x < 0.0 { return 0.0 / 0.0, 7; }
    if x > 100.0 { return x, 99; }
    return x, 7;
}

#check #run checks::verify_shadow_externs();

fn main() {
    // 1. f64: NaN == NaN MUST NOT trip; NaN vs finite MUST trip & latch!
    let n1 = f_fast(-1.0); assert(n1 != n1);
    assert(f_fast(5.0) == 6.0);
    assert(f_fast(200.0) == -999.0);
    assert(f_fast(5.0) == -999.0);

    // 2. f32: NaN == NaN MUST NOT trip; NaN vs finite MUST trip & latch!
    let n32 = f32_fast(-1.0); assert(n32 != n32);
    assert(f32_fast(5.0) == 6.0);
    assert(f32_fast(200.0) == -555.0);
    assert(f32_fast(5.0) == -555.0);

    // 3. Float-struct: NaN == NaN MUST NOT trip; NaN vs finite field MUST trip & latch!
    let pn = pair_fast(-1.0); assert(pn.a != pn.a && pn.b == 2.0);
    let pok = pair_fast(3.0); assert(pok.a == 3.0 && pok.b == 2.0);
    let pt = pair_fast(200.0); assert(pt.a == -77.0 && pt.b == -77.0);
    let pl = pair_fast(3.0); assert(pl.a == -77.0 && pl.b == -77.0);

    // 4. Multi-return (f64, i64): NaN == NaN MUST NOT trip; 2nd return mismatch MUST trip & latch!
    let mn, mi = multi_fast(-1.0); assert(mn != mn && mi == 7);
    let mok, mii = multi_fast(4.0); assert(mok == 4.0 && mii == 7);
    let mt, mti = multi_fast(200.0); assert(mt == -1.0 && mti == -1);
    let ml, mli = multi_fast(4.0); assert(ml == -1.0 && mli == -1);
    print("T3_OK\n");
}
""";
        assert(write_file(p[..], src));
        var ob: u8[>..] = [];
        var ab: (const u8[:])[7] = ["build", "--release", "--no-z3", "--no-cache", "-o", exe[..], p[..]];
        let rcb = run_g(gbin[..], ab[..], ob);
        var av: (const u8[:])[1] = [exe[..]];
        let rr = proc::run(av[..]);
        let p_dbg = str(root[..], "/t3_nan_dbg.goose");
        let src_dbg = """
import std, checks;
#import comptime;
pure fn f_ref(x: f64) -> f64 { if x < 0.0 { return 0.0 / 0.0; } return x + 1.0; }
@verify::shadow("f_ref")
pure fn f_fast(x: f64) -> f64 { if x < 0.0 { return 0.0 / 0.0; } return x + 1.0; }
#check #run checks::verify_shadow_externs();
fn main() { let v = f_fast(-1.0); assert(v != v); print("T3_DBG_OK\n"); }
""";
        assert(write_file(p_dbg[..], src_dbg));
        var od: u8[>..] = [];
        var ad: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_dbg[..]];
        let rcd = run_g(gbin[..], ad[..], od);
        test::check(st, "T3_nan_safe_eq_no_false_trip_and_nan_vs_finite_trips",
                    rcb == 0 && rr.code == 0 && find(rr.out[..], "T3_OK") >= 0 &&
                    rcd == 0 && find(od[..], "T3_DBG_OK") >= 0,
                    str("bld=", rcb, " ", ob[..], " run=", rr.code, " ", rr.out[..], rr.err[..], " dbg=", rcd, " ", od[..]));
    }

    // ---- T4: Non-release aborts loudly on mismatch; 1-arg `@verify::shadow` elides in `--release` ----
    {
        let p_ab = str(root[..], "/t4_dbg_abort.goose");
        let src_ab = """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x + 1; }
pure fn fb1(x: i64) -> i64 { return x + 99; }
@verify::shadow("r1", "fb1", 1)
pure fn f1(x: i64) -> i64 { return x + 2; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
""";
        assert(write_file(p_ab[..], src_ab));
        var o_ab: u8[>..] = [];
        var a_ab: (const u8[:])[4] = ["run", "--no-z3", "--no-cache", p_ab[..]];
        let rc_ab = run_g(gbin[..], a_ab[..], o_ab);

        let p_el = str(root[..], "/t4_rel_elide.goose");
        let exe_el = str(root[..], "/t4_rel_elide", exe_ext);
        let src_el = """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x + 1; }
@verify::shadow("r1")
pure fn f1(x: i64) -> i64 { return x + 2; }
#check #run checks::verify_shadow_externs();
fn main() { assert(f1(1) == 3); print("ELIDE_OK\n"); }
""";
        assert(write_file(p_el[..], src_el));
        var o_elb: u8[>..] = [];
        var a_elb: (const u8[:])[7] = ["build", "--release", "--no-z3", "--no-cache", "-o", exe_el[..], p_el[..]];
        let rc_elb = run_g(gbin[..], a_elb[..], o_elb);
        var av_el: (const u8[:])[1] = [exe_el[..]];
        let r_el = proc::run(av_el[..]);
        test::check(st, "T4_debug_aborts_and_1arg_release_elides",
                    rc_ab != 0 && find(o_ab[..], "shadow mismatch:") >= 0 &&
                    rc_elb == 0 && r_el.code == 0 && find(r_el.out[..], "ELIDE_OK") >= 0,
                    str("ab=", rc_ab, " ", o_ab[..], " el=", rc_elb, "/", r_el.code, " ", o_elb[..], r_el.out[..]));
    }

    // ---- T5: Fail-closed rejections (mutable/slice/linear, bad sample, empty/missing/self/impure/dup fb, raw --release) ----
    {
        let p_mut = str(root[..], "/t5_mut.goose");
        assert(write_file(p_mut[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64&) -> i64 { return x; }
@verify::shadow("r1", "r1")
fn f1(x: i64&) -> i64 { x += 1; return x; }
#check #run checks::verify_shadow_externs();
fn main() { var a: i64 = 1; let _ = f1(a); }
"""));
        var o1: u8[>..] = [];
        var c1: (const u8[:])[3] = ["check", "--no-z3", p_mut[..]];
        let rc1 = run_g(gbin[..], c1[..], o1);

        let p_sl = str(root[..], "/t5_mut_slice.goose");
        assert(write_file(p_sl[..], """
import std, checks;
#import comptime;
pure fn r1(s: u8[:]) -> i64 { return s.len; }
@verify::shadow("r1", "r1")
fn f1(s: u8[:]) -> i64 { return s.len; }
#check #run checks::verify_shadow_externs();
fn main() { var b: u8[4] = [0; 4]; let _ = f1(b[..]); }
"""));
        var o1b: u8[>..] = [];
        var c1b: (const u8[:])[3] = ["check", "--no-z3", p_sl[..]];
        let rc1b = run_g(gbin[..], c1b[..], o1b);

        let p_lin = str(root[..], "/t5_lin.goose");
        assert(write_file(p_lin[..], """
import std, checks;
#import comptime;
struct Tok { v: i64 }
trusted fn mk_tok() -> linear Tok { return Tok { v: 1 }; }
trusted pure fn consume_tok(t: linear Tok) -> i64 { return t.v; }
pure fn r1(t: linear Tok) -> i64 { return consume_tok(t); }
@verify::shadow("r1", "r1")
pure fn f1(t: linear Tok) -> i64 { return consume_tok(t); }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(mk_tok()); }
"""));
        var o2: u8[>..] = [];
        var c2: (const u8[:])[3] = ["check", "--no-z3", p_lin[..]];
        let rc2 = run_g(gbin[..], c2[..], o2);

        let p_lret = str(root[..], "/t5_lin_ret.goose");
        assert(write_file(p_lret[..], """
import std, checks;
#import comptime;
struct Tok { v: i64 }
trusted pure fn mk_tok(x: i64) -> linear Tok { return Tok { v: x }; }
trusted fn drop_tok(t: linear Tok) { let _ = t.v; }
pure fn r1(x: i64) -> linear Tok { return mk_tok(x); }
@verify::shadow("r1", "r1")
pure fn f1(x: i64) -> linear Tok { return mk_tok(x); }
#check #run checks::verify_shadow_externs();
fn main() { drop_tok(f1(1)); }
"""));
        var o2b: u8[>..] = [];
        var c2b: (const u8[:])[3] = ["check", "--no-z3", p_lret[..]];
        let rc2b = run_g(gbin[..], c2b[..], o2b);

        let p_smp = str(root[..], "/t5_bad_sample.goose");
        assert(write_file(p_smp[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
@verify::shadow("r1", "r1", 3)
pure fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o3: u8[>..] = [];
        var c3: (const u8[:])[3] = ["check", "--no-z3", p_smp[..]];
        let rc3 = run_g(gbin[..], c3[..], o3);

        let p_imp = str(root[..], "/t5_impure_fb.goose");
        assert(write_file(p_imp[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
fn fb_impure(x: i64) -> i64 { print(x); return x; }
@verify::shadow("r1", "fb_impure")
fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o4: u8[>..] = [];
        var c4: (const u8[:])[3] = ["check", "--no-z3", p_imp[..]];
        let rc4 = run_g(gbin[..], c4[..], o4);

        let p_miss = str(root[..], "/t5_missing_fb.goose");
        assert(write_file(p_miss[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
@verify::shadow("r1", "no_such_fb")
pure fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o4b: u8[>..] = [];
        var c4b: (const u8[:])[3] = ["check", "--no-z3", p_miss[..]];
        let rc4b = run_g(gbin[..], c4b[..], o4b);

        let p_self = str(root[..], "/t5_self_fb.goose");
        assert(write_file(p_self[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
@verify::shadow("r1", "f1")
pure fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o4c: u8[>..] = [];
        var c4c: (const u8[:])[3] = ["check", "--no-z3", p_self[..]];
        let rc4c = run_g(gbin[..], c4c[..], o4c);

        let p_emp = str(root[..], "/t5_empty_fb.goose");
        assert(write_file(p_emp[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
@verify::shadow("r1", "", 4)
pure fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o4d: u8[>..] = [];
        var c4d: (const u8[:])[3] = ["check", "--no-z3", p_emp[..]];
        let rc4d = run_g(gbin[..], c4d[..], o4d);

        let p_dup = str(root[..], "/t5_dup_note.goose");
        assert(write_file(p_dup[..], """
import std, checks;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
@verify::shadow("r1", "r1")
@verify::shadow("r1", "r1")
pure fn f1(x: i64) -> i64 { return x; }
#check #run checks::verify_shadow_externs();
fn main() { let _ = f1(1); }
"""));
        var o4e: u8[>..] = [];
        var c4e: (const u8[:])[3] = ["check", "--no-z3", p_dup[..]];
        let rc4e = run_g(gbin[..], c4e[..], o4e);

        let p_raw = str(root[..], "/t5_raw_bad_sample.goose");
        assert(write_file(p_raw[..], """
import std;
#import comptime;
pure fn r1(x: i64) -> i64 { return x; }
pure fn f1(x: i64) -> i64 { return x; }
#check #run ct_shadow_check_fallback("f1", "r1", "r1", 3);
fn main() { let _ = f1(1); }
"""));
        var o5: u8[>..] = [];
        var c5: (const u8[:])[3] = ["check", "--no-z3", p_raw[..]];
        let rc5 = run_g(gbin[..], c5[..], o5);

        let p_rmut = str(root[..], "/t5_raw_rel_mut.goose");
        let exe_rmut = str(root[..], "/t5_raw_rel_mut", exe_ext);
        assert(write_file(p_rmut[..], """
import std;
#import comptime;
pure fn r1(x: i64&) -> i64 { return x; }
fn f1(x: i64&) -> i64 { x += 1; return x; }
#check #run ct_shadow_check_fallback("f1", "r1", "r1", 1);
fn main() { var a: i64 = 1; let _ = f1(a); }
"""));
        var o5b: u8[>..] = [];
        var c5b: (const u8[:])[7] = ["build", "--release", "--no-z3", "--no-cache", "-o", exe_rmut[..], p_rmut[..]];
        let rc5b = run_g(gbin[..], c5b[..], o5b);

        test::check(st, "T5_fail_closed_rejects_mutable_linear_and_bad_sample",
                    rc1 != 0 && find(o1[..], "mutable/linear") >= 0 &&
                    rc1b != 0 && find(o1b[..], "mutable/linear") >= 0 &&
                    rc2 != 0 && find(o2[..], "mutable/linear") >= 0 &&
                    rc2b != 0 && find(o2b[..], "linear return") >= 0 &&
                    rc3 != 0 && find(o3[..], "sample_every must be a power of 2") >= 0 &&
                    rc4 != 0 && find(o4[..], "must be a pure Goose fn") >= 0 &&
                    rc4b != 0 && find(o4b[..], "fallback function `no_such_fb` not found") >= 0 &&
                    rc4c != 0 && find(o4c[..], "cannot reference itself") >= 0 &&
                    rc4d != 0 && find(o4d[..], "requires a non-empty pure fallback") >= 0 &&
                    rc4e != 0 && find(o4e[..], "duplicate annotation") >= 0 &&
                    rc5 != 0 && find(o5[..], "failed to inject SHADOW_CHECK") >= 0 &&
                    rc5b != 0 && find(o5b[..], "failed to inject SHADOW_CHECK") >= 0,
                    str("rc=", rc1, "/", rc1b, "/", rc2, "/", rc2b, "/", rc3, "/", rc4, "/",
                        rc4b, "/", rc4c, "/", rc4d, "/", rc4e, "/", rc5, "/", rc5b,
                        " o4d=", o4d[..], " o4e=", o4e[..], " o5b=", o5b[..]));
    }

    exit(test::finish(st, "phase54a_shadow_fallback_verify"));
}
