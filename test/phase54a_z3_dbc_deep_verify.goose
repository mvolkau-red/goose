// Phase 54A (`54A-Z3-DBC-CHECK-DEEP`) Verification Suite:
//   T1. Conjunctive VC Split (`Z3_L_UNDEF` partial progress `0/1 -> 4/5` + refuted conjunct isolation),
//       generalized assertion-order `--z3-quake=3`, & `tu_z3.cpp` `--tla-prove` VC split bridge (pos + neg).
//   T2. `hardened_spec_lock_blake3` pre-elision loop-invariant tamper detection + `--contracts-mutate`
//       expansion (isolated 54A bitwise/unary/bool/if ops & `goose/mutant/zero-sites` warning).
//   T3. Closed-set `call->dispatch` Liskov DbC (`EXP-VF4` unanimous `ensures`, weakened-arm rejection,
//       positive & negative base-vs-variant Liskov incl. mutable-ref & unannotated-base cases,
//       unioned `bce.effects` + mutable-slice havoc, & inferred `modifies` in report + JSON).
//   T4. 1-flag `goose check --deep[=full]` preset, explicit override, fail-closed guards, & `"schema":"gfork.verdict.v1"`.
//   T5. Async cancellable Tier-2 background Z3 worker in `goose lsp --stdio` (catches refuted contract,
//       clears stale Z3 diagnostic on `didChange` to valid contract, & shuts down cleanly).
import std, os, fs, proc, json, test;

fn get_goose_bin() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    p.clear();
    if TARGET_OS == "windows" && file_exists("build_win_fast/goose.exe") {
        p.append("build_win_fast/goose.exe");
        return p;
    }
    resolve_goose_bin(p);
    return p;
}

fn run_g(gbin: const u8[:], args: (const u8[:])[:], env_nul: const u8[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var av: (const u8[:])[>..] = [];
    av.push(gbin);
    for a in args { av.push(a); }
    let r = proc::run(av[..], "", env_nul);
    out_all.append(r.out[..]);
    out_all.append(r.err[..]);
    return r.code;
}

fn extract_hex64(hay: const u8[:], prefix: const u8[:], dst: u8[>..]&) -> bool {
    dst.clear();
    let p = find(hay, prefix);
    if p < 0 { return false; }
    let s = p + prefix.len;
    if s + 64 > hay.len { return false; }
    dst.append(hay[s..(s + 64)]);
    return true;
}

fn lsp_frame(body: const u8[:], dst: u8[>..]&) {
    format(dst, "Content-Length: ", body.len, "\r\n\r\n", body);
}

fn to_file_uri(path: const u8[:], dst: u8[>..]&) {
    dst.clear();
    var norm: u8[>..] = [];
    for c in path { norm.push(if c == '\\' { '/' } else { c }); }
    if norm.len >= 2 && norm[1] == ':' {
        format(dst, "file:///", norm[..]);
    } else if norm.len > 0 && norm[0] == '/' {
        format(dst, "file://", norm[..]);
    } else {
        var cw: u8[>..] = [];
        let _ = cwd(cw);
        var cnorm: u8[>..] = [];
        for c in cw { cnorm.push(if c == '\\' { '/' } else { c }); }
        if cnorm.len >= 2 && cnorm[1] == ':' {
            format(dst, "file:///", cnorm[..], "/", norm[..]);
        } else {
            format(dst, "file://", cnorm[..], "/", norm[..]);
        }
    }
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let root = str(td[..], "/gfork_54a_dbc_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }
    let cas_dir = str(root[..], "/cas");
    assert(fs::make_dirs(cas_dir[..]));
    var env_nul: u8[>..] = [];
    format(env_nul, "GOOSE_CAS_DIR=", cas_dir[..]);
    env_nul.push(0);
    env_nul.append("GOOSE_NO_Z3_CACHE=1");
    env_nul.push(0);

    // ---- T1: Conjunctive VC Split (`Z3_L_UNDEF` 0/1 -> 4/5) + Quake + `--tla-prove` VC Split ----
    {
        let p_split = str(root[..], "/t1_split.goose");
        let src_split = """
import os;
fn hard_conj(a: u64, b: u64, c: u64) -> u64
    requires a >= 1 && a <= 1000 && b >= 1 && b <= 1000 && c >= 1 && c <= 1000
    ensures result >= 2 && result <= 2000 && a >= 1 && b >= 1 && (((a * b * c) / c) == a * b)
{
    return a + b;
}
fn main() {
    let n = arg_count();
    let v: u64 = if n >= 1 && n <= 1000 { n as u64 } else { 2 };
    assert(hard_conj(v, v, v) >= 2);
}
""";
        assert(write_file(p_split[..], src_split));
        var out: u8[>..] = [];
        var a1: (const u8[:])[6] = ["check", "-O0", "--verdict=claims", "--format=json", "--z3-rlimit=50000", p_split[..]];
        let rc = run_g(gbin[..], a1[..], env_nul[..], out);
        test::check(st, "T1a_conj_vc_split_progress",
                    rc != 0 && find(out[..], "\"proved\":4,\"total\":5") >= 0 &&
                    find(out[..], "VC split") >= 0, out[..]);

        let p_q = str(root[..], "/t1_quake.goose");
        let src_q = """
import os;
fn clamp_add(a: i64, b: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi && a >= lo && a <= hi && b >= 0 && b <= 100 && hi <= 1000000 && lo >= -1000000
    ensures result >= lo && result <= hi + 100
{
    return a + b;
}
fn main() {
    let n = arg_count();
    let a = if n >= 0 && n <= 20 { n } else { 5 };
    assert(clamp_add(a, 10, 0, 20) >= 0);
}
""";
        assert(write_file(p_q[..], src_q));
        var a2: (const u8[:])[6] = ["check", "-O0", "--verdict=claims", "--z3-quake=3", "--format=json", p_q[..]];
        let rc_q = run_g(gbin[..], a2[..], env_nul[..], out);
        test::check(st, "T1b_generalized_quake_3",
                    rc_q == 0 && find(out[..], "\"verdict\":\"PASS\"") >= 0 &&
                    find(out[..], "robust across 3 seeds (0 flaky)") >= 0 &&
                    find(out[..], "0/0 queries") < 0, out[..]);

        let p_tla = str(root[..], "/t1_tla.smt2");
        let smt_tla = """
; tla2goose-prove spec=T1ConjSplit
; var x Int
; var y Int
; inv 0 ConjSafety
(define-fun __init ((x Int) (y Int)) Bool (and (= x 0) (= y 0)))
(define-fun __next ((x Int) (y Int) (x2 Int) (y2 Int)) Bool
  (and (= x2 (+ x 1)) (= y2 (+ y 2))))
(define-fun __inv_0 ((x Int) (y Int)) Bool
  (and (>= x 0) (>= y 0) (= y (* 2 x))))
""";
        assert(write_file(p_tla[..], smt_tla));
        var a3: (const u8[:])[5] = ["--tla-prove", p_tla[..], "--k", "1", "--format=json"];
        let rc_tla = run_g(gbin[..], a3[..], env_nul[..], out);
        let ok_tla_pos = rc_tla == 0 && find(out[..], "\"verdict\":\"PASS\"") >= 0 &&
                         find(out[..], "\"proved\":1") >= 0;

        let p_tla_bad = str(root[..], "/t1_tla_bad.smt2");
        let smt_tla_bad = """
; tla2goose-prove spec=T1ConjBad
; var x Int
; var y Int
; inv 0 BrokenConj
(define-fun __init ((x Int) (y Int)) Bool (and (= x 0) (= y 0)))
(define-fun __next ((x Int) (y Int) (x2 Int) (y2 Int)) Bool
  (and (= x2 (+ x 1)) (= y2 (+ y 2))))
(define-fun __inv_0 ((x Int) (y Int)) Bool
  (and (>= x 0) (= y x)))
""";
        assert(write_file(p_tla_bad[..], smt_tla_bad));
        var a3b: (const u8[:])[5] = ["--tla-prove", p_tla_bad[..], "--k", "1", "--format=json"];
        let rc_tla_bad = run_g(gbin[..], a3b[..], env_nul[..], out);
        test::check(st, "T1c_tla_prove_conj_bridge",
                    ok_tla_pos && rc_tla_bad != 0 && find(out[..], "\"verdict\":\"FAIL\"") >= 0, out[..]);
    }

    // ---- T2: `hardened_spec_lock_blake3` Loop Invariant Hash + `--contracts-mutate` Expansion ----
    {
        // Both `count_up` loop invariants are Z3-proved (elided in-place by `MarkContractProved`),
        // verifying `orig_contract_cond` preserves pre-elision loop invariant hashes even on `body_borrowed` fns!
        let p_inv1 = str(root[..], "/t2_inv1.goose");
        let p_inv2 = str(root[..], "/t2_inv2.goose");
        let src_inv1 = """
fn count_up(n: i64) -> i64
    requires n >= 0 && n <= 100
    ensures result == n
{
    var i: i64 = 0;
    while i < n
        invariant i >= 0 && i <= n
    {
        i = i + 1;
    }
    return i;
}
fn main() { assert(count_up(5) == 5); }
""";
        let src_inv2 = """
fn count_up(n: i64) -> i64
    requires n >= 0 && n <= 100
    ensures result == n
{
    var i: i64 = 0;
    while i < n
        invariant i >= 0 && i <= n && n >= 0
    {
        i = i + 1;
    }
    return i;
}
fn main() { assert(count_up(5) == 5); }
""";
        assert(write_file(p_inv1[..], src_inv1));
        assert(write_file(p_inv2[..], src_inv2));
        var o1: u8[>..] = [];
        var o2: u8[>..] = [];
        var b1: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_inv1[..]];
        var b2: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_inv2[..]];
        let rc1 = run_g(gbin[..], b1[..], env_nul[..], o1);
        let rc2 = run_g(gbin[..], b2[..], env_nul[..], o2);
        var h1: u8[>..] = [];
        var h2: u8[>..] = [];
        let ok1 = extract_hex64(o1[..], "\"hardened_spec_lock_blake3\":\"", h1);
        let ok2 = extract_hex64(o2[..], "\"hardened_spec_lock_blake3\":\"", h2);
        test::check(st, "T2a_hardened_lock_hashes_loop_inv",
                    rc1 == 0 && rc2 == 0 && ok1 && ok2 && h1[..] != h2[..],
                    str("h1=", h1[..], " h2=", h2[..]));

        let lock_arg = str("--spec-lock=", h1[..]);
        var o_lk: u8[>..] = [];
        var b3: (const u8[:])[5] = ["check", "--verdict=full", "--format=json", lock_arg[..], p_inv2[..]];
        let rc_lk = run_g(gbin[..], b3[..], env_nul[..], o_lk);
        test::check(st, "T2b_spec_lock_rejects_loop_inv_tamper",
                    rc_lk != 0 && find(o_lk[..], "goose/spec-lock/mismatch") >= 0, o_lk[..]);

        // Isolated 54A mutation sites ONLY (bitwise `&`, unary `!`, `BoolLit`, `IfExpr`; ZERO IntLit/+-/<)!
        let p_mut = str(root[..], "/t2_mut.goose");
        let src_mut = """
fn bit_and(x: u64, y: u64) -> u64
    ensures result == (x & y)
{
    return x & y;
}
fn flip_flag(b: bool) -> bool
    ensures result == !b
{
    return !b;
}
fn pick_bool(c: bool, a: bool, b: bool) -> bool
    ensures (c && result == a) || (!c && result == b)
{
    if c { return a; }
    return b;
}
fn id_bool(b: bool) -> bool
    ensures result == b
{
    let r = if b { true } else { false };
    return r;
}
fn main() {
    assert(bit_and(3, 1) == 1);
    assert(flip_flag(true) == false);
    assert(pick_bool(true, true, false) == true);
    assert(id_bool(true));
}
""";
        assert(write_file(p_mut[..], src_mut));
        var o_mut: u8[>..] = [];
        var b4: (const u8[:])[6] = ["check", "-O0", "--verdict=full", "--contracts-mutate", "--format=json", p_mut[..]];
        let rc_mut = run_g(gbin[..], b4[..], env_nul[..], o_mut);
        test::check(st, "T2c_mutate_bitwise_unary_bool_if",
                    rc_mut == 0 && find(o_mut[..], "\"verdict\":\"PASS\"") >= 0 &&
                    find(o_mut[..], "\"mutants\":{\"killed\":6,\"total\":6,\"survived\":0,") >= 0 &&
                    find(o_mut[..], "\"zero_site_fns\":0") >= 0, o_mut[..]);

        let p_zero = str(root[..], "/t2_zero.goose");
        let src_zero = """
fn id_pos(x: i64) -> i64
    requires x >= 1
    ensures result >= 1
{
    return x;
}
fn main() { assert(id_pos(5) == 5); }
""";
        assert(write_file(p_zero[..], src_zero));
        var o_z: u8[>..] = [];
        var b5: (const u8[:])[6] = ["check", "-O0", "--verdict=full", "--contracts-mutate", "--format=json", p_zero[..]];
        let rc_z = run_g(gbin[..], b5[..], env_nul[..], o_z);
        test::check(st, "T2d_mutate_zero_sites_warning",
                    rc_z == 0 && find(o_z[..], "\"verdict\":\"PASS\"") >= 0 &&
                    find(o_z[..], "goose/mutant/zero-sites") >= 0 &&
                    find(o_z[..], "\"zero_site_fns\":1") >= 0, o_z[..]);
    }

    // ---- T3: Closed-Set `call->dispatch` Liskov DbC + Unioned `bce.effects` + Inferred `modifies` ----
    {
        let p_ok = str(root[..], "/t3_disp_ok.goose");
        let src_ok = """
enum Op { Add, Mul }
fn apply_case(op: Op.Add, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 1
{ return x + 1; }
fn apply_case(op: Op.Mul, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 1
{ return x * 2; }
fn caller(op: Op, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 1
{ return apply_case(op, x); }
fn main() {
    assert(caller(Op.Add, 5) == 6);
    assert(caller(Op.Mul, 5) == 10);
}
""";
        assert(write_file(p_ok[..], src_ok));
        var o_ok: u8[>..] = [];
        var c1: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_ok[..]];
        let rc_ok = run_g(gbin[..], c1[..], env_nul[..], o_ok);
        test::check(st, "T3a_dispatch_unanimous_ensures_proved",
                    rc_ok == 0 && find(o_ok[..], "\"verdict\":\"PASS\"") >= 0 &&
                    find(o_ok[..], "\"kept\":0") >= 0, o_ok[..]);

        let p_weak = str(root[..], "/t3_disp_weak.goose");
        let src_weak = """
enum Op { Add, Mul }
fn apply_case(op: Op.Add, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 1
{ return x + 1; }
fn apply_case(op: Op.Mul, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 0
{ return x - 1; }
fn caller(op: Op, x: i64) -> i64
    requires x >= 1 && x <= 1000
    ensures result >= 1
{ return apply_case(op, x); }
fn main() {
    assert(caller(Op.Add, 5) == 6);
    assert(caller(Op.Mul, 5) == 4);
}
""";
        assert(write_file(p_weak[..], src_weak));
        var o_wk: u8[>..] = [];
        var c2: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_weak[..]];
        let rc_wk = run_g(gbin[..], c2[..], env_nul[..], o_wk);
        test::check(st, "T3b_dispatch_weakened_arm_rejected",
                    rc_wk != 0 && find(o_wk[..], "\"verdict\":\"FAIL\"") >= 0, o_wk[..]);

        // Positive base-vs-variant Liskov (weaker requires + stronger ensures -> PASS, 0 violations)
        let p_lisk_ok = str(root[..], "/t3_liskov_ok.goose");
        let src_lisk_ok = """
enum Mode { Fast, Safe }
fn calc(m: Mode, x: i64) -> i64
    requires x >= 5 && x <= 100
    ensures result >= 5
{ return x; }
fn calc(m: Mode.Fast, x: i64) -> i64
    requires x >= 0 && x <= 100
    ensures result >= 10
{ return x + 10; }
fn use_calc(m: Mode, x: i64) -> i64
    requires x >= 5 && x <= 100
    ensures result >= 5
{ return calc(m, x); }
fn main() {
    assert(use_calc(Mode.Safe, 5) == 5);
    assert(use_calc(Mode.Fast, 5) == 15);
}
""";
        assert(write_file(p_lisk_ok[..], src_lisk_ok));
        var o_lk_ok: u8[>..] = [];
        var c3a: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_lisk_ok[..]];
        let rc_lk_ok = run_g(gbin[..], c3a[..], env_nul[..], o_lk_ok);

        // Negative base-vs-variant Liskov: contravariant requires + covariant ensures violations
        let p_lisk = str(root[..], "/t3_liskov_bad.goose");
        let src_lisk = """
enum Mode { Fast, Safe }
fn calc(m: Mode, x: i64) -> i64
    requires x >= 0 && x <= 100
    ensures result >= 10
{ return x + 10; }
fn calc(m: Mode.Fast, x: i64) -> i64
    requires x >= 5 && x <= 100
    ensures result >= 1
{ return x; }
fn use_calc(m: Mode, x: i64) -> i64
    requires x >= 5 && x <= 100
{ return calc(m, x); }
fn main() {
    assert(use_calc(Mode.Safe, 5) == 15);
    assert(use_calc(Mode.Fast, 5) == 5);
}
""";
        assert(write_file(p_lisk[..], src_lisk));
        var o_lk: u8[>..] = [];
        var c3: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_lisk[..]];
        let rc_lk = run_g(gbin[..], c3[..], env_nul[..], o_lk);

        // Negative mutable-ref Liskov postcondition violation (catches pre/post ref/len conflation!)
        let p_lisk_ref = str(root[..], "/t3_liskov_ref.goose");
        let src_lisk_ref = """
enum MutM { A, B }
fn grow(m: MutM, xs: i64[>..]& )
    ensures xs.len == old(xs.len) + 2
{ xs.push(1); xs.push(2); }
fn grow(m: MutM.A, xs: i64[>..]& )
    ensures xs.len == old(xs.len) + 1
{ xs.push(1); }
fn run_b(m: MutM, xs: i64[>..]& ) { grow(m, xs); }
fn main() {
    var xs: i64[>..] = [];
    run_b(MutM.A, xs);
    run_b(MutM.B, xs);
    assert(xs.len == 3);
}
""";
        assert(write_file(p_lisk_ref[..], src_lisk_ref));
        var o_lk_ref: u8[>..] = [];
        var c3r: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_lisk_ref[..]];
        let rc_lk_ref = run_g(gbin[..], c3r[..], env_nul[..], o_lk_ref);

        test::check(st, "T3c_liskov_base_vs_variant_pos_and_neg",
                    rc_lk_ok == 0 && find(o_lk_ok[..], "\"liskov_violations\":0") >= 0 &&
                    rc_lk != 0 && find(o_lk[..], "goose/dbc/liskov-violation") >= 0 &&
                    find(o_lk[..], "\"liskov_violations\":2") >= 0 &&
                    rc_lk_ref != 0 && find(o_lk_ref[..], "\"liskov_violations\":1") >= 0,
                    str("ok=", o_lk_ok[..], "\nbad=", o_lk[..], "\nref=", o_lk_ref[..]));

        // Unioned `bce.effects` + mutable-slice havoc + inferred `modifies` (exact param names!)
        let p_eff = str(root[..], "/t3_disp_eff.goose");
        let src_eff = """
enum Act { Keep, Bump }
fn step(a: Act.Keep, v: i64&)
    requires v >= 0 && v <= 100
    ensures v >= 0
{ let _ = v; }
fn step(a: Act.Bump, v: i64&)
    requires v >= 0 && v <= 100
    ensures v >= 1
{ v = v + 1; }
fn bad_assume(a: Act) -> i64
    ensures result == 10
{
    var x: i64 = 10;
    step(a, x);
    return x;
}
fn main() {
    assert(bad_assume(Act.Keep) == 10);
    let _ = bad_assume(Act.Bump);
}
""";
        assert(write_file(p_eff[..], src_eff));
        var o_ef: u8[>..] = [];
        var c4: (const u8[:])[5] = ["check", "--verdict=claims", "--contracts-report", "--format=json", p_eff[..]];
        let rc_ef = run_g(gbin[..], c4[..], env_nul[..], o_ef);

        // Mutable slice write inside a dispatch arm MUST havoc caller's `st.arrs[buf]`!
        let p_sl = str(root[..], "/t3_disp_slice.goose");
        let src_sl = """
enum Wr { Noop, Clobber }
fn touch(w: Wr.Noop, s: i64[:]) requires s.len >= 1 { let _ = s[0]; }
fn touch(w: Wr.Clobber, s: i64[:]) requires s.len >= 1 { s[0] = 99; }
fn bad_slice(w: Wr) -> i64
    ensures result == 7
{
    var buf: i64[2] = [7, 8];
    touch(w, buf[..]);
    return buf[0];
}
fn main() {
    assert(bad_slice(Wr.Noop) == 7);
    let _ = bad_slice(Wr.Clobber);
}
""";
        assert(write_file(p_sl[..], src_sl));
        var o_sl: u8[>..] = [];
        var c4b: (const u8[:])[4] = ["check", "--verdict=claims", "--format=json", p_sl[..]];
        let rc_sl = run_g(gbin[..], c4b[..], env_nul[..], o_sl);

        test::check(st, "T3d_unioned_effects_slice_havoc_and_modifies",
                    rc_ef != 0 && find(o_ef[..], "\"verdict\":\"FAIL\"") >= 0 &&
                    find(o_ef[..], "modifies step: v") >= 0 &&
                    find(o_ef[..], "\"step\":[\"v\"]") >= 0 &&
                    rc_sl != 0 && find(o_sl[..], "\"verdict\":\"FAIL\"") >= 0,
                    str("ef=", o_ef[..], "\nsl=", o_sl[..]));
    }

    // ---- T4: `goose check --deep[=full]` Preset + Overrides + Fail-Closed + `"schema":"gfork.verdict.v1"` ----
    {
        let p_d = str(root[..], "/t4_deep.goose");
        let src_d = """
import os;
fn inc_bounded(x: i64) -> i64
    requires x >= 0 && x <= 100
    ensures result == x + 1
{
    return x + 1;
}
fn main() {
    let n = arg_count();
    let v = if n >= 0 && n <= 100 { n } else { 41 };
    assert(inc_bounded(v) == v + 1);
}
""";
        assert(write_file(p_d[..], src_d));
        var o_d1: u8[>..] = [];
        var d1: (const u8[:])[5] = ["check", "-O0", "--deep", "--format=json", p_d[..]];
        let rc_d1 = run_g(gbin[..], d1[..], env_nul[..], o_d1);
        test::check(st, "T4a_check_deep_verdict_v1",
                    rc_d1 == 0 &&
                    find(o_d1[..], "{\"verdict\":\"PASS\",\"mode\":\"claims\",\"schema\":\"gfork.verdict.v1\",") >= 0 &&
                    find(o_d1[..], "\"claims\":{") >= 0, o_d1[..]);

        var o_d2: u8[>..] = [];
        var d2: (const u8[:])[5] = ["check", "-O0", "--deep=full", "--format=json", p_d[..]];
        let rc_d2 = run_g(gbin[..], d2[..], env_nul[..], o_d2);
        var o_d2ov: u8[>..] = [];
        var d2ov: (const u8[:])[6] = ["check", "-O0", "--deep=full", "--z3-quake=2", "--format=json", p_d[..]];
        let rc_d2ov = run_g(gbin[..], d2ov[..], env_nul[..], o_d2ov);
        test::check(st, "T4b_check_deep_full_quake_mutate_and_override",
                    rc_d2 == 0 &&
                    find(o_d2[..], "{\"verdict\":\"PASS\",\"mode\":\"full\",\"schema\":\"gfork.verdict.v1\",") >= 0 &&
                    find(o_d2[..], "robust across 3 seeds (0 flaky)") >= 0 &&
                    find(o_d2[..], "0/0 queries") < 0 &&
                    find(o_d2[..], "\"killed\":") >= 0 &&
                    rc_d2ov == 0 && find(o_d2ov[..], "robust across 2 seeds (0 flaky)") >= 0,
                    str("full=", o_d2[..], "\nov=", o_d2ov[..]));

        var o_dbad: u8[>..] = [];
        var d3: (const u8[:])[3] = ["check", "--deep=bogus", p_d[..]];
        let rc_dbad = run_g(gbin[..], d3[..], env_nul[..], o_dbad);
        var o_dnz: u8[>..] = [];
        var d4: (const u8[:])[4] = ["check", "--deep", "--no-z3", p_d[..]];
        let rc_dnz = run_g(gbin[..], d4[..], env_nul[..], o_dnz);
        var o_dbld: u8[>..] = [];
        var d5: (const u8[:])[3] = ["build", "--deep", p_d[..]];
        let rc_dbld = run_g(gbin[..], d5[..], env_nul[..], o_dbld);
        test::check(st, "T4c_check_deep_fail_closed_guards",
                    rc_dbad != 0 && find(o_dbad[..], "--deep takes no value or =full") >= 0 &&
                    rc_dnz != 0 && find(o_dnz[..], "--deep cannot be combined") >= 0 &&
                    rc_dbld != 0 && find(o_dbld[..], "--deep is an option of goose check") >= 0,
                    str("bad=", o_dbad[..], " nz=", o_dnz[..], " bld=", o_dbld[..]));
    }

    // ---- T5: Async Cancellable Tier-2 Background Z3 Worker in `goose lsp --stdio` ----
    {
        let p_lsp = str(root[..], "/t5_lsp.goose");
        let src_bad = "import std, os;\nfn broken(x: i64) -> i64\n    requires x >= 0\n    ensures result >= 10\n{\n    return x;\n}\nfn main() { print(broken(arg_count())); }\n";
        let src_good = "import std, os;\nfn broken(x: i64) -> i64\n    requires x >= 10\n    ensures result >= 10\n{\n    return x;\n}\nfn main() { print(broken(arg_count() + 10)); }\n";
        assert(write_file(p_lsp[..], src_bad));
        var uri: u8[>..] = [];
        to_file_uri(p_lsp[..], uri);
        var j_uri: u8[>..] = [];
        json::format_string(j_uri, uri[..]);
        var j_bad: u8[>..] = [];
        json::format_string(j_bad, src_bad);
        var j_good: u8[>..] = [];
        json::format_string(j_good, src_good);

        var argv_lsp: (const u8[:])[2] = [gbin[..], "lsp"];
        var ch, ok_sp = proc::spawn(argv_lsp[..], "", env_nul[..]);
        var got_z3_diag = false;
        var cleared_diag = false;
        var clean_shutdown = false;
        var lsp_log: u8[>..] = [];
        if ok_sp {
            var m: u8[>..] = [];
            lsp_frame("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"capabilities\":{}}}", m);
            let _ = proc::write(ch, m[..]);
            m.clear();
            lsp_frame("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}", m);
            let _ = proc::write(ch, m[..]);
            m.clear();
            let open_body = str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":",
                                j_uri[..], ",\"languageId\":\"goose\",\"version\":1,\"text\":", j_bad[..], "}}}");
            lsp_frame(open_body[..], m);
            let _ = proc::write(ch, m[..]);

            // Poll up to ~5s with lightweight hover pings until async Tier-2 Z3 diagnostic arrives.
            var req_id: i64 = 10;
            var ln_buf: u8[>..] = [];
            for iter in 0..25 {
                if got_z3_diag { break; }
                sleep_ms(200);
                req_id += 1;
                m.clear();
                let ping = str("{\"jsonrpc\":\"2.0\",\"id\":", req_id,
                               ",\"method\":\"textDocument/hover\",\"params\":{\"textDocument\":{\"uri\":",
                               j_uri[..], "},\"position\":{\"line\":1,\"character\":4}}}");
                lsp_frame(ping[..], m);
                let _ = proc::write(ch, m[..]);
                let id_pat = str("\"id\":", req_id);
                for _k in 0..64 {
                    ln_buf.clear();
                    let r = proc::read_line_timeout(ch, ln_buf, 100);
                    if r <= 0 { break; }
                    lsp_log.append(ln_buf[..]);
                    lsp_log.push('\n');
                    if find(ln_buf[..], "refuted by Z3") >= 0 { got_z3_diag = true; }
                    if find(ln_buf[..], id_pat[..]) >= 0 { break; }
                }
            }

            // Now send didChange to valid contract; Tier-2 must clear stale Z3 diagnostic (`"diagnostics":[]`)!
            let log_pos_after_open = lsp_log.len;
            m.clear();
            let chg_body = str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didChange\",\"params\":{\"textDocument\":{\"uri\":",
                               j_uri[..], ",\"version\":2},\"contentChanges\":[{\"text\":", j_good[..], "}]}}");
            lsp_frame(chg_body[..], m);
            let _ = proc::write(ch, m[..]);
            for iter in 0..25 {
                if cleared_diag { break; }
                sleep_ms(200);
                req_id += 1;
                m.clear();
                let ping = str("{\"jsonrpc\":\"2.0\",\"id\":", req_id,
                               ",\"method\":\"textDocument/hover\",\"params\":{\"textDocument\":{\"uri\":",
                               j_uri[..], "},\"position\":{\"line\":1,\"character\":4}}}");
                lsp_frame(ping[..], m);
                let _ = proc::write(ch, m[..]);
                let id_pat = str("\"id\":", req_id);
                for _k in 0..64 {
                    ln_buf.clear();
                    let r = proc::read_line_timeout(ch, ln_buf, 100);
                    if r <= 0 { break; }
                    lsp_log.append(ln_buf[..]);
                    lsp_log.push('\n');
                    if find(ln_buf[..], "\"diagnostics\":[]") >= 0 { cleared_diag = true; }
                    if find(ln_buf[..], id_pat[..]) >= 0 { break; }
                }
            }
            m.clear();
            lsp_frame("{\"jsonrpc\":\"2.0\",\"id\":999,\"method\":\"shutdown\",\"params\":null}", m);
            let _ = proc::write(ch, m[..]);
            m.clear();
            lsp_frame("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}", m);
            let _ = proc::write(ch, m[..]);
            proc::close_stdin(ch);
            while proc::read_line_timeout(ch, ln_buf, 3000) > 0 {
                lsp_log.append(ln_buf[..]);
                lsp_log.push('\n');
                if find(ln_buf[..], "refuted by Z3") >= 0 { got_z3_diag = true; }
                if lsp_log.len > log_pos_after_open && find(ln_buf[..], "\"diagnostics\":[]") >= 0 {
                    cleared_diag = true;
                }
                ln_buf.clear();
            }
            let rc_lsp = proc::wait(ch);
            clean_shutdown = (rc_lsp == 0);
        } else {
            let _ = proc::wait(ch);
        }
        test::check(st, "T5a_lsp_async_tier2_z3_diag", got_z3_diag, lsp_log[..]);
        test::check(st, "T5b_lsp_didchange_clears_and_clean_shutdown",
                    ok_sp && cleared_diag && clean_shutdown, lsp_log[..]);
    }

    exit(test::finish(st, "phase54a_z3_dbc_deep_verify"));
}
