// Phase 40 Track 40B-Structural Verification Suite:
//   [1/6] `--level=proven` strict 0-FP isolation on advisory/structural fixtures
//   [2/6] `--level=advisory` (U6 dominated branch, U6-Wrap, U6-BoolBag, U6-Param, U6-Field + shields)
//   [3/6] `--level=structural` (U7 dead return slot, U8 classroot loop fusion, U9 caller-dominated guard,
//         U10 partial struct copy & U10-TempArr + negative/shield guards)
//   [4/6] `--level=deep` (Dir 3 bounded Z3 QF_BV UNSAT equivalent mutant + SAT concrete witness)
//   [5/6] `goose fix --check` strict isolation (never edits advisory/structural/deep findings!)
//   [6/6] Pure-Goose `checks::anti_slop()` (bool-bag, cache-straddle 72B, unannotated pure fn, effect creep)
import os, proc;

fn resolve_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    let cands: (const u8[:])[4] = [
        "build_win/goose.exe",
        "./build_win/goose.exe",
        "/home/dadhi/goose_wsl_mod/goose",
        "./build/goose",
    ];
    for c in cands {
        if file_exists(c) {
            out.append(c);
            return;
        }
    }
    out.append("goose");
}

fn run_goose_args(bin: const u8[:], args: const (const u8[:])[:], out_buf: u8[>..]&) -> i64 {
    out_buf.clear();
    var full: (const u8[:])[>..] = [];
    full.push(bin);
    for a in args { full.push(a); }
    var err_buf: u8[>..] = [];
    let rc = proc::run_args(full[..], out_buf, err_buf);
    if err_buf.len > 0 { out_buf.append(err_buf[..]); }
    return rc;
}

pure fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    var i: i64 = 0;
    while i + needle.len <= hay.len {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
        i += 1;
    }
    return false;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var tdir: u8[>..] = [];
    assert(temp_dir(tdir));
    let sub = str(tdir[..], "/gfork_40b_struct_", pid());
    let _ = make_dir(sub[..]);
    defer { let _ = delete_dir(sub[..]); }

    let f_main = str(sub[..], "/target.goose");
    let src_main = """
struct BadFlagBag {
    is_open:   bool = false,
    is_ready:  bool = false,
    is_failed: bool = false,
    dead_cnt:  i64  = 0,
}

@boundary
struct ShieldedBag {
    a: bool = false,
    b: bool = false,
    c: bool = false,
    unused_wire: i64 = 0,
}

struct BigMeta {
    f0: i64 = 0,
    f1: i64 = 0,
    f2: i64 = 0,
    f3: i64 = 0,
    f4: i64 = 0,
}

pure fn core_mul(a: i64, b: i64) -> i64 { return a * b + 1; }

pure fn wrap_mul(a: i64, b: i64) -> i64 {
    return core_mul(a, b);
}

pure fn multi_ret_dead(x: i64, unused_p: i64) -> i64, i64 {
    return x + 7, x * 2;
}

pure fn multi_ret_live(x: i64) -> i64, i64 {
    return x + 1, x + 2;
}

pure fn dom_branch_fn(x: i64) -> i64 {
    if x > 0 {
        if x > 0 {
            return x + 1;
        }
    }
    return 0;
}

pure fn tenant_shield_fn(tenant_id: i64, doc_tenant: i64) -> i64 {
    if doc_tenant == tenant_id {
        if doc_tenant == tenant_id {
            return 1;
        }
    }
    return 0;
}

// Adversarial U6 negatives: mutation before nested if, `&` ref call mutation, and IEEE-754 NaN float compare!
fn mutate_ref(v: i64&) { v -= 100; }

fn non_dom_after_mut(x: i64, flag: bool) -> i64 {
    var v = x;
    if v < 0 { return 0; }
    mutate_ref(v);
    if flag {
        if v < 0 { return 2; }
    }
    return v;
}

pure fn float_nan_guard(f: f64) -> i64 {
    if f < 0.0 { return 0; }
    if f >= 0.0 { return 1; }
    return -1;
}

// Adversarial U6-Field negatives: destructured struct, `==` compared struct, and `soa struct`!
struct DestrPair { dx: i64 = 0, dy: i64 = 0 }
struct EqPair { ex: i64 = 0, ey: i64 = 0 }
soa struct SoaPoint { sx: i64 = 0, sy: i64 = 0 }

pure fn callee_guarded(x: i64) -> i64 {
    if x < 0 { return 0; }
    return x + 5;
}

pure fn callee_unguarded_caller(x: i64) -> i64 {
    if x < 0 { return 0; }
    return x + 9;
}

// Adversarial U9 negative: mutated inside loop before call!
pure fn callee_loop_mut(x: i64) -> i64 {
    if x < 0 { return 0; }
    return x + 13;
}

// Adversarial U7 multi-spec negative: spec 1 discards slot 1, spec 2 uses slot 1!
pure fn multi_ret_generic<T>(x: T) -> T, i64 {
    return x, 42;
}

fn fusible_loops(a: u32[:], b: i64[:], n: i64) {
    for i in 0..n {
        a[i] = (i * 2) as! u32;
    }
    for i in 0..n {
        b[i] = (a[i] as i64) + 1;
    }
}

fn non_fusible_stencil(a: u32[:], b: i64[:], n: i64) {
    for i in 1..n {
        a[i] = (i * 3) as! u32;
    }
    for i in 1..n {
        b[i] = (a[i - 1] as i64) + 1;
    }
}

// Adversarial U8 negative: aliased slice arguments (`aliased_loops(a, a, 8)`).
fn non_fusible_aliased(a: i64[:], b: i64[:], n: i64) {
    for i in 0..n {
        a[i] = i;
    }
    for i in 0..n {
        b[i] = a[i] + 1;
    }
}

fn partial_struct_and_temp(m: const BigMeta&, n: i64) -> i64 {
    let copy_m = m;
    var tmp: i64[>..] = [];
    for i in 0..n {
        tmp.push(i + copy_m.f0);
    }
    var acc: i64 = 0;
    for i in 0..tmp.len {
        acc += tmp[i];
    }
    // Adversarial U10-TempArr negatives: same-loop push+read (`same_lp`) & reverse index (`rev_tmp`)!
    var same_lp: i64[>..] = [];
    for i in 0..n {
        same_lp.push(i);
        acc += same_lp[i];
    }
    var rev_tmp: i64[>..] = [];
    for i in 0..n {
        rev_tmp.push(i * 2);
    }
    for i in 0..rev_tmp.len {
        acc += rev_tmp[rev_tmp.len - 1 - i];
    }
    return acc;
}

// Z3 QF_BV equivalent mutant target: `x < 0` vs `x <= 0` gives identical output (0) at x == 0!
pure fn deep_equiv_boundary(x: i64) -> i64 {
    if x < 0 { return 0; }
    return x;
}

// Z3 QF_BV with lowered `requires` clause: `x > 5` proves `x < 0` vs `x <= 0` UNSAT!
pure fn deep_req_equiv(x: i64) -> i64
    requires x > 5
{
    if x < 0 { return 1; }
    return x;
}

// Z3 QF_BV SAT witness target: flipping `>` to `>=` diverges at x == 10!
pure fn deep_live_boundary(x: i64) -> i64 {
    if x > 10 { return 1; }
    return 0;
}

// Z3 mixed-width safety target (must never crash Z3!)
pure fn deep_mixed_width(a: i32, b: i64) -> i64 {
    if (a as i64) < b { return 1; }
    return 0;
}

// Z3 negative: `return` inside value-expression `if` MUST NOT falsely report `U-Deep-Equiv`!
pure fn deep_val_if_ret_neg(x: i64) -> i64 {
    let y = if x < 0 { return 0; } else { x };
    return y + 1;
}

fn main() {
    let s1: const u8[:] = "ok";
    let s2: const u8[:] = "ok";
    let slice_ok: i64 = if s1 == s2 { 1 } else { 0 };
    let b = BadFlagBag { is_open: true, .. };
    let sb = ShieldedBag { a: true, .. };
    let bf: i64 = (if b.is_open { 1 } else { 0 }) + (if b.is_ready { 2 } else { 0 }) +
                  (if b.is_failed { 4 } else { 0 }) + (if sb.a { 8 } else { 0 });
    let DestrPair { dx, dy } = DestrPair { dx: 1, dy: 2 };
    let ep1 = EqPair { ex: 1, ey: 2 };
    let ep2 = EqPair { ex: 1, ey: 2 };
    let eq_ok: i64 = if ep1 == ep2 { dx + dy } else { 0 };
    var sp_arr: SoaPoint[>..] = [];
    sp_arr.push(SoaPoint { sx: 3, sy: 4 });
    let soa_sum = sp_arr.sx[0] + sp_arr.sy[0];
    let r0, _ = multi_ret_dead(5, 99);
    let r1, _ = multi_ret_dead(8, 11);
    let l0, l1 = multi_ret_live(3);
    let mg0, _ = multi_ret_generic<i64>(5);
    let mg1, mg2 = multi_ret_generic<i32>(6);
    let w = wrap_mul(r0, r1);
    let d1 = dom_branch_fn(w);
    let nd = non_dom_after_mut(d1, true);
    let fnan = float_nan_guard(1.5);
    let ts = tenant_shield_fn(1, 1);
    var gsum: i64 = bf + eq_ok + soa_sum + mg0 + (mg1 as i64) + mg2 + nd + fnan;
    if d1 >= 0 {
        gsum += callee_guarded(d1);
        gsum += callee_unguarded_caller(d1);
    }
    if ts >= 0 {
        gsum += callee_guarded(ts);
    }
    var lm = d1;
    if lm >= 0 {
        for _ in 0..2 {
            gsum += callee_loop_mut(lm);
            lm -= 100;
        }
    }
    gsum += callee_unguarded_caller(l0 + l1);
    var a: u32[>..] = [];
    a.resize(8, 0);
    var bb: i64[>..] = [];
    bb.resize(8, 0);
    fusible_loops(a[..], bb[..], 8);
    non_fusible_stencil(a[..], bb[..], 8);
    non_fusible_aliased(bb[..], bb[..], 8);
    let bm = BigMeta { f0: 3, f1: 1, f2: 2, f3: 4, f4: 5 };
    let psum = partial_struct_and_temp(bm, 4);
    let eqv = deep_equiv_boundary(psum);
    let reqv = deep_req_equiv(10);
    let liv = deep_live_boundary(eqv);
    let mw = deep_mixed_width(1, reqv);
    let vr = deep_val_if_ret_neg(mw);
    print(str("res=", gsum + bb[0] + liv + vr + slice_ok));
}
""";
    assert(write_file(f_main[..], src_main));
    defer { let _ = delete_file(f_main[..]); }

    var out: u8[>..] = [];

    // [1/6] `--level=proven --fail-on-proven` MUST report 0 proven findings (strict isolation)!
    let a_prov: (const u8[:])[5] = ["query", "unslop", f_main[..], "--level=proven", "--fail-on-proven"];
    let rc_prov = run_goose_args(gbin[..], a_prov[..], out);
    assert(rc_prov == 0);
    assert(has_sub(out[..], "0 proven_lossless"));
    print("  [1/6] --level=proven strict 0-FP isolation: PASS\n");

    // [2/6] `--level=advisory` JSON check (U6, U6-Wrap, U6-BoolBag, U6-Param, U6-Field + shields + adversarial negatives!)
    let a_adv: (const u8[:])[6] = ["query", "unslop", f_main[..], "--level=advisory", "--budget=0", "--format=json"];
    let rc_adv = run_goose_args(gbin[..], a_adv[..], out);
    assert(rc_adv == 0);
    assert(has_sub(out[..], "\"rule\":\"U6\""));
    assert(has_sub(out[..], "\"rule\":\"U6-Wrap\""));
    assert(has_sub(out[..], "\"rule\":\"U6-BoolBag\""));
    assert(has_sub(out[..], "\"rule\":\"U6-Param\""));
    assert(has_sub(out[..], "\"rule\":\"U6-Field\""));
    // Shields & adversarial negatives MUST NOT be flagged!
    assert(!has_sub(out[..], "ShieldedBag"));
    assert(!has_sub(out[..], "tenant_shield_fn"));
    assert(!has_sub(out[..], "non_dom_after_mut"));
    assert(!has_sub(out[..], "float_nan_guard"));
    assert(!has_sub(out[..], "DestrPair"));
    assert(!has_sub(out[..], "EqPair"));
    assert(!has_sub(out[..], "SoaPoint"));
    // Advisory MUST NOT include structural U7-U10!
    assert(!has_sub(out[..], "\"rule\":\"U7\""));
    assert(!has_sub(out[..], "\"rule\":\"U8\""));
    print("  [2/6] --level=advisory (U6/Wrap/BoolBag/Param/Field + shields & NaN/mut/SoA negatives): PASS\n");

    // [3/6] `--level=structural` JSON check (U7, U8, U9, U10, U10-TempArr + negative guards!)
    let a_str: (const u8[:])[6] = ["query", "unslop", f_main[..], "--level=structural", "--budget=0", "--format=json"];
    let rc_str = run_goose_args(gbin[..], a_str[..], out);
    assert(rc_str == 0);
    assert(has_sub(out[..], "\"rule\":\"U7\"") && has_sub(out[..], "multi_ret_dead"));
    assert(!has_sub(out[..], "multi_ret_live"));
    assert(!has_sub(out[..], "multi_ret_generic"));
    assert(has_sub(out[..], "\"rule\":\"U8\"") && has_sub(out[..], "fusible_loops"));
    assert(!has_sub(out[..], "non_fusible_stencil"));
    assert(!has_sub(out[..], "non_fusible_aliased"));
    assert(has_sub(out[..], "\"rule\":\"U9\"") && has_sub(out[..], "callee_guarded"));
    assert(!has_sub(out[..], "callee_unguarded_caller"));
    assert(!has_sub(out[..], "callee_loop_mut"));
    assert(has_sub(out[..], "\"rule\":\"U10\"") && has_sub(out[..], "copy_m"));
    assert(has_sub(out[..], "\"rule\":\"U10-TempArr\"") && has_sub(out[..], "tmp"));
    assert(!has_sub(out[..], "same_lp"));
    assert(!has_sub(out[..], "rev_tmp"));
    assert(has_sub(out[..], "\"tier\":\"advisory_structural\""));
    assert(!has_sub(out[..], "\"rule\":\"U-Deep-Equiv\""));
    print("  [3/6] --level=structural (U7/U8/U9/U10/TempArr + multi-spec/alias/loop-mut negatives): PASS\n");

    // [4/6] `--level=deep` (Dir 3 bounded Z3 QF_BV UNSAT equivalent mutant + requires + SAT witness + mixed-width!)
    let a_deep: (const u8[:])[6] = ["query", "unslop", f_main[..], "--level=deep", "--budget=0", "--format=json"];
    let rc_deep = run_goose_args(gbin[..], a_deep[..], out);
    assert(rc_deep == 0);
    assert(has_sub(out[..], "\"rule\":\"U-Deep-Equiv\"") && has_sub(out[..], "deep_equiv_boundary"));
    assert(has_sub(out[..], "deep_req_equiv"));
    assert(has_sub(out[..], "\"rule\":\"U-Deep-Witness\"") && has_sub(out[..], "deep_live_boundary"));
    assert(!has_sub(out[..], "deep_val_if_ret_neg"));
    print("  [4/6] --level=deep (Dir 3 Z3 QF_BV UNSAT equiv + requires + SAT witness + mixed-width + val-if-ret): PASS\n");

    // [5/6] `goose fix --check` strict isolation: NEVER edits advisory/structural/deep findings!
    let a_fix: (const u8[:])[3] = ["fix", "--check", f_main[..]];
    let rc_fix = run_goose_args(gbin[..], a_fix[..], out);
    assert(rc_fix == 0);
    print("  [5/6] goose fix --check strict isolation (0 edits on non-proven findings): PASS\n");

    // [6/6] Pure-Goose `checks::anti_slop()` reflection checks (bool-bag, 72B cache-straddle, unannotated pure, effect creep + negatives)
    let f_chk = str(sub[..], "/chk_antislop.goose");
    let src_chk = """
import std, os;
#import checks;

struct Straddle72 {
    a0: i64 = 0, a1: i64 = 0, a2: i64 = 0, a3: i64 = 0,
    a4: i64 = 0, a5: i64 = 0, a6: i64 = 0, a7: i64 = 0,
    a8: i64 = 0,
}

soa struct SoaWide {
    c0: u8 = 0, c1: i64 = 0, c2: i64 = 0, c3: i64 = 0,
    c4: i64 = 0, c5: i64 = 0, c6: i64 = 0, c7: i64 = 0,
    c8: i64 = 0,
}

struct FlagSoup {
    f0: bool = false,
    f1: bool = false,
    f2: bool = false,
}

@anti_slop_exempt
struct ExemptSoup {
    f0: bool = false,
    f1: bool = false,
    f2: bool = false,
}

fn should_be_pure(x: i64) -> i64 {
    return x * 3 + 1;
}

fn uncalled_impure_dead(x: i64) {
    print(x);
}

fn effect_creep_fn(p: const u8[:]) -> i64 {
    let _ = file_exists(p);
    let t = clock_ns();
    sleep_ms(0);
    return t;
}

#check #run checks::anti_slop(3, true);

fn main() {
    let s = Straddle72 {};
    let f = FlagSoup {};
    let e = ExemptSoup {};
    var sw: SoaWide[>..] = [];
    sw.push(SoaWide {});
    print(s.a0 + sw.c1[0] + (if f.f0 || e.f0 { 1 } else { 0 }) + should_be_pure(2) + effect_creep_fn("."));
}
""";
    assert(write_file(f_chk[..], src_chk));
    defer { let _ = delete_file(f_chk[..]); }
    let a_chk: (const u8[:])[2] = ["check", f_chk[..]];
    let rc_chk = run_goose_args(gbin[..], a_chk[..], out);
    assert(rc_chk != 0);
    assert(has_sub(out[..], "FlagSoup") && has_sub(out[..], "bool flag fields"));
    assert(has_sub(out[..], "Straddle72") && has_sub(out[..], "72 B"));
    assert(has_sub(out[..], "should_be_pure") && has_sub(out[..], "pure fn"));
    assert(has_sub(out[..], "effect_creep_fn") && has_sub(out[..], "effect creep"));
    assert(!has_sub(out[..], "ExemptSoup"));
    assert(!has_sub(out[..], "uncalled_impure_dead"));
    assert(!has_sub(out[..], "SoaWide"));
    print("  [6/6] checks::anti_slop() (FlagSoup, 72B Straddle, unannotated pure, effect creep + shields/SoA/uncalled): PASS\n");
    print("track40b_structural_verify: PASS (6/6)\n");
}
