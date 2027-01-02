// `53C-COMPTIME-RUN-STRUCT-SOUNDNESS` Verification Suite:
//   [1/4] P0 CAS Soundness (`src/ast_hash.h`): editing a `#run` helper invalidates BOTH `z3fn14` AND `test_fn1` CAS!
//   [2/4] P0 Z3 Soundness (`src/z3prove.h`): `B_DEFAULT` uses checked `call->defaultinit` + `B_BAKED` decodes scalars (`bool`, `i8..i64`, `u8..u64`)
//   [3/4] P1 Ergonomics (`src/parser.h`): direct `#run { ... }` block-exprs in consts/struct defaults/exprs, unary `#run f() + x`, `#insert #run { ... }`, & `goose format --verify`
//   [4/4] P1 InitOrderSafe (`src/typecheck_exprs.h`): out-of-order named struct init skipping scalar & fixed-array `#run` defaults
import std, os, fs, proc;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn goose_bin() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 { return b; }
    if TARGET_OS == "windows" {
        if file_exists("build_win_fast/goose.exe") { b.append("build_win_fast/goose.exe"); return b; }
        b.append("build_win/goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { b.append("/home/dadhi/goose_wsl_mod/goose"); return b; }
        b.append("build/goose");
    }
    return b;
}

fn run_with_home(bin: const u8[:], argv: const (const u8[:])[:], home: const u8[:]) -> proc::Out {
    var full: (const u8[:])[>..] = [];
    full.push(bin);
    for a in argv { full.push(a); }
    let env_s = str("GOOSE_HOME=", home, "\0GOOSE_CAS_DIR=", home, "\0");
    return proc::run(full[..], ".", env_s[..], 60000);
}

fn run_no_z3_cache(bin: const u8[:], argv: const (const u8[:])[:]) -> proc::Out {
    var full: (const u8[:])[>..] = [];
    full.push(bin);
    for a in argv { full.push(a); }
    return proc::run(full[..], ".", "GOOSE_NO_Z3_CACHE=1\0", 60000);
}

fn test_1_cas_shaderblob_soundness(gbin: const u8[:], dir: const u8[:]) {
    let cas_home = fs::join(dir, "cas_home");
    check(fs::make_dirs(cas_home[..]), "1: make cas_home");

    // 1a. Z3 `z3fn14` CAS invalidation when `#run helper()` changes its baked bytes while caller AST is unchanged!
    let p_z3 = fs::join(dir, "baked_z3_cas.goose");
    let src_z3_ok = """
pure fn helper() -> i64 = 10

fn proved_baked() -> i64 ensures result > 5 {
    return #run helper();
}

fn main() {
    let v = proved_baked();
    assert(v == 10);
}
""";
    let src_z3_bad = """
pure fn helper() -> i64 = 2

fn proved_baked() -> i64 ensures result > 5 {
    return #run helper();
}

fn main() {
    let v = proved_baked();
    assert(v == 10);
}
""";
    check(write_file(p_z3[..], src_z3_ok), "1a: write ok");
    let r1 = run_with_home(gbin, ["check", p_z3[..]], cas_home[..]);
    check(r1.code == 0, str("1a: warm Z3 check failed: ", r1.err[..])[..]);
    check(write_file(p_z3[..], src_z3_bad), "1a: write bad");
    let r2 = run_with_home(gbin, ["check", p_z3[..]], cas_home[..]);
    check(r2.code != 0, "1a: editing #run helper MUST invalidate z3fn14 CAS and fail-close (no stale PASS!)");

    // 1b. Pre-TC `test_fn1` CAS invalidation when `#run helper()` changes its baked bytes!
    let p_tf = fs::join(dir, "baked_testfn_cas.goose");
    let src_tf_ok = """
#platform test;
import std;

pure fn magic_val() -> i64 = 42

fn test_baked() {
    assert(#run magic_val() == 42);
}
""";
    let src_tf_bad = """
#platform test;
import std;

pure fn magic_val() -> i64 = 99

fn test_baked() {
    assert(#run magic_val() == 42);
}
""";
    check(write_file(p_tf[..], src_tf_ok), "1b: write ok");
    let t1 = run_with_home(gbin, ["test", "--stats", p_tf[..]], cas_home[..]);
    check(t1.code == 0, str("1b: cold test_fn1 failed: ", t1.out[..], t1.err[..])[..]);
    let t1w = run_with_home(gbin, ["test", "--stats", p_tf[..]], cas_home[..]);
    check(t1w.code == 0 && find(t1w.err[..], "test_fn1: 1 cached, 0 ran") >= 0,
          str("1b: warm test_fn1 should hit CAS: ", t1w.err[..])[..]);
    check(write_file(p_tf[..], src_tf_bad), "1b: write bad");
    let t2 = run_with_home(gbin, ["test", "--stats", p_tf[..]], cas_home[..]);
    check(t2.code != 0, "1b: editing #run helper MUST invalidate pre-TC test_fn1 CAS and fail!");

    // 1c. Sealed struct `#run` default CAS invalidation via `HashStruct` when helper changes while struct & caller are untouched!
    let p_st = fs::join(dir, "baked_struct_cas.goose");
    let src_st_ok = """
pure fn cap_val() -> i64 = 16

sealed struct CapBox invariant self.cap >= 8 {
    cap: i64 = #run cap_val(),
}

fn make_box() -> CapBox { return default<CapBox>(); }
fn main() { let b = make_box(); assert(b.cap == 16); }
""";
    let src_st_bad = """
pure fn cap_val() -> i64 = 3

sealed struct CapBox invariant self.cap >= 8 {
    cap: i64 = #run cap_val(),
}

fn make_box() -> CapBox { return default<CapBox>(); }
fn main() { let b = make_box(); assert(b.cap == 16); }
""";
    check(write_file(p_st[..], src_st_ok), "1c: write ok");
    let s1 = run_with_home(gbin, ["check", p_st[..]], cas_home[..]);
    check(s1.code == 0, str("1c: warm sealed struct check failed: ", s1.err[..])[..]);
    check(write_file(p_st[..], src_st_bad), "1c: write bad");
    let s2 = run_with_home(gbin, ["check", p_st[..]], cas_home[..]);
    check(s2.code != 0, "1c: editing #run helper in sealed struct default MUST invalidate HashStruct/z3fn14 CAS!");
}

fn test_2_z3_default_and_baked_scalars(gbin: const u8[:], dir: const u8[:]) {
    // 2a. Positive: `default<Config>()`, `Config {}`, signed `i8`, `bool`, `i64`, `u64` `#run` scalars all prove!
    let p_ok = fs::join(dir, "z3_baked_ok.goose");
    let src_ok = """
pure fn init_cap() -> i64 = 16
pure fn init_flag() -> bool = true
pure fn init_neg() -> i8 = -3
pure fn init_i8_min() -> i8 = -128
pure fn init_u8_hi() -> u8 = 250
pure fn init_i64_min() -> i64 = -9223372036854775807 - 1
pure fn init_u64_max() -> u64 = 18446744073709551615

sealed struct Config invariant self.cap >= 8 && self.ok && self.bias < 0 {
    cap: i64 = #run init_cap(),
    ok: bool = #run init_flag(),
    bias: i8 = #run init_neg(),
}

// Proves `#run` does NOT call `ForgetEffects()` (keeps `self.xs.len == 0` across `cap = #run ...`!)
sealed struct Buf invariant self.xs.len == 0 && self.cap >= 8 {
    xs: i64[..8] = [],
    cap: i64 = #run init_cap(),
}

fn make_def() -> Config { return default<Config>(); }
fn make_lit() -> Config { return Config {}; }
fn make_buf() -> Buf { return Buf {}; }
fn make_buf_def() -> Buf { return default<Buf>(); }
// Proves `B_BAKED` works inside `ensures` (`snapping`) and preserves `a.len` without `ForgetEffects()`!
fn use_baked_contract(a: const i64[:]) -> i64
requires a.len > 4
ensures result == #run init_cap() {
    let k = #run init_cap();
    let _ = a[0];
    return k;
}
fn use_baked_widened_i8() -> i64 ensures result == -3 { return #run init_neg(); }
fn use_baked_widened_u8() -> i64 ensures result == 250 { return #run init_u8_hi(); }
fn use_baked_i8_min() -> i64 ensures result == -128 { return #run init_i8_min(); }
fn use_baked_i64_min() -> i64 ensures result < 0 { return #run init_i64_min(); }
fn use_baked_u64_max() -> u64 ensures result > 1000 { return #run init_u64_max(); }
fn use_def_field() -> i64 ensures result >= 8 { return default<Config>().cap; }
fn use_def_scalar() -> i64 ensures result == 0 { return default<i64>(); }

fn main() {
    let a = make_def();
    let b = make_lit();
    let bf = make_buf();
    let bd = make_buf_def();
    let arr: i64[5] = [1, 2, 3, 4, 5];
    assert(a.cap == 16 && a.ok && a.bias == -3);
    assert(b.cap == 16 && b.ok && b.bias == -3);
    assert(bf.xs.len == 0 && bf.cap == 16 && bd.xs.len == 0 && bd.cap == 16);
    assert(use_baked_contract(arr[..]) == 16);
    assert(use_baked_widened_i8() == -3 && use_baked_widened_u8() == 250);
    assert(use_baked_i8_min() == -128 && use_baked_i64_min() < 0 && use_baked_u64_max() > 1000);
    assert(use_def_field() == 16 && use_def_scalar() == 0);
}
""";
    check(write_file(p_ok[..], src_ok), "2a: write ok");
    let r_chk = run_no_z3_cache(gbin, ["check", p_ok[..]]);
    check(r_chk.code == 0, str("2a: Z3 B_DEFAULT + B_BAKED goose check failed: ", r_chk.err[..])[..]);
    let r_ok = run_no_z3_cache(gbin, ["run", "--no-cache", p_ok[..]]);
    check(r_ok.code == 0, str("2a: Z3 B_DEFAULT + B_BAKED runtime run failed: ", r_ok.err[..])[..]);

    // 2b. Negative: `default<BadDefault>()` (both direct return & non-BindDest `.cap`) with violating `#run` default MUST fail Z3!
    let p_bdef = fs::join(dir, "z3_baked_bad_default.goose");
    let src_bdef = """
pure fn bad_cap() -> i64 = 3

sealed struct BadDefault invariant self.cap >= 8 {
    cap: i64 = #run bad_cap(),
}

fn bad_field() -> i64 { return default<BadDefault>().cap; }
fn main() { let _ = bad_field(); }
""";
    check(write_file(p_bdef[..], src_bdef), "2b: write bad default");
    let r_bdef = run_no_z3_cache(gbin, ["check", p_bdef[..]]);
    check(r_bdef.code != 0 && find(r_bdef.err[..], "invariant") >= 0,
          str("2b: default<BadDefault>().cap with cap=3 MUST fail sealed invariant in Z3: ", r_bdef.err[..])[..]);

    // 2c. Negative: false postcondition on `#run`-baked scalar MUST fail Z3!
    let p_bbk = fs::join(dir, "z3_baked_bad_post.goose");
    let src_bbk = """
pure fn init_cap() -> i64 = 16
fn bad_post() -> i64 ensures result == 99 { return #run init_cap(); }
fn main() { let _ = bad_post(); }
""";
    check(write_file(p_bbk[..], src_bbk), "2c: write bad post");
    let r_bbk = run_no_z3_cache(gbin, ["check", p_bbk[..]]);
    check(r_bbk.code != 0, "2c: false postcondition on B_BAKED scalar MUST fail Z3");
}

fn test_3_run_block_expr_and_format(gbin: const u8[:], dir: const u8[:]) {
    let p_blk = fs::join(dir, "run_block_expr.goose");
    let src_blk = """
import std, comptime;
pure fn base_ten() -> i64 = 10

const LUT: u32[4] = #run {
    var a: u32[4] = [0; 4];
    for i in 0..4 {
        a[i] = (i as! u32) * 10 + 1;
    }
    a
};

struct Table {
    vals: u32[4] = #run {
        var a: u32[4] = [0; 4];
        a[0] = 7;
        a[3] = 9;
        a
    },
    tag: i64 = #run {
        var s: i64 = 0;
        for i in 1..5 {
            s += i;
        }
        s
    },
}

struct PlainPair {
    a: i64 = 1,
    b: i64 = 2,
}

fn add_runtime(rt: i64) -> i64 {
    return #run base_ten() + rt;
}

fn main() {
    assert(LUT[0] == 1 && LUT[1] == 11 && LUT[2] == 21 && LUT[3] == 31);
    let t = Table {};
    assert(t.vals[0] == 7 && t.vals[1] == 0 && t.vals[3] == 9 && t.tag == 10);
    let x = #run {
        let a: i64 = 20;
        a + 20
    } + 2;
    assert(x == 42);
    assert(add_runtime(7) == 17);
    let spliced: i64 = #insert #run {
        emit("123");
    };
    assert(spliced == 123);
    // `#run { ... }` in `if` scrutinee, postfix `.a`/`[2]`, and nested `fn` inside `#run { ... }` (tests `ast.DropSince`)!
    var cond_ok = false;
    if #run {
        let p = PlainPair { a: 7 };
        p.a == 7
    } {
        cond_ok = true;
    }
    assert(cond_ok);
    let post_tag = #run {
        PlainPair { a: 10 }
    }.a;
    let post_idx = #run {
        var arr: u32[4] = [1, 11, 21, 31];
        arr
    }[2];
    let nested_v = #run {
        fn inc_local(v: i64) -> i64 { return v + 1; }
        inc_local(41)
    };
    assert(post_tag == 10 && post_idx == 21 && nested_v == 42);
}
""";
    check(write_file(p_blk[..], src_blk), "3: write run_block_expr.goose");
    let r_fmt = proc::run([gbin, "format", "--verify", p_blk[..]], ".", "", 30000);
    check(r_fmt.code == 0, str("3: goose format --verify failed on #run { ... }: ", r_fmt.err[..])[..]);
    let r_run = proc::run([gbin, "run", "--no-cache", p_blk[..]], ".", "", 60000);
    check(r_run.code == 0, str("3: #run { ... } runtime execution failed: ", r_run.err[..])[..]);
}

fn test_4_init_order_safe_baked(gbin: const u8[:], dir: const u8[:]) {
    let p_io = fs::join(dir, "init_order_baked.goose");
    // Put `#run` fields strictly BETWEEN `b` (idx 0) and `c` (idx 3) so `Rec { c: 30, b: 20 }`
    // MUST prove `InitOrderStoreSafe` + `InitOrderSafe` on both skipped `#run` defaults!
    let src_io = """
struct Rec {
    b: i64 = 1,
    a: i64 = #run {
        40 + 2
    },
    lut: u32[4] = #run {
        var t: u32[4] = [1, 2, 3, 4];
        t
    },
    c: i64 = 2,
}

fn main() {
    let r = Rec { c: 30, b: 20 };
    assert(r.a == 42 && r.lut[0] == 1 && r.lut[3] == 4 && r.b == 20 && r.c == 30);
}
""";
    check(write_file(p_io[..], src_io), "4: write init_order_baked.goose");
    let r_io = proc::run([gbin, "run", "--no-cache", p_io[..]], ".", "", 60000);
    check(r_io.code == 0, str("4: out-of-order named struct init skipping #run defaults failed: ", r_io.err[..])[..]);

    // 4b. Negative `InitOrderStoreSafe`: `#run` returning a growable `u32[>..]` (`const u32[:]`) into fixed `u32[4]`
    // traps if length != 4; `c: 30, b: 20` are pure so rejection depends SOLELY on `InitOrderStoreSafe` for `lut`!
    let p_ioneg = fs::join(dir, "init_order_baked_slice_neg.goose");
    let src_ioneg = """
pure fn make_dyn() -> u32[>..] {
    var v: u32[>..] = [];
    v.push(1);
    v.push(2);
    v.push(3);
    v.push(4);
    return v;
}

struct BadRec {
    b: i64 = 0,
    lut: u32[..4] = #run make_dyn(),
    c: i64 = 0,
}

fn main() {
    let r = BadRec { c: 30, b: 20 };
    assert(r.b == 20 && r.c == 30);
}
""";
    check(write_file(p_ioneg[..], src_ioneg), "4b: write init_order_baked_slice_neg.goose");
    let r_ioneg = run_no_z3_cache(gbin, ["check", p_ioneg[..]]);
    check(r_ioneg.code != 0 && find(r_ioneg.err[..], "field initializers must follow declaration order") >= 0,
          str("4b: out-of-order named init skipping trapping slice-to-array #run MUST fail declaration-order check: ", r_ioneg.err[..])[..]);
    // Also verify `BadRec` in declaration order DOES compile cleanly (proving `#run make_dyn()` itself is valid!).
    let p_iook = fs::join(dir, "init_order_baked_slice_ok.goose");
    let src_iook = """
pure fn make_dyn() -> u32[>..] {
    var v: u32[>..] = [];
    v.push(1);
    v.push(2);
    v.push(3);
    v.push(4);
    return v;
}

struct BadRec {
    b: i64 = 0,
    lut: u32[..4] = #run make_dyn(),
    c: i64 = 0,
}

fn main() {
    let r = BadRec { b: 20, c: 30 };
    assert(r.b == 20 && r.lut[3] == 4 && r.c == 30);
}
""";
    check(write_file(p_iook[..], src_iook), "4b-ok: write init_order_baked_slice_ok.goose");
    let r_iook = run_no_z3_cache(gbin, ["run", "--no-cache", p_iook[..]]);
    check(r_iook.code == 0, str("4b-ok: declaration-order slice-to-array #run failed: ", r_iook.err[..])[..]);
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_run_struct_sound", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let gbin = goose_bin();

    test_1_cas_shaderblob_soundness(gbin[..], tmp_dir[..]);
    test_2_z3_default_and_baked_scalars(gbin[..], tmp_dir[..]);
    test_3_run_block_expr_and_format(gbin[..], tmp_dir[..]);
    test_4_init_order_safe_baked(gbin[..], tmp_dir[..]);
    write_stdout("PHASE53C_RUN_STRUCT_SOUNDNESS_VERIFY: 4/4 PASS\n");
}
