// Phase 31A Verification Suite:
//   1. Strict `#`/`@`/`$` sigil hygiene (positive + compile-fail separation + line-1 `#!` vs shebang + `::` prefix)
//   2. `$` template control flow (`$for`, `$if`, `$else if`, `$else $if`, `$do { ... }`, `${=raw}`, `$$`/`$${`/`$$${`, EOF `$do`, header `'{'`, negative diagnostics)
//   3. Goose §7.1 untyped polymorphic parameters (`fn bump(x, by: i64)`) restored
//   4. Observable unbounded comptime (`--comptime-trace`, `comptime::progress` 2/3-arg, `par for` TLS call-depth guard)
//   5. Cached native `--release` `#comptime(native)` + `#budget(...)` + `--comptime-opt` + `checkpoint_dir()` + `comptime::fail` + budget validation
import std, os, fs, proc, test, html, template;

struct Box { v: i64 }
fn bump(x, by: i64) { x.v += by; }

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true }
    if hay.len < needle.len { return false }
    for i in 0..hay.len - needle.len + 1 {
        if hay[i..i + needle.len] == needle { return true }
    }
    return false
}

fn find_exe() -> u8[>..] {
    let a = args()
    for i in 1..a.len {
        if a[i] == "--exe" && i + 1 < a.len { return str(a[i + 1]) }
    }
    if a.len > 1 { return str(a[1]) }
    return str("build_win/goose.exe")
}

fn main() {
    var r = test::begin(20261213)
    let exe = find_exe()
    let exe_s: const u8[:] = exe[..]

    let tmp = str(".work/phase31a_tmp_", time_ns())
    assert(fs::make_dirs(tmp[..]))

    // 1. Strict `#` vs `@` sigil separation (positive + compile-fail guards + line-1 `#!` vs shebang + `::` prefix)
    var p_ok: u8[>..] = []
    fs::join(p_ok, tmp, "sigil_ok.goose")
    assert(write_file(p_ok, """
#!.{ l1: 1 }
#hot
#inline(always)
pure fn fast_add(a: i64, b: i64) -> i64 = a + b
@monoid(0)
@associative
pure fn m_add(a: u64, b: u64) -> u64 = a + b
fn main() { print(fast_add(2, 3), " ", m_add(4, 5)); }
"""))
    var o1: u8[>..] = []
    var e1: u8[>..] = []
    let rc1 = proc::run_args([exe_s, "run", p_ok[..]], o1, e1)

    var p_l1_named: u8[>..] = []
    fs::join(p_l1_named, tmp, "l1_named.goose")
    assert(write_file(p_l1_named, """
#!web_tag(1)
pure fn web_tag(x: i64) -> i64 = x
fn main() { print("L1_NAMED_OK"); }
"""))
    var ol1: u8[>..] = []
    var el1: u8[>..] = []
    let rcl1 = proc::run_args([exe_s, "run", "--no-z3", p_l1_named[..]], ol1, el1)

    var p_shebang: u8[>..] = []
    fs::join(p_shebang, tmp, "shebang_ok.goose")
    assert(write_file(p_shebang, """
#!/usr/bin/env -S goose run
fn main() { print("SHEBANG_OK"); }
"""))
    var osb: u8[>..] = []
    var esb: u8[>..] = []
    let rcsb = proc::run_args([exe_s, "run", "--no-z3", p_shebang[..]], osb, esb)

    var bad_cases: (const u8[:])[6] = [
        "@hot\nfn f(x: i64) -> i64 = x\nfn main() { print(f(1)); }\n",
        "@::hot\nfn f(x: i64) -> i64 = x\nfn main() { print(f(1)); }\n",
        "@web::get(\"/x\")\nfn f() {}\nfn main() {}\n",
        "@gpu::kernel(256)\nfn f() {}\nfn main() {}\n",
        "#monoid(0)\npure fn f(a: u64, b: u64) -> u64 = a + b\nfn main() { print(f(1, 2)); }\n",
        "#must_use\nfn f() -> i64 = 1\nfn main() { let _ = f(); }\n",
    ]
    var bad_want: (const u8[:])[6] = [
        "must use `#` sigil",
        "must use `#` sigil",
        "must use `#` sigil",
        "must use `#` sigil",
        "must use `@` sigil",
        "must use `@` sigil",
    ]
    var all_bad_ok = true
    var bad_diag: u8[>..] = []
    for bi in 0..6 {
        var pb: u8[>..] = []
        fs::join(pb, tmp, str("bad_sigil_", bi, ".goose")[..])
        assert(write_file(pb, bad_cases[bi]))
        var ob: u8[>..] = []
        var eb: u8[>..] = []
        let rcb = proc::run_args([exe_s, "check", "--no-z3", pb[..]], ob, eb)
        if rcb == 0 || !has_str(eb, bad_want[bi]) {
            all_bad_ok = false
            format(bad_diag, " [", bi, ":rc=", rcb, ":", eb, "]")
        }
    }

    test::check(r, "1_strict_hash_vs_at_sigils_and_shebang",
                rc1 == 0 && has_str(o1, "5 9") &&
                rcl1 == 0 && has_str(ol1, "L1_NAMED_OK") &&
                rcsb == 0 && has_str(osb, "SHEBANG_OK") &&
                all_bad_ok,
                str("rc1=", rc1, " o1=", o1, " e1=", e1, " rcl1=", rcl1, " el1=", el1, " rcsb=", rcsb, " bad=", bad_diag))

    // 2. `$` template control flow + `${=raw}` + `$$`/`$${`/`$$${` + `$do` after `${hole}\n` + EOF `$do` + brace in header + negative diagnostics
    var out_h: u8[>..] = []
    {
        let w .= out_h
        let raw_b = "<b>raw</b>"
        let esc_b = "<a>"
        let ch: u8 = '{'
        #html"""<div style="color:#fff">$for i in 0..3 {$do { let k = i + 1 }$if k == 1 {[1:${esc_b}]}$else if k == 2 {[mid:${=raw_b}]}$else $if ch == '{' {[3:${esc_b}]}$else {[no]}} $100 $(jQ) $$for @if $${x} $$${y}</div>"""
    }
    var out_t: u8[>..] = []
    {
        let w .= out_t
        let a: i64 = 5
        #template"""
${a}
    $do { let b = a + 1 }
${b}
    $do { let _ = b }
"""
    }
    var p_tbad1: u8[>..] = []
    fs::join(p_tbad1, tmp, "tpl_bad_empty_raw.goose")
    assert(write_file(p_tbad1, "import html;\nfn main() { var w: u8[>..] = []; #html\"\"\"$${=   }\"\"\"; }\n"))
    var otb1: u8[>..] = []
    var etb1: u8[>..] = []
    let rctb1 = proc::run_args([exe_s, "check", "--no-z3", p_tbad1[..]], otb1, etb1)

    var p_tbad2: u8[>..] = []
    fs::join(p_tbad2, tmp, "tpl_bad_unclosed.goose")
    assert(write_file(p_tbad2, "import template;\nfn main() { var w: u8[>..] = []; #template\"\"\"$for i in 0..2 { hi\"\"\"; }\n"))
    var otb2: u8[>..] = []
    var etb2: u8[>..] = []
    let rctb2 = proc::run_args([exe_s, "check", "--no-z3", p_tbad2[..]], otb2, etb2)

    test::check(r, "2_dollar_templates_and_zero_conflicts",
                out_h[..] == "<div style=\"color:#fff\">[1:&lt;a&gt;][mid:<b>raw</b>][3:&lt;a&gt;] $100 $(jQ) $for @if $${x} $$${y}</div>" &&
                out_t[..] == "5\n6\n" &&
                rctb1 != 0 && has_str(etb1, "empty $${=...}") &&
                rctb2 != 0 && has_str(etb2, "unclosed $for/$if"),
                str("h=[", out_h, "] t=[", out_t, "] tb1=", rctb1, ":", etb1, " tb2=", rctb2, ":", etb2))

    // 3. Goose §7.1 untyped polymorphic parameters (`fn bump(x, by: i64)`)
    var bx = Box { v: 21 }
    bump(&bx, 21)
    test::check(r, "3_untyped_polymorphic_params_sec7_1",
                bx.v == 42,
                str("bx.v=", bx.v))

    // 4. Observable comptime: `--comptime-trace` + `progress` (2 & 3 args) + `par for` TLS `ct_depth` + recursion guard
    var p_gen: u8[>..] = []
    fs::join(p_gen, tmp, "ct_obs_gen.goose")
    assert(write_file(p_gen, """
import std, comptime;
fn helper(v: i64) -> i64 { return v * 2; }
fn gen_prog() {
    progress("phase31a_job", 1);
    var arr: i64[64] = [0; 64];
    par for i in 0..64 { arr[i] = helper(i); }
    var sum: i64 = 0;
    for i in 0..64 { sum += arr[i]; }
    progress("phase31a_job", 2, 2);
    emit(str("const CT_OBS_OK: i64 = ", sum, ";\n"));
}
recursive fn inf_rec(n: i64) -> i64 {
    if n < 0 { return 0; }
    return 1 + inf_rec(n + 1);
}
fn gen_rec() {
    let v = inf_rec(0);
    emit(str("const REC_V: i64 = ", v, ";\n"));
}
"""))
    var p_obs: u8[>..] = []
    fs::join(p_obs, tmp, "ct_obs_main.goose")
    assert(write_file(p_obs, """
#import .ct_obs_gen;
#insert #run gen_prog();
fn main() { print(CT_OBS_OK); }
"""))
    var oo: u8[>..] = []
    var eo: u8[>..] = []
    let rco = proc::run_args([exe_s, "run", "--no-z3", "--comptime-trace", p_obs[..]], oo, eo)

    var p_rec: u8[>..] = []
    fs::join(p_rec, tmp, "ct_rec_main.goose")
    assert(write_file(p_rec, """
#import .ct_obs_gen;
#insert #run gen_rec();
fn main() { print(REC_V); }
"""))
    var orr: u8[>..] = []
    var err: u8[>..] = []
    let rcr = proc::run_args([exe_s, "check", "--no-z3", "--comptime-stack-depth", "64", p_rec[..]], orr, err)

    test::check(r, "4_observable_comptime_progress_and_recursion_guard",
                rco == 0 && has_str(oo, "4032") &&
                has_str(eo, "[comptime] start:") && has_str(eo, "phase31a_job: 2/2") && has_str(eo, "[comptime] done:") &&
                rcr != 0 && has_str(err, "infinite comptime recursion detected"),
                str("rco=", rco, " oo=", oo, " eo=", eo, " | rcr=", rcr, " err=", err))

    // 5. `#comptime(native)` + `#budget(...)` + `--comptime-opt` + `checkpoint_dir()` + `comptime::fail` + budget validation
    var p_nchk: u8[>..] = []
    fs::join(p_nchk, tmp, "native_chk.goose")
    assert(write_file(p_nchk, """
import std, comptime;
fn run_native_check() {
    let pool = decl_pool();
    let fns = decl_fns();
    let ckpt = checkpoint_dir();
    if ckpt.len == 0 { fail("missing GOOSE_CT_CKPT_DIR", "native_chk.goose", 6); }
    progress("native_scan", fns.len, fns.len);
    var found = false;
    for f in fns {
        if decl_str(pool, f.name) == "target_fn" { found = true; }
    }
    if !found { check_error("native_app.goose", 1, "missing target_fn"); }
}
fn run_native_fail_direct() {
    fail("direct_native_fail", "native_chk.goose", 15);
}
"""))
    var p_napp: u8[>..] = []
    fs::join(p_napp, tmp, "native_app.goose")
    assert(write_file(p_napp, """
#import .native_chk;
fn target_fn() -> i64 = 123
#comptime(native)
#budget(unlimited)
#check #run run_native_check();
fn main() { print(target_fn()); }
"""))
    var on1: u8[>..] = []
    var en1: u8[>..] = []
    let rcn1 = proc::run_args([exe_s, "run", "--no-z3", "--comptime-trace", p_napp[..]], on1, en1)
    // Second run hits checkcache (instant).
    var on2: u8[>..] = []
    var en2: u8[>..] = []
    let rcn2 = proc::run_args([exe_s, "run", "--no-z3", p_napp[..]], on2, en2)

    // `--comptime-opt` promotes plain `#check #run` to native tier without `#comptime(native)` note.
    var p_nopt: u8[>..] = []
    fs::join(p_nopt, tmp, "native_opt_app.goose")
    assert(write_file(p_nopt, """
#import .native_chk;
fn target_fn() -> i64 = 456
#check #run run_native_check();
fn main() { print(target_fn()); }
"""))
    var ono: u8[>..] = []
    var eno: u8[>..] = []
    let rcno = proc::run_args([exe_s, "run", "--no-z3", "--comptime-opt", p_nopt[..]], ono, eno)

    // Negative native check via `check_error` AND via direct `comptime::fail`.
    var p_nfail: u8[>..] = []
    fs::join(p_nfail, tmp, "native_fail.goose")
    assert(write_file(p_nfail, """
#import .native_chk;
fn other_fn() -> i64 = 1
#comptime(native)
#check #run run_native_check();
fn main() { print(other_fn()); }
"""))
    var onf: u8[>..] = []
    var enf: u8[>..] = []
    let rcnf = proc::run_args([exe_s, "check", "--no-z3", p_nfail[..]], onf, enf)

    var p_ndf: u8[>..] = []
    fs::join(p_ndf, tmp, "native_direct_fail.goose")
    assert(write_file(p_ndf, """
#import .native_chk;
#comptime(native)
#check #run run_native_fail_direct();
fn main() {}
"""))
    var ondf: u8[>..] = []
    var endf: u8[>..] = []
    let rcndf = proc::run_args([exe_s, "check", "--no-z3", p_ndf[..]], ondf, endf)

    // Invalid `#budget(time = -5s)` is rejected cleanly at compile time (never silently unlimited).
    var p_bbud: u8[>..] = []
    fs::join(p_bbud, tmp, "bad_budget.goose")
    assert(write_file(p_bbud, """
#import .native_chk;
#budget(time = -5s)
#check #run run_native_check();
fn main() {}
"""))
    var obb: u8[>..] = []
    var ebb: u8[>..] = []
    let rcbb = proc::run_args([exe_s, "check", "--no-z3", p_bbud[..]], obb, ebb)

    test::check(r, "5_comptime_native_check_tier_and_cache",
                rcn1 == 0 && has_str(on1, "123") && has_str(en1, "native_scan:") &&
                rcn2 == 0 && has_str(on2, "123") &&
                rcno == 0 && has_str(ono, "456") &&
                rcnf != 0 && has_str(enf, "missing target_fn") &&
                rcndf != 0 && has_str(endf, "direct_native_fail") &&
                rcbb != 0 && has_str(ebb, "invalid #budget time"),
                str("rcn1=", rcn1, " en1=", en1, " rcno=", rcno, " eno=", eno,
                    " rcnf=", rcnf, " enf=", enf, " rcndf=", rcndf, " endf=", endf, " rcbb=", rcbb, " ebb=", ebb))

    let _ = fs::remove_tree(tmp[..])
    let code = test::finish(r, "phase31a_verify")
    if code != 0 { exit(code) }
}
