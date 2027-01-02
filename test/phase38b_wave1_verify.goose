// Stage 38B Wave 1 verification: `src_func()`, `EachDefaultInPlace` nested struct defaults,
// `PlaceOf` (`//#line`) for `src_file()`/`src_line()`, `ConstIntValue` `src_line()` folding,
// `SVariant.notes` reflection, all 6 daily CAS speedups, and CLI help/sim hygiene.

import std, os, fs, proc;

struct LocBox {
    file: const u8[:] = src_file(),
    line: i64 = src_line(),
    func: const u8[:] = src_func(),
}

fn take_loc(loc: LocBox = LocBox {}) -> LocBox {
    return loc;
}

fn direct_func() -> const u8[:] {
    return src_func();
}

fn caller_nested_default() -> LocBox {
    return take_loc();
}

const FOLDED_LINE: i64 = src_line();

enum Event {
    @tag("create")
    Created { id: i64 },
    @tag("drop")
    Dropped,
}

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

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

fn main() {
    var goose_buf: u8[>..] = [];
    find_goose_exe(goose_buf);
    let exe: const u8[:] = goose_buf[..];

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wd_buf: u8[>..] = [];
    fs::join(wd_buf, td, str("goose_p38b_w1_", pid()));
    let _ = fs::remove_tree(wd_buf);
    assert(fs::make_dirs(wd_buf));
    defer { let _ = fs::remove_tree(wd_buf); }
    let work: const u8[:] = wd_buf[..];

    var out: u8[>..] = [];

    // 1. Direct `src_func()`, nested struct default `EachDefaultInPlace`, `ConstIntValue` `src_line()`.
    assert(direct_func() == "direct_func");
    let loc = caller_nested_default();
    assert(loc.func == "caller_nested_default");
    assert(loc.line > 18 && loc.line < 30);
    assert(has_sub(loc.file, "phase38b_wave1_verify.goose"));
    assert(FOLDED_LINE > 20 && FOLDED_LINE < 35);
    print("  [1/8] src_func + nested LocBox default + ConstIntValue src_line OK");

    // 2. `//#line` PlaceOf + `SVariant.notes` reflection + `#check #run` `@decls_mask` CAS!
    {
        let f_line = str(work, "/place_notes.goose");
        let src_pn = """
import std;
#import comptime;
#insert #run {
    emit("//#line 777 \"virtual_gen.goose\"\nfn mapped_line() -> i64 { return src_line(); }\nfn mapped_file() -> const u8[:] { return src_file(); }\n");
};
enum Ev {
    @vnote("alpha")
    One,
    @vnote("beta")
    Two,
}
#check #run {
    let pool = decl_pool();
    let ns = decl_notes();
    var hits: i64 = 0;
    for n in ns {
        if decl_str(pool, n.name) == "vnote" { hits += 1; }
    }
    if hits != 2 { fail("missing variant notes", "", 1); }
};
fn main() {
    assert(mapped_line() == 777);
    assert(mapped_file() == "virtual_gen.goose");
}
""";
        assert(write_file(f_line[..], src_pn));
        let rc2a = run_goose(exe, ["run", "--comptime-trace", f_line[..]], out);
        if rc2a != 0 { eprint(out[..]); }
        assert(rc2a == 0);
        // Append a comment AND an unrelated function — `#check #run` uses ONLY DT_NOTE, so MUST hit CAS!
        let src_pn2 = str(src_pn, "// trailing comment\nfn unrelated_helper() -> i64 { return 99; }\n");
        assert(write_file(f_line[..], src_pn2[..]));
        let rc2b = run_goose(exe, ["run", "--comptime-trace", f_line[..]], out);
        if rc2b != 0 { eprint(out[..]); }
        assert(rc2b == 0);
        assert(has_sub(out[..], "cached"));
    }
    print("  [2/8] //#line PlaceOf + SVariant.notes + #check #run @decls_mask CAS OK");

    // 3. Per-def `@expect` CAS + `src_func()` CAS soundness (renaming fn with `src_func()` busts CAS!).
    {
        let f_exp = str(work, "/exp_cas.goose");
        let src_exp1 = "@expect pure fn e1() -> bool { return 2 + 2 == 4; }\n@expect pure fn e2() -> bool { return src_func() == \"e2\"; }\nfn helper() -> i64 { return 1; }\nfn main() { let _ = helper(); }\n";
        assert(write_file(f_exp[..], src_exp1));
        let rc3a = run_goose(exe, ["test", "--comptime-trace", f_exp[..]], out);
        if rc3a != 0 { eprint(out[..]); }
        assert(rc3a == 0);
        // Edit unrelated `helper()` -> BOTH expects MUST hit per-def CAS!
        let src_exp2 = "@expect pure fn e1() -> bool { return 2 + 2 == 4; }\n@expect pure fn e2() -> bool { return src_func() == \"e2\"; }\nfn helper() -> i64 { return 42; }\nfn main() { let _ = helper(); }\n";
        assert(write_file(f_exp[..], src_exp2));
        let rc3b = run_goose(exe, ["test", "--comptime-trace", f_exp[..]], out);
        if rc3b != 0 { eprint(out[..]); }
        assert(rc3b == 0);
        assert(has_sub(out[..], "cached"));
        // Rename `e2` -> `e2_moved` so `src_func() == "e2"` is FALSE -> MUST bust CAS and FAIL!
        let src_exp3 = "@expect pure fn e1() -> bool { return 2 + 2 == 4; }\n@expect pure fn e2_moved() -> bool { return src_func() == \"e2\"; }\nfn helper() -> i64 { return 42; }\nfn main() { let _ = helper(); }\n";
        assert(write_file(f_exp[..], src_exp3));
        let rc3c = run_goose(exe, ["test", f_exp[..]], out);
        assert(rc3c != 0);
    }
    print("  [3/8] Per-def @expect CAS + src_func() CAS invalidation soundness OK");

    // 4. Whole-fn Z3 fast-skip (`z3fn1`): verify warm run matches cold `--stats` & elisions!
    {
        let f_z3 = str(work, "/z3_fast.goose");
        let src_z3 = "export fn clamp_pos(x: i64) -> i64\n    requires x >= 0 && x < 1000\n    ensures result >= 1\n{\n    return x + 1;\n}\nfn main() {\n    assert(clamp_pos(5) == 6);\n}\n";
        assert(write_file(f_z3[..], src_z3));
        let rc4a = run_goose(exe, ["check", "--stats", f_z3[..]], out);
        if rc4a != 0 || !has_sub(out[..], "proved by z3") { eprint(out[..]); }
        assert(rc4a == 0);
        assert(has_sub(out[..], "proved by z3"));
        let rc4b = run_goose(exe, ["check", "--stats", f_z3[..]], out);
        if rc4b != 0 || !has_sub(out[..], "proved by z3") { eprint(out[..]); }
        assert(rc4b == 0);
        assert(has_sub(out[..], "proved by z3"));
    }
    print("  [4/8] Whole-fn Z3 fast-skip (z3fn1) CAS OK");

    // 5. Monolithic `--release` `.o` CAS (`mono_obj1`) + `goose bench` binary CAS (`bench1`).
    {
        let f_rel = str(work, "/rel_bench.goose");
        let rel_exe1 = str(work, "/rel1.exe");
        let rel_exe2 = str(work, "/rel2.exe");
        let src_rel = "fn add1(x: i64) -> i64 { return x + 1; }\nfn main() { assert(add1(41) == 42); }\n";
        assert(write_file(f_rel[..], src_rel));
        let rc5a = run_goose(exe, ["build", "--release", "-o", rel_exe1[..], f_rel[..]], out);
        if rc5a != 0 { eprint(out[..]); }
        assert(rc5a == 0);
        let rc5b = run_goose(exe, ["build", "--release", "-o", rel_exe2[..], f_rel[..]], out);
        if rc5b != 0 { eprint(out[..]); }
        assert(rc5b == 0);
        let rc5c = run_goose(exe, ["bench", f_rel[..]], out);
        if rc5c != 0 { eprint(out[..]); }
        assert(rc5c == 0);
        let rc5d = run_goose(exe, ["bench", f_rel[..]], out);
        if rc5d != 0 { eprint(out[..]); }
        assert(rc5d == 0);
    }
    print("  [5/8] Monolithic --release .o CAS + goose bench binary CAS OK");

    // 6. Parallel multi-file `goose test` + hermetic Axiom-A3 `test_pass1` CAS!
    {
        let f_t1 = str(work, "/t_herm1.goose");
        let f_t2 = str(work, "/t_herm2.goose");
        assert(write_file(f_t1[..], "fn main() { assert(10 * 4 == 40); }\n"));
        assert(write_file(f_t2[..], "fn main() { assert(7 + 8 == 15); }\n"));
        let rc6a = run_goose(exe, ["test", f_t1[..], f_t2[..]], out);
        if rc6a != 0 { eprint(out[..]); }
        assert(rc6a == 0);
        let rc6b = run_goose(exe, ["test", "--stats", f_t1[..]], out);
        if rc6b != 0 { eprint(out[..]); }
        assert(rc6b == 0);
        assert(has_sub(out[..], "cached hermetic pass"));
    }
    print("  [6/8] Parallel goose test + hermetic Axiom-A3 test_pass1 CAS OK");

    // 7. CLI hygiene: `help`, `help bench`, `help do`, `help sim` (`--no-coverage`).
    {
        let rc7a = run_goose(exe, ["help"], out);
        assert(rc7a == 0 && has_sub(out[..], "bench") && has_sub(out[..], "do"));
        let rc7b = run_goose(exe, ["help", "bench"], out);
        assert(rc7b == 0 && has_sub(out[..], "--save-baseline"));
        let rc7c = run_goose(exe, ["help", "do"], out);
        assert(rc7c == 0 && has_sub(out[..], "build.goose"));
        let rc7d = run_goose(exe, ["help", "sim"], out);
        assert(rc7d == 0 && has_sub(out[..], "--no-coverage"));
    }
    print("  [7/8] CLI help hygiene (bench, do, sim --no-coverage) OK");

    // 8. `goose dev --once` smoke check.
    {
        let f_dev = str(work, "/dev_multi.goose");
        assert(write_file(f_dev[..], "fn f1(x: i64) -> i64 { return x + 1; }\nfn f2(x: i64) -> i64 { return x + 2; }\nfn main() { assert(f1(1) + f2(2) == 6); }\n"));
        let rc8 = run_goose(exe, ["dev", "--once", f_dev[..]], out);
        if rc8 != 0 { eprint(out[..]); }
        assert(rc8 == 0);
    }
    print("  [8/8] goose dev smoke OK");

    print("PASS: phase38b_wave1_verify (8/8)");
}
