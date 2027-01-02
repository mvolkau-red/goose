// Phase 29B verification suite:
//   1. Resident incremental dev compiler (`goose dev --bench-edit`) on multi-file app
//      (body-only edit -> incremental=yes; signature change -> incremental=no fallback)
//   2. Resident incremental dev compiler on real multi-module `tools/tla/tlc.goose`
//      (verifies MergeSpecs sinfo alignment & `#check` compatibility)
//   3. Single-ref body borrow (`MarkSingleRefFunctions`) correctness across generics,
//      recursion, `const for`, nested closures, and `#run` comptime sub-compiles
//   4. `--stats` stage timing & peak RSS reporting on `--fast --no-z3`
#platform script;
import test;

var exe: u8[>..] = [];
exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" });
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--exe" && ai + 1 < args.len {
        exe.clear(); exe.append(args[ai + 1]); ai += 2;
    } else {
        ai += 1;
    }
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_p29b_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
var tr = test::begin();

// 1. Multi-file resident dev compiler test (body-only incremental + sig fallback)
let helper_f = fs::join(tmp[..], "helper.goose");
let _ = write_file(helper_f[..], """
    import std;
    fn compute(x: i64) -> i64 {
        let y = x + 1;
        return y * 2;
    }
    fn greet(name: const u8[:]) -> i64 {
        return name.len;
    }
    """);
let app_f = fs::join(tmp[..], "app.goose");
let _ = write_file(app_f[..], """
    import std, helper;
    fn main() {
        let v = compute(20) + greet("goose");
        print(v);
    }
    """);
let r_dev_app = sh"${exe} dev --bench-edit ${helper_f} ${app_f}".run();
let out_app = str(r_dev_app.out[..], "\n", r_dev_app.err[..]);
test::check(tr, "p29b_dev_multifile_incremental_and_fallback",
            r_dev_app.code == 0 &&
            find(out_app[..], "incremental=yes") >= 0 &&
            find(out_app[..], "sig_fallback=") >= 0 &&
            find(out_app[..], "incremental=no") >= 0);

// 2. Real multi-module program (`tools/tla/tlc.goose`) resident incremental edit
let r_dev_tlc = sh"${exe} dev --bench-edit tools/tla/tlc.goose tools/tla/tlc.goose".run();
let out_tlc = str(r_dev_tlc.out[..], "\n", r_dev_tlc.err[..]);
test::check(tr, "p29b_dev_tlc_incremental_and_fallback",
            r_dev_tlc.code == 0 &&
            find(out_tlc[..], "incremental=yes") >= 0 &&
            find(out_tlc[..], "incremental=no") >= 0);

// 3. Single-ref body borrow + `#run` skip_unreached correctness across generics, recursion, const for, closures
let gen_f = fs::join(tmp[..], "gen29b.goose");
let _ = write_file(gen_f[..], "import comptime;\nfn gen_const() {\n    emit(\"const BAKED_P29B: i64 = 123;\\n\");\n}\n");
let borrow_f = fs::join(tmp[..], "borrow_test.goose");
let _ = write_file(borrow_f[..], """
    import std;
    #import .gen29b;
    #insert #run gen_const();
    fn add_one<T>(x: T) -> T { return x + 1; }
    recursive fn fact(n: i64) -> i64 {
        if n <= 1 { return 1; }
        return n * fact(n - 1);
    }
    fn single_helper(a: i64) -> i64 {
        var acc: i64 = a;
        const for <N> in [1, 2, 3] {
            acc += N;
        }
        return acc;
    }
    fn outer_closure(base: i64) -> i64 {
        fn add_base(x: i64) -> i64 { return base + x; }
        return add_base(5) + add_base(7);
    }
    fn main() {
        let a = add_one(10) + add_one(20 as i32) as i64;
        let b = fact(5);
        let c = single_helper(100);
        let d = outer_closure(3);
        assert(BAKED_P29B == 123);
        assert(a == 32);
        assert(b == 120);
        assert(c == 106);
        assert(d == 18);
        print("p29b-borrow-ok ", a + b + c + d + BAKED_P29B);
    }
    """);
let r_borrow = sh"${exe} run --fast --no-z3 ${borrow_f}".run();
test::check(tr, "p29b_single_ref_borrow_and_comptime",
            r_borrow.code == 0 && find(r_borrow.out[..], "p29b-borrow-ok 399") >= 0);

// 4. `--stats` reports per-stage timings & peak RSS cleanly
let bin_out = fs::join(tmp[..], if TARGET_OS == "windows" { "t.exe" } else { "t" });
let r_tel = sh"${exe} build --fast --no-z3 --stats -o ${bin_out} ${borrow_f}".run();
let tel_all = str(r_tel.out[..], "\n", r_tel.err[..]);
test::check(tr, "p29b_stats_output",
            r_tel.code == 0 &&
            find(tel_all[..], "stages:") >= 0 &&
            find(tel_all[..], "parse=") >= 0 &&
            find(tel_all[..], "tc=") >= 0 &&
            find(tel_all[..], "rss=") >= 0);

return test::finish(tr, "phase29b_verify");
