// End-to-end tests for Step 10 (M5) features (`#platform script;` port of step10_features.py).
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

fn count_occ(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    var c:   i64 = 0;
    var pos: i64 = 0;
    while pos + needle.len <= hay.len {
        let idx = find(hay[pos..], needle);
        if idx < 0 { break; }
        c += 1;
        pos += idx + needle.len;
    }
    return c;
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_step10_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
var tr = test::begin();

// 1. Stage 3 `checks::fn_coverage` (`ct_insert_before`)
let cov_f = fs::join(tmp[..], "cov_test.goose");
let _ = write_file(cov_f[..], """
    #import checks;
    var cov_hits: i64 = 0;
    fn helper_a(x: i64) -> i64 { return x + 1; }
    fn helper_b(x: i64) -> i64 { return helper_a(x) * 2; }
    fn main() {
        let r = helper_b(3) + helper_a(4);
        assert(r == 13);
        print("hits=", cov_hits);
    }
    #check #run checks::fn_coverage("cov_hits");
    """);
let r1 = sh"${exe} run ${cov_f}".run();
test::check(tr, "step10_fn_coverage", r1.code == 0 && find(r1.out[..], "hits=3") >= 0);

// 2. Stage 3 `checks::trace_noted` (`ct_wrap_fn` on value + early return + void fns)
let trace_f = fs::join(tmp[..], "trace_test.goose");
let _ = write_file(trace_f[..], """
    #import checks;
    #trace
    fn compute(x: i64) -> i64 {
        if x < 0 { return -x; }
        return x * 10;
    }
    #trace
    fn ping() {
        print("inside-ping");
    }
    fn main() {
        let a = compute(-3);
        let b = compute(4);
        ping();
        print("res=", a, ",", b);
    }
    #check #run checks::trace_noted("trace");
    """);
let r2 = sh"${exe} run ${trace_f}".run();
test::check(tr, "step10_trace_noted",
            r2.code == 0 &&
            count_occ(r2.out[..], "[trace] enter compute") == 2 &&
            count_occ(r2.out[..], "[trace] exit compute") == 2 &&
            find(r2.out[..], "[trace] enter ping") >= 0 &&
            find(r2.out[..], "[trace] exit ping") >= 0 &&
            find(r2.out[..], "res=3,40") >= 0);

// 3. Stage 3 `checks::domain_mutant` (`ct_register_mutant`)
let mut_f = fs::join(tmp[..], "mutant_test.goose");
let _ = write_file(mut_f[..],
    "import os;\n#import checks;\nfn mutant_on(id: const u8[:]) -> bool {\n    var v: u8[>..] = [];\n    return env(\"GOOSE_MUTANT\", v) && v == id;\n}\nfn apply_fee(amount: i64) -> i64 { return amount - 5; }\nfn main() { assert(apply_fee(100) == 95); print(\"clean-ok\"); }\n#check #run checks::domain_mutant(\"apply_fee\", \"skip_fee\", \"mutant_on(\\\"skip_fee\\\")\", \"return amount;\");\n");
let r3a = sh"${exe} run ${mut_f}".env("GOOSE_MUTANT", "").run();
test::check(tr, "step10_domain_mutant_dormant", r3a.code == 0 && find(r3a.out[..], "clean-ok") >= 0);

let r3b = sh"${exe} run ${mut_f}".env("GOOSE_MUTANT", "skip_fee").run();
test::check(tr, "step10_domain_mutant_killed", r3b.code != 0);

// 4. `goose fix --codemod`: Stage 1 reflection -> SourceEdit -> `goose format`
let target_f = fs::join(tmp[..], "migrate_me.goose");
let _ = write_file(target_f[..],
    "#legacy\nfn old_add(a:i64,b:i64)->i64{\nreturn a+b;\n}\nfn main() {\n    print(old_add(2, 3));\n}\n");
let codemod_f = fs::join(tmp[..], "codemod.goose");
let _ = write_file(codemod_f[..],
    "import comptime;\nfn main() {\n    let pool = decl_pool();\n    let notes = decl_notes();\n    let fns = decl_fns();\n    let locs = decl_fn_locs();\n    for n in notes {\n        if decl_str(pool, n.name) != \"legacy\" { continue; }\n        let owner = decl_str(pool, n.owner);\n        for loc in locs {\n            if loc.fn_ >= 0 && loc.fn_ < fns.len && decl_str(pool, fns[loc.fn_].name) == owner {\n                if loc.line > 1 {\n                    ct_edit_lines(decl_str(pool, loc.file), loc.line - 1, loc.line - 1, \"// migrated from #legacy\\n\");\n                }\n            }\n        }\n    }\n}\n");

let r4a = sh"${exe} fix --check --codemod ${codemod_f} ${target_f}".run();
let orig_txt, _ = read_file(target_f[..]);
test::check(tr, "step10_fix_check_pending",
            r4a.code == 1 && find(str(r4a.out[..], r4a.err[..])[..], "would be modified") >= 0 &&
            find(orig_txt[..], "#legacy") >= 0);

let r4b = sh"${exe} fix --codemod ${codemod_f} ${target_f}".run();
let mig_txt, _ = read_file(target_f[..]);
test::check(tr, "step10_fix_apply_and_format",
            r4b.code == 0 &&
            find(mig_txt[..], "// migrated from #legacy") >= 0 &&
            !(mig_txt.len >= 7 && mig_txt[..7] == "#legacy") &&
            find(mig_txt[..], "\n#legacy\n") < 0 &&
            find(mig_txt[..], "fn old_add(a: i64, b: i64) -> i64") >= 0);

let r4c = sh"${exe} fix --check --codemod ${codemod_f} ${target_f}".run();
test::check(tr, "step10_fix_check_clean_after", r4c.code == 0);

let r4d = sh"${exe} run ${target_f}".run();
test::check(tr, "step10_fix_migrated_runs", r4d.code == 0 && find(r4d.out[..], "5") >= 0);

// 5. Overlapping SourceEdits must be rejected cleanly
let ov_f = fs::join(tmp[..], "overlap_codemod.goose");
let _ = write_file(ov_f[..], """
    import comptime;
    fn main() {
        let pool = decl_pool();
        let locs = decl_fn_locs();
        for loc in locs {
            if (loc.flags & FN_LOC_STDLIB) == 0 {
                let f = decl_str(pool, loc.file);
                ct_edit_bytes(f, 0, 10, "aaa");
                ct_edit_bytes(f, 5, 15, "bbb");
                break;
            }
        }
    }
    """);
let r5 = sh"${exe} fix --codemod ${ov_f} ${target_f}".run();
test::check(tr, "step10_fix_rejects_overlap",
            r5.code != 0 && find(str(r5.out[..], r5.err[..])[..], "overlapping edits") >= 0);

// 6. `goose fix --help`
let r6 = sh"${exe} fix --help".run();
test::check(tr, "step10_fix_help",
            r6.code == 0 && find(r6.out[..], "--codemod") >= 0 && find(r6.out[..], "--check") >= 0);

return test::finish(tr, "step10_features");
