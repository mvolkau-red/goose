// Goose port of test/step7_features.py using `#platform script;` + `sh"..."` + `test`.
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

let tbase = temp_dir() ? 1;
let tmp = fs::join(tbase[..], "gs_step7_${pid()}");
let _ = make_dir(tmp[..]);
var tr = test::begin();

// 1. --audit-policy: allow stdlib externs, reject user extern
let pol = fs::join(tmp[..], "audit.policy");
let _ = write_file(pol[..], "allow-extern stdlib\ndeny-extern *\n");

let good_cap = fs::join(tmp[..], "good_cap.goose");
let _ = write_file(good_cap[..], """
    import std, cap;
    fn main() {
        var r = cap::root();
        var clk = cap::sub_clock(r, true);
        cap::clock_advance_ms(clk, 25);
        assert(cap::clock_now_ms(clk) == 25);
        var rng = cap::sub_rng(r, 42);
        let a = cap::rng_u64(rng);
        var rng2 = cap::sub_rng(r, 42);
        assert(a == cap::rng_u64(rng2));
        print("cap-ok");
    }
    """);
let r1 = sh"${exe} run --audit-policy ${pol} ${good_cap}".run();
test::check(tr, "step7_audit_policy_cap_pass", r1.code == 0 && find(r1.out[..], "cap-ok") >= 0);

let bad_ext = fs::join(tmp[..], "bad_ext.goose");
let _ = write_file(bad_ext[..], """
    extern fn my_puts(s: const u8[:]) = "puts";
    fn main() { my_puts("hi"); }
    """);
let r2 = sh"${exe} check --audit-policy ${pol} ${bad_ext}".run();
test::check(tr, "step7_audit_policy_rejects_extern",
            r2.code != 0 && (find(r2.err[..], "audit-policy") >= 0 || find(r2.out[..], "audit-policy") >= 0));

// 2. #import_dir Tier-2 #run capability under --comptime-strict
let ddir = fs::join(tmp[..], "data");
let _ = make_dir(ddir[..]);
let _ = write_file(fs::join(ddir[..], "msg.txt")[..], "from-dir");
let g_mod = fs::join(tmp[..], "dirgen.goose");
let _ = write_file(g_mod[..], """
    import std, os, comptime;
    fn gen() {
        let s, ok = read_file("data/msg.txt");
        if !ok { abort("missing"); }
        emit(str("const MSG: const u8[:] = \"", trim(s[..]), "\";\n"));
    }
    """);
let dir_main = fs::join(tmp[..], "dir_main.goose");
let _ = write_file(dir_main[..], """
    import std;
    #import .dirgen;
    #import_dir "data";
    #insert #run gen();
    fn main() { print(MSG); }
    """);
let r3 = sh"${exe} run --comptime-strict ${dir_main}".run();
test::check(tr, "step7_import_dir_strict", r3.code == 0 && find(r3.out[..], "from-dir") >= 0);

// 3. Top-level `expect` + `--expects`
let exp_f = fs::join(tmp[..], "exp.goose");
let _ = write_file(exp_f[..], """
    pure fn dbl(x: i64) -> i64 { return x * 2; }
    expect dbl(21) == 42;
    fn main() { print("exp-ok"); }
    """);
let r4 = sh"${exe} run --expects ${exp_f}".run();
test::check(tr, "step7_expect_pass", r4.code == 0 && find(r4.out[..], "exp-ok") >= 0);

// 4. `tools/tla/tlc.goose --selftest`
let r5 = sh"${exe} run tools/tla/tlc.goose -- --selftest".run();
test::check(tr, "step7_tlc_selftest", r5.code == 0);

return test::finish(tr, "step7_goose");
