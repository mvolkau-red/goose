// Phase 54A (`54A-UNIVERSAL-LINEMAP-TARGETING`) Verification Suite:
//   T1. Universal `//#line N "file"` on regular `.goose` files + `#insert #run` non-regression:
//       - compile error text (`MySpec.tla:100: error:`),
//       - `--diagnostics json` (`"file":"MySpec.tla"`, `"line":100`, backslash path escaping, & physical `fixes`),
//       - runtime `src_file()` & `src_line()` + `assert(false)` panic remap under BOTH TinyCC JIT (`goose run`)
//         AND real Clang/GCC native build (`goose build -o`),
//       - `#insert #run` with `//#line` preserves `"in the text emitted by the #run at "` + `"generated": true`.
//   T2. Line-1 directive + multi-directive offset arithmetic (`+2`) + fail-closed malformed directives ignored.
//   T3. `#if INT64_MIN` boundary (`#if -9223372036854775808 < 0` + `const MIN` PASS; overflow negs FAIL with `error:`).
//   T4. `tools/tla/tla2goose.goose` E2E (`--contracts`, `--lift`, `--lift-sm`, `--lift-gpu`) emits exact
//       `//#line N "<spec>.tla"` lines matching `MiniCnt.tla` and compiles cleanly under `goose check`.
//   T5. `docs/targeting_gfork.md` exists & `<= 140` lines; `docs/agents.md <= 110` lines.
import std, os, fs, proc, json, test;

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

fn count_lines(buf: const u8[:]) -> i64 {
    if buf.len == 0 { return 0; }
    var n: i64 = 0;
    for b in buf { if b == '\n' { n += 1; } }
    if buf[buf.len - 1] != '\n' { n += 1; }
    return n;
}

fn has_linemap_line(buf: const u8[:], line_no: i64, suffix: const u8[:]) -> bool {
    let prefix = str("//#line ", line_no, " \"");
    var pos: i64 = 0;
    while pos < buf.len {
        let rel = find(buf[pos..], prefix[..]);
        if rel < 0 { return false; }
        let s = pos + rel;
        var e = s;
        while e < buf.len && buf[e] != '\n' { e += 1; }
        if find(buf[s..e], suffix) >= 0 { return true; }
        pos = e + 1;
    }
    return false;
}

fn main() {
    var st = test::begin();
    let gbin = get_goose_bin();
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let root = str(td[..], "/gfork_54a_lm_", pid(), "_", clock_ns());
    assert(fs::make_dirs(root[..]));
    defer { let _ = fs::remove_tree(root[..]); }
    let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    // ---- T1: Universal `//#line` on regular `.goose` files + `#insert #run` + physical `fixes` ----
    {
        let p_err = str(root[..], "/t1_err.goose");
        let src_err = """
fn ok_fn() -> i64 { return 1; }
//#line 99 "MySpec.tla"
fn bad_fn() -> i64 {
    let x: i64 = "not_an_int";
    return x;
}
fn main() { let _ = ok_fn() + bad_fn(); }
""";
        assert(write_file(p_err[..], src_err));
        var out: u8[>..] = [];
        var a1: (const u8[:])[2] = ["check", p_err[..]];
        let rc_txt = run_g(gbin[..], a1[..], out);
        test::check(st, "T1a_text_diag_remapped",
                    rc_txt != 0 && find(out[..], "MySpec.tla:100: error:") >= 0, out[..]);

        var o_json: u8[>..] = [];
        var a2: (const u8[:])[4] = ["check", "--diagnostics", "json", p_err[..]];
        let rc_js = run_g(gbin[..], a2[..], o_json);
        var jt = json::JsonTape {};
        let j_ok = json::tape_parse(o_json[..], jt);
        test::check(st, "T1b_json_diag_remapped",
                    rc_js != 0 && j_ok &&
                    find(o_json[..], "\"file\": \"MySpec.tla\"") >= 0 &&
                    find(o_json[..], "\"line\": 100") >= 0, o_json[..]);

        // Backslash Windows path inside `//#line` MUST be properly JSON-escaped in `--diagnostics json`!
        let p_win = str(root[..], "/t1_winpath.goose");
        let src_win = "//#line 77 \"C:\\specs\\Raft.tla\"\nfn bad() -> i64 { return \"oops\"; }\nfn main() { let _ = bad(); }\n";
        assert(write_file(p_win[..], src_win));
        var o_wj: u8[>..] = [];
        var a2b: (const u8[:])[4] = ["check", "--diagnostics", "json", p_win[..]];
        let rc_wj = run_g(gbin[..], a2b[..], o_wj);
        var jt2 = json::JsonTape {};
        let j_ok2 = json::tape_parse(o_wj[..], jt2);
        test::check(st, "T1c_json_backslash_path_escaped",
                    rc_wj != 0 && j_ok2 &&
                    find(o_wj[..], "\"file\": \"C:\\\\specs\\\\Raft.tla\"") >= 0 &&
                    find(o_wj[..], "\"line\": 77") >= 0, o_wj[..]);

        // Runtime `src_file()` & `src_line()` on BOTH TinyCC JIT (`goose run`) AND Clang/GCC (`goose build`)!
        let p_rt = str(root[..], "/t1_rt.goose");
        let src_rt = """
import std;
fn main() {
//#line 200 "VirtModel.tla"
    let f = src_file();
    let l = src_line();
    print(f, ":", l, "\n");
}
""";
        assert(write_file(p_rt[..], src_rt));
        var o_rt1: u8[>..] = [];
        var a3a: (const u8[:])[3] = ["run", "--no-cache", p_rt[..]];
        let rc_rt1 = run_g(gbin[..], a3a[..], o_rt1);
        let exe_rt = str(root[..], "/t1_rt_cc", exe_ext);
        var o_rtb: u8[>..] = [];
        var a3b: (const u8[:])[5] = ["build", "--no-cache", "-o", exe_rt[..], p_rt[..]];
        let rc_rtb = run_g(gbin[..], a3b[..], o_rtb);
        var av_rt: (const u8[:])[1] = [exe_rt[..]];
        let r_rt2 = proc::run(av_rt[..]);
        test::check(st, "T1d_runtime_src_file_line_tcc_and_cc",
                    rc_rt1 == 0 && find(o_rt1[..], "VirtModel.tla:201") >= 0 &&
                    rc_rtb == 0 && r_rt2.code == 0 && find(r_rt2.out[..], "VirtModel.tla:201") >= 0,
                    str("tcc=", o_rt1[..], " cc_bld=", o_rtb[..], " cc_out=", r_rt2.out[..]));

        // Runtime `assert(false)` panic backtrace remap on BOTH TinyCC JIT (`goose run`) AND Clang/GCC (`goose build`)!
        let p_pan = str(root[..], "/t1_panic.goose");
        let src_pan = """
import os;
fn main() {
    let n = arg_count();
//#line 350 "PanicOrigin.tla"
    assert(n < 0);
}
""";
        assert(write_file(p_pan[..], src_pan));
        var o_p1: u8[>..] = [];
        var a4a: (const u8[:])[3] = ["run", "--no-cache", p_pan[..]];
        let rc_p1 = run_g(gbin[..], a4a[..], o_p1);
        let exe_pan = str(root[..], "/t1_pan_cc", exe_ext);
        var o_pb: u8[>..] = [];
        var a4b: (const u8[:])[5] = ["build", "--no-cache", "-o", exe_pan[..], p_pan[..]];
        let rc_pb = run_g(gbin[..], a4b[..], o_pb);
        var av_pan: (const u8[:])[1] = [exe_pan[..]];
        let r_p2 = proc::run(av_pan[..]);
        var p2_all: u8[>..] = [];
        p2_all.append(r_p2.out[..]);
        p2_all.append(r_p2.err[..]);
        test::check(st, "T1e_panic_backtrace_remapped_tcc_and_cc",
                    rc_p1 != 0 && find(o_p1[..], "PanicOrigin.tla:350") >= 0 &&
                    rc_pb == 0 && r_p2.code != 0 && find(p2_all[..], "PanicOrigin.tla:350") >= 0,
                    str("tcc=", o_p1[..], " cc_bld=", o_pb[..], " cc_run=", p2_all[..]));

        // `#insert #run` non-regression: mapped location + `#run` chain + `"generated": true` in JSON!
        let lib_dir = str(root[..], "/lib");
        assert(fs::make_dirs(lib_dir[..]));
        let p_gen = str(lib_dir[..], "/gen_ir.goose");
        assert(write_file(p_gen[..], "import comptime;\nfn gen_bad() {\n    emit(\"//#line 61 \\\"GenDsl.tla\\\"\\nfn bad_ir() -> i64 { return \\\"bad\\\"; }\\n\");\n}\n"));
        let p_ir = str(root[..], "/t1_ir.goose");
        let src_ir = "import std;\n#import .lib.gen_ir;\n#insert #run gen_bad();\nfn main() { let _ = bad_ir(); }\n";
        assert(write_file(p_ir[..], src_ir));
        var o_ir: u8[>..] = [];
        var a5: (const u8[:])[4] = ["check", "--diagnostics", "json", p_ir[..]];
        let rc_ir = run_g(gbin[..], a5[..], o_ir);
        var jt_ir = json::JsonTape {};
        let j_ir = json::tape_parse(o_ir[..], jt_ir);
        test::check(st, "T1f_insert_run_linemap_nonregression",
                    rc_ir != 0 && j_ir &&
                    find(o_ir[..], "\"file\": \"GenDsl.tla\"") >= 0 &&
                    find(o_ir[..], "\"line\": 61") >= 0 &&
                    find(o_ir[..], "\"generated\": true") >= 0 &&
                    find(o_ir[..], "in the text emitted by the #run at ") >= 0, o_ir[..]);

        // `d.fixes` in `--diagnostics json` MUST stay anchored to the physical `.goose` file (never `MySpec.tla`)!
        let p_fx = str(root[..], "/t1_fixes.goose");
        let src_fx = "//#line 88 \"MySpec.tla\"\nfn f() {\n    let x: i64 = 1;\n    x = 2;\n}\nfn main() { f(); }\n";
        assert(write_file(p_fx[..], src_fx));
        var o_fx: u8[>..] = [];
        var a6: (const u8[:])[4] = ["check", "--diagnostics", "json", p_fx[..]];
        let rc_fx = run_g(gbin[..], a6[..], o_fx);
        let fx_pos = find(o_fx[..], "\"fixes\": [");
        let ok_fx = rc_fx != 0 &&
                    find(o_fx[..], "\"file\": \"MySpec.tla\"") >= 0 &&
                    fx_pos >= 0 &&
                    find(o_fx[fx_pos..], "t1_fixes.goose") >= 0 &&
                    find(o_fx[fx_pos..], "\"line\": 4") >= 0;
        test::check(st, "T1g_diagnostics_json_fixes_stay_physical", ok_fx, o_fx[..]);

        // First-token lexer error immediately after `//#line` MUST remap in both text and JSON (`"file"`, `"line"`, `"text"`)!
        let p_lex = str(root[..], "/t1_lex.goose");
        assert(write_file(p_lex[..], "//#line 99 \"LexOrigin.tla\"\n`\n"));
        var o_lt: u8[>..] = [];
        var a7a: (const u8[:])[2] = ["check", p_lex[..]];
        let rc_lt = run_g(gbin[..], a7a[..], o_lt);
        var o_lj: u8[>..] = [];
        var a7b: (const u8[:])[4] = ["check", "--diagnostics", "json", p_lex[..]];
        let rc_lj = run_g(gbin[..], a7b[..], o_lj);
        var jt_lex = json::JsonTape {};
        let j_lex = json::tape_parse(o_lj[..], jt_lex);
        test::check(st, "T1h_first_token_lex_error_remapped",
                    rc_lt != 0 && find(o_lt[..], "LexOrigin.tla:99: error:") >= 0 &&
                    rc_lj != 0 && j_lex &&
                    find(o_lj[..], "\"file\": \"LexOrigin.tla\"") >= 0 &&
                    find(o_lj[..], "\"line\": 99") >= 0 &&
                    find(o_lj[..], "\"text\": \"LexOrigin.tla:99: error:") >= 0,
                    str("txt=", o_lt[..], " json=", o_lj[..]));
    }

    // ---- T2: Line-1 directive + multi-directive `+2` offset + fail-closed malformed directives ignored ----
    {
        let p_bad_dir = str(root[..], "/t2_malformed.goose");
        let src_bad_dir = """
//#line 10 "FirstLine.tla"
import std;
//#line foo
//#line 0 "zero.tla"
//#line 10 ""
//#line 10"nospace.tla"
//#line 1234567890 "toobig.tla"
//#line 10 "trailing.tla" extra comment
fn main() {
    print(src_file(), ":", src_line(), "\n");
//#line 500 "SecondMap.tla"
    let a = src_line();
    let _ = a;
    print(src_file(), ":", src_line(), "\n");
}
""";
        assert(write_file(p_bad_dir[..], src_bad_dir));
        var o_m: u8[>..] = [];
        var b1: (const u8[:])[3] = ["run", "--no-cache", p_bad_dir[..]];
        let rc_m = run_g(gbin[..], b1[..], o_m);
        test::check(st, "T2_line1_offset_and_malformed_ignored",
                    rc_m == 0 &&
                    find(o_m[..], "FirstLine.tla:18") >= 0 &&
                    find(o_m[..], "SecondMap.tla:502") >= 0 &&
                    find(o_m[..], "zero.tla") < 0 &&
                    find(o_m[..], "nospace.tla") < 0 &&
                    find(o_m[..], "toobig.tla") < 0 &&
                    find(o_m[..], "trailing.tla") < 0, o_m[..]);

        // `//#line` inside triple-quoted string literals or `/* ... */` block comments MUST NOT remap outer code!
        let p_str = str(root[..], "/t2_str_cmt.goose");
        let src_str = "import std;\n/*\n//#line 777 \"InBlockCmt.tla\"\n*/\nfn main() {\n    let s = \"\"\"\n//#line 888 \"InTripleStr.tla\"\nhello\n\"\"\";\n    assert(s.len > 0);\n    print(src_file(), \":\", src_line(), \"\\n\");\n}\n";
        assert(write_file(p_str[..], src_str));
        var o_sc: u8[>..] = [];
        var b2: (const u8[:])[3] = ["run", "--no-cache", p_str[..]];
        let rc_sc = run_g(gbin[..], b2[..], o_sc);
        test::check(st, "T2b_triple_quote_and_block_cmt_ignored",
                    rc_sc == 0 && find(o_sc[..], "t2_str_cmt.goose:11") >= 0 &&
                    find(o_sc[..], "InBlockCmt.tla") < 0 &&
                    find(o_sc[..], "InTripleStr.tla") < 0, o_sc[..]);
    }

    // ---- T3: `#if INT64_MIN` boundary (`const MIN` + literal PASS; overflow negatives FAIL with `error:`) ----
    {
        let p_i64_ok = str(root[..], "/t3_i64min_ok.goose");
        let src_i64_ok = """
const MIN_I64: i64 = -9223372036854775808;
#if -9223372036854775808 < 0 && -9223372036854775808 == (-9223372036854775807 - 1) && MIN_I64 < 0 {
    const OK_MIN: i64 = 42;
}
fn main() { assert(OK_MIN == 42); }
""";
        assert(write_file(p_i64_ok[..], src_i64_ok));
        var o_ok: u8[>..] = [];
        var c1: (const u8[:])[3] = ["run", "--no-cache", p_i64_ok[..]];
        let rc_ok = run_g(gbin[..], c1[..], o_ok);

        let p_i64_ovf1 = str(root[..], "/t3_i64min_ovf1.goose");
        assert(write_file(p_i64_ovf1[..], "#if -9223372036854775809 < 0 {\n    const X: i64 = 1;\n}\nfn main() {}\n"));
        var o_ov1: u8[>..] = [];
        var c2: (const u8[:])[2] = ["check", p_i64_ovf1[..]];
        let rc_ov1 = run_g(gbin[..], c2[..], o_ov1);

        let p_i64_ovf2 = str(root[..], "/t3_i64min_ovf2.goose");
        assert(write_file(p_i64_ovf2[..], "#if -(-9223372036854775808) > 0 {\n    const X: i64 = 1;\n}\nfn main() {}\n"));
        var o_ov2: u8[>..] = [];
        var c3: (const u8[:])[2] = ["check", p_i64_ovf2[..]];
        let rc_ov2 = run_g(gbin[..], c3[..], o_ov2);

        test::check(st, "T3_parse_const_int64_min_pos_and_neg",
                    rc_ok == 0 &&
                    rc_ov1 != 0 && find(o_ov1[..], "error:") >= 0 &&
                    rc_ov2 != 0 && find(o_ov2[..], "error:") >= 0,
                    str("ok=", rc_ok, " ", o_ok[..], " ov1=", rc_ov1, " ", o_ov1[..], " ov2=", rc_ov2, " ", o_ov2[..]));
    }

    // ---- T4: `tools/tla/tla2goose.goose` emits exact `//#line N "<Spec>.tla"` across all modes ----
    {
        let p_tla = str(root[..], "/MiniCnt.tla");
        let p_cfg = str(root[..], "/MiniCnt.cfg");
        // Line 1: ---- MODULE MiniCnt ----
        // Line 5: Init == x = 0
        // Line 7: Inc == x < 3 /\ x' = x + 1
        // Line 11: Inv == x >= 0 /\ x <= 3
        let tla_src = """
---- MODULE MiniCnt ----
EXTENDS Integers
VARIABLE x

Init == x = 0

Inc == x < 3 /\ x' = x + 1

Next == Inc

Inv == x >= 0 /\ x <= 3
====
""";
        let cfg_src = "INIT Init\nNEXT Next\nINVARIANT Inv\n";
        assert(write_file(p_tla[..], tla_src));
        assert(write_file(p_cfg[..], cfg_src));

        let p_c_out = str(root[..], "/mini_contracts.goose");
        var d1: (const u8[:])[9] = [gbin[..], "run", "--cache", "--no-z3", "tools/tla/tla2goose.goose", "--",
                                    "--contracts", p_tla[..], p_cfg[..]];
        let r_tc = proc::run(d1[..]);
        assert(write_file(p_c_out[..], r_tc.out[..]));
        var o_tc_chk: u8[>..] = [];
        var d1c: (const u8[:])[2] = ["check", p_c_out[..]];
        let rc_tc_chk = run_g(gbin[..], d1c[..], o_tc_chk);

        let p_l_out = str(root[..], "/mini_lift.goose");
        var d2: (const u8[:])[9] = [gbin[..], "run", "--cache", "--no-z3", "tools/tla/tla2goose.goose", "--",
                                    "--lift", p_tla[..], p_cfg[..]];
        let r_tl = proc::run(d2[..]);
        assert(write_file(p_l_out[..], r_tl.out[..]));
        var o_tl_chk: u8[>..] = [];
        var d2c: (const u8[:])[2] = ["check", p_l_out[..]];
        let rc_tl_chk = run_g(gbin[..], d2c[..], o_tl_chk);

        let p_sm_out = str(root[..], "/mini_lift_sm.goose");
        var d3: (const u8[:])[9] = [gbin[..], "run", "--cache", "--no-z3", "tools/tla/tla2goose.goose", "--",
                                    "--lift-sm", p_tla[..], p_cfg[..]];
        let r_sm = proc::run(d3[..]);
        assert(write_file(p_sm_out[..], r_sm.out[..]));
        var o_sm_chk: u8[>..] = [];
        var d3c: (const u8[:])[2] = ["check", p_sm_out[..]];
        let rc_sm_chk = run_g(gbin[..], d3c[..], o_sm_chk);

        var d4: (const u8[:])[9] = [gbin[..], "run", "--cache", "--no-z3", "tools/tla/tla2goose.goose", "--",
                                    "--lift-gpu", p_tla[..], p_cfg[..]];
        let r_gpu = proc::run(d4[..]);

        test::check(st, "T4_tla2goose_emits_exact_linemaps",
                    r_tc.code == 0 && rc_tc_chk == 0 &&
                    has_linemap_line(r_tc.out[..], 5, "MiniCnt.tla\"") &&
                    has_linemap_line(r_tc.out[..], 7, "MiniCnt.tla\"") &&
                    has_linemap_line(r_tc.out[..], 11, "MiniCnt.tla\"") &&
                    r_tl.code == 0 && rc_tl_chk == 0 &&
                    has_linemap_line(r_tl.out[..], 5, "MiniCnt.tla\"") &&
                    has_linemap_line(r_tl.out[..], 7, "MiniCnt.tla\"") &&
                    has_linemap_line(r_tl.out[..], 11, "MiniCnt.tla\"") &&
                    r_sm.code == 0 && rc_sm_chk == 0 &&
                    has_linemap_line(r_sm.out[..], 5, "MiniCnt.tla\"") &&
                    r_gpu.code == 0 &&
                    has_linemap_line(r_gpu.out[..], 5, "MiniCnt.tla\"") &&
                    has_linemap_line(r_gpu.out[..], 11, "MiniCnt.tla\""),
                    str("tc=", r_tc.code, "/", rc_tc_chk,
                        " c5=", has_linemap_line(r_tc.out[..], 5, "MiniCnt.tla\""),
                        " c7=", has_linemap_line(r_tc.out[..], 7, "MiniCnt.tla\""),
                        " c11=", has_linemap_line(r_tc.out[..], 11, "MiniCnt.tla\""),
                        " l5=", has_linemap_line(r_tl.out[..], 5, "MiniCnt.tla\""),
                        " l7=", has_linemap_line(r_tl.out[..], 7, "MiniCnt.tla\""),
                        " l11=", has_linemap_line(r_tl.out[..], 11, "MiniCnt.tla\""),
                        " sm5=", has_linemap_line(r_sm.out[..], 5, "MiniCnt.tla\""),
                        " g5=", has_linemap_line(r_gpu.out[..], 5, "MiniCnt.tla\""),
                        " g11=", has_linemap_line(r_gpu.out[..], 11, "MiniCnt.tla\""),
                        " sm_out=", r_sm.out[..]));
    }

    // ---- T5: `docs/targeting_gfork.md` exists & `<= 140` lines; `docs/agents.md <= 110` lines ----
    {
        var doc_buf: u8[>..] = [];
        var ag_buf: u8[>..] = [];
        let ok_doc = read_file("docs/targeting_gfork.md", doc_buf);
        let ok_ag = read_file("docs/agents.md", ag_buf);
        let doc_lines = count_lines(doc_buf[..]);
        let ag_lines = count_lines(ag_buf[..]);
        test::check(st, "T5_targeting_doc_and_agents_budget",
                    ok_doc && doc_lines > 20 && doc_lines <= 140 &&
                    find(doc_buf[..], "//#line") >= 0 &&
                    ok_ag && ag_lines <= 110,
                    str("targeting_lines=", doc_lines, " agents_lines=", ag_lines));
    }

    exit(test::finish(st, "phase54a_linemap_targeting_verify"));
}
