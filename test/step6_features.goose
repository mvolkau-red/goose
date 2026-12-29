// End-to-end tests for Step 6 (M2 + T1) features (`#platform script;` port of step6_features.py).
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

fn contains_ci(hay: const u8[:], needle: const u8[:]) -> bool {
    var lh: u8[>..] = [];
    var ln: u8[>..] = [];
    for b in hay { lh.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
    for b in needle { ln.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }
    return find(lh[..], ln[..]) >= 0;
}

var tbase: u8[>..] = []; if !temp_dir(tbase) { return 1; }
let tmp = fs::join(tbase[..], "gs_step6_${pid()}");
let _ = make_dir(tmp[..]);
defer { let _ = fs::remove_tree(tmp[..]); }
let home = fs::join(tmp[..], "home");
let _ = make_dir(home[..]);
var tr = test::begin();

// 1. toolchain linker report
let r_tc = sh"${exe} toolchain".run();
test::check(tr, "step6_toolchain_linker", r_tc.code == 0 && find(r_tc.out[..], "linker:") >= 0);
let r_tcj = sh"${exe} toolchain --json".run();
test::check(tr, "step6_toolchain_json_linker", r_tcj.code == 0 && find(r_tcj.out[..], "\"linker\"") >= 0);

// 2. stdlib html, regex, cli + #note + #const_check + tag"""..."""
let r_dsl = sh"${exe} run test/comptime/step6_dsl_stdlib.goose".run();
test::check(tr, "step6_dsl_stdlib_run",
            r_dsl.code == 0 &&
            find(r_dsl.out[..], str("<p>Hello $", "{literal}</p>")[..]) >= 0 &&
            find(r_dsl.out[..], "<div>&lt;bob&gt;&amp;&quot;alice&quot; (42) <b>VIP</b></div>") >= 0 &&
            find(r_dsl.out[..], "true false") >= 0 &&
            find(r_dsl.out[..], "\n3\n") >= 0 &&
            find(r_dsl.out[..], "0.0.0.0:9090:true") >= 0 &&
            find(r_dsl.out[..], "OK") >= 0);

let r_rt = sh"${exe} check --roundtrip test/comptime/step6_dsl_stdlib.goose".run();
test::check(tr, "step6_dsl_stdlib_roundtrip", r_rt.code == 0);

// 3. #const_check rejections
fn check_reject(tr: test::Suite&, exe: const u8[:], tmp: const u8[:], home: const u8[:],
                name: const u8[:], src: const u8[:], needle: const u8[:]) {
    let p = fs::join(tmp, "${name}.goose");
    let _ = write_file(p[..], src);
    let r = sh"${exe} check ${p}".env("GOOSE_HOME", home).run();
    let comb = str(r.out[..], "\n", r.err[..]);
    test::check(tr, name, r.code != 0 && contains_ci(comb[..], needle));
}

check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_html_script_quote",
             "import html;\nfn main() { let _ = html\"\"\"<p><script>x()</script></p>\"\"\"; }\n", "<script>");
check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_html_script_interp",
             str("import html;\nfn main() { let u = \"a\"; let _ = html\"\"\"<p>$", "{u}<SCRIPT></p>\"\"\"; }\n")[..], "<script>");
check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_regex_unclosed",
             "import regex;\nfn main() { let _ = regex\"\"\"[unclosed\"\"\"; }\n", "unclosed '['");
check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_regex_quant",
             "import regex;\nfn main() { let _ = regex\"\"\"*abc\"\"\"; }\n", "quantifier");
check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_const_check_impure",
             "#const_check\nfn f(x: i64) -> bool { print(x); return true; }\nfn main() { let _ = f(1); }\n", "requires a pure fn");
check_reject(tr, exe[..], tmp[..], home[..], "step6_reject_const_check_bool_fail",
             "#const_check\npure fn pos(x: i64) -> bool { return x > 0; }\nfn main() { let _ = pos(-3); }\n", "#const_check failed");

// 4. #tag"""...""" (top-level, stmt, expr) + decl_notes() + gensym()
let dsl_f = fs::join(tmp[..], "dsl.goose");
let _ = write_file(dsl_f[..], """
    namespace dsl;
    import comptime;
    fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
        if segs.len > 0 && segs[0].len >= 3 && segs[0][0] == 116 && segs[0][1] == 111 && segs[0][2] == 112 {
            let pool = decl_pool();
            let ns = decl_notes();
            var out: u8[>..] = [];
            format(out, "const NOTE_COUNT: i64 = ", ns.len, ";\n");
            for n in ns {
                if decl_str(pool, n.name).len > 0 {
                    format(out, "// note ", decl_str(pool, n.owner), " @", decl_str(pool, n.name), "(", decl_str(pool, n.args), ")\n");
                }
            }
            emit(out);
        } else if segs.len > 0 && segs[0].len >= 4 && segs[0][0] == 115 && segs[0][1] == 116 {
            let v = gensym("tmp");
            var out: u8[>..] = [];
            format(out, "let ", v, ": i64 = ", holes[0], "; total += ", v, ";\n");
            emit(out);
        } else {
            var out: u8[>..] = [];
            format(out, "(", holes[0], " * 10)");
            emit(out);
        }
    }
    """);
let use_dsl = fs::join(tmp[..], "use_dsl.goose");
let _ = write_file(use_dsl[..], str(
    "#import .dsl;\n#tag(\"alpha\")\nstruct Item {\n    #col(\"pk\")\n    id: i64,\n}\n#dsl\"\"\"top\"\"\"\nfn main() {\n    var total: i64 = 0;\n    #dsl\"\"\"stmt $", "{10 + 5}\"\"\"\n    #dsl\"\"\"stmt $", "{2}\"\"\"\n    let e = #dsl\"\"\"expr $", "{total}\"\"\";\n    print(NOTE_COUNT, \" \", total, \" \", e, \"\\n\");\n}\n")[..]);
let r_udsl = sh"${exe} run ${use_dsl}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_hash_tag_dsl_notes_gensym", r_udsl.code == 0 && trim(r_udsl.out[..]) == "2 17 170");

// 5. --comptime-steps deterministic budget
let spin_f = fs::join(tmp[..], "spin.goose");
let _ = write_file(spin_f[..], """
    import comptime;
    fn gen() {
        var s: i64 = 0;
        for i in 0..5000 { s += i; }
        var out: u8[>..] = [];
        format(out, "const SUM: i64 = ", s, ";\n");
        emit(out);
    }
    """);
let use_spin = fs::join(tmp[..], "use_spin.goose");
let _ = write_file(use_spin[..], """
    #import .spin;
    #insert #run gen();
    fn main() { print(SUM, "\n"); }
    """);
let r_s1 = sh"${exe} check --comptime-steps 100 ${use_spin}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_comptime_steps_abort",
            r_s1.code != 0 && find(str(r_s1.out[..], r_s1.err[..])[..], "deterministic step budget") >= 0);

let r_s2 = sh"${exe} run --comptime-steps 50000 ${use_spin}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_comptime_steps_pass", r_s2.code == 0 && trim(r_s2.out[..]) == "12497500");

// 6. #run with threads (TinyCC TLS lift)
let thgen_f = fs::join(tmp[..], "thgen.goose");
let _ = write_file(thgen_f[..], """
    import comptime;
    fn gen() {
        var xs: i64[4] = [1, 2, 3, 4];
        par for i in 0..4 { xs[i] = (i + 1) * 10; }
        var s: i64 = 0;
        for v in xs { s += v; }
        var out: u8[>..] = [];
        format(out, "const TH_VAL: i64 = ", s, ";\n");
        emit(out);
    }
    """);
let use_th = fs::join(tmp[..], "use_thgen.goose");
let _ = write_file(use_th[..], """
    #import .thgen;
    #insert #run gen();
    fn main() { print(TH_VAL); }
    """);
let r_th = sh"${exe} run ${use_th}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_run_par_for_threads", r_th.code == 0 && trim(r_th.out[..]) == "100");

// 7. GOOSE_HOME/scripts cache (#! shebang automatic + invalidation)
let sc_f = fs::join(tmp[..], "hello_script.goose");
let _ = write_file(sc_f[..], "#!/usr/bin/env -S goose run\nfn main() { print(\"v1\"); }\n");
let r_sc1 = sh"${exe} run ${sc_f}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_shebang_cold", r_sc1.code == 0 && trim(r_sc1.out[..]) == "v1");

let r_sc2 = sh"${exe} run ${sc_f}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_shebang_warm", r_sc2.code == 0 && trim(r_sc2.out[..]) == "v1");

sleep_ms(25);
let _ = write_file(sc_f[..], "#!/usr/bin/env -S goose run\nfn main() { print(\"v2-updated\"); }\n");
let r_sc3 = sh"${exe} run ${sc_f}".env("GOOSE_HOME", home[..]).run();
test::check(tr, "step6_shebang_invalidate", r_sc3.code == 0 && trim(r_sc3.out[..]) == "v2-updated");

return test::finish(tr, "step6_features");
