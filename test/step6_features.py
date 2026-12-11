#!/usr/bin/env python3
"""End-to-end tests for Step 6 (M2 + T1):
  - goose toolchain linker report/hint
  - @note / @note(...) + decl_notes() + gensym()
  - @const_check compile-time validator (pass + reject + non-pure error)
  - tag\"\"\"...\"\"\" (html, regex) + #tag\"\"\"...\"\"\" (top-level, stmt, expr)
  - cli::parse<T> + cli::usage<T>
  - --comptime-steps N deterministic budget
  - #run with threads (TinyCC TLS lift)
  - GOOSE_HOME/scripts compiled script cache (--cache and #! shebang + invalidation)
"""
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def run(cmd, env=None, cwd=None):
    t0 = time.perf_counter()
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=cwd)
    dt = (time.perf_counter() - t0) * 1000.0
    return p.returncode, p.stdout, p.stderr, dt


def require(cond, msg, detail=""):
    if not cond:
        print(f"FAIL: {msg}", file=sys.stderr)
        if detail:
            print(detail, file=sys.stderr)
        sys.exit(1)
    print(f"  ok: {msg}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)
    repo = Path(__file__).resolve().parent.parent

    # 1. toolchain linker report
    rc, out, err, _ = run([exe, "toolchain"])
    require(rc == 0 and "linker:" in out, "goose toolchain prints linker", out + err)
    rc, out, err, _ = run([exe, "toolchain", "--json"])
    info = json.loads(out)
    require(rc == 0 and "linker" in info.get("cc", {}), "goose toolchain --json includes cc.linker", out + err)

    # 2. stdlib html, regex, cli + @note + @const_check + tag"""..."""
    t1 = str(repo / "test" / "comptime" / "step6_dsl_stdlib.goose")
    rc, out, err, _ = run([exe, "run", t1])
    require(rc == 0, "step6_dsl_stdlib runs cleanly", out + err)
    expected = (
        "<p>Hello ${literal}</p>\n"
        "<div>&lt;bob&gt;&amp;&quot;alice&quot; (42) <b>VIP</b></div>\n"
        "true false\n"
        "3\n"
        "0.0.0.0:9090:true\n"
        "OK\n"
    )
    require(out == expected, "step6_dsl_stdlib output matches", f"got:\n{out!r}\nwant:\n{expected!r}")

    rc, out, err, _ = run([exe, "check", "--roundtrip", t1])
    require(rc == 0, "step6_dsl_stdlib passes --roundtrip", out + err)

    with tempfile.TemporaryDirectory() as tmp:
        td = Path(tmp)
        env = dict(os.environ)
        env["GOOSE_HOME"] = str(td / "home")

        # 3. @const_check rejections
        bad_cases = [
            ("html_script_quote", 'import html;\nfn main() { let _ = html"""<p><script>x()</script></p>"""; }\n', "<script>"),
            ("html_script_interp", 'import html;\nfn main() { let u = "a"; let _ = html"""<p>${u}<SCRIPT></p>"""; }\n', "<script>"),
            ("regex_unclosed", 'import regex;\nfn main() { let _ = regex"""[unclosed"""; }\n', "unclosed '['"),
            ("regex_quant", 'import regex;\nfn main() { let _ = regex"""*abc"""; }\n', "quantifier"),
            ("const_check_impure", '@const_check\nfn f(x: i64) -> bool { print(x); return true; }\nfn main() { let _ = f(1); }\n', "requires a pure fn"),
            ("const_check_bool_fail", '@const_check\npure fn pos(x: i64) -> bool { return x > 0; }\nfn main() { let _ = pos(-3); }\n', "@const_check failed"),
        ]
        for name, src, needle in bad_cases:
            p = td / f"{name}.goose"
            p.write_text(src)
            rc, out, err, _ = run([exe, "check", str(p)], env=env)
            combined = out + err
            require(rc != 0 and needle.lower() in combined.lower(),
                    f"@const_check rejects {name}", combined)

        # 4. #tag"""...""" (top-level, stmt, expr) + decl_notes() + gensym()
        (td / "dsl.goose").write_text(
            'namespace dsl;\n'
            'import comptime;\n'
            'fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {\n'
            '    if segs.len > 0 && segs[0].len >= 3 && segs[0][0] == 116 && segs[0][1] == 111 && segs[0][2] == 112 {\n'
            '        let pool = decl_pool();\n'
            '        let ns = decl_notes();\n'
            '        var out: u8[>..] = [];\n'
            '        format(out, "const NOTE_COUNT: i64 = ", ns.len, ";\\n");\n'
            '        for n in ns {\n'
            '            if decl_str(pool, n.name).len > 0 {\n'
            '                format(out, "// note ", decl_str(pool, n.owner), " @", decl_str(pool, n.name), "(", decl_str(pool, n.args), ")\\n");\n'
            '            }\n'
            '        }\n'
            '        emit(out);\n'
            '    } else if segs.len > 0 && segs[0].len >= 4 && segs[0][0] == 115 && segs[0][1] == 116 {\n'
            '        let v = gensym("tmp");\n'
            '        var out: u8[>..] = [];\n'
            '        format(out, "let ", v, ": i64 = ", holes[0], "; total += ", v, ";\\n");\n'
            '        emit(out);\n'
            '    } else {\n'
            '        var out: u8[>..] = [];\n'
            '        format(out, "(", holes[0], " * 10)");\n'
            '        emit(out);\n'
            '    }\n'
            '}\n'
        )
        (td / "use_dsl.goose").write_text(
            '#import .dsl;\n'
            '@tag("alpha")\n'
            'struct Item {\n'
            '    @col("pk")\n'
            '    id: i64,\n'
            '}\n'
            '#dsl"""top"""\n'
            'fn main() {\n'
            '    var total: i64 = 0;\n'
            '    #dsl"""stmt ${10 + 5}"""\n'
            '    #dsl"""stmt ${2}"""\n'
            '    let e = #dsl"""expr ${total}""";\n'
            '    print(NOTE_COUNT, " ", total, " ", e, "\\n");\n'
            '}\n'
        )
        rc, out, err, _ = run([exe, "run", str(td / "use_dsl.goose")], env=env)
        require(rc == 0 and out.strip() == "2 17 170",
                "#tag\"\"\"...\"\"\" (top/stmt/expr) + decl_notes() + gensym()", out + err)

        # 5. --comptime-steps deterministic budget
        (td / "spin.goose").write_text(
            'import comptime;\n'
            'fn gen() {\n'
            '    var s: i64 = 0;\n'
            '    for i in 0..5000 { s += i; }\n'
            '    var out: u8[>..] = [];\n'
            '    format(out, "const SUM: i64 = ", s, ";\\n");\n'
            '    emit(out);\n'
            '}\n'
        )
        (td / "use_spin.goose").write_text(
            '#import .spin;\n'
            '#insert #run gen();\n'
            'fn main() { print(SUM, "\\n"); }\n'
        )
        rc, out, err, _ = run([exe, "check", "--comptime-steps", "100", str(td / "use_spin.goose")], env=env)
        require(rc != 0 and "deterministic step budget" in (out + err),
                "--comptime-steps 100 aborts deterministically", out + err)
        rc, out, err, _ = run([exe, "run", "--comptime-steps", "50000", str(td / "use_spin.goose")], env=env)
        require(rc == 0 and out.strip() == "12497500",
                "--comptime-steps 50000 succeeds", out + err)

        # 6. #run with threads (TinyCC TLS lift)
        (td / "thgen.goose").write_text(
            'import comptime;\n'
            'fn gen() {\n'
            '    var xs: i64[4] = [1, 2, 3, 4];\n'
            '    par for i in 0..4 { xs[i] = (i + 1) * 10; }\n'
            '    var s: i64 = 0;\n'
            '    for v in xs { s += v; }\n'
            '    var out: u8[>..] = [];\n'
            '    format(out, "const TH_VAL: i64 = ", s, ";\\n");\n'
            '    emit(out);\n'
            '}\n'
        )
        (td / "use_thgen.goose").write_text(
            '#import .thgen;\n'
            '#insert #run gen();\n'
            'fn main() { print(TH_VAL); }\n'
        )
        rc, out, err, _ = run([exe, "run", str(td / "use_thgen.goose")], env=env)
        require(rc == 0 and out.strip() == "100",
                "#run with par for threads works on TinyCC JIT", out + err)

        # 7. GOOSE_HOME/scripts cache (#! shebang automatic + --cache + invalidation)
        sc = td / "hello_script.goose"
        sc.write_text('#!/usr/bin/env -S goose run\nfn main() { print("v1"); }\n')
        rc1, out1, err1, dt1 = run([exe, "run", str(sc)], env=env)
        require(rc1 == 0 and out1.strip() == "v1", f"shebang cold run ({dt1:.1f} ms)", out1 + err1)
        rc2, out2, err2, dt2 = run([exe, "run", str(sc)], env=env)
        require(rc2 == 0 and out2.strip() == "v1", f"shebang warm cached run ({dt2:.1f} ms)", out2 + err2)
        print(f"    script cache speedup: cold {dt1:.1f} ms -> warm {dt2:.1f} ms")
        # Modify script and ensure cache invalidates automatically.
        time.sleep(0.02)
        sc.write_text('#!/usr/bin/env -S goose run\nfn main() { print("v2-updated"); }\n')
        rc3, out3, err3, dt3 = run([exe, "run", str(sc)], env=env)
        require(rc3 == 0 and out3.strip() == "v2-updated",
                f"shebang cache invalidates on edit ({dt3:.1f} ms)", out3 + err3)

    print("ALL STEP 6 TESTS PASSED!")


if __name__ == "__main__":
    main()
