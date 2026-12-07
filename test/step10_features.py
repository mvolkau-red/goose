#!/usr/bin/env python3
"""Integration tests for Step 10 (M5) features:
- Stage 3 bounded pre-Optimizer instrumentation (`ct_insert_before`, `ct_wrap_fn`, `ct_register_mutant`)
- Pure-Goose plugins (`stdlib/instrument.goose`: `trace_noted`, `fn_coverage`, `domain_mutant`)
- `goose fix --codemod <script.goose> [--check] <target.goose>` with overlap rejection + `goose format`.
"""
import argparse
import os
import subprocess
import sys
import tempfile


def run(cmd, cwd=None, env=None):
    return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)

    passed = 0
    failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            print(f"PASS: {name}")
            passed += 1
        else:
            print(f"FAIL: {name}\n  {detail}")
            failed += 1

    with tempfile.TemporaryDirectory() as tmp:
        # 1. Stage 3 `instrument::fn_coverage` (`ct_insert_before`)
        cov_file = os.path.join(tmp, "cov_test.goose")
        with open(cov_file, "w") as f:
            f.write(
                '#import instrument;\n'
                'var cov_hits: i64 = 0;\n'
                'fn helper_a(x: i64) -> i64 { return x + 1; }\n'
                'fn helper_b(x: i64) -> i64 { return helper_a(x) * 2; }\n'
                'fn main() {\n'
                '    let r = helper_b(3) + helper_a(4);\n'
                '    assert(r == 13);\n'
                '    print("hits=", cov_hits);\n'
                '}\n'
                '#check #run instrument::fn_coverage("cov_hits");\n'
            )
        r = run([exe, "run", cov_file])
        check("Stage 3 instrument::fn_coverage counts user function calls",
              r.returncode == 0 and "hits=3" in r.stdout, r.stdout + r.stderr)

        # 2. Stage 3 `instrument::trace_noted` (`ct_wrap_fn` on value + early return + void fns)
        trace_file = os.path.join(tmp, "trace_test.goose")
        with open(trace_file, "w") as f:
            f.write(
                '#import instrument;\n'
                '@trace\n'
                'fn compute(x: i64) -> i64 {\n'
                '    if x < 0 { return -x; }\n'
                '    return x * 10;\n'
                '}\n'
                '@trace\n'
                'fn ping() {\n'
                '    print("inside-ping");\n'
                '}\n'
                'fn main() {\n'
                '    let a = compute(-3);\n'
                '    let b = compute(4);\n'
                '    ping();\n'
                '    print("res=", a, ",", b);\n'
                '}\n'
                '#check #run instrument::trace_noted("trace");\n'
            )
        r = run([exe, "run", trace_file])
        check("Stage 3 instrument::trace_noted wraps entry & all exits preserving values",
              r.returncode == 0
              and r.stdout.count("[trace] enter compute") == 2
              and r.stdout.count("[trace] exit compute") == 2
              and "[trace] enter ping" in r.stdout
              and "[trace] exit ping" in r.stdout
              and "res=3,40" in r.stdout,
              r.stdout + r.stderr)

        # 3. Stage 3 `instrument::domain_mutant` (`ct_register_mutant`)
        mut_file = os.path.join(tmp, "mutant_test.goose")
        with open(mut_file, "w") as f:
            f.write(
                'import os;\n'
                '#import instrument;\n'
                'fn mutant_on(id: const u8[:]) -> bool {\n'
                '    var v: u8[>..] = [];\n'
                '    return env("GOOSE_MUTANT", v) && v == id;\n'
                '}\n'
                'fn apply_fee(amount: i64) -> i64 {\n'
                '    return amount - 5;\n'
                '}\n'
                'fn main() {\n'
                '    assert(apply_fee(100) == 95);\n'
                '    print("clean-ok");\n'
                '}\n'
                '#check #run instrument::domain_mutant("apply_fee", "skip_fee", "mutant_on(\\"skip_fee\\")", "return amount;");\n'
            )
        env_clean = dict(os.environ)
        env_clean.pop("GOOSE_MUTANT", None)
        r_clean = run([exe, "run", mut_file], env=env_clean)
        check("Stage 3 domain_mutant stays dormant when env flag unset",
              r_clean.returncode == 0 and "clean-ok" in r_clean.stdout, r_clean.stdout + r_clean.stderr)

        env_mut = dict(os.environ)
        env_mut["GOOSE_MUTANT"] = "skip_fee"
        r_mut = run([exe, "run", mut_file], env=env_mut)
        check("Stage 3 domain_mutant activates under GOOSE_MUTANT and is killed by test",
              r_mut.returncode != 0, r_mut.stdout + r_mut.stderr)

        # 4. `goose fix --codemod`: Stage 1 reflection -> SourceEdit -> `goose format`
        target_file = os.path.join(tmp, "migrate_me.goose")
        with open(target_file, "w") as f:
            f.write(
                '@legacy\n'
                'fn old_add(a:i64,b:i64)->i64{\n'
                'return a+b;\n'
                '}\n'
                'fn main() {\n'
                '    print(old_add(2, 3));\n'
                '}\n'
            )
        codemod_file = os.path.join(tmp, "codemod.goose")
        with open(codemod_file, "w") as f:
            f.write(
                'import comptime;\n'
                'fn main() {\n'
                '    let pool = decl_pool();\n'
                '    let notes = decl_notes();\n'
                '    let fns = decl_fns();\n'
                '    let locs = decl_fn_locs();\n'
                '    for n in notes {\n'
                '        if decl_str(pool, n.name) != "legacy" { continue; }\n'
                '        let owner = decl_str(pool, n.owner);\n'
                '        for loc in locs {\n'
                '            if loc.fn_ >= 0 && loc.fn_ < fns.len && decl_str(pool, fns[loc.fn_].name) == owner {\n'
                '                // Replace the `@legacy` annotation line right above the function.\n'
                '                if loc.line > 1 {\n'
                '                    ct_edit_lines(decl_str(pool, loc.file), loc.line - 1, loc.line - 1, "// migrated from @legacy\\n");\n'
                '                }\n'
                '            }\n'
                '        }\n'
                '    }\n'
                '}\n'
            )

        r_chk1 = run([exe, "fix", "--check", "--codemod", codemod_file, target_file])
        with open(target_file, "r") as f:
            still_orig = "@legacy" in f.read()
        check("goose fix --check reports pending edit without modifying disk",
              r_chk1.returncode == 1 and "would be modified" in (r_chk1.stdout + r_chk1.stderr) and still_orig,
              r_chk1.stdout + r_chk1.stderr)

        r_apply = run([exe, "fix", "--codemod", codemod_file, target_file])
        with open(target_file, "r") as f:
            migrated = f.read()
        check("goose fix --codemod applies edit atomically and formats with goose format",
              r_apply.returncode == 0
              and "// migrated from @legacy" in migrated
              and not migrated.startswith("@legacy")
              and "\n@legacy\n" not in migrated
              and "fn old_add(a: i64, b: i64) -> i64" in migrated,
              r_apply.stdout + r_apply.stderr + "\n---\n" + migrated)

        r_chk2 = run([exe, "fix", "--check", "--codemod", codemod_file, target_file])
        check("goose fix --check exits 0 after migration is complete",
              r_chk2.returncode == 0, r_chk2.stdout + r_chk2.stderr)

        r_run_migrated = run([exe, "run", target_file])
        check("migrated and formatted target compiles and runs cleanly",
              r_run_migrated.returncode == 0 and "5" in r_run_migrated.stdout,
              r_run_migrated.stdout + r_run_migrated.stderr)

        # 5. Overlapping SourceEdits must be rejected cleanly
        overlap_mod = os.path.join(tmp, "overlap_codemod.goose")
        with open(overlap_mod, "w") as f:
            f.write(
                'import comptime;\n'
                'fn main() {\n'
                '    let pool = decl_pool();\n'
                '    let locs = decl_fn_locs();\n'
                '    for loc in locs {\n'
                '        if (loc.flags & FN_LOC_STDLIB) == 0 {\n'
                '            let f = decl_str(pool, loc.file);\n'
                '            ct_edit_bytes(f, 0, 10, "aaa");\n'
                '            ct_edit_bytes(f, 5, 15, "bbb");\n'
                '            break;\n'
                '        }\n'
                '    }\n'
                '}\n'
            )
        r_ov = run([exe, "fix", "--codemod", overlap_mod, target_file])
        check("goose fix rejects overlapping byte edits without touching disk",
              r_ov.returncode != 0 and "overlapping edits" in (r_ov.stdout + r_ov.stderr),
              r_ov.stdout + r_ov.stderr)

        # 6. `goose fix --help`
        r_help = run([exe, "fix", "--help"])
        check("goose fix --help documents --codemod and --check",
              r_help.returncode == 0 and "--codemod" in r_help.stdout and "--check" in r_help.stdout,
              r_help.stdout + r_help.stderr)

    print(f"\nStep 10 summary: {passed}/{passed + failed} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
