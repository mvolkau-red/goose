#!/usr/bin/env python3
"""Integration tests for Step 9 (T3 + T4b) features:
- Persistent mput/mget sharded parallel TLA+ BFS (`tlc --workers 2` == inline)
- `tlc --emit-test <out.goose>` counterexample replay test runnable under `goose sim`
- `tla2goose --contracts` + `\\* @type:` annotations verified inductively by Z3 (`--contracts-report`)
- Inline `#check #tla\"\"\"...\"\"\"` finite BFS + per-handler `REFINES` Z3 proof
- TLC gaps: multi-binder functions `[x \\in S, y \\in T |-> ...]`, `f[x, y]`,
  tuple destructuring `<<a, b>> \\in S`, and `SelectSeq(s, LAMBDA x : ...)`.
"""
import argparse
import os
import subprocess
import sys
import tempfile


def run(cmd, cwd=None):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    args = ap.parse_args()
    exe = os.path.abspath(args.exe)
    repo = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    tlc = os.path.join(repo, "tools", "tla", "tlc.goose")
    tla2goose = os.path.join(repo, "tools", "tla", "tla2goose.goose")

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
        # 1. Persistent mput/mget parallel TLA+ BFS (--workers 2 vs --workers 0)
        grid_tla = os.path.join(tmp, "Grid.tla")
        grid_cfg = os.path.join(tmp, "Grid.cfg")
        with open(grid_tla, "w") as f:
            f.write(
                '---- MODULE Grid ----\n'
                'EXTENDS Naturals\n'
                'VARIABLE x, y, z\n'
                'Init == x = 0 /\\ y = 0 /\\ z = 0\n'
                'Next == (/\\ x < 5 /\\ x\' = x + 1 /\\ y\' = y /\\ z\' = z)\n'
                '        \\/ (/\\ y < 5 /\\ y\' = y + 1 /\\ x\' = x /\\ z\' = z)\n'
                '        \\/ (/\\ z < 5 /\\ z\' = z + 1 /\\ x\' = x /\\ y\' = y)\n'
                '        \\/ (/\\ x = 5 /\\ y = 5 /\\ z = 5 /\\ UNCHANGED <<x, y, z>>)\n'
                'Safe == x >= 0 /\\ y >= 0 /\\ z >= 0 /\\ x + y + z <= 15\n'
                '====\n'
            )
        with open(grid_cfg, "w") as f:
            f.write('INIT Init\nNEXT Next\nINVARIANT Safe\n')

        r0 = run([exe, "run", "--cache", tlc, "--", "--workers", "0", grid_tla, grid_cfg])
        r2 = run([exe, "run", "--cache", tlc, "--", "--workers", "2", grid_tla, grid_cfg])
        check("Persistent mput/mget parallel BFS matches inline",
              r0.returncode == 0 and r2.returncode == 0
              and "216 distinct states found" in r0.stdout
              and "216 distinct states found" in r2.stdout,
              r0.stdout + r0.stderr + "\n---\n" + r2.stdout + r2.stderr)

        # 2. --emit-test counterexample replay under `goose sim`
        bug_tla = os.path.join(tmp, "Buggy.tla")
        bug_cfg = os.path.join(tmp, "Buggy.cfg")
        replay_go = os.path.join(tmp, "replay_ce.goose")
        with open(bug_tla, "w") as f:
            f.write(
                '---- MODULE Buggy ----\n'
                'EXTENDS Naturals\n'
                'VARIABLE c\n'
                'Init == c = 0\n'
                'Next == c\' = c + 1\n'
                'Small == c < 3\n'
                '====\n'
            )
        with open(bug_cfg, "w") as f:
            f.write('INIT Init\nNEXT Next\nINVARIANT Small\n')
        rb = run([exe, "run", "--cache", tlc, "--", "--emit-test", replay_go, bug_tla, bug_cfg])
        check("tlc --emit-test writes counterexample replay test",
              rb.returncode == 12 and os.path.exists(replay_go), rb.stdout + rb.stderr)
        rs = run([exe, "sim", replay_go])
        check("emitted counterexample replays and fails under goose sim",
              rs.returncode != 0 and "replay violating state" in rs.stdout and "tla_counterexample" in (rs.stdout + rs.stderr),
              rs.stdout + rs.stderr)

        # 3. tla2goose --contracts + \* @type: + Z3 inductive proof
        ind_tla = os.path.join(tmp, "BoundedCounter.tla")
        ind_cfg = os.path.join(tmp, "BoundedCounter.cfg")
        with open(ind_tla, "w") as f:
            f.write(
                '---- MODULE BoundedCounter ----\n'
                'EXTENDS Naturals\n'
                '\\* @type: count : i64\n'
                '\\* @type: active : bool\n'
                'VARIABLE count, active\n'
                'Init == count = 0 /\\ active = TRUE\n'
                'Inc == active /\\ count < 10 /\\ count\' = count + 1 /\\ active\' = TRUE\n'
                'Stop == active /\\ active\' = FALSE /\\ count\' = count\n'
                'Next == Inc \\/ Stop\n'
                'Inv == count >= 0 /\\ count <= 10\n'
                '====\n'
            )
        with open(ind_cfg, "w") as f:
            f.write('INIT Init\nNEXT Next\nINVARIANT Inv\n')
        rc = run([exe, "run", "--cache", tla2goose, "--", "--contracts", ind_tla, ind_cfg])
        gen_contracts = os.path.join(tmp, "inductive_contracts.goose")
        with open(gen_contracts, "w") as f:
            f.write(rc.stdout)
        check("tla2goose --contracts emits typed pure Goose contracts",
              rc.returncode == 0 and "count: i64, active: bool" in rc.stdout and "init_preserves" in rc.stdout,
              rc.stdout + rc.stderr)
        rz = run([exe, "check", "-O0", "--contracts-report", gen_contracts])
        outz = rz.stdout + rz.stderr
        check("Z3 proves inductive base + step invariants from tla2goose --contracts",
              rz.returncode == 0 and "ensures proved" in outz and "kept" not in outz, outz)

        # 3b. Broken invariant must be caught (kept, not proved) by Z3
        bad_ind_tla = os.path.join(tmp, "BrokenCounter.tla")
        with open(bad_ind_tla, "w") as f:
            f.write(
                '---- MODULE BrokenCounter ----\n'
                'EXTENDS Naturals\n'
                '\\* @type: count : i64\n'
                '\\* @type: active : bool\n'
                'VARIABLE count, active\n'
                'Init == count = 0 /\\ active = TRUE\n'
                'Inc == active /\\ count <= 10 /\\ count\' = count + 1 /\\ active\' = TRUE\n'
                'Next == Inc\n'
                'Inv == count >= 0 /\\ count <= 10\n'
                '====\n'
            )
        rc2 = run([exe, "run", "--cache", tla2goose, "--", "--contracts", bad_ind_tla, ind_cfg])
        bad_contracts = os.path.join(tmp, "broken_contracts.goose")
        with open(bad_contracts, "w") as f:
            f.write(rc2.stdout)
        rz2 = run([exe, "check", "-O0", "--contracts-report", bad_contracts])
        outz2 = rz2.stdout + rz2.stderr
        check("Z3 flags non-inductive step from tla2goose --contracts as kept",
              rz2.returncode == 0 and "kept (not proved)" in outz2, outz2)

        # 4. Inline `#check #tla"""..."""` + per-handler Z3 refinement
        tla_ok = os.path.join(tmp, "inline_tla_ok.goose")
        with open(tla_ok, "w") as f:
            f.write(
                '#import tla;\n'
                'pure fn step_inc(x: i64) -> i64 {\n'
                '    return x + 1;\n'
                '}\n'
                'fn main() {\n'
                '    assert(step_inc(2) == 3);\n'
                '    print("inline-tla-ok");\n'
                '}\n'
                '#check #tla"""\n'
                'VAR x : 0..5\n'
                'INIT x = 0\n'
                'ACTION inc: x < 5 -> x\' = x + 1\n'
                'ACTION reset: x == 5 -> x\' = 0\n'
                'INVARIANT bounded: x >= 0 && x <= 5\n'
                'REFINES step_inc: requires x >= 0 && x < 5 ensures result > x && result <= 5\n'
                '""";\n'
            )
        r = run([exe, "run", "-O0", "--contracts-report", tla_ok])
        check("inline #check #tla passes BFS + Z3 proves REFINES handler",
              r.returncode == 0 and "inline-tla-ok" in r.stdout and "proved" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        tla_ref_bad = os.path.join(tmp, "inline_tla_ref_bad.goose")
        with open(tla_ref_bad, "w") as f:
            f.write(
                '#import tla;\n'
                'pure fn step_inc(x: i64) -> i64 {\n'
                '    return x + 10;\n'
                '}\n'
                'fn main() {\n'
                '    let _ = step_inc(2);\n'
                '}\n'
                '#check #tla"""\n'
                'VAR x : 0..5\n'
                'INIT x = 0\n'
                'ACTION inc: x < 5 -> x\' = x + 1\n'
                'INVARIANT bounded: x >= 0 && x <= 5\n'
                'REFINES step_inc: requires x >= 0 && x < 5 ensures result > x && result <= 5\n'
                '""";\n'
            )
        r = run([exe, "check", "-O0", "--contracts-report", tla_ref_bad])
        check("inline #check #tla catches broken handler refinement in Z3",
              r.returncode == 0 and "kept (not proved)" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        tla_bad = os.path.join(tmp, "inline_tla_bad.goose")
        with open(tla_bad, "w") as f:
            f.write(
                '#import tla;\n'
                'fn main() {}\n'
                '#check #tla"""\n'
                'VAR x : 0..5\n'
                'INIT x = 0\n'
                'ACTION inc: x < 10 -> x\' = x + 1\n'
                'INVARIANT bounded: x <= 3\n'
                '""";\n'
            )
        r = run([exe, "check", tla_bad])
        check("inline #check #tla catches violated invariant at compile time",
              r.returncode != 0 and "#tla invariant `bounded` violated" in (r.stdout + r.stderr),
              r.stdout + r.stderr)

        # 5. TLC gaps: multi-binder functions, f[x, y], tuple destructuring, SelectSeq + LAMBDA
        gaps_tla = os.path.join(tmp, "TlcGaps.tla")
        gaps_cfg = os.path.join(tmp, "TlcGaps.cfg")
        with open(gaps_tla, "w") as f:
            f.write(
                '---- MODULE TlcGaps ----\n'
                'EXTENDS Naturals, Sequences\n'
                'VARIABLE ok\n'
                'Pairs == {<<1, 4>>, <<2, 3>>, <<5, 0>>}\n'
                'GridFn == [x \\in {1, 2}, y \\in {3, 4} |-> x * 10 + y]\n'
                'Init == ok = TRUE\n'
                'Next == ok\' = ok\n'
                'MultiBinderOk == GridFn[1, 3] = 13 /\\ GridFn[2, 4] = 24\n'
                'TupleDestrOk == (\\E <<a, b>> \\in Pairs : a = 2 /\\ b = 3)\n'
                '                /\\ {a + b : <<a, b>> \\in Pairs} = {5}\n'
                'LambdaSelectOk == SelectSeq(<<1, 2, 3, 4, 5>>, LAMBDA x : x > 2) = <<3, 4, 5>>\n'
                '====\n'
            )
        with open(gaps_cfg, "w") as f:
            f.write(
                'INIT Init\nNEXT Next\n'
                'INVARIANT MultiBinderOk\n'
                'INVARIANT TupleDestrOk\n'
                'INVARIANT LambdaSelectOk\n'
            )
        rg = run([exe, "run", "--cache", tlc, "--", gaps_tla, gaps_cfg])
        check("TLC gaps: multi-binder fn + f[x,y] + tuple destructuring + SelectSeq(LAMBDA)",
              rg.returncode == 0 and "No error has been found." in rg.stdout, rg.stdout + rg.stderr)

    print(f"\nStep 9 summary: {passed}/{passed + failed} passed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
