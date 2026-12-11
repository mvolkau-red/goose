"""Contracts as property tests against Z3, on mutants (docs/design/contracts_smt_comptime.md 1.7).

For each fixture, `--contracts-mutate` (Z3, -O0) makes the mutants of every function with
clauses and says which it kills. This script makes the same mutants as source text, from the
line and column the report gives, and runs `--contracts-prop` on each. A mutant is killed
there when the run reports a failure (a clause that broke, not a crash of the body).
Run in WSL/Linux:

    python3 bench/contracts_prop_vs_z3.py --exe build/goose [--repeat 10] [--seed 1]

CPU seconds are user + sys of the child processes. The Z3 figure is one compile that proves
every mutant; the property-test figure is one compile and run for every mutant, which is
what a build-and-test of each mutant costs, and the baseline compile (`--check`) is shown
so that the run's own share can be read off.
"""
import os, pathlib, re, resource, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURES = [ROOT / "test/optimizer/contracts_mutants.goose", ROOT / "test/optimizer/contracts_z3.goose",
            ROOT / "bench/contracts_prop_fixture.goose"]
OPS = {"<": "<=", "<=": "<", ">": ">=", ">=": ">", "==": "!=", "!=": "==", "+": "-", "-": "+", "&&": "||", "||": "&&"}


def timed(cmd, **kw):
    u0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    r = subprocess.run(cmd, capture_output=True, text=True, **kw)
    u1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (u1.ru_utime - u0.ru_utime) + (u1.ru_stime - u0.ru_stime), r


def mutate(text, line, col, what):
    """The text with the mutation `what` ('<' to '<=', '5' to '6', or 'delete ...') at line:col, or None."""
    lines = text.split("\n")
    src = lines[line - 1]
    at = col - 1
    if what.startswith("delete "):
        start = max(src.rfind("{", 0, at), src.rfind(";", 0, at)) + 1
        end = src.find(";", at)
        if end < 0:
            return None
        lines[line - 1] = src[:start] + src[end + 1:]
        return "\n".join(lines)
    if " to " not in what:
        return None
    old, new = [x.strip() for x in what.split(" to ")]
    if not src.startswith(old, at):
        return None
    lines[line - 1] = src[:at] + new + src[at + len(old):]
    return "\n".join(lines)


def prop(exe, f, repeat, seed):
    """(cpu seconds, status, set of functions that failed a clause) of one --contracts-prop run:
    status is 'ok', 'fail' (a clause broke), 'crash' (the body aborted, which no clause names),
    'compile' (the mutant does not build) or 'timeout'."""
    try:
        s, p = timed([exe, "run", "--contracts-prop", "--repeat", repeat, "--seed", seed, str(f)], timeout=120)
    except subprocess.TimeoutExpired:
        return 120.0, "timeout", set()
    fails = set(re.findall(r"^FAIL \S+?::prop_(\w+)", p.stdout, re.M))
    if fails:
        return s, "fail", fails
    if "error:" in p.stderr + p.stdout and "FAIL" not in p.stdout and "ok   " not in p.stdout:
        return s, "compile", set()
    return s, ("ok" if p.returncode == 0 else "crash"), set()


def main():
    a = sys.argv[1:]
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d
    exe = os.path.expanduser(opt("--exe", "build/goose"))
    repeat, seed = opt("--repeat", "10"), opt("--seed", "1")
    tot = dict(mutants=0, z3=0, prop=0, prop_crash=0, both=0, z3only=0, proponly=0, invalid=0,
               z3_s=0.0, prop_s=0.0, base_s=0.0)
    with tempfile.TemporaryDirectory() as tmp:
        for fx in FIXTURES:
            if not fx.exists():
                continue
            text = fx.read_text()
            z3_s, r = timed([exe, "--check", "-O0", "--contracts-mutate", "--contracts-report", str(fx)])
            base_s, _ = timed([exe, "--check", "-O0", "--no-z3", str(fx)])
            f = pathlib.Path(tmp) / fx.name
            f.write_text(text)
            # What fails with no mutation is not a kill: those functions have clauses that are not
            # universally true (or take huge loops), which is itself what the run reports.
            _, bstatus, bfails = prop(exe, f, repeat, seed)
            print(f"{fx.name}: unmutated property run: {bstatus}, clauses failing in: {sorted(bfails) or 'none'}")
            rows = re.findall(r"^mutant \S+?:(\d+):(\d+): (.+?) (killed|survived)", r.stdout + r.stderr, re.M)
            kz = kp = kc = both = zo = po = invalid = 0
            prop_s = 0.0
            for line, col, what, verdict in rows:
                m = mutate(text, int(line), int(col), what)
                if m is None:
                    print(f"  cannot place `{what}` at {fx.name}:{line}:{col}")
                    continue
                f.write_text(m)
                s, status, fails = prop(exe, f, repeat, seed)
                prop_s += s
                zk = verdict == "killed"
                if status == "compile":
                    invalid += 1
                pk = bool(fails - bfails)
                ck = status in ("crash", "timeout") and not pk
                kz += zk
                kp += pk
                kc += ck
                both += zk and pk
                zo += zk and not pk
                po += pk and not zk
                print(f"  {fx.name}:{line}:{col} {what:<10} z3 {'killed  ' if zk else 'survived'} prop "
                      f"{'killed' if pk else 'crash ' if ck else 'invalid' if status == 'compile' else 'survived'}")
            n = len(rows)
            print(f"{fx.name}: {n} mutants ({invalid} do not build under prop); z3 kills {kz}, prop kills {kp} "
                  f"(both {both}, z3 only {zo}, prop only {po}), prop also ends {kc} in a run-time abort; "
                  f"z3 {z3_s:.2f} s (compile {base_s:.2f} s), prop {prop_s:.2f} s over {n} runs")
            for k, v in (("mutants", n), ("z3", kz), ("prop", kp), ("prop_crash", kc), ("both", both),
                         ("z3only", zo), ("proponly", po), ("invalid", invalid), ("z3_s", z3_s),
                         ("prop_s", prop_s), ("base_s", base_s)):
                tot[k] += v
    print("total:", {k: (round(v, 2) if isinstance(v, float) else v) for k, v in tot.items()})


main()
