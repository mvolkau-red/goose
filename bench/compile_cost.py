"""Compile-time cost of a compiler build or a flag, on a fixed corpus (run in WSL/Linux).

Every new or changed compiler feature reports its cost here next to what it buys
(docs/design/report_fork.md), so the whole picture stays visible:

    python3 bench/compile_cost.py --exe ~/goose-build/goose --label base
    python3 bench/compile_cost.py --exe ~/goose-build/goose --label no-z3 -- --no-z3
    python3 bench/compile_cost.py --prog bench/research/sort_compile.goose --label sort -- --stdlib dir

--prog measures that one program instead of the corpus.

For each program: Goose to C (CPU seconds, the least of --runs), the C lines, and gcc -O2 on
that C (the least of 3). Rows are appended to bench/compile_cost.json; --show prints the table of all rows.
"""
import json, os, pathlib, resource, statistics, subprocess, sys, tempfile, time

ROOT = pathlib.Path(__file__).resolve().parents[1]
CORPUS = [
    ROOT / "test/goose_in_goose/main.goose",                        # the self-hosted compiler
    ROOT / "test/optimizer/contracts_z3.goose",                       # contracts, Z3 tier
]
OUT = ROOT / "bench/compile_cost.json"


def timed(cmd):
    """CPU seconds (user + sys) of the child: wall time swings 2-3x on a shared laptop."""
    u0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    r = subprocess.run(cmd, capture_output=True, text=True)
    u1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (u1.ru_utime - u0.ru_utime) + (u1.ru_stime - u0.ru_stime), r


def main():
    a = sys.argv[1:]
    extra = a[a.index("--") + 1:] if "--" in a else []
    a = a[:a.index("--")] if "--" in a else a
    opt = lambda n, d: a[a.index(n) + 1] if n in a else d
    rows = json.loads(OUT.read_text()) if OUT.exists() else []
    if "--show" in a:
        for r in rows:
            print(f"{r['label']:<20} {r['program']:<16} goose {r['goose_s']:.3f} s  "
                  f"{r['c_lines']:>7} C lines  cc {r['cc_s']:.2f} s")
        return
    exe, label, runs = os.path.expanduser(opt("--exe", "~/goose-build/goose")), opt("--label", "run"), int(opt("--runs", "5"))
    with tempfile.TemporaryDirectory() as tmp:
        for prog in ([pathlib.Path(opt("--prog", "")).resolve()] if "--prog" in a else CORPUS):
            if not prog.exists():
                print(f"skip {prog}: missing")
                continue
            c = pathlib.Path(tmp) / (prog.stem + ".c")
            times = []
            for _ in range(runs):
                t, r = timed([exe, "-o", str(c), *extra, str(prog)])   # goose -o x.c: emit C only
                assert r.returncode == 0, r.stderr[-2000:]
                times.append(t)
            lines = c.read_text(errors="replace").count("\n")
            cc = [timed(["gcc", "-O2", "-c", "-w", str(c), "-o", str(c) + ".o"])[0] for _ in range(3)]
            row = dict(label=label, program=prog.stem, flags=extra, goose_s=min(times),
                       c_lines=lines, cc_s=min(cc), when=time.strftime("%Y-%m-%d %H:%M"))
            rows.append(row)
            print(f"{label:<20} {prog.stem:<16} goose {row['goose_s']:.3f} s  {lines:>7} C lines  cc {row['cc_s']:.2f} s")
    OUT.write_text(json.dumps(rows, indent=1) + "\n")


if __name__ == "__main__":
    main()
