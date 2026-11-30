"""How many loops the C compilers vectorize in the C a Goose build emits (run in WSL/Linux).

    python3 bench/vec_count.py --exe ~/goose-build/goose --label base
    python3 bench/vec_count.py --exe ~/goose-build-simd/goose --label hints --json out.json

For every program of bench/research (at -O0, where each kernel stays its own C function)
and of bench/goose and the other bench/ directories (at the default level): Goose to C, then
`gcc -O3 -march=x86-64-v3 -fopt-info-vec-optimized` and `clang -O3 -march=x86-64-v3
-Rpass=loop-vectorize` over that C, counting the distinct loops each reports vectorized.
Also the number of loops the emitted C carries GS_IVDEP on and of `__restrict` slice data
parameters. The C differs between builds, so the counts, not the lines, are compared.
"""
import argparse, json, os, pathlib, re, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]


def programs():
    for f in sorted((ROOT / "bench/research").glob("k*.goose")):
        yield f, ["-O0"]
    for d in ("goose", "kostya/goose/src", "kostya2", "plb", "plb2", "bddicken"):
        for f in sorted((ROOT / "bench" / d).rglob("*.goose")):
            yield f, []


def count(cmd, pattern):
    r = subprocess.run(cmd, capture_output=True, text=True)
    return len({m.group(1) for m in re.finditer(pattern, r.stdout + r.stderr, re.M)})


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default=os.path.expanduser("~/goose-build/goose"))
    ap.add_argument("--label", default="run")
    ap.add_argument("--json")
    a = ap.parse_args()
    rows = []
    with tempfile.TemporaryDirectory() as tmp:
        for f, flags in programs():
            c = pathlib.Path(tmp) / "x.c"
            r = subprocess.run([os.path.expanduser(a.exe), *flags, "-o", str(c), str(f)],
                               capture_output=True, text=True, cwd=f.parent)
            if r.returncode != 0 or not c.exists():
                continue
            text = c.read_text(errors="replace")
            opt = ["-O3", "-march=x86-64-v3", "-w", "-c", str(c), "-o", os.devnull]
            gcc = count(["gcc", *opt, "-fopt-info-vec-optimized"],
                        r"^(\S+:\d+:\d+): optimized: loop vectorized")
            clang = count(["clang", *opt, "-Rpass=loop-vectorize"],
                          r"^(\S+:\d+:\d+): remark: vectorized loop")
            rows.append(dict(program=str(f.relative_to(ROOT)), gcc=gcc, clang=clang,
                             ivdep=len(re.findall(r"^\s*GS_IVDEP$", text, re.M)),
                             restrict=text.count("void *__restrict")))
    tot = lambda k: sum(r[k] for r in rows)
    for r in rows:
        print(f"{r['program']:<52} gcc {r['gcc']:>3}  clang {r['clang']:>3}  ivdep {r['ivdep']:>3}  restrict {r['restrict']:>3}")
    print(f"{a.label}: {len(rows)} programs  gcc {tot('gcc')}  clang {tot('clang')}  "
          f"ivdep {tot('ivdep')}  restrict {tot('restrict')}")
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(dict(label=a.label, rows=rows), indent=1) + "\n")


main()
