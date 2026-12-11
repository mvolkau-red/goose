"""The stdlib's dictionary, ordered_dictionary and string_dictionary side by side.

    python3 bench/research/dictlayout/dl_stdlib.py GOOSE OUTDIR [RUNS=5] [N...]

Builds dl_stdlib.goose once and runs it RUNS times per N (default 100, 10000,
1000000), one run after another; a cell is the least ns/op over the runs, each
already the best of 5 in-process reps (CPU time). Prints a table per N and
the C lines and build seconds of the program (bench/compile_cost.py does the
same for the compile cost of a whole corpus).
"""
import os, re, resource, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))
goose, out = sys.argv[1], sys.argv[2]
runs = int(sys.argv[3]) if len(sys.argv) > 3 else 5
sizes = sys.argv[4:] or ["100", "10000", "1000000"]
os.makedirs(out, exist_ok=True)
exe = os.path.join(out, "dl_stdlib")


def cpu_of(cmd):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime


src = os.path.join(here, "dl_stdlib.goose")
c = os.path.join(out, "dl_stdlib.c")
tc = cpu_of([goose, "-o", c, src])
tb = cpu_of([goose, "build", src, "-o", exe])
print(f"dl_stdlib: {sum(1 for _ in open(c))} C lines, goose->C {tc:.2f} s, build {tb:.2f} s")

for n in sizes:
    least, rows = {}, []
    for _ in range(runs):
        text = subprocess.run([exe, n], capture_output=True, text=True, check=True).stdout
        for m in re.finditer(r"^(\S+(?: \S+)*?) (insert|hit scattered|hit|miss|churn|iterate|bytes/entry) ns/op=([\d.]+)", text, re.M):
            key = (m.group(1), m.group(2))
            if key[0] not in rows:
                rows.append(key[0])
            least[key] = min(least.get(key, 1e18), float(m.group(3)))
    ops = ["insert", "hit", "hit scattered", "miss", "churn", "iterate", "bytes/entry"]
    print(f"\nN={n} runs={runs} (ns/op, least; bytes/entry last)")
    print(f"{'':24}" + "".join(f"{o:>14}" for o in ops))
    for r in rows:
        print(f"{r:24}" + "".join(f"{least[(r, o)]:14.1f}" for o in ops))
