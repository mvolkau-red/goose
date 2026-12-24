"""Paired runs of two dict_bench builds on a shared, loaded machine.

    python3 bench/research/dict_runs.py BASE_EXE NEW_EXE [N=1000000] [PAIRS=7] [ARGS...]

Each pair starts both programs at the same moment, so they meet the same load; a program
is already the best of 5 in-process reps (CPU time). Per metric: the median over the
pairs of base/new (above 1 = new is faster), and the least ns/op of each over all pairs.
"""
import re, statistics, subprocess, sys

base, new = sys.argv[1], sys.argv[2]
n = sys.argv[3] if len(sys.argv) > 3 else "1000000"
pairs = int(sys.argv[4]) if len(sys.argv) > 4 else 7
extra = sys.argv[5:]


def parse(out):
    return {m.group(1): float(m.group(2)) for m in re.finditer(r"^(.*?) ns/op=([\d.]+)", out, re.M)}


ratios, least = {}, {base: {}, new: {}}
for _ in range(pairs):
    procs = [(e, subprocess.Popen([e, n, *extra], stdout=subprocess.PIPE, text=True)) for e in (base, new)]
    got = {e: parse(p.communicate()[0]) for e, p in procs}
    for k, b in got[base].items():
        ratios.setdefault(k, []).append(b / got[new][k])
        for e in (base, new):
            least[e][k] = min(least[e].get(k, 1e18), got[e][k])
print(f"n={n} pairs={pairs}")
print(f"{'':28}{'base':>9}{'new':>9}{'least b/n':>10}{'median b/n':>11}")
for k, r in ratios.items():
    b, w = least[base][k], least[new][k]
    print(f"{k:28}{b:9.1f}{w:9.1f}{b / w:10.2f}{statistics.median(r):11.2f}")
