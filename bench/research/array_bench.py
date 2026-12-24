"""Builds array_bench.goose and runs it 3 times (a shared machine is noisy): a markdown table of
ns per element, each cell the least-most over the runs.

    python3 bench/research/array_bench.py --exe ~/goose-build/goose [--runs 3]
"""
import argparse, collections, os, pathlib, re, subprocess, tempfile

ap = argparse.ArgumentParser()
ap.add_argument("--exe", required=True)
ap.add_argument("--runs", type=int, default=3)
a = ap.parse_args()
src = pathlib.Path(__file__).with_name("array_bench.goose")
with tempfile.TemporaryDirectory() as tmp:
    exe = os.path.join(tmp, "array_bench")
    subprocess.run([os.path.expanduser(a.exe), "build", "-o", exe, str(src)], check=True)
    cells = collections.defaultdict(list)
    for _ in range(a.runs):
        out = subprocess.run([exe], check=True, capture_output=True, text=True).stdout
        for m in re.finditer(r"^(\w+) (\d+) (\d+) ([\d.]+)$", out, re.M):
            cells[(m[1], int(m[2]), int(m[3]))].append(float(m[4]))
names = list(dict.fromkeys(k[0] for k in cells))
cols = sorted({(k[1], k[2]) for k in cells})
print("| ns/element | " + " | ".join(f"{n} / {s}%" for n, s in cols) + " |")
print("|---|" + "---|" * len(cols))
for nm in names:
    print(f"| {nm} | " + " | ".join(f"{min(c):.2f}-{max(c):.2f}" if (c := cells[(nm, n, s)]) else "" for n, s in cols) + " |")
