"""Builds dl_bench.goose once per dictionary layout and runs them side by side.

    python3 bench/research/dictlayout/dl_runs.py GOOSE OUTDIR [ROUNDS=5] [N...]

Variants: base (stdlib/dictionary.goose), soa (bench/research/dictionary_soa.goose,
tags apart), dense (A), indexed32 (B: indexed.goose at u32 only), indexed (C: width
by capacity). base and soa get a dl_bytes function appended. Per variant: C lines,
Goose-to-C and full build seconds (CPU). Per N: every round starts all variants at
the same moment (same machine load); a cell is the least ns/op over the rounds,
each already the best of 5 in-process reps.
"""
import os, re, resource, shutil, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.abspath(os.path.join(here, "..", "..", ".."))
goose, out = sys.argv[1], sys.argv[2]
rounds = int(sys.argv[3]) if len(sys.argv) > 3 else 5
sizes = sys.argv[4:] or ["100", "10000", "1000000"]

BYTES_BASE = """
fn dl_bytes<K, V>(d: dictionary<K, V>&, kb: i64, vb: i64) -> i64 { d.slots.len * ((kb + vb + 4 + 7) / 8 * 8) }
"""
BYTES_SOA = """
fn dl_bytes<K, V>(d: dictionary<K, V>&, kb: i64, vb: i64) -> i64 { d.tags.len * 4 + d.slots.len * ((kb + vb + 7) / 8 * 8) }
"""
indexed = open(os.path.join(here, "indexed.goose")).read()
variants = {
    "base": open(os.path.join(root, "stdlib", "dictionary.goose")).read() + BYTES_BASE,
    "soa": open(os.path.join(root, "bench", "research", "dictionary_soa.goose")).read() + BYTES_SOA,
    "dense": open(os.path.join(here, "dense.goose")).read(),
    "indexed32": indexed.replace("fn dict_min_width() -> i64 { 1 }", "fn dict_min_width() -> i64 { 4 }"),
    "indexed": indexed,
}


def cpu_of(cmd, cwd):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    subprocess.run(cmd, cwd=cwd, check=True, stdout=subprocess.DEVNULL)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    return after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime


exes = {}
print(f"{'variant':10}{'C lines':>9}{'goose->C s':>11}{'build s':>9}")
for name, src in variants.items():
    d = os.path.join(out, name)
    os.makedirs(d, exist_ok=True)
    for f in ("dl_bench.goose", "sdict.goose"):
        shutil.copy(os.path.join(here, f), d)
    open(os.path.join(d, "dictionary.goose"), "w").write(src)
    tc = cpu_of([goose, "-o", "dl_bench.c", "dl_bench.goose"], d)
    lines = sum(1 for _ in open(os.path.join(d, "dl_bench.c")))
    tb = cpu_of([goose, "build", "dl_bench.goose", "-o", "dl_bench"], d)
    exes[name] = os.path.join(d, "dl_bench")
    print(f"{name:10}{lines:9}{tc:11.2f}{tb:9.2f}")


def parse(text):
    return {m.group(1): float(m.group(2)) for m in re.finditer(r"^(.*?) ns/op=([\d.]+)", text, re.M)}


for n in sizes:
    least, mem = {}, {}
    for _ in range(rounds):
        procs = {v: subprocess.Popen([e, n], stdout=subprocess.PIPE, text=True) for v, e in exes.items()}
        for v, p in procs.items():
            text = p.communicate()[0]
            mem[v] = text.strip().splitlines()[-1]
            for k, x in parse(text).items():
                least.setdefault(k, {})[v] = min(least.get(k, {}).get(v, 1e18), x)
    print(f"\nN={n} rounds={rounds} (ns/op, least)")
    print(f"{'':26}" + "".join(f"{v:>10}" for v in exes))
    for k, row in least.items():
        print(f"{k:26}" + "".join(f"{row[v]:10.1f}" for v in exes))
    for v in exes:
        print(f"{v:10} {mem[v]}")
