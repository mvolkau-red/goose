#!/usr/bin/env python3
"""Median of each E1 metric over the repetitions of a (server, N) pair, as a markdown table.
usage: summarize.py run_output.txt   (the lines run_e1.sh / run_e1.ps1 print)"""
import re
import statistics
import sys
from collections import defaultdict

runs = defaultdict(list)
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r"(\S+) (n=\d+ complete=\d+ .*)", line)
    if not m:
        continue
    kv = dict(p.split("=") for p in m.group(2).split())
    runs[(m.group(1), int(kv["n"]))].append({k: float(v) for k, v in kv.items()})

print("| N | server | runs | complete | p50 ms | p99 ms | CPU ms/update | updates/s | RSS MB |")
print("|---|---|---|---|---|---|---|---|---|")
for (server, n), rs in sorted(runs.items(), key=lambda kv: (kv[0][1], kv[0][0])):
    med = lambda k: statistics.median(r[k] for r in rs)
    print(f"| {n} | {server} | {len(rs)} | {med('complete'):.0f} | {med('p50_ms'):.1f} | {med('p99_ms'):.1f} | "
          f"{med('cpu_ms_per_update'):.1f} | {med('rate_per_s'):.1f} | {med('hwm_mb'):.1f} |")
