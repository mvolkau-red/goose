#!/usr/bin/env python3
"""Run apples-to-apples Fourneau dragrace comparative benchmarks across Goose, C, Node.js, and Python."""
import os, sys, time, subprocess, shutil, urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.path.join(ROOT, "build_win")
COMPARE = os.path.join(BUILD, "fourneau_compare.exe")

def find_node():
    for p in [shutil.which("node"), r"C:\Program Files\nodejs\node.exe"]:
        if p and os.path.exists(p):
            return p
    return None

def run_target(name, cmd, full_verify=False, scale=1):
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, cwd=ROOT)
    port = None
    backend = ""
    t0 = time.time()
    while time.time() - t0 < 10.0:
        line = proc.stdout.readline()
        if not line:
            break
        line = line.strip()
        if line.startswith("READY "):
            parts = line.split()
            port = int(parts[1])
            backend = parts[2] if len(parts) > 2 else ""
            break
    if port is None:
        proc.kill()
        out = proc.stdout.read()
        raise RuntimeError(f"{name} failed to start: {out}")
    try:
        args = [COMPARE, "--port", str(port), "--name", name, "--scale", str(scale)]
        if full_verify:
            args.append("--full-verify")
        res = subprocess.run(args, capture_output=True, text=True, cwd=ROOT)
        if res.returncode != 0:
            print(res.stdout, end="", flush=True)
            print(res.stderr, end="", file=sys.stderr, flush=True)
            raise RuntimeError(f"{name} compare failed (rc={res.returncode})")
        print(res.stdout, end="", flush=True)
        summary = None
        for ln in res.stdout.splitlines():
            if ln.startswith("SUMMARY|"):
                summary = ln.split("|")
        return summary, backend
    finally:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/quit", timeout=2).read()
        except Exception:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()

def main():
    scale = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    targets = [
        ("Goose Fourneau (-O2)", [os.path.join(BUILD, "fourneau_server.exe"), "--port", "0", "--allow-quit"], True),
        ("C Baseline (clang -O2)", [os.path.join(BUILD, "fourneau_ref_c.exe"), "--port", "0", "--allow-quit"], False),
    ]
    node = find_node()
    if node:
        targets.append(("Node.js v24 (node:http)", [node, os.path.join(ROOT, "bench", "fourneau", "ref_node.mjs"), "--port", "0", "--allow-quit"], False))
    targets.append(("Python 3.12 (http.server)", [sys.executable, os.path.join(ROOT, "bench", "fourneau", "ref_python.py"), "--port", "0", "--allow-quit"], False))

    rows = []
    for name, cmd, fv in targets:
        s, backend = run_target(name, cmd, full_verify=fv, scale=scale)
        rows.append((name, backend, s))

    print("\n### Comparative Summary (req/s, higher is better)\n")
    print("| Server | Plaintext | Echo 4 KiB | Templates 23 KiB | SSE (10 ev) | Churn (close) | Conduit Read | Conduit Write (1c) | Conduit Write (8c) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, _, s in rows:
        if s:
            print(f"| {name} | {int(s[2]):,} | {int(s[3]):,} | {int(s[4]):,} | {int(s[5]):,} | {int(s[6]):,} | {int(s[7]):,} | {int(s[8]):,} | {int(s[9]):,} |")

if __name__ == "__main__":
    main()
