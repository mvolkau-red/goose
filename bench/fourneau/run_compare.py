#!/usr/bin/env python3
"""Run apples-to-apples Fourneau dragrace comparative benchmarks across Goose, C, Node.js, and Python."""
import os, sys, time, subprocess, shutil, urllib.request, argparse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
EXE = ".exe" if os.name == "nt" else ""

def find_node():
    for p in [shutil.which("node"), r"C:\Program Files\nodejs\node.exe"]:
        if p and os.path.exists(p):
            return p
    return None

def run_target(compare_bin, name, cmd, full_verify=False, scale=1):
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
        args = [compare_bin, "--port", str(port), "--name", name, "--scale", str(scale)]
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
    ap = argparse.ArgumentParser()
    ap.add_argument("scale_pos", nargs="?", type=int, default=None)
    ap.add_argument("--scale", type=int, default=None)
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build_win" if os.name == "nt" else "build"))
    ns = ap.parse_args()
    scale = ns.scale if ns.scale is not None else (ns.scale_pos if ns.scale_pos is not None else 2)
    build_dir = ns.build_dir
    compare_bin = os.path.join(build_dir, "fourneau_compare" + EXE)

    targets = [
        ("Goose Fourneau (-O2)", [os.path.join(build_dir, "fourneau_server" + EXE), "--port", "0", "--allow-quit"], True),
    ]
    ref_c = os.path.join(build_dir, "fourneau_ref_c" + EXE)
    if os.path.exists(ref_c):
        targets.append(("C Baseline (clang -O2)", [ref_c, "--port", "0", "--allow-quit"], False))
    node = find_node()
    if node:
        nv = subprocess.check_output([node, "-v"], text=True).strip()
        targets.append((f"Node.js {nv} (node:http)", [node, os.path.join(ROOT, "bench", "fourneau", "ref_node.mjs"), "--port", "0", "--allow-quit"], False))
    pyv = f"{sys.version_info.major}.{sys.version_info.minor}"
    targets.append((f"Python {pyv} (http.server)", [sys.executable, os.path.join(ROOT, "bench", "fourneau", "ref_python.py"), "--port", "0", "--allow-quit"], False))

    rows = []
    for name, cmd, fv in targets:
        s, backend = run_target(compare_bin, name, cmd, full_verify=fv, scale=scale)
        rows.append((name, backend, s))

    print("\n### Comparative Summary (req/s, higher is better)\n")
    print("| Server | Plaintext | Echo 4 KiB | Templates 23 KiB | SSE (10 ev) | Churn (close) | Conduit Read | Conduit Write (1c) | Conduit Write (8c) |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for name, _, s in rows:
        if s:
            print(f"| {name} | {int(s[2]):,} | {int(s[3]):,} | {int(s[4]):,} | {int(s[5]):,} | {int(s[6]):,} | {int(s[7]):,} | {int(s[8]):,} | {int(s[9]):,} |")

if __name__ == "__main__":
    main()
