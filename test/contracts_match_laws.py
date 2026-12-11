#!/usr/bin/env python3
"""Compiler-law differential tests for match exhaustiveness and Z3 MatchExpr modeling.

Verifies two compiler laws across randomized inputs (seed-deterministic):
  1. Finite-domain interval-complement law (u8 / i8):
     - Any complete partition of the type's domain (including shuffled, multi-item arms)
       compiles without `_` and matches an exhaustive Python oracle on every domain value.
     - Removing any single value from the partition is rejected with
       `integer match requires a _ arm`.
     - Appending a `_` arm to a complete partition emits `unreachable _ arm`.
  2. Z3 first-match complement soundness law:
     - Multi-arm integer matches with exact first-match `ensures` are proved by Z3.
     - Injecting a 1-arm semantic bug causes Z3 to report `kept (not proved)`.
"""
import argparse
import os
import random
import subprocess
import sys
import tempfile


def fmt_interval(lo, hi, dom_hi):
    """Format inclusive [lo, hi] as Goose half-open match pattern items."""
    if lo == hi:
        return str(lo)
    if hi == dom_hi:
        return f"{lo}..{hi}, {hi}"
    return f"{lo}..{hi + 1}"


def random_partition(rng, dom_lo, dom_hi, n_cuts):
    cuts = sorted(rng.sample(range(dom_lo + 1, dom_hi + 1), n_cuts))
    pts = [dom_lo] + cuts + [dom_hi + 1]
    intervals = [(pts[i], pts[i + 1] - 1) for i in range(len(pts) - 1)]
    rng.shuffle(intervals)
    # Group into 2..4 multi-item arms to exercise non-contiguous interval merging.
    n_arms = rng.randint(2, min(4, len(intervals)))
    arms = [[] for _ in range(n_arms)]
    for i, iv in enumerate(intervals):
        arms[i % n_arms].append(iv)
    return [a for a in arms if a]


def run_goose(exe, src, extra_args=()):
    with tempfile.NamedTemporaryFile("w", suffix=".goose", delete=False, encoding="utf-8") as f:
        f.write(src)
        path = f.name
    try:
        return subprocess.run(
            [exe, path, *extra_args],
            capture_output=True,
            text=True,
            timeout=30,
        )
    finally:
        os.unlink(path)


def test_exhaustiveness_laws(exe, rng):
    for ty, dom_lo, dom_hi in [("u8", 0, 255), ("i8", -128, 127)]:
        for trial in range(5):
            arms = random_partition(rng, dom_lo, dom_hi, rng.randint(3, 6))
            arm_lines = []
            for idx, ivs in enumerate(arms):
                pats = ", ".join(fmt_interval(lo, hi, dom_hi) for lo, hi in ivs)
                arm_lines.append(f"        {pats} => {idx + 1},")
            body = "\n".join(arm_lines)

            # Law 1a: Complete partition compiles without `_` and matches oracle on every value.
            oracle = []
            for v in range(dom_lo, dom_hi + 1):
                for idx, ivs in enumerate(arms):
                    if any(lo <= v <= hi for lo, hi in ivs):
                        oracle.append(idx + 1)
                        break
            expected_sum = sum(oracle)
            src_ok = (
                f"fn f(x: {ty}) -> i64 {{\n"
                f"    match x {{\n{body}\n    }}\n}}\n"
                f"fn main() {{\n"
                f"    var s: i64 = 0;\n"
                f"    var i: i64 = {dom_lo};\n"
                f"    while i <= {dom_hi} {{\n"
                f"        s += f(i as {ty});\n"
                f"        i += 1;\n"
                f"    }}\n"
                f"    print(s);\n}}\n"
            )
            res = run_goose(exe, src_ok, ("--jit",))
            assert res.returncode == 0, f"{ty} trial {trial} failed:\n{res.stderr}\n{src_ok}"
            assert res.stdout.strip() == str(expected_sum), (
                f"{ty} trial {trial} oracle mismatch: got {res.stdout.strip()!r}, want {expected_sum}"
            )
            assert "unreachable _ arm" not in res.stderr, f"unexpected warning: {res.stderr}"

            # Law 1b: Appending `_` to a complete partition warns `unreachable _ arm`.
            src_warn = (
                f"fn f(x: {ty}) -> i64 {{\n"
                f"    match x {{\n{body}\n        _ => 0,\n    }}\n}}\n"
                f"fn main() {{ print(f(0)); }}\n"
            )
            res_w = run_goose(exe, src_warn, ("--check",))
            assert res_w.returncode == 0, f"warn check failed: {res_w.stderr}"
            assert "unreachable _ arm" in res_w.stderr, f"missing warning:\n{res_w.stderr}"

            # Law 1c: Dropping a single value from the partition is rejected.
            drop_lo, drop_hi = arms[0][0]
            hole = rng.randint(drop_lo, drop_hi)
            broken_arms = [list(a) for a in arms]
            broken_arms[0].pop(0)
            if hole > drop_lo:
                broken_arms[0].append((drop_lo, hole - 1))
            if hole < drop_hi:
                broken_arms[0].append((hole + 1, drop_hi))
            broken_arms = [a for a in broken_arms if a]
            b_lines = []
            for idx, ivs in enumerate(broken_arms):
                pats = ", ".join(fmt_interval(lo, hi, dom_hi) for lo, hi in ivs)
                b_lines.append(f"        {pats} => {idx + 1},")
            src_bad = (
                f"fn f(x: {ty}) -> i64 {{\n"
                f"    match x {{\n" + "\n".join(b_lines) + "\n    }\n}\n"
                f"fn main() {{ print(f(0)); }}\n"
            )
            res_b = run_goose(exe, src_bad, ("--check",))
            assert res_b.returncode != 0 and "integer match requires a _ arm" in res_b.stderr, (
                f"{ty} hole={hole} should fail exhaustiveness:\n{res_b.stderr}"
            )


def test_z3_complement_laws(exe, rng):
    for trial in range(4):
        c1, c2 = sorted(rng.sample(range(5, 240), 2))
        src_proved = (
            f"fn g(b: u8) -> u8\n"
            f"    ensures (b < {c1} && result == 1) || (b >= {c1} && b < {c2} && result == 2) || (b >= {c2} && result == 3)\n"
            f"{{\n"
            f"    match b {{\n"
            f"        0..{c1} => 1,\n"
            f"        {c1}..{c2} => 2,\n"
            f"        {c2}..255, 255 => 3,\n"
            f"    }}\n"
            f"}}\n"
            f"fn main() {{ print(g(0), g({c1}), g(255)); }}\n"
        )
        r_ok = run_goose(exe, src_proved, ("--contracts-report", "-O0", "--check"))
        assert r_ok.returncode == 0 and "ensures proved" in r_ok.stdout + r_ok.stderr, (
            f"Z3 failed to prove trial {trial}:\n{r_ok.stdout}\n{r_ok.stderr}"
        )

        # Flip one arm result -> Z3 must NOT prove it.
        src_buggy = src_proved.replace(f"{c2}..255, 255 => 3,", f"{c2}..255, 255 => 4,")
        r_bad = run_goose(exe, src_buggy, ("--contracts-report", "-O0", "--check"))
        out = r_bad.stdout + r_bad.stderr
        assert "kept (not proved)" in out, f"Z3 should refute buggy arm in trial {trial}:\n{out}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", default="./build/goose")
    ap.add_argument("--seed", type=int, default=20261203)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    test_exhaustiveness_laws(args.exe, rng)
    test_z3_complement_laws(args.exe, rng)
    print("contracts_match_laws: all interval-complement and Z3 soundness laws passed")


if __name__ == "__main__":
    main()
