"""`--contracts-prop` through the command line: the contracts of a file
as seeded property tests (a counterexample with the seed that replays it, the same output for
the same seed, a broken body found, functions the generator cannot make arguments for listed)."""
import os
import re
import tempfile
from pathlib import Path

import toolchain as tc

PROPS = """fn clamp(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
    ensures result >= lo && result <= hi
{
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

// Broken on purpose: an off-by-one at the top, only for hi >= lo + 2.
fn clamp_bad(x: i64, lo: i64, hi: i64) -> i64
    requires lo <= hi
    ensures result >= lo && result <= hi
{
    if x < lo { return lo; }
    if x > hi { return hi + 1; }
    x
}

fn total(xs: i64[:]) -> i64
    requires xs.len < 8
    ensures result >= 0 || xs.len > 0
{
    var s = 0;
    for x in xs { s += x; }
    s
}

fn generic<T>(x: T) -> T ensures true { x }

fn main() { print(clamp(1, 0, 2)); }
"""

def check_contracts_prop(exe, base):
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="contracts-prop-", dir=base) as tmp:
        root = Path(tmp)
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(root / "home")

        def run(argv):
            code, out, err = tc.run_capture([str(a) for a in argv], cwd=root, env=env, timeout=300)
            return code, out + err

        def require(good, what, text):
            if not good:
                raise RuntimeError(f"contracts-prop: {what}:\n{text}")

        (root / "props.goose").write_text(PROPS)
        code, text = run([exe, "run", "--contracts-prop", "props.goose"])
        require(code == 1, "a broken body fails the run", text)
        require("ok   props.goose::prop_clamp:" in text, "the sound function passes", text)
        require("ok   props.goose::prop_total:" in text, "an array argument is generated", text)
        m = re.search(r"FAIL props.goose::prop_clamp_bad seed=(\d+): ensures failed: result >= lo && "
                      r"result <= hi with \(x = (-?\d+), lo = (-?\d+), hi = (-?\d+)\)", text)
        require(m, "the counterexample names the clause and the arguments", text)
        x, lo, hi = int(m[2]), int(m[3]), int(m[4])
        require(lo <= hi and x > hi, "the arguments pass requires and break the body", text)
        require("skip props.goose: generic: generic" in text, "a generic function is listed as skipped", text)
        # The seed replays it, and the same options give the same text.
        seed = m[1]
        code2, text2 = run([exe, "run", "--contracts-prop", "--replay", seed, "--filter", "clamp_bad", "props.goose"])
        require(code2 == 1 and f"FAIL props.goose::prop_clamp_bad seed={seed}:" in text2, "--replay SEED reproduces it", text2)
        code3, text3 = run([exe, "run", "--contracts-prop", "props.goose"])
        require(text3 == text, "the same seed gives the same run", text3)
        code4, text4 = run([exe, "run", "--contracts-prop", "--seed", "7", "--filter", "prop_clamp", "props.goose"])
        require("seeds 7 to 16" in text4, "--seed moves the attempts", text4)
        # Without the flag the file is an ordinary program.
        code5, text5 = run([exe, "run", "props.goose"])
        require(code5 == 0 and text5.strip() == "1", "the file still runs as itself", text5)
