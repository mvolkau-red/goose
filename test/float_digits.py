"""The runtime's shortest float digits against the bignum algorithm they replaced
(test/float_digits.c). The code under test is cut out of src/runtime/runtime_impl.h."""
import tempfile
from pathlib import Path

import toolchain as tc

ROOT = Path(__file__).resolve().parents[1]
FROM, TO = "/* Shortest digits by Schubfach", "/* The text of a finite float from its fields"


def check_float_digits(cc, base):
    """Returns why it was skipped, or None when the check ran; raises RuntimeError on a failure."""
    if cc is None or cc.style != "gcc":
        return "no gcc-style C compiler"
    src = (ROOT / "src/runtime/runtime_impl.h").read_text(encoding="utf-8")
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="float-digits-", dir=base) as tmp:
        root = Path(tmp)
        tc.write_text(root / "under_test.inc", src[src.index(FROM):src.index(TO)])
        exe = root / "float_digits"
        code, out, err = tc.run_capture([cc.cc, "-O2", "-I", root, "-o", exe,
                                         ROOT / "test/float_digits.c", "-lm"])
        if code != 0:
            raise RuntimeError(f"float digits: compile failed\n{out}{err}")
        code, out, err = tc.run_capture([exe, "100000", "8209"], timeout=600)
        if code != 0:
            raise RuntimeError(f"float digits differ from the bignum algorithm\n{out}{err}")
    return None
