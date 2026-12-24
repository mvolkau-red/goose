"""`--audit`: every `extern fn` and `trusted fn` the program reaches, by source file, with its line
and, for an extern, its C symbol. One that is declared and never called is not listed; one whose
call the optimizer inlines is (the walk is made before it runs); the standard library's are the
standard library's own files."""
import tempfile
from pathlib import Path

import toolchain as tc

FFI = (
    "// A module with a C function behind a signature, one nobody calls, and trusted code.\n"
    "extern fn root(x: f64) -> f64 = \"gs_sqrt\";\n"
    "extern fn spare(x: f64) -> f64 = \"gs_sqrt\";\n"
    "trusted fn twice(n: i64) -> i64 { return n * 2; }\n"
    "fn safe(x: f64) -> f64 { return root(x); }\n"
)

MAIN = (
    "import std;\n"
    "import .lib.ffi;\n"
    "\n"
    "fn main() { print(safe(4.0), \" \", twice(3), \" \", hash(\"a string of 20 bytes\")); }\n"
)


def check_audit(exe, base):
    """Raises RuntimeError on a failure."""
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="audit-", dir=base) as tmp:
        root = Path(tmp)
        (root / "lib").mkdir()
        tc.write_text(root / "lib" / "ffi.goose", FFI)
        tc.write_text(root / "main.goose", MAIN)
        code, out, err = tc.run_capture([str(exe), "check", "--audit", "main.goose"], cwd=root)
        if code != 0:
            raise RuntimeError(f"audit: the program does not check:\n{out}{err}")
        out += err   # the report goes where --stats does, which is stderr under check
        lines = out.replace("\r\n", "\n").split("\n")
        # The file's heading, then its indented lines.
        heads = [i for i, l in enumerate(lines) if l.endswith("ffi.goose (program)")]
        if len(heads) != 1:
            raise RuntimeError(f"audit: no heading for the program's module:\n{out}")
        got = []
        for l in lines[heads[0] + 1:]:
            if not l.startswith("  "):
                break
            got.append(l)
        want = ['  2: extern fn root = "gs_sqrt"', "  4: trusted fn twice"]
        if got != want:
            raise RuntimeError(f"audit: the module's entries are\n{got}\nnot\n{want}\nin:\n{out}")
        # The standard library's externs that `hash` reaches are listed under its own file, and
        # the totals count every entry, the program's two among them.
        if not any(l.endswith("std.goose (stdlib)") for l in lines):
            raise RuntimeError(f"audit: no heading for the standard library:\n{out}")
        if not lines[0].startswith("audit: ") or " extern fn, " not in lines[0] or "trusted fn reached" not in lines[0]:
            raise RuntimeError(f"audit: no summary line first:\n{out}")
        # Without the option, nothing of it.
        code, out, err = tc.run_capture([str(exe), "check", "main.goose"], cwd=root)
        if code != 0 or "audit" in out + err:
            raise RuntimeError(f"audit: printed without --audit:\n{out}{err}")
