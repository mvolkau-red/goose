"""`--comptime-pure` through the command line: a `#run` whose generator is a pure fn reads
nothing and runs under the flag (and `--stats` counts it), while one that reads a file runs
without the flag and is refused with it, naming the generator and the operation."""
import os
import re
import tempfile
from pathlib import Path

import toolchain as tc

PURE_GEN = """import comptime;
pure fn twice(x: i64) -> i64 { x * 2 }
fn gen() {
    var out: u8[>..] = [];
    format(out, "let K = ", twice(21), ";");
    emit(out);
}
"""

IMPURE_GEN = """import comptime;
import os;
fn gen() {
    var text: u8[>..] = [];
    read_file("data.txt", text);
    var out: u8[>..] = [];
    format(out, "let K = ", text.len, ";");
    emit(out);
}
"""

MAIN = "import .{mod};\n#insert #run gen();\nfn main() {{ print(K); }}\n"


def check_comptime_pure(exe, base):
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comptime-pure-", dir=base) as tmp:
        root = Path(tmp)
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(root / "home")

        def run(argv):
            code, out, err = tc.run_capture([str(a) for a in argv], cwd=root, env=env, timeout=300)
            return code, out + err

        def require(good, what, text):
            if not good:
                raise RuntimeError(f"comptime-pure: {what}:\n{text}")

        # A pure generator reads nothing; --comptime-pure refuses one that does.
        (root / "genp.goose").write_text(PURE_GEN)
        (root / "pure.goose").write_text(MAIN.format(mod="genp"))
        code, text = run([exe, "run", "--comptime-pure", "--stats", "pure.goose"])
        require(code == 0 and re.search(r"^42$", text, re.M), "a pure generator runs under --comptime-pure", text)
        require("1 with a pure generator" in text, "--stats counts the pure run", text)
        (root / "data.txt").write_text("abc")
        (root / "geni.goose").write_text(IMPURE_GEN)
        (root / "impure.goose").write_text(MAIN.format(mod="geni"))
        code, text = run([exe, "run", "impure.goose"])
        require(code == 0 and re.search(r"^3$", text, re.M), "a generator that reads a file runs without the flag", text)
        code, text = run([exe, "run", "--comptime-pure", "impure.goose"])
        require(code != 0 and "--comptime-pure: the #run's generator is not pure: gen" in text,
                "--comptime-pure refuses it, naming the generator", text)
        require("read_file" in text, "and the operation", text)
