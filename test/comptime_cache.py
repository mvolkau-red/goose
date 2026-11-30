"""`#insert #run` through the command line: the result of a run is kept under
GOOSE_HOME/comptime and used again while the program, the arguments and every
file it read are the same; a changed data file or generator runs it again; a
relative path in the program is relative to the including file, not to the
working directory; --dump-comptime writes the text and names it in errors; an
abort is an error at the directive; --stats counts runs, hits and time."""
import os
import re
import tempfile
import time
from pathlib import Path

import toolchain as tc
from lsp_protocol import Client, uri_of

GEN = """import std;
import os;
import comptime;

fn table(name: u8[:], path: u8[:]) {
    var text: u8[>..] = [];
    if !read_file(path, text) { abort("no data file"); }
    var out: u8[>..] = [];
    format(out, "let ", name, " = ", trim(text), ";\\n");
    emit(out);
}

fn rows(name: u8[:]) {
    var all: u8[>..] = [];
    decls(all);
    var n = 0;
    for line in split(all, '\\n') {
        if line.len > 0 { n += 1; }
    }
    var out: u8[>..] = [];
    format(out, "let ", name, " = ", n, ";\\n");
    emit(out);
}
"""

GEN2 = r"""import std;
import comptime;

fn spin() {
    var i = 0;
    while true { i += 1; }
}

fn mapped() {
    emit("//#line 42 \"Spec.tla\"\n");
    emit("fn a() -> i64 { return 1; }\n");
    emit("fn b() -> i64 { return 2; }\n");
    emit("fn c() -> i64 { return no_such_fn(1); }\n");
}

fn mapped_syntax() {
    emit("//#line 5 \"Spec.tla\"\n");
    emit("fn a() { }\n");
    emit("fn b() { }\n");
    emit("fn c( { }\n");
}
"""

GEN3 = r"""import std;
import comptime;

fn make_pick() {
    emit("fn pick(n: i64) -> i64 {\n");
    emit("    let a = [10, 20, 30];\n");
    emit("    return a[n];\n");
    emit("}\n");
}
"""

MAIN = """import std;
import .lib.gen;

#insert #run table("LIMIT", "data.txt");

fn main() { print(LIMIT); }
"""


def check_comptime_cache(exe, base):
    """Raises RuntimeError on a failure."""
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comptime-", dir=base) as tmp:
        root = Path(tmp)
        home = root / "home"
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(home)

        def run(argv, cwd=root):
            code, out, err = tc.run_capture([str(a) for a in argv], cwd=cwd, env=env, timeout=300)
            return code, out + err

        def require(good, what, text):
            if not good:
                raise RuntimeError(f"comptime: {what}:\n{text}")

        def printed(text):
            """What the program printed: the one line of digits, apart from the --stats lines."""
            m = re.search(r"^(\d+)$", text, re.M)
            return m.group(1) if m else None

        def counts(text):
            m = re.search(r"comptime: (\d+) run\(s\), (\d+) cache hit\(s\)", text)
            return (int(m.group(1)), int(m.group(2))) if m else None

        prog = root / "app" / "main.goose"
        (root / "app" / "lib").mkdir(parents=True)
        tc.write_text(root / "app" / "lib" / "gen.goose", GEN)
        tc.write_text(root / "app" / "data.txt", "41\n")
        tc.write_text(prog, MAIN)

        # The first compile runs the program; the working directory is not the file's.
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0) and printed(text) == "41",
                "a first run is a run, and its table is in the program", text)
        require(list((home / "comptime").glob("*.txt")), "an entry under GOOSE_HOME/comptime", text)
        # The second one is a hit, and the program is the same.
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (0, 1) and printed(text) == "41",
                "an unchanged program is a cache hit", text)
        # A file the program read changes: it runs again, with the new text.
        tc.write_text(root / "app" / "data.txt", "42\n")
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0) and printed(text) == "42",
                "a changed data file runs the program again", text)
        code, text = run([exe, "run", "--stats", prog])
        require(counts(text) == (0, 1), "and the new result is kept", text)
        # The generator changes: so does the key.
        tc.write_text(root / "app" / "lib" / "gen.goose", GEN + "\nfn unused() { }\n")
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0), "a changed generator runs it again", text)
        # The file is gone: the entry is no longer good, and the abort is the compile's error.
        (root / "app" / "data.txt").unlink()
        code, text = run([exe, "check", "--stats", prog])
        require(code != 0 and "no data file" in text and "main.goose:4" in text,
                "an abort is an error at the directive, with its message", text)

        # The text as compiled is a file beside the including file, with a header, after a cold
        # run and after a hit alike; --dump-comptime puts it elsewhere.
        def posix(s):
            return str(s).replace("\\", "/")

        tc.write_text(root / "app" / "data.txt", "7\n")
        gen = root / "app" / "comptime-generated" / "main.run1.goose"
        code, text = run([exe, "check", "--stats", prog])
        body = gen.read_text() if gen.is_file() else ""
        lines = body.split("\n")
        require(code == 0 and counts(text) == (1, 0) and body.endswith("let LIMIT = 7;\n")
                and lines[0].startswith("// Written by the compiler: the text of the #insert #run at ")
                and lines[0].endswith("main.goose:4") and lines[1].endswith('#run table("LIMIT", "data.txt")')
                and lines[2].startswith("// cache key "), "a cold run writes the generated text beside the file", text)
        gen.unlink()
        code, text = run([exe, "check", "--stats", prog])
        require(code == 0 and counts(text) == (0, 1) and gen.is_file() and gen.read_text() == body,
                "and a cache hit writes it again, the same", text)
        dumped = root / "dump"
        code, text = run([exe, "check", "--dump-comptime", dumped, prog])
        require(code == 0 and (dumped / "main.run1.goose").read_text() == body,
                "--dump-comptime puts it in another directory", text)
        bad = root / "app" / "bad.goose"
        tc.write_text(bad, MAIN.replace("fn main() { print(LIMIT); }", "fn main() { print(LIMIT + nothing); }"))
        code, text = run([exe, "check", bad])
        require(code != 0 and "nothing" in text and "bad.goose:" in text,
                "an error in the program itself still names the program", text)
        tc.write_text(root / "app" / "data.txt", "7 +\n")
        code, text = run([exe, "check", prog])
        require(code != 0 and re.search(r"^" + re.escape(posix(gen)) + ":4: error", posix(text), re.M)
                and "in the text emitted by the #run at" in text,
                "an error in the text names the file that was compiled, at its line, and the directive", text)

        # A run-time abort in generated text names that file, and so do -g's #line directives.
        tc.write_text(root / "app" / "lib" / "gen3.goose", GEN3)
        rt = root / "app" / "rt.goose"
        tc.write_text(rt, "import std;\nimport os;\nimport .lib.gen3;\n\n#insert #run make_pick();\n\n"
                          "fn main() { print(pick(arg_count() + 4)); }\n")
        rtgen = root / "app" / "comptime-generated" / "rt.run1.goose"
        code, text = run([exe, "run", rt])
        require(code != 0 and "out of bounds" in text and posix(rtgen) + ":6" in posix(text),
                "a run-time abort in the text names the file and line that were compiled", text)
        cfile = root / "rt.c"
        code, text = run([exe, "-g", "-o", cfile, rt])
        require(code == 0 and re.search(r'#line 6 "[^"]*comptime-generated/rt\.run1\.goose"', cfile.read_text()),
                "a -g build's C has #line directives for the generated text", text)

        # The declarations parsed before the directive, as rows: the program is
        # run again when they change.
        tc.write_text(root / "app" / "data.txt", "7\n")
        decl = root / "app" / "decl.goose"
        tc.write_text(decl, 'import std;\nimport .lib.gen;\nstruct A { x: i64, y: i64 }\n'
                            'fn f(a: i64) -> i64 requires a > 0 { a }\n'
                            '#insert #run rows("N");\nfn main() { print(N); }\n')
        code, text = run([exe, "run", "--stats", decl])
        first = printed(text)
        require(code == 0 and counts(text) == (1, 0) and first and int(first) >= 5,
                "comptime.decls lists what was parsed before the directive", text)
        code, text = run([exe, "run", "--stats", decl])
        require(counts(text) == (0, 1) and printed(text) == first, "its result is kept", text)
        tc.write_text(decl, decl.read_text().replace("x: i64, y: i64", "x: i64, y: i64, z: i64"))
        code, text = run([exe, "run", "--stats", decl])
        require(counts(text) == (1, 0) and int(printed(text)) == int(first) + 1,
                "and run again when a declaration changes", text)

        # A program that never ends is ended at its limit, with an error at the directive.
        tc.write_text(root / "app" / "lib" / "gen2.goose", GEN2)
        spin = root / "app" / "spin.goose"
        tc.write_text(spin, "import std;\nimport .lib.gen2;\n\n#insert #run spin();\n\nfn main() {}\n")
        started = time.time()
        code, text = run([exe, "check", "--comptime-limit", "0.3", spin])
        require(code != 0 and "limit of 0.3 s of CPU time (--comptime-limit)" in text and "spin.goose:4" in text
                and time.time() - started < 60, "a looping #run is ended at its limit", text)
        code, text = run([exe, "check", "--comptime-limit", "soon", spin])
        require(code != 0 and "--comptime-limit takes a number" in text, "a bad limit is refused", text)

        # //#line: errors in the text name the file and line it says, and the directive.
        mapped = root / "app" / "mapped.goose"
        tc.write_text(mapped, "import std;\nimport .lib.gen2;\n\n#insert #run mapped();\n\nfn main() {}\n")
        code, text = run([exe, "check", mapped])
        require(code != 0 and re.search(r"^Spec\.tla:44: error: unknown function: no_such_fn", text, re.M)
                and re.search(r"^  in the text emitted by the #run at .*mapped\.goose:4 \(line 7 of ", text, re.M),
                "an error in the text reports the line //#line maps it to, and the directive", text)
        tc.write_text(mapped, "import std;\nimport .lib.gen2;\n\n#insert #run mapped_syntax();\n\nfn main() {}\n")
        code, text = run([exe, "check", mapped])
        require(code != 0 and re.search(r"^Spec\.tla:7: error: ", text, re.M)
                and "in the text emitted by the #run at" in text,
                "and so does a syntax error", text)

        # The editor sees the names of a result that was kept, and runs nothing.
        tc.write_text(root / "app" / "data.txt", "5\n")
        code, text = run([exe, "check", prog])
        require(code == 0, "the program checks", text)
        for label, lsp_home, want_errors in (("kept", home, False), ("not kept", root / "home2", True)):
            client = Client(exe, root, {**env, "GOOSE_HOME": str(lsp_home)})
            try:
                client.request("initialize", {"capabilities": {},
                                              "initializationOptions": {"entryFiles": [str(prog)]}})
                client.send("initialized", {}, request=False)
                client.send("textDocument/didOpen", {"textDocument": {
                    "uri": uri_of(prog), "languageId": "goose", "version": 1, "text": prog.read_text()}},
                    request=False)
                diags = client.diagnostics_for(uri_of(prog))
                errors = [d["message"] for d in diags if d.get("severity") == 1]
                require(bool(errors) == want_errors and (not want_errors or any("LIMIT" in e for e in errors)),
                        f"the editor with a result {label}: its errors", str(errors))
            finally:
                client.request("shutdown", None)
                client.send("exit", request=False)
                client.p.wait(timeout=30)

        # comptime.fail: the generator's input has the error, the directive is a note under it.
        tc.write_text(root / "app" / "lib" / "gen4.goose",
                      "import std;\nimport comptime;\n\nfn bad() { fail(\"no such action\", \"Spec.tla\", 12); }\n")
        failing = root / "app" / "failing.goose"
        tc.write_text(failing, "import std;\n#import .lib.gen4;\n\n#insert #run bad();\n\nfn main() {}\n")
        code, text = run([exe, "check", failing])
        require(code != 0 and re.search(r"^Spec\.tla:12: error: no such action$", text, re.M)
                and re.search(r"^  in the #insert #run at .*failing\.goose:4 \(bad\(\)\)$", text, re.M),
                "comptime.fail reports the generator's input line, with the directive under it", text)
