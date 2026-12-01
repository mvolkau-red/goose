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


VGEN = """import std;
import os;
import comptime;

struct Item { a: i32, b: i32 }

fn numbers(path: u8[:]) -> i64[>..] {
    var text: u8[>..] = [];
    if !read_file(path, text) { abort("no data file"); }
    var out: i64[>..] = [];
    for line in split(text, '\\n') {
        let v, ok = parse_int(trim(line));
        if ok { out.push(v); }
    }
    return out;
}

fn limit(path: u8[:]) -> i64 {
    let n = numbers(path);
    return n.len;
}

fn nothing() { }
fn limited() -> u32[..4] { var t: u32[..4] = []; return t; }
fn items() -> Item[>..] { var t: Item[>..] = []; t.push(Item { a: 1, b: 2 }); return t; }

fn lines(n: i64) {
    var out: u8[>..] = [];
    for i in 0..n { format(out, "total += ", i, ";\\n"); }
    emit(out);
}

fn broken() {
    emit("total += 1;\\n");
    emit("total += ;\\n");
}

fn overrun() {
    emit("let a = [1, 2, 3];\\n");
    emit("total += a[total + 9];\\n");
}

fn structs() {
    var out: u8[>..] = [];
    let n = decl_structs();
    format(out, "let N = ", n.len, ";\\n");
    emit(out);
}
"""

VMAIN = """import std;
import .lib.vgen;

let T = #run numbers("data.txt");

fn main() {
    var total = 0;
    for x in T { total += x; }
    print(total, " ", #run limit("data.txt"));
}
"""


def check_comptime_value(exe, base):
    """`#run f(args)` as a value, in a body, and the typed declaration tables, through the command
    line: the bytes are kept like text is, a changed file or generator runs the program again, a
    value that cannot be baked is an error at the `#run`, and errors in the statements a
    `#insert #run` emits name the file they were compiled from."""
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comptime-value-", dir=base) as tmp:
        root = Path(tmp)
        home = root / "home"
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(home)

        def run(argv, cwd=root):
            code, out, err = tc.run_capture([str(a) for a in argv], cwd=cwd, env=env, timeout=300)
            return code, out + err

        def require(good, what, text):
            if not good:
                raise RuntimeError(f"comptime value: {what}:\n{text}")

        def counts(text):
            m = re.search(r"comptime: (\d+) run\(s\), (\d+) cache hit\(s\)", text)
            return (int(m.group(1)), int(m.group(2))) if m else None

        def printed(text):
            m = re.search(r"^(\d+ \d+)$", text, re.M)
            return m.group(1) if m else None

        def posix(s):
            return str(s).replace("\\", "/")

        app = root / "app"
        (app / "lib").mkdir(parents=True)
        tc.write_text(app / "lib" / "vgen.goose", VGEN)
        tc.write_text(app / "data.txt", "5\n6\n7\n")
        prog = app / "main.goose"
        tc.write_text(prog, VMAIN)

        # Two values: the table and the count. Run, kept, and run again when what it read changes.
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (2, 0) and printed(text) == "18 3",
                "a first run runs each #run and the table is in the program", text)
        require(list((home / "comptime").glob("*.txt")), "entries under GOOSE_HOME/comptime", text)
        require(not (app / "comptime-generated").exists(),
                "a value leaves no generated file beside the source", text)
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (0, 2) and printed(text) == "18 3",
                "an unchanged program is two cache hits", text)
        tc.write_text(app / "data.txt", "5\n6\n7\n8\n")
        code, text = run([exe, "run", "--stats", prog])
        require(code == 0 and counts(text) == (2, 0) and printed(text) == "26 4",
                "a changed data file runs the programs again, with new data", text)
        tc.write_text(app / "lib" / "vgen.goose", VGEN + "\nfn unused() { }\n")
        code, text = run([exe, "run", "--stats", prog])
        require(counts(text) == (2, 0), "and so does a changed generator", text)

        # The static data is in the C.
        cfile = root / "main.c"
        code, text = run([exe, "-o", cfile, prog])
        require(code == 0 and "static const uint8_t gs_blob" in cfile.read_text(),
                "the value is static data in the C", text)

        # What cannot be baked, an abort, and a type the file cannot spell: errors at the #run.
        def check(body, want, what, imports="import .lib.vgen;"):
            f = app / "e.goose"
            tc.write_text(f, f"import std;\n{imports}\n\n{body}\n\nfn main() {{}}\n")
            code, text = run([exe, "check", f])
            require(code != 0 and all(re.search(w, text) for w in want), what, text)

        check("let A = #run limited();", [r"a #run's value must be flat, fixed-size data", r"u32\[\.\.4\]"],
              "a limited array is not baked")
        check("let A = #run nothing();", [r"a #run's value must be data, not void"], "nothing is not a value")
        check("let A = #run items();", [r"e\.goose:4: error: unknown type: Item"],
              "a type of a #import module is not one the file can spell", imports="#import .lib.vgen;")
        (app / "data.txt").unlink()
        check("let A = #run numbers(\"data.txt\");", [r"e\.goose:4: error: the #run's program aborted: no data file"],
              "an abort is an error at the #run, with its message")
        tc.write_text(app / "data.txt", "1\n")

        # Statements emitted into a body: the text is a file, and errors name it.
        def body_program(call):
            tc.write_text(app / "body.goose", "import std;\nimport .lib.vgen;\n\nfn main() {\n    var total = 0;\n"
                          f"    #insert #run {call};\n    print(total);\n}}\n")
            return app / "body.goose"

        gen = app / "comptime-generated" / "body.run1.goose"
        code, text = run([exe, "run", "--stats", body_program("lines(4)")])
        require(code == 0 and counts(text) == (1, 0) and re.search(r"^6$", text, re.M) and gen.is_file()
                and "total += 3;" in gen.read_text(), "statements emitted into a body run, and are a file", text)
        code, text = run([exe, "run", "--stats", app / "body.goose"])
        require(counts(text) == (0, 1), "and are kept", text)
        code, text = run([exe, "check", body_program("broken()")])
        require(code != 0 and re.search(r"comptime-generated/body\.run1\.goose:5: error", posix(text))
                and "in the text emitted by the #run at" in text,
                "an error in emitted statements names the file that was compiled", text)
        code, text = run([exe, "run", body_program("overrun()")])
        require(code != 0 and "out of bounds" in text and "body.run1.goose:5" in posix(text),
                "a run-time abort in emitted statements names that file and line", text)

        # The declarations as flat structs: the run depends on them, as it does on the text.
        decl = app / "decl.goose"
        tc.write_text(decl, "import std;\nimport .lib.vgen;\nstruct A { x: i64 }\n#insert #run structs();\n"
                            "fn main() { print(N, \" \", N); }\n")
        code, text = run([exe, "run", "--stats", decl])
        require(code == 0 and counts(text) == (1, 0) and printed(text) == "1 1", "the flat tables are filled", text)
        code, text = run([exe, "run", "--stats", decl])
        require(counts(text) == (0, 1), "and kept", text)
        tc.write_text(decl, decl.read_text().replace("struct A { x: i64 }", "struct A { x: i64 }\nstruct B { y: i64 }"))
        code, text = run([exe, "run", "--stats", decl])
        require(counts(text) == (1, 0) and printed(text) == "2 2", "and run again when a declaration changes", text)

        # The editor: a value it has a kept result for is known, one it has not is an error.
        tc.write_text(app / "data.txt", "5\n6\n7\n")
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
                require(bool(errors) == want_errors and (not want_errors or any("has no value" in e for e in errors)),
                        f"the editor with a value {label}: its errors", str(errors))
            finally:
                client.request("shutdown", None)
                client.send("exit", request=False)
                client.p.wait(timeout=30)


IGEN = """import std;
import os;
import comptime;

fn from_text(name: u8[:], text: u8[:]) {
    var out: u8[>..] = [];
    format(out, "let ", name, " = ", trim(text), ";\\n");
    emit(out);
}

fn from_path(name: u8[:], path: u8[:]) {
    var text: u8[>..] = [];
    if !read_file(path, text) { abort("no data file"); }
    from_text(name, text);
}
"""


def check_comptime_inputs(exe, base):
    """`#import_file "x" as name;`: the declared file's content is in the key (so an edit runs the
    program again with no tracking), the program reads it as a global, a read of any other file is
    a warning and under --comptime-strict an error, on a run and on a cache hit alike."""
    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comptime-inputs-", dir=base) as tmp:
        root = Path(tmp)
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(root / "home")
        app = root / "app"
        (app / "lib").mkdir(parents=True)
        tc.write_text(app / "lib" / "igen.goose", IGEN)
        prog = app / "main.goose"
        data = app / "data.txt"
        undeclared = r"main\.goose:5: warning: the #run reads \S+data\.txt, which no #import_file declares"

        def run(args):
            code, out, err = tc.run_capture([str(exe), *args], cwd=root, env=env, timeout=300)
            return code, out + err

        def require(good, what, text):
            if not good:
                raise RuntimeError(f"comptime inputs: {what}:\n{text}")

        def counts(text):
            m = re.search(r"comptime: (\d+) run\(s\), (\d+) cache hit\(s\)", text)
            return (int(m.group(1)), int(m.group(2))) if m else None

        def source(call, declare):
            tc.write_text(prog, "import std;\nimport .lib.igen;\n\n"
                          + ('#import_file "data.txt" as data;\n' if declare else "\n")
                          + f"#insert #run {call};\n\nfn main() {{ print(LIMIT); }}\n")

        # The file as the program's own global: nothing is read by the program, nothing is warned of.
        tc.write_text(data, "41\n")
        source('from_text("LIMIT", data)', True)
        code, text = run(["run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0) and "41" in text.split() and "no #import_file" not in text,
                "a declared file is the program's global", text)
        code, text = run(["run", "--stats", prog])
        require(counts(text) == (0, 1), "and the result is kept", text)
        # An edit changes the key itself: a different entry, run again.
        tc.write_text(data, "42\n")
        code, text = run(["run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0) and "42" in text.split(), "an edit of the declared file runs it again", text)

        # A declared file is also one the program may open by its path.
        source('from_path("LIMIT", "data.txt")', True)
        code, text = run(["run", "--stats", "--comptime-strict", prog])
        require(code == 0 and "42" in text.split() and "no #import_file" not in text,
                "a declared file may be opened by path, even under --comptime-strict", text)

        # A file nobody declared: a warning, on the run and on the hit; an error under the flag.
        source('from_path("LIMIT", "data.txt")', False)
        code, text = run(["run", "--stats", prog])
        require(code == 0 and counts(text) == (1, 0) and re.search(undeclared, text), "an undeclared read warns", text)
        code, text = run(["run", "--stats", prog])
        require(code == 0 and counts(text) == (0, 1) and re.search(undeclared, text), "and warns on a cache hit", text)
        code, text = run(["check", "--comptime-strict", prog])
        require(code != 0 and "which no #import_file declares (--comptime-strict)" in text,
                "--comptime-strict refuses it on a cache hit", text)
        tc.write_text(data, "43\n")
        code, text = run(["check", "--comptime-strict", prog])
        require(code != 0 and "which no #import_file declares (--comptime-strict)" in text and "main.goose:5" in text,
                "and on a run, where the read itself is refused", text)

        # What cannot be declared: a file that is not there, a name used twice.
        source('from_text("LIMIT", data)', True)
        data.unlink()
        code, text = run(["check", prog])
        require(code != 0 and "#import_file: cannot open" in text and "main.goose:5" in text,
                "a declared file that is not there is an error at the directive", text)
        tc.write_text(data, "1\n")
        tc.write_text(prog, prog.read_text().replace('as data;\n', 'as data;\n#import_file "data.txt" as data;\n'))
        code, text = run(["check", prog])
        require(code != 0 and "duplicate #import_file name: data" in text, "a name declared twice is an error", text)


BIG_GEN = """import std;
import comptime;

fn big() {
    var out: u8[>..] = [];
    for i in 30000 { format(out, "let V", i, " = ", i, ";\\n"); }
    format(out, "let LAST = 7;\\n");
    emit(out);
}
"""

BIG_MAIN = "import std;\nimport .gen;\n\n#insert #run big();\n\nfn main() { print(LAST); }\n"


def check_comptime_race(exe, base):
    """An entry another process (or a crash) left cut short is never a cache hit, and
    processes that start together on a cold cache all get the right program.
    Raises RuntimeError on a failure."""
    import shutil
    import subprocess

    base = Path(base).resolve()
    base.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="comptime-race-", dir=base) as tmp:
        root = Path(tmp)
        home = root / "home"
        env = {k: v for k, v in os.environ.items() if k != "GOOSE_STDLIB"}
        env["GOOSE_HOME"] = str(home)
        tc.write_text(root / "gen.goose", BIG_GEN)
        prog = root / "main.goose"
        tc.write_text(prog, BIG_MAIN)

        def start():
            return subprocess.Popen([str(exe), "run", "--stats", str(prog)], cwd=root, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)

        def finish(p, what):
            out = tc.decode(p.communicate(timeout=300)[0])
            if p.returncode != 0 or not re.search(r"^7$", out, re.M):
                raise RuntimeError(f"comptime race: {what}:\n{out}")
            return out

        # An entry cut off anywhere after its header, as a crash in the middle of a write leaves it.
        finish(start(), "the first run")
        entries = list((home / "comptime").glob("*.txt"))
        if len(entries) != 1:
            raise RuntimeError(f"comptime race: expected one entry, found {entries}")
        whole = entries[0].read_bytes()
        body = whole.index(b"\n---\n") + 5
        for cut in (body, body + 1, (body + len(whole)) // 2, len(whole) - 1):
            entries[0].write_bytes(whole[:cut])
            out = finish(start(), f"an entry cut at byte {cut} of {len(whole)} is not a cache hit")
            if "1 run(s), 0 cache hit(s)" not in out:
                raise RuntimeError(f"comptime race: an entry cut at byte {cut} of {len(whole)} "
                                   f"was used:\n{out}")
            if entries[0].read_bytes() != whole:
                raise RuntimeError("comptime race: the entry was not written again whole")

        # Processes that start one after another across a cold run and its write.
        for _ in range(4):
            shutil.rmtree(home / "comptime", ignore_errors=True)
            workers = []
            for _ in range(24):
                workers.append(start())
                time.sleep(0.03)
            for w in workers:
                finish(w, "a process that started during another's cold run")
            if list((home / "comptime").glob("*.tmp")):
                raise RuntimeError("comptime race: a temporary file was left in the cache")
