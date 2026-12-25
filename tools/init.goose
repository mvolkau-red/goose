// Stage 50C (`CP-198`): Zero-ceremony `goose init [dir] [--name NAME] [--force]` project scaffolder.
import std, os, fs, cli;

fn print_usage() {
    print("usage: goose init [dir] [--name NAME] [--force]\n\n",
          "Scaffolds lib.goose, main.goose, test/main_test.goose, and build.goose in `dir` (default `.`).\n");
}

fn write_if_new(path: const u8[:], content: const u8[:], force: bool) -> bool, bool {
    if !force && file_exists(path) { return false, true; }
    return true, write_file(path, content);
}

fn main() {
    let av = args();
    var dir: u8[>..] = [];
    dir.append(".");
    var name: u8[>..] = [];
    var force = false;
    var has_dir = false;
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if cli::parse_common_flag(a) == cli::CommonFlag.Help { print_usage(); return; }
        if a == "--force" || a == "-f" { force = true; i += 1; continue; }
        if a == "--name" {
            if i + 1 >= av.len { eprint("goose init: --name requires a project name"); exit(2); }
            name.clear(); name.append(av[i + 1]); i += 2; continue;
        }
        if starts_with(a, "--name=") { name.clear(); name.append(a[7..]); i += 1; continue; }
        if starts_with(a, "-") { eprint("goose init: unknown option: ", a); exit(2); }
        if !has_dir { dir.clear(); dir.append(a); has_dir = true; i += 1; continue; }
        eprint("goose init: unexpected extra argument: ", a); exit(2);
    }
    if name.len == 0 {
        let base = fs::base(dir[..]);
        if base.len > 0 && base != "." && base != "/" { name.append(base); }
        else { name.append("hello_goose"); }
    }
    if !fs::make_dirs(dir[..]) { eprint("goose init: failed to create directory: ", dir[..]); exit(1); }
    var tdir: u8[>..] = [];
    fs::join(tdir, dir[..], "test");
    if !fs::make_dirs(tdir[..]) { eprint("goose init: failed to create test directory: ", tdir[..]); exit(1); }

    var p_lib:  u8[>..] = []; fs::join(p_lib,  dir[..], "lib.goose");
    var p_main: u8[>..] = []; fs::join(p_main, dir[..], "main.goose");
    var p_test: u8[>..] = []; fs::join(p_test, tdir[..], "main_test.goose");
    var p_bld:  u8[>..] = []; fs::join(p_bld,  dir[..], "build.goose");

    var esc_name: u8[>..] = [];
    for c in name[..] {
        if c == '\\' { esc_name.append("\\\\"); }
        else if c == '"' { esc_name.append("\\\""); }
        else if c == '\n' { esc_name.append("\\n"); }
        else if c == '\r' { esc_name.append("\\r"); }
        else if c == '\t' { esc_name.append("\\t"); }
        else if c == '$' { esc_name.append("$$"); }
        else { esc_name.push(c); }
    }
    let s_lib: const u8[:] = "namespace lib;\n\npure fn add(a: i64, b: i64) -> i64 { return a + b; }\n";
    var s_main: u8[>..] = [];
    format(s_main, "import std, lib;\n\nfn main() {\n    print(\"hello from ", esc_name[..], ": 2 + 3 = \", lib::add(2, 3));\n}\n");
    let s_test: const u8[:] = "import std;\nimport lib from \"..\";\n\nexpect lib::add(2, 3) == 5;\n\nfn main() {\n    assert(lib::add(20, 22) == 42);\n    print(\"PASS: main_test\");\n}\n";
    let s_bld: const u8[:] = "import std, os, proc;\n\nfn main() {\n    let av = args();\n    let task: const u8[:] = if av.len >= 2 { av[1] } else { \"test\" };\n    var gbin: u8[>..] = [];\n    resolve_goose_bin(gbin);\n    if task == \"test\" {\n        let r = proc::run([gbin[..], \"test\", \"test/main_test.goose\"]);\n        write_stdout(r.out[..]); write_stderr(r.err[..]);\n        if r.code != 0 { exit(r.code); }\n        return;\n    }\n    if task == \"run\" {\n        let r = proc::run([gbin[..], \"run\", \"main.goose\"]);\n        write_stdout(r.out[..]); write_stderr(r.err[..]);\n        if r.code != 0 { exit(r.code); }\n        return;\n    }\n    eprint(\"usage: goose do <test|run>\");\n    exit(2);\n}\n";

    let w0, ok0 = write_if_new(p_lib[..],  s_lib,     force);
    let w1, ok1 = write_if_new(p_main[..], s_main[..], force);
    let w2, ok2 = write_if_new(p_test[..], s_test,    force);
    let w3, ok3 = write_if_new(p_bld[..],  s_bld,     force);
    if !ok0 || !ok1 || !ok2 || !ok3 { eprint("goose init: failed writing scaffold files"); exit(1); }
    var created: i64 = 0;
    if w0 { created += 1; } if w1 { created += 1; } if w2 { created += 1; } if w3 { created += 1; }
    print("goose init: initialized `", name[..], "` in `", dir[..], "` (", created, " file(s) written)");
}
