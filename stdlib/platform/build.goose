// Goose standard platform: `#platform build;`
// Turns a `build.goose` file's top-level statements into a `goose do [step]` DAG script.
namespace build;

import std, comptime, checks;

struct Params {
    manifest: const u8[:] = ".goose_build.manifest",
    strict:   bool = true,
}

fn prelude(p: Params) {
    var m_esc: u8[>..] = [];
    ct_escape_quoted(p.manifest, m_esc);
    emit("import std, os, fs, proc, build;\n");
    emit("let args = args();\n");
    emit("let step_arg: const u8[:] = if args.len > 1 { args[1] } else { \"default\" };\n");
    emit("let build_manifest: const u8[:] = \"");
    emit(m_esc[..]);
    emit("\";\n");
}

fn entry(p: Params) {
    let _ = p;
    let pool = decl_pool();
    let fns = decl_fns();
    var out: u8[>..] = [];
    var tf: const u8[:] = pool[..0];
    var tl: i64 = 0;
    for f in fns {
        if decl_str(pool, f.name) == "__top" { tf = decl_str(pool, f.file); tl = f.line; break; }
    }
    out.append("fn main() {\n");
    if tf.len > 0 { emit_line_dir(out, tf, tl); }
    out.append("    let __top_code, __top_ok = __top();\n");
    if tf.len > 0 { emit_line_reset(out); }
    out.append("    if !__top_ok { exit(if __top_code != 0 { __top_code } else { 1 }); }\n");
    out.append("    if __top_code != 0 { exit(__top_code); }\n}\n");
    emit(out[..]);
}

fn check(p: Params) {
    if p.strict {
        checks::must_use();
    }
}
