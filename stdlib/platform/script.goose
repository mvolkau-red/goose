// Goose standard platform: `#platform script;`
// Imports std/os/fs/proc, exposes `args`, wraps top-level statements in `main`,
// and enforces `@must_use` (catching bare `sh"..."` that forgot `.run()`).
namespace script;

import std, comptime, checks;

struct Params {
    strict: bool = true,
}

fn prelude(p: Params) {
    let _ = p;
    emit("import std, os, fs, proc;\n");
    emit("let args = args();\n");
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
