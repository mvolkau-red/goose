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
    emit("fn main() {\n");
    emit("    let __top_code, __top_ok = __top();\n");
    emit("    if !__top_ok { exit(if __top_code != 0 { __top_code } else { 1 }); }\n");
    emit("    if __top_code != 0 { exit(__top_code); }\n");
    emit("}\n");
}

fn check(p: Params) {
    if p.strict {
        checks::must_use();
    }
}
