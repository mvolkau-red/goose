// Stage 34C Step 0: Level-1 Explicit User-Space Metaprogram Wiring (`stdlib/app.goose`).
// Progressive 3-level ladder:
//   Level 0: `#platform web(...);` (frozen 1-line sugar over Level 1)
//   Level 1: `#insert #run app::wire([config::p(), ...], BUILD_MODE);`
//   Level 2: Manual / empty `fn main()` calling generated helpers directly.
// Plugins emit lifecycle hooks (`produce` -> `assemble` -> `#check` -> `app_start()`), NEVER `fn main()`.
namespace app;

import std, comptime;

struct Plugin {
    name:          const u8[:],
    import_mod:    const u8[:] = "",
    produce_call:  const u8[:] = "",
    assemble_call: const u8[:] = "",
    check_call:    const u8[:] = "",
    init_call:     const u8[:] = "",
    run_call:      const u8[:] = "",
    test_call:     const u8[:] = "",
    sim_call:      const u8[:] = "",
    tla_call:      const u8[:] = "",
}

pure fn trim_call(s: const u8[:]) -> const u8[:] {
    var end = s.len;
    while end > 0 && (s[end - 1] == ';' || s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\n' || s[end - 1] == '\r') {
        end -= 1;
    }
    return s[..end];
}

// Emits deduplicated plugin `#import`s, 2-phase whole-program directives (`produce` before `assemble`),
// Stage-2 `#check #run` checks, `APP_BUILD_MODE` / `APP_TOPOLOGY` constants, and a 5-mode `app_start()`
// lifecycle entry (`run` | `test` | `sim` | `tla` | `verify`).
fn wire(plugins: const Plugin[:], mode: const u8[:] = "run", topology: const u8[:] = "fused") {
    assert(topology == "fused" || topology == "service" || topology == "worker" || topology == "learner");
    var out: u8[>..] = [];
    var seen_mods: (const u8[:])[>..] = [];
    for p in plugins {
        if p.import_mod.len == 0 { continue; }
        var dup = false;
        for m in seen_mods {
            if m == p.import_mod { dup = true; break; }
        }
        if !dup {
            seen_mods.push(p.import_mod);
            format(out, "#import ", p.import_mod, ";\n");
        }
    }
    for p in plugins {
        let c = trim_call(p.produce_call);
        if c.len > 0 { format(out, "#insert(whole_program, produce) #run ", c, ";\n"); }
    }
    for p in plugins {
        let c = trim_call(p.assemble_call);
        if c.len > 0 { format(out, "#insert(whole_program, assemble) #run ", c, ";\n"); }
    }
    for p in plugins {
        let c = trim_call(p.check_call);
        if c.len > 0 { format(out, "#check #run ", c, ";\n"); }
    }
    out.append("const APP_BUILD_MODE: const u8[:] = \"");
    ct_escape_quoted(mode, out);
    out.append("\";\nconst APP_TOPOLOGY: const u8[:] = \"");
    ct_escape_quoted(topology, out);
    out.append("\";\nfn app_start() {\n");
    for p in plugins {
        let c = trim_call(p.init_call);
        if c.len > 0 { format(out, "    ", c, ";\n"); }
    }
    for p in plugins {
        if mode == "test" {
            let c = trim_call(p.test_call);
            if c.len > 0 { format(out, "    ", c, ";\n"); }
        } else if mode == "sim" {
            let c = trim_call(p.sim_call);
            if c.len > 0 { format(out, "    ", c, ";\n"); }
        } else if mode == "tla" || mode == "verify" {
            let c = trim_call(p.tla_call);
            if c.len > 0 { format(out, "    ", c, ";\n"); }
            if mode == "verify" {
                let tc = trim_call(p.test_call);
                if tc.len > 0 { format(out, "    ", tc, ";\n"); }
            }
        } else {
            let c = trim_call(p.run_call);
            if c.len > 0 { format(out, "    ", c, ";\n"); }
        }
    }
    out.append("}\n");
    emit(out);
}
