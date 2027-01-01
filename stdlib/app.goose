// Stage 34C Step 0: Level-1 Explicit User-Space Metaprogram Wiring (`stdlib/app.goose`).
// Progressive 3-level ladder:
//   Level 0: `#platform web(...);` (frozen 1-line sugar over Level 1)
//   Level 1: `#insert #run app::wire([config::p(), ...], BUILD_MODE);`
//   Level 2: Manual / empty `fn main()` calling generated helpers directly.
// Plugins emit lifecycle hooks (`produce` -> `assemble` -> `#check` -> `app_start()`), NEVER `fn main()`.
namespace app;

import std, os, comptime;

struct Plugin {
    name:          const u8[:],
    import_mod:    const u8[:] = "",
    import_from:   const u8[:] = "",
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
    var start: i64 = 0;
    while start < s.len && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
        start += 1;
    }
    var end = s.len;
    while end > start && (s[end - 1] == ';' || s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\n' || s[end - 1] == '\r') {
        end -= 1;
    }
    return s[start..end];
}

pure fn call_fn_name(s: const u8[:]) -> const u8[:] {
    let t = trim_call(s);
    for i in 0..t.len {
        if t[i] == '(' { return t[..i]; }
    }
    return t;
}

fn find_pkg_dir_for_plugin(pool: const u8[:], fns: const DeclFn[:], p: const Plugin&, out_dir: u8[>..]&) -> bool {
    out_dir.clear();
    let c0 = call_fn_name(p.assemble_call);
    let c1 = call_fn_name(p.produce_call);
    let c2 = call_fn_name(p.check_call);
    for f in fns {
        let nm = decl_str(pool, f.name);
        if (c0.len > 0 && nm == c0) || (c1.len > 0 && nm == c1) || (c2.len > 0 && nm == c2) {
            let fp = decl_str(pool, f.file);
            var slash: i64 = -1;
            for i in 0..fp.len {
                if fp[i] == '/' || fp[i] == '\\' { slash = i; }
            }
            if slash <= 0 { continue; }
            let dir = fp[..slash];
            var pslash: i64 = -1;
            for i in 0..dir.len {
                if dir[i] == '/' || dir[i] == '\\' { pslash = i; }
            }
            let base = if pslash >= 0 { dir[pslash + 1..] } else { dir };
            if base == p.import_mod {
                let is_abs = (dir.len > 0 && (dir[0] == '/' || dir[0] == '\\')) ||
                             (dir.len >= 2 && dir[1] == ':');
                if !is_abs {
                    let c = cwd();
                    for i in 0..c.len {
                        out_dir.push(if c[i] == '\\' { '/' } else { c[i] });
                    }
                    out_dir.push('/');
                }
                for i in 0..dir.len {
                    out_dir.push(if dir[i] == '\\' { '/' } else { dir[i] });
                }
                return true;
            }
        }
    }
    return false;
}

// Bitmask: EF_ALLOC(1) | EF_BLOCKING(2) | EF_ABORT(256) | EF_AS_NARROW(512) | EF_IMPURE(1024) | EF_SUSPEND(2048) | EF_DEBUG(4096).
// Kept as a literal expression so cross-module `<expects>` global init order never fails on `EF_*`.
const SANDBOX_DEFAULT_ALLOWED: i64 = 1 | 2 | 256 | 512 | 1024 | 2048 | 4096;

// Roc-style declarative sandbox plugin preset (zero-FFI compile-time Axiom A3 check over `effects<F>()`).
pure fn sandbox_plugin() -> Plugin = Plugin {
    name: "sandbox",
    import_mod: "checks",
    check_call: "checks::sandbox_policy()",
}

// Stage 53A (`CP-209`): Compat fullstack preset (superseded for new apps by 1-line note-driven `app::auto(BUILD_MODE)`!).
pure fn preset_fullstack() -> Plugin[6] {
    return [
        Plugin { name: "config", import_mod: "config", produce_call: "config::emit_configs()", .. },
        Plugin {
            name: "gfork_records", import_mod: "gfork_records",
            produce_call: "gfork_records::emit_records()",
            assemble_call: "gfork_records::emit_policies_and_migrations()",
            check_call: "gfork_records::check_records()", ..
        },
        Plugin {
            name: "gfork_views", import_mod: "gfork_views",
            assemble_call: "gfork_views::emit_views()",
            check_call: "gfork_views::check_views()", ..
        },
        Plugin {
            name: "web", import_mod: "web_routes",
            produce_call: "web::emit_prelude()",
            assemble_call: "web::emit_router()", ..
        },
        Plugin {
            name: "oidc", import_mod: "oidc",
            assemble_call: "oidc::emit_plugin_wiring()",
            check_call: "oidc::check_plugin_wiring()", ..
        },
        Plugin { name: "checks", import_mod: "checks", check_call: "checks::suite(\"fullstack\")", .. },
    ];
}

// Stage 53C (`53C-COMPTIME-DX-SINGULARITY`): 1-line 95/5 note-driven auto-wiring!
// `auto(...)` unconditionally trampolines once into `#insert(whole_program, assemble)` -> `auto_wp(...)`
// so it works identically for `#import app;` (comptime-only), `import app;`, `#insert #run`, and
// `#insert(whole_program, assemble) #run`, composing cleanly with `#platform web` and `extra` overrides!
fn auto(mode: const u8[:] = "run", extra: const Plugin[:] = [],
        topology: const u8[:] = "fused", sandbox: bool = false,
        sandbox_allowed: i64 = SANDBOX_DEFAULT_ALLOWED) {
    var tr: u8[>..] = [];
    tr.append("#import app;\n#insert(whole_program, assemble) #run {\n");
    if extra.len > 0 {
        format(tr, "    let __ex: app::Plugin[", extra.len, "] = [\n");
        for ep in extra {
            tr.append("        app::Plugin { name: \""); ct_escape_quoted(ep.name, tr);
            tr.append("\", import_mod: \""); ct_escape_quoted(ep.import_mod, tr);
            tr.append("\", import_from: \""); ct_escape_quoted(ep.import_from, tr);
            tr.append("\", produce_call: \""); ct_escape_quoted(ep.produce_call, tr);
            tr.append("\", assemble_call: \""); ct_escape_quoted(ep.assemble_call, tr);
            tr.append("\", check_call: \""); ct_escape_quoted(ep.check_call, tr);
            tr.append("\", init_call: \""); ct_escape_quoted(ep.init_call, tr);
            tr.append("\", run_call: \""); ct_escape_quoted(ep.run_call, tr);
            tr.append("\", test_call: \""); ct_escape_quoted(ep.test_call, tr);
            tr.append("\", sim_call: \""); ct_escape_quoted(ep.sim_call, tr);
            tr.append("\", tla_call: \""); ct_escape_quoted(ep.tla_call, tr);
            tr.append("\" },\n");
        }
        tr.append("    ];\n    app::auto_wp(\"");
        ct_escape_quoted(mode, tr);
        tr.append("\", __ex[..], \"");
    } else {
        tr.append("    app::auto_wp(\"");
        ct_escape_quoted(mode, tr);
        tr.append("\", [], \"");
    }
    ct_escape_quoted(topology, tr);
    format(tr, "\", ", if sandbox { "true" } else { "false" }, ", ", sandbox_allowed, ");\n};\n");
    emit(tr[..]);
}

// Whole-program Stage-1.5 worker for `app::auto(...)`: scans `decl_notes()` + `decl_note_vals()` +
// `decl_fns()` + `decl_structs()` ONCE and activates only plugins whose annotations are present.
fn auto_wp(mode: const u8[:] = "run", extra: const Plugin[:] = [],
           topology: const u8[:] = "fused", sandbox: bool = false,
           sandbox_allowed: i64 = SANDBOX_DEFAULT_ALLOWED) {
    let pool = decl_pool();
    let rnotes = decl_notes();
    let nvals = decl_note_vals();
    let fns = decl_fns();
    let sts = decl_structs();

    var need_config    = false;
    var need_records   = false;
    var need_views     = false;
    var need_query     = false;
    var need_web       = false;
    var need_oidc      = false;
    var need_law       = false;
    var need_spec      = false;
    var need_doc       = false;
    var need_sm        = false;
    var has_plat_web   = false;
    var has_pol_or_mig = false;
    var has_spec_mod   = false;

    for n in rnotes {
        let nm = decl_str(pool, n.name);
        if nm == "config" { need_config = true; }
        else if nm == "record" { need_records = true; }
        else if nm == "policy" || nm == "migrate" { need_records = true; has_pol_or_mig = true; }
        else if nm == "view" { need_views = true; }
        else if nm == "query" { need_query = true; }
        else if nm == "doc" || starts_with(nm, "doc::") { need_doc = true; }
        else if nm == "sm::machine" || nm == "machine" { need_sm = true; }
        else if starts_with(nm, "web::") { need_web = true; }
        else if starts_with(nm, "law::") { need_law = true; }
        else if starts_with(nm, "spec::") { need_spec = true; }
        else if starts_with(nm, "oidc::") { need_oidc = true; }
    }
    for nv in nvals {
        let tn = decl_str(pool, nv.type_name);
        if tn == "web::Route" || tn == "Route" { need_web = true; }
        else if tn == "law::LawSpec" || tn == "LawSpec" { need_law = true; }
        else if tn == "spec::ModelNote" || tn == "ModelNote" ||
                tn == "spec::ScenarioNote" || tn == "ScenarioNote" ||
                tn == "spec::RefinesNote" || tn == "RefinesNote" ||
                tn == "spec::TemporalNote" || tn == "TemporalNote" ||
                tn == "spec::ActionNote" || tn == "ActionNote" ||
                tn == "spec::InvariantNote" || tn == "InvariantNote" ||
                tn == "spec::SometimesNote" || tn == "SometimesNote" { need_spec = true; }
        else if tn == "doc::DocNote" || tn == "DocNote" { need_doc = true; }
        else if tn == "sm::MachineNote" || tn == "MachineNote" { need_sm = true; }
    }
    for st in sts {
        let sn = decl_str(pool, st.name);
        if sn == "oidc::VerifiedViewer" { need_oidc = true; }
        else if sn == "spec::ScenarioNote" { has_spec_mod = true; }
    }
    // Non-scalar `@law::*` and `#policy`/`#migrate` synthesize `@spec::scenario`s during Phase 0 `produce`;
    // auto-enable `spec` whenever `spec` is imported so those synthesized scenarios are never orphaned.
    if has_spec_mod && (need_law || has_pol_or_mig) { need_spec = true; }
    for f in fns {
        let nm = decl_str(pool, f.name);
        if nm == "web::entry" || nm == "web::entry_test" || nm == "web::entry_sim" || nm == "__web_dispatch" {
            has_plat_web = true;
            break;
        }
    }
    if has_plat_web { need_web = false; }

    var selected: Plugin[>..] = [];
    if need_config {
        selected.push(Plugin { name: "config", import_mod: "config", produce_call: "config::emit_configs()", .. });
    }
    if need_records {
        selected.push(Plugin {
            name: "gfork_records", import_mod: "gfork_records",
            produce_call: "gfork_records::emit_records()",
            assemble_call: "gfork_records::emit_policies_and_migrations()",
            check_call: "gfork_records::check_records()", ..
        });
    }
    if need_views {
        selected.push(Plugin {
            name: "gfork_views", import_mod: "gfork_views",
            assemble_call: "gfork_views::emit_views()",
            check_call: "gfork_views::check_views()", ..
        });
    }
    if need_query {
        selected.push(Plugin {
            name: "gfork_query", import_mod: "gfork_query",
            assemble_call: "gfork_query::emit_queries()",
            check_call: "gfork_query::check_queries()", ..
        });
    }
    if need_sm {
        selected.push(Plugin {
            name: "sm", import_mod: "gfork_sm", import_from: "packages/gfork_sm",
            assemble_call: "sm::emit_machines()",
            check_call: "sm::check_machines()", ..
        });
    }
    if need_web {
        selected.push(Plugin {
            name: "web", import_mod: "web_routes",
            produce_call: "web::emit_prelude()",
            assemble_call: "web::emit_router()", ..
        });
    }
    if need_oidc {
        selected.push(Plugin {
            name: "oidc", import_mod: "oidc",
            assemble_call: "oidc::emit_plugin_wiring()",
            check_call: "oidc::check_plugin_wiring()", ..
        });
    }
    if need_law {
        selected.push(Plugin {
            name: "law", import_mod: "law",
            produce_call: "law::emit_proofs()", ..
        });
    }
    if need_spec {
        selected.push(Plugin {
            name: "spec", import_mod: "spec",
            assemble_call: "spec::wire_models()",
            check_call: "spec::check_annotations()",
            test_call: "::test_spec_scenarios()",
            sim_call: "assert(::spec_run_scenarios(\"\", \"sim\"))", ..
        });
    }
    if need_doc {
        selected.push(Plugin {
            name: "doc", import_mod: "doc",
            check_call: "doc::verify()", ..
        });
    }

    // Merge explicit `extra` plugins (replacing any auto-detected plugin with the same `name`).
    for ep in extra {
        var replaced = false;
        for i in 0..selected.len {
            if selected[i].name == ep.name {
                selected[i] = ep;
                replaced = true;
                break;
            }
        }
        if !replaced { selected.push(ep); }
    }
    wire(selected[..], mode, topology, sandbox, sandbox_allowed);
}

// Standalone `#insert #run app::sandbox_policy(allowed_effects, file_substr);` directive.
fn sandbox_policy(allowed_effects: i64 = SANDBOX_DEFAULT_ALLOWED, file_substr: const u8[:] = "") {
    var out: u8[>..] = [];
    format(out, "#import checks;\n#check #run checks::sandbox_policy(", allowed_effects, ", \"");
    ct_escape_quoted(file_substr, out);
    out.append("\");\n");
    emit(out);
}

// Emits deduplicated plugin `#import`s, 2-phase whole-program directives (`produce` before `assemble`),
// Stage-2 `#check #run` checks, `APP_BUILD_MODE` / `APP_TOPOLOGY` constants (supporting all 9 compiler
// `BUILD_MODE` values), and `app_start()` dispatching across `run` | `test` | `sim` | `tla` | `verify`.
pure fn ct_is_valid_mod_path(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    var start: i64 = 0;
    for i in 0..s.len {
        if s[i] == '.' {
            if !ct_is_valid_ident(s[start..i]) { return false; }
            start = i + 1;
        }
    }
    return ct_is_valid_ident(s[start..]);
}

pure fn mod_leaf_name(s: const u8[:]) -> const u8[:] {
    var last_dot: i64 = -1;
    for i in 0..s.len {
        if s[i] == '.' { last_dot = i; }
    }
    return if last_dot >= 0 { s[last_dot + 1..] } else { s };
}

fn wire(plugins: const Plugin[:], mode: const u8[:] = "run", topology: const u8[:] = "fused",
        sandbox: bool = false, sandbox_allowed: i64 = SANDBOX_DEFAULT_ALLOWED) {
    assert(mode == "run" || mode == "build" || mode == "check" || mode == "test" ||
           mode == "sim" || mode == "tla" || mode == "verify" || mode == "bench" || mode == "doc");
    assert(topology == "fused" || topology == "service" || topology == "worker" || topology == "learner");
    let pool = decl_pool();
    let fns  = decl_fns();
    var out: u8[>..] = [];
    var seen_mods: (const u8[:])[>..] = [];
    for p in plugins {
        if p.import_mod.len == 0 { continue; }
        assert(ct_is_valid_mod_path(p.import_mod));
        var dup = false;
        for m in seen_mods {
            if m == p.import_mod { dup = true; break; }
        }
        if !dup {
            seen_mods.push(p.import_mod);
            let leaf = mod_leaf_name(p.import_mod);
            var pkg_dir: u8[>..] = [];
            var has_dir = false;
            if p.import_from.len > 0 {
                let is_abs = (p.import_from[0] == '/' || p.import_from[0] == '\\') ||
                             (p.import_from.len >= 3 && p.import_from[1] == ':' &&
                              (p.import_from[2] == '/' || p.import_from[2] == '\\'));
                var src_from = p.import_from;
                var append_src = true;
                if !is_abs {
                    var stripped = p.import_from;
                    while stripped.len >= 2 && stripped[0] == '.' &&
                          (stripped[1] == '/' || stripped[1] == '\\') {
                        stripped = stripped[2..];
                    }
                    let p0 = str(stripped, "/", leaf, ".goose");
                    let p1 = str("../", stripped, "/", leaf, ".goose");
                    let p2 = str("../../", stripped, "/", leaf, ".goose");
                    var rel_pfx: const u8[:] = "";
                    var matched = false;
                    if file_exists(p0[..]) { matched = true; }
                    else if file_exists(p1[..]) { rel_pfx = "../"; matched = true; }
                    else if file_exists(p2[..]) { rel_pfx = "../../"; matched = true; }
                    if matched {
                        let c = cwd();
                        for i in 0..c.len {
                            pkg_dir.push(if c[i] == '\\' { '/' } else { c[i] });
                        }
                        if pkg_dir.len > 0 && pkg_dir[pkg_dir.len - 1] != '/' {
                            pkg_dir.push('/');
                        }
                        pkg_dir.append(rel_pfx);
                        src_from = stripped;
                    } else if find_pkg_dir_for_plugin(pool[..], fns[..], p, pkg_dir) {
                        append_src = false;
                    }
                }
                if append_src {
                    for i in 0..src_from.len {
                        pkg_dir.push(if src_from[i] == '\\' { '/' } else { src_from[i] });
                    }
                }
                has_dir = true;
            } else if find_pkg_dir_for_plugin(pool[..], fns[..], p, pkg_dir) {
                has_dir = true;
            } else {
                let p0 = str("packages/", p.import_mod, "/", p.import_mod, ".goose");
                let p1 = str("../packages/", p.import_mod, "/", p.import_mod, ".goose");
                let p2 = str("../../packages/", p.import_mod, "/", p.import_mod, ".goose");
                var rel_sub: const u8[:] = "";
                if file_exists(p0[..]) { rel_sub = "/packages/"; }
                else if file_exists(p1[..]) { rel_sub = "/../packages/"; }
                else if file_exists(p2[..]) { rel_sub = "/../../packages/"; }
                if rel_sub.len > 0 {
                    let c = cwd();
                    for i in 0..c.len {
                        pkg_dir.push(if c[i] == '\\' { '/' } else { c[i] });
                    }
                    pkg_dir.append(rel_sub);
                    pkg_dir.append(p.import_mod);
                    has_dir = true;
                }
            }
            if has_dir {
                format(out, "#import ", leaf, " from \"");
                ct_escape_quoted(pkg_dir[..], out);
                out.append("\";\n");
            } else {
                format(out, "#import ", p.import_mod, ";\n");
            }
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
    if sandbox {
        var has_checks = false;
        for m in seen_mods {
            if m == "checks" { has_checks = true; break; }
        }
        if !has_checks { out.append("#import checks;\n"); }
        format(out, "#check #run checks::sandbox_policy(", sandbox_allowed, ");\n");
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
