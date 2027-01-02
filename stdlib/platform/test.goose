// Goose standard platform: `#platform test;`
// Collects every `fn test_*()` function across the program (and imports),
// emits `fn main()` that runs them (with optional CLI substring filter), and reports summary.
namespace test;

import std, comptime;

struct Params {
    filter: const u8[:] = "",
}

fn prelude(p: Params) {
    let _ = p;
    emit("import std, os, test;\n");
}

fn entry(p: Params) {
    let pool = decl_pool();
    let fns = decl_fns();
    let params = decl_params();
    var has_param: bool[>..] = [];
    has_param.resize(fns.len, false);
    for pr in params {
        if pr.fn_ >= 0 && pr.fn_ < has_param.len { has_param[pr.fn_] = true; }
    }
    var has_spec_scens = false;
    var has_spec_runner = false;
    for nv in decl_note_vals() {
        let tn = decl_str(pool, nv.type_name);
        if tn == "spec::ScenarioNote" || tn == "ScenarioNote" { has_spec_scens = true; break; }
    }
    for f in fns {
        if decl_str(pool, f.name) == "test_spec_scenarios" { has_spec_runner = true; break; }
    }
    if has_spec_scens && !has_spec_runner {
        emit("#import spec;\n#insert(whole_program, assemble) #run spec::wire_models();\n#check #run spec::check_annotations();\n");
    }
    var flt_esc: u8[>..] = [];
    ct_escape_quoted(p.filter, flt_esc);
    emit("fn main() {\n");
    emit("    let __argv = args();\n");
    emit("    var __flt: const u8[:] = \"");
    emit(flt_esc[..]);
    emit("\";\n");
    emit("    if __argv.len > 1 { __flt = __argv[1]; }\n");
    emit("    var __ran: i64 = 0;\n");
    for i in 0..fns.len {
        if (fns[i].flags & (DECL_EXTERN | DECL_GENERIC | DECL_THREAD)) != 0 || has_param[i] { continue; }
        let nm = decl_str(pool, fns[i].name);
        var base = nm;
        var k: i64 = nm.len - 1;
        while k >= 1 {
            if nm[k] == ':' && nm[k - 1] == ':' { base = nm[k + 1..]; break; }
            k -= 1;
        }
        if base.len >= 5 && base[..5] == "test_" {
            emit("    if __flt.len == 0 || find(\"");
            emit(nm);
            emit("\", __flt) >= 0 {\n");
            emit("        ");
            emit(nm);
            emit("();\n");
            emit("        print(\"PASS: ");
            emit(nm);
            emit("\");\n");
            emit("        __ran += 1;\n");
            emit("    }\n");
        }
    }
    if has_spec_scens && !has_spec_runner {
        emit("    if __flt.len == 0 || find(\"test_spec_scenarios\", __flt) >= 0 {\n");
        emit("        ::test_spec_scenarios();\n");
        emit("        print(\"PASS: test_spec_scenarios\");\n");
        emit("        __ran += 1;\n");
        emit("    } else {\n");
        emit("        assert(::spec_run_scenarios(__flt));\n");
        emit("    }\n");
    }
    emit("    print(\"tests: \", __ran, \" passed\");\n");
    emit("}\n");
}
