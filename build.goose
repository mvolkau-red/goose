// Repo build graph (`goose do [sqlite|http_io|all|clean]`) using `#platform build;` + `build::CompileC`.
#platform build(manifest = ".work/goose_c_pkgs.manifest");

let out_dir: const u8[:] = ".work/c_pkgs_obj";
var step: u8[>..] = [];
var cc_tool: u8[>..] = [];
var target_triple: u8[>..] = [];
var ai: i64 = 1;
while ai < args.len {
    if args[ai] == "--cc" && ai + 1 < args.len {
        cc_tool.clear(); cc_tool.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--target" && ai + 1 < args.len {
        target_triple.clear(); target_triple.append(args[ai + 1]); ai += 2;
    } else if step.len == 0 {
        step.append(args[ai]); ai += 1;
    } else {
        eprint("unknown argument: ${args[ai]}");
        return 1;
    }
}
let step_name: const u8[:] = if step.len > 0 { step[..] } else { "default" };
if step_name == "clean" {
    let _ = delete_file(build_manifest);
    print("cleaned ${build_manifest}");
    return 0;
}
if cc_tool.len == 0 {
    cc_tool.append(if target_triple.len > 0 { "zig cc" } else { "clang" });
}

let want_sqlite = step_name == "default" || step_name == "all" || step_name == "sqlite";
let want_http = step_name == "default" || step_name == "all" || step_name == "http_io";
if !want_sqlite && !want_http {
    eprint("unknown build step: ${step_name} (expected default|all|sqlite|http_io|clean)");
    return 1;
}
let _ = make_dir(".work");
let _ = make_dir(out_dir);

var dag = build::Dag {};
let sql_flags = "-O2 -Isrc/runtime -Ipackages/sqlite/src -DSQLITE_THREADSAFE=1 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_SHARED_CACHE=1 -DSQLITE_OMIT_DEPRECATED=1 -DSQLITE_ENABLE_FTS5=1 -DSQLITE_DQS=0 -DSQLITE_OMIT_LOAD_EXTENSION=1";
let sql_hdrs: (const u8[:])[2] = ["packages/sqlite/src/sqlite3.h", "src/runtime/goose.h"];

let spec_sqlite3 = build::CompileC {
    cc: cc_tool[..], src: "packages/sqlite/src/sqlite3.c",
    out_obj: "${out_dir}/sqlite3.o", target: target_triple[..], flags: sql_flags,
};
let spec_bridge = build::CompileC {
    cc: cc_tool[..], src: "packages/sqlite/src/sqlite_bridge.c",
    out_obj: "${out_dir}/sqlite_bridge.o", target: target_triple[..], flags: sql_flags,
};
let spec_http = build::CompileC {
    cc: cc_tool[..], src: "packages/http_io/src/http_io.c",
    out_obj: "${out_dir}/http_io.o", target: target_triple[..], flags: "-O2 -Isrc/runtime",
};

var t_sql3: i64 = -1;
var t_brg: i64 = -1;
var t_http: i64 = -1;
if want_sqlite {
    let lp1 = build::compile_c(dag, "sqlite3", spec_sqlite3, sql_hdrs);
    let lp2 = build::compile_c(dag, "sqlite_bridge", spec_bridge, sql_hdrs);
    t_sql3 = lp1.target;
    t_brg = lp2.target;
}
if want_http {
    let http_hdrs: (const u8[:])[1] = ["src/runtime/goose.h"];
    let lp3 = build::compile_c(dag, "http_io", spec_http, http_hdrs);
    t_http = lp3.target;
}

var order: i64[>..] = [];
if !build::plan(dag, build_manifest, order) {
    eprint("error: cycle in build.goose DAG");
    return 1;
}

var built: i64 = 0;
var skipped: i64 = 0;
for idx in 0..order.len {
    let t = order[idx];
    let nm = build::target_name(dag, t);
    if dag.skipped[t] {
        print("up-to-date: ${nm}");
        skipped += 1;
        continue;
    }
    print("compiling ${nm} with ${cc_tool}...");
    let r = if t == t_sql3 { build::run_compile_c(spec_sqlite3) }
            else if t == t_brg { build::run_compile_c(spec_bridge) }
            else { build::run_compile_c(spec_http) };
    if r.code != 0 {
        eprint("FAILED ${nm} (exit ${r.code}):\n${r.err}");
        return 1;
    }
    build::finish_target(dag, t);
    built += 1;
}
let _ = build::save_manifest(dag, build_manifest);
print("build.goose done: ${built} compiled, ${skipped} cached");
