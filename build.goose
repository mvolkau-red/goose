// Repo build graph (`goose do [sqlite|http_io|cli-tools|all|clean]`) using `#platform build;` + `build::CompileC`.
#platform build(manifest = ".work/goose_c_pkgs.manifest");
import proc, fs, csr;

let out_dir: const u8[:] = ".work/c_pkgs_obj";
var step:          u8[>..] = [];
var cc_tool:       u8[>..] = [];
var target_triple: u8[>..] = [];
var goose_bin:     u8[>..] = [];
var bin_out_dir:   u8[>..] = [];
var cli_profile:   u8[>..] = [];
var ai:            i64     = 1;
while ai < args.len {
    if args[ai] == "--cc" && ai + 1 < args.len {
        cc_tool.clear(); cc_tool.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--target" && ai + 1 < args.len {
        target_triple.clear(); target_triple.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--goose" && ai + 1 < args.len {
        goose_bin.clear(); goose_bin.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--out-dir" && ai + 1 < args.len {
        bin_out_dir.clear(); bin_out_dir.append(args[ai + 1]); ai += 2;
    } else if args[ai] == "--profile" && ai + 1 < args.len {
        cli_profile.clear(); cli_profile.append(args[ai + 1]); ai += 2;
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
    let _ = delete_file(".work/goose_cli_tools.manifest");
    print("cleaned ${build_manifest} and .work/goose_cli_tools.manifest");
    return 0;
}
if cc_tool.len == 0 {
    cc_tool.append(if target_triple.len > 0 { "zig cc" } else { "clang" });
}

if step_name == "cli-tools" {
    let is_win = TARGET_OS == "windows";
    let ext: const u8[:] = if is_win { ".exe" } else { "" };

    if goose_bin.len == 0 {
        var gb: u8[>..] = [];
        if env("GOOSE_BIN", gb) && gb.len > 0 {
            goose_bin.append(gb[..]);
        } else {
            goose_bin.append(if is_win { "goose.exe" } else { "goose" });
        }
    }
    if bin_out_dir.len == 0 {
        var gh: u8[>..] = [];
        if env("GOOSE_HOME", gh) && gh.len > 0 {
            bin_out_dir.append(gh[..]);
            bin_out_dir.append("/bin");
        } else {
            var hm: u8[>..] = [];
            if !env(if is_win { "USERPROFILE" } else { "HOME" }, hm) || hm.len == 0 {
                eprint("error: set GOOSE_HOME or pass --out-dir for cli-tools");
                return 1;
            }
            bin_out_dir.append(hm[..]);
            bin_out_dir.append("/.goose/bin");
        }
    }
    let _ = fs::make_dirs(".work");
    if !fs::make_dirs(bin_out_dir[..]) {
        eprint("error: cannot create output directory: ${bin_out_dir}");
        return 1;
    }

    var use_checked = false;
    var use_pgo = false;
    if cli_profile.len > 0 {
        if cli_profile[..] == "checked" {
            use_checked = true;
        } else if cli_profile[..] == "pgo" {
            use_pgo = true;
        } else if cli_profile[..] != "release" {
            eprint("error: unknown --profile '${cli_profile}' for cli-tools (expected release|checked|pgo)");
            return 1;
        }
    }
    let use_v3 = TARGET_ARCH == "x86_64";
    let mode_tag: const u8[:] = if use_checked { "checked" }
                                else if use_pgo { "pgo-release-lto-thin" }
                                else if use_v3 { "release-x86-64-v3-lto-thin" }
                                else { "release-lto-thin" };
    let cli_manifest: const u8[:]      = ".work/goose_cli_tools.manifest";
    let names:        (const u8[:])[6] = ["ggrep", "gfd", "gdu", "gjq", "gawk", "gmem"];
    let srcs: (const u8[:])[6] = [
        "tools/cli/ggrep.goose",
        "tools/cli/gfd.goose",
        "tools/cli/gdu.goose",
        "tools/cli/gjq.goose",
        "tools/cli/gawk.goose",
        "tools/cli/gmem.goose",
    ];
    let shared_deps: (const u8[:])[20] = [
        "stdlib/std.goose",
        "stdlib/os.goose",
        "stdlib/cli.goose",
        "stdlib/cas.goose",
        "stdlib/regex.goose",
        "stdlib/zstd.goose",
        "stdlib/gzip.goose",
        "stdlib/crc32.goose",
        "stdlib/lz4.goose",
        "stdlib/fs.goose",
        "stdlib/json.goose",
        "stdlib/search.goose",
        "stdlib/swar.goose",
        "stdlib/math.goose",
        "stdlib/vsimd.goose",
        "stdlib/blake3.goose",
        "stdlib/csv.goose",
        "stdlib/binary.goose",
        "packages/gfork_pack/pac.goose",
        "packages/gfork_search/code_features.goose",
    ];

    let gmem_deps: (const u8[:])[14] = [
        "packages/gfork_mem/gfork_mem.goose",
        "packages/gfork_mem/mem_store.goose",
        "packages/gfork_mem/sync.goose",
        "packages/gfork_mem/code_index.goose",
        "packages/gfork_mem/ppr_graph.goose",
        "packages/gfork_mem/sketch.goose",
        "packages/gfork_mem/sem_merge.goose",
        "packages/gfork_mem/sdlc.goose",
        "packages/gfork_mem/sdlc_sm.goose",
        "packages/gfork_mem/sdlc_meta.goose",
        "packages/gfork_opt/gfork_opt.goose",
        "packages/gfork_opt/mobo.goose",
        "packages/gfork_opt/savi.goose",
        "docs/agents.md",
    ];

    var cli_dag = build::Dag {};
    var tgts: i64[>..] = [];
    var outs = csr::CsrBytes {};
    for ti in 0..6 {
        let out_p = str(bin_out_dir[..], "/", names[ti], ext);
        let _ = csr::csr_push(outs, out_p[..]);
        let sig = str("cli-tool:", names[ti], ":", mode_tag, ":", out_p[..]);
        let tid = build::add_target(cli_dag, str("cli:", names[ti])[..], sig[..]);
        build::add_input(cli_dag, tid, srcs[ti]);
        build::add_input(cli_dag, tid, goose_bin[..]);
        for dep in shared_deps { build::add_input(cli_dag, tid, dep); }
        if names[ti] == "gmem" {
            for gdep in gmem_deps { build::add_input(cli_dag, tid, gdep); }
        }
        build::add_output(cli_dag, tid, out_p[..]);
        tgts.push(tid);
    }
    var order: i64[>..] = [];
    if !build::plan(cli_dag, cli_manifest, order) {
        eprint("error: cycle in cli-tools DAG");
        return 1;
    }
    var built:   i64 = 0;
    var skipped: i64 = 0;
    for idx in 0..order.len {
        let t = order[idx];
        let nm = build::target_name(cli_dag, t);
        if cli_dag.skipped[t] {
            print("up-to-date: ${nm}");
            skipped += 1;
            continue;
        }
        var ti: i64 = 0;
        for k in 0..tgts.len { if tgts[k] == t { ti = k; break; } }
        let gb_s:  const u8[:] = goose_bin[..];
        let out_s: const u8[:] = csr::csr_get(outs, ti);
        print("building ${names[ti]} -> ${out_s} (${mode_tag})...");
        var build_rc: i32 = 0;
        if use_checked {
            let r = proc::run([gb_s, "build", "--profile", "checked", srcs[ti], "-o", out_s]);
            if r.code != 0 { eprint("FAILED ${names[ti]} (exit ${r.code}):\n${r.err}"); build_rc = 1; }
        } else if use_pgo {
            // Stage 53A (`CP-199 H4`): 2-pass PGO + ThinLTO build recipe (Clang `.profraw` -> `llvm-profdata merge`, GCC `.gcda`)!
            let pgo_dir = str(".work/pgo_", names[ti]);
            let pgo_gen_bin = str(pgo_dir[..], "/inst", ext);
            let pgo_gen_arg = str("--pgo-gen=", pgo_dir[..]);
            let pgo_dir_s: const u8[:] = pgo_dir[..];
            let pgo_bin_s: const u8[:] = pgo_gen_bin[..];
            let pgo_gen_s: const u8[:] = pgo_gen_arg[..];
            let _ = fs::make_dirs(pgo_dir_s);
            // Clear stale profile artifacts before re-training.
            var old_files: u8[>..] = [];
            if fs::walk_dir(pgo_dir_s, old_files) {
                each_split(old_files[..], '\n') { f =>
                    if ends_with(f, ".profraw") || ends_with(f, ".profdata") || ends_with(f, ".gcda") {
                        let _ = delete_file(f);
                    }
                }
            }
            let r_gen = if use_v3 {
                proc::run([gb_s, "build", "--release", "--cpu=x86-64-v3", pgo_gen_s, srcs[ti], "-o", pgo_bin_s])
            } else {
                proc::run([gb_s, "build", "--release", pgo_gen_s, srcs[ti], "-o", pgo_bin_s])
            };
            if r_gen.code != 0 {
                eprint("FAILED ${names[ti]} pgo-gen (exit ${r_gen.code}):\n${r_gen.err}");
                build_rc = 1;
            } else {
                // Train instrumented binary on representative workload before compiling final PGO binary!
                var tr_f: u8[>..] = [];
                if names[ti] == "gjq" {
                    format(tr_f, pgo_dir_s, "/train.ndjson");
                    var nd: u8[>..] = [];
                    for ri in 0..256 {
                        format(nd, "{\"id\":", ri, ",\"dept\":\"eng\",\"score\":", (ri * 17) % 100, ",\"name\":\"item_", ri, "\"}\n");
                    }
                    let _ = write_file(tr_f[..], nd[..]);
                } else if names[ti] == "gawk" {
                    format(tr_f, pgo_dir_s, "/train.csv");
                    var cv: u8[>..] = [];
                    for ri in 0..512 {
                        format(cv, if (ri & 1) == 0 { "eng" } else { "ops" }, ",u", ri, ",", ri, ",", (ri * 13) % 1000, "\n");
                    }
                    let _ = write_file(tr_f[..], cv[..]);
                }
                let r_tr = if names[ti] == "ggrep" {
                    proc::run([pgo_bin_s, "-c", "fn ", "stdlib/std.goose"])
                } else if names[ti] == "gfd" {
                    proc::run([pgo_bin_s, "std", "stdlib"])
                } else if names[ti] == "gdu" {
                    proc::run([pgo_bin_s, "--max-depth=1", "stdlib"])
                } else if names[ti] == "gmem" {
                    proc::run([pgo_bin_s, "sdlc", "status", "--dir", "."])
                } else if names[ti] == "gjq" {
                    proc::run([pgo_bin_s, "-c", "select(.score > 50) | {id:.id,name:.name}", tr_f[..]])
                } else if names[ti] == "gawk" {
                    proc::run([pgo_bin_s, "-F,", "{ s[$1] += $4 } END { print s[\"eng\"] }", tr_f[..]])
                } else {
                    proc::run([pgo_bin_s, "--help"])
                };
                if tr_f.len > 0 { let _ = delete_file(tr_f[..]); }
                let _ = delete_file(pgo_bin_s);
                if r_tr.code != 0 {
                    eprint("FAILED ${names[ti]} pgo-train (exit ${r_tr.code}):\n${r_tr.err}");
                    build_rc = 1;
                } else {
                    // Clang writes `.profraw` and requires `llvm-profdata merge` into `.profdata`; GCC reads `.gcda` dir directly.
                    var pgo_use_arg = str("--pgo-use=", pgo_dir_s);
                    var gen_files: u8[>..] = [];
                    var merge_argv: (const u8[:])[>..] = [];
                    let merged_path = str(pgo_dir_s, "/merged.profdata");
                    let merged_s: const u8[:] = merged_path[..];
                    var profraw_n: i64 = 0;
                    if fs::walk_dir(pgo_dir_s, gen_files) {
                        merge_argv.push("llvm-profdata");
                        merge_argv.push("merge");
                        merge_argv.push("-output");
                        merge_argv.push(merged_s);
                        each_split(gen_files[..], '\n') { f =>
                            if ends_with(f, ".profraw") { merge_argv.push(f); profraw_n += 1; }
                        }
                    }
                    if profraw_n > 0 {
                        let r_m = proc::run(merge_argv[..]);
                        if r_m.code != 0 {
                            eprint("FAILED ${names[ti]} llvm-profdata merge (exit ${r_m.code}):\n${r_m.err}");
                            build_rc = 1;
                        } else {
                            pgo_use_arg.clear();
                            format(pgo_use_arg, "--pgo-use=", merged_s);
                        }
                    }
                    if build_rc == 0 {
                        let pgo_use_s: const u8[:] = pgo_use_arg[..];
                        let r_use = if use_v3 {
                            proc::run([gb_s, "build", "--release", "--cpu=x86-64-v3", "--lto=thin", pgo_use_s, srcs[ti], "-o", out_s])
                        } else {
                            proc::run([gb_s, "build", "--release", "--lto=thin", pgo_use_s, srcs[ti], "-o", out_s])
                        };
                        if r_use.code != 0 { eprint("FAILED ${names[ti]} pgo-use (exit ${r_use.code}):\n${r_use.err}"); build_rc = 1; }
                    }
                }
            }
        } else if use_v3 {
            let r = proc::run([gb_s, "build", "--release", "--cpu=x86-64-v3", "--lto=thin", srcs[ti], "-o", out_s]);
            if r.code != 0 { eprint("FAILED ${names[ti]} (exit ${r.code}):\n${r.err}"); build_rc = 1; }
        } else {
            let r = proc::run([gb_s, "build", "--release", "--lto=thin", srcs[ti], "-o", out_s]);
            if r.code != 0 { eprint("FAILED ${names[ti]} (exit ${r.code}):\n${r.err}"); build_rc = 1; }
        }
        if build_rc != 0 { return 1; }
        build::finish_target(cli_dag, t);
        built += 1;
    }
    let _ = build::save_manifest(cli_dag, cli_manifest);
    print("cli-tools done: ${built} built, ${skipped} cached -> ${bin_out_dir}");
    return 0;
}

let want_sqlite = step_name == "default" || step_name == "all" || step_name == "sqlite";
let want_http = step_name == "default" || step_name == "all" || step_name == "http_io";
if !want_sqlite && !want_http {
    eprint("unknown build step: ${step_name} (expected default|all|sqlite|http_io|cli-tools|clean)");
    return 1;
}
let _ = make_dir(".work");
let _ = make_dir(out_dir);

var dag = build::Dag {};
let sql_flags = "-O2 -Isrc/runtime -Ipackages/sqlite/src -DSQLITE_THREADSAFE=1 -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_OMIT_SHARED_CACHE=1 -DSQLITE_OMIT_DEPRECATED=1 -DSQLITE_ENABLE_FTS5=1 -DSQLITE_DQS=0 -DSQLITE_OMIT_LOAD_EXTENSION=1";
let sql_hdrs: (const u8[:])[2] = ["packages/sqlite/src/sqlite3.h", "src/runtime/goose.h"];

let spec_sqlite3 = build::CompileC {
    cc:      cc_tool[..], src: "packages/sqlite/src/sqlite3.c",
    out_obj: "${out_dir}/sqlite3.o", target: target_triple[..], flags: sql_flags,
};
let spec_bridge = build::CompileC {
    cc:      cc_tool[..], src: "packages/sqlite/src/sqlite_bridge.c",
    out_obj: "${out_dir}/sqlite_bridge.o", target: target_triple[..], flags: sql_flags,
};
let spec_http = build::CompileC {
    cc:      cc_tool[..], src: "packages/http_io/src/http_io.c",
    out_obj: "${out_dir}/http_io.o", target: target_triple[..], flags: "-O2 -Isrc/runtime",
};

var t_sql3: i64 = -1;
var t_brg:  i64 = -1;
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

var built:   i64 = 0;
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
