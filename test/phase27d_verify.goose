// Phase 27D Verification Suite — Compiler Speed Closure:
//   1. Byte-identical parallel vs serial C codegen (GOOSE_SERIAL_CG=1) on >=80-spec multi-file program
//   2. Byte-identical parallel vs serial multi-file parsing (GOOSE_SERIAL_PARSE=1)
//   3. Cold + warm 0-edit + warm 1-file edit `--fast` shard cache hits & executable correctness
//   4. `--fast` `-O0` dead-code pruning soundness after return/break/abort
//   5. Windows/Linux `libtcc` `TCC_OUTPUT_EXE` runtime coverage (threads, C99 math, as! wrap, mmap)
//   6. Byte-identical parallel vs serial C codegen on `tools/tla/tlc.goose`
import std, os, fs, proc, test;

fn has_str(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true }
    if hay.len < needle.len { return false }
    var i: i64 = 0
    while i + needle.len <= hay.len {
        if hay[i..i + needle.len] == needle { return true }
        i += 1
    }
    return false
}

fn gen_multi_prog(dir: const u8[:], nmods: i64, fns_per_mod: i64, mod0_delta: i64) {
    var main_src: u8[>..] = []
    main_src.append("import std;\n")
    for m in 0..nmods {
        format(main_src, "import mod_${m};\n")
        var ms: u8[>..] = []
        format(ms, "enum Tag_${m} { A, B { v: i64 } }\n")
        format(ms, "struct Rec_${m} { a: i64, b: i64, c: i64 }\n")
        let extra: i64 = if m == 0 { mod0_delta } else { 0 }
        for f in 0..fns_per_mod {
            format(ms, "fn f_${m}_${f}(x: i64, xs: const i64[:]) -> i64 {\n")
            format(ms, "    var r = Rec_${m} { a: x, b: x + 1, c: x + ${extra} };\n")
            format(ms, "    let t: Tag_${m} = Tag_${m}.B { v: r.a + r.b + r.c };\n")
            ms.append("    var acc: i64 = match t { .A => 0, .B(p) => p.v };\n")
            ms.append("    var i: i64 = 0;\n")
            ms.append("    while i < xs.len {\n")
            ms.append("        if (xs[i] & 1) == 0 { acc += xs[i]; } else { acc -= 1; }\n")
            ms.append("        i += 1;\n")
            ms.append("    }\n")
            format(ms, "    if acc == -999999 { abort(\"impossible_${m}_${f}\"); }\n")
            format(ms, "    return (acc ^ (x * 3)) + ${f};\n")
            ms.append("}\n\n")
        }
        format(ms, "fn sum_mod_${m}(x: i64, xs: const i64[:]) -> i64 {\n    var s: i64 = 0;\n")
        for f in 0..fns_per_mod {
            format(ms, "    s += f_${m}_${f}(x, xs);\n")
        }
        ms.append("    return s;\n}\n")
        let _ = write_file(fs::join(dir, str("mod_${m}.goose")[..])[..], ms[..])
    }
    main_src.append("fn main() {\n    let xs: i64[4] = [1, 2, 3, 4];\n    var total: i64 = 0;\n")
    for m in 0..nmods {
        format(main_src, "    total += sum_mod_${m}(7, xs[..]);\n")
    }
    main_src.append("    print(total);\n}\n")
    let _ = write_file(fs::join(dir, "main.goose")[..], main_src[..])
}

fn main() {
    var r = test::begin(20261211)
    var exe: u8[>..] = []
    let a = args()
    if a.len > 1 { exe.append(a[1]) }
    else if !env("GOOSE_BIN", exe) || exe.len == 0 {
        exe.clear()
        exe.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" })
    }

    let exe_s: const u8[:] = exe[..]
    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td)
    let wdir = fs::join(td[..], str("goose_27d_verify_", pid())[..])
    let pdir = fs::join(wdir[..], "prog")
    let ghome = fs::join(wdir[..], "ghome")
    let _ = fs::remove_tree(wdir[..])
    assert(fs::make_dirs(pdir[..]))
    assert(fs::make_dirs(ghome[..]))
    defer { let _ = fs::remove_tree(wdir[..]) }

    // 10 modules x 10 fns = 110+ live specializations (triggers both parallel parse & parallel cg).
    gen_multi_prog(pdir[..], 10, 10, 0)
    let main_path = fs::join(pdir[..], "main.goose")
    let env_home = str("GOOSE_HOME=", ghome[..])

    // Test 1: Byte-identical parallel vs serial C codegen.
    let par_c = fs::join(wdir[..], "par.c")
    let ser_c = fs::join(wdir[..], "ser.c")
    let r_par = proc::run([exe_s, "-o", par_c[..], "--no-z3", main_path[..]], "", env_home[..])
    let r_ser = proc::run([exe_s, "-o", ser_c[..], "--no-z3", main_path[..]], "",
                          str(env_home[..], "\nGOOSE_SERIAL_CG=1")[..])
    let b_par, ok_par = read_file(par_c[..])
    let b_ser, ok_ser = read_file(ser_c[..])
    if r_par.code != 0 { eprint("t1 par err: ", r_par.err[..]) }
    if r_ser.code != 0 { eprint("t1 ser err: ", r_ser.err[..]) }
    test::check(r, "1_parallel_vs_serial_cg_byte_identical",
                r_par.code == 0 && r_ser.code == 0 && ok_par && ok_ser &&
                b_par.len > 1000 && b_par[..] == b_ser[..])

    // Test 2: Byte-identical parallel vs serial multi-file parsing.
    let pser_c = fs::join(wdir[..], "pser.c")
    let r_pser = proc::run([exe_s, "-o", pser_c[..], "--no-z3", main_path[..]], "",
                           str(env_home[..], "\nGOOSE_SERIAL_PARSE=1")[..])
    let b_pser, ok_pser = read_file(pser_c[..])
    test::check(r, "2_parallel_vs_serial_parse_byte_identical",
                r_pser.code == 0 && ok_pser && b_par[..] == b_pser[..])

    // Test 3: Cold + warm 0-edit + warm 1-file edit `--fast` shard cache hits & execution.
    let app_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "app.exe" } else { "app" })
    let app_s: const u8[:] = app_bin[..]
    let b_cold = proc::run([exe_s, "build", "--fast", "--no-z3", "--stats", "-v",
                            "-o", app_s, main_path[..]], "", env_home[..])
    let run_cold = proc::run([app_s], "", "")
    let b_warm0 = proc::run([exe_s, "build", "--fast", "--no-z3", "--stats", "-v",
                             "-o", app_s, main_path[..]], "", env_home[..])
    // Mutate only mod_0.goose; all other shards must remain cached.
    gen_multi_prog(pdir[..], 10, 10, 5)
    let b_warm1 = proc::run([exe_s, "build", "--fast", "--no-z3", "--stats", "-v",
                             "-o", app_s, main_path[..]], "", env_home[..])
    let run_warm1 = proc::run([app_s], "", "")
    let w0_hay = str(b_warm0.out[..], b_warm0.err[..])
    let w1_hay = str(b_warm1.out[..], b_warm1.err[..])
    test::check(r, "3_cold_and_warm_fast_shard_cache_hits",
                b_cold.code == 0 && run_cold.code == 0 &&
                b_warm0.code == 0 && has_str(w0_hay[..], "0 to compile") &&
                b_warm1.code == 0 && has_str(w1_hay[..], "1 to compile") &&
                run_warm1.code == 0 && run_cold.out[..] != run_warm1.out[..])

    // Test 4: `--fast` `-O0` dead-code pruning soundness after return/break/abort + defer + tail.
    let dead_src = fs::join(wdir[..], "dead_prune.goose")
    let dead_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "dead.exe" } else { "dead" })
    let _ = write_file(dead_src[..], """
import std;
var g_defer_hits: i64 = 0;
fn f(x: i64) -> i64 {
    defer { g_defer_hits += 1; }
    if x < 0 {
        abort("neg");
        let after_abort: i64 = 777;
        return after_abort;
    }
    if x > 0 {
        let v: i64 = if x == 5 {
            return x * 2;
            999
        } else { 1 };
        return v;
    }
    var s: i64 = 0;
    for i in 0..5 {
        s += i;
        if i == 2 {
            break;
            s += 100;
        }
    }
    return s;
}
fn main() {
    let a = f(5);
    let b = f(0);
    print(a, " ", b, " ", g_defer_hits);
}
""")
    let dead_s: const u8[:] = dead_bin[..]
    let b_dead = proc::run([exe_s, "build", "--fast", "--no-z3", "-o", dead_s, dead_src[..]],
                           "", env_home[..])
    let r_dead = proc::run([dead_s], "", "")
    if b_dead.code != 0 { eprint("t4 build err: ", b_dead.err[..]) }
    if r_dead.code != 0 { eprint("t4 run err: ", r_dead.err[..]) }
    test::check(r, "4_fast_o0_dead_code_pruning_soundness",
                b_dead.code == 0 && r_dead.code == 0 && has_str(r_dead.out[..], "10 3 2"))

    // Test 5: Native libtcc PE32+/ELF `--fast` runtime coverage (no fallback, threads, C99 math, as!, mmap).
    let rt_src = fs::join(wdir[..], "rt_cov.goose")
    let rt_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "rt_cov.exe" } else { "rt_cov" })
    let rt_data = fs::join(wdir[..], "rt_data.txt")
    let _ = write_file(rt_data[..], "hello-tcc-mmap")
    let _ = write_file(rt_src[..], """
import std, math, os;
thread_fn worker(n: i64) {
    let a = log2(8.0) + cbrt(27.0) + exp2(3.0) + hypot(3.0, 4.0);
    let b = expm1(0.0) + log1p(0.0) + cbrt(-27.0);
    let c = log2(8.0 as f32) + cbrt(27.0 as f32) + exp2(3.0 as f32) + hypot(3.0 as f32, 4.0 as f32);
    let inf = 1.0 / 0.0;
    let nan = 0.0 / 0.0;
    let e709 = expm1(709.0);
    let e1000 = expm1(1000.0);
    let l_inf = log1p(inf);
    let l_neg1 = log1p(-1.0);
    let h_nan = hypot(0.0, nan);
    let w: i64 = (1e20 as! i64) & 0;
    if (a + b) as i64 != 16 || c as i64 != 19 || w != 0 { abort("math"); }
    if !(e709 > 1e300 && e709 < inf) { abort("expm1_709"); }
    if !(e1000 == inf && l_inf == inf && l_neg1 == -inf && h_nan != h_nan) { abort("inf_nan_math"); }
    qput(n * 2);
}
fn main() {
    let id = thread_spawn(worker, 21);
    let got: i64 = qget<i64>();
    let _ = thread_wait(id);
    let a = args();
    var ok_mmap = false;
    if a.len > 1 {
        let mm, ok_m = mmap_ro(a[1]);
        if ok_m {
            var buf: u8[>..] = [];
            let _ = mmap_read(mm, 0, 64, buf);
            ok_mmap = buf[..] == "hello-tcc-mmap";
        }
        munmap(mm);
    }
    if got == 42 && ok_mmap { print("RT_TCC_OK"); } else { abort("rt fail"); }
}
""")
    let rt_s: const u8[:] = rt_bin[..]
    let rt_ds: const u8[:] = rt_data[..]
    let b_rt = proc::run([exe_s, "build", "--fast", "--no-z3", "-v", "-o", rt_s, rt_src[..]],
                         "", env_home[..])
    let r_rt = proc::run([rt_s, rt_ds], "", "")
    let rt_hay = str(b_rt.out[..], b_rt.err[..])
    if b_rt.code != 0 { eprint("t5 build err: ", b_rt.err[..]) }
    if r_rt.code != 0 { eprint("t5 run err: ", r_rt.err[..]) }
    test::check(r, "5_fast_libtcc_runtime_coverage",
                b_rt.code == 0 && !has_str(rt_hay[..], "fallback") &&
                r_rt.code == 0 && has_str(r_rt.out[..], "RT_TCC_OK"))

    // Test 6: Byte-identical parallel vs serial C codegen on tools/tla/tlc.goose.
    let tlc_par = fs::join(wdir[..], "tlc_par.c")
    let tlc_ser = fs::join(wdir[..], "tlc_ser.c")
    let r_tp = proc::run([exe_s, "-o", tlc_par[..], "--no-z3", "tools/tla/tlc.goose"], "", env_home[..])
    let r_ts = proc::run([exe_s, "-o", tlc_ser[..], "--no-z3", "tools/tla/tlc.goose"], "",
                         str(env_home[..], "\nGOOSE_SERIAL_CG=1")[..])
    let bt_p, ok_tp = read_file(tlc_par[..])
    let bt_s, ok_ts = read_file(tlc_ser[..])
    test::check(r, "6_parallel_vs_serial_cg_tlc_byte_identical",
                r_tp.code == 0 && r_ts.code == 0 && ok_tp && ok_ts &&
                bt_p.len > 50000 && bt_p[..] == bt_s[..])

    // Test 7: `--fast --dry-run` does not emit binary + `--standalone` non-thread runtime compiles.
    let dry_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "dry.exe" } else { "dry" })
    let dry_s: const u8[:] = dry_bin[..]
    let b_dry = proc::run([exe_s, "build", "--fast", "--dry-run", "--no-z3", "-o", dry_s, dead_src[..]],
                          "", env_home[..])
    let _, dry_exists = read_file(dry_s)
    let sa_bin = fs::join(wdir[..], if TARGET_OS == "windows" { "sa.exe" } else { "sa" })
    let sa_s: const u8[:] = sa_bin[..]
    let b_sa = proc::run([exe_s, "build", "--standalone", "--no-z3", "-o", sa_s, dead_src[..]],
                         "", env_home[..])
    let r_sa = proc::run([sa_s], "", "")
    if b_sa.code != 0 { eprint("t7 sa err: ", b_sa.err[..]) }
    test::check(r, "7_fast_dry_run_and_standalone_non_thread_build",
                b_dry.code == 0 && !dry_exists && b_sa.code == 0 && r_sa.code == 0 &&
                has_str(r_sa.out[..], "10 3 2"))

    test::finish(r, "phase27d_verify")
}
