// `54A-FAST-DEVLOOP-TCC-FIX` Verification:
// 1. Win11 + WSL2 cold & warm `goose build --fast -v` with isolated GOOSE_HOME/GOOSE_CAS_DIR:
//    - 0 `libtcc runtime fallback`, 0 `libtcc direct link fallback`, 0 `compiling the runtime` on warm edits,
//    - warm edit-to-exe median <= 150 ms (3 edits, executing each built binary & checking exact output).
// 2. `--fast --debug -v` cold + warm + execution with 0 fallbacks and warm runtime cache hit.
// 3. Linux-only: pre-existing `--release --lto=off` (`-O3` w/ split `-fdata-sections` `.tbss.*`) is
//    directly reused by `FindCachedLinuxRuntimeObject` (0 runtime rebuilds!) and linked cleanly via
//    TinyCC's fixed `layout_sections` split-TLS handling without TLS corruption; plus `--cc clang`
//    (when clang is present) builds native ELF (`lto=off`) and direct-links with weak `__dso_handle` shim.
import std, os, fs, proc, time;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn goose_exe() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 { return b; }
    #if TARGET_OS == "windows" { b.append("build_win/goose.exe"); } else { b.append("build/goose"); }
    return b;
}

fn make_env(ghome: const u8[:], gcas: const u8[:]) -> u8[>..] {
    var ev: u8[>..] = [];
    ev.append("GOOSE_HOME=");
    ev.append(ghome);
    ev.push(0);
    ev.append("GOOSE_CAS_DIR=");
    ev.append(gcas);
    ev.push(0);
    var std_ov: u8[>..] = [];
    if env("GOOSE_STDLIB", std_ov) && std_ov.len > 0 {
        ev.append("GOOSE_STDLIB=");
        ev.append(std_ov[..]);
        ev.push(0);
    }
    var path_v: u8[>..] = [];
    if env("PATH", path_v) && path_v.len > 0 {
        ev.append("PATH=");
        ev.append(path_v[..]);
        ev.push(0);
    }
    #if TARGET_OS == "windows" {
        var sysroot: u8[>..] = [];
        if env("SystemRoot", sysroot) && sysroot.len > 0 {
            ev.append("SystemRoot=");
            ev.append(sysroot[..]);
            ev.push(0);
        }
        var tmp_v: u8[>..] = [];
        if env("TEMP", tmp_v) && tmp_v.len > 0 {
            ev.append("TEMP=");
            ev.append(tmp_v[..]);
            ev.push(0);
        }
    }
    return ev;
}

fn write_prog(path: const u8[:], tag: const u8[:]) {
    let src = str(
        "import std, os;\n",
        "fn fib(n: i64) -> i64 {\n",
        "    var a: i64 = 0;\n",
        "    var b: i64 = 1;\n",
        "    for _ in 0..n { let t = a + b; a = b; b = t; }\n",
        "    return a;\n",
        "}\n",
        "fn main() {\n",
        "    var buf: u8[>..] = [];\n",
        "    buf.append(\"", tag, "\");\n",
        "    buf.append(\":\");\n",
        "    let f = fib(12);\n",
        "    print(buf[..], f, \"\\n\");\n",
        "}\n",
    );
    check(write_file(path, src[..]), "write test program");
}

fn run_exe(exe: const u8[:], ev: const u8[:]) -> proc::Out { return proc::run([exe], ".", ev, 15000); }

fn assert_no_fallback(diag: const u8[:], ctx: const u8[:]) {
    check(find_bytes(diag, "fallback") < 0, str(ctx, ": unexpected libtcc fallback: ", diag)[..]);
    check(find_bytes(diag, "EPIPE") < 0, str(ctx, ": unexpected EPIPE diag: ", diag)[..]);
    check(find_bytes(diag, "__dso_handle") < 0, str(ctx, ": unexpected __dso_handle diag: ", diag)[..]);
    check(find_bytes(diag, "(libtcc)") >= 0, str(ctx, ": missing (libtcc) shard path: ", diag)[..]);
    check(find_bytes(diag, "built ") >= 0, str(ctx, ": missing built line: ", diag)[..]);
}

fn median3(a: i64, b: i64, c: i64) -> i64 {
    if a <= b {
        if b <= c { return b; }
        if a <= c { return c; }
        return a;
    }
    if a <= c { return a; }
    if b <= c { return c; }
    return b;
}

fn test_1_fast_cold_and_warm(gbin: const u8[:], tmp: const u8[:]) {
    let ghome = fs::join(tmp, "home1");
    let gcas = fs::join(tmp, "cas1");
    check(fs::make_dirs(ghome[..]), "mkdir home1");
    check(fs::make_dirs(gcas[..]), "mkdir cas1");
    let ev = make_env(ghome[..], gcas[..]);

    let src = fs::join(tmp, "app.goose");
    var exe = fs::join(tmp, "app");
    #if TARGET_OS == "windows" { exe.append(".exe"); }

    // Cold --fast -v build
    write_prog(src[..], "V1_EDIT");
    let r0 = proc::run([gbin, "build", "--fast", "-v", src[..], "-o", exe[..]], ".", ev[..], 60000);
    let d0 = str(r0.out[..], r0.err[..]);
    check(r0.code == 0, str("cold --fast failed: ", d0[..])[..]);
    assert_no_fallback(d0[..], "cold --fast");

    let x0 = run_exe(exe[..], ev[..]);
    check(x0.code == 0 && find_bytes(x0.out[..], "V1_EDIT:144") >= 0,
          str("cold --fast binary output mismatch: ", x0.out[..], x0.err[..])[..]);

    // 3 warm edits -> 0 fallbacks, 0 runtime rebuilds, median <= 150 ms, exact updated output
    var ms: i64[3] = [0, 0, 0];
    let tags: (const u8[:])[3] = ["V2_EDIT", "V3_EDIT", "V4_EDIT"];
    for i in 0..3 {
        write_prog(src[..], tags[i]);
        let t0 = time::mono_now();
        let rw = proc::run([gbin, "build", "--fast", "-v", src[..], "-o", exe[..]], ".", ev[..], 30000);
        ms[i] = time::mono_elapsed_ms(time::mono_now(), t0);
        let dw = str(rw.out[..], rw.err[..]);
        check(rw.code == 0, str("warm --fast failed: ", dw[..])[..]);
        assert_no_fallback(dw[..], "warm --fast");
        check(find_bytes(dw[..], "compiling the runtime") < 0,
              str("warm --fast unexpectedly recompiled runtime: ", dw[..])[..]);
        check(find_bytes(dw[..], "1 to compile (libtcc)") >= 0,
              str("warm --fast expected 1 edited shard compile: ", dw[..])[..]);
        let xw = run_exe(exe[..], ev[..]);
        let want = str(tags[i], ":144");
        check(xw.code == 0 && find_bytes(xw.out[..], want[..]) >= 0,
              str("warm --fast binary output mismatch: ", xw.out[..], xw.err[..])[..]);
    }
    let med = median3(ms[0], ms[1], ms[2]);
    print("  [1/3] cold+warm --fast OK (warm ms=[", ms[0], ", ", ms[1], ", ", ms[2], "], median=", med, "ms)\n");
    check(med <= 150, str("warm --fast median exceeded 150ms: ", med, "ms")[..]);
}

fn test_2_fast_debug(gbin: const u8[:], tmp: const u8[:]) {
    let ghome = fs::join(tmp, "home_dbg");
    let gcas = fs::join(tmp, "cas_dbg");
    check(fs::make_dirs(ghome[..]), "mkdir home_dbg");
    check(fs::make_dirs(gcas[..]), "mkdir cas_dbg");
    let ev = make_env(ghome[..], gcas[..]);

    let src = fs::join(tmp, "dbg.goose");
    var exe = fs::join(tmp, "dbg");
    #if TARGET_OS == "windows" { exe.append(".exe"); }

    write_prog(src[..], "DBG1");
    let r0 = proc::run([gbin, "build", "--fast", "--debug", "-v", src[..], "-o", exe[..]], ".", ev[..], 60000);
    let d0 = str(r0.out[..], r0.err[..]);
    check(r0.code == 0, str("cold --fast --debug failed: ", d0[..])[..]);
    assert_no_fallback(d0[..], "cold --fast --debug");
    let x0 = run_exe(exe[..], ev[..]);
    check(x0.code == 0 && find_bytes(x0.out[..], "DBG1:144") >= 0, "cold --fast --debug run failed");

    write_prog(src[..], "DBG2");
    let r1 = proc::run([gbin, "build", "--fast", "--debug", "-v", src[..], "-o", exe[..]], ".", ev[..], 30000);
    let d1 = str(r1.out[..], r1.err[..]);
    check(r1.code == 0, str("warm --fast --debug failed: ", d1[..])[..]);
    assert_no_fallback(d1[..], "warm --fast --debug");
    check(find_bytes(d1[..], "compiling the runtime") < 0,
          str("warm --fast --debug recompiled runtime: ", d1[..])[..]);
    let x1 = run_exe(exe[..], ev[..]);
    check(x1.code == 0 && find_bytes(x1.out[..], "DBG2:144") >= 0, "warm --fast --debug run failed");
    print("  [2/3] --fast --debug cold+warm OK\n");
}

fn test_3_linux_split_tls_and_clang_lto(gbin: const u8[:], tmp: const u8[:]) {
    #if TARGET_OS == "linux" {
        // 3a. Pre-populate --release --lto=off (writes -O3 w/ split -fdata-sections .tbss.*)
        //     then run --fast -v: MUST directly reuse the cached -O3 runtime (0 runtime rebuilds!)
        //     and direct-link with 0 fallbacks & clean TLS execution (verifying tccelf.c split-.tbss.* fix).
        let ghome = fs::join(tmp, "home_rel");
        let gcas = fs::join(tmp, "cas_rel");
        check(fs::make_dirs(ghome[..]), "mkdir home_rel");
        check(fs::make_dirs(gcas[..]), "mkdir cas_rel");
        let ev = make_env(ghome[..], gcas[..]);

        let src = fs::join(tmp, "rel_first.goose");
        let exe_rel = fs::join(tmp, "rel_first_o3");
        let exe_fast = fs::join(tmp, "rel_first_fast");
        write_prog(src[..], "REL_TLS");

        let rr = proc::run([gbin, "build", "--release", "--lto=off", src[..], "-o", exe_rel[..]], ".", ev[..], 60000);
        check(rr.code == 0, str("pre-populate --release --lto=off failed: ", rr.out[..], rr.err[..])[..]);
        let xr = run_exe(exe_rel[..], ev[..]);
        check(xr.code == 0 && find_bytes(xr.out[..], "REL_TLS:144") >= 0, "release binary failed");

        let rf = proc::run([gbin, "build", "--fast", "-v", src[..], "-o", exe_fast[..]], ".", ev[..], 60000);
        let df = str(rf.out[..], rf.err[..]);
        check(rf.code == 0, str("--fast after --release --lto=off failed: ", df[..])[..]);
        assert_no_fallback(df[..], "--fast after --release --lto=off");
        check(find_bytes(df[..], "compiling the runtime") < 0,
              str("--fast failed to reuse cached -O3 runtime: ", df[..])[..]);
        let xf = run_exe(exe_fast[..], ev[..]);
        check(xf.code == 0 && find_bytes(xf.out[..], "REL_TLS:144") >= 0,
              str("--fast after --release runtime failed (split-TLS corruption?): ", xf.out[..], xf.err[..])[..]);

        // 3b. Clang + lld `--fast` (when clang is available): must set rt_opts.lto="off" so
        //     runtime.o is native ELF (not LLVM ThinLTO bitcode) and direct-link with 0 fallbacks.
        let wc = proc::run(["which", "clang"], ".", ev[..], 5000);
        if wc.code == 0 {
            let ghome_c = fs::join(tmp, "home_clang");
            let gcas_c = fs::join(tmp, "cas_clang");
            check(fs::make_dirs(ghome_c[..]), "mkdir home_clang");
            check(fs::make_dirs(gcas_c[..]), "mkdir cas_clang");
            let ev_c = make_env(ghome_c[..], gcas_c[..]);
            let exe_c = fs::join(tmp, "clang_fast");
            write_prog(src[..], "CLANG_ELF1");
            let rc1 = proc::run([gbin, "build", "--fast", "--cc", "clang", "-v", src[..], "-o", exe_c[..]], ".", ev_c[..], 60000);
            let dc1 = str(rc1.out[..], rc1.err[..]);
            check(rc1.code == 0, str("clang --fast cold failed: ", dc1[..])[..]);
            assert_no_fallback(dc1[..], "clang --fast cold");
            let xc1 = run_exe(exe_c[..], ev_c[..]);
            check(xc1.code == 0 && find_bytes(xc1.out[..], "CLANG_ELF1:144") >= 0, "clang --fast run failed");

            write_prog(src[..], "CLANG_ELF2");
            let rc2 = proc::run([gbin, "build", "--fast", "--cc", "clang", "-v", src[..], "-o", exe_c[..]], ".", ev_c[..], 30000);
            let dc2 = str(rc2.out[..], rc2.err[..]);
            check(rc2.code == 0, str("clang --fast warm failed: ", dc2[..])[..]);
            assert_no_fallback(dc2[..], "clang --fast warm");
            check(find_bytes(dc2[..], "compiling the runtime") < 0,
                  str("clang --fast warm recompiled runtime: ", dc2[..])[..]);
            let xc2 = run_exe(exe_c[..], ev_c[..]);
            check(xc2.code == 0 && find_bytes(xc2.out[..], "CLANG_ELF2:144") >= 0, "clang --fast warm run failed");
            print("  [3/3] Linux split-TLS guard + Clang lto=off direct-link OK\n");
        } else {
            print("  [3/3] Linux split-TLS guard OK (clang not installed)\n");
        }
    } else {
        print("  [3/3] Linux split-TLS/Clang check skipped on ", TARGET_OS, "\n");
    }
}

fn main() {
    let gbin = goose_exe();
    let base, ok_tmp = fs::make_temp_dir("p54a_fast_devloop_");
    check(ok_tmp, "make_temp_dir");

    print("=== 54A-FAST-DEVLOOP-TCC-FIX Verification ===\n");
    test_1_fast_cold_and_warm(gbin[..], base[..]);
    test_2_fast_debug(gbin[..], base[..]);
    test_3_linux_split_tls_and_clang_lto(gbin[..], base[..]);

    let _ = fs::remove_tree(base[..]);
    print("PASS: 54A-FAST-DEVLOOP-TCC-FIX (3/3)\n");
}
