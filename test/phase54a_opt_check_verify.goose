// Stage 54A (`54A-OPT-CHECK-PROVER-ORACLE`):
//   0-C++ Prover Self-Oracle (`--fast --no-bce --contracts=check` + `--bce-lines`)
//   & Cross-OS Pure-Fn Differential `opt-check` Verification.
//
// Proves:
//   T1: `--fast` vs `--release` §6.2 wrapping overflow + `--fp-contract=off` + NaN canon (differing NaN text + anti-mangle/sign guards)
//   T2: 1-shot `GFTBLv1` pure-fn synthesis (no-`import std` lib, `namespace` lib, mixed pure+skipped+impure+`requires` lib, `--opt-check-pure` w/ comment `main`) + 0 impure I/O leak
//   T3: Fail-closed `REJECTED_IMPURE` (explicit FS/clock, implicit 0-pure-fn lib, impure top-level global init) + rc=2 bad-fn/bad-sig/requires/empty guards
//   T4: Fail-closed `FLAKY_NONDETERMINISTIC` on BOTH Oracle-A flake AND Oracle-O-only flake via 2x fresh-process repeat (and `--out-shrink` skipped)
//   T5: Real `--fast --no-bce --contracts=check` OOB & `requires` trap parity when BCE keeps checks -> `OK` (`trap_hits=0`)
//   T6: Non-vacuous `PROVER_MISPROOF` (`oob` + `requires` + dual-trap differing-line + non-matching/`0 elided` negative), `OPT_MISMATCH` + `--opt-limit` (`--stats`-gated!) exact bisect (`blame=5/12`) + `zero_matches=false` + `--out-shrink` (`diff-opt` Win32 `.exe`!) + `FRICTION` dedup + text format

import std, os, fs, proc;

fn find_goose_bin() -> u8[] {
    var exe: u8[>..] = [];
    if env("GOOSE_BIN", exe) && exe.len > 0 { return exe[..]; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { return "build_win/goose.exe"; }
        if file_exists("build_win_fast/goose.exe") { return "build_win_fast/goose.exe"; }
        return "goose.exe";
    } else {
        if file_exists("build/goose") { return "build/goose"; }
        return "goose";
    }
}

fn make_env(gbin: const u8[:], extra1: const u8[:] = "", extra2: const u8[:] = "") -> u8[] {
    var out: u8[>..] = [];
    out.append("GOOSE_BIN=");
    out.append(gbin);
    out.push(0);
    var std_v: u8[>..] = [];
    if env("GOOSE_STDLIB", std_v) && std_v.len > 0 {
        out.append("GOOSE_STDLIB=");
        out.append(std_v[..]);
        out.push(0);
    } else {
        out.append("GOOSE_STDLIB=stdlib");
        out.push(0);
    }
    if extra1.len > 0 { out.append(extra1); out.push(0); }
    if extra2.len > 0 { out.append(extra2); out.push(0); }
    return out[..];
}

fn main() {
    print("=== Stage 54A: 54A-OPT-CHECK-PROVER-ORACLE Verification ===");
    let gbin = find_goose_bin();
    let gbin_s: const u8[:] = gbin[..];
    let tmp, ok_td = fs::make_temp_dir("gfork_p54a_optchk_");
    assert(ok_td);
    defer { let _ = fs::remove_tree(tmp[..]); }

    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    let replay_bin = fs::join(tmp[..], str("replay_bin", ext)[..]);
    let rb_s: const u8[:] = replay_bin[..];
    let env_real = make_env(gbin_s);
    let br = proc::run([gbin_s, "build", "-O2", "--no-z3", "--no-bce", "-o", rb_s, "tools/replay.goose"], "", env_real[..], 60000);
    if br.code != 0 {
        print("failed to build tools/replay.goose: ", br.err[..]);
        assert(false);
    }

    // Build ONE mock compiler wrapper (delegating `--fast` & `query tables` to real `goose`) for non-vacuous
    // tests of `PROVER_MISPROOF`, `--stats`-gated `--opt-limit` bisection, NaN text parity, Oracle-O flake, & `diff-opt` shrink!
    let mock_src_path = fs::join(tmp[..], "mock_goose.goose");
    let mock_bin_path = fs::join(tmp[..], str("mock_goose", ext)[..]);
    let mock_src = """
import std, os, fs, proc;
fn build_str_bin(rb: const u8[:], out_path: const u8[:], code: const u8[:]) -> i64 {
    let f = str(out_path, "_m.goose");
    assert(write_file(f[..], code));
    let r = proc::run([rb, "build", "--fast", "--no-z3", "--no-bce", "--no-cache", "-o", out_path, f[..]], "", "", 30000);
    let _ = delete_file(f[..]);
    return r.code;
}
fn main() {
    let av = args();
    var real_bin: u8[>..] = [];
    assert(env("REAL_GOOSE_BIN", real_bin) && real_bin.len > 0);
    var mode: u8[>..] = [];
    let _ = env("MOCK_MODE", mode);
    var is_release = false;
    var is_fast = false;
    var want_bce = false;
    var want_stats = false;
    var opt_lim: i64 = -1;
    var out_path: u8[>..] = [];
    var src_path: u8[>..] = [];
    var i: i64 = 1;
    while i < av.len {
        let a = av[i];
        if a == "--release" { is_release = true; }
        else if a == "--fast" { is_fast = true; }
        else if a == "--bce-lines" { want_bce = true; }
        else if a == "--stats" { want_stats = true; }
        else if a == "-o" && i + 1 < av.len { out_path.clear(); out_path.append(av[i + 1]); i += 1; }
        else if a == "--opt-limit" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok { opt_lim = v; }
            i += 1;
        } else if !starts_with(a, "-") {
            src_path.clear(); src_path.append(a);
        }
        i += 1;
    }
    let rb: const u8[:] = real_bin[..];
    if out_path.len > 0 {
        if mode[..] == "nan_parity" {
            if is_fast { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"banana nanosecond -0.0 -nan(ind) nan(0x1) +NaN\\r\\n\"); }\n")); }
            if is_release { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"banana nanosecond -0.0 nan NaN -nan\\n\"); }\n")); }
        }
        if mode[..] == "nan_word_guard" {
            if is_fast { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"banana -0.0\\n\"); }\n")); }
            if is_release { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"baNaNa -0.0\\n\"); }\n")); }
        }
        if mode[..] == "neg_zero_guard" {
            if is_fast { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"-0.0\\n\"); }\n")); }
            if is_release { exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"0.0\\n\"); }\n")); }
        }
        if mode[..] == "flaky_rel" && is_release {
            exit(build_str_bin(rb, out_path[..], "import std, os, time;\nfn main() { print(\"R=\", clock_ns(), \":\", pid(), \"\\n\"); }\n"));
        }
        if is_release && (mode[..] == "misproof_oob" || mode[..] == "misproof_req" || mode[..] == "misproof_diff_trap" || mode[..] == "bce_nomatch") {
            if want_bce {
                if mode[..] == "bce_nomatch" {
                    eprint("bce-line: ", src_path[..], ":99: 1 elided, 0 kept\nbce-line: ", src_path[..], ":3: 0 elided, 1 kept");
                } else {
                    eprint("bce-line: ", src_path[..], ":3: 1 elided, 0 kept");
                }
            }
            if mode[..] == "misproof_diff_trap" {
                exit(build_str_bin(rb, out_path[..], "import std, os;\nfn main() { eprint(\"goose runtime error: index 9 out of bounds (length 3) (other.goose:99)\\n\"); exit(1); }\n"));
            }
            exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"SILENT_OK\\n\"); }\n"));
        }
        if is_release && (mode[..] == "bisect" || mode[..] == "bisect_zero_fail" || mode[..] == "shrink_div") {
            if opt_lim >= 0 && want_stats {
                let applied = if opt_lim < 12 { opt_lim } else { 12 };
                eprint("opt-limit: applied ", applied, "/", opt_lim);
            }
            var diverge = false;
            if mode[..] == "bisect" { diverge = opt_lim < 0 || opt_lim >= 5; }
            else if mode[..] == "bisect_zero_fail" { diverge = true; }
            else {
                var txt: u8[>..] = [];
                if read_file(src_path[..], txt) && find(txt[..], "TRIGGER_BUG") >= 0 { diverge = true; }
            }
            if diverge {
                exit(build_str_bin(rb, out_path[..], "import std;\nfn main() { print(\"MISCOMPILED_OUT\\n\"); }\n"));
            } else {
                let r = proc::run([rb, "build", "--fast", "--no-z3", "--no-bce", "--contracts=check", "--no-cache", "-o", out_path[..], src_path[..]], "", "", 30000);
                exit(r.code);
            }
        }
    }
    var fwd: (const u8[:])[>..] = [rb];
    for j in 1..av.len { fwd.push(av[j]); }
    let r = proc::run(fwd[..], "", "", 60000);
    if r.out.len > 0 { write_stdout(r.out[..]); }
    if r.err.len > 0 { eprint(r.err[..]); }
    exit(r.code);
}
""";
    assert(write_file(mock_src_path[..], mock_src));
    let ms_s: const u8[:] = mock_src_path[..];
    let mb_s: const u8[:] = mock_bin_path[..];
    let bm = proc::run([gbin_s, "build", "-O2", "--no-z3", "--no-bce", "-o", mb_s, ms_s], "", env_real[..], 60000);
    if bm.code != 0 {
        print("failed to build mock_goose: ", bm.err[..]);
        assert(false);
    }

    // ------------------------------------------------------------------------
    // T1: §6.2 wrapping overflow + --fp-contract=off + non-vacuous NaN canon + text output
    // ------------------------------------------------------------------------
    let wrap_path = fs::join(tmp[..], "t1_wrap_nan.goose");
    let wrap_src = """
import std;
pure fn wrap_mix(a: i64, b: i64) -> i64 {
    return (a + b) ^ (a * 3);
}
pure fn fma_and_nan(a: f64, b: f64, c: f64) -> f64 {
    return a * b + c;
}
/* main */ fn main() {
    let r = wrap_mix(9223372036854775800, 12345);
    let f = fma_and_nan(1.0000001, 1.0000001, -1.0000002);
    var z: f64 = 0.0;
    let q = z / z;
    print("OK r=", r, " f=", f, " q=", q, "\n");
}
""";
    assert(write_file(wrap_path[..], wrap_src));
    let wp_s: const u8[:] = wrap_path[..];
    let r1 = proc::run([rb_s, str("--opt-check=", wp_s)[..], "--format=json"], "", env_real[..], 60000);
    if r1.code != 0 {
        print("T1 failed rc=", r1.code, " out=", r1.out[..], " err=", r1.err[..]);
        assert(false);
    }
    assert(find(r1.out[..], "\"schema\":\"gfork.opt_check.v1\"") >= 0);
    assert(find(r1.out[..], "\"status\":\"OK\"") >= 0);
    assert(find(r1.out[..], "\"mode\":\"program\"") >= 0);
    assert(find(r1.out[..], "\"flaky\":false") >= 0);
    assert(find(r1.out[..], "\"prover_trap_hits\":0") >= 0);

    // Text-format check
    let r1_txt = proc::run([rb_s, "--opt-check", wp_s], "", env_real[..], 60000);
    assert(r1_txt.code == 0 && find(r1_txt.out[..], "status=OK") >= 0);

    // Non-vacuous NaN canonicalization + anti-mangle word & -0.0 sign preservation!
    let env_nan = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=nan_parity");
    let r1_nan = proc::run([rb_s, "--opt-check", wp_s, "--no-bisect", "--format=json"], "", env_nan[..], 60000);
    assert(r1_nan.code == 0 && find(r1_nan.out[..], "\"status\":\"OK\"") >= 0);

    let env_nw = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=nan_word_guard");
    let r1_nw = proc::run([rb_s, "--opt-check", wp_s, "--no-bisect", "--format=json"], "", env_nw[..], 60000);
    assert(r1_nw.code == 1 && find(r1_nw.out[..], "\"status\":\"OPT_MISMATCH\"") >= 0);

    let env_nz = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=neg_zero_guard");
    let r1_nz = proc::run([rb_s, "--opt-check", wp_s, "--no-bisect", "--format=json"], "", env_nz[..], 60000);
    assert(r1_nz.code == 1 && find(r1_nz.out[..], "\"status\":\"OPT_MISMATCH\"") >= 0);
    print("  [PASS] T1: §6.2 wrap overflow + --fp-contract=off + non-vacuous NaN canon & -0.0/word guards");

    // ------------------------------------------------------------------------
    // T2: 1-shot GFTBLv1 pure-fn synthesis (mixed+skipped+requires, no-import-std, namespace, comment-main) + 0 impure leak
    // ------------------------------------------------------------------------
    let leak_sentinel = fs::join(tmp[..], "impure_leak.txt");
    let lib_path = fs::join(tmp[..], "t2_pure_lib.goose");
    var lib_src: u8[>..] = [];
    lib_src.append("import std, os, time;\n");
    lib_src.append("pure fn p_wrap(a: i64, b: i64) -> i64 = (a + b) ^ (a * 5);\n");
    lib_src.append("pure fn p_fp(x: f32, y: u64, z: i8) -> f32 = x + ((y & 15) as! f32) + (z as! f32);\n");
    lib_src.append("pure fn p_bool(f: bool, n: u32) -> bool = f && ((n & 1) == 0);\n");
    lib_src.append("pure fn p_req(x: i64) -> i64 requires x > 0 { return x + 1; }\n");
    lib_src.append("pure fn p_skip_slice(s: const u8[:]) -> i64 = s.len;\n");
    lib_src.append("pure fn p_skip_five(a: i64, b: i64, c: i64, d: i64, e: i64) -> i64 = a + b + c + d + e;\n");
    lib_src.append("fn leak_io(x: i64) -> i64 {\n    let _ = write_file(\"");
    for ch in leak_sentinel[..] {
        if ch == '\\' { lib_src.push('/'); } else { lib_src.push(ch); }
    }
    lib_src.append("\", \"LEAKED\");\n    return x + 1;\n}\n");
    lib_src.append("fn clock_impure(x: i64) -> i64 = x + clock_ns();\n");
    assert(write_file(lib_path[..], lib_src[..]));
    let lp_s: const u8[:] = lib_path[..];
    let r2 = proc::run([rb_s, "--opt-check", lp_s, "--format=json"], "", env_real[..], 60000);
    if r2.code != 0 {
        print("T2 failed rc=", r2.code, " out=", r2.out[..], " err=", r2.err[..]);
        assert(false);
    }
    assert(find(r2.out[..], "\"status\":\"OK\"") >= 0);
    assert(find(r2.out[..], "\"mode\":\"pure_fns\"") >= 0);
    assert(find(r2.out[..], "\"pure_fns\":3") >= 0);
    assert(!file_exists(leak_sentinel[..]));

    // Library WITHOUT `import std;`
    let nostd_path = fs::join(tmp[..], "t2_nostd.goose");
    assert(write_file(nostd_path[..], "pure fn sq(x: i64) -> i64 = x * x;\n"));
    let ns_s: const u8[:] = nostd_path[..];
    let r2_ns = proc::run([rb_s, "--opt-check", ns_s, "--format=json"], "", env_real[..], 60000);
    assert(r2_ns.code == 0 && find(r2_ns.out[..], "\"status\":\"OK\"") >= 0 && find(r2_ns.out[..], "\"pure_fns\":1") >= 0);

    // Library WITH `namespace mylib;` (proves `::main()` + `import std;` tail synthesis works on namespaced modules!)
    let mod_path = fs::join(tmp[..], "t2_ns_mod.goose");
    assert(write_file(mod_path[..], "namespace mylib;\npure fn inc(x: i64) -> i64 = x + 1;\n"));
    let mp_s: const u8[:] = mod_path[..];
    let r2_mod = proc::run([rb_s, "--opt-check", mp_s, "--format=json"], "", env_real[..], 60000);
    if r2_mod.code != 0 {
        print("T2 namespace failed rc=", r2_mod.code, " out=", r2_mod.out[..], " err=", r2_mod.err[..]);
        assert(false);
    }
    assert(find(r2_mod.out[..], "\"status\":\"OK\"") >= 0 && find(r2_mod.out[..], "\"pure_fns\":1") >= 0);

    // `--opt-check-pure` on file with `/* main */ fn main()` (proves comment-safe whole-token main rename!)
    let r2b = proc::run([rb_s, "--opt-check", wp_s, "--opt-check-pure", "--format=json"], "", env_real[..], 60000);
    assert(r2b.code == 0 && find(r2b.out[..], "\"status\":\"OK\"") >= 0 && find(r2b.out[..], "\"pure_fns\":2") >= 0);
    print("  [PASS] T2: 1-shot GFTBLv1 pure-fn synthesis (mixed/no-std/namespace/comment-main) + 0 impure leak");

    // ------------------------------------------------------------------------
    // T3: Fail-closed REJECTED_IMPURE (explicit, implicit 0-pure, impure global init) + rc=2 guards
    // ------------------------------------------------------------------------
    let r3a = proc::run([rb_s, "--opt-check", lp_s, "--opt-check-fn=leak_io", "--format=json"], "", env_real[..], 60000);
    assert(r3a.code == 1 && find(r3a.out[..], "\"status\":\"REJECTED_IMPURE\"") >= 0 && !file_exists(leak_sentinel[..]));

    let r3b = proc::run([rb_s, "--opt-check", lp_s, "--opt-check-fn", "clock_impure", "--format=json"], "", env_real[..], 60000);
    assert(r3b.code == 1 && find(r3b.out[..], "\"status\":\"REJECTED_IMPURE\"") >= 0);

    // Implicit REJECTED_IMPURE (library with no main and 0 pure fns)
    let imp_only = fs::join(tmp[..], "t3_imp_only.goose");
    assert(write_file(imp_only[..], "import std, time;\nfn only_impure(x: i64) -> i64 = x + clock_ns();\n"));
    let io_s: const u8[:] = imp_only[..];
    let r3c = proc::run([rb_s, "--opt-check", io_s, "--format=json"], "", env_real[..], 60000);
    assert(r3c.code == 1 && find(r3c.out[..], "\"status\":\"REJECTED_IMPURE\"") >= 0 && find(r3c.out[..], "\"pure_fns\":0") >= 0);

    // Impure top-level global initializers (direct & braced `S { t: clock_ns() }`) -> REJECTED_IMPURE!
    let ginit_path = fs::join(tmp[..], "t3_global_init.goose");
    assert(write_file(ginit_path[..], "import std, time;\nlet g_t = clock_ns();\npure fn ok_fn(x: i64) -> i64 = x + 1;\n"));
    let gi_s: const u8[:] = ginit_path[..];
    let r3g = proc::run([rb_s, "--opt-check", gi_s, "--opt-check-fn=ok_fn", "--format=json"], "", env_real[..], 60000);
    assert(r3g.code == 1 && find(r3g.out[..], "\"status\":\"REJECTED_IMPURE\"") >= 0 && find(r3g.out[..], "IMPURE_GLOBAL_INIT") >= 0);

    let gbr_path = fs::join(tmp[..], "t3_global_braced.goose");
    assert(write_file(gbr_path[..], "import std, time;\npure fn is_q(c: u8) -> bool = c == '\"';\nstruct G { t: i64 }\nlet g_b = G { t: clock_ns() };\npure fn ok_b(x: i64) -> i64 = x + 1;\n"));
    let gb_s: const u8[:] = gbr_path[..];
    let r3gb = proc::run([rb_s, "--opt-check", gb_s, "--opt-check-fn=ok_b", "--format=json"], "", env_real[..], 60000);
    assert(r3gb.code == 1 && find(r3gb.out[..], "\"status\":\"REJECTED_IMPURE\"") >= 0 && find(r3gb.out[..], "IMPURE_GLOBAL_INIT") >= 0);

    // Clean pure lib with `'('`/`'"'` char literals, `"""..."""` raw string, nested `/* /* */ */`, & `var` param -> OK!
    let gclean_path = fs::join(tmp[..], "t3_global_clean.goose");
    assert(write_file(gclean_path[..], "const S = \"\"\"a \"b\" let x = foo();\"\"\";\n/* /* */ let bad = f(); */\nlet q_ch: u8 = '(';\nfn helper(var x: i64) { x += 1; }\npure fn is_q(c: u8) -> bool = c == '\"';\n"));
    let gc_s: const u8[:] = gclean_path[..];
    let r3gc = proc::run([rb_s, "--opt-check", gc_s, "--format=json"], "", env_real[..], 60000);
    if r3gc.code != 0 {
        print("T3 clean global failed rc=", r3gc.code, " out=", r3gc.out[..], " err=", r3gc.err[..]);
        assert(false);
    }
    assert(find(r3gc.out[..], "\"status\":\"OK\"") >= 0 && find(r3gc.out[..], "\"pure_fns\":1") >= 0);

    // rc=2 fail-closed CLI guards (unknown fn, requires-constrained fn, bad-sig fn, empty file)
    let r3_nf = proc::run([rb_s, "--opt-check", lp_s, "--opt-check-fn=no_such_fn"], "", env_real[..], 60000);
    assert(r3_nf.code == 2);
    let r3_rq = proc::run([rb_s, "--opt-check", lp_s, "--opt-check-fn=p_req"], "", env_real[..], 60000);
    assert(r3_rq.code == 2);
    let r3_bs = proc::run([rb_s, "--opt-check", lp_s, "--opt-check-fn=p_skip_slice"], "", env_real[..], 60000);
    assert(r3_bs.code == 2);
    let empty_f = fs::join(tmp[..], "t3_empty.goose");
    assert(write_file(empty_f[..], ""));
    let ef_s: const u8[:] = empty_f[..];
    let r3_em = proc::run([rb_s, "--opt-check", ef_s], "", env_real[..], 60000);
    assert(r3_em.code == 2);
    print("  [PASS] T3: Fail-closed REJECTED_IMPURE (explicit/implicit/global-init) & rc=2 CLI guards");

    // ------------------------------------------------------------------------
    // T4: Fail-closed FLAKY_NONDETERMINISTIC (Oracle-A flake AND Oracle-O-only flake + skip shrink)
    // ------------------------------------------------------------------------
    let flaky_path = fs::join(tmp[..], "t4_flaky.goose");
    assert(write_file(flaky_path[..], "import std, os, time;\nfn main() { print(\"T=\", clock_ns(), \":\", pid(), \"\\n\"); }\n"));
    let fp_s: const u8[:] = flaky_path[..];
    let sh_flaky = fs::join(tmp[..], "flaky_min.goose");
    let sf_s: const u8[:] = sh_flaky[..];
    let r4a = proc::run([rb_s, "--opt-check", fp_s, "--out-shrink", sf_s, "--format=json"], "", env_real[..], 60000);
    assert(r4a.code == 1 && find(r4a.out[..], "\"status\":\"FLAKY_NONDETERMINISTIC\"") >= 0 && find(r4a.out[..], "\"flaky\":true") >= 0);
    assert(!file_exists(sf_s));

    // Oracle-O-only flake (deterministic --fast, flaky --release -> kills `!o_det` deletion mutant!)
    let env_frel = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=flaky_rel");
    let r4b = proc::run([rb_s, "--opt-check", wp_s, "--no-bisect", "--format=json"], "", env_frel[..], 60000);
    assert(r4b.code == 1 && find(r4b.out[..], "\"status\":\"FLAKY_NONDETERMINISTIC\"") >= 0 && find(r4b.out[..], "\"flaky\":true") >= 0);
    print("  [PASS] T4: Fail-closed FLAKY_NONDETERMINISTIC on Oracle-A & Oracle-O-only flakes");

    // ------------------------------------------------------------------------
    // T5: Real --fast --no-bce --contracts=check OOB & requires trap parity (BCE kept -> OK, 0 misproofs)
    // ------------------------------------------------------------------------
    let oob_path = fs::join(tmp[..], "t5_oob_trap.goose");
    let oob_src = """
import std;
fn pick(a: const i64[:], idx: i64) -> i64 {
    return a[idx];
}
fn main() {
    let a: i64[3] = [10, 20, 30];
    var k: i64 = 5;
    print(pick(a[..], k), "\n");
}
""";
    assert(write_file(oob_path[..], oob_src));
    let op_s: const u8[:] = oob_path[..];
    let r5a = proc::run([rb_s, "--opt-check", op_s, "--format=json"], "", env_real[..], 60000);
    assert(r5a.code == 0 && find(r5a.out[..], "\"status\":\"OK\"") >= 0 && find(r5a.out[..], "\"fast_code\":1") >= 0 && find(r5a.out[..], "\"prover_trap_hits\":0") >= 0);

    let req_path = fs::join(tmp[..], "t5_req_trap.goose");
    let req_src = """
import std, os;
fn need_pos(x: i64) -> i64
    requires x > 0
{
    return x + 1;
}
fn main() {
    let x: i64 = args().len - 4;
    print(need_pos(x), "\n");
}
""";
    assert(write_file(req_path[..], req_src));
    let rp_s: const u8[:] = req_path[..];
    let r5b = proc::run([rb_s, "--opt-check", rp_s, "--format=json"], "", env_real[..], 60000);
    assert(r5b.code == 0 && find(r5b.out[..], "\"status\":\"OK\"") >= 0 && find(r5b.out[..], "\"fast_code\":1") >= 0 && find(r5b.out[..], "\"rel_code\":1") >= 0);
    print("  [PASS] T5: Real --fast --no-bce --contracts=check OOB & requires trap parity -> OK");

    // ------------------------------------------------------------------------
    // T6: PROVER_MISPROOF (oob + requires + dual-trap + non-matching negative),
    //     --stats-gated --opt-limit bisect (blame=5/12 + zero_fail), --out-shrink diff-opt, & FRICTION dedup
    // ------------------------------------------------------------------------
    let fric_dir = fs::join(tmp[..], "fric_repo");
    assert(fs::make_dirs(fs::join(fric_dir[..], ".gfork/mem/inbox")[..]));
    let fd_s: const u8[:] = fric_dir[..];

    // 6a. PROVER_MISPROOF (oob) + FRICTION dedup on 2nd run
    let env_moob = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=misproof_oob");
    let r6a = proc::run([rb_s, "--opt-check", op_s, "--no-bisect", "--log-friction", "--friction-root", fd_s, "--format=json"], "", env_moob[..], 60000);
    assert(r6a.code == 1 && find(r6a.out[..], "\"status\":\"PROVER_MISPROOF\"") >= 0 && find(r6a.out[..], "\"prover_trap_hits\":1") >= 0 && find(r6a.out[..], ":3:oob\"") >= 0 && find(r6a.out[..], "\"friction_emitted\":true") >= 0);
    let r6a2 = proc::run([rb_s, "--opt-check", op_s, "--no-bisect", "--log-friction", "--friction-root", fd_s, "--format=json"], "", env_moob[..], 60000);
    assert(r6a2.code == 1 && find(r6a2.out[..], "\"friction_emitted\":false") >= 0);

    // 6b. PROVER_MISPROOF (requires clause on line 3)
    let env_mreq = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=misproof_req");
    let r6b = proc::run([rb_s, "--opt-check", rp_s, "--no-bisect", "--format=json"], "", env_mreq[..], 60000);
    assert(r6b.code == 1 && find(r6b.out[..], "\"status\":\"PROVER_MISPROOF\"") >= 0 && find(r6b.out[..], ":3:requires\"") >= 0);

    // 6c. PROVER_MISPROOF when BOTH exit 1 with empty stdout, but trap lines differ (BCE elided :3, release crashed :99)!
    let env_mdiff = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=misproof_diff_trap");
    let r6c = proc::run([rb_s, "--opt-check", op_s, "--no-bisect", "--format=json"], "", env_mdiff[..], 60000);
    assert(r6c.code == 1 && find(r6c.out[..], "\"status\":\"PROVER_MISPROOF\"") >= 0 && find(r6c.out[..], ":3:oob\"") >= 0);

    // 6d. Non-matching line (99) & `0 elided` on line 3 -> OPT_MISMATCH with 0 prover_trap_hits!
    let env_nom = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=bce_nomatch");
    let r6d = proc::run([rb_s, "--opt-check", op_s, "--no-bisect", "--format=json"], "", env_nom[..], 60000);
    assert(r6d.code == 1 && find(r6d.out[..], "\"status\":\"OPT_MISMATCH\"") >= 0 && find(r6d.out[..], "\"prover_trap_hits\":0") >= 0);

    // 6e. OPT_MISMATCH + `--stats`-gated `--opt-limit` exact binary search (blame=5/12) + zero_matches=false!
    let env_bis = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=bisect");
    let r6e = proc::run([rb_s, "--opt-check", wp_s, "--format=json"], "", env_bis[..], 60000);
    if r6e.code != 1 {
        print("T6e failed rc=", r6e.code, " out=", r6e.out[..], " err=", r6e.err[..]);
        assert(false);
    }
    assert(find(r6e.out[..], "\"status\":\"OPT_MISMATCH\"") >= 0 && find(r6e.out[..], "\"opt_limit_total\":12") >= 0);
    assert(find(r6e.out[..], "\"opt_limit_zero_matches\":true") >= 0 && find(r6e.out[..], "\"opt_limit_blame\":5") >= 0);

    let env_bzf = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=bisect_zero_fail");
    let r6f = proc::run([rb_s, "--opt-check", wp_s, "--format=json"], "", env_bzf[..], 60000);
    assert(r6f.code == 1 && find(r6f.out[..], "\"opt_limit_zero_matches\":false") >= 0 && find(r6f.out[..], "\"opt_limit_blame\":-1") >= 0);

    // 6g. End-to-end `--out-shrink` + `diff-opt` (proves Win32 `.exe` suffix & ddmin minimization!)
    let sh_in = fs::join(tmp[..], "t6_shrink_in.goose");
    let sh_out = fs::join(tmp[..], "t6_shrink_out.goose");
    let sh_src = "import std;\n// filler 1\n// filler 2\n// filler 3\n// filler 4\nfn main() {\n    // filler 5\n    print(\"TRIGGER_BUG\\n\");\n    // filler 6\n}\n";
    assert(write_file(sh_in[..], sh_src));
    let si_s: const u8[:] = sh_in[..];
    let so_s: const u8[:] = sh_out[..];
    let env_sh = make_env(mb_s, str("REAL_GOOSE_BIN=", gbin_s)[..], "MOCK_MODE=shrink_div");
    let r6g = proc::run([rb_s, "--opt-check", si_s, "--no-bisect", "--out-shrink", so_s, "--max-iters=32", "--format=json"], "", env_sh[..], 120000);
    if r6g.code != 1 {
        print("T6g failed rc=", r6g.code, " out=", r6g.out[..], " err=", r6g.err[..]);
        assert(false);
    }
    assert(find(r6g.out[..], "\"shrink_status\":\"SHRUNK\"") >= 0);
    var min_txt: u8[>..] = [];
    assert(read_file(so_s, min_txt) && min_txt.len > 0 && min_txt.len < sh_src.len);
    assert(find(min_txt[..], "TRIGGER_BUG") >= 0);
    print("  [PASS] T6: PROVER_MISPROOF (oob/requires/diff-trap/neg), --stats bisect (5/12), diff-opt shrink & FRICTION dedup");

    print("=== ALL 54A-OPT-CHECK-PROVER-ORACLE TESTS PASSED ===");
}
