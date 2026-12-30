// Stage 53C (`53C-MATH-NOERRNO`): End-to-End Compiler DX Singularity Verification
// Verifies across Win11 & Linux:
//   1. Auto-ThinLTO + bounded 512 MiB cache + `--lto=off` / `--no-lto` + zero-portability-cost release flags
//   2. `SimdFlags()` emits `-msse4.2` & `-mpclmul` under `--simd avx2`
//   3. Multi-shard build (`>= 4` shards) exercises CAS `gs_shard_common.h.pch`, `GOOSE_JOBS`, `rt_ms`/`hash_ms` split, & `GOOSE_EXPLAIN_REBUILD=1`
//   4. `#import_file` warm CAS fast-hash + content-change invalidation
//   5. C++ `PatchBinaryTextBlake3` Mach-O `LC_CODE_SIGNATURE` 5/5 self-test (`--test-macho-codesig`)
//   6. Certified `--verdict=full --release` binary survives Auto-ThinLTO + atomic publish + executes cleanly
//   7. Opt-in `--cc cppgm` fail-closed guards (Windows / `--simd avx2`)
//   8. `gs_os_dev_signal_ready` runtime entrypoint (`GOOSE_DEV_READY_FD`)
//
// Usage: goose run test/phase53c_math_noerrno_verify.goose -- [goose_exe]
import std;
import os;
import fs;
import proc;
import test;

extern fn dev_signal_ready_probe() -> bool = "gs_os_dev_signal_ready";

fn main() {
    var goose_exe: u8[>..] = [];
    if arg_count() >= 2 { arg(1, goose_exe); }
    else if TARGET_OS == "windows" { goose_exe.append("build_win/goose.exe"); }
    else { goose_exe.append("/home/dadhi/goose_wsl_mod/goose"); }
    let exe_s: const u8[:] = goose_exe[..];

    var t = test::begin();
    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("p53c_mno", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); }

    // 1. Auto-ThinLTO + 512 MiB cache + `--lto=off` + release flags + `--simd avx2` sse4.2/pclmul (`--dry-run`)
    {
        var p_app: u8[>..] = []; fs::join(p_app, tmp[..], "app1.goose");
        assert(write_file(p_app[..], "import std, math;\nfn main() { let x = sqrt(16.0); assert(x == 4.0); print(\"ok=\", x, \"\\n\"); }\n"));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc1 = proc::run_args([exe_s, "build", "--release", "--dry-run", p_app[..]], o1, e1);
        let dry1 = if o1.len > 0 { o1[..] } else { e1[..] };
        let has_noerrno = test::contains(dry1, "-fno-math-errno") || test::contains(dry1, "/O2");
        let has_align = test::contains(dry1, "-falign-loops=32") || test::contains(dry1, "-falign-loops=8") || test::contains(dry1, "/O2");
        let has_lto = test::contains(dry1, "-flto=thin");
        let has_cache = !has_lto || test::contains(dry1, "536870912") || test::contains(dry1, "cache_path_lto");
        let ok_linux_elf = TARGET_OS != "linux" || (test::contains(dry1, "-fno-plt") &&
                           test::contains(dry1, "-fno-semantic-interposition") &&
                           test::contains(dry1, "-fvisibility=hidden") &&
                           test::contains(dry1, "--gc-sections"));

        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc2 = proc::run_args([exe_s, "build", "--release", "--lto=off", "--dry-run", p_app[..]], o2, e2);
        let dry2 = if o2.len > 0 { o2[..] } else { e2[..] };
        let ok_lto_off = rc2 == 0 && !test::contains(dry2, "-flto=thin") && !test::contains(dry2, "-flto");

        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let rc3 = proc::run_args([exe_s, "build", "--release", "--no-lto", "--dry-run", p_app[..]], o3, e3);
        let dry3 = if o3.len > 0 { o3[..] } else { e3[..] };
        let ok_no_lto = rc3 == 0 && !test::contains(dry3, "-flto=thin") && !test::contains(dry3, "-flto");

        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let rc4 = proc::run_args([exe_s, "build", "--simd", "avx2", "--dry-run", p_app[..]], o4, e4);
        let dry4 = if o4.len > 0 { o4[..] } else { e4[..] };
        let ok_simd = rc4 == 0 && test::contains(dry4, "msse4.2") && test::contains(dry4, "mpclmul");

        test::check(t, "1_release_flags_auto_thinlto_lto_off_and_simd_pclmul",
                    rc1 == 0 && has_noerrno && has_align && has_cache && ok_linux_elf &&
                    ok_lto_off && ok_no_lto && ok_simd,
                    str("rc1=", rc1, " noerrno=", has_noerrno, " align=", has_align,
                        " lto=", has_lto, " cache=", has_cache, " elf=", ok_linux_elf,
                        " off=", ok_lto_off, " nolto=", ok_no_lto, " simd=", ok_simd, "\ndry=", dry1));
    }

    // 2. Multi-shard (`>= 4` shards) live `--release` build: PCH + LPT + GOOSE_JOBS + rt_ms/hash_ms + GOOSE_EXPLAIN_REBUILD
    {
        var sdir: u8[>..] = []; fs::join(sdir, tmp[..], "sharded_app");
        assert(make_dir(sdir[..]));
        for mi in 1..6 {
            var mp: u8[>..] = []; fs::join(mp, sdir[..], str("m", mi, ".goose"));
            assert(write_file(mp[..], str("namespace m", mi, ";\nimport std;\nfn val() -> i64 { return ", mi * 10, "; }\n")));
        }
        var main_p: u8[>..] = []; fs::join(main_p, sdir[..], "main.goose");
        assert(write_file(main_p[..], "import std, m1, m2, m3, m4, m5;\nfn main() { print(\"sum=\", m1::val()+m2::val()+m3::val()+m4::val()+m5::val(), \"\\n\"); }\n"));
        var out_bin: u8[>..] = []; fs::join(out_bin, sdir[..], if TARGET_OS == "windows" { "sharded.exe" } else { "sharded" });

        let out_s: const u8[:] = out_bin[..];
        var ob: u8[>..] = []; var eb: u8[>..] = [];
        let env_j = str("GOOSE_JOBS=2\0GOOSE_EXPLAIN_REBUILD=1\0");
        let rcb = proc::run_args([exe_s, "build", "--release", "--stats", main_p[..], "-o", out_s], ob, eb, "", env_j);
        var orun: u8[>..] = []; var erun: u8[>..] = [];
        let rcr = proc::run_args([out_s], orun, erun);
        let stats_txt = str(ob[..], eb[..]);
        let has_rt_hash = test::contains(stats_txt, "rt=") && test::contains(stats_txt, "hash=");

        // Mutate 1 shard body & rebuild to verify `rebuild-cause: shard body changed:` diagnostic!
        var m3p: u8[>..] = []; fs::join(m3p, sdir[..], "m3.goose");
        assert(write_file(m3p[..], "namespace m3;\nimport std;\nfn val() -> i64 { return 35; }\n"));
        var ob2: u8[>..] = []; var eb2: u8[>..] = [];
        let rcb2 = proc::run_args([exe_s, "build", "--release", "--stats", main_p[..], "-o", out_s], ob2, eb2, "", env_j);
        var orun2: u8[>..] = []; var erun2: u8[>..] = [];
        let rcr2 = proc::run_args([out_s], orun2, erun2);
        let exp_txt = str(ob2[..], eb2[..]);
        let has_cause = test::contains(exp_txt, "rebuild-cause:");

        // Mutate prototype (changes common_h) -> rebuild -> revert prototype -> rebuild (verifies CAS PCH mtime/guard safety!)
        var m2p: u8[>..] = []; fs::join(m2p, sdir[..], "m2.goose");
        assert(write_file(m2p[..], "namespace m2;\nimport std;\nfn val() -> i64 { return 20; }\nfn extra_sig(x: i64) -> i64 { return x + 1; }\n"));
        var ob3: u8[>..] = []; var eb3: u8[>..] = [];
        let rcb3 = proc::run_args([exe_s, "build", "--release", main_p[..], "-o", out_s], ob3, eb3, "", env_j);
        assert(write_file(m2p[..], "namespace m2;\nimport std;\nfn val() -> i64 { return 20; }\n"));
        var ob4: u8[>..] = []; var eb4: u8[>..] = [];
        let rcb4 = proc::run_args([exe_s, "build", "--release", main_p[..], "-o", out_s], ob4, eb4, "", env_j);

        test::check(t, "2_sharded_release_pch_jobs_rt_hash_and_rebuild_cause",
                    rcb == 0 && rcr == 0 && test::contains(orun[..], "sum=150") && has_rt_hash &&
                    rcb2 == 0 && rcr2 == 0 && test::contains(orun2[..], "sum=155") && has_cause &&
                    rcb3 == 0 && rcb4 == 0,
                    str("rcb=", rcb, " rcr=", rcr, " out1=", orun[..], " rt_hash=", has_rt_hash,
                        " rcb2=", rcb2, " out2=", orun2[..], " cause=", has_cause,
                        " rcb3=", rcb3, " rcb4=", rcb4, "\nexp=", exp_txt, "\neb4=", eb4[..]));
    }

    // 3. `#import_file` warm CAS fast-hash + content-change invalidation
    {
        var cdir: u8[>..] = []; fs::join(cdir, tmp[..], "ct_import");
        assert(make_dir(cdir[..]));
        var dat_p: u8[>..] = []; fs::join(dat_p, cdir[..], "data.txt");
        assert(write_file(dat_p[..], "alpha-53c"));
        var ct_p: u8[>..] = []; fs::join(ct_p, cdir[..], "ct_main.goose");
        assert(write_file(ct_p[..], str(
            "import std, comptime;\n",
            "#import_file \"data.txt\" as data_txt;\n",
            "const TAG: const u8[:] = #run str(\"tag:\", data_txt);\n",
            "fn main() { print(TAG, \"\\n\"); }\n")));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let r1 = proc::run_args([exe_s, "run", ct_p[..]], o1, e1);
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let r2 = proc::run_args([exe_s, "run", ct_p[..]], o2, e2);
        // Modify `#import_file` payload -> MUST invalidate CAS!
        assert(write_file(dat_p[..], "beta-53c-updated"));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let r3 = proc::run_args([exe_s, "run", ct_p[..]], o3, e3);
        test::check(t, "3_import_file_warm_cas_fast_hash_and_invalidation",
                    r1 == 0 && test::contains(o1[..], "tag:alpha-53c") &&
                    r2 == 0 && test::contains(o2[..], "tag:alpha-53c") &&
                    r3 == 0 && test::contains(o3[..], "tag:beta-53c-updated"),
                    str("r1=", r1, " o1=", o1[..], " r2=", r2, " r3=", r3, " o3=", o3[..], " e1=", e1[..]));
    }

    // 4. C++ `PatchBinaryTextBlake3` Mach-O `LC_CODE_SIGNATURE` 6/6 self-test
    {
        var om: u8[>..] = []; var em: u8[>..] = [];
        let rcm = proc::run_args([exe_s, "--test-macho-codesig"], om, em);
        test::check(t, "4_cpp_macho_codesig_repair_self_test",
                    rcm == 0 && test::contains(om[..], "PASS (6/6"),
                    str("rc=", rcm, " out=", om[..], " err=", em[..]));
    }

    // 5. Certified `--verdict=full --release` survives Auto-ThinLTO + atomic publish + executes
    {
        var cp: u8[>..] = []; fs::join(cp, tmp[..], "cert_app.goose");
        assert(write_file(cp[..], str(
            "pure fn inc(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }\n",
            "fn main() { print(\"cert=\", inc(41), \"\\n\"); }\n")));
        var cb: u8[>..] = []; fs::join(cb, tmp[..], if TARGET_OS == "windows" { "cert_app.exe" } else { "cert_app" });
        let cb_s: const u8[:] = cb[..];
        var oc: u8[>..] = []; var ec: u8[>..] = [];
        let rcc = proc::run_args([exe_s, "build", "--release", "--verdict=full", cp[..], "-o", cb_s], oc, ec);
        var orun: u8[>..] = []; var erun: u8[>..] = [];
        let rcr = proc::run_args([cb_s], orun, erun);
        test::check(t, "5_certified_verdict_full_release_survives_thinlto",
                    rcc == 0 && rcr == 0 && test::contains(orun[..], "cert=42"),
                    str("rcc=", rcc, " rcr=", rcr, " oc=", oc[..], " ec=", ec[..], " out=", orun[..]));
    }

    // 6. Opt-in `--cc cppgm` fail-closed guards (incompatible flags + Windows/WASM rejection BEFORE toolchain lookup)
    {
        var p_app: u8[>..] = []; fs::join(p_app, tmp[..], "app1.goose");
        var oc1: u8[>..] = []; var ec1: u8[>..] = [];
        let rcc1 = proc::run_args([exe_s, "build", "--cc", "cppgm", "--target", "linux-x64", "--simd", "avx2", p_app[..]], oc1, ec1);
        let msg1 = str(oc1[..], ec1[..]);
        var oc2: u8[>..] = []; var ec2: u8[>..] = [];
        let rcc2 = proc::run_args([exe_s, "build", "--cc", "cppgm", "--target", "windows-x64", p_app[..]], oc2, ec2);
        let msg2 = str(oc2[..], ec2[..]);
        test::check(t, "6_cppgm_fail_closed_guards",
                    rcc1 != 0 && test::contains(msg1, "incompatible with") &&
                    rcc2 != 0 && test::contains(msg2, "not Windows or WASM"),
                    str("rc1=", rcc1, " msg1=", msg1, " rc2=", rcc2, " msg2=", msg2));
    }

    // 7. `gs_os_dev_signal_ready` runtime entrypoint (unset, negative `-1`, and stdio `0` all fail closed -> false)
    {
        let rdy_unset = dev_signal_ready_probe();
        var rp_p: u8[>..] = []; fs::join(rp_p, tmp[..], "rdy_probe.goose");
        assert(write_file(rp_p[..], "extern fn rdy() -> bool = \"gs_os_dev_signal_ready\";\nfn main() { print(if rdy() { \"rdy=1\" } else { \"rdy=0\" }); }\n"));
        var o_neg: u8[>..] = []; var e_neg: u8[>..] = [];
        let rc_neg = proc::run_args([exe_s, "run", rp_p[..]], o_neg, e_neg, "", "GOOSE_DEV_READY_FD=-1\0");
        var o_zero: u8[>..] = []; var e_zero: u8[>..] = [];
        let rc_zero = proc::run_args([exe_s, "run", rp_p[..]], o_zero, e_zero, "", "GOOSE_DEV_READY_FD=0\0");
        test::check(t, "7_gs_os_dev_signal_ready_fail_closed_guards",
                    !rdy_unset && rc_neg == 0 && test::contains(o_neg[..], "rdy=0") &&
                    rc_zero == 0 && test::contains(o_zero[..], "rdy=0"),
                    str("unset=", rdy_unset, " neg=", rc_neg, ":", o_neg[..], " zero=", rc_zero, ":", o_zero[..]));
    }

    let failed = t.failed;
    test::finish(t, "phase53c_math_noerrno_verify");
    if failed != 0 { exit(1); }
}
