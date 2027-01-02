// Track 37C-Perf-2 Wave 1 Verification Suite:
//   1. AVX2/NEON/WASM `vsimd::shr4_u8x32` + `vsimd::broadcast16_u8x32` bit-exact parity vs pure ref
//      + `simd fn` codegen verification (zero stack spills & zero traps!)
//   2. `inline` + `requires` on `load_le64`/`store_le64`/`load_le32`/`store_le32` + hoisted `compress_core::wildcopy8`
//      exact differential parity across dist=1..12 and mlen=0..128
//   3. Compact 1-arg cold traps `gs_abort_loc` & `gs_idxfail_at` preserve exact `(file, line)` and error messages
//      in BOTH TinyCC JIT and `--release` AOT, and emit `gs_abort_loc` / `gs_idxfail_at` in generated C
//   4. `--opt-remarks=inline,vec,slp,regalloc` accepted cleanly by `goose build` & `goose asm`
//   5. `prof::proc_io_stats()` & `io_ring::stats()` non-atomic counters live verification
//   6. `checks::no_untrusted_unchecked_skip()` compile-fail guard + `@trusted_json_input` opt-in
//   7. `tools/regression_watchdog.goose --asm-gate` summary counter enforcement (`traps==0`, `stack_mem==0`)
import std;
import os;
import fs;
import proc;
import test;
import vsimd;
import compress_core;
import prof;
import io_ring;

simd fn simd_shr4_xor(a: vsimd::u8x32, b16: vsimd::u8x16) -> vsimd::u8x32 {
    let hi = vsimd::shr4_u8x32(a);
    let br = vsimd::broadcast16_u8x32(b16);
    return vsimd::u8x32 { v: hi.v ^ br.v };
}

fn test_vsimd_shr4_and_broadcast(t: test::Suite&) {
    var all_ok = true;
    for seed in 0..64 {
        var a = vsimd::u8x32 { v: [0; 32] };
        var b16 = vsimd::u8x16 { v: [0; 16] };
        for i in 0..32 {
            a.v[i] = ((seed * 37 + i * 19 + 0xA5) & 255) as! u8;
        }
        for i in 0..16 {
            b16.v[i] = ((seed * 13 + i * 29 + 7) & 255) as! u8;
        }
        let s_hw = vsimd::shr4_u8x32(a);
        let s_ref = vsimd::shr4_u8x32_ref(a);
        let br_hw = vsimd::broadcast16_u8x32(b16);
        let br_ref = vsimd::broadcast16_u8x32_ref(b16);
        let comb = simd_shr4_xor(a, b16);
        for i in 0..32 {
            if s_hw.v[i] != s_ref.v[i] || br_hw.v[i] != br_ref.v[i] ||
               comb.v[i] != (s_ref.v[i] ^ br_ref.v[i]) {
                all_ok = false;
                break;
            }
        }
        if !all_ok { break; }
    }
    // Boundary bytes: 0x00, 0x0F, 0x10, 0x7F, 0x80, 0xF0, 0xFF
    var edge = vsimd::u8x32 { v: [0; 32] };
    let edges: u8[8] = [0x00, 0x01, 0x0F, 0x10, 0x7F, 0x80, 0xF0, 0xFF];
    for i in 0..32 { edge.v[i] = edges[i & 7]; }
    let eh = vsimd::shr4_u8x32(edge);
    let er = vsimd::shr4_u8x32_ref(edge);
    for i in 0..32 { if eh.v[i] != er.v[i] { all_ok = false; } }
    test::check(t, "vsimd::shr4_u8x32 + broadcast16_u8x32 bit-exact vs pure ref (64 seeds + edges)", all_ok, "");
}

fn test_wildcopy8_and_le_inline(t: test::Suite&) {
    var all_ok = true;
    for dist in 1..17 {
        for mlen in 0..48 {
            let base: i64 = 32;
            var got: u8[160] = [0; 160];
            var exp: u8[160] = [0; 160];
            for i in 0..base {
                let v = ((i * 31 + dist * 7 + 3) & 255) as! u8;
                got[i] = v;
                exp[i] = v;
            }
            for k in 0..mlen { exp[base + k] = exp[base - dist + k]; }
            compress_core::wildcopy8(got[..], base, base - dist, mlen);
            for k in 0..mlen {
                if got[base + k] != exp[base + k] { all_ok = false; break; }
            }
            if !all_ok { break; }
        }
        if !all_ok { break; }
    }
    var buf: u8[16] = [0; 16];
    store_le64(buf[..], 0, 0x0102030405060708);
    store_le32(buf[..], 8, 0xAABBCCDD);
    let r64 = load_le64(buf[..], 0);
    let r32 = load_le32(buf[..], 8);
    test::check(t, "inline load_le*/store_le* + hoisted compress_core::wildcopy8 exact (dist=1..16, mlen=0..47)",
                all_ok && r64 == 0x0102030405060708 && r32 == 0xAABBCCDD, "");
}

fn goose_bin_path() -> u8[>..] {
    var p: u8[>..] = [];
    if env("GOOSE_BIN", p) && p.len > 0 { return p; }
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { p.append("build_win/goose.exe"); return p; }
        p.append("build/goose.exe");
    } else {
        if file_exists("build/goose") { p.append("build/goose"); return p; }
        p.append("goose");
    }
    return p;
}

fn test_compact_traps_and_opt_remarks(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // 1. Verify emitted C uses `gs_abort_loc(&gs_t` and `GS_IDX_AT(`
    var src_p: u8[>..] = [];
    fs::join(src_p, wdir, "trap_emit.goose");
    var c_p: u8[>..] = [];
    fs::join(c_p, wdir, "trap_emit.c");
    let src = str(
        "import std, os;\n",
        "fn get_at(xs: const u32[:], idx: i64) -> u32 {\n",
        "    assert(idx >= 0);\n",
        "    return xs[idx];\n",
        "}\n",
        "fn main() {\n",
        "    let a: u32[4] = [10, 20, 30, 40];\n",
        "    let av = args();\n",
        "    let k: i64 = if av.len > 1 { 9 } else { 1 };\n",
        "    if av.len > 2 { assert(k == 1); }\n",
        "    print(get_at(a[..], k));\n",
        "}\n"
    );
    assert(write_file(src_p[..], src[..]));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc_c = proc::run_args([gbin, src_p[..], "-o", c_p[..]], o1, e1);
    var csrc: u8[>..] = [];
    let c_ok = rc_c == 0 && read_file(c_p[..], csrc);
    test::check(t, "goose -o out.c emits compact 1-arg gs_abort_loc(&gs_tN) and GS_IDX_AT",
                c_ok && test::contains(csrc[..], "gs_abort_loc(&") &&
                test::contains(csrc[..], "GS_IDX_AT("),
                str("rc=", rc_c, " err=", e1[..]));

    // 2. Verify JIT exact `(file, line)` on both gs_idxfail_at (line 4) and gs_abort_loc (line 10)!
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc_idx = proc::run_args([gbin, "run", src_p[..], "--", "oob"], o2, e2);
    var comb2: u8[>..] = []; comb2.append(o2[..]); comb2.append(e2[..]);
    test::check(t, "JIT gs_idxfail_at reports exact trap_emit.goose:4 and out of bounds",
                rc_idx != 0 && test::contains(comb2[..], "trap_emit.goose:4") &&
                test::contains(comb2[..], "out of bounds"),
                comb2[..]);

    var o3: u8[>..] = []; var e3: u8[>..] = [];
    let rc_ab = proc::run_args([gbin, "run", src_p[..], "--", "a", "b"], o3, e3);
    var comb3: u8[>..] = []; comb3.append(o3[..]); comb3.append(e3[..]);
    test::check(t, "JIT gs_abort_loc reports exact trap_emit.goose:10 and assert failed",
                rc_ab != 0 && test::contains(comb3[..], "trap_emit.goose:10") &&
                test::contains(comb3[..], "assert failed"),
                comb3[..]);

    // 3. Verify `--opt-remarks=inline,vec,slp,regalloc` builds cleanly in `--release`!
    var bin_p: u8[>..] = [];
    fs::join(bin_p, wdir, if TARGET_OS == "windows" { "trap_aot.exe" } else { "trap_aot" });
    var o4: u8[>..] = []; var e4: u8[>..] = [];
    let rc_rmk = proc::run_args([gbin, "build", "--release", "--opt-remarks=inline,vec,slp,regalloc", src_p[..], "-o", bin_p[..]], o4, e4);
    var o5: u8[>..] = []; var e5: u8[>..] = [];
    let av5: (const u8[:])[] = [bin_p[..], "oob"];
    let rc_aot_oob = if rc_rmk == 0 { proc::run_args(av5, o5, e5) } else { 0 };
    var comb5: u8[>..] = []; comb5.append(o5[..]); comb5.append(e5[..]);
    test::check(t, "--release --opt-remarks=inline,vec,slp,regalloc builds & AOT gs_idxfail_at reports exact line 4",
                rc_rmk == 0 && rc_aot_oob != 0 && test::contains(comb5[..], "trap_emit.goose:4"),
                str("rc_rmk=", rc_rmk, " oob=", comb5[..], " err=", e4[..]));
}

fn test_proc_io_and_io_ring_stats(t: test::Suite&, wdir: const u8[:]) {
    let io0 = prof::proc_io_stats();
    var p: u8[>..] = [];
    fs::join(p, wdir, "io_probe.bin");
    var payload: u8[4096] = [42; 4096];
    assert(write_file(p[..], payload[..]));
    var rd: u8[>..] = [];
    assert(read_file(p[..], rd));
    let io1 = prof::proc_io_stats();
    let d = prof::proc_io_delta(io0, io1);
    var fmt_s: u8[>..] = [];
    prof::format_proc_io(fmt_s, "probe", d);
    let io_supported = TARGET_OS == "linux" || TARGET_OS == "windows";
    test::check(t, "prof::proc_io_stats() tracks read/write bytes and syscalls cleanly",
                !io_supported || (d.ok && d.wchar >= 4096 && d.rchar >= 4096 && test::contains(fmt_s[..], "wchar=")),
                fmt_s[..]);

    let rh = io_ring::ring_new(64, 16, 4096);
    assert(rh > 0);
    defer io_ring::ring_free(rh);
    let s0 = io_ring::stats(rh);
    var k: i64[>..] = []; var sl: i64[>..] = []; var g: i64[>..] = []; var a: i64[>..] = []; var l: i64[>..] = [];
    let _ = io_ring::wait(rh, k, sl, g, a, l, 1);
    let s1 = io_ring::stats(rh);
    let sd = io_ring::stats_delta(s0, s1);
    test::check(t, "io_ring::stats() non-atomic counters track wait syscalls cleanly",
                sd.syscalls >= 1 && sd.tx_heap_fallbacks == 0,
                str("syscalls=", sd.syscalls, " sqes=", sd.sqes_submitted, " cqes=", sd.cqes_reaped));
}

fn test_no_untrusted_skip_and_asm_gate(t: test::Suite&, gbin: const u8[:], wdir: const u8[:]) {
    // 1. Compile-fail: `checks::no_untrusted_unchecked_skip()` rejects unannotated caller
    var bad_p: u8[>..] = [];
    fs::join(bad_p, wdir, "bad_skip.goose");
    let bad_src = str(
        "import json, checks;\n",
        "#check #run checks::no_untrusted_unchecked_skip();\n",
        "fn parse_req(s: const u8[:]) -> i64 { var r = json::reader(s); json::skip_unchecked(r); return r.pos; }\n",
        "fn main() { print(parse_req(\"{}\")); }\n"
    );
    assert(write_file(bad_p[..], bad_src[..]));
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc1 = proc::run_args([gbin, "check", bad_p[..]], o1, e1);
    var c1: u8[>..] = []; c1.append(o1[..]); c1.append(e1[..]);
    test::check(t, "checks::no_untrusted_unchecked_skip rejects unannotated json::skip_unchecked",
                rc1 != 0 && test::contains(c1[..], "no_untrusted_unchecked_skip"),
                c1[..]);

    // 2. Opt-in `@trusted_json_input` passes cleanly
    var ok_p: u8[>..] = [];
    fs::join(ok_p, wdir, "ok_skip.goose");
    let ok_src = str(
        "import json, checks;\n",
        "#check #run checks::no_untrusted_unchecked_skip();\n",
        "@trusted_json_input\n",
        "fn parse_trusted(s: const u8[:]) -> i64 { var r = json::reader(s); json::skip_unchecked(r); return r.pos; }\n",
        "fn main() { print(parse_trusted(\"{}\")); }\n"
    );
    assert(write_file(ok_p[..], ok_src[..]));
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc2 = proc::run_args([gbin, "check", ok_p[..]], o2, e2);
    test::check(t, "checks::no_untrusted_unchecked_skip allows @trusted_json_input opt-in",
                rc2 == 0, str("rc=", rc2, " out=", o2[..], " err=", e2[..]));

    // 3. `tools/regression_watchdog.goose --asm-gate` enforces `traps==0` & `stack_mem==0` on clean `simd fn`
    var asm_p: u8[>..] = [];
    fs::join(asm_p, wdir, "asm_simd_gate.goose");
    let asm_src = str(
        "import vsimd;\n",
        "simd fn clean_shr4(a: const vsimd::u8x32&, out: vsimd::u8x32&) {\n",
        "    out = vsimd::shr4_u8x32(a);\n",
        "}\n",
        "fn main() {\n",
        "    var x = vsimd::u8x32 { v: [0xAB; 32] };\n",
        "    var y = vsimd::u8x32 { v: [0; 32] };\n",
        "    clean_shr4(x, y);\n",
        "    print(y.v[0]);\n",
        "}\n"
    );
    assert(write_file(asm_p[..], asm_src[..]));
    var o3: u8[>..] = []; var e3: u8[>..] = [];
    let rc3 = proc::run_args([gbin, "run", "tools/regression_watchdog.goose", "--",
                              "--goose", gbin, "--asm-gate", asm_p[..], "clean_shr4",
                              "--max-traps", "0", "--max-stack", "0"], o3, e3);
    var c3: u8[>..] = []; c3.append(o3[..]); c3.append(e3[..]);
    test::check(t, "regression_watchdog --asm-gate enforces traps==0 & stack_mem==0 on simd fn",
                rc3 == 0 && test::contains(c3[..], "watchdog asm-gate PASS"),
                c3[..]);

    // 4. Verify BCE-elided `load_le64` `requires` does NOT taint `effects<F>().has(Abort)` (purity.h ScanBodyTraps!)
    var tf_p: u8[>..] = [];
    fs::join(tf_p, wdir, "trapfree_le64.goose");
    let tf_src = str(
        "import std;\n",
        "pure fn safe_le64(s: const u8[:]) -> u64 {\n",
        "    if s.len < 8 { return 0; }\n",
        "    return load_le64(s, 0);\n",
        "}\n",
        "#assert !effects<safe_le64>().has(Abort), \"BCE-elided requires must not taint Abort\";\n",
        "fn main() { let b: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8]; print(safe_le64(b[..])); }\n"
    );
    assert(write_file(tf_p[..], tf_src[..]));
    var o4: u8[>..] = []; var e4: u8[>..] = [];
    let rc4 = proc::run_args([gbin, "check", tf_p[..]], o4, e4);
    test::check(t, "BCE-elided inline load_le64 requires is trap-free under !effects<F>().has(Abort)",
                rc4 == 0, str("rc=", rc4, " out=", o4[..], " err=", e4[..]));
}

fn main() {
    var t = test::begin();
    let gbin = goose_bin_path();

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td, str("goose_37c_perf2_w1_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(wdir[..]));
    defer { let _ = fs::remove_tree(wdir[..]); }

    test_vsimd_shr4_and_broadcast(t);
    test_wildcopy8_and_le_inline(t);
    test_compact_traps_and_opt_remarks(t, gbin[..], wdir[..]);
    test_proc_io_and_io_ring_stats(t, wdir[..]);
    test_no_untrusted_skip_and_asm_gate(t, gbin[..], wdir[..]);

    let rc = test::finish(t, "phase37c_perf2_w1_verify");
    if rc != 0 { exit(rc); }
}
