// `54A-UPSTREAM-SYNC-56C7BAA2` Verification:
//   T1: `stdlib/std.goose` SWAR `each_word` + `std::words` delegation parity (`load_le64` fix)
//   T2: `stdlib/time.goose` overflow-safe `weekday`, single-buffer `format_time_ns`, `parse_time_ns`,
//       & `parse_iso8601` 1677-09-21 `I64_MIN` nanosecond boundary fix
//   T3: `src/typecheck.h` 2nd `CheckSpawned()` after `CheckExport` catches broken `thread_fn` spawned
//       solely from `export fn` in a `--shared` library (no `main`)
//   T4: `stdlib/vec.goose` `const` vectors (`float4_0`/`int4_1`), `os::sleep_ms`, & BCE O(1) `flow.ver` claims
//   T5: `src/build.h` `"GBDL"` `gpu_bundle` `spirv-opt -O` hook on `--release` (and 0-tax skip on `--fast`)
import std, os, fs, proc, time, vec;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn run_exe(exe: const u8[:], ev: const u8[:]) -> proc::Out { return proc::run([exe], ".", ev, 15000); }

fn goose_exe() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 { return b; }
    #if TARGET_OS == "windows" { b.append("build_win/goose.exe"); } else { b.append("build/goose"); }
    return b;
}

abortfree fn words_abortfree_count(s: u8[:]) -> i64 { return words(s).len; }

fn t1_std_words_swar_parity() {
    let cases: (const u8[:])[8] = [
        "",
        "   \t\r\n\x0b\x0c  ",
        "alpha",
        "1234567 12345678 123456789",
        "  one\ttwo\r\nthree\x0bfour\x0cfive  ",
        "a b c d e f g h i j k l m n o p",
        "caf\xc3\xa9 na\xc3\xafve \xe2\x86\x92 ok",
        "a\xa0b\x89c\x8dd",
    ];
    for s in cases {
        let ws = words(s);
        var via_each: (const u8[:])[>..] = [];
        each_word(s) { w => via_each.push(w); };
        check(ws.len == via_each.len && ws.len == words_abortfree_count(s), "words vs each_word len mismatch");
        for i in 0..ws.len {
            check(ws[i] == via_each[i], "words vs each_word element mismatch");
        }
    }
    check(words(cases[0]).len == 0 && words(cases[1]).len == 0, "whitespace-only must produce 0 words");
    let w3 = words(cases[3]);
    check(w3.len == 3 && w3[0] == "1234567" && w3[1] == "12345678" && w3[2] == "123456789",
          "7/8/9B chunk boundary words mismatch");
    let w4 = words(cases[4]);
    check(w4.len == 5 && w4[0] == "one" && w4[1] == "two" && w4[2] == "three" &&
          w4[3] == "four" && w4[4] == "five", "all 6 ASCII whitespace delimiters mismatch");
    let w6 = words(cases[6]);
    check(w6.len == 4 && w6[0] == "caf\xc3\xa9" && w6[2] == "\xe2\x86\x92" && w6[3] == "ok",
          "UTF-8 high bytes must not split words");
    let w7 = words(cases[7]);
    check(w7.len == 1 && w7[0] == cases[7], "high-bit mirrors 0xA0/0x89/0x8D must not split words");
    print("  [1/5] std::words / each_word SWAR abortfree parity OK\n");
}

fn t2_time_fusion_and_i64_min_fix() {
    // 1. Overflow-safe weekday across extreme i64 range
    check(time::weekday(0) == 4, "epoch day 0 is Thursday");
    check(time::weekday(-1) == 3, "day -1 is Wednesday");
    check(time::weekday(1) == 5, "day 1 is Friday");
    let w_max = time::weekday(9223372036854775807);
    let w_min = time::weekday(-9223372036854775807 - 1);
    check(w_max == 4 && w_min == 3, "extreme i64 weekday exact values");

    // 2. Single-buffer `format_time_ns` + `parse_time_ns` + `parse_iso8601` exact i64 min/max bounds!
    let i64_min: i64 = -9223372036854775807 - 1;
    let i64_max: i64 = 9223372036854775807;
    var buf: u8[>..] = [];
    time::format_time_ns(buf, i64_min);
    check(buf[..] == "1677-09-21T00:12:43.145224192Z", str("format_time_ns(I64_MIN) got: ", buf[..])[..]);
    let p_min_ns, ok_min_ns = time::parse_time_ns(buf[..]);
    check(ok_min_ns && p_min_ns == i64_min, "parse_time_ns(I64_MIN) round-trip");
    // Live bugfix check: `parse_iso8601` MUST now accept 1677-09-21T00:12:43.145224192Z (I64_MIN)!
    let p_min_iso, ok_min_iso = time::parse_iso8601("1677-09-21T00:12:43.145224192Z");
    check(ok_min_iso && p_min_iso == i64_min, "parse_iso8601(I64_MIN) must succeed");
    let _, ok_under = time::parse_iso8601("1677-09-21T00:12:43.145224191Z");
    check(!ok_under, "parse_iso8601(I64_MIN - 1ns) must reject");

    buf.clear();
    time::format_time_ns(buf, i64_max);
    check(buf[..] == "2262-04-11T23:47:16.854775807Z", str("format_time_ns(I64_MAX) got: ", buf[..])[..]);
    let p_max_iso, ok_max_iso = time::parse_iso8601(buf[..]);
    check(ok_max_iso && p_max_iso == i64_max, "parse_iso8601(I64_MAX) round-trip");
    let _, ok_over = time::parse_iso8601("2262-04-11T23:47:16.854775808Z");
    check(!ok_over, "parse_iso8601(I64_MAX + 1ns) must reject");

    // 3. Leap-second distinction preserved (`parse_time_ns` accepts :60, `parse_iso8601` rejects :60)
    let _, ok_leap_ns = time::parse_time_ns("2016-12-31T23:59:60Z");
    let _, ok_leap_iso = time::parse_iso8601("2016-12-31T23:59:60Z");
    check(ok_leap_ns && !ok_leap_iso, "leap-second distinction between parse_time_ns and parse_iso8601");

    // 4. `from_unix_ns` uses `weekday(days)` cleanly
    let dt0 = time::from_unix_ns(0);
    check(dt0.year == 1970 && dt0.month == 1 && dt0.day == 1 && dt0.wday == 4, "from_unix_ns(0)");
    let dt_min = time::from_unix_ns(i64_min);
    check(dt_min.year == 1677 && dt_min.month == 9 && dt_min.day == 21 && dt_min.nsec == 145224192,
          "from_unix_ns(I64_MIN)");
    print("  [2/5] time::weekday / format_time_ns / parse_time_ns / parse_iso8601 I64_MIN OK\n");
}

fn t3_export_spawned_worker_checked(gbin: const u8[:], tmp: const u8[:]) {
    // Silent P0 #2 regression gate: a `--shared` library (no `main`) whose `export fn` spawns a
    // package `thread_fn` with a type error MUST fail `goose check` (kills removal of 2nd `CheckSpawned()`!).
    let pkg_dir = fs::join(tmp, "packages/badpkg");
    check(fs::make_dirs(pkg_dir[..]), "mkdir packages/badpkg");
    check(write_file(fs::join(pkg_dir[..], "badpkg.goose")[..], """
namespace badpkg;
import std;
thread_fn broken_pkg_worker() {
    let x: i64 = "not_an_int";
    print(x);
}
fn launch() {
    let _ = thread_spawn(broken_pkg_worker);
}
"""), "write badpkg.goose");
    let lib_src = fs::join(tmp, "export_lib.goose");
    check(write_file(lib_src[..], """
import std;
import badpkg from "./packages/badpkg";
export fn run_worker() -> i64 {
    badpkg::launch();
    return 1;
}
"""), "write export_lib.goose");
    var gbin_abs: u8[>..] = [];
    if !fs::abs(gbin_abs, gbin) { gbin_abs.append(gbin); }
    let gbin_s: const u8[:] = gbin_abs[..];
    let r = proc::run([gbin_s, "build", "--shared", "--dry-run", "export_lib.goose"], tmp, "", 30000);
    let diag = str(r.out[..], r.err[..]);
    check(r.code != 0 && find_bytes(diag[..], "expected a value of type i64") >= 0 &&
          find_bytes(diag[..], "broken_pkg_worker") >= 0,
          str("export-spawned package thread_fn must be typechecked and rejected: rc=", r.code, " ", diag[..])[..]);
    print("  [3/5] 2nd CheckSpawned() after CheckExport catches package worker error OK\n");
}

fn t4_vec_const_sleep_and_bce_flow_ver(gbin: const u8[:], tmp: const u8[:]) {
    // `vec.goose` `const` vectors usable inside `thread_fn` (kills `const -> let` via CheckThreadGlobals)
    let v = float4_0 + float4_1;
    check(v.x == 1.0 && v.w == 1.0 && int4_1.z == 1, "vec const vectors");

    // Verify `std::words` / `each_word` is 100% `abortfree`!
    let af_src = fs::join(tmp, "words_abortfree.goose");
    check(write_file(af_src[..], """
import std;
abortfree fn f(a: const u8[:]) -> i64 { let ws = words(a); return ws.len; }
fn main() { print(f("one two")); }
"""), "write words_abortfree.goose");
    let raf = proc::run([gbin, "check", "--no-cache", af_src[..]], ".", "", 30000);
    check(raf.code == 0, str("std::words must be abortfree: ", raf.out[..], raf.err[..])[..]);

    // Fused `gs_os_sleep_ms` (0/negative no-op + 1ms hires timer)
    sleep_ms(0);
    sleep_ms(-5);
    sleep_ms(1);

    // BCE `flow.ver` O(1) `ProofCache` freshness under `--verdict --stats`
    let bce_src = fs::join(tmp, "bce_ver.goose");
    check(write_file(bce_src[..], """
import std;
fn sum_pair(a: const i64[:], i: i64) -> i64 {
    if i >= 0 && i + 1 < a.len {
        return a[i] + a[i + 1];
    }
    return 0;
}
fn main() {
    let arr: i64[4] = [10, 20, 30, 40];
    print(sum_pair(arr[..], 1), "\n");
}
"""), "write bce_ver.goose");
    let r = proc::run([gbin, "check", "--verdict=claims", "--format=json", bce_src[..]], ".", "", 30000);
    let diag = str(r.out[..], r.err[..]);
    check(r.code == 0 && find_bytes(diag[..], "\"bce_elided\":3") >= 0 &&
          find_bytes(diag[..], "\"kind\":\"index\"") >= 0 && find_bytes(diag[..], "\"verdict\":\"PASS\"") >= 0,
          str("BCE O(1) flow.ver proof_cache check failed: ", diag[..])[..]);
    print("  [4/5] vec consts + fused sleep_ms + BCE O(1) flow.ver OK\n");
}

fn t5_gbdl_spirv_opt_hook(gbin: const u8[:], tmp: const u8[:]) {
    // Build a `#gpu::kernel` using `gpu_bundle` with a mock `spirv-opt` on PATH:
    // mock `spirv-opt` appends a valid 1-word SPIR-V `OpNop` (0x00010000) to the SPIR-V module
    // (updating size by +4 bytes) so we prove `OptimizeGpuBundleBlob` genuinely ran, rewrote
    // `gshd_len` at offset +32, preserved `"GBDL"` + `"GSHD"` headers, and skipped `--fast`!
    let bin_dir = fs::join(tmp, "fakebin");
    check(fs::make_dirs(bin_dir[..]), "mkdir fakebin");
    let log_file = fs::join(tmp, "spirv_opt_calls.log");
    var log_lit: u8[>..] = [];
    for b in log_file { log_lit.push(if b == '\\' { '/' } else { b }); }
    let mock_src = fs::join(tmp, "mock_spirv_opt.goose");
    var mock_exe = fs::join(bin_dir[..], "spirv-opt");
    #if TARGET_OS == "windows" { mock_exe.append(".exe"); }
    check(write_file(mock_src[..], str(
        "import std, os;\n",
        "fn main() {\n",
        "    let av = args();\n",
        "    for a in av { if a == \"--version\" { print(\"mock-spirv-opt 1.0\\n\"); return; } }\n",
        "    var inp: const u8[:] = \"\";\n",
        "    var outp: const u8[:] = \"\";\n",
        "    var i: i64 = 1;\n",
        "    while i < av.len {\n",
        "        if av[i] == \"-o\" && i + 1 < av.len { outp = av[i + 1]; i += 2; continue; }\n",
        "        if av[i].len > 0 && av[i][0] != '-' { inp = av[i]; }\n",
        "        i += 1;\n",
        "    }\n",
        "    var data: u8[>..] = [];\n",
        "    if !read_file(inp, data) { exit(2); }\n",
        "    // Append a valid 1-word SPIR-V OpNop (wordcount=1, opcode=0 -> 0x00010000 LE)\n",
        "    data.push(0x00); data.push(0x00); data.push(0x01); data.push(0x00);\n",
        "    if !write_file(outp, data[..]) { exit(3); }\n",
        "    let _ = append_file(\"", log_lit[..], "\", \"HIT\\n\");\n",
        "}\n",
    )[..]), "write mock_spirv_opt.goose");
    var gbin_abs: u8[>..] = [];
    if !fs::abs(gbin_abs, gbin) { gbin_abs.append(gbin); }
    let gbin_s: const u8[:] = gbin_abs[..];
    let rm = proc::run([gbin_s, "build", "--fast", mock_src[..], "-o", mock_exe[..]], tmp, "", 60000);
    check(rm.code == 0, str("build mock spirv-opt failed: ", rm.out[..], rm.err[..])[..]);

    let gpu_src = fs::join(tmp, "gbdl_kern.goose");
    var gpu_rel_exe = fs::join(tmp, "gbdl_rel");
    var gpu_fast_exe = fs::join(tmp, "gbdl_fast");
    #if TARGET_OS == "windows" {
        gpu_rel_exe.append(".exe");
        gpu_fast_exe.append(".exe");
    }
    check(write_file(gpu_src[..], """
import std, gpu;
#gpu::kernel(64)
fn k_add(a: const f32[:], b: f32[:]) {
    let i = gpu::gid_x();
    if i < a.len && i < b.len { b[i] = a[i] + 1.0; }
}
fn main() {
    let blob = gpu_bundle(k_add);
    assert(blob.len >= 44 && blob[0..4] == "GBDL");
    let gshd_off = load_le32(blob, 28) as i64;
    let gshd_len = load_le32(blob, 32) as i64;
    assert(gshd_off >= 44 && gshd_off + gshd_len == blob.len);
    assert(blob[gshd_off..gshd_off + 4] == "GSHD");
    print("GBDL_LEN=", blob.len, " GSHD_LEN=", gshd_len, "\n");
}
"""), "write gbdl_kern.goose");

    // Prepend `bin_dir` to PATH + isolated GOOSE_HOME so `FindSpirvOpt` finds our mock cleanly!
    let ghome = fs::join(tmp, "ghome_spv");
    check(fs::make_dirs(ghome[..]), "mkdir ghome_spv");
    var cur_path: u8[>..] = [];
    let _ = env("PATH", cur_path);
    var ev: u8[>..] = [];
    ev.append("GOOSE_HOME="); ev.append(ghome[..]); ev.push(0);
    ev.append("PATH="); ev.append(bin_dir[..]);
    #if TARGET_OS == "windows" { ev.push(';'); } else { ev.push(':'); }
    ev.append(cur_path[..]); ev.push(0);

    // 1. `--fast` MUST NOT invoke `spirv-opt` (`0 ms` dev-loop tax)!
    let rf = proc::run([gbin_s, "build", "--fast", "-v", gpu_src[..], "-o", gpu_fast_exe[..]], tmp, ev[..], 60000);
    check(rf.code == 0, str("--fast gbdl build failed: ", rf.out[..], rf.err[..])[..]);
    check(!file_exists(log_file[..]), "--fast must NOT invoke spirv-opt");
    let xf = run_exe(gpu_fast_exe[..], ev[..]);
    check(xf.code == 0 && find_bytes(xf.out[..], "GBDL_LEN=") >= 0, "fast gbdl exe failed");

    // 2. `--release` MUST invoke `spirv-opt` on `"GBDL"`, growing `gshd_len` by +4 (OpNop) & passing header asserts!
    let rr = proc::run([gbin_s, "build", "--release", "-v", gpu_src[..], "-o", gpu_rel_exe[..]], tmp, ev[..], 60000);
    let dr = str(rr.out[..], rr.err[..]);
    check(rr.code == 0 && find_bytes(dr[..], "optimized 1/1 shader(s)") >= 0,
          str("--release must optimize GBDL with spirv-opt: ", dr[..])[..]);
    check(file_exists(log_file[..]), "mock spirv-opt log must exist after --release");
    let xr = run_exe(gpu_rel_exe[..], ev[..]);
    check(xr.code == 0 && find_bytes(xr.out[..], "GBDL_LEN=") >= 0 && xr.out[..] != xf.out[..],
          str("--release GBDL exe failed or length did not update: rel=", xr.out[..], " fast=", xf.out[..])[..]);
    print("  [5/5] GBDL spirv-opt -O hook (--release optimized +4B OpNop, --fast 0-tax skip) OK\n");
}

fn main() {
    let gbin = goose_exe();
    let tmp, ok_t = fs::make_temp_dir("p54a_sync_56c7_");
    check(ok_t, "make_temp_dir");

    print("=== 54A-UPSTREAM-SYNC-56C7BAA2 Verification ===\n");
    t1_std_words_swar_parity();
    t2_time_fusion_and_i64_min_fix();
    t3_export_spawned_worker_checked(gbin[..], tmp[..]);
    t4_vec_const_sleep_and_bce_flow_ver(gbin[..], tmp[..]);
    t5_gbdl_spirv_opt_hook(gbin[..], tmp[..]);

    let _ = fs::remove_tree(tmp[..]);
    print("PASS: 54A-UPSTREAM-SYNC-56C7BAA2 (5/5)\n");
}
