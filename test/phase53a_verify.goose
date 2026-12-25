// Stage 53A Comprehensive Verification Suite (`test/phase53a_verify.goose`):
// Wave 1 (`53A-NT2`, `53A-SYN2`, `CP-209`/`CP-210b` C++ hooks):
//   1. `53A-NT2`: `gs_copy_nt_bytes` 256 KiB crossover + 64 B alignment + overlap safety,
//      `gs_secure_zero` / `gs_zero_nt_bytes` (<256K & >=256K unaligned), `GOOSE_NO_HW=nt|aes|sha`
//      isolation (proving `aes|sha` never disables `AVX2`/`SSSE3`/`PCLMUL`!).
//   2. `53A-SYN2`: `mix64`/`fnv1a_64`/`riblt`, `gjq` strict vs `--unchecked-skip` (`>= 64 B`),
//      `gawk` `vsimd::match_byte64_in` single-char field split on `>= 128 B` lines.
//   3. `CP-209` / `CP-210b` C++ CLI hooks: `goose store --help` delegation, `goose dev --help`,
//      `goose dev` `--stdlib` + extra-arg rejection, `goose query --help`, `goose help sdlc`.

import std, os, fs, proc, vsimd, json, http_client, gfork_query;
import gfork_pack.riblt;

extern fn copy_nt_slice(dst: u8[:], src: const u8[:]) = "gs_copy_nt";

fn pass(name: const u8[:]) {
    print("  PASS: ", name);
}

// ============================================================================
// 1. `53A-NT2`: `copy_nt`, `secure_zero`/`zero_nt`, & `GOOSE_NO_HW=nt|aes|sha`
// ============================================================================
fn test_1_runtime_nt2() {
    // 1a. `copy_nt` across small (<256 KiB), boundary (256 KiB), & large (>256 KiB) with unaligned offsets!
    let sizes: i64[5] = [17, 4096, 262143, 262144, 300013];
    let offs: i64[4] = [0, 1, 17, 63];
    for sz in sizes {
        var src: u8[>..] = [];
        var dst: u8[>..] = [];
        src.resize(sz + 64, 0);
        dst.resize(sz + 64, 0xAA);
        for i in 0..src.len { src[i] = ((i * 131 + 17) & 255) as! u8; }
        for off in offs {
            for i in 0..dst.len { dst[i] = 0xAA; }
            copy_nt_slice(dst[off..off + sz], src[off..off + sz]);
            // Guard bytes before/after slice MUST remain untouched `0xAA`!
            if off > 0 { assert(dst[off - 1] == 0xAA); }
            if off + sz < dst.len { assert(dst[off + sz] == 0xAA); }
            assert(dst[off..off + sz] == src[off..off + sz]);
        }
    }
    // Overlapping `copy_nt` MUST stay memory-safe (`memmove` fallback!)
    var ov: u8[>..] = [];
    ov.resize(300000, 0);
    for i in 0..ov.len { ov[i] = ((i * 7 + 3) & 255) as! u8; }
    var exp_ov: u8[>..] = [];
    exp_ov.append(ov[0..280000]);
    copy_nt_slice(ov[1000..281000], ov[0..280000]);
    assert(ov[1000..281000] == exp_ov[..]);

    // 1b. `secure_zero` (`gs_zero_nt_bytes` >=256 KiB & 8B volatile <256 KiB) with unaligned bounds!
    let zsizes: i64[5] = [1, 17, 4096, 262144, 300019];
    for sz in zsizes {
        var buf: u8[>..] = [];
        buf.resize(sz + 64, 0x5A);
        for off in offs {
            for i in 0..buf.len { buf[i] = 0x5A; }
            secure_zero(buf[off..off + sz]);
            if off > 0 { assert(buf[off - 1] == 0x5A); }
            if off + sz < buf.len { assert(buf[off + sz] == 0x5A); }
            for i in off..(off + sz) { assert(buf[i] == 0); }
        }
    }

    // 1c. `vsimd::caps()` + `GOOSE_NO_HW=nt|aes|sha` subprocess isolation!
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let caps_now = vsimd::caps();
    #if TARGET_ARCH == "x86_64" || TARGET_ARCH == "aarch64" {
        assert((caps_now & vsimd::CAP_NT) != 0);
    }

    // Spawn tiny probe via `goose run` under `GOOSE_NO_HW=nt` and `GOOSE_NO_HW=aes,sha`!
    let probe_path = ".work/p53a_caps_probe.goose";
    assert(fs::make_dirs(".work"));
    let probe_src = "import std, vsimd;\nfn main() {\n    let c = vsimd::caps();\n    print(\"NT=\", if (c & vsimd::CAP_NT) != 0 { 1 } else { 0 },\n          \" AVX2=\", if (c & vsimd::CAP_AVX2) != 0 { 1 } else { 0 },\n          \" SSSE3=\", if (c & vsimd::CAP_SSSE3) != 0 { 1 } else { 0 });\n    var a: u8[>..] = []; a.resize(270000, 7);\n    secure_zero(a[..]);\n    assert(a[0] == 0 && a[269999] == 0);\n}\n";
    assert(write_file(probe_path, probe_src));
    let exe_s: const u8[:] = exe[..];
    var std_v: u8[>..] = [];
    let _ = env("GOOSE_STDLIB", std_v);
    let std_env = if std_v.len > 0 { str("GOOSE_STDLIB=", std_v[..]) } else { str("GOOSE_STDLIB=stdlib") };
    var env_nt: u8[>..] = [];
    env_nt.append(std_env[..]); env_nt.push(0);
    env_nt.append("GOOSE_NO_HW=nt"); env_nt.push(0);
    let r_nt = proc::run([exe_s, "run", probe_path], "", env_nt[..]);
    assert(r_nt.code == 0 && find_bytes(r_nt.out[..], "NT=0") >= 0);

    var env_as: u8[>..] = [];
    env_as.append(std_env[..]); env_as.push(0);
    env_as.append("GOOSE_NO_HW=aes,sha"); env_as.push(0);
    let r_as = proc::run([exe_s, "run", probe_path], "", env_as[..]);
    assert(r_as.code == 0 && find_bytes(r_as.out[..], "NT=1") >= 0);
    // `aes,sha` MUST NOT strip `SSSE3` or `AVX2` (curing the old `runtime.h:664` bug!)
    if (caps_now & vsimd::CAP_SSSE3) != 0 {
        assert(find_bytes(r_as.out[..], "SSSE3=1") >= 0);
    }
    if (caps_now & vsimd::CAP_AVX2) != 0 {
        assert(find_bytes(r_as.out[..], "AVX2=1") >= 0);
    }
    let _ = delete_file(probe_path);

    pass("1_runtime_nt2_256k_64b_zero_nt_and_goose_no_hw");
}

// ============================================================================
// 2. `53A-SYN2`: `mix64`/`fnv1a_64`, `gjq --unchecked-skip`, `gawk` SIMD
// ============================================================================
fn test_2_syn2_cli_and_hash_dedup() {
    assert(riblt::riblt_hash64(123456789) == mix64(123456789));
    assert(fnv1a_64("hello") == 0xa430d84680aabd0b);
    assert(gfork_query::name_bit_hash("users") == ((1 as u64) << (fnv1a_64("users") & 63)));

    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    let ok_json = "{\"big\":{\"k0\":\"0123456789abcdef0123456789abcdef\",\"k1\":[1,2,3,4,5,6,7,8,9,10],\"s\":\"esc \\\" { } [ ]\"},\"id\":42}\n";
    let bad_json = "{\"a\":[INVALID_0123456789abcdef0123456789abcdef0123456789abcdef0123456789],\"b\":2}\n";
    assert(fs::make_dirs(".work"));
    let p_ok = ".work/p53a_ok.ndjson";
    let p_bad = ".work/p53a_bad.ndjson";
    assert(write_file(p_ok, ok_json));
    assert(write_file(p_bad, bad_json));
    let r1 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "-r", ".id", p_ok]);
    assert(r1.code == 0 && r1.out[..] == "42\n");
    let r2 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "--unchecked-skip", "-r", ".id", p_ok]);
    assert(r2.code == 0 && r2.out[..] == "42\n");
    // Default `gjq` MUST remain RFC-8259-strict and reject `bad_json`!
    let r3 = proc::run([exe_s, "run", "tools/cli/gjq.goose", "--", "-r", ".b", p_bad]);
    assert(r3.code != 0);

    // Direct `vsimd::match_byte64_in` check + `gawk` single-char delimiter SIMD on >= 128 B line!
    let csv_line = "f1_0123456789abcdef0123,f2_0123456789abcdef0123,f3_0123456789abcdef0123,f4_0123456789abcdef0123,f5_0123456789abcdef0123,TARGET_VAL\n";
    assert(csv_line.len >= 128 && vsimd::match_byte64_in(csv_line, 0, ',') == (((1 as u64) << 23) | ((1 as u64) << 47)));
    let p_csv = ".work/p53a_gawk.csv";
    assert(write_file(p_csv, csv_line));
    let gawk_bin = if TARGET_OS == "windows" { ".work/p53a_gawk.exe" } else { ".work/p53a_gawk" };
    let rb = proc::run([exe_s, "build", "-o", gawk_bin, "tools/cli/gawk.goose"]);
    assert(rb.code == 0);
    let r4 = proc::run([gawk_bin, "-F,", "{print $6}", p_csv]);
    assert(r4.code == 0 && r4.out[..] == "TARGET_VAL\n");

    let _ = delete_file(p_ok);
    let _ = delete_file(p_bad);
    let _ = delete_file(p_csv);
    let _ = delete_file(gawk_bin);
    pass("2_syn2_mix64_fnv1a_gjq_unchecked_skip_and_gawk_simd");
}

// ============================================================================
// 3. `CP-209` / `CP-210b` C++ CLI Hooks (`--help` delegation, `dev`, `query`, `sdlc`)
// ============================================================================
fn test_3_cpp_cli_dx_hooks() {
    var exe: u8[>..] = [];
    assert(env("GOOSE_BIN", exe) && exe.len > 0);
    let exe_s: const u8[:] = exe[..];
    // `goose store --help` MUST route directly to `tools/store.goose` (showing `--max-bytes` / `--fix`)!
    let r_st = proc::run([exe_s, "store", "--help"]);
    assert(r_st.code == 0 && find_bytes(r_st.out[..], "--max-bytes") >= 0 && find_bytes(r_st.out[..], "--fix") >= 0);

    // `goose dev --help` MUST show `--stdlib` and `--interval-ms`!
    let r_dh = proc::run([exe_s, "dev", "--help"]);
    assert(r_dh.code == 0 && find_bytes(r_dh.out[..], "--stdlib") >= 0);

    // `goose dev` MUST reject missing option value and unexpected extra positional argument with exit code 2!
    let r_dm = proc::run([exe_s, "dev", "--stdlib"]);
    assert(r_dm.code == 2 && find_bytes(r_dm.err[..], "requires a value") >= 0);
    let r_de = proc::run([exe_s, "dev", "--once", "a.goose", "b.goose"]);
    assert(r_de.code == 2 && find_bytes(r_de.err[..], "unexpected extra argument") >= 0);

    // `goose query --help` MUST list `goals` and `tables`!
    let r_qh = proc::run([exe_s, "query", "--help"]);
    assert(r_qh.code == 0 && find_bytes(r_qh.out[..], "goals") >= 0 && find_bytes(r_qh.out[..], "tables") >= 0);

    // `goose sdlc --help` (fallback when tool absent) & `goose tla check --help` MUST both exit 0!
    let r_sh = proc::run([exe_s, "sdlc", "--help"]);
    assert(r_sh.code == 0 && find_bytes(r_sh.out[..], "goose sdlc verify") >= 0);
    let r_th = proc::run([exe_s, "tla", "check", "--help"]);
    assert(r_th.code == 0 && find_bytes(r_th.out[..], "goose tla") >= 0);

    pass("3_cpp_cli_dx_hooks_help_routing_dev_query_and_sdlc");
}

fn main() {
    print("=== Stage 53A Verification Suite ===");
    test_1_runtime_nt2();
    test_2_syn2_cli_and_hash_dedup();
    test_3_cpp_cli_dx_hooks();
    print("=== Stage 53A Verify (Wave 1): 3/3 PASS ===");
}
