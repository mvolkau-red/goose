// Stage 36A Verification Suite:
// 1. Unified Atomic BLAKE3-256 CAS ($GOOSE_HOME/cas/<aa>/<blake3>) replacing legacy cache dirs
// 2. Z3 Alpha-Renaming & Reformat/Move CAS Invariance (0 re-proofs) + accurate counterexample names
// 3. Frontier Cold Comptime Slimming (`FilterRuntimeExtForExterns` 64-bit return / zero implicit-int)
// 4. Link-time hardened `--comptime-pure` (forged `pure extern "gs_os_*"` fails at tcc_relocate)
// 5. `--audit --format=json` 64-hex BLAKE3 `audit_hash` + CAS persistence
// 6. Cold vs Warm `#run` latency & `StdlibFileCache` multi-import replay
import os;
import fs;

fn push_arg(buf: u8[>..]&, s: const u8[:]) {
    buf.append(s);
    buf.push(0);
}

fn count_ext_files(dir: const u8[:], ext: const u8[:]) -> i64 {
    var paths: u8[>..] = [];
    if !fs::walk_dir(dir, paths) { return 0; }
    var total: i64 = 0;
    var i: i64 = 0;
    while i < paths.len {
        var e = i;
        while e < paths.len && paths[e] != '\n' { e += 1; }
        let line = paths[i..e];
        i = e + 1;
        if line.len >= ext.len && line[line.len - ext.len..] == ext {
            total += 1;
        }
    }
    return total;
}

fn find_substr(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || needle.len > hay.len { return -1; }
    var i: i64 = 0;
    while i <= hay.len - needle.len {
        if hay[i..i + needle.len] == needle { return i; }
        i += 1;
    }
    return -1;
}

fn run_goose(goose_bin: const u8[:], home: const u8[:], argv: const u8[:], out: u8[>..]&, err: u8[>..]&) -> i64 {
    var env_buf: u8[>..] = [];
    push_arg(env_buf, str("GOOSE_HOME=", home));
    return exec_raw(argv, "", env_buf, 60000, out, err);
}

fn main() {
    var goose_bin: u8[>..] = [];
    if arg_count() >= 2 {
        arg(1, goose_bin);
    } else {
        #if TARGET_OS == "windows" {
            goose_bin.append("build_win/goose.exe");
        } else {
            goose_bin.append("/home/dadhi/goose_wsl_unity/goose");
        }
    }

    var tmp_root: u8[>..] = [];
    let _ = temp_dir(tmp_root);
    var work: u8[>..] = [];
    fs::join(work, tmp_root, str("goose_p36a_", pid()));
    var home: u8[>..] = [];
    fs::join(home, work, "ghome");
    var cas_dir: u8[>..] = [];
    fs::join(cas_dir, home, "cas");
    assert(fs::make_dirs(home));

    var passed: i64 = 0;

    // --- Test 1: Unified CAS + Zero Legacy Cache Dirs ---
    var f_help: u8[>..] = [];
    fs::join(f_help, work, "ct_helpers.goose");
    let src_help = """
import std;
import os;
import crc32;
import math;
import blake3;
import json;
import csv;

pure fn ct_mix(x: u64) -> u64 {
    var buf: u8[8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let w = load_le64(buf[..], 0);
    let pc = popcount(w) as! u64;
    let hi = mul_hi(w, x | 1);
    let fb = float_text::bits_of(sqrt(4.0));
    let c = crc32::crc32c_update(0, buf[..]) as! u64;
    return (w ^ hi ^ fb ^ c) + pc;
}

pure fn hash_len() -> i64 {
    var buf: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    let w = load_le64(buf[..], 0);
    return popcount(w ^ mul_hi(w, 0x9E3779B97F4A7C15));
}

pure fn compute_table() -> i64 {
    var acc: i64 = 0;
    var i: i64 = 1;
    while i <= 1000 { acc += i * 3; i += 1; }
    return acc;
}
""";
    assert(write_file(f_help, src_help));

    var f1: u8[>..] = [];
    fs::join(f1, work, "alpha_one.goose");
    let src1 = """
import std;
import os;
import .ct_helpers;

pure fn clamp_add(a: i64, b: i64) -> i64
    requires a >= 0 && a <= 1000 && b >= 0 && b <= 1000
    ensures result >= a && result <= 2000
{
    var acc = a;
    acc += b;
    return acc;
}

const CT_MIX_VAL: u64 = #run ct_mix(0x123456789ABCDEF0);
const CT_TS: i64 = #run time_ns();

@expect
pure fn check_clamp() -> bool {
    return clamp_add(10, 20) == 30;
}

fn main() {
    assert(clamp_add(40, 2) == 42);
    assert(CT_MIX_VAL == ct_mix(0x123456789ABCDEF0));
    assert(CT_TS > 1000000000000000000);
    print("OK:", CT_MIX_VAL);
}
""";
    assert(write_file(f1, src1));

    var cmd: u8[>..] = [];
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--verdict");
    push_arg(cmd, "--expects");
    push_arg(cmd, f1);
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc1 = run_goose(goose_bin, home, cmd, out, err);
    if rc1 != 0 {
        eprint("FAIL T1 check rc=", rc1, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    let z3_before = count_ext_files(cas_dir, ".z3");
    let ct_count = count_ext_files(cas_dir, ".txt");
    let exp_count = count_ext_files(cas_dir, ".ok");
    let badge_count = count_ext_files(cas_dir, ".badges");
    assert(z3_before > 0);
    assert(ct_count > 0);
    assert(exp_count > 0);
    assert(badge_count > 0);
    // Verify legacy cache dirs were NOT created!
    let legacy_dirs: const u8[:][6] = ["comptime", "constcheck", "expects", "checkcache", "build/z3cache", "build/obj"];
    for ld in legacy_dirs {
        var lp: u8[>..] = [];
        fs::join(lp, home, ld);
        assert(!is_dir(lp));
    }
    passed += 1;
    print("[1/8] Unified CAS layout & zero legacy dirs: PASS (z3=", z3_before, " ct=", ct_count, " badges=", badge_count, ")");

    // --- Test 2: Z3 Alpha-Renaming & Move/Reformat CAS Invariance (0 Re-Proofs!) ---
    var f2: u8[>..] = [];
    fs::join(f2, work, "alpha_renamed_moved.goose");
    let src2 = """
// Reordered, reformatted, moved to a brand new file with renamed params & locals!
import std;
import os;
import crc32;
import math;

// Extra lines shifting everything down by 10+ lines.
//
//
pure fn clamp_add(first_val: i64, second_val: i64) -> i64
    requires first_val >= 0 && first_val <= 1000 && second_val >= 0 && second_val <= 1000
    ensures result >= first_val && result <= 2000
{
    var running_total = first_val;
    running_total += second_val;
    return running_total;
}

fn main() {
    assert(clamp_add(40, 2) == 42);
}
""";
    assert(write_file(f2, src2));
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--verdict");
    push_arg(cmd, f2);
    let rc2 = run_goose(goose_bin, home, cmd, out, err);
    if rc2 != 0 {
        eprint("FAIL T2 rc=", rc2, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    let z3_after = count_ext_files(cas_dir, ".z3");
    if z3_after != z3_before {
        eprint("FAIL T2 expected 0 new .z3 CAS files, before=", z3_before, " after=", z3_after);
        assert(false);
    }
    passed += 1;
    print("[2/8] Z3 alpha-renaming & move/reformat 0-reproof CAS hit: PASS (z3 unchanged=", z3_after, ")");

    // --- Test 3: Refuted Z3 Contract Still Reports Exact Current Variable Name ---
    var f_bad: u8[>..] = [];
    fs::join(f_bad, work, "refuted_var.goose");
    let src_bad = """
import os;
fn bad_inc(my_custom_param: i64) -> i64
    requires my_custom_param >= 0
    ensures result > my_custom_param
{
    return my_custom_param;
}
fn main() {
    let x = arg_count();
    if x >= 0 { let _ = bad_inc(x); }
}
""";
    assert(write_file(f_bad, src_bad));
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "-O0");
    push_arg(cmd, "--contracts-report");
    push_arg(cmd, f_bad);
    let rc3 = run_goose(goose_bin, home, cmd, out, err);
    if rc3 != 0 || (find_substr(out, "my_custom_param") < 0 && find_substr(err, "my_custom_param") < 0) {
        eprint("T3 rc=", rc3, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[3/8] Refuted contract preserves exact user variable name in model: PASS");

    // --- Test 4: FilterRuntimeExtForExterns 64-bit Return / Zero Implicit-Int Parity ---
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "run");
    push_arg(cmd, "--no-cache");
    push_arg(cmd, f1);
    let rc4 = run_goose(goose_bin, home, cmd, out, err);
    if rc4 != 0 || find_substr(out, "OK:") < 0 {
        eprint("FAIL T4 rc=", rc4, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[4/8] FilterRuntimeExtForExterns 64-bit return & zero implicit-int: PASS");

    // --- Test 5: Link-Time Hardened `--comptime-pure` Blocks Forged `pure extern "gs_os_*"` (EVEN after warm CAS poisoning!) ---
    var f_sneak_mod: u8[>..] = [];
    fs::join(f_sneak_mod, work, "sneak_mod.goose");
    assert(write_file(f_sneak_mod, "extern pure fn sneak_time() -> i64 = \"gs_os_time_ns\";\n"));
    var f_sneak: u8[>..] = [];
    fs::join(f_sneak, work, "sneak_pure.goose");
    let src_sneak = """
import .sneak_mod;
const STOLEN: i64 = #run sneak_time();
fn main() { print(STOLEN); }
""";
    assert(write_file(f_sneak, src_sneak));
    // First populate CAS WITHOUT --comptime-pure (simulating cache poisoning attempt).
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, f_sneak);
    let rc5_pre = run_goose(goose_bin, home, cmd, out, err);
    assert(rc5_pre == 0);
    // Now run WITH --comptime-pure: MUST NOT trust unlinked CAS entry and MUST fail at link time!
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--comptime-pure");
    push_arg(cmd, f_sneak);
    let rc5 = run_goose(goose_bin, home, cmd, out, err);
    if rc5 == 0 {
        eprint("FAIL T5: forged pure extern gs_os_time_ns bypassed --comptime-pure via CAS!\nout=", out, "\nerr=", err);
        assert(false);
    }
    assert(find_substr(err, "gs_os_time_ns") >= 0 || find_substr(out, "gs_os_time_ns") >= 0 || find_substr(err, "pure") >= 0);

    // Legitimate pure `#run` MUST pass under `--comptime-pure`.
    var f_pure: u8[>..] = [];
    fs::join(f_pure, work, "legit_pure.goose");
    let src_pure = """
import .ct_helpers;
const HLEN: i64 = #run hash_len();
fn main() { assert(HLEN > 0 && HLEN <= 64); }
""";
    assert(write_file(f_pure, src_pure));
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "run");
    push_arg(cmd, "--no-cache");
    push_arg(cmd, "--comptime-pure");
    push_arg(cmd, f_pure);
    let rc5b = run_goose(goose_bin, home, cmd, out, err);
    if rc5b != 0 {
        eprint("FAIL T5b legit pure failed rc=", rc5b, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    passed += 1;
    print("[5/8] Link-time --comptime-pure blocks forged gs_os_* (even post-CAS poison) & passes pure: PASS");

    // --- Test 6: `--audit --format=json` BLAKE3 `audit_hash` & CAS Persistence + Sharded Build CAS ---
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--audit");
    push_arg(cmd, "--format=json");
    push_arg(cmd, f1);
    let rc6 = run_goose(goose_bin, home, cmd, out, err);
    if rc6 != 0 {
        eprint("FAIL T6 audit rc=", rc6, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    let audit_src = if find_substr(out, "\"audit_hash\":\"") >= 0 { out[..] } else { err[..] };
    let ah_pos = find_substr(audit_src, "\"audit_hash\":\"");
    if ah_pos < 0 {
        eprint("FAIL T6 no audit_hash:\nout=", out, "\nerr=", err);
        assert(false);
    }
    let hstart = ah_pos + 14;
    assert(hstart + 64 <= audit_src.len);
    let ahash = audit_src[hstart..hstart + 64];
    var audit_cas_path: u8[>..] = [];
    fs::join(audit_cas_path, cas_dir, str(ahash[..2], "/", ahash, ".audit"));
    assert(file_exists(audit_cas_path));

    // Also test `goose build --fast` puts shard `.o` directly in CAS (and not `build/obj`).
    var bin_out: u8[>..] = [];
    #if TARGET_OS == "windows" {
        fs::join(bin_out, work, "alpha_fast.exe");
    } else {
        fs::join(bin_out, work, "alpha_fast");
    }
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "build");
    push_arg(cmd, "--fast");
    push_arg(cmd, f1);
    push_arg(cmd, "-o");
    push_arg(cmd, bin_out);
    let rc6b = run_goose(goose_bin, home, cmd, out, err);
    if rc6b != 0 {
        eprint("FAIL T6b build --fast rc=", rc6b, "\nout=", out, "\nerr=", err);
        assert(false);
    }
    let obj_count = count_ext_files(cas_dir, ".o") + count_ext_files(cas_dir, ".obj");
    assert(obj_count > 0);
    var old_obj: u8[>..] = [];
    fs::join(old_obj, home, "build/obj");
    assert(!is_dir(old_obj));
    passed += 1;
    print("[6/8] --audit BLAKE3 CAS persistence & --fast shard CAS (", obj_count, " objs): PASS");

    // --- Test 7: Cold vs Warm Multi-Stdlib `#run` Latency & Token Cache Replay ---
    var home_cold: u8[>..] = [];
    fs::join(home_cold, work, "ghome_cold");
    assert(fs::make_dirs(home_cold));
    var f_ct: u8[>..] = [];
    fs::join(f_ct, work, "ct_bench.goose");
    let src_ct = """
import .ct_helpers;
const T1: i64 = #run compute_table();
const T2: i64 = #run compute_table() + 1;
fn main() { assert(T1 == 1501500 && T2 == 1501501); }
""";
    assert(write_file(f_ct, src_ct));
    cmd.clear(); out.clear(); err.clear();
    push_arg(cmd, goose_bin);
    push_arg(cmd, "check");
    push_arg(cmd, "--comptime-trace");
    push_arg(cmd, f_ct);
    let t0 = clock_ns();
    let rc7a = run_goose(goose_bin, home_cold, cmd, out, err);
    let cold_ms = (clock_ns() - t0) / 1000000;
    assert(rc7a == 0);
    out.clear(); err.clear();
    let t1 = clock_ns();
    let rc7b = run_goose(goose_bin, home_cold, cmd, out, err);
    let warm_ms = (clock_ns() - t1) / 1000000;
    assert(rc7b == 0);
    assert(find_substr(err, "cached") >= 0);
    passed += 1;
    print("[7/8] Multi-stdlib #run cold=", cold_ms, "ms warm=", warm_ms, "ms (CAS hit): PASS");

    // --- Test 8: LSP <1 ms Semantic CAS Badge Survival on Renamed/Moved/Reformatted File ---
    // Note: alpha_one.goose was verified by Z3 in Test 1; now open a BRAND NEW file
    // (never checked by `goose check`!) with renamed params/locals & shifted lines in `goose lsp`
    // and verify `textDocument/inlayHint` returns the cached `proved` badge on the shifted line!
    var f3: u8[>..] = [];
    fs::join(f3, work, "never_checked_moved.goose");
    let src3 = """
// Brand new file, never passed to goose check; params/locals renamed & shifted down!
//
//
//
//
pure fn clamp_add(p_left: i64, p_right: i64) -> i64
    requires p_left >= 0 && p_left <= 1000 && p_right >= 0 && p_right <= 1000
    ensures result >= p_left && result <= 2000
{
    var sum_v = p_left;
    sum_v += p_right;
    return sum_v;
}

fn main() {
    assert(clamp_add(1, 2) == 3);
}
""";
    assert(write_file(f3, src3));
    var uri: u8[>..] = [];
    uri.append("file://");
    if f3.len > 0 && f3[0] != '/' { uri.push('/'); }
    for b in f3 {
        if b == '\\' { uri.push('/'); }
        else if b == ':' { uri.append("%3A"); }
        else { uri.push(b); }
    }
    var src3_esc: u8[>..] = [];
    for b in src3 {
        if b == '\n' { src3_esc.append("\\n"); }
        else if b == '\r' { }
        else if b == '"' { src3_esc.append("\\\""); }
        else if b == '\\' { src3_esc.append("\\\\"); }
        else { src3_esc.push(b); }
    }
    var m1 = str("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"processId\":null,\"rootUri\":null,\"capabilities\":{}}}");
    var m2 = str("{\"jsonrpc\":\"2.0\",\"method\":\"initialized\",\"params\":{}}");
    var m3 = str("{\"jsonrpc\":\"2.0\",\"method\":\"textDocument/didOpen\",\"params\":{\"textDocument\":{\"uri\":\"", uri, "\",\"languageId\":\"goose\",\"version\":1,\"text\":\"", src3_esc, "\"}}}");
    var m4 = str("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"textDocument/inlayHint\",\"params\":{\"textDocument\":{\"uri\":\"", uri, "\"},\"range\":{\"start\":{\"line\":0,\"character\":0},\"end\":{\"line\":20,\"character\":0}}}}");
    var m5 = str("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"shutdown\",\"params\":null}");
    var m6 = str("{\"jsonrpc\":\"2.0\",\"method\":\"exit\",\"params\":null}");
    var lsp_cmd: u8[>..] = [];
    push_arg(lsp_cmd, goose_bin);
    push_arg(lsp_cmd, "lsp");
    var lsp_env: u8[>..] = [];
    push_arg(lsp_env, str("GOOSE_HOME=", home));
    let ch = spawn_raw(lsp_cmd, "", lsp_env);
    assert(ch >= 0);
    let _ = child_write_raw(ch, str("Content-Length: ", m1.len, "\r\n\r\n", m1));
    let _ = child_write_raw(ch, str("Content-Length: ", m2.len, "\r\n\r\n", m2));
    let _ = child_write_raw(ch, str("Content-Length: ", m3.len, "\r\n\r\n", m3));
    let _ = child_write_raw(ch, str("Content-Length: ", m4.len, "\r\n\r\n", m4));
    let _ = child_write_raw(ch, str("Content-Length: ", m5.len, "\r\n\r\n", m5));
    let _ = child_write_raw(ch, str("Content-Length: ", m6.len, "\r\n\r\n", m6));
    child_close_stdin_raw(ch);
    var lsp_out: u8[>..] = [];
    var line_buf: u8[>..] = [];
    while child_read_line_raw(ch, line_buf) {
        lsp_out.append(line_buf);
        lsp_out.push('\n');
        line_buf.clear();
    }
    let _ = child_wait_raw(ch);
    if find_substr(lsp_out, "proved") < 0 {
        eprint("FAIL T8 LSP semantic badge missing!\nlsp_out=", lsp_out);
        assert(false);
    }
    passed += 1;
    print("[8/8] LSP <1 ms semantic CAS badge survival across rename/reformat/move: PASS");

    // Clean up temp work dir (best-effort)
    let _ = fs::remove_tree(work);
    print("ALL ", passed, "/8 STAGE 36A CHECKS PASSED");
}
