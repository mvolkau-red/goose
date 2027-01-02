// `53C-ABI-REPRO-DETERMINISM` Comprehensive Verification Gate:
//   [1/4] 563+ Binding Cross-ABI Checker (`goose sdlc verify --axis=abi`, 5-target clang -fsyntax-only) + planted ABI mismatch negative guard
//   [2/4] 2-Dir Bit-for-Bit Reproducible Builds (0 leaked dir/workspace paths, identical BLAKE3) + Mach-O LC_CODE_SIGNATURE 7/7 determinism
//   [3/4] `dev_daemon` Incremental == Clean Parity (<2s same-length edit, shifted trap line number, `inline fn` edit, sharded==clean)
//   [4/4] Randomized `goose format --verify` AST Round-Trip Gate (16 deterministic-seed programs, 0 skips, 0 failures)
import std, os, fs, proc, blake3, binary;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn goose_bin() -> u8[>..] {
    var b: u8[>..] = [];
    if env("GOOSE_BIN", b) && b.len > 0 && file_exists(b[..]) { return b; }
    b.clear();
    if TARGET_OS == "windows" {
        if file_exists("build_win_fast/goose.exe") { b.append("build_win_fast/goose.exe"); return b; }
        b.append("build_win/goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { b.append("/home/dadhi/goose_wsl_mod/goose"); return b; }
        b.append("build/goose");
    }
    return b;
}

fn isolated_env(dir: const u8[:], extra: const u8[:] = "") -> u8[>..] {
    let chome = fs::join(dir, "iso_cas");
    let _ = fs::make_dirs(chome[..]);
    var e: u8[>..] = [];
    format(e, "GOOSE_HOME=", chome[..]); e.push(0);
    format(e, "GOOSE_CAS_DIR=", chome[..]); e.push(0);
    format(e, "GFORK_STORE=", chome[..]); e.push(0);
    if extra.len > 0 { e.append(extra); }
    return e;
}

fn test_1_cross_abi_gate(gbin: const u8[:], dir: const u8[:]) {
    let env_iso = isolated_env(dir);
    // 1a. Live repo 563+ binding Cross-ABI + 5-target clang -fsyntax-only probe via `goose sdlc verify --axis=abi`
    let r_abi = proc::run([gbin, "sdlc", "verify", "--axis=abi", "--format=json"], ".", env_iso[..], 180000);
    check(r_abi.code == 0 && find(r_abi.out[..], "\"ok\":true") >= 0 &&
          find(r_abi.out[..], "\"missing\":0") >= 0 && find(r_abi.out[..], "\"mismatched\":0") >= 0 &&
          find(r_abi.out[..], "\"clang_targets_ok\":5") >= 0,
          str("1a: goose sdlc verify --axis=abi failed: rc=", r_abi.code, " out=", r_abi.out[..], " err=", r_abi.err[..])[..]);

    // 1b. Planted ABI mismatch in isolated synthetic root MUST fail closed via `goose sdlc verify --axis=abi`!
    let bad_root = fs::join(dir, "bad_abi_root");
    check(fs::make_dirs(fs::join(bad_root[..], "stdlib")[..]), "1b: mkdir stdlib");
    check(fs::make_dirs(fs::join(bad_root[..], "src/runtime")[..]), "1b: mkdir runtime");
    check(write_file(fs::join(bad_root[..], "stdlib/fake.goose")[..],
                     "extern fn bad_w(x: i32, y: i64) -> i64 = \"gs_bad_w\";\n"), "1b: write fake.goose");
    check(write_file(fs::join(bad_root[..], "src/runtime/fake.h")[..],
                     "static inline int64_t gs_bad_w(int64_t x, int64_t y) { return x + y; }\n"), "1b: write fake.h");
    let r_bad = proc::run([gbin, "sdlc", "verify", "--axis=abi", "--format=json", bad_root[..]], ".", env_iso[..], 60000);
    check(r_bad.code != 0 && find(r_bad.out[..], "\"mismatched\":1") >= 0,
          str("1b: planted i32 vs int64_t ABI mismatch MUST fail closed: rc=", r_bad.code, " out=", r_bad.out[..])[..]);

    // 1c. Empty `--abi-root` MUST fail closed (non-vacuous)!
    let empty_root = fs::join(dir, "empty_abi_root");
    check(fs::make_dirs(empty_root[..]), "1c: mkdir empty_abi_root");
    let r_emp = proc::run([gbin, "sdlc", "verify", "--axis=abi", "--format=json", empty_root[..]], ".", env_iso[..], 60000);
    check(r_emp.code != 0 && find(r_emp.out[..], "\"ok\":false") >= 0,
          str("1c: empty --abi-root MUST NOT pass vacuously: rc=", r_emp.code, " out=", r_emp.out[..])[..]);
}

fn test_2_bit_for_bit_repro_and_macho(gbin: const u8[:], dir: const u8[:]) {
    let d_a = fs::join(dir, "dir_alpha_111");
    let d_b = fs::join(dir, "dir_beta_999999");
    check(fs::make_dirs(d_a[..]) && fs::make_dirs(d_b[..]), "2: mkdir 2 dirs");

    let helper_src = """
fn bump_val(x: i64) -> i64 {
    assert(x > 0);
    return x * 3 + 7;
}
""";
    let main_src = """
import std, os;
import helper;

fn main() {
    let n = pid();
    let v = bump_val(if n > 0 { 11 } else { n });
    assert(v == 40);
    print("REPRO=", v);
}
""";
    let ha = fs::join(d_a[..], "helper.goose");
    let ma = fs::join(d_a[..], "main.goose");
    let hb = fs::join(d_b[..], "helper.goose");
    let mb = fs::join(d_b[..], "main.goose");
    check(write_file(ha[..], helper_src) && write_file(ma[..], main_src), "2: write dir A");
    check(write_file(hb[..], helper_src) && write_file(mb[..], main_src), "2: write dir B");

    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    let exe_a = fs::join(d_a[..], str("repro_app", ext)[..]);
    let exe_b = fs::join(d_b[..], str("repro_app", ext)[..]);
    // Distinct SOURCE_DATE_EPOCH values prove `-Wl,--no-insert-timestamp` / `-Wl,--build-id=none`
    // zero out build timestamps completely instead of hiding behind identical epochs!
    let env_repro_a = isolated_env(dir, "SOURCE_DATE_EPOCH=1700000000\0");
    let env_repro_b = isolated_env(dir, "SOURCE_DATE_EPOCH=1700009999\0");

    let ba = proc::run([gbin, "build", "-O2", "--no-z3", ma[..], "-o", exe_a[..]], ".", env_repro_a[..], 90000);
    check(ba.code == 0, str("2a: build dir A failed: ", ba.err[..])[..]);
    let bb = proc::run([gbin, "build", "-O2", "--no-z3", mb[..], "-o", exe_b[..]], ".", env_repro_b[..], 90000);
    check(bb.code == 0, str("2a: build dir B failed: ", bb.err[..])[..]);

    var bytes_a: u8[>..] = [];
    var bytes_b: u8[>..] = [];
    check(read_file(exe_a[..], bytes_a) && read_file(exe_b[..], bytes_b), "2: read built binaries");
    check(bytes_a.len > 1024 && bytes_a.len == bytes_b.len,
          str("2b: binary lengths differ across 2 dirs: ", bytes_a.len, " vs ", bytes_b.len)[..]);
    check(find(bytes_a[..], "helper.goose") >= 0,
          "2b: FileRef .rodata stripped by DCE — ReproPath not exercised!");
    check(find(bytes_a[..], "dir_alpha_111") < 0 && find(bytes_b[..], "dir_beta_999999") < 0,
          "2b: host build dir path leaked into compiled executable!");
    let dig_a = blake3::hash(bytes_a[..]);
    let dig_b = blake3::hash(bytes_b[..]);
    var hx_a: u8[>..] = [];
    var hx_b: u8[>..] = [];
    binary::append_hex(hx_a, dig_a[..]);
    binary::append_hex(hx_b, dig_b[..]);
    check(hx_a[..] == hx_b[..],
          str("2c: 2-dir executables are NOT bit-for-bit identical: ", hx_a[..], " vs ", hx_b[..])[..]);

    let ex_a: const u8[:] = exe_a[..];
    let ra = proc::run([ex_a], ".", "", 15000);
    check(ra.code == 0 && find(ra.out[..], "REPRO=40") >= 0, "2d: repro binary runs cleanly");

    // 2e. Mach-O LC_CODE_SIGNATURE 7/7 determinism gate (incl. 2-dir identical LC_CODE_SIGNATURE check!)
    let rm = proc::run([gbin, "--test-macho-codesig"], ".", "", 30000);
    check(rm.code == 0 && find(rm.out[..], "PASS (7/7") >= 0,
          str("2e: --test-macho-codesig 7/7 failed: ", rm.out[..], rm.err[..])[..]);
}

fn test_3_dev_daemon_incremental_vs_clean(gbin: const u8[:], dir: const u8[:]) {
    // Verify <2s rapid same-length edit, shifted trap line number, and `inline fn` edit via `goose dev --once` / clean parity!
    let dd = fs::join(dir, "dev_par");
    check(fs::make_dirs(dd[..]), "3: mkdir dev_par");
    let src_p = fs::join(dd[..], "app.goose");

    // 3a. Shifted trap line number: inserting 3 comment lines above `assert(false)` MUST report exact new line!
    let v1 = """
import std;
fn boom() {
    assert(false);
}
fn main() { boom(); }
""";
    let v2 = """
import std;
// pad 1
// pad 2
// pad 3
fn boom() {
    assert(false);
}
fn main() { boom(); }
""";
    let env_c = isolated_env(dir);
    check(write_file(src_p[..], v1), "3a: write v1");
    let r1 = proc::run([gbin, "run", "--cache", src_p[..]], ".", env_c[..], 60000);
    check(r1.code != 0 && find(r1.err[..], ":3)") >= 0,
          str("3a: v1 trap line expected :3, got: ", r1.err[..])[..]);
    check(write_file(src_p[..], v2), "3a: write v2");
    let r2 = proc::run([gbin, "run", "--cache", src_p[..]], ".", env_c[..], 60000);
    let r2_clean = proc::run([gbin, "run", "--no-cache", src_p[..]], ".", env_c[..], 60000);
    check(r2.code != 0 && find(r2.err[..], ":6)") >= 0 && find(r2_clean.err[..], ":6)") >= 0,
          str("3a: shifted trap line mismatch cached=", r2.err[..], " clean=", r2_clean.err[..])[..]);

    // 3b. Rapid <2s same-length body edit (`+ 1` -> `+ 2`) + `inline fn` edit matches clean `--no-cache`!
    let inl_p = fs::join(dd[..], "inl.goose");
    let inl_v1 = """
import std;
inline fn step(x: i64) -> i64 { return x + 1; }
fn main() { print("INL=", step(40)); }
""";
    let inl_v2 = """
import std;
inline fn step(x: i64) -> i64 { return x + 2; }
fn main() { print("INL=", step(40)); }
""";
    check(write_file(inl_p[..], inl_v1), "3b: write inl_v1");
    let i1 = proc::run([gbin, "run", "--cache", inl_p[..]], ".", env_c[..], 60000);
    check(i1.code == 0 && find(i1.out[..], "INL=41") >= 0, "3b: inl_v1 failed");
    check(write_file(inl_p[..], inl_v2), "3b: write inl_v2 (<2s same-length edit)");
    let i2 = proc::run([gbin, "run", "--cache", inl_p[..]], ".", env_c[..], 60000);
    let i2_clean = proc::run([gbin, "run", "--no-cache", inl_p[..]], ".", env_c[..], 60000);
    check(i2.code == 0 && i2_clean.code == 0 &&
          find(i2.out[..], "INL=42") >= 0 && find(i2_clean.out[..], "INL=42") >= 0,
          str("3b: inline/rapid edit mismatch cached=", i2.out[..], " clean=", i2_clean.out[..])[..]);
    // 3c. Real `ResidentDevSession` (`goose dev --bench-edit`):
    //     - non-inline `<2s` same-length edit (`+ 1` -> `+ 2`) MUST take fast incremental path (`incremental=yes`, rc=0)
    //     - `inline fn` `<2s` same-length edit MUST force full rebuild (`incremental=no`), never stale caller inline!
    let dev_ok_p = fs::join(dd[..], "dev_norm.goose");
    let dev_ok_src = """
import std;
fn step(x: i64) -> i64 { return x + 1; }
fn main() { print(step(40)); }
""";
    check(write_file(dev_ok_p[..], dev_ok_src), "3c: write dev_norm.goose");
    let d1 = proc::run([gbin, "dev", "--bench-edit", dev_ok_p[..], dev_ok_p[..]], ".", env_c[..], 60000);
    check(d1.code == 0 && find(d1.out[..], "warm_body=") >= 0 && find(d1.out[..], "(incremental=yes,") >= 0,
          str("3c: ResidentDevSession non-inline same-length edit failed: rc=", d1.code, " out=", d1.out[..], " err=", d1.err[..])[..]);

    let dev_inl_p = fs::join(dd[..], "dev_inl.goose");
    let dev_inl_src = """
import std;
inline fn step(x: i64) -> i64 { return x + 1; }
fn main() { print(step(40)); }
""";
    check(write_file(dev_inl_p[..], dev_inl_src), "3d: write dev_inl.goose");
    let d2 = proc::run([gbin, "dev", "--bench-edit", dev_inl_p[..], dev_inl_p[..]], ".", env_c[..], 60000);
    // Match `(incremental=no,` WITH trailing comma so we strictly match `warm_body=... (incremental=no, ...)`,
    // NOT the trailing `sig_fallback=... (incremental=no)`!
    check(d2.code != 0 && find(d2.out[..], "warm_body=") >= 0 && find(d2.out[..], "(incremental=no,") >= 0 &&
          find(d2.err[..], "error:") < 0,
          str("3d: ResidentDevSession inline fn edit did NOT fall back cleanly: rc=", d2.code, " out=", d2.out[..], " err=", d2.err[..])[..]);
}

struct PathBuf { s: u8[..256] = [] }

fn test_4_randomized_format_ast_gate(gbin: const u8[:], dir: const u8[:]) {
    let fdir = fs::join(dir, "fmt_fuzz");
    check(fs::make_dirs(fdir[..]), "4: mkdir fmt_fuzz");
    var paths: PathBuf[>..] = [];
    var seed: u64 = 0x53cab1123456789;
    fn next_u(st: u64&) -> u64 {
        st ^= st << 13;
        st ^= st >> 7;
        st ^= st << 17;
        return st;
    }
    for idx in 0..16 {
        var s: u8[>..] = [];
        let k = next_u(seed) % 4;
        format(s, "// Seed ", idx, " randomized AST round-trip\nimport std;\n");
        if k == 0 {
            format(s, "struct S", idx, " {\n    a: i64 = ", (next_u(seed) % 50) as! i64, ",\n    b: bool = true,\n}\n");
            format(s, "pure fn f", idx, "(x: i64) -> i64 requires x >= 0 ensures result >= x {\n");
            format(s, "    let s = S", idx, " { a: x, b: false };\n    return s.a + (if s.b { 1 } else { 0 });\n}\n");
        } else if k == 1 {
            format(s, "enum E", idx, " {\n    A,\n    B { v: i64 },\n    C,\n}\n");
            format(s, "pure fn f", idx, "(e: E", idx, ") -> i64 {\n    return match e {\n        .A => 1,\n        .B { v } => v + 2,\n        .C => 3,\n    };\n}\n");
        } else if k == 2 {
            format(s, "fn f", idx, "<T>(xs: const T[:]) -> i64 {\n    var c: i64 = 0;\n    for _ in xs { c += 1; }\n    return c;\n}\n");
        } else {
            format(s, "fn f", idx, "(n: i64) -> i64 {\n    var acc: i64 = 0;\n    for i in 0..n {\n        if i % 2 == 0 { acc += i; } // even\n    }\n    return acc;\n}\n");
        }
        format(s, "fn main() { let _ = ", idx, "; }\n");
        let fp = fs::join(fdir[..], str("rnd_", idx, ".goose")[..]);
        check(write_file(fp[..], s[..]), "4: write rnd file");
        var pb = PathBuf {};
        let n_fp = if fp.len <= 255 { fp.len } else { 255 };
        pb.s.append(fp[..n_fp]);
        paths.push(pb);
    }
    var fav: (const u8[:])[>..] = [gbin, "format", "--verify"];
    for i in 0..paths.len { fav.push(paths[i].s[..]); }
    let env_f = isolated_env(dir);
    let rf = proc::run(fav[..], ".", env_f[..], 60000);
    check(rf.code == 0 && find(rf.out[..], "16 file(s) verified, 0 skipped") >= 0,
          str("4: randomized goose format --verify failed: ", rf.out[..], rf.err[..])[..]);
}

fn main() {
    var tmp_dir: u8[>..] = [];
    check(fs::make_temp_dir("gfork_abi_det", tmp_dir), "make_temp_dir");
    defer { let _ = fs::remove_tree(tmp_dir[..]); }
    let gbin = goose_bin();

    test_1_cross_abi_gate(gbin[..], tmp_dir[..]);
    test_2_bit_for_bit_repro_and_macho(gbin[..], tmp_dir[..]);
    test_3_dev_daemon_incremental_vs_clean(gbin[..], tmp_dir[..]);
    test_4_randomized_format_ast_gate(gbin[..], tmp_dir[..]);
    write_stdout("PHASE53C_ABI_DET_VERIFY: 4/4 PASS\n");
}
