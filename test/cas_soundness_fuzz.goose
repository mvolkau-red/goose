// Stage 38A V1: Bidirectional CAS Soundness Metamorphic Fuzzer.
// Verifies BOTH directions of BLAKE3 Content-Addressed Storage soundness:
//   (A) Equivalence-preserving edits MUST yield 100% CAS HIT:
//       - comment insertion / whitespace edits (`#check #run` CAS cached=true + Z3 CAS `smt_hash` identical)
//       - alpha-renaming of local variables in Z3-verified functions (`smt_hash` identical)
//   (B) Any 1 semantic mutation MUST yield a guaranteed CAS MISS (never stale hit!):
//       - body arithmetic mutation (`+ 1` -> `+ 2`)
//       - contract clause mutation (`result > x` -> `result >= x`, `spec_lock_blake3` changes)
//       - `@note` argument mutation (`@Tag { v: 1 }` -> `@Tag { v: 2 }`)
//       - `src_line()` line-shift (shifting a function down 1 line produces the new line number!)

import std, os, fs, proc, test;

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    #if TARGET_OS == "windows" { out.append("build_win/goose.exe"); }
    else { out.append("build/goose"); }
}

fn extract_field_hex64(hay: const u8[:], needle: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let p = find(hay, needle);
    if p < 0 { return false; }
    let s = p + needle.len;
    if s + 64 > hay.len { return false; }
    out.append(hay[s..s + 64]);
    return true;
}

fn extract_ensures_smt_hash(hay: const u8[:], out: u8[>..]&) -> bool {
    let ep = find(hay, "\"kind\":\"ensures\"");
    if ep < 0 { return false; }
    return extract_field_hex64(hay[ep..], "\"smt_hash\":\"", out);
}

fn main() {
    var goose: u8[>..] = [];
    find_goose(goose);
    let g_s: const u8[:] = goose[..];

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wdir: u8[>..] = [];
    fs::join(wdir, td, str("goose_cas_fuzz_", pid()));
    let _ = fs::remove_tree(wdir);
    assert(fs::make_dirs(wdir));
    defer { let _ = fs::remove_tree(wdir); }

    // Isolated CAS home so cold vs warm hits are 100% deterministic!
    var home_dir: u8[>..] = [];
    fs::join(home_dir, wdir, "goose_home");
    assert(fs::make_dirs(home_dir));
    var env_buf: u8[>..] = [];
    env_buf.append("GOOSE_HOME=");
    env_buf.append(home_dir[..]);
    env_buf.push(0);
    let env_s: const u8[:] = env_buf[..];

    var t = test::begin(20261217);
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // ---- (A1) Comment/whitespace edit -> 100% Z3 CAS smt_hash hit & #check #run CAS hit ----
    let p_base = fs::join(wdir, "cas_a.goose");
    let src_base = """
import std, os;
#import comptime;
fn step(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > x {
    let tmp = x + 1;
    return tmp;
}
#check #run {
    let fns = decl_fns();
    assert(fns.len > 0);
};
fn main() {
    let n = args().len;
    if n > 0 && n < 1000 { print(step(n)); }
}
""";
    assert(write_file(p_base[..], src_base));
    out.clear(); err.clear();
    let rc0 = proc::run_args([g_s, "check", "--verdict=full", "--format=json", p_base[..]], out, err, "", env_s);
    var full0: u8[>..] = [];
    full0.append(out[..]); full0.append(err[..]);
    var smt0: u8[>..] = [];
    var lock0: u8[>..] = [];
    let ok0 = rc0 == 0 &&
              extract_ensures_smt_hash(full0[..], smt0) &&
              extract_field_hex64(full0[..], "\"spec_lock_blake3\":\"", lock0);
    test::check(t, "A0_cold_baseline", ok0, full0[..]);

    // Same file with comments & blank lines added + alpha-renamed local `tmp` -> `renamed_v`
    let src_alpha = """
// Leading comment should NOT bust Z3 smt_hash or spec_lock_blake3!
import std, os;
#import comptime;
// Another comment
fn step(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > x {
    // alpha-renamed local variable
    let renamed_v = x + 1;
    return renamed_v;
}
#check #run {
    let fns = decl_fns();
    assert(fns.len > 0);
};
fn main() {
    let n = args().len;
    if n > 0 && n < 1000 { print(step(n)); }
}
""";
    assert(write_file(p_base[..], src_alpha));
    out.clear(); err.clear();
    let rc1 = proc::run_args([g_s, "check", "--verdict=full", "--format=json", p_base[..]], out, err, "", env_s);
    var full1: u8[>..] = [];
    full1.append(out[..]); full1.append(err[..]);
    var smt1: u8[>..] = [];
    var lock1: u8[>..] = [];
    let ok1 = rc1 == 0 &&
              extract_ensures_smt_hash(full1[..], smt1) &&
              extract_field_hex64(full1[..], "\"spec_lock_blake3\":\"", lock1) &&
              smt0[..] == smt1[..] && lock0[..] == lock1[..];
    test::check(t, "A1_comment_and_alpha_rename_100pct_z3_cas_hit", ok1,
                str("smt0=", smt0[..], " smt1=", smt1[..])[..]);

    // Re-running exact same file hits `#check #run` CAS (`"cached":true` in audit.comptime_tcb)
    out.clear(); err.clear();
    let rc1b = proc::run_args([g_s, "check", "--verdict=full", "--format=json", p_base[..]], out, err, "", env_s);
    var full1b: u8[>..] = [];
    full1b.append(out[..]); full1b.append(err[..]);
    test::check(t, "A2_repeat_check_run_cas_hit", rc1b == 0 && find(full1b[..], "\"cached\":true") >= 0, full1b[..]);

    // ---- (B1) Body semantic mutation (`+ 1` -> `+ 2`) MUST miss Z3 CAS (`smt_hash` changes) ----
    let src_mut_body = """
import std, os;
fn step(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > x {
    let tmp = x + 2;
    return tmp;
}
fn main() {
    let n = args().len;
    if n > 0 && n < 1000 { print(step(n)); }
}
""";
    assert(write_file(p_base[..], src_mut_body));
    out.clear(); err.clear();
    let rc2 = proc::run_args([g_s, "check", "--verdict=claims", "--format=json", p_base[..]], out, err, "", env_s);
    var full2: u8[>..] = [];
    full2.append(out[..]); full2.append(err[..]);
    var smt2: u8[>..] = [];
    let ok2 = rc2 == 0 && extract_ensures_smt_hash(full2[..], smt2) && smt2[..] != smt0[..];
    test::check(t, "B1_body_mutation_guaranteed_z3_cas_miss", ok2, str("smt0=", smt0[..], " smt2=", smt2[..])[..]);

    // ---- (B2) Contract mutation MUST miss BOTH Z3 CAS and spec_lock_blake3 ----
    let src_mut_c = """
import std, os;
fn step(x: i64) -> i64 requires x > 0 && x < 1000 ensures result >= x {
    let tmp = x + 1;
    return tmp;
}
fn main() {
    let n = args().len;
    if n > 0 && n < 1000 { print(step(n)); }
}
""";
    assert(write_file(p_base[..], src_mut_c));
    out.clear(); err.clear();
    let rc3 = proc::run_args([g_s, "check", "--verdict=claims", "--format=json", p_base[..]], out, err, "", env_s);
    var full3: u8[>..] = [];
    full3.append(out[..]); full3.append(err[..]);
    var smt3: u8[>..] = [];
    var lock3: u8[>..] = [];
    let ok3 = rc3 == 0 &&
              extract_ensures_smt_hash(full3[..], smt3) &&
              extract_field_hex64(full3[..], "\"spec_lock_blake3\":\"", lock3) &&
              smt3[..] != smt0[..] && lock3[..] != lock0[..];
    test::check(t, "B2_contract_mutation_guaranteed_miss", ok3, str("lock0=", lock0[..], " lock3=", lock3[..])[..]);

    // ---- (B3) @note argument mutation MUST miss `#check #run` CAS (never stale pass!) ----
    let p_note = fs::join(wdir, "cas_note.goose");
    assert(write_file(p_note[..], """
import std;
#import comptime;
struct Tag { v: i64 }
@Tag { v: 1 }
fn f() {}
#check #run {
    let pool = decl_pool();
    let vals = decl_note_vals();
    let flds = decl_note_fields();
    assert(vals.len >= 1 && note_field_i64(pool, flds, vals[0], "v", 0) == 1);
};
fn main() { f(); }
"""));
    out.clear(); err.clear();
    let rc4a = proc::run_args([g_s, "check", p_note[..]], out, err, "", env_s);
    assert(write_file(p_note[..], """
import std;
#import comptime;
struct Tag { v: i64 }
@Tag { v: 2 }
fn f() {}
#check #run {
    let pool = decl_pool();
    let vals = decl_note_vals();
    let flds = decl_note_fields();
    assert(vals.len >= 1 && note_field_i64(pool, flds, vals[0], "v", 0) == 1);
};
fn main() { f(); }
"""));
    out.clear(); err.clear();
    let rc4b = proc::run_args([g_s, "check", p_note[..]], out, err, "", env_s);
    test::check(t, "B3_note_mutation_guaranteed_cas_miss",
                rc4a == 0 && rc4b != 0 && (find(err[..], "assert failed") >= 0 || find(out[..], "assert failed") >= 0),
                str("rc4a=", rc4a, " rc4b=", rc4b, " err=", err[..])[..]);

    // ---- (B4) src_line() shift MUST NOT serve stale cached executable output ----
    let p_line = fs::join(wdir, "cas_line.goose");
    assert(write_file(p_line[..], """
import std;
fn where_am_i() -> i64 { return src_line(); }
fn main() { print(where_am_i()); }
"""));
    var o5a: u8[>..] = []; var e5a: u8[>..] = [];
    let rc5a = proc::run_args([g_s, "run", p_line[..]], o5a, e5a, "", env_s);
    assert(write_file(p_line[..], """
import std;
// shifted by 1 line!
fn where_am_i() -> i64 { return src_line(); }
fn main() { print(where_am_i()); }
"""));
    var o5b: u8[>..] = []; var e5b: u8[>..] = [];
    let rc5b = proc::run_args([g_s, "run", p_line[..]], o5b, e5b, "", env_s);
    test::check(t, "B4_src_line_shift_guaranteed_cache_miss",
                rc5a == 0 && rc5b == 0 && o5a[..] != o5b[..] && find(o5a[..], "2") >= 0 && find(o5b[..], "3") >= 0,
                str("o5a=", o5a[..], " o5b=", o5b[..])[..]);

    let rc = test::finish(t, "cas_soundness_fuzz");
    let _ = fs::remove_tree(wdir);
    if rc != 0 { exit(rc); }
}
