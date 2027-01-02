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

    // Isolated CAS home + store so cold vs warm hits are 100% deterministic (never touch repo `.gfork/store.v1`)!
    var home_dir: u8[>..] = [];
    fs::join(home_dir, wdir, "goose_home");
    assert(fs::make_dirs(home_dir));
    var env_buf: u8[>..] = [];
    env_buf.append("GOOSE_HOME=");
    env_buf.append(home_dir[..]);
    env_buf.push(0);
    env_buf.append("GOOSE_CAS_DIR=");
    env_buf.append(home_dir[..]);
    env_buf.push(0);
    env_buf.append("GFORK_STORE=");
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

    // ---- (C1) `test_pass2` hermetic CAS: warm hit -> imported module mutation forces guaranteed miss ----
    let p_c1_mod = fs::join(wdir, "c1_mod.goose");
    let p_c1_main = fs::join(wdir, "c1_test.goose");
    assert(write_file(p_c1_mod[..], "pure fn c1_val() -> i64 = 100\n"));
    assert(write_file(p_c1_main[..], "import std;\nimport c1_mod;\nfn main() { assert(c1_val() == 100); print(\"C1_OK\"); }\n"));
    var c1_o1: u8[>..] = []; var c1_e1: u8[>..] = [];
    let c1_r1 = proc::run_args([g_s, "test", "--stats", p_c1_main[..]], c1_o1, c1_e1, "", env_s);
    var c1_o2: u8[>..] = []; var c1_e2: u8[>..] = [];
    let c1_r2 = proc::run_args([g_s, "test", "--stats", p_c1_main[..]], c1_o2, c1_e2, "", env_s);
    assert(write_file(p_c1_mod[..], "pure fn c1_val() -> i64 = 200\n"));
    var c1_o3: u8[>..] = []; var c1_e3: u8[>..] = [];
    let c1_r3 = proc::run_args([g_s, "test", "--stats", p_c1_main[..]], c1_o3, c1_e3, "", env_s);
    test::check(t, "C1_test_pass2_hermetic_cas_hit_and_import_invalidation",
                c1_r1 == 0 && c1_r2 == 0 && c1_r3 != 0 && find(c1_e2[..], "test_pass2") >= 0,
                str("r1=", c1_r1, " r2=", c1_r2, " r3=", c1_r3, " e2=", c1_e2[..])[..]);

    // ---- (C2) Sharded `script3` CAS (`>=4` sources): warm hit (`--stats`) -> imported helper edit yields new output ----
    let p_c2_a = fs::join(wdir, "c2_a.goose");
    let p_c2_b = fs::join(wdir, "c2_b.goose");
    let p_c2_c = fs::join(wdir, "c2_c.goose");
    let p_c2_m = fs::join(wdir, "c2_main.goose");
    assert(write_file(p_c2_a[..], "fn c2_fa() -> i64 { return 10; }\n"));
    assert(write_file(p_c2_b[..], "fn c2_fb() -> i64 { return 20; }\n"));
    assert(write_file(p_c2_c[..], "fn c2_fc() -> i64 { return 30; }\n"));
    assert(write_file(p_c2_m[..], "import std;\nimport c2_a;\nimport c2_b;\nimport c2_c;\nfn main() { print(c2_fa() + c2_fb() + c2_fc()); }\n"));
    var c2_o1: u8[>..] = []; var c2_e1: u8[>..] = [];
    let c2_r1 = proc::run_args([g_s, "run", "--cache", "--stats", p_c2_m[..]], c2_o1, c2_e1, "", env_s);
    var c2_o2: u8[>..] = []; var c2_e2: u8[>..] = [];
    let c2_r2 = proc::run_args([g_s, "run", "--cache", "--stats", p_c2_m[..]], c2_o2, c2_e2, "", env_s);
    assert(write_file(p_c2_c[..], "fn c2_fc() -> i64 { return 99; }\n"));
    var c2_o3: u8[>..] = []; var c2_e3: u8[>..] = [];
    let c2_r3 = proc::run_args([g_s, "run", "--cache", "--stats", p_c2_m[..]], c2_o3, c2_e3, "", env_s);
    let c2_warm_hit = find(c2_e1[..], "built ") >= 0 && find(c2_e2[..], "built ") < 0 && find(c2_e3[..], "built ") >= 0;
    test::check(t, "C2_sharded_script3_cas_hit_and_invalidation",
                c2_r1 == 0 && c2_r2 == 0 && c2_r3 == 0 && c2_warm_hit &&
                find(c2_o1[..], "60") >= 0 && find(c2_o2[..], "60") >= 0 && find(c2_o3[..], "129") >= 0,
                str("o1=", c2_o1[..], " o2=", c2_o2[..], " o3=", c2_o3[..], " e1=", c2_e1[..], " e2=", c2_e2[..], " e3=", c2_e3[..])[..]);

    // ---- (C3) `B_BAKED` `#run` shaderblob CAS invalidation via imported helper (root `c3_baked.goose` unchanged!) ----
    let p_c3_mod = fs::join(wdir, "c3_mod.goose");
    let p_c3 = fs::join(wdir, "c3_baked.goose");
    assert(write_file(p_c3_mod[..], "pure fn c3_seed() -> i64 = 7\n"));
    assert(write_file(p_c3[..], """
import std;
import c3_mod;
struct C3Cfg { v: i64 = #run { c3_seed() * 6 } }
fn main() { let c = C3Cfg {}; assert(c.v == 42); print(c.v); }
"""));
    var c3_o1: u8[>..] = []; var c3_e1: u8[>..] = [];
    let c3_r1 = proc::run_args([g_s, "run", "--cache", p_c3[..]], c3_o1, c3_e1, "", env_s);
    var c3_t1o: u8[>..] = []; var c3_t1e: u8[>..] = [];
    let c3_t1 = proc::run_args([g_s, "test", "--stats", p_c3[..]], c3_t1o, c3_t1e, "", env_s);
    var c3_t1b_o: u8[>..] = []; var c3_t1b_e: u8[>..] = [];
    let c3_t1b = proc::run_args([g_s, "test", "--stats", p_c3[..]], c3_t1b_o, c3_t1b_e, "", env_s);
    // Mutate ONLY `c3_mod.goose` (`c3_baked.goose` stays byte-identical -> isolates baked blob & import CAS invalidation!)
    assert(write_file(p_c3_mod[..], "pure fn c3_seed() -> i64 = 9\n"));
    var c3_o2: u8[>..] = []; var c3_e2: u8[>..] = [];
    let c3_r2 = proc::run_args([g_s, "run", "--cache", p_c3[..]], c3_o2, c3_e2, "", env_s);
    var c3_t2o: u8[>..] = []; var c3_t2e: u8[>..] = [];
    let c3_t2 = proc::run_args([g_s, "test", p_c3[..]], c3_t2o, c3_t2e, "", env_s);
    test::check(t, "C3_baked_shaderblob_cas_invalidation_run_and_test",
                c3_r1 == 0 && find(c3_o1[..], "42") >= 0 && c3_t1 == 0 && c3_t1b == 0 &&
                find(c3_t1b_e[..], "test_pass2") >= 0 && c3_r2 != 0 && c3_t2 != 0,
                str("r1=", c3_r1, " t1=", c3_t1, " t1b=", c3_t1b, " t1be=", c3_t1b_e[..], " r2=", c3_r2, " t2=", c3_t2)[..]);

    let rc = test::finish(t, "cas_soundness_fuzz");
    let _ = fs::remove_tree(wdir);
    if rc != 0 { exit(rc); }
}
