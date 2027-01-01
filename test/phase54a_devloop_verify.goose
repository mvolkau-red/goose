// Phase 54A (`54A-0B-DEVLOOP-FAST`) Verification Suite:
//   T1: Sound `bce_scope` contract & sealed-invariant seeding (positive pass + negative contract/invariant rejection!)
//   T2: Single-file virtual overlay `--overlay REL=PATH` (stdlib, package, user file, #import_file, zero stale cache, fail-closed)
//   T3: `goose sdlc mutate` consumes `--overlay` cleanly (zero stdlib/package copy)
//   T4: Multi-file `goose query unslop f1 f2 ...` (JSON + text + shared-import dedup + `--fail-on-proven`)
//   T5: Self-tool dogfood parity: `ggrep -E` / `--extended-regexp` / `-FE` + `gjq` `"\(...)"` string interpolation & `+`
import std, os, fs, proc, json;

fn pass(name: const u8[:]) { print("PASS: ", name); }

fn resolve_test_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if file_exists("build_win_fast/goose.exe") { out.append("build_win_fast/goose.exe"); return; }
    if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
    if file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn t1_sound_bce_scope_seeding(gbin: const u8[:], tmp: const u8[:]) {
    var d: u8[>..] = []; fs::join(d, tmp, "t1_bce");
    let _ = fs::make_dirs(d[..]);

    // 1. Valid `requires`/`ensures` + `sealed struct invariant` passes plain `goose check`!
    var ok_f: u8[>..] = []; fs::join(ok_f, d[..], "ok_contracts.goose");
    assert(write_file(ok_f[..],
        "import std;\nsealed struct Pos invariant self.v > 0 { v: i64 = 1 }\nfn mk_pos(x: i64) -> Pos requires x > 0 ensures result.v > 0 { return Pos { v: x }; }\nfn main() { let p = mk_pos(7); assert(p.v == 7); }\n"));
    let r_ok = proc::run([gbin, "check", ok_f[..]], "", "", 60000);
    assert(r_ok.code == 0);

    // 2. Violated `requires` at caller site MUST STILL FAIL under scoped BCE (`use_bce_scope`)!
    var bad_req: u8[>..] = []; fs::join(bad_req, d[..], "bad_req.goose");
    assert(write_file(bad_req[..],
        "import std;\nfn need_pos(x: i64) -> i64 requires x > 0 ensures result > 0 { return x; }\nfn main() { let _ = need_pos(0); }\n"));
    let r_breq = proc::run([gbin, "check", bad_req[..]], "", "", 60000);
    assert(r_breq.code != 0);

    // 3. `checkfree` + `requires` bounds proof PASSES, while unproved `checkfree` index FAILS under plain `goose check` with scoped BCE!
    var cf_ok: u8[>..] = []; fs::join(cf_ok, d[..], "cf_ok.goose");
    assert(write_file(cf_ok[..],
        "import std;\ncheckfree fn get_ok(s: const i64[:], i: i64) -> i64 requires i >= 0 && i < s.len { return s[i]; }\nfn main() { let a: i64[2] = [10, 20]; assert(get_ok(a[..], 1) == 20); }\n"));
    let r_cfok = proc::run([gbin, "check", cf_ok[..]], "", "", 60000);
    assert(r_cfok.code == 0);

    var cf_bad: u8[>..] = []; fs::join(cf_bad, d[..], "cf_bad.goose");
    assert(write_file(cf_bad[..],
        "import std;\ncheckfree fn get_bad(s: const i64[:], i: i64) -> i64 requires i >= 0 { return s[i]; }\nfn main() { let a: i64[2] = [10, 20]; let _ = get_bad(a[..], 5); }\n"));
    let r_cfbad = proc::run([gbin, "check", cf_bad[..]], "", "", 60000);
    assert(r_cfbad.code != 0);

    // 4. Violated `ensures` FAILS under `--contracts=prove`!
    var bad_ens: u8[>..] = []; fs::join(bad_ens, d[..], "bad_ens.goose");
    assert(write_file(bad_ens[..],
        "import std;\nfn bad_post(x: i64) -> i64 requires x >= 0 ensures result > x { return x; }\nfn main() { let _ = bad_post(1); }\n"));
    let r_bens = proc::run([gbin, "check", "--contracts=prove", bad_ens[..]], "", "", 60000);
    assert(r_bens.code != 0);

    // 5. Violated `sealed struct invariant` FAILS under plain `goose check` with scoped BCE!
    var bad_inv: u8[>..] = []; fs::join(bad_inv, d[..], "bad_inv.goose");
    assert(write_file(bad_inv[..],
        "import std;\nsealed struct Pos invariant self.v > 0 { v: i64 = 1 }\nfn bad_mk(x: i64) -> Pos { return Pos { v: x }; }\nfn main() { let _ = bad_mk(-5); }\n"));
    let r_binv = proc::run([gbin, "check", bad_inv[..]], "", "", 60000);
    assert(r_binv.code != 0);

    // 6. Violated loop `invariant` FAILS under `--contracts=prove`!
    var bad_loop: u8[>..] = []; fs::join(bad_loop, d[..], "bad_loop.goose");
    assert(write_file(bad_loop[..],
        "import std;\nfn bad_l(n: i64) -> i64 requires n >= 0 { var s: i64 = 0; for i in 0..n { invariant s > 0; s += i; } return s; }\nfn main() { let _ = bad_l(3); }\n"));
    let r_bloop = proc::run([gbin, "check", "--contracts=prove", bad_loop[..]], "", "", 60000);
    assert(r_bloop.code != 0);

    // 7. Violated `extern fn` `requires` MUST STILL FAIL under plain `goose check` (proves bodyless externs enter bce_scope!).
    var bad_ext: u8[>..] = []; fs::join(bad_ext, d[..], "bad_ext.goose");
    assert(write_file(bad_ext[..],
        "extern \"C\" { fn c_pos(x: i64) -> i64 requires x > 0; }\nfn main() { let _ = c_pos(0); }\n"));
    let r_bext = proc::run([gbin, "check", bad_ext[..]], "", "", 60000);
    assert(r_bext.code != 0);

    // 8. Real BCE scope shrink: uncontracted non-inlined `heavy_loop` MUST be skipped under `goose check --stats` (`0/0` index checks),
    //    while `--verdict --stats` runs full BCE (`3/3` index checks)!
    var sc_f: u8[>..] = []; fs::join(sc_f, d[..], "bce_shrink.goose");
    assert(write_file(sc_f[..],
        "fn add_pos(x: i64) -> i64 requires x > 0 && x < 1000 ensures result > 0 { return x + 1; }\nrecursive fn heavy_loop(a: const i64[:], k: i64) -> i64 { if k <= 0 { return 0; } var s: i64 = 0; for i in 0..a.len { s += a[i]; } for i in 0..a.len { s += a[i]; } for i in 0..a.len { s += a[i]; } return s + heavy_loop(a, k - 1); }\nrecursive fn run_c(k: i64) -> i64 { if k <= 0 { return 0; } return add_pos(k) + run_c(k - 1); }\nfn main() { let a = [1, 2, 3, 4]; assert(heavy_loop(a[..], 1) == 30 && run_c(3) == 9); }\n"));
    let r_sc_fast = proc::run([gbin, "check", "--stats", sc_f[..]], "", "", 60000);
    assert(r_sc_fast.code == 0 && (find_bytes(r_sc_fast.out[..], "elided 0/0 index") >= 0 || find_bytes(r_sc_fast.err[..], "elided 0/0 index") >= 0));
    let r_sc_full = proc::run([gbin, "check", "--verdict", "--stats", sc_f[..]], "", "", 60000);
    assert(r_sc_full.code == 0 && (find_bytes(r_sc_full.out[..], "elided 3/3 index") >= 0 || find_bytes(r_sc_full.err[..], "elided 3/3 index") >= 0));

    // 9. Real 2-hop non-inlined callee chain from a `checkfree` fn passes without spurious opaque false-FAIL!
    var hop_f: u8[>..] = []; fs::join(hop_f, d[..], "cf_2hop.goose");
    assert(write_file(hop_f[..],
        "import std, bits;\nrecursive fn hop1(bf: const bits::BinaryFuse8&, x: u64, d: i64) -> i64 { if d <= 0 { return if bits::bf8_contains(bf, x) { 1 } else { 0 }; } return hop1(bf, x ^ 1, d - 1); }\ncheckfree fn cf_hop(s: const i64[:], i: i64, bf: const bits::BinaryFuse8&, x: u64) -> i64 requires i >= 0 && i < s.len { let h = hop1(bf, x, 1); return s[i] + h; }\nfn main() { var bf = bits::BinaryFuse8 {}; let ks: u64[2] = [7, 11]; assert(bits::bf8_build(bf, ks[..])); let a: i64[2] = [10, 20]; assert(cf_hop(a[..], 1, bf, 7) >= 20); }\n"));
    let r_hop = proc::run([gbin, "check", hop_f[..]], "", "", 60000);
    assert(r_hop.code == 0);

    pass("t1_sound_bce_scope_seeding");
}

fn t2_virtual_overlay(gbin: const u8[:], tmp: const u8[:]) {
    var d: u8[>..] = []; fs::join(d, tmp, "t2_ov");
    let _ = fs::make_dirs(d[..]);

    // 1. `goose run --help` advertises `--overlay` (probed by `tools/sdlc_verify.goose`!).
    let r_h = proc::run([gbin, "run", "--help"], "", "", 15000);
    assert(r_h.code == 0 && (find_bytes(r_h.out[..], "--overlay") >= 0 || find_bytes(r_h.err[..], "--overlay") >= 0));

    // 2. Overlay an imported local module in-memory (with `--cache`, disk untouched, zero stale cache!).
    var mod_f: u8[>..] = []; fs::join(mod_f, d[..], "ov_mod.goose");
    var main_f: u8[>..] = []; fs::join(main_f, d[..], "ov_main.goose");
    var repl_f: u8[>..] = []; fs::join(repl_f, d[..], "ov_mod_repl.goose");
    assert(write_file(mod_f[..], "fn magic() -> i64 { return 11; }\n"));
    assert(write_file(main_f[..], "import ov_mod;\nfn main() { print(\"VAL=\", magic()); }\n"));
    assert(write_file(repl_f[..], "fn magic() -> i64 { return 77; }\n"));

    let r_orig = proc::run([gbin, "run", "--cache", "--no-z3", "--no-bce", main_f[..]], "", "", 60000);
    assert(r_orig.code == 0 && find_bytes(r_orig.out[..], "VAL=11") >= 0);

    var ov_arg: u8[>..] = [];
    format(ov_arg, mod_f[..], "=", repl_f[..]);
    let r_ov = proc::run([gbin, "run", "--cache", "--no-z3", "--no-bce", "--overlay", ov_arg[..], main_f[..]], "", "", 60000);
    assert(r_ov.code == 0 && find_bytes(r_ov.out[..], "VAL=77") >= 0);

    // 2b. Overlay `#import_file` target in-memory (both top-level & `#run` comptime `embed_file`!)
    var imf_data: u8[>..] = []; fs::join(imf_data, d[..], "imf.txt");
    var imf_repl: u8[>..] = []; fs::join(imf_repl, d[..], "imf_repl.txt");
    var imf_main: u8[>..] = []; fs::join(imf_main, d[..], "imf_main.goose");
    assert(write_file(imf_data[..], "DISK_DATA"));
    assert(write_file(imf_repl[..], "OV_DATA"));
    assert(write_file(imf_main[..], "#import_file \"imf.txt\" as RAW_BYTES;\nfn main() { print(\"IMF=\", RAW_BYTES); }\n"));
    var imf_ov: u8[>..] = []; format(imf_ov, imf_data[..], "=", imf_repl[..]);
    let r_imf = proc::run([gbin, "run", "--no-z3", "--no-bce", "--overlay", imf_ov[..], imf_main[..]], "", "", 60000);
    assert(r_imf.code == 0 && find_bytes(r_imf.out[..], "IMF=OV_DATA") >= 0);

    var ct_gen: u8[>..] = []; fs::join(ct_gen, d[..], "ct_gen.goose");
    var ct_main: u8[>..] = []; fs::join(ct_main, d[..], "ct_imf_main.goose");
    assert(write_file(ct_gen[..],
        "import std, comptime;\nfn gen_len(b: const u8[:]) { var s: u8[>..] = []; format(s, \"const CT_LEN: i64 = \", b.len, \";\\n\"); emit(s[..]); }\n"));
    assert(write_file(ct_main[..],
        "import ct_gen;\n#import_file \"imf.txt\" as ct_data;\n#insert #run gen_len(ct_data);\nfn main() { print(\"CT=\", CT_LEN); }\n"));
    let r_ct_disk = proc::run([gbin, "run", "--no-z3", "--no-bce", ct_main[..]], "", "", 60000);
    assert(r_ct_disk.code == 0 && find_bytes(r_ct_disk.out[..], "CT=9") >= 0);
    let r_ct_ov = proc::run([gbin, "run", "--no-z3", "--no-bce", "--overlay", imf_ov[..], ct_main[..]], "", "", 60000);
    assert(r_ct_ov.code == 0 && find_bytes(r_ct_ov.out[..], "CT=7") >= 0);

    // 3. Overlay a real stdlib file (`stdlib/bits.goose`) via relative `stdlib/...` path!
    var std_main: u8[>..] = []; fs::join(std_main, d[..], "ov_std.goose");
    var std_repl: u8[>..] = []; fs::join(std_repl, d[..], "bits_repl.goose");
    assert(write_file(std_main[..], "import std, bits;\nfn main() { print(\"MIX=\", bits::bf_mix64(1 as u64)); }\n"));
    let r_std0 = proc::run([gbin, "run", "--no-z3", "--no-bce", std_main[..]], "", "", 60000);
    assert(r_std0.code == 0 && find_bytes(r_std0.out[..], "MIX=99") < 0);
    assert(write_file(std_repl[..], "namespace bits;\npure fn bf_mix64(x0: u64) -> u64 { let _ = x0; return 99; }\n"));
    var std_ov: u8[>..] = [];
    format(std_ov, "stdlib/bits.goose=", std_repl[..]);
    let r_std1 = proc::run([gbin, "run", "--no-z3", "--no-bce", "--overlay", std_ov[..], std_main[..]], "", "", 60000);
    assert(r_std1.code == 0 && find_bytes(r_std1.out[..], "MIX=99") >= 0);

    // 4. Fail-closed on malformed `--overlay` or nonexistent replacement file!
    let r_bad1 = proc::run([gbin, "check", "--overlay", "no_equals_here", main_f[..]], "", "", 15000);
    assert(r_bad1.code != 0);
    let r_bad2 = proc::run([gbin, "check", "--overlay", "stdlib/bits.goose=does_not_exist_99999.goose", main_f[..]], "", "", 15000);
    assert(r_bad2.code != 0);

    // 5. Real `tools/sdlc_verify.goose mutate` on `stdlib/bits.goose` using `--overlay` (zero stdlib copy!).
    var m_tgt: u8[>..] = []; fs::join(m_tgt, d[..], "bits_check.goose");
    assert(write_file(m_tgt[..], "import bits;\nfn main() { assert(bits::bf_mix64(1 as u64) != 99); }\n"));
    var m_spec: u8[>..] = []; fs::join(m_spec, d[..], "bits_mut.json");
    var sj: u8[>..] = [];
    sj.append("{\"mutants\":[{\"id\":\"M_OV_BITS\",\"file\":\"stdlib/bits.goose\",\"target\":");
    json::format_string(sj, m_tgt[..]);
    sj.append(",\"find\":\"return x ^ (x >> 31);\",\"replace\":\"return 99;\"}]}");
    assert(write_file(m_spec[..], sj[..]));
    let r_mut = proc::run([gbin, "run", "--cache", "--no-z3", "tools/sdlc_verify.goose", "--", "mutate",
                           str("--spec=", m_spec[..])[..], str("--friction-root=", d[..])[..], "--jobs=1", "--format=json"], "", "", 90000);
    assert(r_mut.code == 0 && find_bytes(r_mut.out[..], "\"killed\":1") >= 0 &&
           find_bytes(r_mut.out[..], "\"bad_spec\":0") >= 0 && find_bytes(r_mut.out[..], "\"overlay\":true") >= 0);

    pass("t2_virtual_overlay");
}

fn t3_multifile_query_unslop(gbin: const u8[:], tmp: const u8[:]) {
    var d: u8[>..] = []; fs::join(d, tmp, "t3_unslop");
    let _ = fs::make_dirs(d[..]);

    var f1: u8[>..] = []; fs::join(f1, d[..], "u_clean.goose");
    var f2: u8[>..] = []; fs::join(f2, d[..], "u_slop.goose");
    assert(write_file(f1[..], "fn main() { print(1); }\n"));
    // Unused import `math` triggers exactly 1 proven_lossless U4 finding!
    assert(write_file(f2[..], "import math;\nfn main() { print(2); }\n"));

    // Multi-file JSON returns ONE valid JSON document with `proven == 1` and fails under `--fail-on-proven`!
    let r_j = proc::run([gbin, "query", "unslop", f1[..], f2[..], "--format=json"], "", "", 60000);
    assert(r_j.code == 0 && find_bytes(r_j.out[..], "\"schema\":\"gfork.unslop.v1\"") >= 0 &&
           find_bytes(r_j.out[..], "\"proven\":1") >= 0);

    let r_fp = proc::run([gbin, "query", "unslop", f1[..], f2[..], "--fail-on-proven", "--format=json"], "", "", 60000);
    assert(r_fp.code != 0 && find_bytes(r_fp.out[..], "\"proven\":1") >= 0);

    // Passing `f2` twice AND `--format=text` deduplicates identical findings (`proven == 1`, NOT 2)!
    let r_dup = proc::run([gbin, "query", "unslop", f2[..], f2[..], "--format=json"], "", "", 60000);
    assert(r_dup.code == 0 && find_bytes(r_dup.out[..], "\"proven\":1") >= 0);
    let r_txt = proc::run([gbin, "query", "unslop", f1[..], f2[..], "--format=text"], "", "", 60000);
    assert(r_txt.code == 0 && find_bytes(r_txt.out[..], "1 finding(s)") >= 0);

    pass("t3_multifile_query_unslop");
}

fn t4_ggrep_e_and_gjq_interp(gbin: const u8[:], tmp: const u8[:]) {
    var d: u8[>..] = []; fs::join(d, tmp, "t4_cli");
    let _ = fs::make_dirs(d[..]);
    let exe_ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };
    var gg_bin: u8[>..] = []; format(gg_bin, d[..], "/ggrep_t4", exe_ext);
    var gj_bin: u8[>..] = []; format(gj_bin, d[..], "/gjq_t4", exe_ext);
    let bg1 = proc::run([gbin, "build", "-O0", "--no-z3", "--no-bce", "tools/cli/ggrep.goose", "-o", gg_bin[..]], "", "", 90000);
    assert(bg1.code == 0);
    let bg2 = proc::run([gbin, "build", "-O0", "--no-z3", "--no-bce", "tools/cli/gjq.goose", "-o", gj_bin[..]], "", "", 90000);
    assert(bg2.code == 0);

    let gg_s: const u8[:] = gg_bin[..];
    let gj_s: const u8[:] = gj_bin[..];

    // 1. `ggrep -E` / `--extended-regexp` / `-FE` (last-flag-wins)
    var gf: u8[>..] = []; fs::join(gf, d[..], "sample.txt");
    assert(write_file(gf[..], "alpha 123\nbeta 456\ngamma (a|b)\n"));
    let r_e1 = proc::run([gg_s, "-E", "alpha|beta", gf[..]], "", "", 30000);
    assert(r_e1.code == 0 && find_bytes(r_e1.out[..], "alpha 123") >= 0 &&
           find_bytes(r_e1.out[..], "beta 456") >= 0 && find_bytes(r_e1.out[..], "gamma") < 0);

    let r_e2 = proc::run([gg_s, "-F", "--extended-regexp", "alpha|beta", gf[..]], "", "", 30000);
    assert(r_e2.code == 0 && find_bytes(r_e2.out[..], "alpha 123") >= 0 && find_bytes(r_e2.out[..], "beta 456") >= 0);

    let r_ef = proc::run([gg_s, "-EF", "(a|b)", gf[..]], "", "", 30000);
    assert(r_ef.code == 0 && find_bytes(r_ef.out[..], "gamma (a|b)") >= 0 && find_bytes(r_ef.out[..], "alpha") < 0);

    let r_fe = proc::run([gg_s, "-FE", "alpha|beta", gf[..]], "", "", 30000);
    assert(r_fe.code == 0 && find_bytes(r_fe.out[..], "alpha 123") >= 0 && find_bytes(r_fe.out[..], "beta 456") >= 0);

    // 2. `gjq` string `+` and `"\(...)"` interpolation (bare, escaped `\\\`, adjacent, nested, multi-output, keys, empty, malformed)
    var jf: u8[>..] = []; fs::join(jf, d[..], "in.json");
    assert(write_file(jf[..], "{\"id\":\"T1\",\"n\":42,\"ok\":true,\"miss\":null}\n"));
    let r_j1 = proc::run([gj_s, "-r", "\"id=\\(.id) n=\\(.n + 1) ok=\\(.ok) fb=\\(.miss // \"none\") esc=\\\\(.id)\"", jf[..]],
                         "", "", 30000);
    assert(r_j1.code == 0 && trim(r_j1.out[..]) == "id=T1 n=43 ok=true fb=none esc=\\(.id)");

    let r_j1b = proc::run([gj_s, "-r", "\"\\(.id)\"", jf[..]], "", "", 30000);
    assert(r_j1b.code == 0 && trim(r_j1b.out[..]) == "T1");
    let r_j1c = proc::run([gj_s, "-r", "\"\\\\\\(.id)\\(.n)\"", jf[..]], "", "", 30000);
    assert(r_j1c.code == 0 && trim(r_j1c.out[..]) == "\\T142");
    let r_j1d = proc::run([gj_s, "-r", "\"\\(\"hi \\(.id)\")\"", jf[..]], "", "", 30000);
    assert(r_j1d.code == 0 && trim(r_j1d.out[..]) == "hi T1");
    let r_j1e = proc::run([gj_s, "-r", "\"a\\(1,2)b\"", jf[..]], "", "", 30000);
    assert(r_j1e.code == 0 && find_bytes(r_j1e.out[..], "a1b") >= 0 && find_bytes(r_j1e.out[..], "a2b") >= 0);

    // Interpolated object keys + string `+`!
    let r_j2 = proc::run([gj_s, "-c", "{\"k_\\(.id)\": (.id + \"_\" + (.n | tostring))}", jf[..]],
                         "", "", 30000);
    assert(r_j2.code == 0 && trim(r_j2.out[..]) == "{\"k_T1\":\"T1_42\"}");

    // `empty` inside interpolation produces 0 outputs; malformed `\(` fails closed (exit != 0)!
    let r_j3 = proc::run([gj_s, "-r", "\"x\\(empty)y\"", jf[..]], "", "", 30000);
    assert(r_j3.code == 0 && trim(r_j3.out[..]).len == 0);
    let r_jbad1 = proc::run([gj_s, "-r", "\"\\(.id\"", jf[..]], "", "", 30000);
    let r_jbad2 = proc::run([gj_s, "-r", "\"\\()\"", jf[..]], "", "", 30000);
    assert(r_jbad1.code != 0 && r_jbad2.code != 0);

    pass("t4_ggrep_e_and_gjq_interp");
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_test_goose(gbin);
    var tmp: u8[>..] = [];
    format(tmp, temp_dir(), "/gfork_p54a_devloop_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }

    t1_sound_bce_scope_seeding(gbin[..], tmp[..]);
    t2_virtual_overlay(gbin[..], tmp[..]);
    t3_multifile_query_unslop(gbin[..], tmp[..]);
    t4_ggrep_e_and_gjq_interp(gbin[..], tmp[..]);
    print("ALL 4/4 54A-0B-DEVLOOP-FAST CHECKS PASSED!");
}
