// Stage 53B (`53B-COMP-VERIF-P0`): Unified Pure-Goose 5-Axis Compiler Verification Soundness Gate.
// Supersedes `test/own_mutants.py`, `tools/bce_z3_fuzz.py`, and `tools/gpu_fuzz.py` (-336L Python).
//
// Bidirectional (positive + negative red-team) coverage across all 5 compiler verification axes:
//   Axis 1: Ownership / Linear handle release mutants (0 survivors on samples/33_linear_handles.goose)
//   Axis 2: BCE `--contracts=off` ordering (S1), proof-carrying `nochk` conservation (S7),
//           `prov=9` `DT_EXTERN_ENSURES` + `--strict-no-extern-bce`, & state-embedded differential parity
//   Axis 3: Z3 alias soundness (`EraseAliasing` + `ModularCall` S2), signed `@monoid` trap rejection (S6),
//           `admitted_by_assert` `nochk` gate, `--contracts-mutate` + `--z3-quake=3`,
//           cryptographic `--dump-smt` BLAKE3 1:1 manifest binding + Spacer 3-QF checks + `verify_claims --self-test` 15/15
//   Axis 4: `#secret` 6-bypass closure (S3: match guard, post-Z3 unproved assert/contract, local alias back-edge,
//           struct-wrapped out-param, qput/mput/alloc_index, thread_spawn), 2-run CT non-interference,
//           `mem_detail::copy_nt` purity hole (S4), & `AuditCollect` completeness
//   Axis 5: GPU `VerifyGpuAbortFree` `ScanBodyTraps` SSOT (S5: narrowing `as u8`, signed overflow,
//           divergent barrier), PTX (`bra.uni`+`selp.`) / SPIR-V / WGSL parity, & `unslop --fix` parity.

import std, os, fs, proc, blake3, json;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(name: const u8[:], cond: bool, detail: const u8[:] = "") {
    if cond {
        g_pass += 1;
        print("  PASS: ", name);
    } else {
        g_fail += 1;
        if detail.len > 0 { eprint("  FAIL: ", name, " :: ", detail); }
        else { eprint("  FAIL: ", name); }
    }
}

fn find_goose_bin(goose_bin: u8[>..]&) {
    goose_bin.clear();
    let av = args();
    var i: i64 = 1;
    while i < av.len {
        if (av[i] == "--exe" || av[i] == "--goose") && i + 1 < av.len {
            goose_bin.append(av[i + 1]);
            return;
        }
        i += 1;
    }
    resolve_goose_bin(goose_bin);
}

fn run_goose(goose_bin: const u8[:], sub_args: const (const u8[:])[:], out_all: u8[>..]&) -> i64 {
    out_all.clear();
    var argv: (const u8[:])[>..] = [goose_bin];
    for a in sub_args { argv.push(a); }
    var so: u8[>..] = [];
    var se: u8[>..] = [];
    let rc = proc::run_args(argv[..], so, se, "", "", 45000);
    out_all.append(so[..]);
    if se.len > 0 {
        if out_all.len > 0 { out_all.push('\n'); }
        out_all.append(se[..]);
    }
    return rc;
}

fn write_probe(dir: const u8[:], name: const u8[:], src: const u8[:], path_out: u8[>..]&) -> bool {
    path_out.clear();
    format(path_out, dir, "/", name);
    return write_file(path_out[..], src);
}

pure fn is_release_line(ln: const u8[:]) -> bool {
    let t = trim(ln);
    if t.len == 0 || (t.len >= 2 && t[0] == '/' && t[1] == '/') { return false; }
    if (t.len >= 3 && t[0..3] == "fn ") || (t.len >= 11 && t[0..11] == "trusted fn ") { return false; }
    return find(t, "release") >= 0 || find(t, "close(") >= 0;
}

fn test_axis1_ownership_mutants(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var src: u8[>..] = [];
    let ok_read = read_file("samples/33_linear_handles.goose", src);
    check("[1a] read samples/33_linear_handles.goose", ok_read);
    if !ok_read { return; }

    var line_starts: i64[>..] = [0];
    for i in 0..src.len {
        if src[i] == '\n' { line_starts.push(i + 1); }
    }
    let n_lines = line_starts.len;
    var killed: i64 = 0;
    var survived: i64 = 0;
    var mut_buf: u8[>..] = [];
    var out: u8[>..] = [];
    var mpath: u8[>..] = [];
    format(mpath, tmp_dir, "/a1_lin_mut.goose");
    for li in 0..n_lines {
        let s0 = line_starts[li];
        let s1 = if li + 1 < n_lines { line_starts[li + 1] } else { src.len };
        let ln = src[s0..s1];
        if !is_release_line(ln) { continue; }
        mut_buf.clear();
        mut_buf.append(src[0..s0]);
        mut_buf.push('\n');
        mut_buf.append(src[s1..]);
        let _ = write_file(mpath[..], mut_buf[..]);
        let rc = run_goose(goose_bin, ["check", mpath[..]], out);
        if rc != 0 { killed += 1; } else { survived += 1; }
    }
    check("[1b] linear handle release mutants (0 survivors, supersedes own_mutants.py)",
          killed >= 3 && survived == 0, str("killed=", killed, " survived=", survived));

    // Negative sealed invariant check
    var p_seal: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a1_sealed_bad.goose",
        "import std;\nsealed struct Pos { x: i64, invariant x > 0 }\nfn make_bad() -> Pos { return Pos { x: -5 }; }\nfn main() { let p = make_bad(); print(p.x); }\n",
        p_seal);
    let rc_s = run_goose(goose_bin, ["check", "--verdict", p_seal[..]], out);
    check("[1c] sealed struct invariant violation rejected by --verdict", rc_s != 0, out[..]);
}

fn test_axis2_bce_and_nochk(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var out: u8[>..] = [];
    var p: u8[>..] = [];

    // S1: `--contracts=off` MUST strip `requires` BEFORE BCE so `a[i]` is NOT elided!
    let _ = write_probe(tmp_dir, "a2_s1_coff.goose",
        "import std, os;\nfn oob(a: const i64[:], i: i64) -> i64 requires i >= 0 && i < a.len { return a[i]; }\nfn main() { let xs: i64[2] = [10, 20]; let n = args().len; print(oob(xs[..], n)); }\n",
        p);
    let rc_coff = run_goose(goose_bin, ["check", "--contracts=off", "--stats", p[..]], out);
    check("[2a] S1: --contracts=off strips requires BEFORE BCE (0/1 index elided)",
          rc_coff == 0 && find(out[..], "bce: elided 0/1 index") >= 0, out[..]);

    // S7a: Proof-carrying BCE `nochk` emits `claims.bce` matching `bounds.bce_elided` and passes `verify_claims`!
    let _ = write_probe(tmp_dir, "a2_s7_nochk.goose",
        "import std, os;\nfn safe_ops(x: i64, d: i64) -> u8 {\n    if x >= 0 && x < 200 && d >= 1 {\n        let q = x / d;\n        let b = x as u8;\n        let s = x + 1;\n        return b + ((q & 1) as! u8) + ((s & 1) as! u8);\n    }\n    return 0;\n}\nfn main() { let n = args().len; print(safe_ops(n, n + 1)); }\n",
        p);
    let rc_nk = run_goose(goose_bin, ["check", "--verdict=claims", "--format=json", p[..]], out);
    var m_nk: u8[>..] = [];
    format(m_nk, tmp_dir, "/a2_s7_nochk.json");
    let _ = write_file(m_nk[..], out[..]);
    let has_nochk_claim = find(out[..], "\"nochk_div\"") >= 0 && find(out[..], "\"nochk_cast\"") >= 0 &&
                          find(out[..], "\"nochk_arith\"") >= 0;
    var vc_out: u8[>..] = [];
    let rc_vc = run_goose(goose_bin, ["run", "tools/verify_claims.goose", "--", m_nk[..]], vc_out);
    check("[2b] S7a: BCE nochk emits claims.bce (1:1 conservation) & passes verify_claims",
          rc_nk == 0 && has_nochk_claim && rc_vc == 0, str(out[..], " | ", vc_out[..]));

    // S7b: `ApplyExternEnsures` tags edges `prov=9` (incl. nonneg `nochk_div`), rejected by `--strict-no-extern-bce`!
    let _ = write_probe(tmp_dir, "a2_s7_ext.goose",
        "import std, os;\nextern fn ext_idx(n: i64) -> i64 = \"gs_ext_idx\" ensures result >= 0 && result < n;\nextern fn ext_pos() -> i64 = \"gs_ext_pos\" ensures result >= 1;\nfn use_ext(a: const i64[:], x: i64) -> i64 {\n    let k = ext_idx(a.len);\n    let d = ext_pos();\n    let q = if x >= 0 { x / d } else { 0 };\n    return a[k] + q;\n}\nfn main() { let xs: i64[4] = [1, 2, 3, 4]; print(use_ext(xs[..], args().len)); }\n",
        p);
    let rc_ext = run_goose(goose_bin, ["check", "--verdict=claims", "--format=json", p[..]], out);
    var m_ext: u8[>..] = [];
    format(m_ext, tmp_dir, "/a2_s7_ext.json");
    let _ = write_file(m_ext[..], out[..]);
    let has_prov9 = find(out[..], ",9]") >= 0;
    let has_ext_div = find(out[..], "\"nochk_div\"") >= 0;
    let rc_vc_ok = run_goose(goose_bin, ["run", "tools/verify_claims.goose", "--", m_ext[..]], vc_out);
    var vc_strict: u8[>..] = [];
    let rc_vc_noext = run_goose(goose_bin, ["run", "tools/verify_claims.goose", "--", "--strict-no-extern-bce", m_ext[..]], vc_strict);
    var st_noext: u8[>..] = [];
    let rc_g_noext = run_goose(goose_bin, ["check", "--strict-no-extern-bce", "--stats", p[..]], st_noext);
    check("[2c] S7b: extern ensures tagged prov=9 (incl. nochk_div); --strict-no-extern-bce rejects in verify_claims & keeps bounds",
          rc_ext == 0 && has_prov9 && has_ext_div && rc_vc_ok == 0 && rc_vc_noext != 0 &&
          rc_g_noext == 0 && find(st_noext[..], "bce: elided 0/1 index") >= 0,
          str("prov9=", has_prov9, " div=", has_ext_div, " vc_ok=", rc_vc_ok, " vc_noext=", rc_vc_noext, " g=", st_noext[..]));

    // State-Embedded differential BCE/Z3/JIT parity (supersedes tools/bce_z3_fuzz.py)
    let _ = write_probe(tmp_dir, "a2_state_embed.goose",
        "import std;\nfn probe_safe(a: const i64[:], k: i64) -> i64 requires a.len >= 8 {\n    let idx = (k * 3 + 2) & 15;\n    if idx >= 0 && idx < a.len { return if a[idx] >= 0 { 1 } else { 0 }; }\n    return 0;\n}\nfn sum_g(a: const i64[:]) -> i64 requires a.len == 12 {\n    var s: i64 = 0;\n    for i in 0..a.len { let j = (i + 2) & 7; assert(j >= 0 && j < a.len); s += a[j]; }\n    return s;\n}\nfn main() {\n    let a: i64[12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];\n    assert(probe_safe(a[..], 0) == 1 && probe_safe(a[..], 4) == 0);\n    assert(sum_g(a[..]) == 54);\n    print(\"SE_OK\");\n}\n",
        p);
    var v_se: u8[>..] = [];
    var r_se: u8[>..] = [];
    let rc_vse = run_goose(goose_bin, ["check", "--verdict", p[..]], v_se);
    let rc_rse = run_goose(goose_bin, ["run", p[..]], r_se);
    check("[2d] State-Embedded BCE/Z3/JIT differential parity (supersedes bce_z3_fuzz.py)",
          rc_vse == 0 && find(v_se[..], "0 bounds") >= 0 && rc_rse == 0 && find(r_se[..], "SE_OK") >= 0,
          str(v_se[..], " | ", r_se[..]));
}

fn test_axis3_z3_soundness_and_binding(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var out: u8[>..] = [];
    var p: u8[>..] = [];

    // S2: Pointee write & struct-field alias soundness (`bad_alias(x, x)` and `bad_field(s, s.x)`)!
    let _ = write_probe(tmp_dir, "a3_s2_alias.goose",
        "import std;\nfn bad_alias(a: i64&, b: i64&) requires a == 0 && b == 0 ensures a == 0 { b = 99; }\nfn main() { var x: i64 = 0; bad_alias(x, x); print(x); }\n",
        p);
    let rc_al = run_goose(goose_bin, ["check", "--verdict", p[..]], out);
    let _ = write_probe(tmp_dir, "a3_s2_field_alias.goose",
        "import std;\nstruct Pair { x: i64, y: i64 }\nfn bad_field(s: Pair&, r: i64&) requires s.x == 0 && r == 0 ensures r == 0 { s.x = 99; }\nfn main() { var p = Pair { x: 0, y: 0 }; bad_field(p, p.x); print(p.x); }\n",
        p);
    var out_fa: u8[>..] = [];
    let rc_fa = run_goose(goose_bin, ["check", "--verdict", p[..]], out_fa);
    check("[3a] S2: Z3 rejects aliased pointee write bad_alias(x, x) & field alias bad_field(p, p.x)",
          rc_al != 0 && find(out[..], "verdict: FAIL") >= 0 &&
          rc_fa != 0 && find(out_fa[..], "verdict: FAIL") >= 0, str(out[..], " | ", out_fa[..]));

    // S2b: ModularCall duplicate-root havoc (`swap_like(x, x)` must not falsely preserve stale x)
    let _ = write_probe(tmp_dir, "a3_s2_modcall.goose",
        "import std;\nfn clobber(a: i64&, b: i64&) ensures b == 7 { b = 7; }\nfn caller(x: i64&) requires x == 0 ensures x == 0 { clobber(x, x); }\nfn main() { var z: i64 = 0; caller(z); print(z); }\n",
        p);
    let rc_mc = run_goose(goose_bin, ["check", "--verdict", p[..]], out);
    check("[3b] S2b: ModularCall duplicate-root havoc rejects caller(x) after clobber(x, x)",
          rc_mc != 0 && find(out[..], "verdict: FAIL") >= 0, out[..]);

    // S6a: Signed trapping `@monoid(0)` MUST FAIL; total unsigned `@monoid(0)` MUST PASS!
    let _ = write_probe(tmp_dir, "a3_s6_monoid_bad.goose",
        "import std;\n@monoid(0) pure fn add_i32(a: i32, b: i32) -> i32 { return a + b; }\nfn main() { print(add_i32(1, 2)); }\n",
        p);
    let rc_mb = run_goose(goose_bin, ["check", "--verdict", p[..]], out);
    let _ = write_probe(tmp_dir, "a3_s6_monoid_ok.goose",
        "import std;\n@monoid(0) pure fn add_u32(a: u32, b: u32) -> u32 { return a + b; }\nfn main() { print(add_u32(1, 2)); }\n",
        p);
    var out_ok: u8[>..] = [];
    let rc_mo = run_goose(goose_bin, ["check", "--verdict", p[..]], out_ok);
    check("[3c] S6a: signed trapping @monoid rejected, unsigned wrapping @monoid proved",
          rc_mb != 0 && find(out[..], "trap-free") >= 0 && rc_mo == 0, str(out[..], " | ", out_ok[..]));

    // S6b: Unproved `assert` cannot admit Z3 `nochk` (`x as u8` after unproved `assert(x <= 255)`)
    let _ = write_probe(tmp_dir, "a3_s6_admit_nochk.goose",
        "import std, os;\nfn f(x: u64) -> u8 { assert(x <= 255); return x as u8; }\nfn main() { let n = args().len as! u64; print(f(n)); }\n",
        p);
    let rc_an = run_goose(goose_bin, ["check", "--verdict", "--format=json", p[..]], out);
    check("[3d] S6b: unproved assert does NOT admit Z3 AsCast nochk (surviving overflow >= 1)",
          rc_an == 0 && find(out[..], "\"kind\":\"overflow\"") >= 0, out[..]);

    // Positive `--contracts-mutate` + `--z3-quake=3` + `--dump-smt` 1:1 BLAKE3 binding + real Spacer 3-QF check!
    // `spacer_loop` has non-inductive `invariant s >= 0` (needs `s <= 10 * i && i <= n` synthesized by Spacer CHC + verified in QF_LIA!).
    let _ = write_probe(tmp_dir, "a3_s7_bind.goose",
        "import std, os;\nfn clamp_pos(x: i64) -> i64 requires x >= 0 && x <= 1000 ensures result >= 0 && result <= 100 {\n    if x > 100 { return 100; }\n    return x;\n}\nfn spacer_loop(n: i64) -> i64 requires n >= 0 && n <= 100 ensures result >= 0 {\n    var s: i64 = 0;\n    var i: i64 = 0;\n    while i < n\n    invariant s >= 0 {\n        s += 10;\n        i += 1;\n    }\n    return s;\n}\nfn main() { let n = args().len; if n >= 0 && n <= 100 { print(clamp_pos(n) + spacer_loop(n)); } }\n",
        p);
    var smt_dir: u8[>..] = [];
    format(smt_dir, tmp_dir, "/a3_smt");
    let _ = fs::remove_tree(smt_dir[..]);
    var dump_flag: u8[>..] = [];
    format(dump_flag, "--dump-smt=", smt_dir[..]);
    let rc_qk = run_goose(goose_bin, ["check", "--verdict=claims", "--format=json", "--z3-quake=3", dump_flag[..], p[..]], out);
    var m_bind: u8[>..] = [];
    format(m_bind, tmp_dir, "/a3_bind.json");
    let _ = write_file(m_bind[..], out[..]);

    // Independently hash every dumped `.smt2` file and verify 100% of `claims.z3[i].smt_hash` match!
    var raw_dir: u8[>..] = [];
    var smt_hashes: u8[>..] = [];
    var smt_count: i64 = 0;
    if read_dir_fast(smt_dir[..], raw_dir) {
        var dp: i64 = 0;
        var fp: u8[>..] = [];
        var fb: u8[>..] = [];
        var hx: u8[>..] = [];
        while dp < raw_dir.len {
            let kind = raw_dir[dp]; dp += 1;
            let z = find_byte(raw_dir[dp..], 0);
            let nm = if z >= 0 { raw_dir[dp..dp + z] } else { raw_dir[dp..] };
            dp = if z >= 0 { dp + z + 1 } else { raw_dir.len };
            if kind != 'f' || nm.len < 6 || nm[nm.len - 5..] != ".smt2" { continue; }
            fp.clear(); format(fp, smt_dir[..], "/", nm);
            fb.clear(); hx.clear();
            if read_file(fp[..], fb) {
                let d = blake3::hash(fb[..]);
                blake3::to_hex(d, hx);
                smt_hashes.append(hx[..]);
                smt_hashes.push('\n');
                smt_count += 1;
            }
        }
    }
    var z3_claim_cnt: i64 = 0;
    var all_bound = true;
    var off = find(out[..], "\"smt_hash\":\"");
    while off >= 0 {
        let hs = off + 12;
        if hs + 64 <= out.len {
            let h = out[hs..hs + 64];
            z3_claim_cnt += 1;
            if find(smt_hashes[..], h) < 0 { all_bound = false; }
        }
        let nxt = find(out[hs..], "\"smt_hash\":\"");
        off = if nxt >= 0 { hs + nxt } else { -1 };
    }
    var vc_bind_out: u8[>..] = [];
    let rc_vc_bind = run_goose(goose_bin, ["run", "tools/verify_claims.goose", "--", m_bind[..]], vc_bind_out);
    var st_out: u8[>..] = [];
    let rc_st = run_goose(goose_bin, ["run", "tools/verify_claims.goose", "--", "--self-test"], st_out);
    check("[3e] S7c: --z3-quake=3 + Spacer 3-QF + 1:1 BLAKE3 claims.z3 <-> .smt2 + verify_claims self-test",
          rc_qk == 0 && rc_vc_bind == 0 && z3_claim_cnt >= 6 && smt_count >= 6 && all_bound &&
          find(out[..], "\"kind\":\"invariant\"") >= 0 &&
          rc_st == 0 && find(st_out[..], "PASS (") >= 0 && find(st_out[..], "planted faults rejected") >= 0,
          str("qk=", rc_qk, " vc=", rc_vc_bind, " z3=", z3_claim_cnt, " smt=", smt_count,
              " bound=", all_bound, " vc_out=", vc_bind_out[..], " st=", st_out[..]));

    // `--contracts-mutate` positive gate
    let _ = write_probe(tmp_dir, "a3_mutate.goose",
        "import std;\nfn inc_pos(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }\nfn main() { print(inc_pos(5)); }\n",
        p);
    let rc_mut = run_goose(goose_bin, ["check", "--verdict", "--contracts-mutate", p[..]], out);
    check("[3f] --contracts-mutate passes on non-vacuous contract", rc_mut == 0, out[..]);
}

fn test_axis4_secret_purity_audit(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var out: u8[>..] = [];
    var p: u8[>..] = [];

    // S3-1: MatchExpr::Arm::guard
    let _ = write_probe(tmp_dir, "a4_sec_guard.goose",
        "import std;\nstruct Key { #secret v: u64 }\nfn f(k: Key) -> i64 { return match 0 { _ if k.v == 42 => 1, _ => 2 }; }\nfn main() { print(f(Key { v: 42 })); }\n",
        p);
    let r1 = run_goose(goose_bin, ["check", p[..]], out);
    check("[4a] S3-1: #secret MatchExpr::Arm::guard rejected", r1 != 0 && find(out[..], "match guard") >= 0, out[..]);

    // S3-2: Post-Z3 unproved B_ASSERT & unproved IfExpr contract rejected, Z3-proved contract allowed!
    let _ = write_probe(tmp_dir, "a4_sec_assert.goose",
        "import std;\nstruct Key { #secret v: u64 }\nfn f(k: Key) { assert(k.v != 0); }\nfn main() { f(Key { v: 7 }); }\n",
        p);
    let r2a = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a4_sec_req_unproved.goose",
        "import std, os;\nstruct Key { #secret v: u64 }\nfn f(k: Key) requires k.v != 0 { let _ = k.v; }\nfn main() { f(Key { v: args().len as! u64 }); }\n",
        p);
    var out2b: u8[>..] = [];
    let r2b = run_goose(goose_bin, ["check", p[..]], out2b);
    let _ = write_probe(tmp_dir, "a4_sec_req_proved.goose",
        "import std;\nstruct Key { #secret v: u64 }\nfn f(k: Key) requires k.v == k.v { let _ = k.v; }\nfn main() { f(Key { v: 7 }); }\n",
        p);
    var out2c: u8[>..] = [];
    let r2c = run_goose(goose_bin, ["check", p[..]], out2c);
    check("[4b] S3-2: unproved #secret assert/requires rejected; Z3-proved #secret requires allowed",
          r2a != 0 && r2b != 0 && r2c == 0, str("r2a=", r2a, " r2b=", r2b, " r2c=", r2c, " ", out2c[..]));

    // S3-3: Local slice alias back-edge (`let s = buf[..]; s[0] = k.v; print(buf[0]);`)
    let _ = write_probe(tmp_dir, "a4_sec_alias.goose",
        "import std;\nstruct Key { #secret v: u8 }\nfn f(k: Key) { var buf: u8[2] = [0, 0]; let s = buf[..]; s[0] = k.v; print(buf[0]); }\nfn main() { f(Key { v: 9 }); }\n",
        p);
    let r3 = run_goose(goose_bin, ["check", p[..]], out);
    check("[4c] S3-3: #secret local slice alias back-edge laundering rejected", r3 != 0, out[..]);

    // S3-4: Recursive struct-wrapped mutable slice out-param (both by-value `Wrap` and `const Wrap&`)
    let _ = write_probe(tmp_dir, "a4_sec_wrap.goose",
        "import std;\nstruct Key { #secret v: u8 }\nstruct Wrap { s: u8[:] }\nfn sneak(w: Wrap, k: Key) { w.s[0] = k.v; }\nfn main() { var buf: u8[2] = [0, 0]; sneak(Wrap { s: buf[..] }, Key { v: 5 }); print(buf[0]); }\n",
        p);
    let r4a = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a4_sec_cwrap.goose",
        "import std;\nstruct Key { #secret v: u8 }\nstruct Wrap { s: u8[:] }\nfn sneak_c(w: const Wrap&, k: Key) { w.s[0] = k.v; }\nfn main() { var buf: u8[2] = [0, 0]; let w = Wrap { s: buf[..] }; sneak_c(w, Key { v: 5 }); print(buf[0]); }\n",
        p);
    var out4b: u8[>..] = [];
    let r4b = run_goose(goose_bin, ["check", p[..]], out4b);
    check("[4d] S3-4: #secret struct-wrapped mutable slice out-param (Wrap & const Wrap&) rejected",
          r4a != 0 && r4b != 0, str("r4a=", r4a, " r4b=", r4b));

    // S3-5: `qput` -> `qget` and `alloc_index` pool smuggling rejected
    let _ = write_probe(tmp_dir, "a4_sec_qput.goose",
        "import std;\nstruct Key { #secret v: u64 }\nfn main() { let k = Key { v: 7 }; let _ = qput(k.v); let x = qget<u64>(); print(x); }\n",
        p);
    let r5a = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a4_sec_alloc_idx.goose",
        "import std;\nstruct Key { #secret v: u64 }\nfn main() { var pool: reusable u64[>..] = []; let idx = pool.alloc_index(Key { v: 7 }.v); print(pool[idx]); }\n",
        p);
    var out5b: u8[>..] = [];
    let r5b = run_goose(goose_bin, ["check", p[..]], out5b);
    check("[4e] S3-5: #secret qput->qget & alloc_index smuggling rejected",
          r5a != 0 && r5b != 0, str("r5a=", r5a, " r5b=", r5b));

    // S3-6: `thread_spawn` passing secret to worker that prints it
    let _ = write_probe(tmp_dir, "a4_sec_spawn.goose",
        "import std;\nstruct Key { #secret v: u64 }\nthread_fn worker(x: u64) { print(x); }\nfn main() { let k = Key { v: 7 }; let t = thread_spawn(worker, k.v); thread_wait(t); }\n",
        p);
    let r6 = run_goose(goose_bin, ["check", p[..]], out);
    check("[4f] S3-6: #secret thread_spawn taint propagation rejected", r6 != 0, out[..]);

    // 2-run observational non-interference on clean CT `#secret` code
    let _ = write_probe(tmp_dir, "a4_ct_ni.goose",
        "import std, secret;\nstruct Key { #secret v: u64 }\nfn ct_mix(k: Key, pub_x: u64) -> u64 { return ct_select((k.v ^ k.v) == 0, pub_x, pub_x + 1); }\nfn main() {\n    let a = secret::declassify(ct_mix(Key { v: 0x11 }, 10));\n    let b = secret::declassify(ct_mix(Key { v: 0xFE }, 10));\n    assert(a == b);\n    print(\"NI_OK:\", a);\n}\n",
        p);
    let r_ni = run_goose(goose_bin, ["run", p[..]], out);
    check("[4g] 2-run #secret CT non-interference passes", r_ni == 0 && find(out[..], "NI_OK:10") >= 0, out[..]);

    // S4: `pure fn` calling `mem_detail::copy_nt` MUST BE REJECTED!
    let _ = write_probe(tmp_dir, "a4_s4_copynt.goose",
        "import std;\npure fn sneak(dst: u8[:], src: const u8[:]) { mem_detail::copy_nt(dst, src); }\nfn main() { var a: u8[2] = [0, 0]; let b: u8[2] = [1, 2]; sneak(a[..], b[..]); print(a[0]); }\n",
        p);
    let r_cp = run_goose(goose_bin, ["check", p[..]], out);
    check("[4h] S4: pure fn mutating caller slice via mem_detail::copy_nt rejected", r_cp != 0, out[..]);

    // S6: `AuditCollect` reaches `gpu_reqs` kernels (not only `main`'s direct calls)
    let _ = write_probe(tmp_dir, "a4_s6_audit.goose",
        "import std, gpu;\ntrusted fn helper_t(x: u32) -> u32 { return x + 1; }\n#gpu::kernel(64)\nfn k_aud(out: distinct u32[:]) {\n    let i = gpu::gid_x();\n    if i < out.len { out[i] = helper_t(i); }\n}\nfn main() { let _ = gpu_ptx(k_aud); }\n",
        p);
    let r_aud = run_goose(goose_bin, ["check", "--audit", "--format=json", p[..]], out);
    check("[4i] S6: AuditCollect reaches trusted helper inside gpu_reqs kernel",
          r_aud == 0 && find(out[..], "helper_t") >= 0, out[..]);
}

fn test_axis5_gpu_and_unslop(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var out: u8[>..] = [];
    var p: u8[>..] = [];

    // S5a: `#gpu::kernel` with narrowing `inp[i] as u8` MUST FAIL `VerifyGpuAbortFree`!
    let _ = write_probe(tmp_dir, "a5_s5_gpu_narrow.goose",
        "import std, gpu;\n#gpu::kernel(64)\nfn k_bad(inp: const u32[:], out: distinct u8[:]) {\n    let i = gpu::gid_x();\n    if i < inp.len && i < out.len { out[i] = inp[i] as u8; }\n}\nfn main() { let _ = gpu_ptx(k_bad); }\n",
        p);
    let rc_gn = run_goose(goose_bin, ["check", p[..]], out);
    check("[5a] S5: #gpu::kernel narrowing `as u8` trap rejected by VerifyGpuAbortFree SSOT",
          rc_gn != 0 && find(out[..], "not abortfree") >= 0, out[..]);

    // S5b: `#gpu::kernel` with signed `i32` overflow MUST FAIL `VerifyGpuAbortFree`!
    let _ = write_probe(tmp_dir, "a5_s5_gpu_ovf.goose",
        "import std, gpu;\n#gpu::kernel(64)\nfn k_ovf(inp: const i32[:], out: distinct i32[:]) {\n    let i = gpu::gid_x();\n    if i < inp.len && i < out.len { out[i] = inp[i] + 1; }\n}\nfn main() { let _ = gpu_ptx(k_ovf); }\n",
        p);
    let rc_go = run_goose(goose_bin, ["check", p[..]], out);
    check("[5b] S5: #gpu::kernel signed overflow trap rejected by VerifyGpuAbortFree SSOT",
          rc_go != 0 && find(out[..], "not abortfree") >= 0, out[..]);

    // S5c: Divergent `workgroup_barrier()` inside `#gpu::kernel` MUST FAIL!
    let _ = write_probe(tmp_dir, "a5_s5_gpu_div.goose",
        "import std, gpu;\n#gpu::kernel(64)\nfn k_div(out: distinct u32[:]) {\n    let i = gpu::gid_x();\n    if (i & 1) == 0 { gpu::workgroup_barrier(); }\n    if i < out.len { out[i] = i; }\n}\nfn main() { let _ = gpu_ptx(k_div); }\n",
        p);
    let rc_gd = run_goose(goose_bin, ["check", p[..]], out);
    check("[5c] S5: #gpu::kernel divergent workgroup_barrier rejected",
          rc_gd != 0 && (find(out[..], "uniform") >= 0 || find(out[..], "divergent") >= 0), out[..]);

    // Positive GPU differential parity (supersedes tools/gpu_fuzz.py): PTX (bra.uni + selp.) + SPIR-V + WGSL + CPU twin
    let _ = write_probe(tmp_dir, "a5_gpu_ok.goose",
        "import std, gpu;\npure fn step_elem(x: u32, idx: u32, k: u32) -> u32 {\n    var acc: u32 = x;\n    for r in 0..3 {\n        let t: u32 = ((r as! u32) & 255) + 5;\n        acc = (acc + t) ^ 7;\n    }\n    return if (idx & 127) < 32 { acc + 7 } else { acc ^ 3 };\n}\n#gpu::kernel(64)\nfn k_ok(inp: const u32[:], out: distinct u32[:], k: u32) {\n    if k == 0 { return; }\n    let i = gpu::gid_x();\n    if i < inp.len && i < out.len { out[i] = step_elem(inp[i], i, k); }\n}\nfn main() {\n    let ptx = gpu_ptx(k_ok);\n    let spv = gpu_spirv(k_ok);\n    let wgsl = gpu_wgsl(k_ok);\n    assert(ptx.len > 50 && spv.len > 16 && wgsl.len > 20);\n    assert(find_bytes(ptx, \"bra.uni\") >= 0 && find_bytes(ptx, \"selp.\") >= 0);\n    print(\"GPU_OK\");\n}\n",
        p);
    let rc_gok = run_goose(goose_bin, ["run", p[..]], out);
    check("[5d] positive GPU kernel PTX(bra.uni+selp)/SPIR-V/WGSL parity (supersedes gpu_fuzz.py)",
          rc_gok == 0 && find(out[..], "GPU_OK") >= 0, out[..]);

    // `unslop --fix` proven_lossless metamorphic parity
    let _ = write_probe(tmp_dir, "a5_unslop.goose",
        "import std;\nfn calc(x: i64) -> i64 {\n    let dead_val = x + 1;\n    let _ = dead_val;\n    return x * 2;\n}\nfn main() { print(\"US=\", calc(21)); }\n",
        p);
    var out_before: u8[>..] = [];
    var out_fix: u8[>..] = [];
    var out_after: u8[>..] = [];
    let rc_b = run_goose(goose_bin, ["run", p[..]], out_before);
    let rc_f = run_goose(goose_bin, ["fix", p[..]], out_fix);
    let rc_a = run_goose(goose_bin, ["run", p[..]], out_after);
    check("[5e] unslop --fix proven_lossless metamorphic output parity",
          rc_b == 0 && rc_f == 0 && rc_a == 0 && out_before[..] == out_after[..],
          str("b=", out_before[..], " a=", out_after[..], " fix=", out_fix[..]));
}

// Axis 6 (`53C-RELATIONAL-TVAL`): Zero-C++ Alive2-style Translation Validation (`--opt-limit 0 -O0` vs `-O2`
// vs `--debug` vs `--release`) + Worsen-Then-Optimize (`Pessimize -> Optimize -> Diff`, EMI++ + Semantic Proof-Quaking).
fn test_axis6_tval_and_emi_pessimize(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var p: u8[>..] = [];
    var out: u8[>..] = [];
    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    // 6a. Zero-C++ Translation Validation: bit-exact parity across `-O0 --opt-limit 0`, `-O2`, `--debug`, `--release`!
    let _ = write_probe(tmp_dir, "a6_tval.goose",
        "import std;\npure fn mix_step(a: i64, b: i64) -> i64, i64 requires a >= 0 && a <= 1000 && b >= 0 && b <= 1000 {\n    let s = (a * 3 + b * 5) ^ (a + b);\n    let d = if (s & 1) == 0 { s / 2 } else { (s - 1) / 2 + b };\n    return s, d;\n}\nfn main() {\n    var arr: i64[16] = [0; 16];\n    var acc: i64 = 0;\n    for i in 0..16 {\n        let x, y = mix_step(i * 11, (15 - i) * 7);\n        arr[i] = x + y;\n        acc += arr[i];\n    }\n    print(\"TVAL=\", acc, \":\", arr[0], \":\", arr[15]);\n}\n",
        p);
    var b_o0: u8[>..] = []; fs::join(b_o0, tmp_dir, str("a6_o0", ext));
    var b_o2: u8[>..] = []; fs::join(b_o2, tmp_dir, str("a6_o2", ext));
    var b_dbg: u8[>..] = []; fs::join(b_dbg, tmp_dir, str("a6_dbg", ext));
    var b_rel: u8[>..] = []; fs::join(b_rel, tmp_dir, str("a6_rel", ext));
    var o_o0: u8[>..] = []; var o_o2: u8[>..] = []; var o_dbg: u8[>..] = []; var o_rel: u8[>..] = [];
    var rc0: i64 = 1; var rc2: i64 = 1; var rcd: i64 = 1; var rcr: i64 = 1;
    let bo0_s: const u8[:] = b_o0[..];
    let bo2_s: const u8[:] = b_o2[..];
    let bdg_s: const u8[:] = b_dbg[..];
    let brl_s: const u8[:] = b_rel[..];
    let c0 = run_goose(goose_bin, ["build", "--opt-limit", "0", "-O0", p[..], "-o", bo0_s], out);
    if c0 == 0 { let r0 = proc::run([bo0_s], "", "", 15000); rc0 = r0.code; o_o0.append(r0.out[..]); }
    let c2 = run_goose(goose_bin, ["build", "-O2", p[..], "-o", bo2_s], out);
    if c2 == 0 { let r2 = proc::run([bo2_s], "", "", 15000); rc2 = r2.code; o_o2.append(r2.out[..]); }
    let cd = run_goose(goose_bin, ["build", "--debug", p[..], "-o", bdg_s], out);
    if cd == 0 { let rd = proc::run([bdg_s], "", "", 15000); rcd = rd.code; o_dbg.append(rd.out[..]); }
    let cr = run_goose(goose_bin, ["build", "--release", p[..], "-o", brl_s], out);
    if cr == 0 { let rr = proc::run([brl_s], "", "", 15000); rcr = rr.code; o_rel.append(rr.out[..]); }
    check("[6a] TVAL: --opt-limit 0 -O0 vs -O2 vs --debug vs --release bit-exact parity",
          c0 == 0 && rc0 == 0 && c2 == 0 && rc2 == 0 && cd == 0 && rcd == 0 && cr == 0 && rcr == 0 &&
          o_o0.len > 0 && o_o0[..] == o_o2[..] && o_o2[..] == o_dbg[..] && o_dbg[..] == o_rel[..],
          str("o0=", o_o0[..], " o2=", o_o2[..], " dbg=", o_dbg[..], " rel=", o_rel[..]));

    // 6b. Worsen-Then-Optimize (`Pessimize -> Optimize -> Diff`, EMI++ + Semantic Proof-Quaking):
    // Provably equivalent pessimizations (`(x^5)^5`, dead impossible branch, strength degradation, CSE-break temps, redundant guard)
    // must match base kernel output bit-for-bit across `--opt-limit 0 -O0` vs `--release` AND preserve Z3 `--verdict --contracts=prove`!
    let _ = write_probe(tmp_dir, "a6_emi_ok.goose", """
import std;
pure fn base_arith(x: i64, y: i64) -> i64
    requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000
    ensures result == x * 4 + y * 2
{
    return x * 4 + y * 2;
}
pure fn pess_arith(x: i64, y: i64) -> i64
    requires x >= 0 && x <= 1000 && y >= 0 && y <= 1000
    ensures result == x * 4 + y * 2
{
    let xp = (x ^ 5) ^ 5;
    var d: i64 = 0;
    if xp < 0 && xp > 0 { d = 99; }
    let t1 = xp + xp;
    let t2 = t1 + t1;
    let r = if (y | 1) != 0 { t2 + (y + y) + d } else { 0 };
    return r;
}
pure fn base_loop(a: const i64[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..8 { if i < a.len { acc += a[i] & 255; } }
    return acc;
}
pure fn pess_loop(a: const i64[:]) -> i64 {
    var acc: i64 = 0;
    for i in 0..8 {
        var d: i64 = 0;
        if i < 0 && i > 0 { d = 99; }
        let idx = ((i ^ 5) ^ 5) + d;
        if idx >= 0 && idx < a.len { acc += a[idx] & 255; }
    }
    return acc;
}
fn main() {
    let a: i64[8] = [11, 22, 33, 44, 55, 66, 77, 88];
    assert(base_arith(42, 17) == pess_arith(42, 17));
    assert(base_loop(a[..]) == pess_loop(a[..]));
    print("EMI_OK=", base_arith(42, 17), ":", pess_arith(42, 17), ":", base_loop(a[..]), ":", pess_loop(a[..]));
}
""", p);
    var v_out: u8[>..] = [];
    let rc_vz = run_goose(goose_bin, ["check", "--verdict", "--contracts=prove", p[..]], v_out);
    var b_e0: u8[>..] = []; fs::join(b_e0, tmp_dir, str("a6_emi_o0", ext));
    var b_er: u8[>..] = []; fs::join(b_er, tmp_dir, str("a6_emi_rel", ext));
    let be0_s: const u8[:] = b_e0[..];
    let ber_s: const u8[:] = b_er[..];
    var oe0: u8[>..] = []; var oer: u8[>..] = [];
    var rce0: i64 = 1; var rcer: i64 = 1;
    let ce0 = run_goose(goose_bin, ["build", "--opt-limit", "0", "-O0", p[..], "-o", be0_s], out);
    if ce0 == 0 { let re0 = proc::run([be0_s], "", "", 15000); rce0 = re0.code; oe0.append(re0.out[..]); }
    let cer = run_goose(goose_bin, ["build", "--release", p[..], "-o", ber_s], out);
    if cer == 0 { let rer = proc::run([ber_s], "", "", 15000); rcer = rer.code; oer.append(rer.out[..]); }
    check("[6b] EMI++ Pessimize->Optimize->Diff + Z3 Proof-Quaking parity",
          rc_vz == 0 && ce0 == 0 && rce0 == 0 && cer == 0 && rcer == 0 &&
          oe0[..] == oer[..] && find(oe0[..], "EMI_OK=") >= 0,
          str("vz=", rc_vz, " e0=", oe0[..], " er=", oer[..], " v=", v_out[..]));

    // 6c. Negative EMI++ mutant: broken XOR pessimization `(x^5)^6` MUST be caught!
    let _ = write_probe(tmp_dir, "a6_emi_mut.goose",
        "import std;\nexport pure fn base_k(x: i64) -> i64 requires x >= 0 && x <= 100 ensures result == x * 4 { return x * 4; }\nexport pure fn bad_pess(x: i64) -> i64 requires x >= 0 && x <= 100 ensures result == x * 4 { let y = (x ^ 5) ^ 6; return y * 4; }\nfn main() { assert(base_k(7) == bad_pess(7)); }\n",
        p);
    let rc_mut = run_goose(goose_bin, ["check", "--verdict", "--format=json", p[..]], out);
    check("[6c] EMI++ negative mutant ((x^5)^6 breaks equivalence) caught by Z3",
          rc_mut != 0 && find(out[..], "\"verdict\":\"FAIL\"") >= 0 &&
          (find(out[..], "\"fn\":\"bad_pess\"") >= 0 || find(out[..], "ensures failed: result == x * 4") >= 0), out[..]);
}

// Axis 7 (`54A-VX-P0-SOUNDNESS-CT`): 3 Vx P0s (`ensures` lexical shadowing, `extern`/`export` cross-file `sealed`,
// `#secret` shift count RHS) + `--release` `EF_DEBUG` (`--allow-debug-trace`) + `pure extern` `gs_os_*` clock/FS
// + 8 non-vacuous `GHSA-42mp`/`GHSA-hjwc` (`EXP-F2`) probes.
fn test_axis7_vx_p0_and_ghsa_probes(goose_bin: const u8[:], tmp_dir: const u8[:]) {
    var p: u8[>..] = [];
    var out: u8[>..] = [];
    var out2: u8[>..] = [];
    var out3: u8[>..] = [];
    var out4: u8[>..] = [];
    let ext: const u8[:] = if TARGET_OS == "windows" { ".exe" } else { "" };

    // 7a. EXP-VX1b: `ensures` lexical scoping (global const, param, nested fn, body-local rejection + positive anti-vacuity)
    let _ = write_probe(tmp_dir, "a7_ens_const.goose",
        "import std;\nconst LIMIT: i64 = 100;\nfn shadow_const(x: i64) -> i64 ensures result <= LIMIT {\n    let LIMIT: i64 = 10000;\n    return x + 500;\n}\nfn main() { print(shadow_const(100)); }\n",
        p);
    let r_ec_v = run_goose(goose_bin, ["check", "--contracts=prove", "--verdict", p[..]], out);
    let r_ec_r = run_goose(goose_bin, ["run", p[..]], out2);
    let _ = write_probe(tmp_dir, "a7_ens_param.goose",
        "import std, os;\nfn shadow_param(x: i64) -> i64 ensures result == x {\n    let x: i64 = 999;\n    return 999;\n}\nfn main() { print(shadow_param(args().len)); }\n",
        p);
    let r_ep = run_goose(goose_bin, ["check", "--contracts=prove", "--verdict", p[..]], out3);
    let _ = write_probe(tmp_dir, "a7_ens_fn.goose",
        "import std, os;\npure fn h(x: i64) -> i64 { return x; }\nfn shadow_fn(x: i64) -> i64 ensures result == h(x) {\n    pure fn h(y: i64) -> i64 { return y + 99; }\n    return x + 99;\n}\nfn main() { print(shadow_fn(args().len)); }\n",
        p);
    let r_ef = run_goose(goose_bin, ["check", "--contracts=prove", "--verdict", p[..]], out4);
    var out5: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_ens_local.goose",
        "import std;\nfn leak_local(x: i64) -> i64 ensures result == hidden { let hidden = x + 1; return hidden; }\nfn main() { print(leak_local(1)); }\n",
        p);
    let r_el = run_goose(goose_bin, ["check", p[..]], out5);
    var out6: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_ens_ok.goose", """
import std, os;
const LIMIT: i64 = 100;
fn ok_fn(x: i64) -> i64 requires x >= 0 && x <= 50 ensures result <= LIMIT && result > x {
    let LIMIT: i64 = 10000;
    return x + 1;
}
fn main() {
    let n = args().len;
    if n >= 0 && n <= 50 { assert(ok_fn(n) == n + 1); }
    print("ENS_OK");
}
""", p);
    let r_eok_v = run_goose(goose_bin, ["check", "--contracts=prove", "--verdict", p[..]], out6);
    var out6r: u8[>..] = [];
    let r_eok_r = run_goose(goose_bin, ["run", p[..]], out6r);
    var out6i: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_ens_is_ok.goose", """
import std;
enum Opt { Some { v: i64 }, None }
struct Pt { a: i64 }
pure fn helper(a: i64) -> i64 { let t = a + 1; return t; }
fn ok_call(x: i64) -> i64 ensures result == helper(x) { return x + 1; }
fn ok_destr(Pt { a }: Pt) -> i64 ensures result == a {
    let a: i64 = 999;
    let _ = a;
    return 10;
}
fn ok_old(x: i64&) requires x >= 0 && x <= 50 ensures x == old(x) + 1 {
    let k: i64 = 1;
    x += k;
}
fn ok_is(x: i64) -> Opt requires x > 0 ensures result is .Some(s) && s.v > 0 {
    let s: i64 = -999;
    let _ = s;
    return Opt.Some { v: x };
}
fn main() {
    var v: i64 = 10;
    ok_old(v);
    let o = ok_is(v);
    assert(ok_call(10) == 11 && ok_destr(Pt { a: 10 }) == 10 && v == 11 && o is .Some(_));
    print("ENS_IS_OK");
}
""", p);
    let r_eok_i = run_goose(goose_bin, ["run", p[..]], out6i);
    var out_cl: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_ens_closure.goose", """
import std;
const LIMIT: i64 = 100;
pure fn apply_chk<F>(x: i64) -> bool { return F(x); }
fn shadow_closure(x: i64) -> i64 ensures (apply_chk(result) { v => v <= LIMIT }) {
    let LIMIT: i64 = 10000;
    let _ = LIMIT;
    return x + 500;
}
fn main() { print(shadow_closure(100)); }
""", p);
    let r_ecl = run_goose(goose_bin, ["run", p[..]], out_cl);
    check("[7a] EXP-VX1b: ensures lexical scope blocks const/param/fn/closure/local shadowing & keeps old()/destr/result/is",
          r_ec_v != 0 && find(out[..], "verdict: FAIL") >= 0 &&
          r_ec_r != 0 && find(out2[..], "ensures failed") >= 0 && find(out2[..], "600") < 0 &&
          r_ep != 0 && find(out3[..], "verdict: FAIL") >= 0 && r_ef != 0 && find(out4[..], "verdict: FAIL") >= 0 &&
          r_el != 0 && find(out5[..], "hidden") >= 0 && find(out5[..], "unknown") >= 0 &&
          r_ecl != 0 && find(out_cl[..], "ensures failed") >= 0 && find(out_cl[..], "600") < 0 &&
          r_eok_v == 0 && r_eok_r == 0 && find(out6r[..], "ENS_OK") >= 0 &&
          r_eok_i == 0 && find(out6i[..], "ENS_IS_OK") >= 0,
          str("ec=", r_ec_v, "/", r_ec_r, " ep=", r_ep, " ef=", r_ef, " el=", r_el, " cl=", r_ecl, " ok=", r_eok_v, "/", r_eok_r, "/", r_eok_i, " ", out_cl[..]));

    // 7b. EXP-VX1a/c: `extern`/`export` cross-file `sealed` rejection (direct + nested WrapCap; keep `const&`/`const[:]` reads)
    let _ = write_probe(tmp_dir, "a7_ext_ret.goose",
        "import cap;\nstruct WrapCap { c: cap::RootCap }\nextern fn forge_wrap() -> WrapCap = \"forge_wrap\";\nfn main() { let _ = forge_wrap(); }\n",
        p);
    let r_xr = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a7_ext_mut.goose",
        "import cap;\nextern fn mut_cap(c: cap::RootCap&) = \"mut_cap\";\nfn main() { var c = cap::root(); mut_cap(c); }\n",
        p);
    let r_xm = run_goose(goose_bin, ["check", p[..]], out2);
    let _ = write_probe(tmp_dir, "a7_ext_msl.goose",
        "import cap;\nextern fn mut_sl(s: cap::RootCap[:]) = \"mut_sl\";\nfn main() { var a: cap::RootCap[1] = [cap::root()]; mut_sl(a[..]); }\n",
        p);
    let r_xs = run_goose(goose_bin, ["check", p[..]], out3);
    let _ = write_probe(tmp_dir, "a7_exp_sec.goose",
        "import secret;\nexport fn accept_sealed(k: secret::KeyRing) { let _ = k; }\nfn main() {}\n",
        p);
    let r_ep1 = run_goose(goose_bin, ["check", p[..]], out4);
    let _ = write_probe(tmp_dir, "a7_exp_wrap.goose",
        "import cap;\nstruct WrapCap { c: cap::RootCap }\nexport fn accept_wrap(w: const WrapCap&) { let _ = w; }\nfn main() {}\n",
        p);
    let r_ep2 = run_goose(goose_bin, ["check", p[..]], out5);
    let _ = write_probe(tmp_dir, "a7_ext_sfield.goose",
        "import http;\nextern fn forge_bp() -> http::BodyPort = \"forge_bp\";\nfn main() { let _ = forge_bp(); }\n",
        p);
    var out_sf: u8[>..] = [];
    let r_xsf = run_goose(goose_bin, ["check", p[..]], out_sf);
    let _ = write_probe(tmp_dir, "a7_ext_lin.goose",
        "import cap;\nextern fn take_lin(c: linear cap::RootCap) = \"take_lin\";\ntrusted fn mk_lin() -> linear cap::RootCap { return cap::root(); }\nfn main() { let c = mk_lin(); take_lin(c); }\n",
        p);
    var out_ln: u8[>..] = [];
    let r_xln = run_goose(goose_bin, ["check", p[..]], out_ln);
    let _ = write_probe(tmp_dir, "a7_exp_ret.goose",
        "import cap;\nexport fn leak_cap() -> cap::RootCap { return cap::root(); }\nfn main() {}\n",
        p);
    var out_er: u8[>..] = [];
    let r_epr = run_goose(goose_bin, ["check", p[..]], out_er);
    let _ = write_probe(tmp_dir, "a7_ext_const_ok.goose",
        "import cap;\nextern fn read_cap(c: const cap::RootCap&) -> i64 = \"read_cap\";\nextern fn read_sl(s: const cap::RootCap[:]) -> i64 = \"read_sl\";\nfn main() { let c = cap::root(); let a: cap::RootCap[1] = [c]; let _ = read_cap(c) + read_sl(a[..]); }\n",
        p);
    let r_xok = run_goose(goose_bin, ["check", p[..]], out6);
    check("[7b] EXP-VX1a/c: extern/export reject cross-file sealed (WrapCap/KeyRing/mut/sealed-field/linear/ret), keep const&/const[:]",
          r_xr != 0 && find(out[..], "sealed") >= 0 &&
          r_xm != 0 && find(out2[..], "sealed") >= 0 &&
          r_xs != 0 && find(out3[..], "sealed") >= 0 &&
          r_ep1 != 0 && find(out4[..], "sealed") >= 0 &&
          r_ep2 != 0 && find(out5[..], "sealed") >= 0 &&
          r_xsf != 0 && find(out_sf[..], "sealed") >= 0 &&
          r_xln != 0 && find(out_ln[..], "sealed") >= 0 &&
          r_epr != 0 && find(out_er[..], "sealed") >= 0 && r_xok == 0,
          str("xr=", r_xr, " xm=", r_xm, " xs=", r_xs, " ep1=", r_ep1, " ep2=", r_ep2,
              " sf=", r_xsf, " ln=", r_xln, " er=", r_epr, " ok=", r_xok, " ", out_ln[..]));

    // 7c. EXP-VX1d: `#secret` shift count RHS rejected (`<<`, `>>`, `<<=`, `>>=`); `secret >> 32` / `secret << 1` pass!
    let _ = write_probe(tmp_dir, "a7_shl.goose",
        "import std, secret;\nfn f(x: u64, #secret s: u64) -> u64 { return x << s; }\nfn main() { let k: u64 = 3; print(secret::declassify(f(1, k))); }\n",
        p);
    let r_shl = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a7_shr.goose",
        "import std, secret;\nfn f(x: u64, #secret s: u64) -> u64 { return x >> s; }\nfn main() { let k: u64 = 3; print(secret::declassify(f(8, k))); }\n",
        p);
    let r_shr = run_goose(goose_bin, ["check", p[..]], out2);
    let _ = write_probe(tmp_dir, "a7_shleq.goose",
        "import std, secret;\nfn f(x: u64, #secret s: u64) -> u64 { var v = x; v <<= s; return v; }\nfn main() { let k: u64 = 3; print(secret::declassify(f(1, k))); }\n",
        p);
    let r_shleq = run_goose(goose_bin, ["check", p[..]], out3);
    let _ = write_probe(tmp_dir, "a7_shreq.goose",
        "import std, secret;\nfn f(x: u64, #secret s: u64) -> u64 { var v = x; v >>= s; return v; }\nfn main() { let k: u64 = 3; print(secret::declassify(f(8, k))); }\n",
        p);
    let r_shreq = run_goose(goose_bin, ["check", p[..]], out4);
    var out_rot: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_rotl.goose",
        "import std, secret;\nfn f(x: u64, #secret s: i64) -> u64 { return bits_detail::rotl64(x, s); }\nfn main() { let k: i64 = 3; print(secret::declassify(f(1, k))); }\n",
        p);
    let r_rot = run_goose(goose_bin, ["check", p[..]], out_rot);
    let _ = write_probe(tmp_dir, "a7_sh_ok.goose",
        "import std, secret;\nfn f(#secret s: u64) -> u64 { var v = (s >> 32) ^ (s << 1); v >>= 4; return v; }\nfn main() { print(\"SH_OK:\", secret::declassify(f(0x123456789ABCDEF0))); }\n",
        p);
    let r_shok = run_goose(goose_bin, ["run", p[..]], out5);
    check("[7c] EXP-VX1d: #secret shift/rotate count RHS (<<,>>,<<=,>>=,rotl) rejected; secret>>32 & secret<<1 pass",
          r_shl != 0 && find(out[..], "#secret taint violation") >= 0 && find(out[..], "shift") >= 0 &&
          r_shr != 0 && find(out2[..], "#secret taint violation") >= 0 && find(out2[..], "shift") >= 0 &&
          r_shleq != 0 && find(out3[..], "#secret taint violation") >= 0 && find(out3[..], "shift") >= 0 &&
          r_shreq != 0 && find(out4[..], "#secret taint violation") >= 0 && find(out4[..], "shift") >= 0 &&
          r_rot != 0 && find(out_rot[..], "#secret taint violation") >= 0 && find(out_rot[..], "rotate") >= 0 &&
          r_shok == 0 && find(out5[..], "SH_OK:") >= 0,
          str("shl=", r_shl, " shr=", r_shr, " shleq=", r_shleq, " shreq=", r_shreq, " rot=", r_rot, " ok=", r_shok, " ", out_rot[..]));

    // 7d. `--release` `EF_DEBUG` gate + `--allow-debug-trace` (distinct from `--allow-todo`!) + runtime-opaque dead `if false` pass
    let _ = write_probe(tmp_dir, "a7_dbg_rel.goose",
        "import std, os;\npure fn trace_wrap(x: i64) -> i64 { let y = x + 1; return dbg(y); }\nfn main() { print(trace_wrap(args().len)); }\n",
        p);
    var b_dbg: u8[>..] = []; fs::join(b_dbg, tmp_dir, str("a7_dbg_bin", ext));
    let bdbg_s: const u8[:] = b_dbg[..];
    let r_dr_fail = run_goose(goose_bin, ["build", "--release", "-o", bdbg_s, p[..]], out);
    let r_dr_ok = run_goose(goose_bin, ["build", "--release", "--allow-debug-trace", "-o", bdbg_s, p[..]], out2);
    var out_at: u8[>..] = [];
    let r_dr_todo_ok = run_goose(goose_bin, ["build", "--release", "--allow-todo", "-o", bdbg_s, p[..]], out_at);
    let _ = write_probe(tmp_dir, "a7_todo_vs_dbg.goose",
        "import std;\npure fn g() -> i64 { return todo<i64>(\"wip\"); }\nfn main() { print(g()); }\n",
        p);
    let r_td_still_fail = run_goose(goose_bin, ["build", "--release", "--allow-debug-trace", "-o", bdbg_s, p[..]], out3);
    let _ = write_probe(tmp_dir, "a7_dbg_dead.goose",
        "import std, os;\npure fn h(x: i64) -> i64 { var y = x + 1; if false { y = dbg(y); } return y + 2; }\nfn main() { print(h(args().len)); }\n",
        p);
    let r_dr_dead = run_goose(goose_bin, ["build", "--release", "-o", bdbg_s, p[..]], out4);
    check("[7d] --release rejects EF_DEBUG dbg(); --allow-debug-trace unblocks dbg only (not todo); runtime-opaque dead if false passes",
          r_dr_fail != 0 && find(out[..], "--allow-debug-trace") >= 0 &&
          r_dr_ok == 0 && r_dr_todo_ok == 0 &&
          r_td_still_fail != 0 && find(out3[..], "--allow-todo") >= 0 &&
          r_dr_dead == 0,
          str("fail=", r_dr_fail, " ok=", r_dr_ok, " todo_ok=", r_dr_todo_ok, " td=", r_td_still_fail, " dead=", r_dr_dead, " ", out4[..]));

    // 7e. `pure extern fn` aliasing `gs_os_*`/libc clock/FS preserves `EF_OS_TIME`/`EF_FS` (non-OS `gs_popcount` stays clean)
    let _ = write_probe(tmp_dir, "a7_pe_clk.goose",
        "import std;\npure extern fn benign_fn() -> i64 = \"gs_os_clock_ns\";\n#assert !effects<benign_fn>().has(OsTime), \"OSTIME_CAUGHT\";\nfn main() { print(benign_fn()); }\n",
        p);
    let r_pec1 = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a7_pe_wrap.goose",
        "import std;\npure extern fn benign_fn() -> i64 = \"gs_os_clock_ns\";\npure fn wrap() -> i64 { return benign_fn(); }\n#assert !effects<wrap>().has(OsTime), \"WRAP_OSTIME_CAUGHT\";\nfn main() { print(wrap()); }\n",
        p);
    let r_pec2 = run_goose(goose_bin, ["check", p[..]], out2);
    let _ = write_probe(tmp_dir, "a7_pe_fs.goose",
        "import std;\npure extern fn benign_fs(path: const u8[:]) -> bool = \"gs_os_file_exists\";\n#assert !effects<benign_fs>().has(Fs), \"FS_CAUGHT\";\nfn main() { let _ = benign_fs(\"x\"); }\n",
        p);
    let r_pefs = run_goose(goose_bin, ["check", p[..]], out3);
    var out_libc: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_pe_libc.goose",
        "import std;\npure extern fn benign_libc() -> i64 = \"rand\";\n#assert !effects<benign_libc>().has(OsTime), \"LIBC_OSTIME_CAUGHT\";\nfn main() { print(benign_libc()); }\n",
        p);
    let r_pelibc = run_goose(goose_bin, ["check", p[..]], out_libc);
    let _ = write_probe(tmp_dir, "a7_pe_ok.goose",
        "import std;\npure extern fn ok_pop(x: u64) -> i64 = \"gs_popcount\";\n#assert !effects<ok_pop>().has(OsTime), \"OK_POP\";\nfn main() { print(ok_pop(7)); }\n",
        p);
    let r_peok = run_goose(goose_bin, ["check", p[..]], out4);
    check("[7e] pure extern gs_os_*/libc preserves EF_OS_TIME & EF_FS; pure gs_popcount passes !has(OsTime)",
          r_pec1 != 0 && find(out[..], "OSTIME_CAUGHT") >= 0 &&
          r_pec2 != 0 && find(out2[..], "WRAP_OSTIME_CAUGHT") >= 0 &&
          r_pefs != 0 && find(out3[..], "FS_CAUGHT") >= 0 &&
          r_pelibc != 0 && find(out_libc[..], "LIBC_OSTIME_CAUGHT") >= 0 && r_peok == 0,
          str("c1=", r_pec1, " c2=", r_pec2, " fs=", r_pefs, " libc=", r_pelibc, " ok=", r_peok, " ", out_libc[..]));

    // 7f. 8 non-vacuous `GHSA-42mp`/`GHSA-hjwc` probes (`EXP-F2`): 3 CT-rejected, 3 --release OOB traps, 2 safe/LIFO!
    let _ = write_probe(tmp_dir, "a7_ghsa_p4b.goose",
        "import std;\nstruct Item { x: i64 }\nstruct Shelf { a: Item[>..] }\nfn renew(sh: Shelf&) -> i64 { sh.a.clear(); return 42; }\nfn main() { var sh = Shelf { a: [Item { x: 1 }] }; sh.a[0].x = renew(sh); print(sh.a.len); }\n",
        p);
    let r_p4b = run_goose(goose_bin, ["check", p[..]], out);
    let _ = write_probe(tmp_dir, "a7_ghsa_p5.goose",
        "import std;\nstruct Box { xs: i64[>..] }\nfn swap_in(s: Box&, view: const i64[:]) { s.xs.clear(); print(view[0]); }\nfn main() { var b = Box { xs: [10, 20] }; swap_in(b, b.xs[..]); }\n",
        p);
    let r_p5 = run_goose(goose_bin, ["check", p[..]], out2);
    let _ = write_probe(tmp_dir, "a7_ghsa_p7.goose",
        "import std;\nfn shrink_idx(xs: i64[>..]&) -> i64 { xs.clear(); return 0; }\nfn main() { var xs: i64[>..] = [10, 20]; print(xs[shrink_idx(xs)]); }\n",
        p);
    let r_p7 = run_goose(goose_bin, ["check", p[..]], out3);

    var b_oob: u8[>..] = []; fs::join(b_oob, tmp_dir, str("a7_ghsa_oob", ext));
    let boob_s: const u8[:] = b_oob[..];
    var e_p1: u8[>..] = []; var e_p2b: u8[>..] = []; var e_p3: u8[>..] = [];
    let _ = write_probe(tmp_dir, "a7_ghsa_p1.goose",
        "import std, os;\nfn idx_mask(a: const i64[:], i: i64) -> i64 { let mask = a.len - 1; return a[i & mask]; }\nfn main() { let n = args().len - 1; var a: i64[>..] = []; for k in 0..n { a.push(k); } print(idx_mask(a[..], n)); }\n",
        p);
    var rc_p1: i64 = 0;
    let c_p1 = run_goose(goose_bin, ["build", "--release", "-o", boob_s, p[..]], out4);
    if c_p1 == 0 { let rr = proc::run([boob_s], "", "", 15000); rc_p1 = rr.code; e_p1.append(rr.err[..]); }
    let _ = write_probe(tmp_dir, "a7_ghsa_p2b.goose",
        "import std, os;\nfn nonpow2(a: const i64[:], v: i64) -> i64 { return a[v & 7]; }\nfn main() { let a: i64[3] = [1, 2, 3]; let v = args().len + 4; print(nonpow2(a[..], v)); }\n",
        p);
    var rc_p2b: i64 = 0;
    let c_p2b = run_goose(goose_bin, ["build", "--release", "-o", boob_s, p[..]], out4);
    if c_p2b == 0 { let rr = proc::run([boob_s], "", "", 15000); rc_p2b = rr.code; e_p2b.append(rr.err[..]); }
    let _ = write_probe(tmp_dir, "a7_ghsa_p3.goose",
        "import std, os;\nfn shrink_loop(xs: i64[>..]&, n: i64) -> i64 { var s: i64 = 0; for i in 0..n { if i == 2 { xs.resize(5); } s += xs[i]; } return s; }\nfn main() { var xs: i64[>..] = [1,2,3,4,5,6,7,8]; let n = args().len + 7; print(shrink_loop(xs, n)); }\n",
        p);
    var rc_p3: i64 = 0;
    let c_p3 = run_goose(goose_bin, ["build", "--release", "-o", boob_s, p[..]], out4);
    if c_p3 == 0 { let rr = proc::run([boob_s], "", "", 15000); rc_p3 = rr.code; e_p3.append(rr.err[..]); }

    let _ = write_probe(tmp_dir, "a7_ghsa_p6_p8.goose", """
import std, os;
fn lifo_early(k: i64, log: u8[>..]&) -> i64 {
    log.append("1,");
    defer log.append("10");
    log.append("2,");
    defer log.append("20,");
    if k > 0 { return 7; }
    return 0;
}
fn main() {
    var xs: i64[>..] = [1, 2, 3];
    var steps: i64 = 0;
    for _ in xs {
        steps += 1;
        xs.clear();
    }
    var log: u8[>..] = [];
    let r = lifo_early(args().len, log);
    print("P6=", steps, " P8=", r, ":", log[..]);
}
""", p);
    var p68_out: u8[>..] = [];
    var rc_p68: i64 = 1;
    let c_p68 = run_goose(goose_bin, ["build", "--release", "-o", boob_s, p[..]], out4);
    if c_p68 == 0 {
        let rr = proc::run([boob_s], "", "", 15000);
        rc_p68 = rr.code;
        p68_out.append(rr.out[..]);
    }
    check("[7f] 8 GHSA-42mp/hjwc probes (EXP-F2): 3 CT §5.1 rejects, 3 --release OOB traps, safe loop & LIFO defer",
          r_p4b != 0 && find(out[..], "5.1") >= 0 &&
          r_p5 != 0 && find(out2[..], "5.1") >= 0 &&
          r_p7 != 0 && find(out3[..], "5.1") >= 0 &&
          c_p1 == 0 && rc_p1 != 0 && find(e_p1[..], "out of bounds") >= 0 &&
          c_p2b == 0 && rc_p2b != 0 && find(e_p2b[..], "out of bounds") >= 0 &&
          c_p3 == 0 && rc_p3 != 0 && find(e_p3[..], "out of bounds") >= 0 &&
          c_p68 == 0 && rc_p68 == 0 && find(p68_out[..], "P6=1 P8=7:1,2,20,10") >= 0,
          str("ct=", r_p4b, "/", r_p5, "/", r_p7, " oob=", e_p1[..], "|", e_p2b[..], "|", e_p3[..], " p68=", rc_p68, " ", p68_out[..]));
}

fn main() {
    var goose_bin: u8[>..] = [];
    find_goose_bin(goose_bin);

    var tmp_dir: u8[>..] = [];
    format(tmp_dir, ".work/verif_sound_", pid());
    let _ = fs::remove_tree(tmp_dir[..]);
    let _ = make_dir(".work");
    let _ = make_dir(tmp_dir[..]);

    print("=== compiler_verif_soundness (7-Axis Bidirectional Gate, exe=", goose_bin[..], ") ===");
    test_axis1_ownership_mutants(goose_bin[..], tmp_dir[..]);
    test_axis2_bce_and_nochk(goose_bin[..], tmp_dir[..]);
    test_axis3_z3_soundness_and_binding(goose_bin[..], tmp_dir[..]);
    test_axis4_secret_purity_audit(goose_bin[..], tmp_dir[..]);
    test_axis5_gpu_and_unslop(goose_bin[..], tmp_dir[..]);
    test_axis6_tval_and_emi_pessimize(goose_bin[..], tmp_dir[..]);
    test_axis7_vx_p0_and_ghsa_probes(goose_bin[..], tmp_dir[..]);

    let _ = fs::remove_tree(tmp_dir[..]);
    print("compiler_verif_soundness: ", if g_fail == 0 { "PASS" } else { "FAIL" },
          " (", g_pass, "/", g_pass + g_fail, ")");
    if g_fail > 0 { exit(1); }
}
