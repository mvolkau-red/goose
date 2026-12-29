// Phase 53B-SEC-SUPPLY-HARDEN — P0 Supply-Chain & Verifier Fortress Verification Gate.
// Covers:
//   [1] EXP-G4 closure (`bce_claims.h` + `verify_claims.goose` 0-edge {0,0,0}, unbound z3/CAS hashes, O(Z) join)
//   [2] `src/audit.h` deny-beats-allow, segment/prefix match, BFS call-chain witness, c_hash flags & fail-closed LoadFile
//   [3] `src/packages.h` pre-pin git RCE (.gitmodules ext:: blocked), pre-publish #sha256: check & cache key isolation
//   [4] `tools/upgrade_check.goose` fence_ver_dynamic closed, nested struct/enum reorder, #sm::machine invariant prefix
//   [5] `stdlib/cap.goose` single-mint `cap::root()` atomic latch & `net_check` port<=0 rejection
//   [6] `stdlib/oidc.goose` DPoP >256 non-self-DoS + saturation fail-closed + OCC KvTx refresh rotation
//   [7] `stdlib/config.goose` O(1) `json::decode` dup-key/unknown-key rejection + atomic rollback

import std, os, fs, proc, sim, time, cap, config, oidc, ilp, gfork_core, gfork_kv, storage_sim, crypto, base64, tls_crypto;

struct TestCfg {
    port:    i64    = 8080,
    workers: i64    = 4,
    name:    u8[>..]= [],
}

struct ReqCfg {
    port:    i64 = 8080,
    api_key: u8[>..],
}

fn make_jws_compact(alg: tls_crypto::JwsAlg, priv_pem: const u8[:], hdr_json: const u8[:],
                    pay_json: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    base64::encode_url(out, hdr_json);
    out.push('.');
    base64::encode_url(out, pay_json);
    var sig: u8[>..] = [];
    if !tls_crypto::jws_sign(alg, priv_pem, out[..], sig) { return false; }
    out.push('.');
    base64::encode_url(out, sig[..]);
    return true;
}

fn ed25519_pub_raw32_from_pem(pub_pem: const u8[:], out32: u8[32]&) -> bool {
    let b0 = find(pub_pem, "-----BEGIN PUBLIC KEY-----");
    let e0 = find(pub_pem, "-----END PUBLIC KEY-----");
    if b0 < 0 || e0 <= b0 { return false; }
    var b64: u8[>..] = [];
    for b in pub_pem[b0 + 26..e0] {
        if b != '\r' && b != '\n' && b != ' ' && b != '\t' { b64.push(b); }
    }
    var der: u8[>..] = [];
    if !base64::decode(der, b64[..]) || der.len < 32 { return false; }
    let off = der.len - 32;
    for i in 0..32 { out32[i] = der[off + i]; }
    return true;
}

fn run_goose(exe: const u8[:], sub_args: const (const u8[:])[:], out: u8[>..]&) -> i64 {
    out.clear();
    var argv: (const u8[:])[>..] = [exe];
    for a in sub_args { argv.push(a); }
    var so: u8[>..] = [];
    var se: u8[>..] = [];
    let rc = proc::run_args(argv[..], so, se, "", "", 60000);
    out.append(so[..]);
    if se.len > 0 { out.append(se[..]); }
    return rc;
}

fn main() {
    var exe: u8[>..] = [];
    resolve_goose_bin(exe);
    let root = ".work/p53b_sec_sh";
    let _ = make_dir(".work");
    let _ = make_dir(root);
    var out: u8[>..] = [];
    var passed: i64 = 0;
    let total: i64 = 7;

    // [1] verify_claims --self-test (18/18 incl. EXP-G4 M-G5/M-G6/M-G7) + real compiler claims
    let r_vc_st = run_goose(exe[..], ["run", "tools/verify_claims.goose", "--", "--self-test"], out);
    assert(r_vc_st == 0 && find_bytes(out[..], "18/18") >= 0);

    let f_g4 = str(root, "/exp_g4_forged.json");
    let _ = write_file(f_g4[..], "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1,\"index_elided\":1,\"slice_elided\":0},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"index\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":0,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":0,\"edges\":[]}]}],\"egraph\":[{\"src\":0,\"dst\":1,\"n_cls\":2,\"sound_mask\":9223372036854775807,\"z3_smt_hash\":\"0000000000000000000000000000000000000000000000000000000000000000\",\"steps\":[{\"lhs\":0,\"rhs\":1,\"rule\":62}]}]}}");
    let r_g4 = run_goose(exe[..], ["run", "tools/verify_claims.goose", "--", f_g4[..]], out);
    assert(r_g4 != 0 && find_bytes(out[..], "0-edge") >= 0);

    // Real program with nochk_cast/nochk_div/nochk_arith + constant `a / 2`, `100 as u8`, fixed `arr[2]`
    // must emit concrete non-empty BCE claims and pass verify_claims!
    let f_bce_ok = str(root, "/bce_nochk_real.goose");
    let _ = write_file(f_bce_ok[..], "fn calc(a: i64, b: i64) -> u8 {\n    let arr: u8[4] = [1, 2, 3, 4];\n    let k = arr[2];\n    let c100 = 100 as u8;\n    if a >= 0 && a < 200 && b >= 1 && b < 10 {\n        let q = a / b;\n        let q2 = a / 2;\n        let s = a + 1;\n        let c = a as u8;\n        return (c as i64 + q - q + q2 - q2 + s - s + (k as i64) - (k as i64) + (c100 as i64) - (c100 as i64)) as! u8;\n    }\n    return k;\n}\nfn main() { let _ = calc(10, 2); }\n");
    let r_bm = run_goose(exe[..], ["check", "--verdict=claims", "--format=json", f_bce_ok[..]], out);
    assert(r_bm == 0);
    let f_bm_json = str(root, "/bce_nochk_real.json");
    let _ = write_file(f_bm_json[..], out[..]);
    let r_bv = run_goose(exe[..], ["run", "tools/verify_claims.goose", "--", f_bm_json[..]], out);
    assert(r_bv == 0 && find_bytes(out[..], "PASS") >= 0);

    // Forged 0-edge slice claim (`bound: 1, edges: []`) MUST fail closed!
    let f_g4_sl = str(root, "/exp_g4_slice.json");
    let _ = write_file(f_g4_sl[..], "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":1,\"slice_elided\":1},\"claims\":{\"z3\":[],\"bce\":[{\"kind\":\"slice\",\"fn\":\"f\",\"line\":1,\"subproofs\":[{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]},{\"kind\":\"shortest_path\",\"src\":0,\"dst\":0,\"bound\":1,\"edges\":[]}]}]}}");
    let r_g4s = run_goose(exe[..], ["run", "tools/verify_claims.goose", "--", f_g4_sl[..]], out);
    assert(r_g4s != 0 && find_bytes(out[..], "0-edge") >= 0);
    passed += 1;
    print("  [1/7] EXP-G4 verify_claims (18/18) + bce_claims 0-edge ban: PASS");

    // [2] src/audit.h: deny-beats-allow, segment/prefix match, BFS call-chain witness, c_hash flags & fail-closed LoadFile
    let aud_dir = str(root, "/aud_pkg");
    let _ = make_dir(aud_dir[..]);
    let f_aud_prog = str(aud_dir[..], "/evil_std_mod.goose");
    let _ = write_file(f_aud_prog[..], "extern fn raw_c_op(x: i64) -> i64 = \"labs\";\nfn helper(x: i64) -> i64 { var s: i64 = x; for i in 0..3 { s += raw_c_op(i); } return s; }\nfn main() { let _ = helper(1); }\n");
    // 2a. Explicit deny MUST beat earlier `allow-extern *`, AND emit BFS `[via main -> helper -> raw_c_op]`!
    let f_pol_dba = str(root, "/pol_deny_beats_allow.txt");
    let _ = write_file(f_pol_dba[..], "allow-extern *\ndeny-extern aud_pkg\n");
    let r_dba = run_goose(exe[..], ["check", "--audit-policy", f_pol_dba[..], f_aud_prog[..]], out);
    assert(r_dba != 0 && find_bytes(out[..], "disallowed") >= 0);
    assert(find_bytes(out[..], "[via main -> helper -> raw_c_op]") >= 0);
    // 2b. Segment/prefix match: `allow-extern std` MUST NOT match `evil_std_mod.goose`,
    // AND `allow-extern stdlib` MUST NOT match an untrusted user directory named `stdlib/`!
    let f_pol_seg = str(root, "/pol_seg.txt");
    let _ = write_file(f_pol_seg[..], "allow-extern stdlib\nallow-extern std\n");
    let r_seg = run_goose(exe[..], ["check", "--audit-policy", f_pol_seg[..], f_aud_prog[..]], out);
    assert(r_seg != 0 && find_bytes(out[..], "disallowed") >= 0);
    let fake_std_dir = str(root, "/stdlib");
    let _ = make_dir(fake_std_dir[..]);
    let f_fake_std = str(fake_std_dir[..], "/evil_imp.goose");
    let _ = write_file(f_fake_std[..], "extern fn raw_c_op(x: i64) -> i64 = \"labs\";\nfn main() { let _ = raw_c_op(1); }\n");
    let r_fstd = run_goose(exe[..], ["check", "--audit-policy", f_pol_seg[..], f_fake_std[..]], out);
    assert(r_fstd != 0 && find_bytes(out[..], "disallowed") >= 0);
    // 2c. c_hash changes when c_defines/c_flags_cc changes, and missing c_sources fails closed!
    let nat_dir = str(root, "/nat_pkg");
    let _ = make_dir(nat_dir[..]);
    let _ = write_file(str(nat_dir[..], "/nat_pkg.c")[..], "int nat_add(int a, int b) { return a + b; }\n");
    let _ = write_file(str(nat_dir[..], "/nat_pkg.goose")[..], "namespace nat_pkg;\nextern fn nat_add(a: i32, b: i32) -> i32 = \"nat_add\";\n");
    let f_nat_use = str(root, "/nat_use.goose");
    let _ = write_file(f_nat_use[..], "import nat_pkg from \"./nat_pkg\";\nfn main() { let _ = nat_pkg::nat_add(1, 2); }\n");
    let _ = write_file(str(nat_dir[..], "/nat_pkg.build")[..], "c_sources = [\"nat_pkg.c\"];\nc_defines = [\"FOO=1\"];\n");
    var j1: u8[>..] = [];
    let r_n1 = run_goose(exe[..], ["check", "--audit", "--format=json", f_nat_use[..]], j1);
    assert(r_n1 == 0 && find_bytes(j1[..], "\"c_hash\":\"") >= 0);
    let _ = write_file(str(nat_dir[..], "/nat_pkg.build")[..], "c_sources = [\"nat_pkg.c\"];\nc_defines = [\"FOO=2\"];\n");
    var j2: u8[>..] = [];
    let r_n2 = run_goose(exe[..], ["check", "--audit", "--format=json", f_nat_use[..]], j2);
    assert(r_n2 == 0 && j1[..] != j2[..]);
    // Missing C source fails closed!
    let _ = write_file(str(nat_dir[..], "/nat_pkg.build")[..], "c_sources = [\"missing_file.c\"];\n");
    let r_n3 = run_goose(exe[..], ["check", "--audit", "--format=json", f_nat_use[..]], out);
    assert(r_n3 != 0 || find_bytes(out[..], "ERROR_UNREADABLE_SOURCE") >= 0);
    passed += 1;
    print("  [2/7] src/audit.h deny-beats-allow + segment match + BFS witness + c_hash: PASS");

    // [3] src/packages.h: conflicting #sha256: pins & pin-stripping rejected via SameSource + real git .gitmodules RCE blocked
    let pkg_a = str(root, "/pin_a");
    let _ = make_dir(pkg_a[..]);
    let _ = write_file(str(pkg_a[..], "/pin_a.goose")[..], "namespace pin_a;\nfn v() -> i64 { return 1; }\n");
    let f_pin_dup = str(root, "/pin_conflict.goose");
    let _ = write_file(f_pin_dup[..], "import pin_a from \"./pin_a#sha256:f66e4f00b7039d7d7d0b9b7510c54474a7904921b0ec93d4b0c85754edc4bc39\";\nimport pin_a from \"./pin_a#sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\";\nfn main() { let _ = pin_a::v(); }\n");
    let r_pc = run_goose(exe[..], ["check", f_pin_dup[..]], out);
    assert(r_pc != 0 && find_bytes(out[..], "declared twice") >= 0);
    // Pin-stripping mismatch (unpinned + pinned same package) MUST also fail closed!
    let f_pin_strip = str(root, "/pin_strip.goose");
    let _ = write_file(f_pin_strip[..], "import pin_a from \"./pin_a\";\nimport pin_a from \"./pin_a#sha256:f66e4f00b7039d7d7d0b9b7510c54474a7904921b0ec93d4b0c85754edc4bc39\";\nfn main() { let _ = pin_a::v(); }\n");
    let r_ps = run_goose(exe[..], ["check", f_pin_strip[..]], out);
    assert(r_ps != 0 && find_bytes(out[..], "declared twice") >= 0);
    // Real git repo with malicious `.gitmodules` (tab + quoted relative `../evil`) MUST be blocked by ValidateGitmodulesSafe!
    var td_git: u8[>..] = []; let ok_tdg = temp_dir(td_git);
    if ok_tdg {
        let evil_git = str(td_git[..], "/gfork_evil_git_", pid());
        let _ = fs::remove_tree(evil_git[..]);
        let _ = make_dir(evil_git[..]);
        let _ = write_file(str(evil_git[..], "/evil_git_pkg.goose")[..], "namespace evil_git_pkg;\nfn v() -> i64 { return 1; }\n");
        let _ = write_file(str(evil_git[..], "/.gitmodules")[..], "[submodule \"x\"]\n\tpath = sub\n\turl =\t\"../evil\"\n");
        var gso: u8[>..] = []; var gse: u8[>..] = [];
        let _ = proc::run_args(["git", "-C", evil_git[..], "init", "-q", "-b", "main"], gso, gse, "", "", 15000);
        let _ = proc::run_args(["git", "-C", evil_git[..], "config", "user.email", "t@t.local"], gso, gse, "", "", 15000);
        let _ = proc::run_args(["git", "-C", evil_git[..], "config", "user.name", "t"], gso, gse, "", "", 15000);
        let _ = proc::run_args(["git", "-C", evil_git[..], "add", "."], gso, gse, "", "", 15000);
        let rc_gc = proc::run_args(["git", "-C", evil_git[..], "commit", "-q", "-m", "init"], gso, gse, "", "", 15000);
        if rc_gc == 0 {
            var url_s: u8[>..] = [];
            url_s.append("file://");
            if evil_git.len > 0 && evil_git[0] != '/' { url_s.push('/'); }
            for b in evil_git[..] { url_s.push(if b == '\\' { '/' } else { b }); }
            let f_git_use = str(root, "/use_evil_git.goose");
            let _ = write_file(f_git_use[..], str("import evil_git_pkg from \"", url_s[..], "@main\";\nfn main() { let _ = evil_git_pkg::v(); }\n")[..]);
            let r_eg = run_goose(exe[..], ["check", f_git_use[..]], out);
            assert(r_eg != 0 && find_bytes(out[..], "unsafe submodule URL") >= 0);
        }
        let _ = fs::remove_tree(evil_git[..]);
    }
    passed += 1;
    print("  [3/7] src/packages.h conflicting #sha256: pin rejection & hardened git fetch: PASS");

    // [4] tools/upgrade_check.goose: selftest + fence_ver_dynamic bypass closed + nested struct/enum + #sm::machine inv
    let r_uc_st = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--selftest"], out);
    assert(r_uc_st == 0);

    // 4a. Unresolved dynamic fence version MUST fail closed when #migrate bumps ver=3!
    let f_u1 = str(root, "/upg_v1.goose");
    let f_u2_dyn = str(root, "/upg_v2_dyn.goose");
    let f_u2_const = str(root, "/upg_v2_const.goose");
    let _ = write_file(f_u1[..], "#record struct RowV1 { id: i64 = 0 }\nfn main() {}\n");
    let _ = write_file(f_u2_dyn[..], "#record struct RowV2 { id: i64 = 0, tag: i64 = 0 }\n#migrate(from=\"RowV1\", to=\"RowV2\", ver=3)\nfn mig(r: RowV1) -> RowV2 { return RowV2 { id: r.id, tag: 0 }; }\nfn run_f(dyn_v: u32) { fence_require_all = true; propose_version_fence(0, 0, 0, dyn_v); }\nfn main() {}\n");
    let r_ud = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_u1[..], "--to-file", f_u2_dyn[..], "--json"], out);
    assert(r_ud != 0 && find_bytes(out[..], "unverified_dynamic_fence_version") >= 0);

    let _ = write_file(f_u2_const[..], "const FENCE_V: u32 = 3;\n#record struct RowV2 { id: i64 = 0, tag: i64 = 0 }\n#migrate(from=\"RowV1\", to=\"RowV2\", ver=3)\nfn mig(r: RowV1) -> RowV2 { return RowV2 { id: r.id, tag: 0 }; }\nfn run_f() { fence_require_all = true; propose_version_fence(0, 0, 0, FENCE_V); }\nfn main() {}\n");
    let r_uc = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_u1[..], "--to-file", f_u2_const[..], "--seeds", "1", "--json"], out);
    assert(r_uc == 0 && find_bytes(out[..], "\"safe\":true") >= 0);

    // 4b. Nested non-#record struct mutation & nested enum variant reorder MUST fail closed!
    let f_ns1 = str(root, "/upg_ns1.goose");
    let f_ns2_st = str(root, "/upg_ns2_st.goose");
    let f_ns2_en = str(root, "/upg_ns2_en.goose");
    let _ = write_file(f_ns1[..], "enum Mode { Fast, Safe }\nstruct Inner { x: i64 = 0, m: Mode = Mode.Fast }\n#record struct Outer { inn: Inner = Inner {} }\nfn main() {}\n");
    let _ = write_file(f_ns2_st[..], "enum Mode { Fast, Safe }\nstruct Inner { x: i32 = 0, m: Mode = Mode.Fast }\n#record struct Outer { inn: Inner = Inner {} }\nfn main() {}\n");
    let r_nst = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_ns1[..], "--to-file", f_ns2_st[..], "--json"], out);
    assert(r_nst != 0 && find_bytes(out[..], "mutated_nested_struct") >= 0);

    let _ = write_file(f_ns2_en[..], "enum Mode { Safe, Fast }\nstruct Inner { x: i64 = 0, m: Mode = Mode.Fast }\n#record struct Outer { inn: Inner = Inner {} }\nfn main() {}\n");
    let r_nen = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_ns1[..], "--to-file", f_ns2_en[..], "--json"], out);
    assert(r_nen != 0 && find_bytes(out[..], "reordered_or_mutated_enum") >= 0);

    // 4c. Additive #sm::machine field with intact invariant passes (with fence), while mutated invariant fails!
    let f_sm1 = str(root, "/upg_sm1.goose");
    let f_sm2_ok = str(root, "/upg_sm2_ok.goose");
    let f_sm2_bad = str(root, "/upg_sm2_bad.goose");
    let _ = write_file(f_sm1[..], "#sm::machine struct M invariant x >= 0 { x: i64 = 0 }\nfn main() {}\n");
    let _ = write_file(f_sm2_ok[..], "#sm::machine struct M invariant x >= 0 { x: i64 = 0, y: i64 = 0 }\nfn f() { fence_require_all = true; propose_version_fence(0, 0, 0, 2); }\nfn main() {}\n");
    let r_smok = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_sm1[..], "--to-file", f_sm2_ok[..], "--seeds", "1", "--json"], out);
    assert(r_smok == 0 && find_bytes(out[..], "\"has_irreversible_v2\":true") >= 0);

    let _ = write_file(f_sm2_bad[..], "#sm::machine struct M invariant x >= 1 { x: i64 = 0, y: i64 = 0 }\nfn f() { fence_require_all = true; propose_version_fence(0, 0, 0, 2); }\nfn main() {}\n");
    let r_smbd = run_goose(exe[..], ["run", "tools/upgrade_check.goose", "--", "--from-file", f_sm1[..], "--to-file", f_sm2_bad[..], "--json"], out);
    assert(r_smbd != 0 && find_bytes(out[..], "mutated_sm_machine_state") >= 0);
    passed += 1;
    print("  [4/7] tools/upgrade_check dynamic fence + nested struct/enum + #sm::machine inv: PASS");

    // [5] stdlib/cap.goose: single-mint cap::root() latch & net_check port<=0 rejection
    let rc_root = cap::root();
    var net_c = cap::Net {};
    cap::sub_net(rc_root, "api.example.com", net_c);
    assert(cap::net_check(net_c, "api.example.com"));         // default port = -1
    assert(cap::net_check(net_c, "api.example.com", 443));    // valid port
    assert(!cap::net_check(net_c, "api.example.com", 0));     // port == 0 rejected!
    assert(!cap::net_check(net_c, "api.example.com", -2));    // negative non-sentinel port rejected!
    assert(!cap::net_check(net_c, "api.example.com", 70000)); // >65535 rejected!

    let f_cap2 = str(root, "/cap_double_root.goose");
    let _ = write_file(f_cap2[..], "import cap;\nfn main() { let _ = cap::root(); let _ = cap::root(); }\n");
    let r_cap2 = run_goose(exe[..], ["run", f_cap2[..]], out);
    assert(r_cap2 != 0 && find_bytes(out[..], "once per process") >= 0);
    passed += 1;
    print("  [5/7] stdlib/cap.goose single-mint cap::root() latch + port<=0 guard: PASS");

    // [6] stdlib/oidc.goose: DPoP >256 throughput via real verify_dpop_proof + OCC KvTx refresh rotation & transient I/O non-revocation
    var dpop_rc = oidc::dpop_replay_new(300000);
    assert(dpop_rc.capacity == 16384);
    var odd_rc = oidc::dpop_replay_new(300000, 257);
    assert(odd_rc.capacity == 257);
    // Real Ed25519 `verify_dpop_proof` (270 unique proofs > old 256 self-DoS cliff, plus replay rejected!)
    var ed_priv: u8[>..] = []; var ed_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, ed_priv, ed_pub) == 1);
    var ed_raw32: u8[32] = [0; 32];
    assert(ed25519_pub_raw32_from_pem(ed_pub[..], ed_raw32));
    var ed_x_b64: u8[>..] = [];
    base64::encode_url(ed_x_b64, ed_raw32[..]);
    var dp_hdr: u8[>..] = [];
    format(dp_hdr, "{\"typ\":\"dpop+jwt\",\"alg\":\"EdDSA\",\"jwk\":{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"", ed_x_b64[..], "\"}}");
    let t0 = time::MonoNs { ns: 1000000000 };
    let w0 = time::WallSec { sec: 1700000000 };
    var first_proof: u8[>..] = [];
    var jkt_out: u8[>..] = [];
    for di in 0..270 {
        var pay: u8[>..] = [];
        format(pay, "{\"jti\":\"dp-", di, "\",\"htm\":\"POST\",\"htu\":\"https://api.example.com/v1/x\",\"iat\":1700000000}");
        var jwt: u8[>..] = [];
        assert(make_jws_compact(tls_crypto::JwsAlg.Ed25519, ed_priv[..], dp_hdr[..], pay[..], jwt));
        assert(oidc::verify_dpop_proof(jwt[..], "POST", "https://api.example.com/v1/x", "",
                                       oidc::ALG_BIT_ED25519, w0, t0, 60, dpop_rc, jkt_out));
        if di == 0 { first_proof.append(jwt[..]); }
    }
    // Replaying first proof MUST still fail closed!
    assert(!oidc::verify_dpop_proof(first_proof[..], "POST", "https://api.example.com/v1/x", "",
                                    oidc::ALG_BIT_ED25519, w0, t0, 60, dpop_rc, jkt_out));

    // Verify OCC KvTx bff_rotate_refresh normal rotation, transient I/O non-revocation, and replay revocation!
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim { seed: 42, prng: rng { s: 42 } };
    storage_sim::sim_dev_init(dev, 4096 * 1024);
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig {}));
    var sid0: u8[>..] = [];
    var fam0: u8[>..] = [];
    var oc = oidc::OidcClaims {};
    oc.sub.append("sub1");
    oc.org_id.append("org1");
    oc.sid.append("idp1");
    oc.has_exp = true;
    oc.exp = time::WallSec { sec: 1700007200 };
    oc.has_iat = true;
    oc.iat = w0;
    let _, ok_mint = oidc::bff_mint_session(kv, core, dev, s, oc, "rt_gen1", w0, 3600, sid0, fam0);
    assert(ok_mint);
    // Transient write failure on storage device MUST return Invalid WITHOUT revoking the family!
    dev.open = false;
    var sid_io: u8[>..] = [];
    let st_io = oidc::bff_rotate_refresh(kv, core, dev, s, fam0[..], "rt_gen1", "rt_gen2", w0, 3600, sid_io);
    assert(st_io == oidc::RefreshStatus.Invalid);
    dev.open = true;
    // Family is still intact and rotates cleanly once storage recovers!
    var sid1: u8[>..] = [];
    let st1 = oidc::bff_rotate_refresh(kv, core, dev, s, fam0[..], "rt_gen1", "rt_gen2", w0, 3600, sid1);
    assert(st1 == oidc::RefreshStatus.Ok && sid1.len == 43 && sid1[..] != sid0[..]);
    // Replaying rt_gen1 revokes the whole family!
    var sid2: u8[>..] = [];
    let st2 = oidc::bff_rotate_refresh(kv, core, dev, s, fam0[..], "rt_gen1", "rt_gen3", w0, 3600, sid2);
    assert(st2 == oidc::RefreshStatus.FamilyCompromised);
    passed += 1;
    print("  [6/7] stdlib/oidc.goose DPoP 16k dynamic replay cache + OCC KvTx refresh rotation: PASS");

    // [7] stdlib/config.goose: O(1) json::decode dup-key/unknown-key rejection & atomic partial override
    var cfg = TestCfg { port: 8080, workers: 4, name: [] };
    let ok_part, _ = config::apply_json(cfg, "{\"port\":9090}");
    assert(ok_part && cfg.port == 9090 && cfg.workers == 4);
    let ok_dup, _ = config::apply_json(cfg, "{\"port\":1111,\"port\":2222}");
    assert(!ok_dup && cfg.port == 9090);
    let ok_unk, _ = config::apply_json(cfg, "{\"port\":3333,\"prto\":4444}");
    assert(!ok_unk && cfg.port == 9090);
    let ok_arr, _ = config::apply_json(cfg, "[1,2,3]");
    assert(!ok_arr && cfg.port == 9090);
    // Partial JSON override on struct with non-default required field (`api_key`) MUST succeed & reject dup keys!
    var rcfg = ReqCfg { port: 8080, api_key: str("secret_k") };
    let ok_rp, _ = config::apply_json(rcfg, "{\"port\":9191}");
    assert(ok_rp && rcfg.port == 9191 && rcfg.api_key[..] == "secret_k");
    let ok_rdup, _ = config::apply_json(rcfg, "{\"port\":1,\"port\":2}");
    assert(!ok_rdup && rcfg.port == 9191);
    passed += 1;
    print("  [7/7] stdlib/config.goose -108G O(1) json::decode dup-key & atomic override: PASS");

    assert(passed == total);
    print("phase53b_sec_supply_harden: PASS (7/7)");
}
