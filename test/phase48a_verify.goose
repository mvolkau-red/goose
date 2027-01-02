// Phase 48 / Stage 48A Verification Suite (`test/phase48a_verify.goose`):
//   1. Single-shot `goose build --verdict=full` -> `.note.gfork.cert`/`.gfcert` -> `--seal-cert` ->
//      `--verify-cert` PASS -> 1-byte `.text` tamper REJECTED -> unapproved `extern`/`trusted` fn
//      REJECTED -> `vsr_admit_node_join` / `s3_dr_admit_restore` / `model_slot_admit_swap` /
//      `gfork_ml::ring_publish_certified` PASS & fail-closed REJECT!
//   2. `CP-141` `verify_claims.goose`: `--verify-lrat` (valid PASS, corrupted hint FAIL),
//      `--recheck-smt` on `--dump-smt` `.smt2` files, and unified `claims.egraph` + `claims.prism_ovi`.
//   3. `CP-167`: `AutoPlanState` `#sm::machine` `sm::flow_harness_bfs` PASS + 112,500-state `tla_sts1`
//      Zstd snapshot (`0` BFS transitions on new passing & failing invariants, `>= 5x` faster!).
//   4. `CP-168b`: Zero-BFS `tla_sts1` Equivalence Probes (`EQUIVALENT_IN_CFG` `seen_not_listed` vs
//      `PROBE_VIOLATED` with witness in `<150 ms`), `PartialActionRetain` `U(I_k)` guard,
//      Size-1 -> Size-2 bound escalation (`@mutex`), & Z3 full-conjunction subsumption (`I1 /\ I2 => I3`).
//   5. `CP-169b`: `gzip`/`zstd` + `std::find_bytes` 0-diff parity across short/repetitive/256 KiB buffers.
import std, os, fs, proc, json, blake3, base64, cas, gzip, zstd, tls_crypto;
import gfork_cluster;
import gfork_ml;
import gfork_tla;
import auto_plan_sm from "../tools/tla";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, label: const u8[:], detail: const u8[:] = "") {
    if cond {
        print("PASS: ", label);
        g_pass += 1;
    } else {
        print("FAIL: ", label);
        if detail.len > 0 { print("  detail: ", detail); }
        g_fail += 1;
    }
}

fn find_bin(env_k: const u8[:], win_p: const u8[:], wsl_p: const u8[:], fallback: const u8[:], out: u8[>..]&) {
    out.clear();
    if env(env_k, out) && out.len > 0 { return; }
    #if TARGET_OS == "windows" {
        if file_exists(win_p) { out.append(win_p); return; }
    } else {
        if file_exists(wsl_p) { out.append(wsl_p); return; }
    }
    out.append(fallback);
}

fn make_ed25519_pem_pair(priv_pem_out: u8[>..]&, pub_pem_out: u8[>..]&) {
    var pr: u8[>..] = [];
    var pu: u8[>..] = [];
    assert(tls_crypto::keygen_ed25519(pr, pu) == 1 && pr.len == 32 && pu.len == 32);
    // RFC 8410 PKCS#8 private key (16B prefix + 32B seed) & SPKI public key (12B prefix + 32B pub)
    let priv_hdr: u8[16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    let pub_hdr: u8[12]  = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    var priv_der: u8[>..] = [];
    priv_der.append(priv_hdr[..]);
    priv_der.append(pr[..]);
    var pub_der: u8[>..] = [];
    pub_der.append(pub_hdr[..]);
    pub_der.append(pu[..]);
    var priv_b64: u8[>..] = [];
    var pub_b64: u8[>..] = [];
    base64::encode(priv_b64, priv_der[..]);
    base64::encode(pub_b64, pub_der[..]);
    priv_pem_out.clear();
    format(priv_pem_out, "-----BEGIN PRIVATE KEY-----\n", priv_b64[..], "\n-----END PRIVATE KEY-----\n");
    pub_pem_out.clear();
    format(pub_pem_out, "-----BEGIN PUBLIC KEY-----\n", pub_b64[..], "\n-----END PUBLIC KEY-----\n");
}

fn test_1_cert_and_cluster_admission(tmp_dir: const u8[:], goose_bin: const u8[:]) {
    var src_ok: u8[>..] = [];
    fs::join(src_ok, tmp_dir, "cert_ok.goose");
    let code_ok = str(
        "pure fn safe_add(a: i64, b: i64) -> i64\n",
        "    requires a >= 0 && b >= 0 && a <= 1000 && b <= 1000\n",
        "    ensures result >= 0 && result <= 2000\n",
        "{ return a + b; }\n",
        "fn main() { let v = safe_add(12, 30); if v != 42 { exit(1); } }\n"
    );
    assert(write_file(src_ok, code_ok));

    var bin_ok: u8[>..] = [];
    fs::join(bin_ok, tmp_dir, if TARGET_OS == "windows" { "cert_ok.exe" } else { "cert_ok" });
    var bout: u8[>..] = [];
    var berr: u8[>..] = [];
    let brc = proc::run_args([goose_bin, "build", "--verdict=full", src_ok, "-o", bin_ok], bout, berr, "", "", 60000);
    check(brc == 0 && file_exists(bin_ok), "1a: single-shot `goose build --verdict=full` succeeds", str(bout, "\n", berr));
    if brc != 0 { return; }

    var bin_bytes: u8[>..] = [];
    assert(read_file(bin_ok, bin_bytes));
    let sec, ok_sec = cert_admit::extract_binary_sections(bin_bytes[..]);
    check(ok_sec && sec.valid && sec.text_sz > 0 && sec.cert_sz > 0, "1b: embedded `.gfcert`/`.note.gfork.cert` + `.text` extracted");

    // Create Tier-2 CAS receipt dir & compute Merkle root
    var cas_dir: u8[>..] = [];
    fs::join(cas_dir, tmp_dir, "cas_certs");
    assert(fs::make_dirs(cas_dir));
    assert(cas::put_receipt("deadbeef00000000000000000000000000000000000000000000000000000001",
                            "tla-auto", true, "{\"rc\":0}", cas_dir[..]));
    var cas_root: u8[>..] = [];
    cert_admit::compute_cas_receipts_merkle_root(cas_dir[..], cas_root);
    check(cas_root.len == 64 && cas_root[..] != cert_admit::CERT_ZERO_HEX64, "1c: Tier-2 CAS `gfork.receipt.v1` Merkle root computed");

    // Generate Ed25519 PEM keypair & seal in-place (preserving `.text` untouched!)
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    make_ed25519_pem_pair(priv_pem, pub_pem);
    let model_mmr = "1111111111111111111111111111111111111111111111111111111111111111";

    var err_s: u8[>..] = [];
    let seal_ok = cert_admit::seal_binary_cert(bin_ok, priv_pem[..], pub_pem[..], "", cas_root[..], "", model_mmr, err_s);
    check(seal_ok, "1d: `seal_binary_cert` seals Ed25519 + DICE* CDI in-place", err_s);

    var sealed_bytes: u8[>..] = [];
    assert(read_file(bin_ok, sealed_bytes));
    var pol = cert_admit::CertAdmitPolicy { .. };
    pol.trusted_pub_pem.append(pub_pem[..]);
    pol.expected_cas_root.append(cas_root[..]);
    pol.require_cas_root = true;
    var ci = cert_admit::CertInfo { .. };
    err_s.clear();
    let v_ok = cert_admit::verify_binary_cert(sealed_bytes[..], pol, ci, err_s);
    check(v_ok, "1e: unmodified certified binary passes `verify_binary_cert`", err_s);

    // Cluster admission hooks + ModelSlotRing certified swap
    var e1: u8[>..] = [];
    let vsr_ok = cert_admit::vsr_admit_node_join(sealed_bytes[..], pol, e1);
    var e2: u8[>..] = [];
    let s3_ok = cert_admit::s3_dr_admit_restore(sealed_bytes[..], pol, e2);
    var e3: u8[>..] = [];
    let ms_ok = cert_admit::model_slot_admit_swap(sealed_bytes[..], model_mmr, pol, e3);
    check(vsr_ok && s3_ok && ms_ok, "1f: `vsr_admit_node_join` + `s3_dr_admit_restore` + `model_slot_admit_swap` ADMIT valid binary", str(e1, ";", e2, ";", e3));

    // Flip 1 byte in `.text` AND test wrong pinned Ed25519 pubkey -> ALL admission hooks MUST reject fail-closed!
    var tampered: u8[>..] = [];
    tampered.append(sealed_bytes[..]);
    let flip_pos = sec.text_off + (sec.text_sz / 2);
    tampered[flip_pos] = tampered[flip_pos] ^ 0x01;
    err_s.clear();
    let v_tamp = cert_admit::verify_binary_cert(tampered[..], pol, ci, err_s);
    let vsr_tamp = cert_admit::vsr_admit_node_join(tampered[..], pol, e1);
    let s3_tamp = cert_admit::s3_dr_admit_restore(tampered[..], pol, e2);
    let ms_tamp = cert_admit::model_slot_admit_swap(tampered[..], model_mmr, pol, e3);
    var priv_wrong: u8[>..] = [];
    var pub_wrong: u8[>..] = [];
    make_ed25519_pem_pair(priv_wrong, pub_wrong);
    var pol_wrong = cert_admit::CertAdmitPolicy { .. };
    pol_wrong.trusted_pub_pem.append(pub_wrong[..]);
    err_s.clear();
    let v_wrong_key = cert_admit::verify_binary_cert(sealed_bytes[..], pol_wrong, ci, err_s);
    check(!v_tamp && !vsr_tamp && !s3_tamp && !ms_tamp && !v_wrong_key,
          "1g: 1-byte `.text` flip & wrong Ed25519 key REJECTED fail-closed across all cluster admission hooks");

    // Unapproved `trusted fn` -> rejected fail-closed by strict TCB policy!
    var src_tcb: u8[>..] = [];
    fs::join(src_tcb, tmp_dir, "cert_tcb.goose");
    let code_tcb = str(
        "trusted fn raw_escape(x: i64) -> i64 { return x + 1; }\n",
        "fn main() { let v = raw_escape(41); if v != 42 { exit(1); } }\n"
    );
    assert(write_file(src_tcb, code_tcb));
    var bin_tcb: u8[>..] = [];
    fs::join(bin_tcb, tmp_dir, if TARGET_OS == "windows" { "cert_tcb.exe" } else { "cert_tcb" });
    bout.clear(); berr.clear();
    let brc2 = proc::run_args([goose_bin, "build", "--verdict=full", src_tcb, "-o", bin_tcb], bout, berr, "", "", 60000);
    if brc2 == 0 && file_exists(bin_tcb) {
        err_s.clear();
        assert(cert_admit::seal_binary_cert(bin_tcb, priv_pem[..], pub_pem[..], "", cas_root[..], "", model_mmr, err_s));
        var tcb_bytes: u8[>..] = [];
        assert(read_file(bin_tcb, tcb_bytes));
        err_s.clear();
        let v_tcb = cert_admit::verify_binary_cert(tcb_bytes[..], pol, ci, err_s);
        check(!v_tcb && find_bytes(err_s[..], "unapproved") >= 0,
              "1h: unapproved `trusted fn` REJECTED fail-closed by TCB allowlist", err_s);
        // Explicitly allowlisting `raw_escape` admits it!
        pol.allowed_trusted_csv.clear();
        pol.allowed_trusted_csv.append("raw_escape");
        err_s.clear();
        let v_tcb_ok = cert_admit::verify_binary_cert(tcb_bytes[..], pol, ci, err_s);
        check(v_tcb_ok, "1i: explicitly allowlisted `trusted fn` ADMITTED", err_s);
    } else {
        check(false, "1h: build cert_tcb failed", str(bout, "\n", berr));
    }

    // `gfork_ml::ring_publish_certified` fail-closed gate
    var ring = gfork_ml::ModelSlotRing {};
    gfork_ml::ring_init(ring);
    defer gfork_ml::ring_close(ring);
    let page1, okp1 = build_shared<u8>(64) { pb =>
        let dst = page_slice_mut<u8>(pb);
        for i in 0..64 { dst[i] = 0x42; }
        true
    };
    let page2, okp2 = build_shared<u8>(64) { pb =>
        let dst = page_slice_mut<u8>(pb);
        for i in 0..64 { dst[i] = 0x43; }
        true
    };
    assert(okp1 && okp2);
    let dig: u8[32] = [0x11; 32];
    let _, rej_pub = gfork_ml::ring_publish_certified(ring, page1, dig, false);
    let mh, acc_pub = gfork_ml::ring_publish_certified(ring, page2, dig, ms_ok);
    check(!rej_pub && acc_pub && mh.valid, "1j: `ring_publish_certified` rejects uncertified & admits certified model swap");
}

fn test_2_verify_claims_lrat_and_smt(tmp_dir: const u8[:], goose_bin: const u8[:]) {
    // 2a. Valid DIMACS CNF + LRAT proof -> PASS, corrupted hint -> FAIL!
    var cnf_p: u8[>..] = [];
    var lrat_ok: u8[>..] = [];
    var lrat_bad: u8[>..] = [];
    fs::join(cnf_p, tmp_dir, "unsat.cnf");
    fs::join(lrat_ok, tmp_dir, "unsat_ok.lrat");
    fs::join(lrat_bad, tmp_dir, "unsat_bad.lrat");
    let cnf_txt = "p cnf 2 4\n1 2 0\n-1 2 0\n1 -2 0\n-1 -2 0\n";
    let lrat_valid_txt = "5 2 0 1 2 0\n6 0 5 3 4 0\n";
    let lrat_corrupt_txt = "5 2 0 1 3 0\n6 0 5 3 4 0\n";
    assert(write_file(cnf_p, cnf_txt));
    assert(write_file(lrat_ok, lrat_valid_txt));
    assert(write_file(lrat_bad, lrat_corrupt_txt));

    var out1: u8[>..] = []; var err1: u8[>..] = [];
    let rc_ok = proc::run_args([goose_bin, "run", "tools/verify_claims.goose", "--", "--verify-lrat", cnf_p, lrat_ok], out1, err1, "", "", 30000);
    check(rc_ok == 0, "2a: `verify_claims --verify-lrat` PASSES valid RUP/LRAT proof", str(out1, "\n", err1));

    var out2: u8[>..] = []; var err2: u8[>..] = [];
    let rc_bad = proc::run_args([goose_bin, "run", "tools/verify_claims.goose", "--", "--verify-lrat", cnf_p, lrat_bad], out2, err2, "", "", 30000);
    // Also exercise non-unit hint rejection (`unassigned_cnt > 1`) on a 3-literal clause!
    var cnf3_p: u8[>..] = [];
    var lrat3_bad: u8[>..] = [];
    fs::join(cnf3_p, tmp_dir, "nonunit.cnf");
    fs::join(lrat3_bad, tmp_dir, "nonunit_bad.lrat");
    assert(write_file(cnf3_p, "p cnf 3 2\n1 2 3 0\n-1 -2 -3 0\n"));
    assert(write_file(lrat3_bad, "3 3 0 1 2 0\n")); // ~3 => clause 1 (1 2 3) still has 2 open lits {1, 2}!
    var out_nu: u8[>..] = []; var err_nu: u8[>..] = [];
    let rc_nu = proc::run_args([goose_bin, "run", "tools/verify_claims.goose", "--", "--verify-lrat", cnf3_p, lrat3_bad], out_nu, err_nu, "", "", 30000);
    check(rc_bad != 0 && rc_nu != 0 && find_bytes(err_nu[..], "not unit") >= 0,
          "2b: `verify_claims --verify-lrat` REJECTS corrupted & non-unit LRAT hints", str(out_nu, "\n", err_nu));

    // 2c. `--dump-smt` + `--recheck-smt`
    var smt_dir: u8[>..] = [];
    fs::join(smt_dir, tmp_dir, "smt_dump");
    assert(fs::make_dirs(smt_dir));
    var src_ok: u8[>..] = [];
    fs::join(src_ok, tmp_dir, "cert_ok.goose");
    out1.clear(); err1.clear();
    let drc = proc::run_args([goose_bin, "check", "--contracts=prove", str("--dump-smt=", smt_dir), src_ok], out1, err1, "", "", 30000);
    check(drc == 0, "2c: `goose check --dump-smt` exports SMT2 goals", str(out1, "\n", err1));

    out2.clear(); err2.clear();
    let rrc = proc::run_args([goose_bin, "run", "tools/verify_claims.goose", "--", "--recheck-smt", smt_dir], out2, err2, "", "", 30000);
    // If an external solver (bitwuzla/cvc5/z3) is on PATH, rrc == 0; if not installed, verify explicit solver-not-found fail-closed message!
    let solver_missing = find_bytes(out2[..], "no SMT solver found") >= 0 || find_bytes(err2[..], "no SMT solver found") >= 0;
    check(rrc == 0 || solver_missing, "2d: `verify_claims --recheck-smt` replays `.smt2` (or reports missing external solver fail-closed)", str(out2, "\n", err2));
}

fn test_3_tla_sts1_and_auto_plan_sm(tmp_dir: const u8[:], tlc_bin: const u8[:]) {
    // 3a. `AutoPlanState` `#sm::machine` exhaustive `sm::flow_harness_bfs` proof!
    let rep = verify_auto_plan_sm();
    check(rep.ok && !rep.truncated && rep.violations == 0 && rep.states >= 100 && rep.transitions >= 150,
          str("3a: `AutoPlanState` #sm::machine FlowHarness BFS PASS (states=", rep.states, ", trans=", rep.transitions, ")"));

    // 3b. 112,500-state TLA+ spec: full BFS saves `tla_sts1`; adding new passing & failing invariants
    //     hits `--load-sts` with 0 BFS transitions (>= 5x-10x faster!).
    var sp1: u8[>..] = []; fs::join(sp1, tmp_dir, "BigGrid.tla");
    var cf1: u8[>..] = []; fs::join(cf1, tmp_dir, "BigGrid.cfg");
    var sp2: u8[>..] = []; fs::join(sp2, tmp_dir, "BigGridV2.tla");
    var cf2: u8[>..] = []; fs::join(cf2, tmp_dir, "BigGridV2.cfg");
    var sp3: u8[>..] = []; fs::join(sp3, tmp_dir, "BigGridV3.tla");
    var cf3: u8[>..] = []; fs::join(cf3, tmp_dir, "BigGridV3.cfg");
    var snap_p: u8[>..] = []; fs::join(snap_p, tmp_dir, "biggrid.tla_sts");

    let base_body = str(
        "EXTENDS Naturals\n",
        "VARIABLES a, b, c\n",
        "Init == a = 0 /\\ b = 0 /\\ c = 0\n",
        "IncA == \\E d \\in 1..14 : a + d <= 49 /\\ a' = a + d /\\ UNCHANGED <<b, c>>\n",
        "IncB == \\E d \\in 1..14 : b + d <= 49 /\\ b' = b + d /\\ UNCHANGED <<a, c>>\n",
        "IncC == \\E d \\in 1..14 : c + d <= 44 /\\ c' = c + d /\\ UNCHANGED <<a, b>>\n",
        "Next == IncA \\/ IncB \\/ IncC\n",
        "TypeOK == a \\in 0..49 /\\ b \\in 0..49 /\\ c \\in 0..44\n"
    );
    assert(write_file(sp1, str("---- MODULE BigGrid ----\n", base_body, "====\n")));
    assert(write_file(cf1, "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT TypeOK\n"));
    assert(write_file(sp2, str("---- MODULE BigGridV2 ----\n", base_body, "InvSum == a + b + c <= 200\n====\n")));
    assert(write_file(cf2, "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT TypeOK\nINVARIANT InvSum\n"));
    assert(write_file(sp3, str("---- MODULE BigGridV3 ----\n", base_body, "InvBad == a + b + c < 100\n====\n")));
    assert(write_file(cf3, "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT TypeOK\nINVARIANT InvBad\n"));

    var out1: u8[>..] = []; var err1: u8[>..] = [];
    let t0 = clock_ns();
    let rc1 = proc::run_args([tlc_bin, "--exact", "--save-sts", snap_p, sp1, cf1], out1, err1, "", "", 60000);
    let ms_bfs = (clock_ns() - t0) / 1000000;
    check(rc1 == 0 && file_exists(snap_p) && find_bytes(out1[..], "112500 distinct states") >= 0,
          str("3b: 112,500-state BFS saved `tla_sts1` snapshot (", ms_bfs, " ms)"), str(out1, "\n", err1));
    if rc1 != 0 { return; }

    var out2: u8[>..] = []; var err2: u8[>..] = [];
    let t1 = clock_ns();
    let rc2 = proc::run_args([tlc_bin, "--load-sts", snap_p, sp2, cf2], out2, err2, "", "", 60000);
    let ms_sts = (clock_ns() - t1) / 1000000;
    let speedup = if ms_sts > 0 { (ms_bfs as f64) / ms_sts } else { 99.0 };
    check(rc2 == 0 && find_bytes(out2[..], "0 BFS transitions") >= 0 && speedup >= 10.0,
          str("3c: new passing invariant hit `tla_sts1` with 0 BFS transitions (", ms_sts, " ms vs ", ms_bfs, " ms BFS, ", speedup, "x faster)"),
          str(out2, "\n", err2));

    var out3: u8[>..] = []; var err3: u8[>..] = [];
    let rc3 = proc::run_args([tlc_bin, "--load-sts", snap_p, sp3, cf3], out3, err3, "", "", 60000);
    check(rc3 == 12 && find_bytes(out3[..], "InvBad") >= 0 && find_bytes(out3[..], "State 1:") >= 0,
          "3d: new failing invariant over `tla_sts1` returns exit 12 with exact counterexample trace", str(out3, "\n", err3));
}

fn test_4_cp168b_probes_bounds_and_z3_subsumption(tmp_dir: const u8[:], goose_bin: const u8[:], tlc_bin: const u8[:], t2g_bin: const u8[:]) {
    // 4a. Z3 full-conjunction subsumption (`I1 /\ I2 => I3` where neither I1 nor I2 alone implies I3!)
    var z_tla: u8[>..] = []; fs::join(z_tla, tmp_dir, "Subsum3.tla");
    var z_cfg: u8[>..] = []; fs::join(z_cfg, tmp_dir, "Subsum3.cfg");
    let z_spec = str(
        "---- MODULE Subsum3 ----\n",
        "EXTENDS Integers\n",
        "VARIABLES x, y\n",
        "Init == x = 0 /\\ y = 0\n",
        "Next == x' = x + 1 /\\ y' = y + 1\n",
        "InvA == x >= 0\n",
        "InvB == y >= 0\n",
        "InvC == x + y >= 0\n",
        "====\n"
    );
    assert(write_file(z_tla, z_spec));
    assert(write_file(z_cfg, "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT InvA\nINVARIANT InvB\nINVARIANT InvC\n"));
    var pout: u8[>..] = []; var perr: u8[>..] = [];
    let prc = proc::run_args([t2g_bin, "--prove", z_tla, z_cfg], pout, perr, "", "", 30000);
    var smt_p: u8[>..] = []; fs::join(smt_p, tmp_dir, "subsum3.smt2");
    if prc == 0 && write_file(smt_p, pout[..]) {
        var zout: u8[>..] = []; var zerr: u8[>..] = [];
        let zrc = proc::run_args([goose_bin, "--tla-prove", smt_p, "--format=json"], zout, zerr, "", "", 30000);
        let caught_conj = find_bytes(zout[..], "\"inv\":\"InvC\"") >= 0 && find_bytes(zout[..], "&") >= 0;
        check(zrc == 0 && caught_conj, "4a: Z3 full-conjunction subsumption catches `InvA /\\ InvB => InvC`", str(zout, "\n", zerr));
    } else {
        check(false, "4a: tla2goose --prove failed", str(pout, "\n", perr));
    }

    // 4b. Zero-BFS `tla_sts1` Equivalence Probe + `PartialActionRetain` `U(I_k)` + Size-1 -> Size-2 Bound Escalation!
    var repo: u8[>..] = [];
    fs::join(repo, tmp_dir, "review_48a_repo");
    assert(fs::make_dirs(repo));
    var out: u8[>..] = []; var err: u8[>..] = [];
    assert(proc::run_args(["git", "init", "-q"], out, err, repo, "", 10000) == 0);
    let _ = proc::run_args(["git", "config", "user.email", "test@gfork.dev"], out, err, repo, "", 5000);
    let _ = proc::run_args(["git", "config", "user.name", "Gfork Test"], out, err, repo, "", 5000);

    // Spec 1: Equivalent mutant (`x < 3 /\ x <= 2` -> dropping `x <= 2` is EQUIVALENT_IN_CFG!),
    //         Distinct surviving mutant (`aux' = aux + 1` where `aux` is unchecked by invariants -> PROBE_VIOLATED!),
    //         AND unique-var invariants `InvX` (`U={x}`) & `InvY` (`U={y}`) guarded by `PartialActionRetain`!
    var p_eq_tla: u8[>..] = []; fs::join(p_eq_tla, repo, "ProbeDemo.tla");
    var p_eq_cfg: u8[>..] = []; fs::join(p_eq_cfg, repo, "ProbeDemo.cfg");
    let eq_spec = str(
        "---- MODULE ProbeDemo ----\n",
        "EXTENDS Naturals\n",
        "VARIABLES x, y, aux\n",
        "Init == x = 0 /\\ y = 0 /\\ aux = 0\n",
        "Step == x < 3 /\\ x <= 2 /\\ x' = x + 1 /\\ y' = y + 1 /\\ aux' = IF aux < 2 THEN aux + 1 ELSE 0\n",
        "Reset == x = 3 /\\ x' = 0 /\\ y' = 0 /\\ aux' = aux\n",
        "Next == Step \\/ Reset\n",
        "InvX == x >= 0 /\\ x <= 3\n",
        "InvY == y >= 0 /\\ y <= 3\n",
        "====\n"
    );
    assert(write_file(p_eq_tla, eq_spec));
    assert(write_file(p_eq_cfg, "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT InvX\nINVARIANT InvY\n"));

    // Spec 2: Size-1 -> Size-2 `@mutex` bound escalation catches missing lock check!
    var p_mx_tla: u8[>..] = []; fs::join(p_mx_tla, repo, "MutexBad.tla");
    var p_mx_cfg: u8[>..] = []; fs::join(p_mx_cfg, repo, "MutexBad.cfg");
    let mx_spec = str(
        "---- MODULE MutexBad ----\n",
        "EXTENDS FiniteSets\n",
        "CONSTANT Nodes\n",
        "VARIABLE in_cs\n",
        "Init == in_cs = {}\n",
        "Enter == \\E n \\in Nodes : n \\notin in_cs /\\ in_cs' = in_cs \\cup {n}\n",
        "Leave == \\E n \\in Nodes : n \\in in_cs /\\ in_cs' = in_cs \\ {n}\n",
        "Next == Enter \\/ Leave\n",
        "\\* @mutex\n",
        "MutexInv == \\A a, b \\in in_cs : a = b\n",
        "====\n"
    );
    assert(write_file(p_mx_tla, mx_spec));
    assert(write_file(p_mx_cfg, "CONSTANT Nodes = {n1}\nINIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\nINVARIANT MutexInv\n"));

    assert(proc::run_args(["git", "add", "."], out, err, repo, "", 10000) == 0);
    assert(proc::run_args(["git", "commit", "-q", "-m", "init"], out, err, repo, "", 10000) == 0);

    // Run `gfork_tla::run_review` directly on `ProbeDemo` & `MutexBad` (using explicit targets, zero cwd mutation!).
    var opts1 = gfork_tla::ReviewOpts { format: str("json"), full: true, no_cache: true, tlc_bin: str(tlc_bin) };
    opts1.targets.push(str(p_eq_tla));
    var rep1 = gfork_tla::ReviewReport {};
    let _ = gfork_tla::run_review(opts1, rep1);
    let has_equiv = rep1.mutants_equivalent >= 1 && find_bytes(rep1.summary_out[..], "EQUIVALENT_IN_CFG") >= 0;
    let has_viol = rep1.mutants_survived >= 1 && find_bytes(rep1.summary_out[..], "PROBE_VIOLATED") >= 0
                   && find_bytes(rep1.summary_out[..], "witness_idx=") >= 0;
    let has_guarded = find_bytes(rep1.summary_out[..], "INV_GUARDED") >= 0
                      && find_bytes(rep1.summary_out[..], "PartialActionRetain killed") >= 0;
    check(has_equiv, str("4b: `goose tla review` classifies equivalent mutant as `EQUIVALENT_IN_CFG` (`seen_not_listed`, count=", rep1.mutants_equivalent, ")"), rep1.summary_out);
    check(has_viol, str("4c: `goose tla review` classifies distinct survivor as `PROBE_VIOLATED` with witness (count=", rep1.mutants_survived, ")"), rep1.summary_out);
    check(has_guarded, "4d: `U(I_k)` `PartialActionRetain` preserves unique-var invariants `InvX`/`InvY`", rep1.summary_out);

    var opts2 = gfork_tla::ReviewOpts { format: str("json"), full: true, no_cache: true, tlc_bin: str(tlc_bin) };
    opts2.targets.push(str(p_mx_tla));
    var rep2 = gfork_tla::ReviewReport {};
    let ok2 = gfork_tla::run_review(opts2, rep2);
    let caught_b2 = !ok2 && find_bytes(rep2.summary_out[..], "BOUND_ESCALATION") >= 0
                    && find_bytes(rep2.summary_out[..], "Size-1 -> Size-2") >= 0;
    check(caught_b2, "4e: Size-1 -> Size-2 bound escalation catches `@mutex` violation masked at `{n1}`", rep2.summary_out);

    // 4f. Direct timing check on zero-BFS `--probe-mutant` over `tla_sts1` (<150 ms)
    var sts_p: u8[>..] = []; fs::join(sts_p, tmp_dir, "probe_demo.tla_sts");
    out.clear(); err.clear();
    assert(proc::run_args([tlc_bin, "--exact", "--save-sts", sts_p, p_eq_tla, p_eq_cfg], out, err, "", "", 10000) == 0);
    out.clear(); err.clear();
    let tp0 = clock_ns();
    let p_rc = proc::run_args([tlc_bin, "--load-sts", sts_p, "--probe-mutant", "0", p_eq_tla, p_eq_cfg], out, err, "", "", 10000);
    let p_ms = (clock_ns() - tp0) / 1000000;
    check(p_rc == 0 && p_ms < 150 && (find_bytes(out[..], "PROBE_VIOLATED") >= 0 || find_bytes(out[..], "EQUIVALENT_IN_CFG") >= 0),
          str("4f: zero-BFS `--probe-mutant` over `tla_sts1` completes in ", p_ms, " ms (<150 ms)"), out);
}

fn test_5_cp169b_codec_and_scan_parity() {
    // Multi-size 0-diff parity across `gzip` (local `br` + `wildcopy16`), `zstd` (fused 8B `SeqFseEntry` + `wildcopy16`),
    // and `std::find_bytes` (`GS_PAIR_LOOP_W` 2x32B unroll!).
    var payload: u8[>..] = [];
    for i in 0..4096 {
        format(payload, "row=", i, ",level=", if i % 7 == 0 { "err_404" } else { "info_ok" }, ",msg=alpha_beta_gamma_delta_0123456789\n");
    }
    var gz_c: u8[>..] = [];
    var gz_d: u8[>..] = [];
    gzip::compress(payload[..], gz_c);
    let gz_ok = gzip::decompress(gz_c[..], gz_d);
    check(gz_ok && gz_d[..] == payload[..], str("5a: `gzip` CP-169b 0-diff roundtrip (", payload.len, " B -> ", gz_c.len, " B)"));

    var zs_c: u8[>..] = [];
    var zs_d: u8[>..] = [];
    zstd::compress(payload[..], zs_c);
    let zs_ok = zstd::decompress(zs_c[..], zs_d);
    check(zs_ok && zs_d[..] == payload[..], str("5b: `zstd` CP-169b 0-diff roundtrip (", payload.len, " B -> ", zs_c.len, " B)"));

    // Exact match count for rare-pair `find_bytes` + 2x32B `GS_PAIR_LOOP_W`
    var hits: i64 = 0;
    var p: i64 = 0;
    while p < payload.len {
        let rel = find_bytes(payload[p..], "err_404");
        if rel < 0 { break; }
        hits += 1;
        p = p + rel + 7;
    }
    let expect_hits = (4095 / 7) + 1; // 0, 7, 14, ..., 4095 -> 586
    check(hits == expect_hits, str("5c: `find_bytes` + 2x32B `GS_PAIR_LOOP_W` exact match count (", hits, " == ", expect_hits, ")"));
}

fn main() {
    var goose_bin: u8[>..] = [];
    var tlc_bin: u8[>..] = [];
    var t2g_bin: u8[>..] = [];
    find_bin("GOOSE_BIN", "build_win/goose.exe", "/home/dadhi/goose_wsl_mod/goose", "goose", goose_bin);
    find_bin("TLC_BIN", "build_win/tlc.exe", "/home/dadhi/goose_wsl_mod/tlc", "tlc", tlc_bin);
    find_bin("T2G_BIN", "build_win/tla2goose.exe", "/home/dadhi/goose_wsl_mod/tla2goose", "tla2goose", t2g_bin);

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmp_dir: u8[>..] = [];
    fs::join(tmp_dir, td, str("gfork_p48a_", pid(), "_", clock_ns()));
    assert(fs::make_dirs(tmp_dir));
    defer { let _ = fs::remove_tree(tmp_dir); }

    test_1_cert_and_cluster_admission(tmp_dir[..], goose_bin[..]);
    test_2_verify_claims_lrat_and_smt(tmp_dir[..], goose_bin[..]);
    test_3_tla_sts1_and_auto_plan_sm(tmp_dir[..], tlc_bin[..]);
    test_4_cp168b_probes_bounds_and_z3_subsumption(tmp_dir[..], goose_bin[..], tlc_bin[..], t2g_bin[..]);
    test_5_cp169b_codec_and_scan_parity();

    print("phase48a_verify summary: ", g_pass, " passed, ", g_fail, " failed");
    if g_fail > 0 { exit(1); }
}
