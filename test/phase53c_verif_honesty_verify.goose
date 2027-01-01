// Stage 53C (`53C-VERIF-HONESTY-P0`): End-to-End Verification Honesty & Planted-Mutant Suite.
//
// Proves every P0 honesty & soundness closure across 7 tools/stdlib modules with 16 planted mutants:
//   T1 (M1..M4): `elle::check` `.PredRangeRead` G1a, G1b (reg + partial multi-append), & Indeterminate promotion.
//   T2 (M5):     `trace_ir::read_jsonl` round-trip (`emit_jsonl` + `gfork.trace.v1`) & fail-closed on malformed JSONL.
//   T3 (M6..M8): `dr_gameday` `--sim-drill`, `--traces` (<20 -> INCONCLUSIVE, RPO loss -> FAIL), synthetic refusal.
//   T4 (M9..M11):`evidence_bundle` real `checks::audit_coverage()`, `--dr-receipt` validation, zero CWD clutter.
//   T5 (M12..13):`verify_claims` `cas::verify_receipt` tamper rejection & external CAS receipt cache-busting.
//   T6 (M14..15):`upgrade_check` `--verdict=claims --format=json` & tampered `upg_mig2` receipt rejection.
//   T7 (M16):    `metal_probe` zero `.gfork/cas` pollution + empirical `simd_peak_gflops` & `lfb_k` in 2..16.
import std, os, fs, proc, json, time, cas, blake3, binary, elle, trace_ir;

fn build_tool_bin(gbin: const u8[:], src: const u8[:], work: const u8[:], name: const u8[:], out_path: u8[>..]&) -> bool {
    out_path.clear();
    format(out_path, work, "/", name, if TARGET_OS == "windows" { ".exe" } else { "" });
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([gbin, "build", "--fast", "--no-z3", "-o", out_path[..], src], out, err);
    if rc != 0 {
        print("FAIL build_tool_bin(", src, "): rc=", rc, " out=", out[..], " err=", err[..]);
        return false;
    }
    return true;
}

// =========================================================================
// T1: `elle::check` `.PredRangeRead` (M1-G1a, M2-G1b-reg, M3-G1b-append, M4-Indeterminate)
// =========================================================================
fn test_t1_elle_pred_range_read() -> bool {
    // Clean baseline: committed range read observes final writes in [10..20] -> PASS
    {
        var h = elle::ElleHistory {};
        let t0 = elle::tx_begin(h, 1, 1, 2, elle::TxStatus.Committed);
        elle::tx_write_reg(h, t0, 12, 101);
        elle::tx_write_reg(h, t0, 18, 102);
        let t1 = elle::tx_begin(h, 1, 3, 4, elle::TxStatus.Committed);
        let obs: i64[2] = [101, 102];
        elle::tx_pred_range_read(h, t1, 10, 20, obs[..]);
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if !rep.ok {
            print("FAIL T1-clean: expected ok=true, detail=", rep.detail[..]);
            return false;
        }
    }
    // M1: G1a aborted write observed by `.PredRangeRead`
    {
        var h = elle::ElleHistory {};
        let t0 = elle::tx_begin(h, 1, 1, 2, elle::TxStatus.Aborted);
        elle::tx_write_reg(h, t0, 15, 501);
        let t1 = elle::tx_begin(h, 2, 3, 4, elle::TxStatus.Committed);
        let obs: i64[1] = [501];
        elle::tx_pred_range_read(h, t1, 10, 20, obs[..]);
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if rep.ok || (rep.anomalies & elle::ANOM_G1A) == 0 {
            print("FAIL M1: PredRangeRead missed G1a aborted write!");
            return false;
        }
    }
    // M2: G1b intermediate register write observed by `.PredRangeRead`
    {
        var h = elle::ElleHistory {};
        let t0 = elle::tx_begin(h, 1, 1, 5, elle::TxStatus.Committed);
        elle::tx_write_reg(h, t0, 12, 601);
        elle::tx_write_reg(h, t0, 12, 602);
        let t1 = elle::tx_begin(h, 2, 2, 3, elle::TxStatus.Committed);
        let obs: i64[1] = [601];
        elle::tx_pred_range_read(h, t1, 10, 20, obs[..]);
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if rep.ok || (rep.anomalies & elle::ANOM_G1B) == 0 {
            print("FAIL M2: PredRangeRead missed G1b intermediate register write!");
            return false;
        }
    }
    // M3: G1b partial multi-append observed by `.PredRangeRead`
    {
        var h = elle::ElleHistory {};
        let t0 = elle::tx_begin(h, 1, 1, 5, elle::TxStatus.Committed);
        elle::tx_append(h, t0, 14, 701);
        elle::tx_append(h, t0, 14, 702);
        let t1 = elle::tx_begin(h, 2, 2, 3, elle::TxStatus.Committed);
        let obs: i64[1] = [701];
        elle::tx_pred_range_read(h, t1, 10, 20, obs[..]);
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if rep.ok || (rep.anomalies & elle::ANOM_G1B) == 0 {
            print("FAIL M3: PredRangeRead missed G1b partial multi-append!");
            return false;
        }
    }
    // M4: Indeterminate writer promoted by `.PredRangeRead` participates in `wr`/`rw` G-single cycle!
    {
        var h = elle::ElleHistory {};
        let t0 = elle::tx_begin(h, 1, 1, 5, elle::TxStatus.Indeterminate);
        elle::tx_write_reg(h, t0, 15, 801);
        elle::tx_write_reg(h, t0, 25, 802);
        let t1 = elle::tx_begin(h, 2, 2, 4, elle::TxStatus.Committed);
        let obs: i64[1] = [801];
        elle::tx_pred_range_read(h, t1, 10, 20, obs[..]); // promotes t0 + t0 -wr-> t1
        elle::tx_read_reg(h, t1, 25, 0);                  // t1 -rw-> t0 (only if t0 was promoted!)
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if rep.ok || (rep.anomalies & elle::ANOM_G_SINGLE) == 0 {
            print("FAIL M4: PredRangeRead failed to promote Indeterminate writer into G-single cycle! anom=", rep.anomalies);
            return false;
        }
    }
    // Negative false-positive check: aborted/intermediate write on key 50 OUTSIDE [10..20] with same val 501 MUST NOT trigger G1a/G1b!
    {
        var h = elle::ElleHistory {};
        let t_out_ab = elle::tx_begin(h, 1, 1, 2, elle::TxStatus.Aborted);
        elle::tx_write_reg(h, t_out_ab, 50, 501);
        let t_out_in = elle::tx_begin(h, 2, 1, 3, elle::TxStatus.Committed);
        elle::tx_write_reg(h, t_out_in, 51, 501);
        elle::tx_write_reg(h, t_out_in, 51, 502);
        let t_in = elle::tx_begin(h, 3, 1, 2, elle::TxStatus.Committed);
        elle::tx_write_reg(h, t_in, 15, 501);
        let t_rd = elle::tx_begin(h, 4, 4, 5, elle::TxStatus.Committed);
        let obs: i64[1] = [501];
        elle::tx_pred_range_read(h, t_rd, 10, 20, obs[..]);
        var rep = elle::ElleReport {};
        elle::check(h, rep);
        if !rep.ok {
            print("FAIL T1-out-of-range: false positive on key outside [10..20]: ", rep.detail[..]);
            return false;
        }
    }
    print("PASS: T1 elle::check .PredRangeRead (clean + out-of-range + M1..M4 killed)");
    return true;
}

// =========================================================================
// T2: `trace_ir::read_jsonl` round-trip & fail-closed (M5)
// =========================================================================
fn test_t2_trace_ir_read_jsonl() -> bool {
    var log = trace_ir::TraceLog {};
    trace_ir::record(log, 1000, 7, 1, 10, trace_ir::EventKind.Call, "node0", "restore", "ttfw_ms=12", 0, 0, 0, 250);
    trace_ir::record(log, 2000, 8, 1, 10, trace_ir::EventKind.Fault, "net", "fault", "dns_stall", 0, 0, 0, 500);
    trace_ir::record(log, 3000, 9, 1, 10, trace_ir::EventKind.Commit, "node0", "commit", "ok", 0, 0, 0, 150);

    var jl: u8[>..] = [];
    trace_ir::emit_jsonl(log, jl);
    // Append a `gfork.trace.v1`-shaped record with extra fields (`schema`, `cause_lsn`, `key`, `val`).
    jl.append("{\"schema\":\"gfork.trace.v1\",\"kind\":\"return\",\"ts_ns\":4000,\"dur_ns\":90,\"tid\":2,\"span_id\":11,\"lsn\":10,\"cause_lsn\":8,\"label\":\"elapsed_ms=15\",\"actor\":\"node1\",\"peer\":\"done\",\"key\":\"k\",\"val\":\"v\"}\n");

    var parsed = trace_ir::TraceLog {};
    let n = trace_ir::read_jsonl(jl[..], parsed);
    if n != 4 {
        print("FAIL T2: expected 4 parsed events, got ", n);
        return false;
    }
    let e0 = trace_ir::event_at(parsed, 0);
    let e1 = trace_ir::event_at(parsed, 1);
    let e3 = trace_ir::event_at(parsed, 3);
    if e0.ts != 1000 || e0.dur_ns != 250 || e0.lsn != 7 ||
       trace_ir::span_str(parsed.pool[..], e0.label_off, e0.label_len) != "ttfw_ms=12" ||
       trace_ir::kind_name(e1.kind) != "fault" ||
       trace_ir::kind_name(e3.kind) != "return" || e3.lsn != 10 || e3.ts != 4000 ||
       trace_ir::span_str(parsed.pool[..], e3.actor_off, e3.actor_len) != "node1" {
        print("FAIL T2: round-trip field mismatch");
        return false;
    }
    // M5: Malformed JSONL MUST fail closed (`< 0`)
    var bad1 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{not-valid-json\n", bad1) >= 0 {
        print("FAIL M5a: malformed JSON accepted");
        return false;
    }
    var bad2 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"kind\":\"bogus_kind\",\"ts_ns\":1}\n", bad2) >= 0 {
        print("FAIL M5b: unknown kind accepted");
        return false;
    }
    var bad3 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"ts_ns\":1,\"label\":\"no_kind\"}\n", bad3) >= 0 {
        print("FAIL M5c: missing kind accepted");
        return false;
    }
    var bad4 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"kind\":\"call\",\"ts_ns\":-5}\n", bad4) >= 0 {
        print("FAIL M5d: negative ts_ns accepted");
        return false;
    }
    var bad5 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"kind\":\"c\",\"kind\":\"all\",\"ts_ns\":1}\n", bad5) >= 0 {
        print("FAIL M5e: duplicate kind key accepted");
        return false;
    }
    var bad6 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"kind\":\"call\",\"ts_ns\":1} trailing\n", bad6) >= 0 {
        print("FAIL M5f: trailing garbage after JSON object accepted");
        return false;
    }
    // Rollback check: valid line 1 followed by invalid line 2 MUST leave log.events rolled back to 0!
    var bad7 = trace_ir::TraceLog {};
    if trace_ir::read_jsonl("{\"kind\":\"call\",\"ts_ns\":1}\n{\"kind\":\"call\",\"lsn\":-1}\n", bad7) >= 0 ||
       trace_ir::event_count(bad7) != 0 {
        print("FAIL M5g: malformed line 2 did not fail closed and roll back");
        return false;
    }
    print("PASS: T2 trace_ir::read_jsonl (round-trip + gfork.trace.v1 + M5a..g killed)");
    return true;
}

// =========================================================================
// T3: `tools/dr_gameday.goose` empirical honesty (M6, M7, M8)
// =========================================================================
fn test_t3_dr_gameday(dr_bin: const u8[:], work: const u8[:], emp_rec_out: u8[>..]&, emp_pub_out: u8[>..]&,
                      syn_rec_out: u8[>..]&) -> bool {
    let cas_iso = str(work, "/cas_dr");
    assert(fs::make_dirs(cas_iso[..]));
    let env_cas = str("GOOSE_CAS_DIR=", cas_iso[..], "\0");

    let emp_rec = str(work, "/dr_emp.json");
    let emp_pub = str(work, "/dr_emp.pub.pem");
    emp_rec_out.clear(); emp_rec_out.append(emp_rec[..]);
    emp_pub_out.clear(); emp_pub_out.append(emp_pub[..]);

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_sim = proc::run_args([dr_bin, "--sim-drill", "--drills", "30", "--min-prob", "0.50",
                                 "--out", emp_rec[..], "--pub-out", emp_pub[..]],
                                out, err, "", env_cas[..]);
    if rc_sim != 0 || find_bytes(out[..], "mode=empirical") < 0 {
        print("FAIL T3-sim: rc=", rc_sim, " out=", out[..], " err=", err[..]);
        return false;
    }
    let rec_raw, ok_rr = read_file(emp_rec[..]);
    if !ok_rr || find_bytes(rec_raw[..], "empirical") < 0 {
        print("FAIL T3-sim: empirical receipt missing mode");
        return false;
    }
    out.clear(); err.clear();
    let rc_ver = proc::run_args([dr_bin, "--verify", emp_rec[..], "--pub", emp_pub[..]], out, err, "", env_cas[..]);
    if rc_ver != 0 || find_bytes(out[..], "PASS") < 0 {
        print("FAIL T3-verify: rc=", rc_ver, " out=", out[..], " err=", err[..]);
        return false;
    }

    // M6: `--traces` with only 10 events (< 20 obs) MUST fail closed with INCONCLUSIVE!
    let tr_small = str(work, "/dr_small.jsonl");
    var tr_buf: u8[>..] = [];
    for i in 0..10 {
        format(tr_buf, "{\"kind\":\"commit\",\"ts_ns\":", (i + 1) * 1000, ",\"dur_ns\":15000000,\"label\":\"ttfw_ms=15\",\"actor\":\"n0\",\"peer\":\"restore\"}\n");
    }
    assert(write_file(tr_small[..], tr_buf[..]));
    let sm_rec = str(work, "/dr_sm.json");
    let sm_pub = str(work, "/dr_sm.pub.pem");
    out.clear(); err.clear();
    let rc_sm = proc::run_args([dr_bin, "--traces", tr_small[..], "--min-prob", "0.50",
                                "--out", sm_rec[..], "--pub-out", sm_pub[..]],
                               out, err, "", env_cas[..]);
    if rc_sm == 0 || find_bytes(out[..], "INCONCLUSIVE") < 0 {
        print("FAIL M6: <20 trace observations did not return INCONCLUSIVE! rc=", rc_sm, " out=", out[..]);
        return false;
    }

    // M7: `--traces` with 30 events including `rpo_lost_lsns=1` MUST FAIL!
    let tr_rpo = str(work, "/dr_rpo.jsonl");
    tr_buf.clear();
    for i in 0..29 {
        format(tr_buf, "{\"kind\":\"commit\",\"ts_ns\":", (i + 1) * 1000, ",\"dur_ns\":15000000,\"label\":\"ttfw_ms=15\",\"actor\":\"n0\",\"peer\":\"restore\"}\n");
    }
    tr_buf.append("{\"kind\":\"fault\",\"ts_ns\":30000,\"dur_ns\":50000000,\"label\":\"rpo_lost_lsns=1\",\"actor\":\"n0\",\"peer\":\"failover\"}\n");
    assert(write_file(tr_rpo[..], tr_buf[..]));
    let rpo_rec = str(work, "/dr_rpo.json");
    let rpo_pub = str(work, "/dr_rpo.pub.pem");
    out.clear(); err.clear();
    let rc_rpo = proc::run_args([dr_bin, "--traces", tr_rpo[..], "--min-prob", "0.50",
                                 "--out", rpo_rec[..], "--pub-out", rpo_pub[..]],
                                out, err, "", env_cas[..]);
    if rc_rpo == 0 {
        print("FAIL M7: trace with rpo_lost_lsns=1 passed!");
        return false;
    }

    // M7b: `--traces` without explicit `sim_ms=` MUST fail `proxy_gate_ok` (no fabricated sim predictions!)
    let tr_nosim = str(work, "/dr_nosim.jsonl");
    tr_buf.clear();
    for i in 0..30 {
        format(tr_buf, "{\"kind\":\"commit\",\"ts_ns\":", (i + 1) * 1000, ",\"dur_ns\":15000000,\"label\":\"ttfw_ms=", 10 + (i % 8), "\",\"actor\":\"n0\",\"peer\":\"restore\"}\n");
    }
    assert(write_file(tr_nosim[..], tr_buf[..]));
    let ns_rec = str(work, "/dr_nosim.json");
    let ns_pub = str(work, "/dr_nosim.pub.pem");
    out.clear(); err.clear();
    let rc_ns = proc::run_args([dr_bin, "--traces", tr_nosim[..], "--min-prob", "0.50",
                                "--out", ns_rec[..], "--pub-out", ns_pub[..]],
                               out, err, "", env_cas[..]);
    if rc_ns == 0 || find_bytes(out[..], "pg_ok=false") < 0 {
        print("FAIL M7b: traces without sim_ms= passed ProxyGate! rc=", rc_ns, " out=", out[..]);
        return false;
    }

    // M7c: Malformed `--traces` JSONL MUST fail closed (even when combined with `--sim-drill`!)
    let tr_bad = str(work, "/dr_bad.jsonl");
    assert(write_file(tr_bad[..], "{not-json\n"));
    let bad_rec = str(work, "/dr_bad.json");
    out.clear(); err.clear();
    let rc_tb = proc::run_args([dr_bin, "--traces", tr_bad[..], "--sim-drill", "--drills", "30",
                                "--min-prob", "0.50", "--out", bad_rec[..]], out, err, "", env_cas[..]);
    if rc_tb == 0 {
        print("FAIL M7c: malformed --traces was silently skipped!");
        return false;
    }

    // M8: Synthetic-only run MUST NOT emit a PASS CAS receipt AND MUST fail `--verify`!
    let cas_syn = str(work, "/cas_dr_syn");
    assert(fs::make_dirs(cas_syn[..]));
    let env_syn = str("GOOSE_CAS_DIR=", cas_syn[..], "\0");
    let syn_rec = str(work, "/dr_syn.json");
    let syn_pub = str(work, "/dr_syn.pub.pem");
    syn_rec_out.clear(); syn_rec_out.append(syn_rec[..]);
    out.clear(); err.clear();
    let rc_syn = proc::run_args([dr_bin, "--out", syn_rec[..], "--pub-out", syn_pub[..]],
                                out, err, "", env_syn[..]);
    if rc_syn == 0 || find_bytes(out[..], "mode=synthetic") < 0 {
        print("FAIL M8a: synthetic emit should fail closed with mode=synthetic; rc=", rc_syn, " out=", out[..], " err=", err[..]);
        return false;
    }
    var syn_cas_files: u8[>..] = [];
    let _ = fs::glob(cas_syn[..], "*.json", syn_cas_files);
    if syn_cas_files.len > 0 {
        print("FAIL M8b: synthetic-only run polluted CAS with receipt: ", syn_cas_files[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_sv = proc::run_args([dr_bin, "--verify", syn_rec[..], "--pub", syn_pub[..]], out, err, "", env_syn[..]);
    if rc_sv == 0 {
        print("FAIL M8c: dr_gameday --verify accepted a synthetic-only DR receipt!");
        return false;
    }
    print("PASS: T3 dr_gameday empirical honesty (sim-drill PASS + M6..M8 killed)");
    return true;
}

// =========================================================================
// T4: `tools/evidence_bundle.goose` real `audit_coverage`, `--dr-receipt`, zero CWD clutter (M9..M11)
// =========================================================================
fn test_t4_evidence_bundle(gbin: const u8[:], ev_bin: const u8[:], work: const u8[:], emp_rec: const u8[:],
                           emp_pub: const u8[:], syn_rec: const u8[:]) -> bool {
    // Clean verified target file
    let ok_src = str(work, "/clean_app.goose");
    assert(write_file(ok_src[..],
        "@public\n@route\npure fn health(x: i64) -> i64 requires x >= 0 && x <= 1000000 ensures result >= 0 { return x + 1; }\nfn main() { assert(health(1) == 2); }\n"));
    let b_ok = str(work, "/ev_ok.json");
    let p_ok = str(work, "/ev_ok.pub.pem");
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_ok = proc::run_args([ev_bin, "--emit", ok_src[..], "--dr-receipt", emp_rec, "--dr-pub", emp_pub,
                                "--out", b_ok[..], "--pub-out", p_ok[..], "--require-pass", "--goose", gbin],
                               out, err);
    if rc_ok != 0 || find_bytes(out[..], "verdict_full=true") < 0 {
        print("FAIL T4-clean: rc=", rc_ok, " out=", out[..], " err=", err[..]);
        return false;
    }
    // Verify zero `.gs_ev_manifest_*.json` clutter left in CWD!
    var cwd_clutter: u8[>..] = [];
    let _ = fs::glob(".", ".gs_ev_manifest_*.json", cwd_clutter);
    if cwd_clutter.len > 0 {
        print("FAIL T4-cwd: evidence_bundle left temp manifest in CWD: ", cwd_clutter[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc_v = proc::run_args([ev_bin, "--verify", b_ok[..], "--pub", p_ok[..]], out, err);
    if rc_v != 0 || find_bytes(out[..], "PASS") < 0 {
        print("FAIL T4-verify: rc=", rc_v, " out=", out[..], " err=", err[..]);
        return false;
    }

    // M9: Unauthenticated non-`@public` `@route` MUST fail `checks::audit_coverage()`!
    let bad_cov = str(work, "/bad_cov_app.goose");
    assert(write_file(bad_cov[..],
        "@route\npure fn unauth_leak(x: i64) -> i64 requires x >= 0 && x <= 1000000 ensures result >= 0 { return x + 1; }\nfn main() { assert(unauth_leak(1) == 2); }\n"));
    let b_cov = str(work, "/ev_cov.json");
    let p_cov = str(work, "/ev_cov.pub.pem");
    out.clear(); err.clear();
    let rc_m9 = proc::run_args([ev_bin, "--emit", bad_cov[..], "--out", b_cov[..], "--pub-out", p_cov[..],
                                "--require-pass", "--goose", gbin], out, err);
    if rc_m9 == 0 || find_bytes(err[..], "audit_coverage_ok=false") < 0 {
        print("FAIL M9: unauthenticated @route passed evidence_bundle! rc=", rc_m9, " err=", err[..]);
        return false;
    }

    // M10: Synthetic DR receipt passed to `--dr-receipt` MUST fail closed!
    let b_syn = str(work, "/ev_syn.json");
    out.clear(); err.clear();
    let rc_m10 = proc::run_args([ev_bin, "--emit", ok_src[..], "--dr-receipt", syn_rec, "--out", b_syn[..], "--goose", gbin],
                                out, err);
    if rc_m10 == 0 {
        print("FAIL M10: evidence_bundle accepted synthetic --dr-receipt!");
        return false;
    }

    // M10b: Empirical `--dr-receipt` WITHOUT `--dr-pub` MUST fail closed (no unpinned self-signed bypass!)
    let b_unp = str(work, "/ev_unp.json");
    out.clear(); err.clear();
    let rc_m10b = proc::run_args([ev_bin, "--emit", ok_src[..], "--dr-receipt", emp_rec, "--out", b_unp[..], "--goose", gbin],
                                 out, err);
    if rc_m10b == 0 {
        print("FAIL M10b: evidence_bundle accepted unpinned --dr-receipt without --dr-pub!");
        return false;
    }

    // M11: Tampered empirical DR receipt (1 byte flipped in `claims_json`) MUST fail closed!
    var tamp_dr: u8[>..] = [];
    assert(read_file(emp_rec, tamp_dr));
    let ep = find_bytes(tamp_dr[..], "empirical");
    assert(ep >= 0);
    tamp_dr[ep] = 'E';
    let tamp_path = str(work, "/dr_tampered.json");
    assert(write_file(tamp_path[..], tamp_dr[..]));
    let b_tamp = str(work, "/ev_tamp.json");
    out.clear(); err.clear();
    let rc_m11 = proc::run_args([ev_bin, "--emit", ok_src[..], "--dr-receipt", tamp_path[..], "--dr-pub", emp_pub,
                                 "--out", b_tamp[..], "--goose", gbin], out, err);
    if rc_m11 == 0 {
        print("FAIL M11: evidence_bundle accepted tampered --dr-receipt!");
        return false;
    }
    print("PASS: T4 evidence_bundle (clean + zero CWD clutter + M9..M11 killed)");
    return true;
}

// =========================================================================
// T5: `tools/verify_claims.goose` tampered receipt & external CAS cache-busting (M12, M13)
// =========================================================================
fn test_t5_verify_claims(vc_bin: const u8[:], work: const u8[:]) -> bool {
    let cas_vc = str(work, "/cas_vc");
    assert(fs::make_dirs(cas_vc[..]));
    let env_vc = str("GOOSE_CAS_DIR=", cas_vc[..], "\0");

    // 5a: Normal valid manifest -> run 1 miss, run 2 cache_hit=true, tamper cached receipt -> run 3 miss!
    let m1 = str(work, "/m1.json");
    let m1_body = "{\"verdict\":\"PASS\",\"spec_lock_blake3\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"claims\":{\"bce\":[],\"z3\":[]}}";
    assert(write_file(m1[..], m1_body));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc1 = proc::run_args([vc_bin, m1[..], "--json"], out, err, "", env_vc[..]);
    if rc1 != 0 || find_bytes(out[..], "\"ok\":true") < 0 || find_bytes(out[..], "\"cache_hit\":false") < 0 {
        print("FAIL T5a-1: rc=", rc1, " out=", out[..], " err=", err[..]);
        return false;
    }
    out.clear(); err.clear();
    let rc2 = proc::run_args([vc_bin, m1[..], "--json"], out, err, "", env_vc[..]);
    if rc2 != 0 || find_bytes(out[..], "\"cache_hit\":true") < 0 {
        print("FAIL T5a-2: expected cache_hit=true, got out=", out[..]);
        return false;
    }
    // M12: Tamper with cached `gfork.receipt.v1` on disk!
    var ckey: u8[>..] = [];
    cas::key_hex("claims_ok6", m1_body, ckey);
    var rpath: u8[>..] = [];
    cas::object_path(ckey[..], "receipt.json", rpath, cas_vc[..]);
    var rraw: u8[>..] = [];
    if !read_file(rpath[..], rraw) {
        print("FAIL M12-setup: missing receipt at ", rpath[..]);
        return false;
    }
    let bp = find_bytes(rraw[..], "\"bce_claims\":0");
    assert(bp >= 0);
    rraw[bp + 13] = '9'; // Corrupt payload without updating `digest`
    assert(write_file(rpath[..], rraw[..]));
    out.clear(); err.clear();
    let rc3 = proc::run_args([vc_bin, m1[..], "--json"], out, err, "", env_vc[..]);
    if rc3 != 0 || find_bytes(out[..], "\"cache_hit\":false") < 0 || find_bytes(out[..], "\"bce_claims\":0") < 0 {
        print("FAIL M12: verify_claims trusted tampered cached receipt! out=", out[..]);
        return false;
    }

    // M13a: External CAS receipt referenced by `claims.gpu.hw_leaves_receipt_blake3` -> cache bust on deletion!
    let ext_key = "2222222222222222222222222222222222222222222222222222222222222222";
    assert(cas::put_receipt(ext_key, "gpu_parity_test", true, "{\"leaf\":1}", cas_vc[..]));
    let m2 = str(work, "/m2_gpu.json");
    let m2_body = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"spec_lock_blake3\":\"1111111111111111111111111111111111111111111111111111111111111111\",",
        "\"claims\":{\"bce\":[],\"z3\":[],\"gpu\":[{\"kernel\":\"bfs_step\",",
        "\"abi_layout_hash\":\"3333333333333333333333333333333333333333333333333333333333333333\",",
        "\"fp_contract\":\"off\",\"hw_leaves_receipt_blake3\":\"", ext_key, "\",",
        "\"ptx_local_spill_bytes\":0,\"divergence_clean\":true,\"smem_banks_clean\":true}]}}");
    assert(write_file(m2[..], m2_body[..]));
    out.clear(); err.clear();
    let rc_g1 = proc::run_args([vc_bin, m2[..], "--json"], out, err, "", env_vc[..]);
    if rc_g1 != 0 || find_bytes(out[..], "\"ok\":true") < 0 {
        print("FAIL M13a-setup: valid gpu manifest failed: rc=", rc_g1, " out=", out[..], " err=", err[..]);
        return false;
    }
    var ext_path: u8[>..] = [];
    cas::object_path(ext_key, "receipt.json", ext_path, cas_vc[..]);
    assert(delete_file(ext_path[..]));
    out.clear(); err.clear();
    let rc_g2 = proc::run_args([vc_bin, m2[..], "--json"], out, err, "", env_vc[..]);
    if rc_g2 == 0 || find_bytes(out[..], "\"ok\":true") >= 0 {
        print("FAIL M13a: verify_claims served stale PASS cache after gpu external CAS receipt was deleted! rc=", rc_g2, " out=", out[..]);
        return false;
    }

    // M13b: External CAS receipt referenced by `claims.superopt[].gates.hw_leaf_parity_key` -> cache bust on deletion!
    let in_key  = "6666666666666666666666666666666666666666666666666666666666666666";
    let out_key = "7777777777777777777777777777777777777777777777777777777777777777";
    let sup_key = "4444444444444444444444444444444444444444444444444444444444444444";
    let pay_key = "5555555555555555555555555555555555555555555555555555555555555555";
    assert(cas::put_receipt(sup_key, "superopt_hw_parity", true, "{\"leaf\":1}", cas_vc[..]));
    assert(cas::put_receipt(pay_key, "egraph_proof_forest", true, "{\"ok\":true}", cas_vc[..]));
    var core_pre: u8[>..] = [];
    format(core_pre, "gfork.superopt.v1|kernel.goose|", in_key, "|", out_key, "|egraph_proof_forest|", pay_key, "|1|1|0|", sup_key);
    let core_d = blake3::hash(core_pre[..]);
    var core_hx: u8[>..] = [];
    binary::append_hex(core_hx, core_d[..]);
    let m3 = str(work, "/m3_superopt.json");
    let m3_body = str(
        "{\"verdict\":\"PASS\",\"bounds\":{\"bce_elided\":0},\"spec_lock_blake3\":\"1111111111111111111111111111111111111111111111111111111111111111\",",
        "\"claims\":{\"bce\":[],\"z3\":[],\"superopt\":[{\"schema\":\"gfork.superopt.v1\",\"target\":\"kernel.goose\",",
        "\"input_blake3\":\"", in_key, "\",\"output_blake3\":\"", out_key, "\",",
        "\"equiv_kind\":\"egraph_proof_forest\",\"proof_payload_hash\":\"", pay_key, "\",",
        "\"core_blake3\":\"", core_hx[..], "\",",
        "\"gates\":{\"fp_contract_off\":true,\"vec_missed_zero\":true,\"ptx_local_spill_bytes\":0,\"hw_leaf_parity_key\":\"", sup_key, "\"},",
        "\"advisory\":{\"savi_wealth\":25.0}}]}}");
    assert(write_file(m3[..], m3_body[..]));
    out.clear(); err.clear();
    let rc_s1 = proc::run_args([vc_bin, m3[..], "--json"], out, err, "", env_vc[..]);
    if rc_s1 != 0 || find_bytes(out[..], "\"ok\":true") < 0 {
        print("FAIL M13b-setup: valid superopt manifest failed: rc=", rc_s1, " out=", out[..], " err=", err[..]);
        return false;
    }
    var sup_path: u8[>..] = [];
    cas::object_path(sup_key, "receipt.json", sup_path, cas_vc[..]);
    assert(delete_file(sup_path[..]));
    out.clear(); err.clear();
    let rc_s2 = proc::run_args([vc_bin, m3[..], "--json"], out, err, "", env_vc[..]);
    if rc_s2 == 0 || find_bytes(out[..], "\"ok\":true") >= 0 {
        print("FAIL M13b: verify_claims served stale PASS cache after superopt gates.hw_leaf_parity_key was deleted! rc=", rc_s2, " out=", out[..]);
        return false;
    }
    print("PASS: T5 verify_claims CAS integrity & external cache-busting (M12 + M13a..b killed)");
    return true;
}

// =========================================================================
// T6: `tools/upgrade_check.goose` structured JSON verdict & tampered `upg_mig2` rejection (M14, M15)
// =========================================================================
fn test_t6_upgrade_check(gbin: const u8[:], uc_bin: const u8[:], work: const u8[:]) -> bool {
    let cas_uc = str(work, "/cas_uc");
    assert(fs::make_dirs(cas_uc[..]));
    let env_uc = str("GOOSE_CAS_DIR=", cas_uc[..], "\0");

    let f_v1 = str(work, "/uc_v1.goose");
    let f_v2_ok = str(work, "/uc_v2_ok.goose");
    let f_v2_bad = str(work, "/uc_v2_bad.goose");

    assert(write_file(f_v1[..],
        "import std, app, gfork_records;\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n#record sealed struct UserV1 invariant self.age >= 18 { #pk id: i64, age: i64 }\nfn main() {}\n"));
    assert(write_file(f_v2_ok[..], str(
        "import std, app, gfork_records, gfork_core, storage_sim, sim;\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#record sealed struct UserV1 invariant self.age >= 18 { #pk id: i64, age: i64 }\n",
        "#record sealed struct UserV2 invariant self.age >= 18 && self.tier >= 1 { #pk id: i64, age: i64, tier: i64 }\n",
        "#migrate(from = \"UserV1\", to = \"UserV2\", ver = 2)\n",
        "pure fn mig_ok(old: UserV1) -> UserV2 { return UserV2 { id: old.id, age: old.age, tier: 1 }; }\n",
        "fn activate_v2(core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&, s: sim::Sim&) -> bool { return gfork_records::apply_version_fence(core, dev, s, 2); }\n",
        "fn main() { let u = __z3_migrate_mig_ok(UserV1 { id: 1, age: 21 }); assert(u.tier == 1); }\n")[..]));
    assert(write_file(f_v2_bad[..], str(
        "import std, app, gfork_records, gfork_core, storage_sim, sim;\n#insert #run app::wire([gfork_records::p()], BUILD_MODE);\n",
        "#record sealed struct UserV1 invariant self.age >= 18 { #pk id: i64, age: i64 }\n",
        "#record sealed struct UserV2 invariant self.age >= 18 && self.tier >= 1 { #pk id: i64, age: i64, tier: i64 }\n",
        "#migrate(from = \"UserV1\", to = \"UserV2\", ver = 2)\n",
        "pure fn mig_bad(old: UserV1) -> UserV2 { return UserV2 { id: old.id, age: old.age - 5, tier: 1 }; }\n",
        "fn activate_v2(core: gfork_core::GforkCore&, dev: storage_sim::SimBlockDev&, s: sim::Sim&) -> bool { return gfork_records::apply_version_fence(core, dev, s, 2); }\n",
        "fn main() { let _ = __z3_migrate_mig_bad(UserV1 { id: 1, age: 25 }); }\n")[..]));

    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc_ok = proc::run_args([uc_bin, "--from-file", f_v1[..], "--to-file", f_v2_ok[..],
                                "--seeds", "2", "--verify-z3", "--format=json"], out, err, "", env_uc[..]);
    if rc_ok != 0 || find_bytes(out[..], "\"z3_ok\":true") < 0 {
        print("FAIL T6-ok: rc=", rc_ok, " out=", out[..], " err=", err[..]);
        return false;
    }

    // M14: Broken `#migrate` MUST fail via structured `--verdict=claims --format=json`!
    out.clear(); err.clear();
    let rc_bad = proc::run_args([uc_bin, "--from-file", f_v1[..], "--to-file", f_v2_bad[..],
                                 "--seeds", "2", "--verify-z3", "--format=json"], out, err, "", env_uc[..]);
    if rc_bad == 0 || find_bytes(out[..], "\"z3_ok\":false") < 0 {
        print("FAIL M14: broken #migrate passed upgrade_check --verify-z3! rc=", rc_bad, " out=", out[..]);
        return false;
    }

    // M14b: Re-running on `f_v2_bad` with its valid cached `FAIL` receipt (`ok:false`) MUST STILL FAIL
    // (kills `require_pass=true` bypass where `cas::get_receipt` accepts a cached `FAIL` receipt as `PASS`!).
    out.clear(); err.clear();
    let rc_bad2 = proc::run_args([uc_bin, "--from-file", f_v1[..], "--to-file", f_v2_bad[..],
                                  "--seeds", "2", "--verify-z3", "--format=json"], out, err, "", env_uc[..]);
    if rc_bad2 == 0 || find_bytes(out[..], "\"z3_ok\":false") < 0 {
        print("FAIL M14b: cached FAIL upg_mig2 receipt flipped to false PASS on re-run! rc=", rc_bad2, " out=", out[..]);
        return false;
    }

    // M15: Tamper the real 9-field cached `upg_mig2` receipt for `f_v2_bad` (flip `"ok":false` -> `"ok":true` without updating `"digest"`)!
    var b_raw: u8[>..] = [];
    var f_raw: u8[>..] = [];
    assert(read_file(gbin, b_raw) && read_file(f_v2_bad[..], f_raw));
    let bd = blake3::hash(b_raw[..]);
    let fd = blake3::hash(f_raw[..]);
    var bhex: u8[>..] = [];
    var fhex: u8[>..] = [];
    binary::append_hex(bhex, bd[..]);
    binary::append_hex(fhex, fd[..]);
    var ukey: u8[>..] = [];
    cas::key_hex2("upg_mig2", bhex[..], fhex[..], ukey);
    var upath: u8[>..] = [];
    cas::object_path(ukey[..], "receipt.json", upath, cas_uc[..]);
    var uraw: u8[>..] = [];
    assert(read_file(upath[..], uraw));
    let fp = find_bytes(uraw[..], "\"ok\":false");
    assert(fp >= 0);
    var tampered: u8[>..] = [];
    tampered.append(uraw[..fp]);
    tampered.append("\"ok\":true");
    tampered.append(uraw[fp + 10..]);
    assert(write_file(upath[..], tampered[..]));
    out.clear(); err.clear();
    let rc_tamp = proc::run_args([uc_bin, "--from-file", f_v1[..], "--to-file", f_v2_bad[..],
                                  "--seeds", "2", "--verify-z3", "--format=json"], out, err, "", env_uc[..]);
    if rc_tamp == 0 || find_bytes(out[..], "\"z3_ok\":false") < 0 {
        print("FAIL M15: upgrade_check trusted forged upg_mig2 receipt! rc=", rc_tamp, " out=", out[..]);
        return false;
    }
    print("PASS: T6 upgrade_check structured JSON & tampered upg_mig2 rejection (M14..M15 killed)");
    return true;
}

// =========================================================================
// T7: `tools/metal_probe.goose` zero `.gfork/cas` pollution + empirical SIMD/LFB (M16)
// =========================================================================
fn test_t7_metal_probe(mp_bin: const u8[:], work: const u8[:]) -> bool {
    let cas_mp = str(work, "/cas_mp");
    assert(fs::make_dirs(cas_mp[..]));
    let env_mp = str("GOOSE_CAS_DIR=", cas_mp[..], "\0");
    let mp_dir = str(work, "/mp_out");
    assert(fs::make_dirs(mp_dir[..]));
    let mp_json = str(mp_dir[..], "/metal.json");

    let t0 = clock_ns();
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([mp_bin, "--json", "--out", mp_json[..]], out, err, "", env_mp[..]);
    let elapsed_ms = (clock_ns() - t0) / 1000000;
    if rc != 0 {
        print("FAIL T7: metal_probe rc=", rc, " err=", err[..]);
        return false;
    }
    let raw, ok_r = read_file(mp_json[..]);
    if !ok_r || raw.len == 0 {
        print("FAIL T7: missing metal.json");
        return false;
    }
    var r = json::reader(raw[..]);
    var simd_gf: f64 = 0.0;
    var lfb_k: i64 = 0;
    json::each_member_decoded(r) { k =>
        if k == "simd_peak_gflops" { simd_gf = json::read_number(r); }
        else if k == "lfb_k" { lfb_k = json::read_int(r); }
        else { json::skip(r); }
    };
    if !json::finish(r) || simd_gf <= 0.0 || lfb_k < 2 || lfb_k > 16 {
        print("FAIL T7-vals: simd_gf=", simd_gf, " lfb_k=", lfb_k);
        return false;
    }
    // M16: `metal_probe` MUST NOT write into `GOOSE_CAS_DIR` (`.gfork/cas`) — local `<out_dir>/receipts` only!
    var cas_pollute: u8[>..] = [];
    let _ = fs::walk_dir(cas_mp[..], cas_pollute);
    if cas_pollute.len > 0 {
        print("FAIL M16: metal_probe polluted GOOSE_CAS_DIR: ", cas_pollute[..]);
        return false;
    }
    var local_rcpt: u8[>..] = [];
    let _ = fs::walk_dir(str(mp_dir[..], "/receipts")[..], local_rcpt);
    if find_bytes(local_rcpt[..], ".receipt.json") < 0 {
        print("FAIL T7-local: expected local receipt in ", mp_dir[..], "/receipts, got: ", local_rcpt[..]);
        return false;
    }
    print("PASS: T7 metal_probe (simd_gf=", simd_gf, " lfb_k=", lfb_k, " ms=", elapsed_ms, " + M16 killed)");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let work = str(td[..], "/gfork_p53c_honesty_", pid(), "_", time_ns());
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    assert(test_t1_elle_pred_range_read());
    assert(test_t2_trace_ir_read_jsonl());

    var dr_bin: u8[>..] = [];
    var ev_bin: u8[>..] = [];
    var vc_bin: u8[>..] = [];
    var uc_bin: u8[>..] = [];
    var mp_bin: u8[>..] = [];
    assert(build_tool_bin(gbin[..], "tools/dr_gameday.goose", work[..], "dr_gameday", dr_bin));
    assert(build_tool_bin(gbin[..], "tools/evidence_bundle.goose", work[..], "evidence_bundle", ev_bin));
    assert(build_tool_bin(gbin[..], "tools/verify_claims.goose", work[..], "verify_claims", vc_bin));
    assert(build_tool_bin(gbin[..], "tools/upgrade_check.goose", work[..], "upgrade_check", uc_bin));
    assert(build_tool_bin(gbin[..], "tools/metal_probe.goose", work[..], "metal_probe", mp_bin));

    var emp_rec: u8[>..] = [];
    var emp_pub: u8[>..] = [];
    var syn_rec: u8[>..] = [];
    assert(test_t3_dr_gameday(dr_bin[..], work[..], emp_rec, emp_pub, syn_rec));
    assert(test_t4_evidence_bundle(gbin[..], ev_bin[..], work[..], emp_rec[..], emp_pub[..], syn_rec[..]));
    assert(test_t5_verify_claims(vc_bin[..], work[..]));
    assert(test_t6_upgrade_check(gbin[..], uc_bin[..], work[..]));
    assert(test_t7_metal_probe(mp_bin[..], work[..]));
    print("ALL 7/7 53C-VERIF-HONESTY-P0 CHECKS PASSED (16/16 planted mutants killed)!");
}
