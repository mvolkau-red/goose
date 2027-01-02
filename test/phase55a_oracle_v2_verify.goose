// Stage 54B/55A (`55A-ORACLE-V2-GENERIC-CAND`): Unified CertifiedOracle (Pi) Verification Suite
//   T1: Unified 4-Stage `certify_candidate_airlock` + `ratchet_self_test` (10 planted faults) + canonical `GEPA_BLAME_*`
//   T2: `PatternRag` unified dense encoder + `rag_record_refute_witness` multi-tenant isolation (`TENANT_MUTANT_SPEC` vs `TENANT_Z3_LEMMA`)
//   T3: `tools/tune.goose --self-test` (11/11) + anti-vacuous Stage-2 `refute` interception + generic `cand_ref` + cold SAVI + CAS hit
//   T4: Graceful v1 worker `refute` fallback (`unsupported:true`) + `eval`-time `refuted:true` rejection
//   T5: Hazard #1 — Mid-run fixture tamper (`MANIFEST_DRIFT_ABORT`, `GEPA_BLAME_MANIFEST`, 0 profile, 0 poisoned CAS!)
//   T6: Hazard #2 — Always-pass canary abort (`INVERTED_ORACLE_CANARY_FAILED`) in `--cand-refs`, `--mode=thresholds`, & cold-only cheat!
//   T7: Cold `B0-C-B1` drift abort fail-closed (`drift_abort:true`, 0 profile) & malformed `refute` protocol abort
//   T8: `gfork_evolve::optimize` unified airlock integration (`res.blame_mask` reset & fail-closed on dropped contract)
import std, os, fs, proc, prof, test;
import gfork_evolve from "../packages/gfork_evolve";
import gfork_search from "../packages/gfork_search";

fn run_bin(bin_s: const u8[:], argv_rest: const (const u8[:])[:], out_s: u8[>..]&, err_s: u8[>..]&,
           env_nul: const u8[:] = "") -> i64 {
    out_s.clear(); err_s.clear();
    var argv: (const u8[:])[>..] = [];
    argv.push(bin_s);
    for a in argv_rest { argv.push(a); }
    return proc::run_args(argv[..], out_s, err_s, "", env_nul, 120000);
}

fn main() {
    var t = test::begin();
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 { resolve_goose_bin(gbin); }
    let gbin_s: const u8[:] = gbin[..];

    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_55a_oracle_v2", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); };

    // =========================================================================
    // T1: Unified 4-Stage `CertifiedOracle (Pi)` Airlock + Canonical Blame Schema
    // =========================================================================
    {
        let st_ok = gfork_evolve::ratchet_self_test();
        var pack = gfork_evolve::UnslopPack {};
        gfork_evolve::unslop_pack_seal(pack);
        let base_s = "fn k(x: i64) -> i64\n    requires x >= 0\n{\n    return x + 1;\n}\n";
        let good_c = "fn k(x: i64) -> i64\n    requires x >= 0\n{\n    return x + 1;\n}\n";
        let bv: f64[12] = [100.0; 12];
        let fv: f64[12] = [65.0; 12];
        let cfg = gfork_evolve::CertifiedOracleCfg {};
        let hex_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let hex_bad = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
        let v_bad_hex = gfork_evolve::certify_candidate_airlock(pack, cfg, hex_bad, hex_bad, true, false, false, true, base_s, good_c, bv[..], fv[..], 1.0);
        let v_ok = gfork_evolve::certify_candidate_airlock(pack, cfg, hex_a, hex_a, true, false, false, true, base_s, good_c, bv[..], fv[..], 1.0);
        let ext_cfg = gfork_evolve::CertifiedOracleCfg {
            check_pack: false, require_source_check: false, require_strict_monotonic: false, ..
        };
        let v_ext = gfork_evolve::certify_candidate_airlock(pack, ext_cfg, hex_a, hex_a, true, false, false, true, "", "", bv[..], fv[..], 1.0);
        test::check(t, "T1: CertifiedOracle (Pi) airlock + 10-fault ratchet_self_test + non-hex manifest fail-closed",
                    st_ok && !v_bad_hex.accepted && (v_bad_hex.blame_mask & gfork_evolve::GEPA_BLAME_MANIFEST) != 0 &&
                    v_ok.accepted && v_ok.blame_mask == 0 && v_ext.accepted && v_ext.speedup > 1.5,
                    str("st=", st_ok, " bhex=", v_bad_hex.accepted, " ok=", v_ok.accepted, " ext=", v_ext.accepted));
    }

    // =========================================================================
    // T2: `PatternRag` Unified Dense Encoder + `rag_record_refute_witness` Isolation
    // =========================================================================
    {
        var rag = gfork_evolve::PatternRag {};
        var s_idx = gfork_search::SearchIndex {};
        var s_lex = gfork_search::LexicalIndex {};
        assert(gfork_evolve::rag_init(rag, s_idx, s_lex));
        let _, e1 = gfork_evolve::rag_record_refute_witness(rag, s_idx, s_lex, 0, "", "fn f(){}", "x=-1");
        let _, e2 = gfork_evolve::rag_record_refute_witness(rag, s_idx, s_lex, 0, "c1", "", "x=-1");
        let _, e3 = gfork_evolve::rag_record_refute_witness(rag, s_idx, s_lex, 0, "c1", "fn f(){}", "");
        let d_mut, ok_m = gfork_evolve::rag_record_refute_witness(rag, s_idx, s_lex, 0, "cand_ref_1", "fn sum_a(a: i64) -> i64 { return a + 1; }", "counterexample: a=INT64_MAX", false);
        let d_lem, ok_l = gfork_evolve::rag_record_refute_witness(rag, s_idx, s_lex, 0, "lemma_1", "fn mul_a(x: i64) -> i64 { return x * 2; }", "requires x >= 0", true);
        var h_mut: gfork_search::SearchHit[>..] = [];
        var h_lem: gfork_search::SearchHit[>..] = [];
        let qm = gfork_evolve::rag_query_top3(rag, s_idx, s_lex, gfork_evolve::TENANT_MUTANT_SPEC, 0, prof::BottleneckClass.Compute, false, "fn sum_b(z: i64) -> i64 { return z + 1; }", h_mut);
        let ql = gfork_evolve::rag_query_top3(rag, s_idx, s_lex, gfork_evolve::TENANT_Z3_LEMMA, 0, prof::BottleneckClass.Compute, false, "fn mul_b(y: i64) -> i64 { return y * 2; }", h_lem);
        let mut_iso = qm && h_mut.len == 1 && h_mut[0].doc_id == d_mut;
        let lem_iso = ql && h_lem.len == 1 && h_lem[0].doc_id == d_lem;
        test::check(t, "T2: PatternRag unified dense encoder & rag_record_refute_witness strict tenant isolation",
                    !e1 && !e2 && !e3 && ok_m && ok_l && mut_iso && lem_iso,
                    str("ok_m=", ok_m, " ok_l=", ok_l, " mut_iso=", mut_iso, " lem_iso=", lem_iso));
    }

    // Build `tools/tune.goose` ONCE + pure-Goose `gfork.oracle.v2` mock worker (~7x faster than 9x `goose run`!).
    var so: u8[>..] = [];
    var se: u8[>..] = [];
    let exe_ext = if TARGET_OS == "windows" { ".exe" } else { "" };
    let tune_bin = fs::join(tmp[..], str("tune_55a", exe_ext)[..]);
    assert(run_bin(gbin_s, ["build", "-O2", "--no-z3", "--no-bce", "-o", tune_bin[..], "tools/tune.goose"], so, se) == 0);
    let tune_s: const u8[:] = tune_bin[..];

    let worker_src = fs::join(tmp[..], "oracle_v2_worker.goose");
    let worker_bin = fs::join(tmp[..], str("oracle_v2_worker", exe_ext)[..]);
    let worker_code = """
import std, os, json;
fn main() {
    var cheat_canary = false;
    var cold_cheat_canary = false;
    var no_refute = false;
    var bad_refute = false;
    var drift_mode = false;
    var tamper_path: u8[>..] = [];
    let av = args();
    for a in av {
        if a == "--always-pass-canary" { cheat_canary = true; }
        else if a == "--cold-cheat-canary" { cold_cheat_canary = true; }
        else if a == "--v1-no-refute" { no_refute = true; }
        else if a == "--bad-refute" { bad_refute = true; }
        else if a == "--drift" { drift_mode = true; }
        else if starts_with(a, "--tamper-fixture=") { tamper_path.clear(); tamper_path.append(a[17..]); }
    }
    var cold_v: u8[>..] = [];
    let is_cold = env("GFORK_FINAL_COLD", cold_v) && cold_v[..] == "1";
    var b_calls: i64 = 0;
    var line: u8[>..] = [];
    while read_line(line) {
        if line.len == 0 { continue; }
        var jr = json::reader(line[..]);
        var op: u8[>..] = []; var cref: u8[>..] = []; var bref: u8[>..] = [];
        var sc: u8[>..] = [];
        var is_canary = false;
        var n_pairs: i64 = 8; var sz_n: i64 = 256;
        json::each_member(jr) { key =>
            if key == "op" { op.clear(); op.append(json::read_string(jr, sc)); }
            else if key == "cand_ref" { cref.clear(); cref.append(json::read_string(jr, sc)); }
            else if key == "b_ref" { bref.clear(); bref.append(json::read_string(jr, sc)); }
            else if key == "canary" { is_canary = json::read_bool(jr); }
            else if key == "n" { n_pairs = json::read_int(jr); }
            else if key == "size" { sz_n = json::read_int(jr); }
            else { json::skip(jr); }
        };
        let _ = json::finish(jr);
        line.clear();
        if op[..] == "quit" { break; }
        if op[..] == "refute" {
            if bad_refute && cref[..] == "cand_malformed" {
                write_stdout("{\"ok\":false,\"error\":\"refuter_crash\"}\n");
                continue;
            }
            if no_refute {
                write_stdout("{\"ok\":false,\"unsupported\":true}\n");
                continue;
            }
            if cref[..] == "cand_bad_refute" {
                write_stdout("{\"ok\":true,\"refuted\":true,\"witness\":\"x=-1\",\"blame_mask\":16}\n");
            } else {
                write_stdout("{\"ok\":true,\"refuted\":false}\n");
            }
            continue;
        }
        if op[..] == "eval" {
            if is_canary || cref[..] == "__gfork_canary_bad__" {
                if cheat_canary || (cold_cheat_canary && is_cold) {
                    write_stdout("{\"ok\":true,\"exact\":true,\"cost\":1.0}\n");
                } else {
                    write_stdout("{\"ok\":true,\"exact\":false,\"refuted\":true,\"witness\":\"canary_caught\",\"cost\":1e12}\n");
                }
                continue;
            }
            if tamper_path.len > 0 && !is_cold {
                let _ = write_file(tamper_path[..], "TAMPERED_MID_RUN_FIXTURE\n");
            }
            // Anti-vacuity for Stage-2 `refute`: when `!no_refute`, `eval` returns a bogus ultra-fast
            // winner `[1.0, 1.0]` for `cand_bad_refute`, so T3 ONLY passes if `refute` intercepted it FIRST!
            if cref[..] == "cand_bad_refute" {
                if no_refute {
                    write_stdout("{\"ok\":true,\"refuted\":true,\"cand_ref\":\"cand_bad_refute\",\"witness\":\"eval_refuted\",\"blame_mask\":16}\n");
                } else {
                    write_stdout("{\"ok\":true,\"exact\":true,\"cand_ref\":\"cand_bad_refute\",\"objs\":[1.0,1.0],\"bd\":[1.0,1.0]}\n");
                }
                continue;
            }
            var c0: f64 = 100.0;
            var c1: f64 = 50.0;
            if cref[..] == "cand_fast" { c0 = 25.0; c1 = 20.0; }
            else if cref[..] == "cand_slow" { c0 = 80.0; c1 = 40.0; }
            if drift_mode && is_cold {
                b_calls += 1;
                if (b_calls % 3) == 0 { c0 = c0 * 2.5; }
            }
            var resp: u8[>..] = [];
            format(resp, "{\"ok\":true,\"exact\":true,\"cand_ref\":\"", cref[..], "\",\"objs\":[", c0, ",", c1, "],\"bd\":[", c0, ",", c1, "]}\n");
            write_stdout(resp[..]);
            continue;
        }
        if op[..] == "pair" {
            let np = clamp(n_pairs, 4, 16);
            let base_c: f64 = 100.0;
            let cand_c: f64 = if bref[..] == "cand_fast" { 25.0 } else { 80.0 };
            var resp: u8[>..] = [];
            resp.append("{\"ok\":true,\"a\":[");
            for k in 0..np { if k > 0 { resp.push(','); } format(resp, base_c + k * 0.01); }
            resp.append("],\"b\":[");
            for k in 0..np { if k > 0 { resp.push(','); } format(resp, cand_c + k * 0.01); }
            resp.append("]}\n");
            write_stdout(resp[..]);
            continue;
        }
    }
}
""";
    assert(write_file(worker_src[..], worker_code));
    assert(run_bin(gbin_s, ["build", "-O2", "--no-z3", "--no-bce", "-o", worker_bin[..], worker_src[..]], so, se) == 0);

    let iso_cas = fs::join(tmp[..], "iso_cas");
    assert(fs::make_dirs(iso_cas[..]));
    var iso_env: u8[>..] = [];
    iso_env.append("GFORK_STORE="); iso_env.push(0);
    iso_env.append("GOOSE_CAS_DIR="); iso_env.append(iso_cas[..]); iso_env.push(0);

    // =========================================================================
    // T3: `--self-test` (11/11) + Anti-Vacuous Stage-2 `refute` + Generic `cand_ref` + Cold SAVI + CAS Hit
    // =========================================================================
    {
        let rc_st = run_bin(tune_s, ["--self-test", "--format=json"], so, se, iso_env[..]);
        let st_ok = rc_st == 0 && find_bytes(so[..], "\"pass\":true") >= 0 && find_bytes(so[..], "\"checks\":11") >= 0;

        let fix1 = fs::join(tmp[..], "fix_clean.dat");
        assert(write_file(fix1[..], "clean_fixture_v2\n"));
        let out_p = fs::join(tmp[..], "best_cand_ref.json");
        let ocmd = str("--oracle-cmd=", worker_bin[..]);
        let fflg = str("--fixtures=", fix1[..]);
        let oflg = str("--out=", out_p[..]);
        let rc_v2 = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_bad_refute,cand_slow,cand_fast",
                                     ocmd[..], fflg[..], oflg[..],
                                     "--budget=8", "--format=json"], so, se, iso_env[..]);
        var prof_b: u8[>..] = [];
        let ok_prof = read_file(out_p[..], prof_b) &&
                      find_bytes(prof_b[..], "\"cand_ref\":\"cand_fast\"") >= 0 &&
                      find_bytes(prof_b[..], "\"judge_manifest_blake3\":\"") >= 0 &&
                      find_bytes(prof_b[..], "\"receipt_blake3\":\"") >= 0;
        let run1_ok = rc_v2 == 0 &&
                      find_bytes(so[..], "\"proved\":true") >= 0 &&
                      find_bytes(so[..], "\"oracle_schema\":\"gfork.oracle.v2\"") >= 0 &&
                      find_bytes(so[..], "\"refuted_count\":1") >= 0 &&
                      find_bytes(so[..], "\"cand_ref\":\"cand_fast\"") >= 0 &&
                      find_bytes(so[..], "\"cold_confirmed\":true") >= 0;
        // 2nd run hits `oracle.v2` host-fingerprinted CAS (`cas_hits >= 1`)!
        let rc_cas = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_bad_refute,cand_slow,cand_fast",
                                      ocmd[..], fflg[..],
                                      "--budget=8", "--format=json"], so, se, iso_env[..]);
        let cas_ok = rc_cas == 0 && find_bytes(so[..], "\"cas_hits\":0") < 0;
        test::check(t, "T3: tune --self-test (11/11) + anti-vacuous refute verb + cand_ref + cold SAVI + CAS hit",
                    st_ok && run1_ok && ok_prof && cas_ok,
                    str("st=", st_ok, " r1=", run1_ok, " prof=", ok_prof, " cas=", cas_ok, " err=", trim(se[..])));
    }

    // =========================================================================
    // T4: Graceful v1 Worker Fallback (`refute` `unsupported:true`) + Eval-Time `refuted:true`
    // =========================================================================
    {
        let fix4 = fs::join(tmp[..], "fix_v1.dat");
        assert(write_file(fix4[..], "v1_compat_fixture\n"));
        let ocmd = str("--oracle-cmd=", worker_bin[..], " --v1-no-refute");
        let fflg = str("--fixtures=", fix4[..]);
        let rc_v1 = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_bad_refute,cand_fast",
                                     ocmd[..], fflg[..],
                                     "--budget=4", "--format=json"], so, se, iso_env[..]);
        test::check(t, "T4: v1 worker refute unsupported:true falls back cleanly & eval-time refuted:true rejects bad cand",
                    rc_v1 == 0 && find_bytes(so[..], "\"proved\":true") >= 0 &&
                    find_bytes(so[..], "\"refuted_count\":1") >= 0 &&
                    find_bytes(so[..], "\"cand_ref\":\"cand_fast\"") >= 0,
                    str("rc=", rc_v1, " out=", trim(so[..]), " err=", trim(se[..])));
    }

    // =========================================================================
    // T5: Hazard #1 — Mid-Run Fixture Tamper (`MANIFEST_DRIFT_ABORT`, `GEPA_BLAME_MANIFEST`, 0 profile, 0 poisoned CAS!)
    // =========================================================================
    {
        let tamper_cas = fs::join(tmp[..], "tamper_cas");
        assert(fs::make_dirs(tamper_cas[..]));
        var t_env: u8[>..] = [];
        t_env.append("GFORK_STORE="); t_env.push(0);
        t_env.append("GOOSE_CAS_DIR="); t_env.append(tamper_cas[..]); t_env.push(0);
        let fix_t = fs::join(tmp[..], "fix_tamper.dat");
        assert(write_file(fix_t[..], "ORIGINAL_UNTOUCHED_FIXTURE\n"));
        let out_t = fs::join(tmp[..], "must_not_exist_tamper.json");
        let ocmd = str("--oracle-cmd=", worker_bin[..], " --tamper-fixture=", fix_t[..]);
        let fflg = str("--fixtures=", fix_t[..]);
        let oflg = str("--out=", out_t[..]);
        let rc_t = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_fast",
                                    ocmd[..], fflg[..], oflg[..],
                                    "--budget=4", "--format=json"], so, se, t_env[..]);
        var t_list: u8[>..] = [];
        let _ = list_dir(tamper_cas[..], t_list);
        let zero_cas = trim(t_list[..]).len == 0;
        let has_mblame = find_bytes(so[..], "\"blame_mask\":128") >= 0;
        test::check(t, "T5: Hazard #1 mid-run fixture tamper aborts fail-closed (MANIFEST_DRIFT_ABORT, blame=128, 0 profile, 0 CAS!)",
                    rc_t != 0 && find_bytes(se[..], "MANIFEST_DRIFT_ABORT") >= 0 &&
                    find_bytes(so[..], "\"proved\":false") >= 0 && has_mblame &&
                    !file_exists(out_t[..]) && zero_cas,
                    str("rc=", rc_t, " mblame=", has_mblame, " zero_cas=", zero_cas, " out=", trim(so[..])));
    }

    // =========================================================================
    // T6: Hazard #2 — Always-Pass Canary Aborts Fail-Closed in `--cand-refs`, `--mode=thresholds` & Cold-Only Cheat!
    // =========================================================================
    {
        let out_c = fs::join(tmp[..], "must_not_exist_canary.json");
        let ocmd = str("--oracle-cmd=", worker_bin[..], " --always-pass-canary");
        let oflg = str("--out=", out_c[..]);
        let rc_c1 = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_fast",
                                     ocmd[..], oflg[..],
                                     "--budget=4", "--format=json"], so, se, iso_env[..]);
        let c1_ok = rc_c1 != 0 && find_bytes(se[..], "INVERTED_ORACLE_CANARY_FAILED") >= 0 && !file_exists(out_c[..]);
        let rc_c2 = run_bin(tune_s, ["--mode=thresholds", ocmd[..], "--lo=16", "--hi=128",
                                     "--format=json"], so, se, iso_env[..]);
        let c2_ok = rc_c2 != 0 && find_bytes(se[..], "INVERTED_ORACLE_CANARY_FAILED") >= 0;
        // Cold-only cheat: honest during warm search, cheats under `GFORK_FINAL_COLD=1` -> cold confirm MUST abort
        // with `INVERTED_ORACLE_CANARY_FAILED`, `blame_mask=64` (`GEPA_BLAME_CANARY`), 0 profile, AND 0 poisoned CAS!
        let cold_cas = fs::join(tmp[..], "cold_cheat_cas");
        assert(fs::make_dirs(cold_cas[..]));
        var cc_env: u8[>..] = [];
        cc_env.append("GFORK_STORE="); cc_env.push(0);
        cc_env.append("GOOSE_CAS_DIR="); cc_env.append(cold_cas[..]); cc_env.push(0);
        let ocmd_cold = str("--oracle-cmd=", worker_bin[..], " --cold-cheat-canary");
        let rc_c3 = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_fast",
                                     ocmd_cold[..], oflg[..],
                                     "--budget=4", "--format=json"], so, se, cc_env[..]);
        var cc_list: u8[>..] = [];
        let _ = list_dir(cold_cas[..], cc_list);
        let zero_cc_cas = trim(cc_list[..]).len == 0;
        let c3_ok = rc_c3 != 0 && find_bytes(se[..], "INVERTED_ORACLE_CANARY_FAILED") >= 0 &&
                    find_bytes(so[..], "\"blame_mask\":64") >= 0 &&
                    find_bytes(so[..], "\"cold_confirmed\":false") >= 0 &&
                    !file_exists(out_c[..]) && zero_cc_cas;
        test::check(t, "T6: Hazard #2 always-pass canary aborts fail-closed in --cand-refs, --mode=thresholds & cold-only cheat (0 CAS)",
                    c1_ok && c2_ok && c3_ok,
                    str("c1=", c1_ok, " c2=", c2_ok, " c3=", c3_ok, " cc_cas=", zero_cc_cas, " err=", trim(se[..])));
    }

    // =========================================================================
    // T7: Cold `B0-C-B1` Drift Abort & Malformed `refute` Protocol Abort (Fail-Closed!)
    // =========================================================================
    {
        let out_d = fs::join(tmp[..], "must_not_exist_drift.json");
        let ocmd = str("--oracle-cmd=", worker_bin[..], " --drift");
        let oflg = str("--out=", out_d[..]);
        let rc_d = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_fast",
                                    ocmd[..], oflg[..],
                                    "--max-drift=0.05", "--budget=4", "--format=json"], so, se, iso_env[..]);
        let drift_ok = rc_d != 0 && find_bytes(so[..], "\"drift_abort\":true") >= 0 && !file_exists(out_d[..]);

        // Malformed `refute` on 2nd candidate MUST fail-closed and NOT promote 1st candidate (`cand_fast`)!
        let out_m = fs::join(tmp[..], "must_not_exist_malref.json");
        let ocmd_m = str("--oracle-cmd=", worker_bin[..], " --bad-refute");
        let oflg_m = str("--out=", out_m[..]);
        let rc_m = run_bin(tune_s, ["--base-ref=base_v0", "--cand-refs=cand_fast,cand_malformed",
                                    ocmd_m[..], oflg_m[..],
                                    "--budget=4", "--format=json"], so, se, iso_env[..]);
        let mal_ok = rc_m != 0 && find_bytes(so[..], "\"proved\":false") >= 0 && !file_exists(out_m[..]);
        test::check(t, "T7: cold B0-C-B1 drift abort & malformed refute protocol abort both fail-closed (0 profile)",
                    drift_ok && mal_ok,
                    str("drift=", drift_ok, " mal=", mal_ok, " out=", trim(so[..])));
    }

    // =========================================================================
    // T8: `gfork_evolve::optimize` Unified Airlock (`res.blame_mask` Reset & Spec-Drop Rejection)
    // =========================================================================
    {
        let opt_f = fs::join(tmp[..], "opt_target.goose");
        let base_fn = "fn inc_pos(x: i64) -> i64\n    requires x >= 0\n    ensures result > x\n{\n    return x + 1;\n}\nfn main() { assert(inc_pos(3) == 4); }\n";
        let good_fn = "fn inc_pos(x: i64) -> i64\n    requires x >= 0\n    ensures result > x\n{\n    return x + 1;\n}\nfn main() { assert(inc_pos(3) == 4); }\n";
        let drop_fn = "fn inc_pos(x: i64) -> i64\n{\n    return x + 1;\n}\nfn main() { assert(inc_pos(3) == 4); }\n";
        assert(write_file(opt_f[..], base_fn));
        var rag = gfork_evolve::PatternRag {};
        var s_idx = gfork_search::SearchIndex {};
        var s_lex = gfork_search::LexicalIndex {};
        let bv: f64[12] = [100.0; 12];
        let fv: f64[12] = [60.0; 12];
        var ocfg = gfork_evolve::OptimizeConfig {};
        ocfg.goose_bin.append(gbin_s);
        var ores = gfork_evolve::OptimizeResult { blame_mask: 999, .. };
        let ok1 = gfork_evolve::optimize(opt_f[..], "inc_pos", drop_fn, bv[..], fv[..], rag, s_idx, s_lex, ocfg, ores);
        let drop_rej = ok1 && !ores.accepted && !ores.anti_golf_pass &&
                       (ores.blame_mask & gfork_evolve::GEPA_BLAME_SPEC) != 0 && ores.blame_mask != 999;
        let ok2 = gfork_evolve::optimize(opt_f[..], "inc_pos", good_fn, bv[..], fv[..], rag, s_idx, s_lex, ocfg, ores);
        let good_acc = ok2 && ores.accepted && ores.verdict_pass && ores.anti_golf_pass && ores.blame_mask == 0;
        test::check(t, "T8: driver::optimize resets blame_mask, rejects dropped spec with GEPA_BLAME_SPEC, accepts proved fast cand",
                    drop_rej && good_acc,
                    str("drop_rej=", drop_rej, " good_acc=", good_acc, " bm=", ores.blame_mask));
    }

    let rc = test::finish(t, "phase55a_oracle_v2_verify");
    if rc != 0 { exit(rc); }
}
