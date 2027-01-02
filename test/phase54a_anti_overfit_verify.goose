// Stage 54A (`54A-ANTI-OVERFIT-BENCH-GATE`):
// End-to-end verification of Neumann/Prout V1..V4 Anti-Overfitting Bench Gate:
//   T1: `METAL_FLAG_DRAM` + `metal_caps()` fallback (`allcore_dram_gbps` -> `hw_stream_gbps` -> `nt_copy_gbps`)
//       & `calibrated_peak_mem_gbs` dedup
//   T2: `prof::audit_roofline` cache-tier tagging (`200 KiB` L2 vs `24 MiB` DRAM vs `O_DIRECT`),
//       `phys` vs `logical` inflation flag, fail-closed `ROOFLINE_UNCALIBRATED`, `ROOFLINE_BAD_INPUT`,
//       & planted `10x` DRAM roofline rejection
//   T3: `prof::audit_scaling_pmu(..., min_exp)` rejects planted `O(1)` hidden precomputation when `min_exp=0.7`
//       while passing true `O(N)` scan and keeping default `min_exp=-1.0` backward-compatible
//   T4: `prof::audit_overfit_cliff` shifted round-robin 0-heap perturbation gate rejecting planted `15x`
//       1-tuple fallback cliff, `prep_ns = 50 * med_ns[0]` (strictly ns/ns even under HW PMU!),
//       cross-regime parity mismatch, & invalid inputs
//   T5: `prof::BenchCard` (`gfork.bench_card.v1`) validation & JSONL emission (rejects empty `when_rival_wins`,
//       empty `mechanism_tag`, failed physics/cliff/parity, & bad numbers)
//   T6: All 4 edited live benchmarks compile & run (`bench_datalog_vs_sql`, `bench_search 256` FTS5 parity +
//       `boost=1.0`, `phase35a_columns_bench`, `gfork_kv/compare`) + `docs/benchmarks.md` Clause 10 & `0.325`
import std, os, fs, proc, json, prof, test;

fn find_goose(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
        out.append("build_win_fast/goose.exe");
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        out.append("build/goose");
    }
}

#noinline
fn linear_work(n: i64) -> u64 {
    var acc: u64 = 0x9E3779B97F4A7C15;
    for i in 0..n {
        acc = (acc ^ ((i as! u64) * 0xBF58476D1CE4E5B9)) * 0x94D049BB133111EB;
    }
    return acc;
}

#noinline
fn hidden_precomp_o1(n: i64) -> u64 {
    // Planted O(1) hidden-precomputation lookup ignoring N (must be rejected by min_exp=0.7!).
    return ((n as! u64) & 7) ^ 0xCAFEBABE12345678;
}

#noinline
fn stable_3regime_work(r: i64) -> u64 {
    // All 3 regimes perform equal work and compute the exact same checksum!
    let base: u64 = 0x123456789ABCDEF0;
    var acc: u64 = 0;
    let shift = (r & 3) * 16;
    for i in 0..4000 {
        let idx = (i + shift) % 4000;
        acc ^= ((idx as! u64) * 2654435761) ^ base;
    }
    return acc;
}

#noinline
fn cliff_15x_work(r: i64) -> u64 {
    // Regime 0 = 2,000 iters; Regime 1 = 30,000 iters (15x cliff!), SAME checksum!
    let reps: i64 = if r == 0 { 2000 } else { 30000 };
    var acc: u64 = 0;
    for i in 0..reps {
        acc += ((i as! u64) * 0x9E3779B97F4A7C15) >> 48;
    }
    let _ = prof::black_box(acc);
    return 0xDEADBEEF11223344;
}

#noinline
fn parity_mismatch_work(r: i64) -> u64 {
    var acc: u64 = 0;
    for i in 0..2000 { acc ^= (i as! u64) * 17; }
    return acc ^ (r as! u64);
}

fn test_t1_metal_caps_dram_and_dedup(t: test::Suite&, tmp_dir: const u8[:]) {
    let p_miss = str(tmp_dir, "/missing_metal.json");
    let mc_miss = prof::metal_caps(p_miss[..]);

    let p_all = str(tmp_dir, "/metal_allcore.json");
    assert(write_file(p_all[..], "{\"l1_kib\":32,\"l2_kib\":256,\"l3_kib\":8192,\"allcore_dram_gbps\":20.65}\n"));
    let mc_all = prof::metal_caps(p_all[..]);

    let p_hws = str(tmp_dir, "/metal_hwstream.json");
    assert(write_file(p_hws[..], "{\"l1_kib\":32,\"hw_stream_gbps\":42.5}\n"));
    let mc_hws = prof::metal_caps(p_hws[..]);

    let p_nt = str(tmp_dir, "/metal_ntcopy.json");
    assert(write_file(p_nt[..], "{\"l1_kib\":32,\"nt_copy_gbps\":18.25}\n"));
    let mc_nt = prof::metal_caps(p_nt[..]);

    let p_prio = str(tmp_dir, "/metal_prio.json");
    assert(write_file(p_prio[..], "{\"l1_kib\":32,\"allcore_dram_gbps\":20.65,\"hw_stream_gbps\":42.5,\"nt_copy_gbps\":18.25}\n"));
    let mc_prio = prof::metal_caps(p_prio[..]);

    let p_low = str(tmp_dir, "/metal_low_fallback.json");
    assert(write_file(p_low[..], "{\"l1_kib\":32,\"allcore_dram_gbps\":0.8,\"hw_stream_gbps\":25.0}\n"));
    let mc_low = prof::metal_caps(p_low[..]);

    let p_high = str(tmp_dir, "/metal_high_fallback.json");
    assert(write_file(p_high[..], "{\"l1_kib\":32,\"allcore_dram_gbps\":99999.0,\"hw_stream_gbps\":31.5}\n"));
    let mc_high = prof::metal_caps(p_high[..]);

    let p_nodram = str(tmp_dir, "/metal_nodram.json");
    assert(write_file(p_nodram[..], "{\"l1_kib\":32,\"l2_kib\":256}\n"));
    let mc_nd = prof::metal_caps(p_nodram[..]);

    let mc_def = prof::metal_caps();
    let cal_bw = prof::calibrated_peak_mem_gbs(27.5);
    let cal_ok = if (mc_def.flags & prof::METAL_FLAG_DRAM) != 0 {
        abs(cal_bw - mc_def.dram_gbps) < 1e-3
    } else {
        abs(cal_bw - 27.5) < 1e-6
    };
    let ok = (mc_miss.flags & (prof::METAL_FLAG_LOADED | prof::METAL_FLAG_DRAM)) == 0 &&
             (mc_all.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_all.dram_gbps as f64) - 20.65) < 1e-3 &&
             (mc_hws.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_hws.dram_gbps as f64) - 42.5) < 1e-3 &&
             (mc_nt.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_nt.dram_gbps as f64) - 18.25) < 1e-3 &&
             (mc_prio.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_prio.dram_gbps as f64) - 20.65) < 1e-3 &&
             (mc_low.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_low.dram_gbps as f64) - 25.0) < 1e-3 &&
             (mc_high.flags & prof::METAL_FLAG_DRAM) != 0 && abs((mc_high.dram_gbps as f64) - 31.5) < 1e-3 &&
             (mc_nd.flags & prof::METAL_FLAG_LOADED) != 0 && (mc_nd.flags & prof::METAL_FLAG_DRAM) == 0 &&
             cal_ok;
    test::check(t, "T1_metal_caps_dram_flag_fallback_and_dedup", ok,
                str("all=", mc_all.dram_gbps, " hws=", mc_hws.dram_gbps, " nt=", mc_nt.dram_gbps, " nd_f=", mc_nd.flags));
}

fn test_t2_audit_roofline(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let caps = prof::MetalCaps {
        l1d_kb:    32, l2_kb: 256, l3_kb: 8192,
        dram_gbps: 20.65,
        flags:     prof::METAL_FLAG_LOADED | prof::METAL_FLAG_DRAM,
    };

    // L1D (16 KiB), L2 (200 KiB), L3 (4 MiB @ 50 GB/s -> PASS!) tiers
    let r_l1 = prof::audit_roofline(caps, 16 * 1024, 16 * 1024, 16 * 1024, (16 * 1024) / 120.0);
    let r_l2 = prof::audit_roofline(caps, 200 * 1024, 200 * 1024, 200 * 1024, (200 * 1024) / 60.0);
    let r_l3 = prof::audit_roofline(caps, 4 * 1024 * 1024, 4 * 1024 * 1024, 4 * 1024 * 1024, (4 * 1024 * 1024) / 50.0);
    // 24 MiB DRAM tier: tight 1.12x roof (PASS) vs 1.20x roof (FAIL ROOFLINE_EXCEEDS_DRAM) + 10x violation!
    let ws24: i64 = 24 * 1024 * 1024;
    let r_dram_ok = prof::audit_roofline(caps, ws24, ws24, ws24, ws24 / (20.65 * 1.12));
    let r_dram_hi = prof::audit_roofline(caps, ws24, ws24, ws24, ws24 / (20.65 * 1.20));
    // 1.10x logical padding (NOT inflated) vs 2.0x logical (ROOFLINE_LOGICAL_INFLATED) + exact phys/logical values!
    let r_log_ok = prof::audit_roofline(caps, ws24, ws24, (ws24 * 11) / 10, ws24 / 18.0);
    let r_log = prof::audit_roofline(caps, ws24, ws24, ws24 * 2, ws24 / 18.0);
    let r_10x = prof::audit_roofline(caps, ws24, ws24, ws24, ws24 / 206.5);
    // O_DIRECT tier tag
    let r_od = prof::audit_roofline(caps, 4096, 4096, 4096, 4096.0 / 2.0, true);
    // Uncalibrated caps (0 flags & loaded-without-DRAM) -> fail-closed ROOFLINE_UNCALIBRATED!
    let r_uncal0 = prof::audit_roofline(prof::MetalCaps {}, ws24, ws24, ws24, ws24 / 10.0);
    let r_uncal1 = prof::audit_roofline(prof::MetalCaps { flags: prof::METAL_FLAG_LOADED, dram_gbps: 20.0 },
                                        ws24, ws24, ws24, ws24 / 10.0);
    // Bad inputs: <=0 bytes, logical < phys, elapsed <= 0 / NaN / subnormal +Inf rpct -> fail-closed ROOFLINE_BAD_INPUT!
    let r_bad0 = prof::audit_roofline(caps, 0, 1024, 1024, 100.0);
    let r_bad1 = prof::audit_roofline(caps, 1024, 2048, 1024, 100.0);
    let r_bad2 = prof::audit_roofline(caps, 1024, 1024, 1024, nan_v);
    let r_bad3 = prof::audit_roofline(caps, 1024, 1024, 1024, 0.0);
    let r_bad_inf = prof::audit_roofline(caps, 1024, 1024, 1024, 1e-307);
    // Finite `phys_gbps` (`1.024e308`), non-finite `rpct = 100 * (phys_gbps / 20.65) -> +Inf` in L1D!
    let r_bad_rpct = prof::audit_roofline(caps, 1024, 1024, 1024, 1e-305);

    let ok = r_l1.passed && r_l1.tier == prof::CacheTier.L1D &&
             r_l2.passed && r_l2.tier == prof::CacheTier.L2 &&
             r_l3.passed && r_l3.tier == prof::CacheTier.L3 &&
             r_dram_ok.passed && r_dram_ok.tier == prof::CacheTier.Dram && r_dram_ok.flags == prof::ROOFLINE_OK &&
             abs(r_dram_ok.roofline_pct - 112.0) < 0.1 &&
             !r_dram_hi.passed && (r_dram_hi.flags & prof::ROOFLINE_EXCEEDS_DRAM) != 0 &&
             r_log_ok.passed && (r_log_ok.flags & prof::ROOFLINE_LOGICAL_INFLATED) == 0 &&
             r_log.passed && (r_log.flags & prof::ROOFLINE_LOGICAL_INFLATED) != 0 &&
             abs(r_log.phys_gbps - 18.0) < 1e-6 && abs(r_log.logical_gbps - 36.0) < 1e-6 &&
             !r_10x.passed && (r_10x.flags & prof::ROOFLINE_EXCEEDS_DRAM) != 0 &&
             r_od.passed && r_od.tier == prof::CacheTier.ODirect &&
             !r_uncal0.passed && (r_uncal0.flags & prof::ROOFLINE_UNCALIBRATED) != 0 &&
             !r_uncal1.passed && (r_uncal1.flags & prof::ROOFLINE_UNCALIBRATED) != 0 &&
             !r_bad0.passed && (r_bad0.flags & prof::ROOFLINE_BAD_INPUT) != 0 &&
             !r_bad1.passed && (r_bad1.flags & prof::ROOFLINE_BAD_INPUT) != 0 &&
             !r_bad2.passed && (r_bad2.flags & prof::ROOFLINE_BAD_INPUT) != 0 &&
             !r_bad3.passed && (r_bad3.flags & prof::ROOFLINE_BAD_INPUT) != 0 &&
             !r_bad_inf.passed && (r_bad_inf.flags & prof::ROOFLINE_BAD_INPUT) != 0 &&
             !r_bad_rpct.passed && (r_bad_rpct.flags & prof::ROOFLINE_BAD_INPUT) != 0;
    test::check(t, "T2_audit_roofline_tiers_10x_dram_and_fail_closed", ok,
                str("l2=", r_l2.passed, " ok=", r_dram_ok.passed, " 10x=", r_10x.flags, " uncal=", r_uncal1.flags));
}

fn test_t3_audit_scaling_min_exp(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    // True O(N) linear work passes with min_exp=0.7, max_exp=1.5!
    let sa_lin = prof::audit_scaling_pmu(8000, 32000, 1.5, 9, -1, 0.7, linear_work);
    // Planted O(1) hidden-precomputation lookup MUST FAIL when min_exp=0.7!
    let sa_o1_rej = prof::audit_scaling_pmu(8000, 32000, 1.5, 9, -1, 0.7, hidden_precomp_o1);
    // Default omitted `min_exp` keeps backward compatibility for O(1) lookups!
    let sa_o1_ok = prof::audit_scaling_pmu(8000, 32000, 1.5, 9, -1, hidden_precomp_o1);
    // Invalid min_exp (NaN or min_exp > max_exp) fails closed!
    let sa_bad_nan = prof::audit_scaling_pmu(8000, 32000, 1.5, 5, -1, nan_v, linear_work);
    let sa_bad_inv = prof::audit_scaling_pmu(8000, 32000, 0.5, 5, -1, 0.9, linear_work);

    let ok = sa_lin.passed && sa_lin.emp_exp >= 0.7 && sa_lin.emp_exp <= 1.5 &&
             !sa_o1_rej.passed && sa_o1_rej.emp_exp < 0.7 &&
             sa_o1_ok.passed && !sa_bad_nan.passed && !sa_bad_inv.passed;
    test::check(t, "T3_audit_scaling_pmu_min_exp_rejects_o1", ok,
                str("lin=", sa_lin.emp_exp, " o1_rej=", sa_o1_rej.passed, "/", sa_o1_rej.emp_exp, " o1_ok=", sa_o1_ok.passed));
}

fn test_t4_audit_overfit_cliff(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    // Clean 3-regime equal-work function passes with exact parity & bounded cliff!
    let oa_ok = prof::audit_overfit_cliff(3, 9, 3.0, 100.0, 10.0, true, stable_3regime_work);
    // Planted 15x 1-tuple fallback cliff MUST FAIL with OVERFIT_CLIFF_EXCEEDED (and worst_regime == 1)!
    let oa_cliff = prof::audit_overfit_cliff(2, 9, 3.0, 0.0, 10.0, true, cliff_15x_work);
    // Planted prep_ns = 50 * med_ns[0] (strictly ns/ns even if HW PMU active!) MUST FAIL with OVERFIT_PREP_EXCEEDED!
    let prep50 = 50.0 * oa_ok.med_ns[0];
    let oa_prep = prof::audit_overfit_cliff(2, 7, 3.0, prep50, 10.0, true, stable_3regime_work);
    // Checksum mismatch fails when require_exact_parity=true, passes when false!
    let oa_pfail = prof::audit_overfit_cliff(2, 7, 3.0, 0.0, 10.0, true, parity_mismatch_work);
    let oa_pallow = prof::audit_overfit_cliff(2, 7, 3.0, 0.0, 10.0, false, parity_mismatch_work);
    // Invalid inputs fail closed with OVERFIT_BAD_INPUT!
    let oa_b1 = prof::audit_overfit_cliff(1, 7, 3.0, 0.0, 10.0, true, stable_3regime_work);
    let oa_b9 = prof::audit_overfit_cliff(9, 7, 3.0, 0.0, 10.0, true, stable_3regime_work);
    let oa_bn = prof::audit_overfit_cliff(2, 7, nan_v, 0.0, 10.0, true, stable_3regime_work);
    let oa_bp = prof::audit_overfit_cliff(2, 7, 3.0, -5.0, 10.0, true, stable_3regime_work);
    let oa_bc = prof::audit_overfit_cliff(2, 7, 0.5, 0.0, 10.0, true, stable_3regime_work);
    let oa_bm = prof::audit_overfit_cliff(2, 7, 3.0, 0.0, 0.0, true, stable_3regime_work);

    let ok = oa_ok.passed && oa_ok.parity_ok && oa_ok.med_ns[0] > 0.0 && oa_ok.med_metric[0] > 0.0 &&
             !oa_cliff.passed && (oa_cliff.flags & prof::OVERFIT_CLIFF_EXCEEDED) != 0 &&
             oa_cliff.worst_cliff > 3.0 && oa_cliff.worst_regime == 1 && oa_cliff.parity_ok &&
             !oa_prep.passed && (oa_prep.flags & prof::OVERFIT_PREP_EXCEEDED) != 0 &&
             abs(oa_prep.prep_ratio - (prep50 / max(1.0, oa_prep.med_ns[0]))) < 1e-6 &&
             !oa_pfail.passed && (oa_pfail.flags & prof::OVERFIT_PARITY_FAIL) != 0 && oa_pallow.passed &&
             !oa_b1.passed && (oa_b1.flags & prof::OVERFIT_BAD_INPUT) != 0 &&
             !oa_b9.passed && (oa_b9.flags & prof::OVERFIT_BAD_INPUT) != 0 &&
             !oa_bn.passed && (oa_bn.flags & prof::OVERFIT_BAD_INPUT) != 0 &&
             !oa_bp.passed && (oa_bp.flags & prof::OVERFIT_BAD_INPUT) != 0 &&
             !oa_bc.passed && (oa_bc.flags & prof::OVERFIT_BAD_INPUT) != 0 &&
             !oa_bm.passed && (oa_bm.flags & prof::OVERFIT_BAD_INPUT) != 0;
    test::check(t, "T4_audit_overfit_cliff_15x_prep50x_parity_and_guards", ok,
                str("ok=", oa_ok.passed, " cliff=", oa_cliff.worst_cliff, " prep_r=", oa_prep.prep_ratio, " pf=", oa_pfail.flags));
}

fn test_t5_bench_card(t: test::Suite&) {
    let nan_v = float_text::f64_from_bits(0x7FF8000000000000);
    let good = prof::BenchCard {
        bench_name:         "gfork_columns_shuffled_10m",
        mechanism_tag:      "128B_soa_morsel_par_groupby",
        scope_tag:          "[DRAM 160MiB]",
        when_rival_wins:    "DuckDB wins on \"ad-hoc\" SQL planning & C:\\sparse >256 groups.",
        mem_tier:           prof::CacheTier.Dram,
        phys_gbps:          18.5,
        logical_gbps:       18.5,
        roofline_pct:       89.6,
        prep_ns:            1000.0,
        exec_ns:            8500000.0,
        perturbation_cliff: 1.22,
        rival_speedup:      2.5,
        physics_ok:         true,
        perturbation_ok:    true,
        parity_ok:          true,
    };
    let ok_g, fm_g = prof::validate_bench_card(good);
    var js: u8[>..] = [];
    let emit_ok = prof::emit_bench_card_jsonl(js, good);
    var jr = json::reader(js[..]);
    json::skip(jr);
    let json_valid = json::finish(jr);

    // Reject empty/whitespace fields, failed gates, & bad numbers (NaN/0/neg) + verify NaN JSON is valid (`null`)!
    var bad_nm = good; bad_nm.bench_name = "";
    let ok_nm, fm_nm = prof::validate_bench_card(bad_nm);
    var bad_rw = good; bad_rw.when_rival_wins = "   ";
    let ok_rw, fm_rw = prof::validate_bench_card(bad_rw);
    var js_bad: u8[>..] = [];
    let emit_bad = prof::emit_bench_card_jsonl(js_bad, bad_rw);
    var bad_mech = good; bad_mech.mechanism_tag = "";
    let ok_m, fm_m = prof::validate_bench_card(bad_mech);
    var bad_ph = good; bad_ph.physics_ok = false;
    let ok_ph, fm_ph = prof::validate_bench_card(bad_ph);
    var bad_cl = good; bad_cl.perturbation_ok = false;
    let ok_cl, fm_cl = prof::validate_bench_card(bad_cl);
    var bad_pa = good; bad_pa.parity_ok = false;
    let ok_pa, fm_pa = prof::validate_bench_card(bad_pa);
    var bad_num = good; bad_num.exec_ns = nan_v;
    let ok_num, fm_num = prof::validate_bench_card(bad_num);
    var js_nan: u8[>..] = [];
    let emit_nan = prof::emit_bench_card_jsonl(js_nan, bad_num);
    var jr_nan = json::reader(js_nan[..]);
    json::skip(jr_nan);
    let nan_json_valid = json::finish(jr_nan);
    var bad_ex0 = good; bad_ex0.exec_ns = 0.0;
    let ok_ex0, fm_ex0 = prof::validate_bench_card(bad_ex0);
    var bad_sp0 = good; bad_sp0.rival_speedup = 0.0;
    let ok_sp0, fm_sp0 = prof::validate_bench_card(bad_sp0);
    var bad_pg = good; bad_pg.phys_gbps = -1.0;
    let ok_pg, fm_pg = prof::validate_bench_card(bad_pg);

    let ok = ok_g && fm_g == prof::BCARD_OK && emit_ok && json_valid &&
             test::contains(js[..], "\"schema\":\"gfork.bench_card.v1\"") &&
             test::contains(js[..], "\"mem_tier\":\"DRAM\"") &&
             test::contains(js[..], "\\\"ad-hoc\\\"") &&
             test::contains(js[..], "\"valid\":true") &&
             !ok_nm && (fm_nm & prof::BCARD_EMPTY_NAME) != 0 &&
             !ok_rw && (fm_rw & prof::BCARD_EMPTY_RIVAL_WIN) != 0 && !emit_bad &&
             !ok_m && (fm_m & prof::BCARD_EMPTY_MECH) != 0 &&
             !ok_ph && (fm_ph & prof::BCARD_PHYSICS_FAIL) != 0 &&
             !ok_cl && (fm_cl & prof::BCARD_CLIFF_FAIL) != 0 &&
             !ok_pa && (fm_pa & prof::BCARD_PARITY_FAIL) != 0 &&
             !ok_num && (fm_num & prof::BCARD_BAD_NUMBERS) != 0 && !emit_nan && nan_json_valid &&
             !ok_ex0 && (fm_ex0 & prof::BCARD_BAD_NUMBERS) != 0 &&
             !ok_sp0 && (fm_sp0 & prof::BCARD_BAD_NUMBERS) != 0 &&
             !ok_pg && (fm_pg & prof::BCARD_BAD_NUMBERS) != 0;
    test::check(t, "T5_bench_card_validation_and_jsonl", ok,
                str("g=", ok_g, " j=", json_valid, " rw=", fm_rw, " num=", fm_num));
}

fn test_t6_live_benches_and_docs(t: test::Suite&, goose: const u8[:], tmp_dir: const u8[:]) {
    let has_cal = (prof::metal_caps().flags & prof::METAL_FLAG_DRAM) != 0;
    let want_card = if has_cal { "\"valid\":true" } else { "\"fail_mask\":8" };
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    // 6a. Run `bench/datalog_vs_sql/bench_datalog_vs_sql.goose` E2E: verifies fair SQLite inc-intersect + BenchCard!
    let rc_dl = proc::run_args([goose, "run", "--no-z3", "--no-bce", "bench/datalog_vs_sql/bench_datalog_vs_sql.goose"],
                               out, err, "", "", 90000);
    let dl_ok = rc_dl == 0 &&
                test::contains(out[..], "SQLite inc-intersect=") &&
                test::contains(out[..], "[L1D, Fixed N<=64 Bit-Matrix]") &&
                test::contains(out[..], "\"schema\":\"gfork.bench_card.v1\"") &&
                test::contains(out[..], want_card);
    test::check(t, "T6a_datalog_vs_sql_fair_inc_rival_and_bench_card", dl_ok,
                str("rc=", rc_dl, " err=", err[..]));

    // 6b. Run `bench/gfork_search/bench_search.goose 256` E2E: verifies boost=1.0, FTS5 parity, & 2 separate BenchCards!
    out.clear(); err.clear();
    let rc_sr = proc::run_args([goose, "run", "--no-z3", "--no-bce", "bench/gfork_search/bench_search.goose", "--", "256"],
                               out, err, "", "", 90000);
    let sr_ok = rc_sr == 0 &&
                test::contains(out[..], "boost=1.0") &&
                test::contains(out[..], "fts_overlap=") &&
                test::contains(out[..], "total_matches=") &&
                test::contains(out[..], "\"bench\":\"gfork_search_fastscan1b_dram\"") &&
                test::contains(out[..], "\"bench\":\"gfork_search_bmw_u16_vs_fts5\"") &&
                test::contains(out[..], want_card) &&
                (!has_cal || !test::contains(out[..], "\"valid\":false"));
    test::check(t, "T6b_gfork_search_equal_tf_fts5_parity_and_bench_card", sr_ok,
                str("rc=", rc_sr, " err=", err[..]));

    // 6c. Run `phase35a_columns_bench 8192` & `gfork_kv/compare --dram-keys 4096` E2E + verify `docs/benchmarks.md` Clause 10!
    out.clear(); err.clear();
    let rc_c35 = proc::run_args([goose, "run", "--no-z3", "--no-bce", "bench/phase35a_columns_bench.goose", "--", "8192"],
                                out, err, "", "", 90000);
    let c35_ok = rc_c35 == 0 &&
                 test::contains(out[..], "parity=EXACT") &&
                 test::contains(out[..], "\"bench\":\"phase35a_columns_10m_filter_groupby_shuffled\"") &&
                 test::contains(out[..], want_card);
    var out2: u8[>..] = []; var err2: u8[>..] = [];
    let kv_dir = str(tmp_dir, "/kv_run");
    let rc_kv = proc::run_args([goose, "run", "--no-z3", "--no-bce", "bench/gfork_kv/compare.goose", "--",
                                "--work-dir", kv_dir[..], "--dram-keys", "4096"],
                               out2, err2, "", "", 90000);
    let kv_ok = rc_kv == 0 &&
                test::contains(out2[..], "blake3_parity=EXACT") &&
                test::contains(out2[..], "\"bench\":\"gfork_kv_dram_get_view\"") &&
                test::contains(out2[..], want_card);
    var doc_buf: u8[>..] = [];
    let doc_read = read_file("docs/benchmarks.md", doc_buf);
    let doc_ok = doc_read &&
                 test::contains(doc_buf[..], "10. **Anti-Overfitting Roofline Tiering") &&
                 test::contains(doc_buf[..], "0.325") &&
                 !test::contains(doc_buf[..], "0.988");
    test::check(t, "T6c_columns_kv_e2e_and_benchmarks_md_clause10",
                c35_ok && kv_ok && doc_ok,
                str("c35=", rc_c35, "/", c35_ok, " kv=", rc_kv, "/", kv_ok, " doc=", doc_ok));
}

fn main() {
    var goose: u8[>..] = [];
    find_goose(goose);
    var tmp_dir: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_54a_overfit_", tmp_dir));
    defer { let _ = fs::remove_tree(tmp_dir[..]); }

    var t = test::begin();
    test_t1_metal_caps_dram_and_dedup(t, tmp_dir[..]);
    test_t2_audit_roofline(t);
    test_t3_audit_scaling_min_exp(t);
    test_t4_audit_overfit_cliff(t);
    test_t5_bench_card(t);
    test_t6_live_benches_and_docs(t, goose[..], tmp_dir[..]);
    let rc = test::finish(t, "54A-ANTI-OVERFIT-BENCH-GATE");
    if rc != 0 { exit(rc); }
}
