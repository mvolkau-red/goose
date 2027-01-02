// Stage 54A (`54A-PROF-HDR-PACER-CO-FIX`) Verification Suite:
//   T1: `sizeof<HdrHist> <= 8192`, `sizeof<DualHdr> <= 16384`, `hdr_bucket_hi` conservative upper-edge
//       (no -1.56% bias), exact `[min_ns, max_ns]` clamping, overflow bucket `>68.7s`, huge `i64` mean (>i64::MAX/2),
//       `hdr_mean_ns`, & Bessel `hdr_stddev_ns`
//   T2: `hdr_merge` lossless monoid + `src.max_ns > dst.max_ns` + `src.sat_drops` propagation + self-alias `hdr_merge(h, h)`
//       + `u32::MAX` bucket saturation (`sat_drops`, exact `total == sum(counts)`, accurate `hdr_p99` & `hdr_ks`)
//   T3: `DualHdr` + `hdr_record_open_loop` kills 293.5x quadratic double-CO bug (`EXP-TACHY3` 64-op 2ms stall)
//       + early-start `min(start, sched)` & negative clock-skew `max(1, ...)` guards
//   T4: `hdr_format_hgrm` `.hgrm` spectrum (incl. +Inf/neg/subnormal fail-closed) + `hdr_check_sla` all 6 thresholds
//       (distinct p99 vs p999) & fail-closed guards
//   T5: Citardauq piecewise-linear `StagePacer` (`Constant` w/ analytical `sqrt(2/400)=70.71ms` ramp check + `Poisson`
//       w/ variance across seeds + determinism + `<0.5%` integral error, unbounded CO default vs bounded `max_backlog_ns`,
//       & fail-closed huge duration/rps/start_ns/NaN/+Inf guards)
//   T6: Live E2E `bench/fused/f{1,2,3}_*.goose` verifying 0 double-CO (`samples=16 `), `raw_p99_us`/`co_p99_us`, & `BenchCard`
import std, os, proc, math, binary, prof, test;

#assert sizeof<prof::HdrHist> <= 8192;
#assert sizeof<prof::DualHdr> <= 16384;

fn find_goose(out: u8[>..]&) {
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if TARGET_OS != "windows" && file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn test_t1_hdr_bucket_hi_bias_and_moments(t: test::Suite&) {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    // 1a. `hdr_bucket_hi` boundaries (`-1`, `0`, `63`, `1000`, out-of-range `10000`)!
    let idx_0 = prof::hdr_bucket_idx(0);
    let idx_63 = prof::hdr_bucket_idx(63);
    let idx_1000 = prof::hdr_bucket_idx(1000);
    let lo_1000 = prof::hdr_bucket_val(idx_1000);
    let hi_1000 = prof::hdr_bucket_hi(idx_1000);
    let idx_top = prof::hdr_bucket_idx(100000000000); // 100s > 68.72s overflow bucket!
    let hi_bounds_ok = prof::hdr_bucket_hi(-1) == 0 && prof::hdr_bucket_hi(0) == 0 &&
                       prof::hdr_bucket_hi(63) == 63 &&
                       prof::hdr_bucket_hi(10000) == prof::hdr_bucket_hi(prof::HDR_NUM_BUCKETS - 1);

    // 1b. Upper-edge bias fix (`1007` & `2015` exact) AND `[min_ns, max_ns]` clamp on lower-edge `1000`!
    var h = prof::HdrHist {};
    for _ in 0..50 { prof::hdr_record(h, 1007); }
    for _ in 0..50 { prof::hdr_record(h, 2015); }
    let p0 = prof::hdr_percentile(h, 0.0);
    let p50 = prof::hdr_p50(h);
    let p99 = prof::hdr_p99(h);
    let p100 = prof::hdr_percentile(h, 100.0);
    var h_lo = prof::HdrHist {};
    prof::hdr_record(h_lo, 1000); // lower edge of `[1000..1007]`: clamp to max_ns=1000!
    let lo_single_ok = prof::hdr_p50(h_lo) == 1000 && prof::hdr_p99(h_lo) == 1000;
    prof::hdr_record(h_lo, 2000); // range `[1000..2000]`: exercises `pc <= 0.0 -> min_ns` fast-path (1000 != 1007)!
    let empty_h = prof::HdrHist {};
    let bias_fixed = p0 == 1007 && p50 == 1007 && p99 == 2015 && p100 == 2015 &&
                     lo_single_ok && prof::hdr_percentile(h_lo, 0.0) == 1000 &&
                     prof::hdr_percentile(empty_h, 50.0) == 0 && prof::hdr_percentile(h_lo, nan_v) == 0;

    // 1c. Overflow > 68.72s preserves exact `max_ns` AND `hdr_mean_ns` does NOT overflow `i64` for values > i64::MAX/2!
    var h_big = prof::HdrHist {};
    prof::hdr_record(h_big, 1000);
    prof::hdr_record(h_big, 100000000000);
    var h_huge = prof::HdrHist {};
    prof::hdr_record(h_huge, 4700000000000000000);
    prof::hdr_record(h_huge, 5000000000000000000);
    let huge_mean = prof::hdr_mean_ns(h_huge);
    let big_ok = idx_top == prof::HDR_NUM_BUCKETS - 1 && prof::hdr_p99(h_big) == 100000000000 &&
                 is_finite(huge_mean) && huge_mean > 4.5e18;

    // 1d. `hdr_mean_ns` & Bessel `hdr_stddev_ns` on exact sub-64 ns values `[10, 20, 30, 40]` -> mean=25, sd=sqrt(500/3)
    var hm = prof::HdrHist {};
    let empty_ok = prof::hdr_mean_ns(hm) == 0.0 && prof::hdr_stddev_ns(hm) == 0.0;
    prof::hdr_record(hm, 10);
    let single_ok = abs(prof::hdr_mean_ns(hm) - 10.0) < 1e-9 && prof::hdr_stddev_ns(hm) == 0.0;
    prof::hdr_record(hm, 20);
    prof::hdr_record(hm, 30);
    prof::hdr_record(hm, 40);
    let mean4 = prof::hdr_mean_ns(hm);
    let sd4 = prof::hdr_stddev_ns(hm);
    let exp_sd = sqrt(500.0 / 3.0);
    let mom_ok = empty_ok && single_ok && abs(mean4 - 25.0) < 1e-6 && abs(sd4 - exp_sd) < 1e-6;

    let ok = idx_0 == 0 && idx_63 == 63 && lo_1000 <= 1000 && hi_1000 >= 1000 && hi_1000 > lo_1000 &&
             hi_bounds_ok && bias_fixed && big_ok && mom_ok;
    test::check(t, "T1_hdr_sizeof_bucket_hi_bias_and_moments", ok,
                str("p50=", p50, " p99=", p99, " huge=", huge_mean, " sd=", sd4));
}

fn test_t2_hdr_merge_and_u32_saturation(t: test::Suite&) {
    // 2a. Lossless monoid merge (`merge(b, a)` exercises `src.max_ns > dst.max_ns` since 100k > 99k!).
    var a = prof::HdrHist {};
    var b = prof::HdrHist {};
    var both = prof::HdrHist {};
    for i in 1..101 {
        let v = i * 1000;
        if (i & 1) == 0 { prof::hdr_record(a, v); } else { prof::hdr_record(b, v); }
        prof::hdr_record(both, v);
    }
    var m = b; // b.max_ns = 99000 < a.max_ns = 100000
    let empty = prof::HdrHist {};
    prof::hdr_merge(m, empty);
    prof::hdr_merge(m, a);
    var m_rev = a; // a.min_ns = 2000 > b.min_ns = 1000 (exercises `src_min < dst.min_ns`!)
    prof::hdr_merge(m_rev, b);
    let mono_ok = m.total == both.total && m.min_ns == both.min_ns && m.max_ns == both.max_ns &&
                  m_rev.total == both.total && m_rev.min_ns == both.min_ns && m_rev.max_ns == both.max_ns &&
                  prof::hdr_p50(m) == prof::hdr_p50(both) && prof::hdr_p99(m) == prof::hdr_p99(both) &&
                  prof::hdr_ks(m, both) == 0.0;

    // 2b. Direct `hdr_record` on a saturated `u32::MAX` bucket increments `sat_drops`, NOT `total`!
    var hsat = prof::HdrHist {};
    let b_fast = prof::hdr_bucket_idx(1000);
    let b_tail = prof::hdr_bucket_idx(50000);
    let b_max = prof::hdr_bucket_idx(9000000);
    hsat.counts[b_fast] = 4294967295;
    hsat.total = 4294967295;
    hsat.min_ns = 1000;
    hsat.max_ns = 1000;
    prof::hdr_record(hsat, 1000);
    let rec_sat_ok = hsat.counts[b_fast] == 4294967295 && hsat.total == 4294967295 && hsat.sat_drops == 1;

    // 2c. Merging TWO `3e9`-count buckets saturates cleanly + propagates `src.sat_drops = 7` + preserves `p99` & `hdr_ks`!
    var w1 = prof::HdrHist {};
    w1.counts[b_fast] = 3000000000;
    w1.counts[b_tail] = 100000000;
    w1.counts[b_max] = 1;
    w1.total = 3100000001;
    w1.min_ns = 1000;
    w1.max_ns = 9000000;

    var w2 = prof::HdrHist {};
    w2.counts[b_fast] = 3000000000;
    w2.counts[b_tail] = 100000000;
    w2.total = 3100000000;
    w2.sat_drops = 7;
    w2.min_ns = 1000;
    w2.max_ns = 50000;

    prof::hdr_merge(w1, w2);
    var sum_c: u64 = 0;
    for i in 0..prof::HDR_NUM_BUCKETS { sum_c += w1.counts[i]; }
    let exp_drops: u64 = 6000000000 - 4294967295; // 1,705,032,705
    let p99_sat = prof::hdr_p99(w1);
    let ks_self = prof::hdr_ks(w1, w1);
    let merge_sat_ok = w1.counts[b_fast] == 4294967295 && w1.counts[b_tail] == 200000000 &&
                       w1.sat_drops == exp_drops + 7 && w1.total == sum_c &&
                       p99_sat >= 50000 && p99_sat < 100000 && ks_self == 0.0;

    // 2d. Self-alias `hdr_merge(h, h)` does NOT double-count newly saturated drops!
    var self_h = prof::HdrHist {};
    self_h.counts[b_fast] = 3000000000;
    self_h.total = 3000000000;
    self_h.sat_drops = 5;
    self_h.min_ns = 1000;
    self_h.max_ns = 1000;
    prof::hdr_merge(self_h, self_h);
    let self_alias_ok = self_h.counts[b_fast] == 4294967295 && self_h.total == 4294967295 &&
                        self_h.sat_drops == exp_drops + 10;

    prof::hdr_reset(w1);
    let reset_ok = w1.total == 0 && w1.sat_drops == 0 && w1.max_ns == 0;

    test::check(t, "T2_hdr_merge_and_u32_saturation_accounting",
                mono_ok && rec_sat_ok && merge_sat_ok && self_alias_ok && reset_ok,
                str("mono=", mono_ok, " sat=", merge_sat_ok, " alias=", self_alias_ok, " p99=", p99_sat));
}

fn test_t3_dual_hdr_open_loop_kills_double_co(t: test::Suite&) {
    // Reproduces `EXP-TACHY3` (`n_ops=64`, 5000 TPS = 200 us interval, 2 ms per-op fsync stall).
    let n_ops:  i64 = 64;
    let svc_ns: i64 = 2000000; // 2 ms fsync @ 5000 TPS (200 us interval)
    var dh = prof::DualHdr {};
    var pacer = prof::pacer_init(5000.0, 1000000000);
    var cur_ns: i64 = 1000000000;
    for _ in 0..n_ops {
        let sched = prof::pacer_next_expected_ns(pacer);
        let start = max(cur_ns, sched);
        let done = start + svc_ns;
        cur_ns = done;
        prof::hdr_record_open_loop(dh, sched, start, done);
    }
    let raw_p99 = prof::hdr_p99(dh.raw);
    let co_p50 = prof::hdr_p50(dh.co);
    let co_p99 = prof::hdr_p99(dh.co);

    // Edge guards: early start (`start < scheduled`) & negative clock skew (`done < start`)!
    var dh_edge = prof::DualHdr {};
    prof::hdr_record_open_loop(dh_edge, 2000, 1500, 1800); // early start -> raw=300, sojourn=300 (NOT clamped to 1!)
    prof::hdr_record_open_loop(dh_edge, 2000, 2000, 1900); // negative skew -> raw=1, sojourn=1
    let edge_ok = dh_edge.raw.max_ns == 300 && dh_edge.co.max_ns == 300 &&
                  dh_edge.raw.min_ns == 1 && dh_edge.co.min_ns == 1;

    // Verify `dual_hdr_merge` and `dual_hdr_reset`!
    var dh2 = prof::DualHdr {};
    prof::hdr_record_open_loop(dh2, 1000, 1000, 2000);
    dh2.dropped_arrivals = 3;
    var dm = dh;
    prof::dual_hdr_merge(dm, dh2);
    let merge_ok = dm.raw.total == 65 && dm.co.total == 65 && dm.dropped_arrivals == 3;
    prof::dual_hdr_reset(dm);
    let reset_ok = dm.raw.total == 0 && dm.co.total == 0 && dm.dropped_arrivals == 0;

    let ok = dh.raw.total == 64 && dh.co.total == 64 &&
             raw_p99 >= 2000000 && raw_p99 <= 2100000 &&
             co_p50 >= 55000000 && co_p50 <= 65000000 &&
             co_p99 >= 10 * raw_p99 && edge_ok && merge_ok && reset_ok;
    test::check(t, "T3_dual_hdr_open_loop_kills_293x_double_co", ok,
                str("raw_n=", dh.raw.total, " co_n=", dh.co.total, " edge=", edge_ok, " co_p99=", co_p99));
}

fn test_t4_hgrm_and_sla_limits(t: test::Suite&) {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);
    var h = prof::HdrHist {};
    for i in 1..101 { prof::hdr_record(h, i * 1000); } // 1 us .. 100 us (p99=99327, p999=100000)

    // 4a. `.hgrm` spectrum export + fail-closed invalid `unit_scale` (0, -1, NaN, +Inf, subnormal) / empty hist!
    var hgrm: u8[>..] = [];
    let ok_h = prof::hdr_format_hgrm(hgrm, h, 1000.0);
    let empty_h = prof::HdrHist {};
    var dummy: u8[>..] = [];
    let bad_h0 = prof::hdr_format_hgrm(dummy, empty_h, 1000.0);
    let bad_h1 = prof::hdr_format_hgrm(dummy, h, 0.0);
    let bad_h2 = prof::hdr_format_hgrm(dummy, h, nan_v);
    let bad_h3 = prof::hdr_format_hgrm(dummy, h, inf_v);
    let bad_h4 = prof::hdr_format_hgrm(dummy, h, -10.0);
    let bad_h5 = prof::hdr_format_hgrm(dummy, h, 1e-310); // overflows max_ns / unit_scale -> +Inf!
    let hgrm_ok = ok_h && !bad_h0 && !bad_h1 && !bad_h2 && !bad_h3 && !bad_h4 && !bad_h5 &&
                  test::contains(hgrm[..], "1/(1-Percentile)") &&
                  test::contains(hgrm[..], "Infinity") &&
                  test::contains(hgrm[..], "#[Mean") &&
                  test::contains(hgrm[..], "Total count    = 100");

    // 4b. `hdr_check_sla` pass, distinct p99 vs p999 (99500 sits strictly between p99=99327 and p999=100000!), & fail-closed!
    let pass_r = prof::hdr_check_sla(h, prof::SlaLimits {
        max_p50_ns:  60000, max_p95_ns: 100000, max_p99_ns: 105000,
        max_p999_ns: 105000, max_max_ns: 105000, max_mean_ns: 60000.0,
    });
    let f_p50 = prof::hdr_check_sla(h, prof::SlaLimits { max_p50_ns: 10000 });
    let f_p95 = prof::hdr_check_sla(h, prof::SlaLimits { max_p95_ns: 50000 });
    let f_p99 = prof::hdr_check_sla(h, prof::SlaLimits { max_p99_ns: 80000 });
    let f_p999 = prof::hdr_check_sla(h, prof::SlaLimits { max_p99_ns: 99500, max_p999_ns: 99500 });
    let f_max = prof::hdr_check_sla(h, prof::SlaLimits { max_max_ns: 90000 });
    let f_mean = prof::hdr_check_sla(h, prof::SlaLimits { max_mean_ns: 20000.0 });
    let f_emp = prof::hdr_check_sla(empty_h, prof::SlaLimits { max_p99_ns: 100000 });
    let f_neg = prof::hdr_check_sla(h, prof::SlaLimits { max_p99_ns: -1 });
    let f_neg_m = prof::hdr_check_sla(h, prof::SlaLimits { max_mean_ns: -1.0 });
    let f_nan = prof::hdr_check_sla(h, prof::SlaLimits { max_mean_ns: nan_v });
    let f_inf = prof::hdr_check_sla(h, prof::SlaLimits { max_mean_ns: inf_v });

    let sla_ok = pass_r.passed && pass_r.flags == prof::SLA_OK &&
                 !f_p50.passed && f_p50.flags == prof::SLA_P50_FAIL &&
                 !f_p95.passed && f_p95.flags == prof::SLA_P95_FAIL &&
                 !f_p99.passed && f_p99.flags == prof::SLA_P99_FAIL &&
                 !f_p999.passed && f_p999.flags == prof::SLA_P999_FAIL &&
                 !f_max.passed && f_max.flags == prof::SLA_MAX_FAIL &&
                 !f_mean.passed && f_mean.flags == prof::SLA_MEAN_FAIL &&
                 !f_emp.passed && f_emp.flags == prof::SLA_EMPTY &&
                 !f_neg.passed && f_neg.flags == prof::SLA_BAD_INPUT &&
                 !f_neg_m.passed && f_neg_m.flags == prof::SLA_BAD_INPUT &&
                 !f_nan.passed && f_nan.flags == prof::SLA_BAD_INPUT &&
                 !f_inf.passed && f_inf.flags == prof::SLA_BAD_INPUT;

    test::check(t, "T4_hdr_hgrm_and_sla_limits_fail_closed", hgrm_ok && sla_ok,
                str("hgrm=", hgrm_ok, " sla=", sla_ok, " f_p999=", f_p999.flags));
}

fn test_t5_stage_pacer_citardauq(t: test::Suite&) {
    let nan_v = binary::f64_of_bits(0x7FF8000000000000);
    let inf_v = binary::f64_of_bits(0x7FF0000000000000);
    // 5-stage profile from `EXP-TACHY1`:
    //   [0->2000 @ 5s (5,000)] + [2000->2000 @ 5s (10,000)] + [2000->0 @ 5s (5,000)]
    //   + [0->0 @ 5s pause (0)] + [0->4000 @ 5s (10,000)] = 30,000 expected arrivals!
    let segs: prof::StageSeg[5] = [
        prof::StageSeg { duration_s: 5.0, start_rps: 0.0, end_rps: 2000.0 },
        prof::StageSeg { duration_s: 5.0, start_rps: 2000.0, end_rps: 2000.0 },
        prof::StageSeg { duration_s: 5.0, start_rps: 2000.0, end_rps: 0.0 },
        prof::StageSeg { duration_s: 5.0, start_rps: 0.0, end_rps: 0.0 },
        prof::StageSeg { duration_s: 5.0, start_rps: 0.0, end_rps: 4000.0 },
    ];
    let t0: i64 = 10000000000;
    var pc = prof::stage_pacer_init(segs[..], prof::ArrivalMode.Constant, t0, 1);
    var cnt_c: i64 = 0;
    var prev_t = t0;
    var first_ts: i64 = 0;
    var mono_c = true;
    var max_gap: i64 = 0;
    loop {
        let ts, ok = prof::stage_pacer_next_ns(pc);
        if !ok { break; }
        if cnt_c == 0 { first_ts = ts; }
        if ts < prev_t { mono_c = false; }
        let g = ts - prev_t;
        if g > max_gap { max_gap = g; }
        prev_t = ts;
        cnt_c += 1;
    }
    // First arrival on `0 -> 2000 @ 5s` (slope=400 rps/s): analytical `sqrt(2 / 400) = 70.7107 ms` (flat avg would be 1 ms!).
    let ramp_exact = (first_ts - t0) >= 70000000 && (first_ts - t0) <= 72000000;
    let const_ok = pc.valid && pc.done && mono_c && ramp_exact && cnt_c >= 29998 && cnt_c <= 30001 &&
                   pc.total_scheduled == (cnt_c as! u64) && max_gap >= 5000000000 && pc.dropped_arrivals == 0;

    // Poisson mode across 10 deterministic seeds (300,000 expected): non-zero cross-seed variance + < 0.5% error + deterministic!
    var cnt_p_tot: i64 = 0;
    var mono_p = true;
    var first_run_cnt: i64 = 0;
    var min_loc:       i64 = 999999999;
    var max_loc:       i64 = 0;
    for si in 0..10 {
        var pp = prof::stage_pacer_init(segs[..], prof::ArrivalMode.Poisson, t0, (si + 1) as u64 * 1234567);
        var prev = t0;
        var c_loc: i64 = 0;
        loop {
            let ts, ok = prof::stage_pacer_next_ns(pp);
            if !ok { break; }
            if ts < prev { mono_p = false; }
            prev = ts;
            c_loc += 1;
        }
        if si == 0 { first_run_cnt = c_loc; }
        if c_loc < min_loc { min_loc = c_loc; }
        if c_loc > max_loc { max_loc = c_loc; }
        cnt_p_tot += c_loc;
    }
    var pp_det = prof::stage_pacer_init(segs[..], prof::ArrivalMode.Poisson, t0, 1234567);
    var det_cnt: i64 = 0;
    loop {
        let _, ok = prof::stage_pacer_next_ns(pp_det);
        if !ok { break; }
        det_cnt += 1;
    }
    let err_pct = abs(cnt_p_tot - 300000.0) / 300000.0;
    let pois_ok = mono_p && max_loc > min_loc && det_cnt == first_run_cnt && err_pct < 0.005;

    // Bounded backlog vs unbounded CO default (`max_backlog_ns == 0` never drops; `>0` drops stale arrivals).
    let flat_seg: prof::StageSeg[1] = [prof::StageSeg { duration_s: 1.0, start_rps: 100.0, end_rps: 100.0 }];
    var p_unb = prof::stage_pacer_init(flat_seg[..], prof::ArrivalMode.Constant, t0, 1, 0);
    let ts_u, ok_u = prof::stage_pacer_next_ns(p_unb, t0 + 500000000);
    var p_bnd = prof::stage_pacer_init(flat_seg[..], prof::ArrivalMode.Constant, t0, 1, 100000000);
    let ts_b, ok_b = prof::stage_pacer_next_ns(p_bnd, t0 + 500000000);
    let cap_ok = ok_u && ts_u == t0 + 10000000 && p_unb.dropped_arrivals == 0 && p_unb.total_scheduled == 1 &&
                 ok_b && ts_b >= t0 + 400000000 && p_bnd.dropped_arrivals >= 35 && p_bnd.total_scheduled == 1;

    // Fail-closed invalid specs: empty, >16 segs, dur<=0/tiny/huge/Inf, rps<0/>1e9/NaN/Inf, start_ns<0/near-MAX, max_backlog<0!
    let empty_s:  prof::StageSeg[0]  = [];
    let too_many: prof::StageSeg[17] = [prof::StageSeg { duration_s: 1.0, start_rps: 10.0, end_rps: 10.0 }; 17];
    let bad_dur:  prof::StageSeg[1]  = [prof::StageSeg { duration_s: 0.0, start_rps: 10.0, end_rps: 10.0 }];
    let bad_tiny: prof::StageSeg[1]  = [prof::StageSeg { duration_s: 1e-12, start_rps: 10.0, end_rps: 10.0 }];
    let bad_huge: prof::StageSeg[1]  = [prof::StageSeg { duration_s: 1e10, start_rps: 10.0, end_rps: 10.0 }];
    let bad_rps:  prof::StageSeg[1]  = [prof::StageSeg { duration_s: 1.0, start_rps: 1e18, end_rps: 1e18 }];
    let bad_nan:  prof::StageSeg[1]  = [prof::StageSeg { duration_s: 1.0, start_rps: nan_v, end_rps: 10.0 }];
    let bad_inf:  prof::StageSeg[1]  = [prof::StageSeg { duration_s: inf_v, start_rps: 10.0, end_rps: 10.0 }];
    let bad_neg:  prof::StageSeg[1]  = [prof::StageSeg { duration_s: 1.0, start_rps: 10.0, end_rps: -1.0 }];
    var p_b0 = prof::stage_pacer_init(empty_s[..]);
    let _, bad_next_ok = prof::stage_pacer_next_ns(p_b0);
    let p_b1 = prof::stage_pacer_init(too_many[..]);
    let p_b2 = prof::stage_pacer_init(bad_dur[..]);
    let p_b2t = prof::stage_pacer_init(bad_tiny[..]);
    let p_b3 = prof::stage_pacer_init(bad_huge[..]);
    let p_b4 = prof::stage_pacer_init(bad_rps[..]);
    let p_b5 = prof::stage_pacer_init(bad_nan[..]);
    let p_b6 = prof::stage_pacer_init(bad_inf[..]);
    let p_b7 = prof::stage_pacer_init(bad_neg[..]);
    let p_b8 = prof::stage_pacer_init(flat_seg[..], prof::ArrivalMode.Constant, -100, 1, 0);
    let p_b9 = prof::stage_pacer_init(flat_seg[..], prof::ArrivalMode.Constant, 9223372036854775800, 1, 0);
    let p_b10 = prof::stage_pacer_init(flat_seg[..], prof::ArrivalMode.Constant, t0, 1, -1);
    let fail_ok = !p_b0.valid && !bad_next_ok && !p_b1.valid && !p_b2.valid && !p_b2t.valid && !p_b3.valid && !p_b4.valid &&
                  !p_b5.valid && !p_b6.valid && !p_b7.valid && !p_b8.valid && !p_b9.valid && !p_b10.valid;

    test::check(t, "T5_stage_pacer_citardauq_5stage_constant_and_poisson",
                const_ok && pois_ok && cap_ok && fail_ok,
                str("c=", cnt_c, " first_dt=", first_ts - t0, " p=", cnt_p_tot, " span=", max_loc - min_loc, " fail=", fail_ok));
}

fn test_t6_fused_f1_f2_f3_e2e(t: test::Suite&, goose: const u8[:]) {
    let mc = prof::metal_caps();
    let need_m: u8 = prof::METAL_FLAG_LOADED | prof::METAL_FLAG_DRAM;
    let has_cal = (mc.flags & need_m) == need_m && mc.dram_gbps > 0.0;
    let want_card = if has_cal { "\"valid\":true,\"fail_mask\":0}" } else { "\"fail_mask\":8}" };
    let benches: (const u8[:])[3] = [
        "bench/fused/f1_checkout_fused.goose",
        "bench/fused/f2_search_kv_stream_fused.goose",
        "bench/fused/f3_ledger_views_vsr_fused.goose",
    ];
    var all_ok = true;
    var detail: u8[>..] = [];
    for bi in 0..benches.len {
        var out: u8[>..] = [];
        var err: u8[>..] = [];
        let rc = proc::run_args([goose, "run", "--no-z3", "--no-bce", benches[bi], "--", "16"],
                                out, err, "", "", 90000);
        let ok_b = rc == 0 &&
                   test::contains(out[..], "raw_p99_us=") &&
                   test::contains(out[..], "co_p99_us=") &&
                   test::contains(out[..], "samples=16 ") &&
                   test::contains(out[..], "\"schema\":\"gfork.bench_card.v1\"") &&
                   test::contains(out[..], want_card);
        if !ok_b {
            all_ok = false;
            format(detail, " b", bi, "_rc=", rc, " err=", err[..]);
        }
    }
    test::check(t, "T6_fused_f1_f2_f3_e2e_zero_double_co_and_bench_card", all_ok, detail[..]);
}

fn main() {
    var goose: u8[>..] = [];
    find_goose(goose);
    var t = test::begin();
    test_t1_hdr_bucket_hi_bias_and_moments(t);
    test_t2_hdr_merge_and_u32_saturation(t);
    test_t3_dual_hdr_open_loop_kills_double_co(t);
    test_t4_hgrm_and_sla_limits(t);
    test_t5_stage_pacer_citardauq(t);
    test_t6_fused_f1_f2_f3_e2e(t, goose[..]);
    let rc = test::finish(t, "54A-PROF-HDR-PACER-CO-FIX");
    if rc != 0 { exit(rc); }
}
