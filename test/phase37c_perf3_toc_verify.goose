// Track 37C-Perf-3B Verification Suite:
//   1. Live `LoadShedder` fast-fail overload-amplification fix (`shedder_finish_status` + `web_rt::dispatch_with_shedder`)
//   2. Cross-stage ToC Drum-Buffer-Rope `ilp::DbrRope` (Green/Yellow/Red proportional admission, exempt `/healthz`,
//      `gfork_core::wal_pressure_permille`, `web_rt::pending_wr_pressure_permille`, overflow-safe `dbr_stage_permille`)
//   3. Formal `@spec::model("dbr_rope")` exact BFS proof (`AG EF Accepting` non-starvation, 0 violations, 0 deadlocks)
//   4. Live `prof::Bench` PMU/IO propagation + 7-class `prof::triage_bottleneck`
//   5. Gunther Universal Scalability Law `prof::usl_fit(N, T) -> (alpha, beta, n_peak, retrograde)`
import std, math, sim, test, ilp, prof, spec, web_rt, gfork_core, storage_sim;

// ---- Formal `@spec::model("dbr_rope")` for Cross-Stage Drum-Buffer-Rope Non-Starvation ----
@spec::model("dbr_rope")
struct DbrModelState {
    wal_q:   i64 = 0, // 0..4 (permille = wal_q * 250)
    s3_lag:  i64 = 0, // 0..4 (permille = s3_lag * 250)
    wr_q:    i64 = 0, // 0..4 (permille = wr_q * 250)
}

pure fn dbr_model_permille(st: const DbrModelState&) -> i64 {
    return max(max(st.wal_q, st.s3_lag), st.wr_q) * 250;
}

fn spec_step(st: const DbrModelState&, em: spec::Emitter<DbrModelState>&) {
    let p = dbr_model_permille(st);
    let zone = ilp::dbr_zone_of(p, ilp::DBR_YELLOW_DEFAULT, ilp::DBR_RED_DEFAULT);
    // Action 0: Normal ingress request admitted (only in Green/Yellow; Red sheds non-exempt!).
    if zone != ilp::DbrZone.Red {
        if st.wal_q < 4 {
            var s1 = st; s1.wal_q += 1;
            spec::emit(em, 0, s1);
        }
        if st.wr_q < 4 {
            var s2 = st; s2.wr_q += 1;
            spec::emit(em, 0, s2);
        }
    }
    // Action 1: Background S3 lag spike (independent of ingress, bounded by cap=4).
    if st.s3_lag < 4 {
        var s3 = st; s3.s3_lag += 1;
        spec::emit(em, 1, s3);
    }
    // Action 2: Drum drains one unit from WAL / S3 / pending_wr.
    if st.wal_q > 0 {
        var d1 = st; d1.wal_q -= 1;
        spec::emit(em, 2, d1);
    }
    if st.s3_lag > 0 {
        var d2 = st; d2.s3_lag -= 1;
        spec::emit(em, 2, d2);
    }
    if st.wr_q > 0 {
        var d3 = st; d3.wr_q -= 1;
        spec::emit(em, 2, d3);
    }
    // Action 3: Health probe (`/healthz`) always admitted even in Red (no-op on Drum queues).
    spec::emit(em, 3, st);
}

pure fn spec_inv(st: const DbrModelState&, idx: i64) -> bool {
    if idx == 0 {
        return st.wal_q >= 0 && st.wal_q <= 4 &&
               st.s3_lag >= 0 && st.s3_lag <= 4 &&
               st.wr_q >= 0 && st.wr_q <= 4 &&
               !(st.wal_q == 4 && st.wr_q == 4); // Red zone prevents simultaneous WAL+WR saturation!
    }
    return true;
}

pure fn spec_wit(st: const DbrModelState&, idx: i64) -> bool {
    let p = dbr_model_permille(st);
    if idx == 0 { return ilp::dbr_zone_of(p, ilp::DBR_YELLOW_DEFAULT, ilp::DBR_RED_DEFAULT) == ilp::DbrZone.Red; }
    if idx == 1 { return ilp::dbr_zone_of(p, ilp::DBR_YELLOW_DEFAULT, ilp::DBR_RED_DEFAULT) == ilp::DbrZone.Yellow; }
    return true;
}

pure fn spec_temp(st: const DbrModelState&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    let p = dbr_model_permille(st);
    if idx == 0 {
        // AG EF Accepting: from every reachable state (including full Red), Green Accepting is reachable!
        return ilp::dbr_zone_of(p, ilp::DBR_YELLOW_DEFAULT, ilp::DBR_RED_DEFAULT) == ilp::DbrZone.Green;
    }
    return true;
}

fn fast_fail_handler(ctx: web_rt::Ctx&) {
    // Simulates a ~5 us downstream overload reject (`MAX_PENDING_WR` / full WAL).
    web_rt::send_503_retry_after(ctx, ctx.wbuf, 1, "busy");
}

fn test_shedder_fast_fail_fix(r: test::Suite&) {
    var sh = ilp::shedder_new(4, 128, 5000000, 100000000);
    // Warm up healthy baseline at ~1 ms so limit grows well above min_limit.
    var t: i64 = 1000000000;
    for _ in 0..20 {
        assert(ilp::shedder_try_admit(sh, "/api/write"));
        ilp::shedder_finish(sh, 1000000, t);
        t += 2000000;
    }
    let peak_lim = sh.limit;
    let base_short = sh.short_rtt_ns;

    // Now simulate 12 fast-fail 5 us downstream overload rejects via `shedder_finish_status(..., true)`.
    // Before the fix, 5 us RTT incremented `limit += 1`; after the fix, `limit` MUST strictly shrink!
    for _ in 0..12 {
        assert(ilp::shedder_try_admit(sh, "/api/write"));
        ilp::shedder_finish_status(sh, 5000, t, true);
        t += 10000;
    }
    let shrunk_ok = sh.limit < peak_lim && sh.limit >= sh.min_limit && sh.dropping &&
                    sh.short_rtt_ns == base_short && sh.in_flight == 0;

    // Verify `web_rt::dispatch_with_shedder` wires `send_503_retry_after` -> `shedder_finish_status(..., true)`.
    var ctx = web_rt::Ctx {};
    var sh2 = ilp::shedder_new(4, 128);
    let lim_before = sh2.limit;
    web_rt::dispatch_with_shedder(ctx, true, sh2, "/api/write") { c => fast_fail_handler(c); };
    let web_ok = ctx.shed_fast_fail && sh2.limit < lim_before && sh2.dropping && sh2.in_flight == 0;

    test::check(r, "shedder_fast_fail_shrinks_limit_and_web_rt_wired", shrunk_ok && web_ok,
                str("peak=", peak_lim, " after=", sh.limit, " web_before=", lim_before, " web_after=", sh2.limit));
}

fn test_dbr_rope_and_spec_model(r: test::Suite&) {
    var rope = ilp::dbr_new(500, 850);
    // Green (< 500‰): admit all.
    ilp::dbr_publish_max5(rope, 200, 100, 350, 0, 400);
    let g_ok = ilp::dbr_pressure_permille(rope) == 400 &&
               ilp::dbr_zone(rope) == ilp::DbrZone.Green &&
               ilp::dbr_admit(rope, "/api/work", false, 42);

    // Yellow (675‰ = midpoint of [500, 850)): priority_hi always admitted, normal ~50% shed!
    ilp::dbr_publish_permille(rope, 675);
    var y_admitted: i64 = 0;
    var y_hi_ok = true;
    for seq in 0..1000 {
        if ilp::dbr_admit(rope, "/api/work", false, seq as u64) { y_admitted += 1; }
        if !ilp::dbr_admit(rope, "/api/work", true, seq as u64) { y_hi_ok = false; }
    }
    let y_ok = ilp::dbr_zone(rope) == ilp::DbrZone.Yellow && y_hi_ok &&
               y_admitted >= 400 && y_admitted <= 600;

    // Red (>= 850‰): non-exempt shed, `/healthz` & `/readyz` ALWAYS admitted!
    ilp::dbr_publish_permille(rope, 900);
    let red_ok = ilp::dbr_zone(rope) == ilp::DbrZone.Red &&
                 !ilp::dbr_admit(rope, "/api/work", true, 1) &&
                 ilp::dbr_admit(rope, "/healthz", false, 1) &&
                 ilp::dbr_admit(rope, "/readyz", false, 2);

    // Overflow-safe stage permille + `gfork_core::wal_pressure_permille` + `web_rt::pending_wr_pressure_permille`.
    let huge_p = ilp::dbr_stage_permille(50000000000000000, 100000000000000000);
    var s = sim::Sim {};
    sim::init_seed(s, 3799, 1000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 65536, max_unflushed_wal_bytes: 32768 };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    let wal_p0 = gfork_core::wal_pressure_permille(core);
    core.wal_tail_off = 16384;
    let wal_p50 = gfork_core::wal_pressure_permille(core);
    var wctx = web_rt::Ctx {};
    let wr_p0 = web_rt::pending_wr_pressure_permille(wctx);
    let helpers_ok = huge_p == 500 && wal_p0 == 0 && wal_p50 == 500 && wr_p0 == 0;

    // Misconfigured raw struct (`yellow >= red`) must fail-closed matching `dbr_zone_of`, and `u64::MAX` seq safe.
    var bad_rope = ilp::DbrRope { yellow_permille: 800, red_permille: 500 };
    ilp::dbr_publish_permille(bad_rope, 600);
    let raw_fc_ok = ilp::dbr_zone(bad_rope) == ilp::DbrZone.Red &&
                    !ilp::dbr_admit(bad_rope, "/api/work", true, 0xFFFFFFFFFFFFFFFF);

    test::check(r, "dbr_rope_green_yellow_red_and_stage_helpers", g_ok && y_ok && red_ok && helpers_ok && raw_fc_ok,
                str("g=", g_ok, " y=", y_ok, " y_adm=", y_admitted, " red=", red_ok, " wal50=", wal_p50));

    // Exhaustive `@spec::model("dbr_rope")` BFS proof (`AG EF Accepting` non-starvation!).
    let inits: DbrModelState[1] = [DbrModelState {}];
    let acts: (const u8[:])[4] = ["admit_work", "s3_lag_spike", "drain_drum", "health_probe"];
    let invs: (const u8[:])[1] = ["queue_bounds"];
    let wits: (const u8[:])[2] = ["reached_red", "reached_yellow"];
    let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "ag_ef_accepting", kind: spec::TEMP_RESETTABLE }];
    var rep = spec::VerifyReport {};
    spec::verify_exact<DbrModelState>(inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, .. }, rep);
    test::check(r, "spec_model_dbr_rope_ag_ef_accepting",
                rep.ok && rep.states == 120 && rep.transitions > 0,
                str("ok=", rep.ok, " states=", rep.states, " trans=", rep.transitions));
}

var g_bench_sink: u64 = 0;

fn bench_dummy_compute() {
    var x: u64 = 0x9e3779b97f4a7c15;
    for i in 0..64 {
        x = (x ^ (i as u64)) * 0xbf58476d1ce4e5b9;
        x ^= x >> 31;
    }
    g_bench_sink ^= x;
}

fn bench_slow_compute() {
    // >= 100 us pure CPU loop (`batch == 1`) verifying `/proc/self/io` self-overhead never triggers false `IO_OFFCPU`!
    var x: u64 = 0x9e3779b97f4a7c15;
    for i in 0..80000 {
        x = (x ^ (i as u64)) * 0xbf58476d1ce4e5b9;
        x ^= x >> 31;
    }
    g_bench_sink ^= x;
}

fn test_bench_pmu_triage_and_usl_fit(r: test::Suite&) {
    // 4a. `prof::bench_run` populates `cycles_per_op`, `min_ns`, `epochs`, and zero-I/O slow CPU stays non-IO_OFFCPU!
    var b = prof::Bench { bytes: 512 };
    prof::bench_run(b, 8, 50) { bench_dummy_compute(); };
    var b_slow = prof::Bench {};
    prof::bench_run(b_slow, 4, 80) { bench_slow_compute(); };
    let slow_cls = prof::triage_bottleneck(b_slow);
    let run_ok = b.epochs >= 8 && b.min_ns > 0.0 && b.cycles_per_op >= 0.0 &&
                 b_slow.epochs >= 4 && slow_cls != prof::BottleneckClass.IoOffCpu;

    // 4b. All 7 physical `triage_bottleneck` classes!
    let c_gpu = prof::triage_bottleneck(prof::Bench { gpu_ms: 1.0, host_overhead_us: 400.0 });
    let c_io  = prof::triage_bottleneck(prof::Bench { io_syscalls_per_op: 1.0 });
    let c_alc = prof::triage_bottleneck(prof::Bench { alloc_ops_per_op: 2.0, bump_bytes_per_op: 128.0 });
    let c_br  = prof::triage_bottleneck(prof::Bench { hw_pmu_ok: true, br_miss_per_ki: 12.5, ipc: 1.2 });
    let c_llc = prof::triage_bottleneck(prof::Bench { hw_pmu_ok: true, llc_miss_per_ki: 9.0, ipc: 0.7 });
    let c_mbw = prof::triage_bottleneck(prof::Bench { bytes: 65536, gb_per_sec: 24.0 }, 30.0);
    let c_cmp = prof::triage_bottleneck(prof::Bench { bytes: 512, gb_per_sec: 4.0, hw_pmu_ok: true, ipc: 2.8 });
    let triage_ok = c_gpu == prof::BottleneckClass.GpuOvh && prof::bottleneck_name(c_gpu) == "GPU_OVH" &&
                    c_io  == prof::BottleneckClass.IoOffCpu && prof::bottleneck_name(c_io) == "IO_OFFCPU" &&
                    c_alc == prof::BottleneckClass.Alloc && prof::bottleneck_name(c_alc) == "ALLOC" &&
                    c_br  == prof::BottleneckClass.Branch && prof::bottleneck_name(c_br) == "BRANCH" &&
                    c_llc == prof::BottleneckClass.LlcLat && prof::bottleneck_name(c_llc) == "LLC_LAT" &&
                    c_mbw == prof::BottleneckClass.MemBw && prof::bottleneck_name(c_mbw) == "MEM_BW" &&
                    c_cmp == prof::BottleneckClass.Compute && prof::bottleneck_name(c_cmp) == "COMPUTE";
    test::check(r, "bench_pmu_and_7class_roofline_triage", run_ok && triage_ok,
                str("run=", run_ok, " triage=", triage_ok, " ep=", b.epochs));

    // 4c. Gunther USL fit: exact recovery of retrograde curve (T1=100, alpha=0.05, beta=0.01 -> n_peak=sqrt(95)~9.747)!
    let ns1: f64[6] = [1.0, 2.0, 4.0, 8.0, 12.0, 16.0];
    var ts1: f64[6] = [0.0; 6];
    for i in 0..6 {
        let n = ns1[i];
        ts1[i] = (100.0 * n) / (1.0 + 0.05 * (n - 1.0) + 0.01 * n * (n - 1.0));
    }
    let f1 = prof::usl_fit(ns1[..], ts1[..]);
    let exp_peak = sqrt(0.95 / 0.01);
    let retro_ok = f1.ok && f1.retrograde &&
                   abs(f1.t1 - 100.0) < 1e-6 &&
                   abs(f1.alpha - 0.05) < 1e-6 &&
                   abs(f1.beta - 0.01) < 1e-6 &&
                   abs(f1.n_peak - exp_peak) < 1e-5 &&
                   f1.r2 > 0.999999;

    // Linear ideal curve (alpha=0, beta=0 -> not retrograde).
    let ns2: f64[4] = [1.0, 2.0, 4.0, 8.0];
    let ts2: f64[4] = [50.0, 100.0, 200.0, 400.0];
    let f2 = prof::usl_fit(ns2[..], ts2[..]);
    let lin_ok = f2.ok && !f2.retrograde && abs(f2.t1 - 50.0) < 1e-6 &&
                 abs(f2.alpha) < 1e-6 && abs(f2.beta) < 1e-6;

    // Degenerate inputs rejected cleanly (`m < 3`, rank-2 duplicate N, +Inf, NaN, `alpha >= 1`).
    let ns_bad: f64[3] = [1.0, 1.0, 1.0];
    let ts_bad: f64[3] = [10.0, 10.0, 10.0];
    let ns_r2:  f64[3] = [100.0, 100.0, 200.0];
    let ts_r2:  f64[3] = [500.0, 500.0, 900.0];
    let ts_inf: f64[3] = [10.0, 20.0, INF];
    let ts_nan: f64[3] = [10.0, NAN, 30.0];
    let f_bad1 = prof::usl_fit(ns_bad[..], ts_bad[..]);
    let f_bad2 = prof::usl_fit(ns2[0..2], ts2[0..2]);
    let f_bad3 = prof::usl_fit(ns_r2[..], ts_r2[..]);
    let f_bad4 = prof::usl_fit(ns2[0..3], ts_inf[..]);
    let f_bad5 = prof::usl_fit(ns2[0..3], ts_nan[..]);
    let bad_ok = !f_bad1.ok && !f_bad2.ok && !f_bad3.ok && !f_bad4.ok && !f_bad5.ok;

    test::check(r, "prof_usl_fit_retrograde_linear_and_degenerate", retro_ok && lin_ok && bad_ok,
                str("retro=", retro_ok, " lin=", lin_ok, " bad=", bad_ok, " a=", f1.alpha, " b=", f1.beta, " np=", f1.n_peak));
}

fn main() {
    var r = test::begin();
    test_shedder_fast_fail_fix(r);
    test_dbr_rope_and_spec_model(r);
    test_bench_pmu_triage_and_usl_fit(r);
    let code = test::finish(r, "phase37c_perf3_toc_verify");
    if code != 0 { exit(code); }
}
