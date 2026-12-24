// Stage 38B Wave 2 Verification Suite:
// 1. `SrcLoc` + `trace_ir` dedup & `record_loc<true/false>` + `log::info_fmt`/`debug_fmt`
// 2. `prof::summarize` (`stddev` + `trimmed_mean` G1) + F1 `ProfileRecord` JSONL
// 3. `sim` default `check_cov=true`, `fault_loc`, F2 `SimFaultClock` (`fault_and_delay`) & `SimS3`
// 4. F3 `stdlib/cas.goose` (`cas.v2` roundtrip + deterministic key parity)
// 5. `egraph` CSR (G2) + `BackoffScheduler` + `gfork_query::fma_score_f32_simd` (`vsimd::fma_f32x8`)
// 6. 3-tier `@scenario` (`ChaosDriver` + `BudgetSnapshot` + `#extract`) + `checks::vocab`
// 7. 95/5 defaults (`gfork_core` 75% WAL cap, 1-handle `kv_open`, `sse::signals` auto-detect, `oidc::p()`, `#bench`)

import std, os, fs, proc, math, time, trace_ir, log, prof, sim, storage_sim, cas, egraph, gfork_query, spec, gfork_core, gfork_kv, sse, oidc;

struct EmptyFields {
    code: i64 = 0,
}

struct SigPayload {
    count: i64 = 0,
}

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    if hay.len < needle.len { return false; }
    for i in 0..(hay.len - needle.len + 1) {
        var ok = true;
        for j in 0..needle.len {
            if hay[i + j] != needle[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

fn find_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" { out.append("build_win/goose.exe"); } else { out.append("build/goose"); }
}

fn run_goose(goose_exe: const u8[:], args: (const u8[:])[:], out: u8[>..]&) -> i64 {
    var argv: (const u8[:])[>..] = [];
    argv.push(goose_exe);
    for a in args { argv.push(a); }
    out.clear();
    let res = proc::run(argv[..]);
    out.append(res.out[..]);
    out.append(res.err[..]);
    return res.code;
}

fn emit_traced_call(tlog: trace_ir::TraceLog&) {
    trace_ir::record_loc(tlog, 10, 1, 7, 1, trace_ir::EventKind.Call, "client", "server", "ping", true);
    trace_ir::record_loc(tlog, 20, 2, 7, 2, trace_ir::EventKind.Return, "client", "server", "ping", false);
}

fn emit_log_pair(out: u8[>..]&, lg: const log::Logger&) {
    let w = time::WallSec { sec: 1700000000 };
    let ef = EmptyFields { code: 200 };
    log::debug_fmt(out, lg, w, ef) { mb => mb.append("hidden"); };
    log::info_fmt(out, lg, w, ef) { mb => mb.append("visible"); };
}

fn trigger_fault_site(s: sim::Sim&) -> bool {
    return sim::fault_loc(s, 1000000);
}

fn main() {
    var goose_buf: u8[>..] = [];
    find_goose_exe(goose_buf);
    let exe: const u8[:] = goose_buf[..];

    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var wd_buf: u8[>..] = [];
    fs::join(wd_buf, td, str("goose_p38b_w2_", pid()));
    let _ = fs::remove_tree(wd_buf);
    assert(fs::make_dirs(wd_buf));
    defer { let _ = fs::remove_tree(wd_buf); }
    let work: const u8[:] = wd_buf[..];
    var out: u8[>..] = [];

    // 1. SrcLoc + trace_ir dedup & record_loc<true/false> + log::debug_fmt/info_fmt
    {
        var tlog = trace_ir::TraceLog {};
        emit_traced_call(tlog);
        let pool_after_2 = tlog.pool.len;
        // Recording 20 duplicate events must add ZERO bytes to `tlog.pool`!
        for k in 0..20 {
            trace_ir::record(tlog, (30 + k) as! u64, (3 + k) as! u64, 7, (3 + k) as! u64,
                             trace_ir::EventKind.Call, "client", "server", "ping");
        }
        assert(tlog.pool.len == pool_after_2);
        var jl: u8[>..] = [];
        trace_ir::emit_jsonl(tlog, jl);
        assert(has_sub(jl[..], "\"func\":\"emit_traced_call\""));
        assert(has_sub(jl[..], "phase38b_wave2_verify.goose"));
        // Event 0 captured loc; event 1 (CAPTURE=false) has file_len == 0.
        assert(tlog.events[0].file_len > 0 && tlog.events[1].file_len == 0);

        var lg = log::Logger {};
        lg.min_level = log::Level.Info;
        var lout: u8[>..] = [];
        emit_log_pair(lout, lg);
        assert(!has_sub(lout[..], "hidden"));
        assert(has_sub(lout[..], "visible"));
        assert(has_sub(lout[..], "\"func\":\"emit_log_pair\""));
    }
    print("  [1/7] SrcLoc + trace_ir dedup & record_loc + log::*_fmt OK");

    // 2. prof::summarize (stddev + trimmed_mean G1) + F1 ProfileRecord JSONL
    {
        let xs: f64[10] = [10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 1000.0];
        let st = prof::summarize(xs[..]);
        assert(st.count == 10);
        assert(st.stddev > 300.0);
        // Trimmed mean drops extreme low & extreme high (1000.0) -> exact 10.0!
        assert(st.trimmed_mean > 9.99 && st.trimmed_mean < 10.01);
        var b = prof::Bench {};
        b.min_ns = 12.0; b.p50_ns = 15.0; b.p99_ns = 22.0; b.bytes = 1024; b.gb_per_sec = 40.0;
        let rec = prof::profile_record_from_bench("demo_bench", b, 50.0);
        var js: u8[>..] = [];
        prof::emit_profile_record_jsonl(js, rec);
        assert(has_sub(js[..], "\"schema\":\"gfork.profile.v1\""));
        assert(has_sub(js[..], "\"name\":\"demo_bench\""));
        assert(has_sub(js[..], "\"bottleneck\":\"MEM_BW\""));
    }
    print("  [2/7] prof::summarize (stddev+trimmed_mean) + F1 ProfileRecord JSONL OK");

    // 3. sim default check_cov=true, fault_loc, F2 SimFaultClock & SimS3
    {
        var s = sim::Sim {};
        sim::init_seed(s, 7, 100);
        assert(s.check_cov == true);
        let fired = trigger_fault_site(s);
        assert(fired == true);
        var fc = sim::SimFaultClock {};
        sim::fault_clock_init(fc, 99, 1000);
        let f1, d1 = sim::fault_and_delay(fc, 1000000, 5, 25);
        assert(f1 == true && d1 >= 5 && d1 <= 25 && fc.now_ms == 1000 + d1 && fc.faults_injected == 1);

        var s3 = storage_sim::SimS3 {};
        storage_sim::sim_s3_init(s3, 42, storage_sim::SimS3Faults {});
        assert(storage_sim::sim_s3_roll(s3, 1000000) == true);
        assert(s3.clock.faults_injected == 1);
    }
    print("  [3/7] sim default check_cov + fault_loc + F2 SimFaultClock + SimS3 OK");

    // 4. F3 pure-Goose cas.v2 roundtrip & determinism
    {
        let cas_dir = str(work, "/cas_test");
        var k1: u8[>..] = [];
        var k2: u8[>..] = [];
        var k3: u8[>..] = [];
        cas::key_hex("demo", "hello", k1);
        cas::key_hex("demo", "hello", k2);
        cas::key_hex("demo", "world", k3);
        assert(k1.len == 64 && k1[..] == k2[..] && k1[..] != k3[..]);
        assert(cas::put(k1[..], "ok", "payload-42", cas_dir[..]));
        var got: u8[>..] = [];
        assert(cas::get(k1[..], "ok", got, cas_dir[..]));
        assert(got[..] == "payload-42");
    }
    print("  [4/7] F3 stdlib/cas.goose (cas.v2) OK");

    // 5. egraph CSR (G2) + BackoffScheduler + gfork_query::fma_score_f32_simd
    {
        var eg = egraph::EGraph {};
        let x = egraph::add_var(eg, 0);
        let c1 = egraph::add_const(eg, 1);
        let c2 = egraph::add_const(eg, 2);
        let sh1 = egraph::add_bin(eg, egraph::OP_SHL, x, c1);
        let sh2 = egraph::add_bin(eg, egraph::OP_SHL, sh1, c2);
        let tbl = egraph::add_scan(eg, 1);
        let pred = egraph::add_bin(eg, egraph::OP_EQ, x, c1);
        let flt = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: pred, b: tbl, imm: 1 });
        let iters = egraph::saturate(eg, 8);
        assert(iters >= 1);
        // (x << 1) << 2 must merge with x << 3 via CSR class-indexed OP_SHL rule!
        let sh3 = egraph::add_bin(eg, egraph::OP_SHL, x, egraph::add_const(eg, 3));
        assert(egraph::find(eg, sh2) == egraph::find(eg, sh3));
        // Filter(EQ(x,1), SCAN(1)) must extract OP_INDEX_PROBE!
        let cm = egraph::default_cost_model();
        let best_nd, _ = egraph::extract_best_with(eg, flt, cm);
        assert(best_nd.op == egraph::OP_INDEX_PROBE);

        // `gfork_query::fma_score_f32_simd` (8-wide vsimd::fma_f32x8 + scalar tail)
        let fa: f32[11] = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0];
        let fb: f32[11] = [2.0; 11];
        let fc_v: f32[11] = [0.5; 11];
        var fout: f32[11] = [0.0; 11];
        gfork_query::fma_score_f32_simd(fa[..], fb[..], fc_v[..], fout[..]);
        for i in 0..11 {
            let want = fa[i] * fb[i] + fc_v[i];
            assert(fout[i] > want - 0.001 && fout[i] < want + 0.001);
        }
    }
    print("  [5/7] egraph CSR + BackoffScheduler + gfork_query::fma_score_f32_simd OK");

    // 6. 3-tier @scenario (ChaosDriver + BudgetSnapshot + #extract) + checks::vocab
    {
        var sc = spec::ScenarioCtx {};
        var slog = trace_ir::TraceLog {};
        spec::scenario_begin(sc, "failover_budget", spec::ScenarioTier.Sim, 123);
        spec::chaos_init(sc.chaos, 123, 500000, 1, 10, 0);
        spec::scenario_given(sc, slog, "leader", "booted");
        let dropped, delay = spec::chaos_step_net(sc.chaos);
        assert(delay >= 1 && delay <= 10);
        if dropped { spec::scenario_fault(sc, slog, "net", "packet_drop"); }
        spec::scenario_when(sc, slog, "client", "leader", "put_k1");
        assert(spec::scenario_then(sc, "steps_positive", sc.steps >= 2));
        let snap = spec::BudgetSnapshot { s3_gets: 1, fsyncs: 1, alloc_bytes: 512, elapsed_ms: 12 };
        let lim = spec::BudgetLimits { max_s3_gets: 2, max_fsyncs: 1, max_alloc_bytes: 4096, max_elapsed_ms: 100 };
        assert(spec::scenario_then_budget(sc, snap, lim));
        assert(spec::scenario_ok(sc));
        var call_idxs: i64[>..] = [];
        spec::extract_by_kind(slog, trace_ir::EventKind.Call, call_idxs);
        assert(call_idxs.len == 1);
        var cli_idxs: i64[>..] = [];
        spec::extract_by_actor(slog, "client", cli_idxs);
        assert(cli_idxs.len == 1);

        // Compile-time checks::vocab (PASS and FAIL)
        let fv_ok = str(work, "/vocab_ok.goose");
        assert(write_file(fv_ok[..], "import std;\n#import checks;\n@vocab(\"Order\")\nstruct Order { id: i64 }\nfn settle() -> i64 { return 1; }\n#check #run checks::vocab([\"Order\", \"settle\"]);\nfn main() { let _ = settle(); }\n"));
        let rc_vo = run_goose(exe, ["check", fv_ok[..]], out);
        if rc_vo != 0 { eprint(out[..]); }
        assert(rc_vo == 0);
        let fv_bad = str(work, "/vocab_bad.goose");
        assert(write_file(fv_bad[..], "import std;\n#import checks;\n@vocab(\"GhostTerm\")\nstruct Order { id: i64 }\n#check #run checks::vocab([\"Order\"]);\nfn main() {}\n"));
        let rc_vb = run_goose(exe, ["check", fv_bad[..]], out);
        assert(rc_vb != 0 && has_sub(out[..], "GhostTerm"));
    }
    print("  [6/7] 3-tier @scenario (ChaosDriver+BudgetSnapshot+#extract) + checks::vocab OK");

    // 7. 95/5 zero-config defaults: WAL 75% cap, 1-handle kv_open, sse::signals auto-detect, oidc::p()
    {
        var gc = gfork_core::GforkCore {};
        gc.cfg.wal_zone_bytes = 1048576;
        gc.cfg.max_unflushed_wal_bytes = 0;
        assert(gfork_core::effective_wal_cap(gc) == 786432); // 75% default
        gc.cfg.max_unflushed_wal_bytes = -1;
        assert(gfork_core::effective_wal_cap(gc) == 1048576); // explicit opt-out
        gc.cfg.max_unflushed_wal_bytes = 65536;
        assert(gfork_core::effective_wal_cap(gc) == 65536); // explicit cap

        // Scoped zero-config `kv_open(path)` create + put + auto-close + auto-recover + get!
        let db_path = str(work, "/embed.gfk");
        assert(gfork_kv::kv_open(db_path[..], 65536, 524288) { kv, core, dev, s =>
            let lsn, okp = gfork_kv::kv_put(kv, core, dev, s, "hello", "world-38b");
            assert(okp && lsn > 0);
            var vbuf: u8[>..] = [];
            let found, okg = gfork_kv::kv_get(kv, core, dev, s, "hello", vbuf);
            assert(okg && found && vbuf[..] == "world-38b");
        });
        assert(gfork_kv::kv_open(db_path[..], 65536, 524288) { kv, core, dev, s =>
            var vbuf2: u8[>..] = [];
            let found2, okg2 = gfork_kv::kv_get(kv, core, dev, s, "hello", vbuf2);
            assert(okg2 && found2 && vbuf2[..] == "world-38b");
        });

        // Auto-detect `sse::signals<T>`: `?dmax=`, `?datastar=`, and POST JSON body!
        var scratch: u8[>..] = [];
        var p1 = SigPayload {};
        assert(sse::signals<SigPayload>("GET", "dmax=%7B%22count%22%3A7%7D", "", p1, scratch));
        assert(p1.count == 7);
        var p2 = SigPayload {};
        assert(sse::signals<SigPayload>("GET", "datastar=%7B%22count%22%3A11%7D", "", p2, scratch));
        assert(p2.count == 11);
        var p3 = SigPayload {};
        assert(sse::signals<SigPayload>("POST", "", "{\"count\":99}", p3, scratch));
        assert(p3.count == 99);

        // Real `oidc::p()` `app::wire` plugin!
        let f_oidc = str(work, "/oidc_plugin.goose");
        assert(write_file(f_oidc[..], "import std, oidc;\n#import app, oidc;\n#insert #run app::wire([oidc::p()], BUILD_MODE);\nfn main() {\n    let c = oidc_default_jwks_cache();\n    assert(c.min_refresh_ms == 30000);\n}\n"));
        let rc_op = run_goose(exe, ["run", f_oidc[..]], out);
        if rc_op != 0 { eprint(out[..]); }
        assert(rc_op == 0);
    }
    print("  [7/7] 95/5 defaults (WAL 75% cap, 1-handle kv_open, sse::signals, oidc::p) OK");

    print("PASS: phase38b_wave2_verify (7/7)");
}
