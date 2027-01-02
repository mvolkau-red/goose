// Stage 53C (`53C-TEST-STORY-SCENARIO-STORAGE-RECIPES`): Comprehensive Verification Suite
//   1. Unified `spec::scenario_observe<S>` -> `gfork.trace.v1` JSONL validated E2E by real `goose tla trace` (PASS + tampered FAIL)
//   2. Typed BDD `spec::scenario_examples<Row>` (PASS + FAIL) + zero-JS OKLCH HTML living reports in `tools/doc_serve.goose`
//   3. Exhaustive 4-mode `gfork_kv::kv_check_all_crash_boundaries<F>` (atomic batch PASS + failing-invariant FAIL)
//   4. Workload-parameterized `dual_vopr::run_dual_vopr_with<Env, StepFn>` (`SimEnv` vs `RealOsEnv` exact parity + fail-closed heal)
import std, os, fs, proc, sim, storage_sim, gfork_core, gfork_kv, spec, gfork_cluster.dual_vopr;

struct CounterObs {
    x: i64 = 0,
}

struct ReservedGuardObs {
    schema: const u8[:] = "BAD",
    ok:     bool        = false,
    x:      i64         = 7,
}

struct RbacCase {
    role:      const u8[:],
    can_write: bool,
}

fn test_1_unified_trace_to_tla_bridge(gbin: const u8[:], tmp_dir: const u8[:]) {
    let tla_path = str(tmp_dir, "/CounterTrace.tla");
    let cfg_path = str(tmp_dir, "/CounterTrace.cfg");
    let tla_src = str(
        "---- MODULE CounterTrace ----\n",
        "EXTENDS Integers\n",
        "VARIABLE x\n",
        "Init == x = 0\n",
        "Inc == x < 3 /\\ x' = x + 1\n",
        "Dec == x > 0 /\\ x' = x - 1\n",
        "Next == Inc \\/ Dec\n",
        "Inv == x >= 0 /\\ x <= 3\n",
        "====\n");
    assert(write_file(tla_path[..], tla_src[..]));
    assert(write_file(cfg_path[..], "INIT Init\nNEXT Next\nINVARIANT Inv\n"));

    // 1a. Valid mixed scenario trace (`scenario_given` + `scenario_observe` Init + Inc + Inc + Dec) -> `goose tla trace` PASS!
    var ctx = spec::ScenarioCtx {};
    spec::scenario_begin(ctx, "counter_trace", spec::ScenarioTier.Sim, 1);
    spec::scenario_given(ctx, "svc", "booted");
    spec::scenario_observe(ctx, "svc", "", "", CounterObs { x: 0 }, "init_x0");
    spec::scenario_observe(ctx, "client", "svc", "Inc", CounterObs { x: 1 });
    spec::scenario_observe(ctx, "client", "svc", "Inc", CounterObs { x: 2 });
    spec::scenario_observe(ctx, "client", "svc", "Dec", CounterObs { x: 1 });
    let _ = spec::scenario_always(ctx, "in_bounds", true);

    var good_jsonl: u8[>..] = [];
    spec::scenario_emit_jsonl(ctx, good_jsonl);
    assert(find_bytes(good_jsonl[..], "\"_action\":\"Inc\"") >= 0);
    assert(find_bytes(good_jsonl[..], "\"_action\":\"\"") < 0);
    let good_path = str(tmp_dir, "/good.jsonl");
    assert(write_file(good_path[..], good_jsonl[..]));

    let r_good = proc::run([gbin, "tla", "trace", tla_path[..], "--trace", good_path[..]]);
    assert(r_good.code == 0);

    // 1b. Negative: invalid jump (`x: 1 -> x: 3` under `Inc`) MUST be rejected by `goose tla trace`!
    var bad_ctx = spec::ScenarioCtx {};
    spec::scenario_begin(bad_ctx, "counter_trace_bad", spec::ScenarioTier.Sim, 1);
    spec::scenario_observe(bad_ctx, "svc", "", "", CounterObs { x: 0 });
    spec::scenario_observe(bad_ctx, "client", "svc", "Inc", CounterObs { x: 1 });
    spec::scenario_observe(bad_ctx, "client", "svc", "Inc", CounterObs { x: 3 });
    var bad_jsonl: u8[>..] = [];
    spec::scenario_emit_jsonl(bad_ctx, bad_jsonl);
    let bad_path = str(tmp_dir, "/bad.jsonl");
    assert(write_file(bad_path[..], bad_jsonl[..]));

    let r_bad = proc::run([gbin, "tla", "trace", tla_path[..], "--trace", bad_path[..]]);
    assert(r_bad.code != 0);

    // 1c. Envelope-key collision guard: `schema`/`ok` fields on `S` MUST NOT duplicate envelope keys!
    var g_ctx = spec::ScenarioCtx {};
    spec::scenario_begin(g_ctx, "guard_env", spec::ScenarioTier.Sim, 1);
    spec::scenario_observe(g_ctx, "svc", "", "", ReservedGuardObs {});
    var g_jsonl: u8[>..] = [];
    spec::scenario_emit_jsonl(g_ctx, g_jsonl);
    assert(find_bytes(g_jsonl[..], "\"schema\":\"BAD\"") < 0 && find_bytes(g_jsonl[..], "\"x\":7") >= 0);

    print("[53C-TS-S 1/4] Unified spec::scenario_observe<S> <-> real goose tla trace (PASS + tamper FAIL) PASS\n");
    flush_stdout();
}

fn test_2_typed_bdd_outlines_and_oklch_doc_serve(gbin: const u8[:], tmp_dir: const u8[:]) {
    // 2a. Typed `spec::scenario_examples<Row>` PASS path + FAIL path!
    var c_ok = spec::ScenarioCtx {};
    spec::scenario_begin(c_ok, "rbac_outline", spec::ScenarioTier.Sim, 1);
    let rows_ok: RbacCase[3] = [
        RbacCase { role: "admin", can_write: true },
        RbacCase { role: "editor", can_write: true },
        RbacCase { role: "viewer", can_write: false },
    ];
    spec::scenario_examples(c_ok, rows_ok[..], "rbac") { c, r =>
        let allowed = (r.role == "admin" || r.role == "editor");
        let _ = spec::scenario_always(c, "rbac_exact", allowed == r.can_write);
    };
    assert(spec::scenario_ok(c_ok));
    var j_ok: u8[>..] = [];
    spec::scenario_emit_jsonl(c_ok, j_ok);
    assert(find_bytes(j_ok[..], "rbac[0] PASS") >= 0 && find_bytes(j_ok[..], "rbac[2] PASS") >= 0);

    var c_fail = spec::ScenarioCtx {};
    spec::scenario_begin(c_fail, "rbac_fail", spec::ScenarioTier.Sim, 1);
    let rows_bad: RbacCase[2] = [
        RbacCase { role: "admin", can_write: true },
        RbacCase { role: "viewer", can_write: true }, // intentional mismatch
    ];
    spec::scenario_examples(c_fail, rows_bad[..], "rbac") { c, r =>
        let allowed = (r.role == "admin");
        let _ = spec::scenario_always(c, "rbac_exact", allowed == r.can_write);
    };
    assert(!spec::scenario_ok(c_fail));
    var j_fail: u8[>..] = [];
    spec::scenario_emit_jsonl(c_fail, j_fail);
    assert(find_bytes(j_fail[..], "rbac[0] PASS") >= 0 && find_bytes(j_fail[..], "rbac[1] FAIL") >= 0);

    // 2b. `tools/doc_serve.goose`: self-test (XSS + BLAKE3) + OKLCH styled HTML table/pills/mermaid rendering!
    let r_st = proc::run([gbin, "run", "tools/doc_serve.goose", "--", "--self-test"]);
    assert(r_st.code == 0);
    let out_dir = str(tmp_dir, "/doc_out");
    let r_doc = proc::run([gbin, "run", "tools/doc_serve.goose", "--",
                           "--build", "examples/cluster_recipes/03_flight_connect_webhook.goose",
                           "--out", out_dir[..]]);
    assert(r_doc.code == 0);
    let html_s, ok_h = read_file(str(out_dir[..], "/index.html")[..]);
    assert(ok_h && find_bytes(html_s[..], "<table class=\"spec-tbl\">") >= 0);
    assert(find_bytes(html_s[..], "oklch(") >= 0 && find_bytes(html_s[..], "mermaid-card") >= 0);
    assert(find_bytes(html_s[..], "AcceptSigned") >= 0 && find_bytes(html_s[..], "RejectStale") >= 0 && find_bytes(html_s[..], "init") >= 0);
    assert(find_bytes(html_s[..], "<script") < 0);

    print("[53C-TS-S 2/4] Typed BDD spec::scenario_examples<Row> + zero-JS OKLCH doc_serve HTML PASS\n");
    flush_stdout();
}

fn test_3_exhaustive_4mode_kv_crash_boundaries() {
    var s = sim::Sim {}; sim::init_seed(s, 42, 10000);
    var dev = storage_sim::SimBlockDev {};
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {};
    let cfg = gfork_kv::KvConfig { ordered: true, tamper_evident: true, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, cfg));

    storage_sim::sim_dev_begin_record(dev);
    // Commit 3 atomic 2-key batches: (`a:i`, `b:i`) MUST either BOTH exist or NEITHER exist at every torn/reorder boundary!
    for i in 0..3 {
        var b = gfork_kv::KvBatch {};
        let ka = str("a:", i); let kb = str("b:", i);
        let va = str("va:", i); let vb = str("vb:", i);
        gfork_kv::batch_put(b, ka[..], va[..]);
        gfork_kv::batch_put(b, kb[..], vb[..]);
        let _, ok_c = gfork_kv::kv_batch_commit(kv, core, dev, s, b);
        assert(ok_c);
    }
    storage_sim::sim_dev_end_record(dev);

    let rep_ok = gfork_kv::kv_check_all_crash_boundaries(dev, cfg) { rkv, rcore, rdev, rs =>
        var va: u8[>..] = []; var vb: u8[>..] = [];
        var ok_all = true;
        var prev_present = true;
        for i in 0..3 {
            let ka = str("a:", i); let kb = str("b:", i);
            let ea = str("va:", i); let eb = str("vb:", i);
            let fa, ga = gfork_kv::kv_get(rkv, rcore, rdev, rs, ka[..], va);
            let fb, gb = gfork_kv::kv_get(rkv, rcore, rdev, rs, kb[..], vb);
            if !ga || !gb || fa != fb { ok_all = false; break; }
            if fa && (!prev_present || va[..] != ea[..] || vb[..] != eb[..]) { ok_all = false; break; }
            prev_present = fa;
        }
        ok_all
    };
    assert(rep_ok.ok && rep_ok.total_checked >= 6);

    // Negative: broken invariant MUST fail closed with concrete `(failed_op, failed_mode)`!
    let rep_bad = gfork_kv::kv_check_all_crash_boundaries(dev, cfg) { _rkv, _rcore, _rdev, _rs => false };
    assert(!rep_bad.ok && rep_bad.failed_op >= 0 && rep_bad.failed_mode >= 0);

    // Negative: unrecorded `SimBlockDev` (`log_ops.len == 0`) MUST fail closed (never vacuously pass)!
    var empty_dev = storage_sim::SimBlockDev {};
    let rep_empty = gfork_kv::kv_check_all_crash_boundaries(empty_dev, cfg) { _rkv, _rcore, _rdev, _rs => true };
    assert(!rep_empty.ok && rep_empty.total_checked == 0);

    print("[53C-TS-S 3/4] Exhaustive 4-mode gfork_kv::kv_check_all_crash_boundaries (checked=", rep_ok.total_checked, ") PASS\n");
    flush_stdout();
}

fn run_kv_dual_workload<Env>(env: Env&, rounds: i64, rep: dual_vopr::DualReport&,
                             out_puts: i64&, out_recovers: i64&) -> bool {
    var s = sim::Sim {}; sim::init_seed(s, 7, 10000);
    var dev = storage_sim::SimBlockDev {};
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {};
    let cfg = gfork_kv::KvConfig { ordered: true, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, cfg));
    var puts: i64 = 0;
    var recovers: i64 = 0;
    var last_key: u8[>..] = [];
    var last_val: u8[>..] = [];
    var tmp_v: u8[>..] = [];
    let ok = dual_vopr::run_dual_vopr_with(env, rounds, rep) { _r, delivered, restarted, seq, pay =>
        var step_ok = true;
        if delivered {
            let k = str("seq:", seq);
            let _, pok = gfork_kv::kv_put(kv, core, dev, s, k[..], pay);
            if !pok { step_ok = false; }
            else {
                puts += 1;
                last_key.clear(); last_key.append(k[..]);
                last_val.clear(); last_val.append(pay);
            }
        }
        if step_ok && restarted {
            storage_sim::sim_dev_crash(dev, s);
            gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { ordered: true, hash_seed: 0x517CC1B727220A95, .. });
            gfork_core::reset_core_state(core, gfork_core::CoreConfig {
                wal_zone_bytes: cfg.wal_zone_bytes,
                disk_cap_bytes: max(dev.capacity, cfg.disk_cap_bytes),
                ..
            });
            if !gfork_kv::kv_recover(kv, core, dev, s) {
                step_ok = false;
            } else {
                recovers += 1;
                if last_key.len > 0 {
                    let f, g = gfork_kv::kv_get(kv, core, dev, s, last_key[..], tmp_v);
                    if !g || !f || tmp_v[..] != last_val[..] { step_ok = false; }
                }
            }
        }
        step_ok
    };
    out_puts = puts;
    out_recovers = recovers;
    return ok;
}

fn test_4_generic_dual_vopr_sim_vs_real_parity() {
    let ccfg = dual_vopr::ChaosConfig { seed: 42, drop_ppm: 100000, restart_ppm: 120000, .. };
    var sim_e = dual_vopr::SimEnv {};
    dual_vopr::env_init(sim_e, ccfg);
    var rep_sim = dual_vopr::DualReport {};
    var puts_sim: i64 = 0; var rec_sim: i64 = 0;
    assert(run_kv_dual_workload(sim_e, 24, rep_sim, puts_sim, rec_sim));

    var real_e = dual_vopr::RealOsEnv {};
    assert(dual_vopr::real_env_open(real_e, ccfg));
    defer dual_vopr::real_env_close(real_e);
    var rep_real = dual_vopr::DualReport {};
    var puts_real: i64 = 0; var rec_real: i64 = 0;
    assert(run_kv_dual_workload(real_e, 24, rep_real, puts_real, rec_real));

    assert(rep_sim.delivered == rep_real.delivered && rep_sim.dropped == rep_real.dropped);
    assert(rep_sim.restarts == rep_real.restarts && rep_sim.state_acc == rep_real.state_acc);
    assert(puts_sim == puts_real && puts_sim > 0 && rec_sim == rec_real && rec_sim > 0);

    // Negative: failing StepFn MUST fail closed & heal partition!
    var sim_bad = dual_vopr::SimEnv {};
    dual_vopr::env_init(sim_bad, ccfg);
    var rep_bad = dual_vopr::DualReport {};
    assert(!dual_vopr::run_dual_vopr_with(sim_bad, 12, rep_bad) { r, _d, _rst, _s, _p => r < 5 });
    assert(!rep_bad.ok && !sim_bad.partitioned);

    print("[53C-TS-S 4/4] Generic dual_vopr::run_dual_vopr_with<Env, StepFn> SimEnv==RealOsEnv parity (puts=",
          puts_sim, " recovers=", rec_sim, ") PASS\n");
    flush_stdout();
}

fn main() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    var tmp: u8[>..] = [];
    assert(fs::make_temp_dir("gfork_53c_tss", tmp));
    defer { let _ = fs::remove_tree(tmp[..]); };

    test_1_unified_trace_to_tla_bridge(gbin[..], tmp[..]);
    test_2_typed_bdd_outlines_and_oklch_doc_serve(gbin[..], tmp[..]);
    test_3_exhaustive_4mode_kv_crash_boundaries();
    test_4_generic_dual_vopr_sim_vs_real_parity();
    print("ALL 4/4 PHASE 53C-TEST-STORY-SCENARIO-STORAGE-RECIPES CHECKS PASSED!\n");
}
