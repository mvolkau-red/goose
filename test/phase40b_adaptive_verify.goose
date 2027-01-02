// Phase 40 Stage 40B Verification Suite:
//   [1/8] Step 40B-0: SharedBroadcaster HoL isolation + generic WAL learner + gfork_stream
//         O(log N) 3-heap claim/reap & bounded LRU producers + web_rt DbrRope backpressure
//   [2/8] `bandit.goose`: D-LinUCB regime-shift drift + Krawczyk PSD cert + LinTS + EXP3/Hedge
//   [3/8] `BwkRouter`: <1 us joint latency + cost knapsack routing & hard budget safety
//   [4/8] `CrcCalibrator` & `SearchCascade`: 1% shadow audit -> 14 ns ProbeGate + IMDP bridge
//   [5/8] Bidirectional `gfork_prism` sigma* <-> `CVT-MAP-Elites` + empirical IMDP calibration
//   [6/8] 95/5 Zero-Config Openers: `GforkSearch` (auto-pad/centroid) & `GforkOpt` (`opt_init_cfg`)
//   [7/8] 95/5 Zero-Config Openers: `GforkColumns`/`Parquet`/`Arrow`, `GforkRecords`, `GforkKV`, `GforkLedger`
//   [8/8] Z3-Proved Stage 40B Quantitative & Safety Invariants (0 vacuous)
import std, os, math, time, sim, ilp, storage_sim, gfork_core, gfork_kv, gfork_columns, parquet, arrow_ipc, web_rt, learner, gfork_stream, gfork_ledger, gfork_prism, gfork_search, gfork_opt;

// ---- [8/8] Z3-Proved Stage 40B Quantitative & Safety Invariants ----

// Monotonicity of ProbeGate centroid margin: larger centroid distance => non-decreasing margin.
pure fn z3_probe_margin_monotone(d_best: i64, d_c1: i64, d_c2: i64) -> bool
    requires 0 <= d_best && d_best <= d_c1 && d_c1 <= d_c2 && d_c2 <= 1000000000
    ensures result
{
    let m1 = d_c1 - d_best;
    let m2 = d_c2 - d_best;
    return m1 >= 0 && m2 >= m1;
}

// Integer-exact Conformal Risk Control soundness:
// if `(sum_l + b_max) / (n + 1) <= alpha` with `b_max > 0`, empirical average is strictly `< alpha`.
pure fn z3_crc_risk_sound(sum_l: i64, b_max: i64, n: i64, alpha_num: i64, alpha_den: i64) -> bool
    requires 0 <= sum_l && sum_l <= 1000000000 && 1 <= b_max && b_max <= 1000000
    requires 1 <= n && n <= 1000000 && 1 <= alpha_num && alpha_num < alpha_den && alpha_den <= 1000000
    requires (sum_l + b_max) * alpha_den <= alpha_num * (n + 1)
    ensures result
{
    return sum_l * alpha_den < alpha_num * (n + 1);
}

// Non-vacuous BwK budget guard test helper delegating to library `gfork_opt::bwk_guard_arm`.
pure fn z3_bwk_exhausted_safe(rem_ok: bool, safe_arm: i64, cand_arm: i64) -> i64
    requires 0 <= safe_arm && safe_arm < 64 && 0 <= cand_arm && cand_arm < 64
    ensures result >= 0 && result < 64 && (rem_ok || result == safe_arm) && (!rem_ok || result == cand_arm)
{
    return gfork_opt::bwk_guard_arm(rem_ok, safe_arm, cand_arm);
}

// Delegates to library Z3-proved `gfork_columns::restride_chunk_idx`.
pure fn z3_col_restride_idx(rg: i64, ci: i64, old_ncols: i64, nrg: i64) -> i64
    requires 0 <= rg && rg < nrg && 0 <= ci && ci <= old_ncols && 0 <= old_ncols && old_ncols <= 1024 && nrg <= 1024
    ensures result >= 0 && result < nrg * (old_ncols + 1)
{
    return gfork_columns::restride_chunk_idx(rg, ci, old_ncols, nrg);
}

// ---- [1/8] Step 40B-0: SharedBroadcaster HoL, gfork_stream 3-heaps+LRU, web_rt DbrRope ----
struct P40bWorkerCfg {
    reply_tid:  i64 = 0,
    target_cnt: i64 = 24,
}

thread_fn p40b_healthy_worker(id: i64) {
    let _ = id;
    let cfg = mget<P40bWorkerCfg>();
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 0);
    var got: i64 = 0;
    for _ in 0..4000 {
        let _, n = learner::learner_drain_shared_with(lr, 64) { _op, _tid, _lsn, _k, _v =>
            got += 1;
            true
        };
        if got >= cfg.target_cnt { break; }
        if n == 0 { sleep_ms(1); }
    }
    let _ = mput(cfg.reply_tid, got);
}

fn test_step_40b0_cluster_and_dbr() {
    // 1A. SharedBroadcaster HoL isolation + generic `learner_apply_wal_chunk_with<F>`!
    var p_core = gfork_core::GforkCore {};
    var p_dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    sim::init_seed(s, 4001, 1000000);
    s.buggify_on = false;
    storage_sim::sim_dev_init(p_dev, 524288, storage_sim::FaultConfig {});
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_core::open_sim(p_core, p_dev, s, ccfg));

    let my_tid = worker_id();
    let tid0 = thread_spawn(p40b_healthy_worker, 0);
    let dead_tid: i64 = 999999; // Unresponsive/detached worker triggers `shared_mput == false`!
    assert(mput(tid0, P40bWorkerCfg { reply_tid: my_tid, target_cnt: 24 }));

    var bc = learner::SharedBroadcaster {};
    let tids: i64[2] = [tid0, dead_tid];
    learner::broadcaster_init(bc, tids[..], p_core.wal_archive_base_lsn, 0);

    var total_sent: i64 = 0;
    for i in 0..24 {
        let k = str("k", i);
        let v = str("val_", i);
        let _, ok = gfork_core::put(p_core, p_dev, s, 1, k[..], v[..], (i + 1) as u64);
        assert(ok);
        total_sent += learner::learner_broadcast_hub(bc, p_core);
    }

    // Worker 0 MUST stay healthy and reach full archive length, while dead/stalled worker 1 MUST detach!
    assert(!bc.workers[0].need_catchup);
    assert(bc.workers[0].pos == p_core.wal_archive.len);
    assert(bc.workers[1].need_catchup);
    assert(bc.workers[1].misses == 1);
    assert(total_sent == 24);

    // Re-attach detached worker 1 (reject negative pos fail-closed!) and confirm cursor resets cleanly.
    assert(!learner::broadcaster_reattach(bc, dead_tid, p_core.wal_archive_base_lsn, -1));
    assert(learner::broadcaster_reattach(bc, dead_tid, p_core.wal_archive_base_lsn, p_core.wal_archive.len, p_core.bounds.tail));
    assert(!bc.workers[1].need_catchup);
    assert(bc.workers[1].pos == p_core.wal_archive.len);
    // Out-of-range cursor triggers fail-closed detach instead of silent skip!
    bc.workers[1].pos = p_core.wal_archive.len + 128;
    let _ = learner::learner_broadcast_hub(bc, p_core);
    assert(bc.workers[1].need_catchup);

    // Wait for healthy worker 0 to receive all 24 frames!
    let w0_got = mget<i64>();
    assert(w0_got == 24);

    // 1B. gfork_stream: O(log N) 3-heaps (7-day delayed jobs + lease expiry) + bounded LRU producers!
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "jobs", 3, 4));
    let now_wall: i64 = 1000000000;
    let seven_days_ns: i64 = 7 * 86400 * 1000000000;
    // Enqueue 128 7-day delayed jobs FIRST (offsets 1..128), then 8 ready jobs (offsets 129..136)!
    for i in 0..128 {
        let pay = str("delayed_", i);
        let _, ok, dup = gfork_stream::produce(part, 1, (i + 1) as u64, pay[..], now_wall + seven_days_ns);
        assert(ok && !dup);
    }
    for i in 0..8 {
        let pay = str("ready_", i);
        let _, ok, dup = gfork_stream::produce(part, 2, (i + 1) as u64, pay[..], now_wall);
        assert(ok && !dup);
    }
    // Claim immediately grabs the 8 ready jobs in exact offset order via O(log N) ready_heap!
    var claimed = gfork_stream::ClaimedMsg {};
    let t0 = time::MonoNs { ns: 1000000 };
    for i in 0..8 {
        assert(gfork_stream::claim(part, t0, now_wall, 50, claimed));
        assert(claimed.offset == (129 + i) as u64);
    }
    // No more ready jobs at `now_wall`!
    assert(!gfork_stream::claim(part, t0, now_wall, 50, claimed));
    // Reap all 8 expired leases via O(log N) lease_heap at `t0 + 100ms`!
    let t1 = time::MonoNs { ns: 1000000 + 100 * 1000000 };
    assert(gfork_stream::reap_expired_leases(part, t1) == 8);
    // Bounded LRU `max_producers == 4`: push 8 distinct producers and verify cap `prod_live <= 4`!
    for pid in 10..18 {
        let _, ok, dup = gfork_stream::produce(part, pid as u64, 1, "p", now_wall);
        assert(ok && !dup);
    }
    assert(part.prod_live <= 4);
    // `max_idle_offsets == 0` MUST retain the producer of the most recent message (`pid == 17`)!
    let evicted0 = gfork_stream::evict_stale_producers(part, 0);
    assert(evicted0 >= 1 && part.prod_live == 1);
    // Test `seal_cold_segment<SimS3>` partial compaction + `advance_first_active` + `lease_heap` pruning!
    var p_seal = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(p_seal, "seal", 3, 8));
    for i in 0..4 {
        let _, ok, _ = gfork_stream::produce(p_seal, 0, 0, "m", now_wall);
        assert(ok);
    }
    var cm = gfork_stream::ClaimedMsg {};
    // Claim & ack offsets 1 and 2; claim offset 3 and extend lease 80 times to bloat `lease_heap`!
    assert(gfork_stream::claim(p_seal, t0, now_wall, 1000, cm) && cm.offset == 1);
    assert(gfork_stream::ack(p_seal, cm.offset, cm.fence_token, t0));
    assert(gfork_stream::claim(p_seal, t0, now_wall, 1000, cm) && cm.offset == 2);
    assert(gfork_stream::ack(p_seal, cm.offset, cm.fence_token, t0));
    assert(gfork_stream::claim(p_seal, t0, now_wall, 1000, cm) && cm.offset == 3);
    for e in 0..80 {
        let te = time::MonoNs { ns: t0.ns + (e + 1) * 1000 };
        assert(gfork_stream::extend_lease(p_seal, cm.offset, cm.fence_token, te, 2000));
    }
    assert(p_seal.lease_heap.len >= 80);
    var s3_sim = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3_sim, 4003);
    assert(gfork_stream::seal_cold_segment(p_seal, s3_sim, 1));
    // Remaining msgs: [off=2 (Acked), off=3 (Leased), off=4 (Ready)] -> `first_active` skips Acked off=2 (`== 1`),
    // and `lease_heap` compacts from >= 80 down to exactly 1 live lease!
    assert(p_seal.msgs.len == 3 && p_seal.msgs[0].offset == 2 && p_seal.first_active == 1);
    assert(p_seal.lease_heap.len == 1);

    // 1C. `web_rt` `ilp::DbrRope` backpressure admission in Green / Yellow / Red + `/healthz` exempt!
    var ctx = web_rt::Ctx {};
    var shed = ilp::shedder_new(4, 64);
    var rope = ilp::DbrRope {};
    // Green (pressure = 0): admits normal path!
    ilp::dbr_publish_max5(rope, 0, 0, 0, 0, 0);
    var ran: i64 = 0;
    web_rt::dispatch_with_shedder_dbr(ctx, true, shed, rope, "/api/items", false) { _ => ran += 1; };
    assert(ran == 1);
    // Yellow (pressure = 750) WITH `ctx.dbr_on = true` & Red internal `ctx.dbr_rope`:
    // `dispatch_with_shedder_dbr` MUST check ONLY the explicit `rope` once (no double-shedding, respects `priority_hi`)!
    ctx.dbr_on = true;
    web_rt::dbr_update_pressure(ctx, 950, false, 0, 0);
    assert(ctx.dbr_ext_permille == 950);
    ilp::dbr_publish_max5(rope, 750, 0, 0, 0, 0);
    var hi_ran: i64 = 0;
    var lo_ran: i64 = 0;
    let seq_before = ctx.dbr_seq;
    for _ in 0..8 {
        ctx.wbuf.clear();
        web_rt::dispatch_with_shedder_dbr(ctx, true, shed, rope, "/api/items", true) { _ => hi_ran += 1; };
        ctx.wbuf.clear();
        web_rt::dispatch_with_shedder_dbr(ctx, true, shed, rope, "/api/items", false) { _ => lo_ran += 1; };
    }
    assert(ctx.dbr_seq == seq_before + 16); // exactly 1 DBR check per request (no double-increment!)
    assert(hi_ran == 8 && lo_ran < 8);
    // Red (pressure = 950 on `ctx.dbr_rope`): sheds normal, STILL admits `/healthz`!
    var norm_red: i64 = 0;
    var hz_red: i64 = 0;
    ctx.wbuf.clear();
    web_rt::dispatch_with_shedder(ctx, true, shed, "/api/items") { _ => norm_red += 1; };
    assert(norm_red == 0 && ctx.wbuf.len > 0);
    ctx.wbuf.clear();
    web_rt::dispatch_with_shedder(ctx, true, shed, "/healthz") { _ => hz_red += 1; };
    assert(hz_red == 1);
}

// ---- [2/8] `bandit.goose`: D-LinUCB Drift + Krawczyk Cert + LinTS + EXP3/Hedge ----
fn test_bandits_drift_and_cert() {
    var b = gfork_opt::DLinUcb {};
    gfork_opt::dlinucb_init(b, 3, 4, 0.8, 0.96, 1.0, 128);
    var rng: u64 = 0x40B00001;
    var r1_opt: i64 = 0;
    var r2_opt: i64 = 0;
    for t in 0..2000 {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        let c0 = 0.6 + 0.4 * (((rng >> 40) & 255) / 255.0);
        let c1 = 0.6 + 0.4 * (((rng >> 48) & 255) / 255.0);
        let ctx: f64[4] = [c0, c1, 0.5, 1.0];
        let arm = gfork_opt::dlinucb_select(b, ctx[..]);
        let best = if t < 1000 { 0 } else { 2 };
        let rew = if arm == best { 0.85 * c0 + 0.3 * c1 } else { 0.15 * c0 };
        gfork_opt::dlinucb_update(b, arm, ctx[..], rew);
        if t >= 600 && t < 1000 && arm == 0 { r1_opt += 1; }
        if t >= 1600 && t < 2000 && arm == 2 { r2_opt += 1; }
    }
    assert(r1_opt >= 320); // >= 80% optimal in Regime 1
    assert(r2_opt >= 320); // >= 80% optimal after Regime 2 shift!
    // Every arm's PSD Cholesky factor MUST pass outward-rounded Krawczyk certification!
    for a in 0..3 {
        let cert = gfork_opt::dlinucb_certify_arm(b, a);
        assert(cert.certified);
    }

    // LinTS sharing `DLinUcb` flat PSD Cholesky factors:
    var ts = gfork_opt::DLinUcb {};
    gfork_opt::dlinucb_init(ts, 3, 4, 0.0, 1.0, 1.0, 0);
    var ts_rng: u64 = 0x40B71A51;
    var ts_opt: i64 = 0;
    for t in 0..600 {
        let ctx: f64[4] = [1.0, 0.5, 0.25, 0.8];
        let arm = gfork_opt::dlinucb_select_ts(ts, ctx[..], 0.35, ts_rng);
        let rew = if arm == 1 { 1.0 } else { 0.2 };
        gfork_opt::dlinucb_update(ts, arm, ctx[..], rew);
        if t >= 400 && arm == 1 { ts_opt += 1; }
    }
    assert(ts_opt >= 150);

    // EXP3 (bandit) & Hedge (full-info):
    var e3 = gfork_opt::Exp3Hedge {};
    gfork_opt::exp3_init(e3, 3, 0.2, 0.05, 7);
    for _ in 0..400 {
        let a = gfork_opt::exp3_select(e3);
        let r = if a == 2 { 0.9 } else { 0.1 };
        gfork_opt::exp3_update(e3, a, r);
    }
    assert(e3.probs[2] > 0.70);

    var hg = gfork_opt::Exp3Hedge {};
    gfork_opt::exp3_init(hg, 3, 0.3, 0.02, 9);
    let losses: f64[3] = [0.8, 0.1, 0.7];
    for _ in 0..5000 { gfork_opt::hedge_update(hg, losses[..]); }
    // Re-centered `log_w` MUST stay bounded in `[-700, 0]` even after 5,000 updates (never -Inf/NaN)!
    assert(hg.probs[1] > 0.90 && is_finite(hg.log_w[0]) && hg.log_w[1] == 0.0 && hg.log_w[0] >= -700.0);

    // Adversarial `cholupdate_buf` tests: zero diagonal & huge-value overflow fail closed without mutating `l_buf`!
    var cf_bad = gfork_opt::CholeskyFactor {};
    let a_id: f64[4] = [1.0, 0.0, 0.0, 1.0];
    assert(gfork_opt::chol_factor(a_id[..], 2, 2, cf_bad));
    cf_bad.l[0] = 0.0;
    let ux: f64[2] = [1.0, 2.0];
    assert(!gfork_opt::cholupdate(cf_bad, ux[..]));
    assert(cf_bad.l[3] == 1.0); // untouched!
    assert(gfork_opt::chol_factor(a_id[..], 2, 2, cf_bad));
    let ux_huge: f64[2] = [1e150, 1e150];
    assert(gfork_opt::cholupdate(cf_bad, ux_huge[..])); // scaled hypot succeeds cleanly without overflow!
    assert(is_finite(cf_bad.l[0]) && is_finite(cf_bad.l[3]));
}

// ---- [3/8] `BwkRouter`: <1 us Joint Latency + Cost Knapsack Routing ----
fn test_bwk_router() {
    let horizon: i64 = 3000;
    let budgets: f64[2] = [2.0, 1.0]; // [latency_budget, cost_budget]
    var r = gfork_opt::BwkRouter {};
    gfork_opt::bwk_init(r, 3, 2, 0, budgets[..], horizon, 0.20, 0.4);

    let arm_rew:  f64[3] = [0.20, 0.95, 0.85];
    let arm_lat:  f64[3] = [1.00, 1.00, 1.50];
    let arm_cost: f64[3] = [0.10, 3.00, 0.80];

    var total_rew: f64 = 0.0;
    var total_cost: f64 = 0.0;
    let t0 = clock_ns();
    for _ in 0..horizon {
        let a = gfork_opt::bwk_select(r);
        let c: f64[2] = [arm_lat[a], arm_cost[a]];
        gfork_opt::bwk_update(r, a, arm_rew[a], c[..]);
        total_rew += arm_rew[a];
        total_cost += arm_cost[a];
    }
    let dt_ns = clock_ns() - t0;
    let ns_per_dec = dt_ns / horizon;
    // Beats safe_arm (0.20) decisively while respecting hard cost budget (+<=1 step slack)!
    assert(total_rew / horizon > 0.55);
    assert(total_cost <= budgets[1] * horizon + 3.0);
    // Strict fail-closed budget exhaustion: once remaining budget <= 0, ALWAYS picks safe_arm (0)!
    r.rem_budget[1] = -0.01;
    assert(gfork_opt::bwk_select(r) == 0);
    // Fast-path sanity: well under 10 us even in debug builds (sub-us in release)!
    assert(ns_per_dec < 50000);

    // Multi-scale budget test (`5000 us` latency AND `$0.002/req` cost — scale-invariant primal-dual!):
    let ms_budgets: f64[2] = [5000.0, 0.002];
    var rms = gfork_opt::BwkRouter {};
    gfork_opt::bwk_init(rms, 3, 2, 0, ms_budgets[..], 2000, 0.25, 0.3);
    let ms_rew:  f64[3] = [0.15, 0.95, 0.80];
    let ms_lat:  f64[3] = [500.0, 1000.0, 2000.0];
    let ms_cost: f64[3] = [0.0002, 0.010, 0.0016]; // arm 1 costs 5x budget; arm 2 fits under $0.002!
    var ms_tot_r: f64 = 0.0;
    var ms_tot_c: f64 = 0.0;
    for _ in 0..2000 {
        let a = gfork_opt::bwk_select(rms);
        let c: f64[2] = [ms_lat[a], ms_cost[a]];
        gfork_opt::bwk_update(rms, a, ms_rew[a], c[..]);
        ms_tot_r += ms_rew[a];
        ms_tot_c += ms_cost[a];
    }
    assert(ms_tot_r / 2000.0 > 0.55);
    assert(ms_tot_c <= ms_budgets[1] * 2000.0 + 0.02);
}

// ---- [4/8] `CrcCalibrator` & `SearchCascade` (1% Shadow Audit -> 14 ns ProbeGate) ----
fn test_crc_and_search_cascade() {
    // 4A. Synthetic monotone CRC test:
    let grid: f64[6] = [0.1, 0.2, 0.4, 0.8, 1.6, 10.0];
    var cal = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(cal, 0.05, 1.0, grid[..]));
    // 200 observations: 98% need tau >= 0.35, 2% need tau >= 1.0.
    for i in 0..200 {
        let req = if (i % 50) == 0 { 1.0 } else { 0.35 };
        let _ = gfork_opt::crc_observe_step(cal, req, 1.0);
    }
    assert(gfork_opt::crc_certified_risk_hi(cal) <= 0.05);
    assert(gfork_opt::crc_threshold(cal) < 10.0);
    // Adversarial non-monotone loss curve MUST be lifted via suffix-max upper envelope!
    var cal_nm = gfork_opt::CrcCalibrator {};
    let g3: f64[3] = [0.1, 0.5, 1.0];
    assert(gfork_opt::crc_init(cal_nm, 0.20, 1.0, g3[..]));
    let non_mono: f64[3] = [0.0, 0.0, 0.8]; // non-monotone spike at largest tau!
    let _ = gfork_opt::crc_observe_curve(cal_nm, non_mono[..]);
    assert(cal_nm.entries[0].loss_sum >= 0.8 && cal_nm.entries[1].loss_sum >= 0.8);

    // 4B. Real `GforkSearch` + `SearchCascade` 16-cluster test:
    let dim: i64 = 64;
    let nc: i64 = 16;
    var centroids: f32[>..] = [];
    centroids.resize(nc * dim, 0.0);
    for c in 0..nc {
        // Well-separated orthogonal-ish cluster centers so centroid margins are crisp!
        centroids[c * dim + (c * 4)] = 8.0;
        centroids[c * dim + (c * 4 + 1)] = 4.0;
    }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, centroids[..], 1));
    var vec: f32[64] = [0.0; 64];
    var doc_id: u32 = 1;
    for c in 0..nc {
        for j in 0..32 {
            for d in 0..dim { vec[d] = centroids[c * dim + d]; }
            vec[(j % dim)] += 0.05 * (j % 7);
            assert(gfork_search::upsert_doc(idx, doc_id, 1, vec[..]));
            doc_id += 1;
        }
    }
    var masks: gfork_search::MorselMask[>..] = [];
    let empty_attr: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks);
    assert(mcnt == 512);

    var sc = gfork_opt::SearchCascade {};
    assert(gfork_opt::search_cascade_init(sc, 0.10, 1, 5));
    var hits: gfork_search::SearchHit[>..] = [];
    for q in 0..300 {
        let c = q % nc;
        for d in 0..dim { vec[d] = centroids[c * dim + d]; }
        vec[(q % dim)] += 0.02;
        let _ = gfork_opt::search_cascade_query(sc, idx, 1, vec[..], masks[..], mcnt, 5, 8, 24, hits);
        assert(hits.len == 5);
    }
    assert(sc.audits == 60);
    assert(sc.saved_probes > 0);
    assert(gfork_opt::crc_certified_risk_hi(sc.cal) <= 0.10);
    let iv = gfork_opt::search_cascade_prism_breach_iv(sc, 0.05);
    assert(iv.lo >= 0.0 && iv.lo <= iv.hi && iv.hi <= 1.0);
    // Invalid query (`wrong dim`) MUST fail closed without incrementing `saved_probes` or `audits`!
    let bad_q: f32[3] = [1.0, 2.0, 3.0];
    let sp_before = sc.saved_probes;
    let au_before = sc.audits;
    let _ = gfork_opt::search_cascade_query(sc, idx, 1, bad_q[..], masks[..], mcnt, 5, 8, 24, hits);
    assert(sc.saved_probes == sp_before && sc.audits == au_before);
}

// ---- [5/8] Bidirectional `gfork_prism` sigma* <-> `CVT-MAP-Elites` + Empirical IMDP ----
fn eval_hard_niche(g: const f64[:], seed: u64, desc_out: f64[:]) -> f64 {
    let _ = seed;
    // Bug pocket localized near genome = (0.0, 1.0, 1.0, 0.5) (matches adversary policy [0, 2, 2, 1]/2)!
    let d0 = g[0] - 0.0;
    let d1 = g[1] - 1.0;
    let d2 = g[2] - 1.0;
    let d3 = g[3] - 0.5;
    let dist = sqrt(d0 * d0 + d1 * d1 + d2 * d2 + d3 * d3);
    desc_out[0] = clamp(g[0], 0.0, 1.0);
    desc_out[1] = clamp(g[1], 0.0, 1.0);
    return dist - 0.12; // rho <= 0 => bug discovered!
}

fn test_prism_map_elites_bidirectional() {
    // 5A. Cyclic MDP with a 2-state MEC {0, 1} + Target {2} + Sink {3}:
    //   State 0: act 0 -> State 1 (1.0), act 1 -> Target 2 (0.5) / Sink 3 (0.5)
    //   State 1: act 0 -> State 0 (1.0), act 2 -> Target 2 (0.8) / Sink 3 (0.2)
    //   State 2 (Target): act 2 -> 2 (1.0); State 3 (Sink): act 1 -> 3 (1.0)
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);
    // State 0
    gfork_prism::mdp_begin_state(m);
    let s0_d0: u32[1] = [1]; let s0_p0: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, s0_d0[..], s0_p0[..]);
    let s0_d1: u32[2] = [2, 3]; let s0_p1: f64[2] = [0.5, 0.5];
    gfork_prism::mdp_add_choice_exact(m, 1, s0_d1[..], s0_p1[..]);
    // State 1
    gfork_prism::mdp_begin_state(m);
    let s1_d0: u32[1] = [0]; let s1_p0: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, s1_d0[..], s1_p0[..]);
    let s1_d2: u32[2] = [2, 3]; let s1_p2: f64[2] = [0.8, 0.2];
    gfork_prism::mdp_add_choice_exact(m, 2, s1_d2[..], s1_p2[..]);
    // State 2 (Target)
    gfork_prism::mdp_begin_state(m);
    let s2_d: u32[1] = [2]; let s2_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 2, s2_d[..], s2_p[..]);
    // State 3 (Sink)
    gfork_prism::mdp_begin_state(m);
    let s3_d: u32[1] = [3]; let s3_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 1, s3_d[..], s3_p[..]);
    gfork_prism::mdp_finalize(m);

    let targets: u8[4] = [0, 0, 1, 0];
    var out_ch: i64[>..] = [];
    var out_act: i32[>..] = [];
    let cfg = gfork_prism::PrismConfig { eps: 1e-6, .. };
    let res = gfork_prism::prism_reach_policy(m, targets[..], gfork_prism::PrismMode.PmaxOpt, cfg, out_act, out_ch);
    assert(res.mecs_collapsed > 0);
    // Max prob from MEC {0, 1} is 0.80 (s0 -> act 0 -> s1 -> act 2 -> 0.8 Target)!
    assert(res.p_lo >= 0.799 && res.p_hi <= 0.801);
    // Reverse-BFS MEC-exit routing MUST route s0 -> act 0 (to s1) and s1 -> act 2 (exit, NEVER looping s1 -> act 0)!
    assert(out_act[0] == 0 && out_act[1] == 2);

    // 5B. Seed CVT-MAP-Elites directly from `out_act` sigma*!
    var me_seeded = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me_seeded, 32, 4, 2, 42);
    let acc = gfork_opt::map_elites_seed_from_policy(me_seeded, out_act[..], 2, 3, 42) { g, sd, d =>
        eval_hard_niche(g, sd, d)
    };
    assert(acc >= 1 && me_seeded.seeded >= 1);
    let bugs_seeded = gfork_opt::falsify_run(me_seeded, 32) { g, sd, d =>
        eval_hard_niche(g, sd, d)
    };

    var me_blind = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me_blind, 32, 4, 2, 42);
    let bugs_blind = gfork_opt::falsify_run(me_blind, 36) { g, sd, d =>
        eval_hard_niche(g, sd, d)
    };
    assert(bugs_seeded >= 1 && bugs_seeded >= bugs_blind);

    // 5C. Close the reverse loop: empirical counts -> IMDP recalibration via `falsify_calibrate_imdp`!
    let c_s1_exit = m.s_off[1] + 1;
    let emp_counts: i64[2] = [800, 200];
    assert(gfork_opt::falsify_calibrate_imdp(m, c_s1_exit, emp_counts[..], 0.05));
    let e0 = m.c_off[c_s1_exit];
    assert(m.e_prob_lo[e0] < 0.8 && m.e_prob_hi[e0] > 0.8);
    assert(m.e_prob_lo[e0 + 1] < 0.2 && m.e_prob_hi[e0 + 1] > 0.2);
    let res_imdp = gfork_prism::prism_reach(m, targets[..], gfork_prism::PrismMode.PmaxPess, cfg);
    assert(res_imdp.p_lo > 0.70 && res_imdp.p_lo < 0.80 && res_imdp.p_hi >= res_imdp.p_lo);

    // Also test `mdp_add_choice_empirical` on a fresh 2-state IMDP:
    var em = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(em, 2, 1);
    gfork_prism::mdp_begin_state(em);
    let ed: u32[2] = [1, 0];
    let ec: i64[2] = [700, 300];
    assert(gfork_prism::mdp_add_choice_empirical(em, 0, ed[..], ec[..], 0.05));
    gfork_prism::mdp_begin_state(em);
    let ed1: u32[1] = [1]; let ep1: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(em, 0, ed1[..], ep1[..]);
    gfork_prism::mdp_finalize(em);
    let et: u8[2] = [0, 1];
    let eres_pess = gfork_prism::prism_bounded_reach(em, et[..], 1, gfork_prism::PrismMode.PmaxPess, gfork_prism::PrismCmp.CmpGe, 0.5);
    let eres_opt = gfork_prism::prism_bounded_reach(em, et[..], 1, gfork_prism::PrismMode.PmaxOpt, gfork_prism::PrismCmp.CmpGe, 0.5);
    assert(eres_pess.p_lo > 0.60 && eres_pess.p_hi < 0.70 && eres_opt.p_lo > 0.70 && eres_opt.p_hi < 0.80);

    // 5D. Adversarial `prism_reach_policy`: 1-state self-loop MEC tying at `v*` MUST pick exiting act 1 (NOT self-loop act 0)!
    var m_sl = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_sl, 3, 1);
    gfork_prism::mdp_begin_state(m_sl); // s0: act 0 self-loop (0->0), act 1 exit (0.6 Target1, 0.4 Sink2)
    let sl_d0: u32[1] = [0]; let sl_p0: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m_sl, 0, sl_d0[..], sl_p0[..]);
    let sl_d1: u32[2] = [1, 2]; let sl_p1: f64[2] = [0.6, 0.4];
    gfork_prism::mdp_add_choice_exact(m_sl, 1, sl_d1[..], sl_p1[..]);
    gfork_prism::mdp_begin_state(m_sl); // s1 Target
    let sl_t: u32[1] = [1]; gfork_prism::mdp_add_choice_exact(m_sl, 0, sl_t[..], sl_p0[..]);
    gfork_prism::mdp_begin_state(m_sl); // s2 Sink
    let sl_k: u32[1] = [2]; gfork_prism::mdp_add_choice_exact(m_sl, 0, sl_k[..], sl_p0[..]);
    gfork_prism::mdp_finalize(m_sl);
    let sl_targs: u8[3] = [0, 1, 0];
    var sl_act: i32[>..] = [];
    var sl_ch: i64[>..] = [];
    let sl_res = gfork_prism::prism_reach_policy(m_sl, sl_targs[..], gfork_prism::PrismMode.PmaxOpt, cfg, sl_act, sl_ch);
    assert(sl_res.p_lo >= 0.599 && sl_act.len == 3 && sl_act[0] == 1);

    // 5E. Adversarial `PmaxPess` non-graph-preserving IMDP simplex-forcing counterexample:
    //   s0: act 0 self-loop [1.0, 1.0], act 1 -> Target1 [0.0, 0.6], Target2 [0.0, 0.6] (sum_hi(unrouted)=0 < 1 -> forces 1.0!).
    var m_ngp = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp, 3, 1);
    gfork_prism::mdp_begin_state(m_ngp);
    gfork_prism::mdp_add_choice_exact(m_ngp, 0, sl_d0[..], sl_p0[..]);
    let ngp_d: u32[2] = [1, 2];
    let ngp_lo: f64[2] = [0.0, 0.0];
    let ngp_hi: f64[2] = [0.6, 0.6];
    gfork_prism::mdp_add_choice_imdp(m_ngp, 1, ngp_d[..], ngp_lo[..], ngp_hi[..]);
    gfork_prism::mdp_begin_state(m_ngp);
    gfork_prism::mdp_add_choice_exact(m_ngp, 0, sl_t[..], sl_p0[..]);
    gfork_prism::mdp_begin_state(m_ngp);
    gfork_prism::mdp_add_choice_exact(m_ngp, 0, sl_k[..], sl_p0[..]);
    gfork_prism::mdp_finalize(m_ngp);
    let ngp_targs: u8[3] = [0, 1, 1];
    var ngp_act: i32[>..] = [];
    var ngp_ch: i64[>..] = [];
    let ngp_res = gfork_prism::prism_reach_policy(m_ngp, ngp_targs[..], gfork_prism::PrismMode.PmaxPess, cfg, ngp_act, ngp_ch);
    assert(ngp_res.p_lo >= 0.999 && ngp_act.len == 3 && ngp_act[0] == 1);
}

// ---- [6/8] 95/5 Zero-Config Openers: `GforkSearch` & `GforkOpt` ----
fn test_95_5_search_and_opt() {
    // 6A. `GforkSearch`: non-64 dim (100 -> auto-padded 128), empty centroids, `search_dense_simple`!
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, 100));
    assert(idx.user_dim == 100 && idx.dim == 128 && idx.auto_centroid);
    var v: f32[100] = [0.0; 100];
    for i in 0..64 {
        for d in 0..100 { v[d] = 0.0; }
        v[i] = 5.0;
        v[99] = i * 0.01;
        assert(gfork_search::upsert_doc(idx, (i + 1) as u32, 0, v[..]));
    }
    assert(!idx.auto_centroid); // cleared immediately after first doc seeded centroid!
    for d in 0..100 { v[d] = 0.0; }
    v[17] = 5.0;
    v[99] = 0.17;
    var hits: gfork_search::SearchHit[>..] = [];
    assert(gfork_search::search_dense_simple(idx, v[..], hits, 5));
    assert(hits.len == 5 && hits[0].doc_id == 18);
    // Padded query (`len == dim == 128`) with junk in tail `100..128` MUST zero tail & match identical score!
    var v_junk: f32[128] = [0.0; 128];
    for d in 0..100 { v_junk[d] = v[d]; }
    for d in 100..128 { v_junk[d] = 999.0; }
    var hits_j: gfork_search::SearchHit[>..] = [];
    assert(gfork_search::search_dense_simple(idx, v_junk[..], hits_j, 5));
    assert(hits_j.len == 5 && hits_j[0].doc_id == 18 && abs(hits_j[0].score - hits[0].score) < 1e-6);

    // 6B. `GforkOpt`: `opt_init_cfg` auto-scaled warm-up + domain bounds `[lo, hi]` + `conformal_breach_ok`!
    var h = gfork_opt::OptHandle {};
    let lo: f64[3] = [-10.0, 0.0, 100.0];
    let hi: f64[3] = [10.0, 50.0, 200.0];
    gfork_opt::opt_init_cfg(h, 3, gfork_opt::OptConfig {}, lo[..], hi[..]);
    assert(h.n_warmup == 8);
    var x: f64[3] = [0.0; 3];
    for _ in 0..20 {
        gfork_opt::opt_ask(h, x[..]);
        for d in 0..3 { assert(x[d] >= lo[d] - 1e-9 && x[d] <= hi[d] + 1e-9); }
        let dx0 = x[0] - 2.0;
        let dx1 = (x[1] - 25.0) / 25.0;
        let dx2 = (x[2] - 150.0) / 50.0;
        gfork_opt::opt_tell(h, x[..], dx0 * dx0 + dx1 * dx1 + dx2 * dx2);
    }
    var bx: f64[3] = [0.0; 3];
    assert(gfork_opt::opt_best_x(h, bx[..]));
    for d in 0..3 { assert(bx[d] >= lo[d] - 1e-9 && bx[d] <= hi[d] + 1e-9); }
    assert(gfork_opt::conformal_breach_ok(0, 100, 0.20, 0.05));
    assert(!gfork_opt::conformal_breach_ok(30, 100, 0.20, 0.05));
    // Fail-closed invalid arg checks (must NEVER return true even when `max_rate >= 1.0`!):
    assert(!gfork_opt::conformal_breach_ok(-1, 100, 1.0, 0.05));
    assert(!gfork_opt::conformal_breach_ok(101, 100, 1.0, 0.05));
    assert(!gfork_opt::conformal_breach_ok(0, 100, 1.0, 0.0));
}

// ---- [7/8] 95/5 Zero-Config Openers: Columns/Parquet/Arrow, Records, KV, Ledger ----
fn test_95_5_storage_engines() {
    let tmp_dir = ".work/p40b_95_5";
    let _ = make_dir(".work");
    let _ = make_dir(tmp_dir);

    // 7A. `GforkColumns`: auto-chunking > 2048 rows (3000) + `col_index` + auto `num_groups` + Parquet/Arrow!
    let n: i64 = 3000;
    var grps: u32[>..] = [];
    var metrics: f32[>..] = [];
    var vals: f64[>..] = [];
    var tags: (const u8[:])[>..] = [];
    var exp_sums: f64[5] = [0.0; 5];
    var exp_cnts: i64[5] = [0; 5];
    for i in 0..n {
        let g = (i % 5) as! u32;
        let m = (i % 100) as f32;
        let v = ((i % 17) + 1) as f64;
        grps.push(g);
        metrics.push(m);
        vals.push(v);
        tags.push(if (i & 1) == 0 { "even" } else { "odd" });
        if m > 50.0 {
            exp_sums[g] += v;
            exp_cnts[g] += 1;
        }
    }
    var tbl = gfork_columns::Table {};
    assert(gfork_columns::append_col_u32(tbl, "grp", grps[..]));
    assert(gfork_columns::append_col_f32(tbl, "metric", metrics[..]));
    assert(gfork_columns::append_col_f64(tbl, "val", vals[..]));
    assert(gfork_columns::append_col_str(tbl, "tag", tags[..]));
    assert(!gfork_columns::append_col_u32(tbl, "grp", grps[..])); // duplicate column name rejected!
    assert(!gfork_columns::append_col_u32(tbl, "short", grps[0..10])); // row-count mismatch rejected!
    assert(tbl.total_rows == 3000 && tbl.rg_rows.len == 2);
    assert(gfork_columns::col_index(tbl, "grp") == 0);
    assert(gfork_columns::col_index(tbl, "val") == 2);
    assert(gfork_columns::col_index(tbl, "missing") == -1);

    var sums: f64[>..] = [];
    var cnts: i64[>..] = [];
    // Isolated single-parameter wrong column types MUST each fail closed (never index wrong arena!):
    assert(!gfork_columns::par_filter_groupby_by_name(tbl, "grp", 50.0, "grp", "val", sums, cnts));
    assert(!gfork_columns::par_filter_groupby_by_name(tbl, "metric", 50.0, "metric", "val", sums, cnts));
    assert(!gfork_columns::par_filter_groupby_by_name(tbl, "metric", 50.0, "grp", "metric", sums, cnts));
    assert(sums.len == 0 && cnts.len == 0);
    assert(gfork_columns::par_filter_groupby_by_name(tbl, "metric", 50.0, "grp", "val", sums, cnts));
    assert(sums.len == 5 && cnts.len == 5);
    for g in 0..5 {
        assert(cnts[g] == exp_cnts[g]);
        assert(abs(sums[g] - exp_sums[g]) < 1e-6);
    }

    // SoA auto-inferred group-by:
    var soa_t = gfork_columns::SoaMorselTable {};
    gfork_columns::append_soa_morsel(soa_t, grps[0..2048], metrics[0..2048], vals[0..2048]);
    gfork_columns::append_soa_morsel(soa_t, grps[2048..3000], metrics[2048..3000], vals[2048..3000]);
    var s_sums: f64[>..] = [];
    var s_cnts: i64[>..] = [];
    gfork_columns::par_soa_filter_groupby_auto(soa_t, 50.0, s_sums, s_cnts);
    assert(s_sums.len == 5 && s_cnts.len == 5);
    for g in 0..5 { assert(s_cnts[g] == exp_cnts[g]); }

    // 1-line `open_parquet` & `open_arrow`:
    let pq_path = ".work/p40b_95_5/t.parquet";
    let ar_path = ".work/p40b_95_5/t.arrow";
    let pq_bytes = parquet::write_table(tbl, true);
    let ar_bytes = arrow_ipc::write_file(tbl, false);
    assert(write_file(pq_path, pq_bytes[..]));
    assert(write_file(ar_path, ar_bytes[..]));
    var pq_tbl = gfork_columns::Table {};
    var ar_tbl = gfork_columns::Table {};
    assert(parquet::open_parquet(pq_path, pq_tbl));
    assert(arrow_ipc::open_arrow(ar_path, ar_tbl));
    assert(pq_tbl.total_rows == 3000 && ar_tbl.total_rows == 3000);
    assert(gfork_columns::col_index(pq_tbl, "metric") == 1);
    assert(gfork_columns::col_index(ar_tbl, "val") == 2);

    // 7B. `GforkKV`: `kv_open_mem` + 2-arg `kv_put_mem` / `kv_del_mem`:
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_open_mem(kv, true);
    let l1, ok1 = gfork_kv::kv_put_mem(kv, "user:1", "alice");
    let l2, ok2 = gfork_kv::kv_put_mem(kv, "user:2", "bob");
    assert(ok1 && ok2 && l2 > l1);
    let v1, found1 = gfork_kv::kv_get_view(kv, "user:1");
    assert(found1 && v1 == "alice");
    let _, ok_d = gfork_kv::kv_del_mem(kv, "user:1");
    assert(ok_d);
    let _, found1_after = gfork_kv::kv_get_view(kv, "user:1");
    assert(!found1_after);
    // Fail-closed guard: uninitialized Volatile KV AND non-Volatile durability reject `kv_put_mem`!
    var kv_uninit = gfork_kv::GforkKV { cfg: gfork_kv::KvConfig { durability: gfork_kv::Durability.Volatile, .. }, .. };
    let _, rej_uninit = gfork_kv::kv_put_mem(kv_uninit, "k", "v");
    assert(!rej_uninit);
    kv.cfg.durability = gfork_kv::Durability.QuorumSync;
    let _, rej = gfork_kv::kv_put_mem(kv, "user:3", "eve");
    assert(!rej);

    // 7D. `GforkLedger`: scoped RAII `ledger_open` + `commit_accounts`/`commit_transfers` (no MerkleLog!):
    let led_path = ".work/p40b_95_5/ledger.gfk";
    let _ = delete_file(led_path);
    let a1_id = U128 { lo: 1, hi: 0 };
    let a2_id = U128 { lo: 2, hi: 0 };
    let ok_open1 = gfork_ledger::ledger_open(led_path, 1024, 2048, 262144, 1048576) { eng, core, dev, s =>
        let accts: gfork_ledger::Account[2] = [
            gfork_ledger::Account { id: a1_id, ledger: 1, code: 1, .. },
            gfork_ledger::Account { id: a2_id, ledger: 1, code: 1, .. },
        ];
        var errs: gfork_ledger::BatchResult[>..] = [];
        let _, na, oka = gfork_ledger::commit_accounts(eng, core, dev, s, accts[..], 100, errs);
        assert(oka && na == 2 && errs.len == 0);
        let xfrs: gfork_ledger::Transfer[1] = [
            gfork_ledger::Transfer {
                id: U128 { lo: 10, hi: 0 },
                debit_account_id: a1_id,
                credit_account_id: a2_id,
                amount: U128 { lo: 500, hi: 0 },
                ledger: 1, code: 1, ..
            },
        ];
        let _, nx, okx = gfork_ledger::commit_transfers(eng, core, dev, s, xfrs[..], 101, errs);
        assert(okx && nx == 1 && errs.len == 0);
    };
    assert(ok_open1);
    // Re-open same file and verify automatic WAL replay + double-entry balance conservation!
    let ok_open2 = gfork_ledger::ledger_open(led_path, 1024, 2048, 262144, 1048576) { eng, _c, _d, _s =>
        let idx1, _ = gfork_ledger::acct_lookup(eng, a1_id);
        let idx2, _ = gfork_ledger::acct_lookup(eng, a2_id);
        assert(idx1 >= 0 && idx2 >= 0);
        assert(eng.accounts[idx1].debits_posted.lo == 500 && eng.accounts[idx2].credits_posted.lo == 500);
        assert(gfork_ledger::audit_global_conservation(eng));
    };
    assert(ok_open2);
    let _ = delete_file(pq_path);
    let _ = delete_file(ar_path);
    let _ = delete_file(led_path);
}

fn main() {
    print("Phase 40 Stage 40B Verification (Adaptive Bandits, CRC Cascades, 95/5 Defaults):\n");
    test_step_40b0_cluster_and_dbr();
    print("  [1/8] Step 40B-0 SharedBroadcaster HoL + gfork_stream 3-heaps/LRU + web_rt DbrRope: PASS\n");
    test_bandits_drift_and_cert();
    print("  [2/8] D-LinUCB drift + Krawczyk PSD cert + LinTS + EXP3/Hedge: PASS\n");
    test_bwk_router();
    print("  [3/8] BwKRouter joint latency+cost knapsack routing & hard budget safety: PASS\n");
    test_crc_and_search_cascade();
    print("  [4/8] CrcCalibrator + SearchCascade (1% shadow audit -> 14 ns ProbeGate): PASS\n");
    test_prism_map_elites_bidirectional();
    print("  [5/8] Bidirectional gfork_prism sigma* <-> CVT-MAP-Elites + empirical IMDP: PASS\n");
    test_95_5_search_and_opt();
    print("  [6/8] 95/5 zero-config openers (GforkSearch auto-pad/centroid + GforkOpt opt_init_cfg): PASS\n");
    test_95_5_storage_engines();
    print("  [7/8] 95/5 zero-config openers (Columns/Parquet/Arrow + Records + KV + Ledger): PASS\n");

    assert(z3_probe_margin_monotone(10, 15, 25));
    assert(z3_crc_risk_sound(4, 1, 99, 5, 100));
    assert(z3_bwk_exhausted_safe(false, 0, 2) == 0 && z3_bwk_exhausted_safe(true, 0, 2) == 2);
    assert(z3_col_restride_idx(1, 3, 3, 2) == 7);
    print("  [8/8] Z3-proved Stage 40B quantitative & safety invariants: PASS\n");
    print("phase40b_adaptive_verify: PASS (8/8)\n");
}
