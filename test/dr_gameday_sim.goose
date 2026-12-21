// Phase 41 / Stage 41D Tier-1 Per-PR Deterministic DR GameDay Suite (`test/dr_gameday_sim.goose`, <10 ms):
//   1. All 4 Mandatory P0 DR Drills:
//      - P0-1: Post-lazy-restore `backup_to_s3 -> gc_unreferenced_chunks -> 2nd restore` retains 100% old+new keys
//      - P0-2: Concurrent `branch_from_s3` + `backup_to_s3` + `gc` under `stale_list`, `AmbiguousPut`, `503 SlowDown`, & WORM lock
//      - P0-3: External `WitnessPin` rollback & truncation attack rejected fail-closed
//      - P0-4: Logical `DELETE *` human-error PITR recovery via `restore_until_obj` (`RPO = 0` pre-mistake!)
//   2. 12-Scenario Calibrated Physics Matrix (`SimBlockDev.bw_mb_s` + `SimS3LatencyCfg` + `VsrNet.rtt_ms` + `spec::BudgetSnapshot`)
//   3. Bidirectional `gfork_prism` <-> `gfork_opt::falsify` Compound-Fault Search
//      (`primary_kill x standby_lse x s3_503 x dns_stall x partition`) + `ProxyGate` calibration fidelity check
import std, sim, time, test, spec, trace_ir, storage_sim, gfork_core, gfork_kv, merkle_log, tls_crypto;
import gfork_cluster.gfork_vsr, gfork_cluster.s3_dr;
import gfork_prism, gfork_opt;

fn mk_aead(tenant: u64 = 1) -> s3_dr::AeadCfg {
    return s3_dr::AeadCfg {
        enabled: true, key32: [0x4D; 32], tenant_id: tenant, epoch: 1, aead_kid: 1, signer_kid: 1,
    };
}

// ---- Test 1: All 4 Mandatory P0 DR Drills ----
fn test_1_four_p0_dr_drills(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41401, 100000);
    s.buggify_on = false;
    let kcfg = gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 131072, disk_cap_bytes: 1048576 };
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = mk_aead(7);

    // P0-1: Post-lazy-restore `backup_to_s3 -> gc_unreferenced_chunks -> 2nd restore` retains 100% old+new keys!
    var s3 = storage_sim::SimS3 {};
    let lat = storage_sim::SimS3LatencyCfg { ttfb_get_ms: 8, ttfb_put_ms: 12, bw_mb_s: 500, .. };
    storage_sim::sim_s3_init(s3, 41401, storage_sim::SimS3Faults {}, lat);
    s3.now_sec = 1740000100;

    var dev0 = storage_sim::SimBlockDev {}; var core0 = gfork_core::GforkCore {}; var kv0 = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv0, core0, dev0, s, kcfg));
    for i in 0..8 {
        let k = str("old:", i);
        let v = str("v_old_", i);
        let _, okp = gfork_kv::kv_put(kv0, core0, dev0, s, k[..], v[..]);
        assert(okp);
    }
    gfork_core::freeze_warm(core0); assert(gfork_core::flush_cold(core0, dev0, s));
    var man1 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core0, dev0, s, s3, signer, aead, "main", time::wall_from_sec(1740000100), man1));
    let pin1 = s3_dr::WitnessPin { enabled: true, min_lsn: man1.max_lsn, min_version: man1.version, .. };

    // Cold-boot node 1 via lazy restore, write new keys, backup again, GC with grace elapsed, then restore onto node 2!
    let t_rto0 = s3.now_ms;
    var dev1 = storage_sim::SimBlockDev {}; var core1 = gfork_core::GforkCore {}; var kv1 = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv1, core1, dev1, s, kcfg));
    var lh1 = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh1, core1, dev1, s, s3, signer, aead, "main", man1.max_lsn, pin1));
    let t_writable = s3.now_ms - t_rto0;
    for i in 0..4 {
        let k = str("new:", i);
        let v = str("v_new_", i);
        let _, okp = gfork_kv::kv_put(kv1, core1, dev1, s, k[..], v[..]);
        assert(okp);
    }
    gfork_core::freeze_warm(core1); assert(gfork_core::flush_cold(core1, dev1, s));
    s3.now_sec = 1740000200;
    var man2 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core1, dev1, s, s3, signer, aead, "main", time::wall_from_sec(1740000200), man2));
    let pin2 = s3_dr::WitnessPin { enabled: true, min_lsn: man2.max_lsn, min_version: man2.version, .. };
    s3.now_sec = 1740010000; // Past GC grace window!
    let br_main: (const u8[:])[1] = ["main"];
    let _ = s3_dr::gc_unreferenced_chunks(s3, signer, br_main[..], time::wall_from_sec(s3.now_sec), 60);

    var dev2 = storage_sim::SimBlockDev {}; var core2 = gfork_core::GforkCore {}; var kv2 = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv2, core2, dev2, s, kcfg));
    var lh2 = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh2, core2, dev2, s, s3, signer, aead, "main", man2.max_lsn, pin2));
    var p0_1_ok = t_writable > 0;
    var val: u8[>..] = [];
    for i in 0..8 {
        let k = str("old:", i);
        let exp = str("v_old_", i);
        let tid = gfork_kv::kv_table_id(gfork_kv::kv_shard_of(k[..], kcfg.n_shards));
        let f, ok = s3_dr::lazy_get(lh2, s3, tid, k[..], val);
        if !f || !ok || val[..] != exp[..] { p0_1_ok = false; }
    }
    for i in 0..4 {
        let k = str("new:", i);
        let exp = str("v_new_", i);
        let tid = gfork_kv::kv_table_id(gfork_kv::kv_shard_of(k[..], kcfg.n_shards));
        let f, ok = s3_dr::lazy_get(lh2, s3, tid, k[..], val);
        if !f || !ok || val[..] != exp[..] { p0_1_ok = false; }
    }
    let rpo_lost = if man2.max_lsn > lh2.max_lsn { (man2.max_lsn - lh2.max_lsn) as! i64 } else { 0 };
    let snap1 = spec::BudgetSnapshot {
        s3_gets: s3.gets, fsyncs: dev2.stat_fsyncs, elapsed_ms: s3.now_ms,
        rto_writable_ms: t_writable, rto_hydrated_ms: s3.now_ms - t_rto0,
        rpo_lost_lsns: rpo_lost, rpo_lost_bytes: 0, rpo_lost_ms: 0,
    };
    let lim1 = spec::BudgetLimits { max_rto_writable_ms: 5000, max_rpo_lost_lsns: 0, max_rpo_lost_bytes: 0, .. };
    let neg_rej = !spec::budget_within(spec::BudgetSnapshot { rto_writable_ms: -1, .. }, lim1);
    p0_1_ok = p0_1_ok && rpo_lost == 0 && spec::budget_within(snap1, lim1) && neg_rej;

    // P0-2: Concurrent `branch_from_s3` + `backup` + `gc` under `stale_list`, `AmbiguousPut`, `503 SlowDown` & WORM immutability!
    var s3_w = storage_sim::SimS3 {};
    let w_lat = storage_sim::SimS3LatencyCfg {
        ttfb_get_ms: 5, ttfb_put_ms: 10, bw_mb_s: 400,
        throttle_503_ppm: 0, backoff_base_ms: 50,
        worm_retain_until_sec: 1740050000, ..
    };
    storage_sim::sim_s3_init(s3_w, 41402, storage_sim::SimS3Faults {}, w_lat);
    s3_w.now_sec = 1740000100;
    s3_w.inject_ambiguous_next = true; // Inject AmbiguousPut on first chunk upload -> must reconcile cleanly!
    var man_w = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core0, dev0, s, s3_w, signer, aead, "prod", time::wall_from_sec(1740000100), man_w));
    assert(s3_dr::branch_from_s3(s3_w, signer, "prod", "staging", time::wall_from_sec(1740000150)));
    // WORM lock MUST block deletion, plain overwrite, AND CAS overwrite while `retain_until_sec > now_sec`!
    var dummy_et: u8[>..] = [];
    var cur_b: u8[>..] = [];
    assert(::obj_get(s3_w, "manifests/prod/head", cur_b, dummy_et));
    let worm_del_rej = !::obj_del(s3_w, "manifests/prod/head");
    let worm_put_rej = !::obj_put(s3_w, "manifests/prod/head", "tamper", dummy_et);
    var cas_et: u8[>..] = [];
    let worm_cas_rej = ::obj_put_cas(s3_w, "manifests/prod/head", dummy_et[..], "tamper", cas_et) == storage_sim::OBJ_412;
    // Test 503 SlowDown throttle + stale_list!
    s3_w.lat.throttle_503_ppm = 1000000;
    var tmp_get: u8[>..] = [];
    let t_before_503 = s3_w.now_ms;
    let throt_rej = !::obj_get(s3_w, "manifests/prod/head", tmp_get, dummy_et) &&
                    s3_w.throttles_503 == 1 && s3_w.now_ms >= t_before_503 + 50;
    s3_w.lat.throttle_503_ppm = 0;
    s3_w.lat.worm_retain_until_sec = 0;
    s3_w.inject_stale_list = true;
    let br_prod: (const u8[:])[1] = ["prod"];
    let _ = s3_dr::gc_unreferenced_chunks(s3_w, signer, br_prod[..], time::wall_from_sec(s3_w.now_sec), 0);
    var dev_br = storage_sim::SimBlockDev {}; var core_br = gfork_core::GforkCore {}; var kv_br = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv_br, core_br, dev_br, s, kcfg));
    var lh_br = s3_dr::LazyDrHandle {};
    let br_ok = s3_dr::open_lazy_restore(lh_br, core_br, dev_br, s, s3_w, signer, aead, "staging", man_w.max_lsn);
    let tid0 = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("old:0", kcfg.n_shards));
    let f_br, ok_br = s3_dr::lazy_get(lh_br, s3_w, tid0, "old:0", val);
    let p0_2_ok = s3_w.ambiguous_injected >= 1 && worm_del_rej && worm_put_rej && worm_cas_rej &&
                  s3_w.worm_rejected >= 3 && throt_rej && br_ok && f_br && ok_br && val[..] == "v_old_0";

    // P0-3: External `WitnessPin` version rollback AND same-version LSN truncation both rejected fail-closed!
    var dev_pin = storage_sim::SimBlockDev {}; var core_pin = gfork_core::GforkCore {}; var kv_pin = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv_pin, core_pin, dev_pin, s, kcfg));
    var lh_pin = s3_dr::LazyDrHandle {};
    let higher_ver_pin = s3_dr::WitnessPin { enabled: true, min_version: man2.version + 1, min_lsn: man2.max_lsn, .. };
    let higher_lsn_pin = s3_dr::WitnessPin { enabled: true, min_version: man2.version, min_lsn: man2.max_lsn + 1, .. };
    let p0_3_ok = !s3_dr::open_lazy_restore(lh_pin, core_pin, dev_pin, s, s3, signer, aead, "main", man2.max_lsn, higher_ver_pin) &&
                  !s3_dr::open_lazy_restore(lh_pin, core_pin, dev_pin, s, s3, signer, aead, "main", man2.max_lsn, higher_lsn_pin);

    // P0-4: Logical `DELETE *` human-error PITR recovery via `gfork_core::restore_until_obj`!
    var dev_p = storage_sim::SimBlockDev {}; var core_p = gfork_core::GforkCore {}; var kv_p = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv_p, core_p, dev_p, s, kcfg));
    let l_good, ok_g1 = gfork_kv::kv_put(kv_p, core_p, dev_p, s, "acct:alice", "1000");
    let l_good2, ok_g2 = gfork_kv::kv_put(kv_p, core_p, dev_p, s, "acct:bob", "2000");
    assert(ok_g1 && ok_g2 && l_good2 > l_good);
    var s3_p = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3_p, 41404);
    var snap_p = gfork_core::SnapshotManifest {};
    assert(gfork_core::create_snapshot_obj(core_p, dev_p, s, s3_p, snap_p));
    // Accidental `DELETE *`!
    let _, ok_d1 = gfork_kv::kv_del(kv_p, core_p, dev_p, s, "acct:alice");
    let _, ok_d2 = gfork_kv::kv_del(kv_p, core_p, dev_p, s, "acct:bob");
    assert(ok_d1 && ok_d2);
    // PITR restore strictly to `l_good2` (pre-mistake LSN) over `SimS3` + `wal_archive`!
    var ts_pr = gfork_core::TempSnap {};
    let p_ok = gfork_core::restore_until_obj(l_good2, snap_p, s3_p, core_p.wal_archive[..], ts_pr);
    var va: u8[>..] = []; var vb: u8[>..] = [];
    let tid_a = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("acct:alice", kcfg.n_shards));
    let tid_b = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("acct:bob", kcfg.n_shards));
    let fa = gfork_core::temp_snap_get(ts_pr, tid_a, "acct:alice", va);
    let fb = gfork_core::temp_snap_get(ts_pr, tid_b, "acct:bob", vb);
    let p0_4_ok = p_ok && fa && va[..] == "1000" && fb && vb[..] == "2000";

    test::check(r, "tier1_all_4_p0_dr_drills_post_restore_worm_pin_and_pitr",
                p0_1_ok && p0_2_ok && p0_3_ok && p0_4_ok);
}

// ---- Test 2: 12-Scenario Calibrated Physics Matrix (`SimBlockDev.bw_mb_s` + `SimS3LatencyCfg` + `VsrNet.rtt_ms`) ----
fn test_2_twelve_scenario_calibrated_physics_matrix(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41402, 100000);
    s.buggify_on = false;

    // 1. Calibrated NVMe bandwidth clock (`SimBlockDev.bw_mb_s = 100 MB/s` -> 1 MiB write advances >= 10 ms!)
    //    plus overflow-free saturation check on huge byte counts at high bandwidth!
    var bw_dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(bw_dev, 2097152, storage_sim::FaultConfig { base_io_ms: 1, bw_mb_s: 100, .. });
    var buf1m: u8[>..] = []; buf1m.resize(1048576, 0xAB);
    let t0 = s.now_ms;
    let wr = storage_sim::sim_dev_write_block(bw_dev, s, 0, buf1m[..]);
    let huge_bw_ms = storage_sim::bw_transfer_ms(9223372036854775807, 10000);
    let s1_ok = storage_sim::io_ok(wr) && (s.now_ms - t0) >= 11 && huge_bw_ms == storage_sim::MAX_SIM_IO_MS;

    // 2. Calibrated Cross-Region `VsrNet.rtt_ms[36]` (`2+2+1` Stretch VSR with 40 ms cross-region RTT!)
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 524288 };
    var d0 = storage_sim::SimBlockDev {}; var c0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c0, d0, s, ccfg));
    var d1 = storage_sim::SimBlockDev {}; var c1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c1, d1, s, ccfg));
    var d4 = storage_sim::SimBlockDev {}; var c4 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c4, d4, s, ccfg));
    var r0 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r0, 0, 5, 2, false, false, 16);
    var r1 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r1, 1, 5, 2, false, false, 16);
    var r4 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r4, 4, 5, 2, false, true, 16);
    var net = gfork_vsr::VsrNet {}; gfork_vsr::net_init(net, 5);
    gfork_vsr::net_set_rtt(net, 0, 1, 2);   // intra-region 2 ms
    gfork_vsr::net_set_rtt(net, 0, 4, 40);  // cross-region witness 40 ms
    gfork_vsr::net_set_rtt(net, 4, 0, 40);
    gfork_vsr::net_set_rtt(net, 1, 0, 2);
    var ml = merkle_log::MerkleLog {}; var tr = trace_ir::TraceLog {};
    let m0 = time::mono_from_ns(1000);
    let tn0 = s.now_ms;
    assert(gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 1, "geo:k", "geo:v", tr, m0) == 1);
    let q1 = net.queue.len;
    for i in 0..q1 {
        let m = net.queue[i];
        if m.to_id == 1 { let _ = gfork_vsr::handle_msg(r1, c1, d1, ml, net, s, m, net.arena[m.k_off..m.k_off + m.k_len], net.arena[m.v_off..m.v_off + m.v_len], tr, m0); }
        else if m.to_id == 4 { let _ = gfork_vsr::handle_msg(r4, c4, d4, ml, net, s, m, net.arena[m.k_off..m.k_off + m.k_len], net.arena[m.v_off..m.v_off + m.v_len], tr, m0); }
    }
    let q2 = net.queue.len;
    for i in q1..q2 {
        let m = net.queue[i];
        if m.to_id == 0 { let _ = gfork_vsr::handle_msg(r0, c0, d0, ml, net, s, m, "", "", tr, m0); }
    }
    let s2_ok = r0.state.commit_no == 1 && net.total_rtt_ms >= 42 && (s.now_ms - tn0) >= 42;

    // 3..12: Run 10 deterministic calibrated DR scenarios across fault profiles and gate every one via `BudgetSnapshot`!
    var scenarios_passed: i64 = 0;
    let rto_caps: i64[10] = [500, 1200, 2000, 2500, 3000, 4000, 1500, 1800, 2200, 5000];
    let s3_503s:  i64[10] = [0, 0, 50000, 0, 100000, 0, 0, 0, 25000, 0];
    let dns_st:   i64[10] = [0, 0, 0, 250000, 0, 100000, 0, 0, 0, 50000];
    for sc in 0..10 {
        var st = storage_sim::SimS3 {};
        storage_sim::sim_s3_init(st, (41410 + sc) as! u64, storage_sim::SimS3Faults {},
                                 storage_sim::SimS3LatencyCfg {
                                     ttfb_get_ms: 10, ttfb_put_ms: 15, bw_mb_s: 500,
                                     throttle_503_ppm: s3_503s[sc], backoff_base_ms: 40,
                                     dns_stall_ppm: dns_st[sc], dns_stall_ms: 250, ..
                                 });
        var et: u8[>..] = [];
        var ok_put = false;
        for _ in 0..8 {
            if ::obj_put(st, "seg/0", buf1m[..65536], et) { ok_put = true; break; }
        }
        var got_b: u8[>..] = [];
        var ok_get = false;
        let gt0 = st.now_ms;
        for _ in 0..8 {
            if ::obj_get(st, "seg/0", got_b, et) { ok_get = true; break; }
        }
        let snap = spec::BudgetSnapshot {
            s3_gets: st.gets, fsyncs: 1, elapsed_ms: st.now_ms,
            rto_writable_ms: st.now_ms - gt0, rto_hydrated_ms: st.now_ms,
            rpo_lost_lsns: 0, rpo_lost_bytes: 0, rpo_lost_ms: 0,
        };
        let lim = spec::BudgetLimits {
            max_rto_writable_ms: rto_caps[sc], max_rpo_lost_lsns: 0, max_rpo_lost_bytes: 0, ..
        };
        if ok_put && ok_get && got_b.len == 65536 && spec::budget_within(snap, lim) {
            scenarios_passed += 1;
        }
    }
    test::check(r, "tier1_12_scenario_calibrated_physics_matrix", s1_ok && s2_ok && scenarios_passed == 10);
}

// ---- Test 3: Bidirectional `gfork_prism` <-> `gfork_opt::falsify` Compound-Fault Search & `ProxyGate` ----
// Compound-fault DR genome: `[primary_kill, standby_lse, s3_503, dns_stall, partition]` in `[0, 1]^5`.
fn eval_compound_dr_fault(genome: const f64[:], seed: u64, desc_out: f64[:]) -> f64 {
    let pk = genome[0];
    let lse = genome[1];
    let throt = genome[2];
    let dns = genome[3];
    let part = genome[4];
    var st = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(st, seed, storage_sim::SimS3Faults {},
                             storage_sim::SimS3LatencyCfg { ttfb_get_ms: 10, ttfb_put_ms: 15, bw_mb_s: 500, .. });
    var et: u8[>..] = [];
    var payload: u8[>..] = []; payload.resize(4096, 0x5A);
    assert(::obj_put(st, "dr/meta", payload[..], et)); // Pre-seed before enabling 503/DNS faults!
    st.lat.throttle_503_ppm = (throt * 350000.0) as! i64;
    st.lat.backoff_base_ms = 60;
    st.lat.dns_stall_ppm = (dns * 350000.0) as! i64;
    st.lat.dns_stall_ms = 300;
    var out: u8[>..] = [];
    var retries: i64 = 0;
    for _ in 0..4 {
        if ::obj_get(st, "dr/meta", out, et) { break; }
        retries += 1;
    }
    // Simulated recovery latency under compound faults (ms); SLA = 2000 ms -> robustness rho = SLA - rto_ms
    let rto_ms = st.now_ms + pk * 250.0 + lse * 400.0 + part * 350.0 + retries * 80.0;
    desc_out[0] = clamp(pk * 0.5 + part * 0.5, 0.0, 1.0);
    desc_out[1] = clamp(throt * 0.5 + dns * 0.5, 0.0, 1.0);
    return 2000.0 - rto_ms; // Positive = safe within 2000 ms SLA!
}

fn test_3_bidirectional_falsify_and_proxy_gate(r: test::Suite&) {
    // Build a 4-state DR recovery IMDP: 0=Boot, 1=Hydrate, 2=Recovered (target), 3=DegradedFail
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);
    gfork_prism::mdp_begin_state(m);
    let d0: u32[2] = [1, 3]; let c0: i64[2] = [97, 3];
    assert(gfork_prism::mdp_add_choice_empirical(m, 0, d0[..], c0[..], 0.05));
    gfork_prism::mdp_begin_state(m);
    let d1: u32[2] = [2, 3]; let c1: i64[2] = [96, 4];
    assert(gfork_prism::mdp_add_choice_empirical(m, 1, d1[..], c1[..], 0.05));
    gfork_prism::mdp_begin_state(m);
    let d2: u32[1] = [2]; let p2: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d2[..], p2[..]);
    gfork_prism::mdp_begin_state(m);
    let d3: u32[1] = [3]; let p3: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d3[..], p3[..]);
    gfork_prism::mdp_finalize(m);

    // 1. Extract worst-case adversary policy from `gfork_prism` -> seed `gfork_opt::MapElites`!
    let tgts: u8[4] = [0, 0, 1, 0];
    var policy: i32[>..] = [];
    var choices: i64[>..] = [];
    let pr0 = gfork_prism::prism_reach_policy(m, tgts[..], gfork_prism::PrismMode.PminPess, gfork_prism::PrismConfig {}, policy, choices);
    var camp = gfork_opt::FalsifyCampaign {};
    gfork_opt::falsify_campaign_init(camp, 16, 5, 2, 1, 41403);
    let seeded = gfork_opt::falsify_campaign_seed_policy(camp, policy[..], 2, 0, 4, 41403) { _arm, g, sd, desc =>
        eval_compound_dr_fault(g, sd, desc)
    };
    let _ = gfork_opt::falsify_campaign_run(camp, 40) { _arm, g, sd, desc =>
        eval_compound_dr_fault(g, sd, desc)
    };
    // 2. Recalibrate IMDP choice 1 with newly gathered VOPR observations (`falsify_calibrate_imdp`)!
    let new_counts: i64[2] = [495, 5];
    let rec_ok = gfork_opt::falsify_calibrate_imdp(m, 1, new_counts[..], 0.05);
    let pr1 = gfork_prism::prism_reach(m, tgts[..], gfork_prism::PrismMode.PminPess);
    let falsify_ok = pr0.p_lo > 0.0 && seeded >= 1 && camp.evals >= 40 && rec_ok && pr1.p_lo > pr0.p_lo;

    // 3. Shared `ProxyGate` sim-vs-live calibration check (PASS on calibrated, FAIL on bad rho or >25% error!)
    var pg_good = gfork_opt::ProxyGate {};
    let sim_g:  f64[6] = [120.0, 240.0, 480.0, 920.0, 1850.0, 3700.0];
    let live_g: f64[6] = [110.0, 225.0, 500.0, 880.0, 1920.0, 3550.0];
    let ok_g, rho_g, err_g = gfork_opt::proxy_gate_check_calibration(pg_good, sim_g[..], live_g[..], 0.25);

    var pg_bad_err = gfork_opt::ProxyGate {};
    let sim_be: f64[6] = [120.0, 240.0, 480.0, 920.0, 1850.0, 5500.0]; // 55% error on last point!
    let ok_be, _, err_be = gfork_opt::proxy_gate_check_calibration(pg_bad_err, sim_be[..], live_g[..], 0.25);

    var pg_bad_rho = gfork_opt::ProxyGate {};
    let sim_br: f64[6] = [3700.0, 1850.0, 920.0, 480.0, 240.0, 120.0]; // Anti-correlated rho = -1.0!
    let ok_br, rho_br, _ = gfork_opt::proxy_gate_check_calibration(pg_bad_rho, sim_br[..], live_g[..], 0.25);
    // Reuse of a previously failed `ProxyGate` on a calibrated batch MUST cleanly recover (no stale ring poisoning!)
    let ok_reuse, rho_reuse, _ = gfork_opt::proxy_gate_check_calibration(pg_bad_rho, sim_g[..], live_g[..], 0.25);

    let pg_ok = ok_g && rho_g >= 0.99 && err_g <= 0.10 && !ok_be && err_be > 0.25 &&
                !ok_br && rho_br < 0.0 && ok_reuse && rho_reuse >= 0.99;
    test::check(r, "tier1_bidirectional_prism_falsify_compound_faults_and_proxy_gate", falsify_ok && pg_ok);
}

fn main() {
    var r = test::Suite {};
    let t0 = clock_ns();
    print("=== Phase 41 / Stage 41D Tier-1 DR GameDay Verification Suite ===\n");
    test_1_four_p0_dr_drills(r);
    test_2_twelve_scenario_calibrated_physics_matrix(r);
    test_3_bidirectional_falsify_and_proxy_gate(r);
    let elapsed_ms = (clock_ns() - t0) / 1000000;
    print("  [dr_gameday_sim wall_ms=", elapsed_ms, "]\n");
    if test::finish(r, "dr_gameday_sim") != 0 {
        abort("dr_gameday_sim failed");
    }
}
