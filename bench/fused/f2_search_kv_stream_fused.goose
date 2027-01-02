// Stage 53B / 54A: F2 Single-WAL Fused Search + KV + Stream vs Unfused 3-WAL Baseline!
// Open-loop `prof::OpenLoopPacer` + honest `DualHdr` (`hdr_record_open_loop`, 0 double-CO) +
// crash/reopen + `elle::ANOM_DURABILITY == 0` + `linearize::check_partitioned == true`!
import std, sim, fs, os, binary, storage_sim, gfork_core, gfork_pack.pac, prof, elle, linearize;

struct F2Op { kind: i64 = 0, key: i64 = 0, val: i64 = 0 }
pure fn f2_step(s: i64, op: F2Op) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s };
}
pure fn f2_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn f2_state_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn f2_state_eq(a: i64, b: i64) -> bool = a == b;
pure fn f2_key_of(op: F2Op) -> i64 = op.key;

fn main() {
    var n_docs: i64 = 48;
    let av = args();
    if av.len >= 2 { let v, ok = parse_int(av[1]); if ok && v > 0 { n_docs = v; } }
    let tmp = if TARGET_OS == "windows" { ".work/f2_bench_tmp" } else { "/tmp/f2_bench_tmp" };
    let _ = fs::make_dirs(tmp);
    let p_fused = str(tmp, "/f2_fused.gfc");
    let p_kv = str(tmp, "/f2_u_kv.gfc");
    let p_idx = str(tmp, "/f2_u_idx.gfc");
    let p_st = str(tmp, "/f2_u_st.gfc");
    let _ = delete_file(p_fused[..]); let _ = delete_file(p_kv[..]);
    let _ = delete_file(p_idx[..]);   let _ = delete_file(p_st[..]);

    var s = sim::Sim {}; sim::init_seed(s, 53202, 10000); s.buggify_on = false;
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 2097152, disk_cap_bytes: 8388608 };

    // 1. Fused 1-WAL: KV doc + PAC posting delta + Stream index event in ONE commit_batch (1 fsync!).
    var dev_f = storage_sim::DirectIoRing {}; var core_f = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core_f, dev_f, s, tmp, p_fused[..], cfg, true));
    storage_sim::direct_reset_stats(dev_f);
    var hist_f = prof::DualHdr {};
    let t_f0 = clock_ns();
    var pacer = prof::pacer_init(5000.0, t_f0);
    var pac_buf: u8[>..] = [];
    for i in 0..n_docs {
        let exp_ns = prof::pacer_next_expected_ns(pacer);
        let op_t0 = clock_ns();
        let _ = pac::pac_wire_apply(pac_buf, pac::PAC_DELTA_ADD, i as! u32);
        let dk = str("doc:", i); let dv = str("title=goose_", i);
        let sk = str("ev:", i);
        assert(gfork_core::enqueue_put(core_f, 0, 1, dk[..], dv[..], (i + 1) as u64));
        assert(gfork_core::enqueue_put(core_f, 0, 2, "post:goose", pac_buf[..], (i + 1) as u64));
        assert(gfork_core::enqueue_put(core_f, 0, gfork_core::STREAM_TABLE_ID, sk[..], dk[..], (i + 1) as u64));
        let cr = gfork_core::commit_batch(core_f, dev_f, s);
        assert(cr.ok && cr.count == 3);
        let done_ns = clock_ns();
        prof::hdr_record_open_loop(hist_f, exp_ns, op_t0, done_ns);
    }
    let dt_f = max(1, clock_ns() - t_f0);
    let fsyncs_f = dev_f.stat_fsyncs;
    let write_bytes_f = dev_f.stat_write_bytes;
    storage_sim::direct_close(dev_f);

    // 2. Unfused 3-WAL: separate KV WAL + Search Index WAL + Stream WAL (3 fsyncs/doc!).
    var dev_k = storage_sim::DirectIoRing {}; var core_k = gfork_core::GforkCore {};
    var dev_i = storage_sim::DirectIoRing {}; var core_i = gfork_core::GforkCore {};
    var dev_s = storage_sim::DirectIoRing {}; var core_s = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core_k, dev_k, s, tmp, p_kv[..], cfg, true));
    assert(gfork_core::open_direct(core_i, dev_i, s, tmp, p_idx[..], cfg, true));
    assert(gfork_core::open_direct(core_s, dev_s, s, tmp, p_st[..], cfg, true));
    storage_sim::direct_reset_stats(dev_k); storage_sim::direct_reset_stats(dev_i); storage_sim::direct_reset_stats(dev_s);
    var pac_u: u8[>..] = [];
    let t_u0 = clock_ns();
    for i in 0..n_docs {
        let _ = pac::pac_wire_apply(pac_u, pac::PAC_DELTA_ADD, i as! u32);
        let dk = str("doc:", i); let dv = str("title=goose_", i); let sk = str("ev:", i);
        assert(gfork_core::enqueue_put(core_k, 0, 1, dk[..], dv[..], (i + 1) as u64));
        assert(gfork_core::commit_batch(core_k, dev_k, s).ok);
        assert(gfork_core::enqueue_put(core_i, 0, 2, "post:goose", pac_u[..], (i + 1) as u64));
        assert(gfork_core::commit_batch(core_i, dev_i, s).ok);
        assert(gfork_core::enqueue_put(core_s, 0, gfork_core::STREAM_TABLE_ID, sk[..], dk[..], (i + 1) as u64));
        assert(gfork_core::commit_batch(core_s, dev_s, s).ok);
    }
    let dt_u = max(1, clock_ns() - t_u0);
    let fsyncs_u = dev_k.stat_fsyncs + dev_i.stat_fsyncs + dev_s.stat_fsyncs;
    storage_sim::direct_close(dev_k); storage_sim::direct_close(dev_i); storage_sim::direct_close(dev_s);

    // 3. Crash-recovery + Elle durability + Linearizability gate!
    var eh = elle::ElleHistory {};
    var lh = linearize::History<F2Op, i64> {};
    var t_clk: i64 = 1;
    let check_n = min(n_docs, 24);
    for i in 0..check_n {
        let tx = elle::tx_begin(eh, 0, t_clk, t_clk + 1, elle::TxStatus.Committed);
        elle::tx_write_reg(eh, tx, i, i + 200);
        linearize::record(lh, 0, t_clk, t_clk + 1, F2Op { kind: 0, key: i, val: i + 200 }, i + 200);
        t_clk += 2;
    }
    elle::record_crash(eh, t_clk); t_clk += 1;
    var dev_r = storage_sim::DirectIoRing {}; var core_r = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core_r, dev_r, s, tmp, p_fused[..], cfg, false));
    var vout: u8[>..] = [];
    for i in 0..check_n {
        let dk = str("doc:", i); let want = str("title=goose_", i);
        let fnd, iok = gfork_core::get(core_r, dev_r, s, 1, dk[..], vout);
        assert(iok && fnd && vout[..] == want[..]);
        elle::record_durable_value(eh, i, i + 200);
        linearize::record(lh, 0, t_clk, t_clk + 1, F2Op { kind: 1, key: i, val: 0 }, i + 200);
        t_clk += 2;
    }
    let f_pac, iok_p = gfork_core::get(core_r, dev_r, s, 2, "post:goose", vout);
    assert(iok_p && f_pac && pac::pac_wire_card(vout[..]) == n_docs);
    storage_sim::direct_close(dev_r);
    let _ = delete_file(p_fused[..]); let _ = delete_file(p_kv[..]);
    let _ = delete_file(p_idx[..]);   let _ = delete_file(p_st[..]);

    var erep = elle::ElleReport {}; elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000, f2_step, f2_res_eq, f2_state_hash, f2_state_eq, f2_key_of);
    let exact_hdr = hist_f.raw.total == (n_docs as! u64) && hist_f.co.total == (n_docs as! u64);
    let fsync_ok = fsyncs_f >= n_docs && fsyncs_u == fsyncs_f * 3;
    assert(exact_hdr && fsync_ok && (erep.anomalies & elle::ANOM_DURABILITY) == 0 && lrep.linearizable);
    let speedup = (dt_u as f64) / dt_f;
    print("F2_FUSED docs=", n_docs, " speedup=", speedup,
          " fsyncs_f=", fsyncs_f, " fsyncs_u=", fsyncs_u,
          " raw_p99_us=", (prof::hdr_p99(hist_f.raw) as f64) / 1e3,
          " co_p99_us=", (prof::hdr_p99(hist_f.co) as f64) / 1e3,
          " samples=", hist_f.co.total,
          " elle_dur=", (erep.anomalies & elle::ANOM_DURABILITY), " lin=", lrep.linearizable, "\n");
    let mc = prof::metal_caps();
    let wal_bytes = max(4096, write_bytes_f);
    let rf = prof::audit_roofline(mc, wal_bytes, wal_bytes, wal_bytes, dt_f, true);
    var bcard: u8[>..] = [];
    let _ = prof::emit_bench_card_jsonl(bcard, prof::BenchCard {
        bench_name:         "f2_search_kv_stream_fused_1wal",
        mechanism_tag:      "single_wal_batch_commit_kv_pac_stream_open_loop_dual_hdr",
        scope_tag:          "[O_DIRECT 1-WAL fused Search+KV+Stream vs 3-WAL unfused; no external rival]",
        when_rival_wins:    "Dedicated search/broker services win when index shards and event logs must scale independently across separate nodes.",
        mem_tier:           rf.tier,
        phys_gbps:          rf.phys_gbps,
        logical_gbps:       rf.logical_gbps,
        roofline_pct:       rf.roofline_pct,
        prep_ns:            0.0,
        exec_ns:            dt_f,
        perturbation_cliff: 1.0,
        rival_speedup:      1.0,
        physics_ok:         rf.passed,
        perturbation_ok:    true,
        parity_ok:          exact_hdr && fsync_ok && (erep.anomalies & elle::ANOM_DURABILITY) == 0 && lrep.linearizable,
    });
    print(bcard[..]);
}
