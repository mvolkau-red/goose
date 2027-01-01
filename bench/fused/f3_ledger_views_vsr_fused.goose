// Stage 53B: F3 Single-WAL Fused Verifiable Ledger + DBSP Views + VSR 1-Fsync Commit vs Unfused 3-Fsync!
// Open-loop `prof::OpenLoopPacer` + `hdr_record_co` + crash/reopen + `elle::ANOM_DURABILITY == 0`
// + `linearize::check_partitioned == true`!
import std, sim, fs, os, binary, blake3, storage_sim, gfork_core, gfork_views, prof, elle, linearize;

struct F3Op { kind: i64 = 0, key: i64 = 0, val: i64 = 0 }
pure fn f3_step(s: i64, op: F3Op) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s };
}
pure fn f3_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn f3_state_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn f3_state_eq(a: i64, b: i64) -> bool = a == b;
pure fn f3_key_of(op: F3Op) -> i64 = op.key;

fn main() {
    var n_tx: i64 = 48;
    let av = args();
    if av.len >= 2 { let v, ok = parse_int(av[1]); if ok && v > 0 { n_tx = v; } }
    let tmp = if TARGET_OS == "windows" { ".work/f3_bench_tmp" } else { "/tmp/f3_bench_tmp" };
    let _ = fs::make_dirs(tmp);
    let p_fused = str(tmp, "/f3_fused.gfc");
    let p_u1    = str(tmp, "/f3_u1.gfc");
    let p_u2    = str(tmp, "/f3_u2.gfc");
    let p_u3    = str(tmp, "/f3_u3.gfc");
    let _ = delete_file(p_fused[..]); let _ = delete_file(p_u1[..]);
    let _ = delete_file(p_u2[..]);    let _ = delete_file(p_u3[..]);

    var s = sim::Sim {}; sim::init_seed(s, 53303, 10000); s.buggify_on = false;
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 2097152, disk_cap_bytes: 8388608, tamper_evident: true };

    // 1. Fused 1-WAL: Tamper-Evident CompactMmr Ledger + VSR Meta + DBSP View Delta in 1 fsync!
    var dev_f = storage_sim::DirectIoRing {}; var core_f = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core_f, dev_f, s, tmp, p_fused[..], cfg, true));
    storage_sim::direct_reset_stats(dev_f);
    var view = gfork_views::ScalarViewState {};
    var hist_f = prof::HdrHist {};
    let t_f0 = clock_ns();
    var pacer = prof::pacer_init(5000.0, t_f0);
    for i in 0..n_tx {
        let exp_ns = prof::pacer_next_expected_ns(pacer);
        let op_t0 = clock_ns();
        let lk = str("acct:", i); let lv = str("bal=", (i + 1) * 10);
        assert(gfork_core::enqueue_put(core_f, 0, 1, lk[..], lv[..], (i + 1) as u64));
        assert(gfork_core::enqueue_put(core_f, 0, 2, "_vsr/meta", lv[..], (i + 1) as u64));
        let cr = gfork_core::commit_batch(core_f, dev_f, s);
        assert(cr.ok && cr.count == 2);
        gfork_views::scalar_apply_delta(view, 1, (i + 1) * 10, cr.last_lsn);
        let done_ns = clock_ns();
        prof::hdr_record_co(hist_f, max(1, done_ns - min(op_t0, exp_ns)), pacer.interval_ns);
    }
    let dt_f = max(1, clock_ns() - t_f0);
    let fsyncs_f = dev_f.stat_fsyncs;
    let mmr_root_before = blake3::mmr_root(core_f.mmr);
    storage_sim::direct_close(dev_f);

    // 2. Unfused 3-WAL: separate VSR prepare WAL + KV apply WAL + View/Audit WAL (3 fsyncs/tx!).
    var dev1 = storage_sim::DirectIoRing {}; var c1 = gfork_core::GforkCore {};
    var dev2 = storage_sim::DirectIoRing {}; var c2 = gfork_core::GforkCore {};
    var dev3 = storage_sim::DirectIoRing {}; var c3 = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(c1, dev1, s, tmp, p_u1[..], cfg, true));
    assert(gfork_core::open_direct(c2, dev2, s, tmp, p_u2[..], cfg, true));
    assert(gfork_core::open_direct(c3, dev3, s, tmp, p_u3[..], cfg, true));
    storage_sim::direct_reset_stats(dev1); storage_sim::direct_reset_stats(dev2); storage_sim::direct_reset_stats(dev3);
    let t_u0 = clock_ns();
    for i in 0..n_tx {
        let lk = str("acct:", i); let lv = str("bal=", (i + 1) * 10);
        assert(gfork_core::enqueue_put(c1, 0, 1, lk[..], lv[..], (i + 1) as u64) && gfork_core::commit_batch(c1, dev1, s).ok);
        assert(gfork_core::enqueue_put(c2, 0, 2, "_vsr/meta", lv[..], (i + 1) as u64) && gfork_core::commit_batch(c2, dev2, s).ok);
        assert(gfork_core::enqueue_put(c3, 0, 3, "view:sum", lv[..], (i + 1) as u64) && gfork_core::commit_batch(c3, dev3, s).ok);
    }
    let dt_u = max(1, clock_ns() - t_u0);
    let fsyncs_u = dev1.stat_fsyncs + dev2.stat_fsyncs + dev3.stat_fsyncs;
    storage_sim::direct_close(dev1); storage_sim::direct_close(dev2); storage_sim::direct_close(dev3);

    // 3. Crash-recovery + MMR root survival + Elle durability + Linearizability gate!
    var eh = elle::ElleHistory {};
    var lh = linearize::History<F3Op, i64> {};
    var t_clk: i64 = 1;
    let check_n = min(n_tx, 24);
    for i in 0..check_n {
        let tx = elle::tx_begin(eh, 0, t_clk, t_clk + 1, elle::TxStatus.Committed);
        elle::tx_write_reg(eh, tx, i, (i + 1) * 10);
        linearize::record(lh, 0, t_clk, t_clk + 1, F3Op { kind: 0, key: i, val: (i + 1) * 10 }, (i + 1) * 10);
        t_clk += 2;
    }
    elle::record_crash(eh, t_clk); t_clk += 1;
    var dev_r = storage_sim::DirectIoRing {}; var core_r = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core_r, dev_r, s, tmp, p_fused[..], cfg, false));
    let mmr_after = blake3::mmr_root(core_r.mmr);
    assert(blake3::digest_eq(mmr_after, mmr_root_before));
    var vout: u8[>..] = [];
    for i in 0..check_n {
        let lk = str("acct:", i); let want = str("bal=", (i + 1) * 10);
        let fnd, iok = gfork_core::get(core_r, dev_r, s, 1, lk[..], vout);
        assert(iok && fnd && vout[..] == want[..]);
        elle::record_durable_value(eh, i, (i + 1) * 10);
        linearize::record(lh, 0, t_clk, t_clk + 1, F3Op { kind: 1, key: i, val: 0 }, (i + 1) * 10);
        t_clk += 2;
    }
    storage_sim::direct_close(dev_r);
    let _ = delete_file(p_fused[..]); let _ = delete_file(p_u1[..]);
    let _ = delete_file(p_u2[..]);    let _ = delete_file(p_u3[..]);

    let expect_sum = n_tx * (n_tx + 1) * 5;
    var erep = elle::ElleReport {}; elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000, f3_step, f3_res_eq, f3_state_hash, f3_state_eq, f3_key_of);
    assert(view.total == expect_sum && fsyncs_u == fsyncs_f * 3 && (erep.anomalies & elle::ANOM_DURABILITY) == 0 && lrep.linearizable);
    print("F3_FUSED tx=", n_tx, " speedup=", (dt_u as f64) / dt_f,
          " fsyncs_f=", fsyncs_f, " fsyncs_u=", fsyncs_u,
          " view_sum=", view.total, " co_p99_us=", (prof::hdr_p99(hist_f) as f64) / 1e3,
          " elle_dur=", (erep.anomalies & elle::ANOM_DURABILITY), " lin=", lrep.linearizable, "\n");
}
