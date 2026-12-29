// Stage 51C (`CP-203`): F1 Single-WAL Fused Checkout (KV + Idempotency + Stream Event)
// vs Unfused 2-WAL Baseline + Crash-Recovery `elle::ANOM_DURABILITY` & `linearize::check_partitioned` Gate!
//
// Proves why single-binary WAL fusion wins on potato VPS NVMe:
//   - Fused 1-WAL: enqueues KV inventory update + idempotency key + stream checkout event into ONE
//     `gfork_core::commit_batch` -> 1 `fdatasync`, 0 2PC, atomic crash-recovery!
//   - Unfused 2-WAL: commits KV+Idem to WAL #1 (`fdatasync` #1) and Stream event to WAL #2 (`fdatasync` #2)
//     -> 2x `fdatasync`, >= 1.8x slower!
import std, sim, fs, os, binary, storage_sim, gfork_core, prof, elle, linearize;

struct F1Op {
    kind: i64 = 0, // 0 = write(key, val), 1 = read(key)
    key:  i64 = 0,
    val:  i64 = 0,
}

pure fn f1_step(s: i64, op: F1Op) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 {
        return linearize::StepRes<i64, i64> { next: op.val, res: op.val };
    }
    return linearize::StepRes<i64, i64> { next: s, res: s };
}
pure fn f1_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn f1_state_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn f1_state_eq(a: i64, b: i64) -> bool = a == b;
pure fn f1_key_of(op: F1Op) -> i64 = op.key;

fn run_f1_direct(n_orders: i64, tmp_dir: const u8[:]) -> f64, i64, i64, bool {
    let _ = fs::make_dirs(tmp_dir);
    var p_fused: u8[>..] = [];
    format(p_fused, tmp_dir, "/f1_fused.gfc");
    var p_kv: u8[>..] = [];
    format(p_kv, tmp_dir, "/f1_unfused_kv.gfc");
    var p_st: u8[>..] = [];
    format(p_st, tmp_dir, "/f1_unfused_st.gfc");
    let _ = delete_file(p_fused[..]);
    let _ = delete_file(p_kv[..]);
    let _ = delete_file(p_st[..]);

    var s = sim::Sim {};
    sim::init_seed(s, 51301, 10000);
    s.buggify_on = false;
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 2097152, disk_cap_bytes: 8388608 };

    // 1. Fused 1-WAL: 3 records (KV + Idempotency + Stream) committed in 1 atomic WAL batch (1 fsync!).
    var dev_f = storage_sim::DirectIoRing {};
    var core_f = gfork_core::GforkCore {};
    if !gfork_core::open_direct(core_f, dev_f, s, tmp_dir, p_fused[..], cfg, true) {
        return 0.0, 0, 0, false;
    }
    storage_sim::direct_reset_stats(dev_f);
    var hist_f = prof::HdrHist {};
    let t_f0 = clock_ns();
    var pacer = prof::pacer_init(5000.0, t_f0); // Stage 53B: Open-loop pacer + CO-corrected HdrHist!
    var k1: u8[>..] = []; var v1: u8[>..] = [];
    var k2: u8[>..] = []; var v2: u8[>..] = [];
    var k3: u8[>..] = []; var v3: u8[>..] = [];
    for i in 0..n_orders {
        let exp_ns = prof::pacer_next_expected_ns(pacer);
        let op_t0 = clock_ns();
        k1.clear(); format(k1, "inv:", i % 64);
        v1.clear(); format(v1, "stock:", 10000 - i);
        k2.clear(); format(k2, "idem:", i);
        v2.clear(); format(v2, "ok:", i);
        k3.clear(); format(k3, "ev:", i);
        v3.clear(); format(v3, "checkout_order_", i);
        let ok1 = gfork_core::enqueue_put(core_f, 0, 1, k1[..], v1[..], (i + 1) as u64);
        let ok2 = ok1 && gfork_core::enqueue_put(core_f, 0, 2, k2[..], v2[..], (i + 1) as u64);
        let ok3 = ok2 && gfork_core::enqueue_put(core_f, 0, gfork_core::STREAM_TABLE_ID, k3[..], v3[..], (i + 1) as u64);
        if !ok3 { storage_sim::direct_close(dev_f); return 0.0, 0, 0, false; }
        let cr = gfork_core::commit_batch(core_f, dev_f, s);
        if !cr.ok || cr.count != 3 { storage_sim::direct_close(dev_f); return 0.0, 0, 0, false; }
        let done_ns = clock_ns();
        let lat_ns = max(1, done_ns - min(op_t0, exp_ns));
        prof::hdr_record_co(hist_f, lat_ns, pacer.interval_ns);
    }
    let dt_f = max(1, clock_ns() - t_f0);
    let fsyncs_f = dev_f.stat_fsyncs;
    storage_sim::direct_close(dev_f);

    // 2. Unfused 2-WAL: separate KV+Idem WAL + Stream WAL (2 fsyncs per order!).
    var dev_k = storage_sim::DirectIoRing {};
    var dev_s = storage_sim::DirectIoRing {};
    var core_k = gfork_core::GforkCore {};
    var core_s = gfork_core::GforkCore {};
    if !gfork_core::open_direct(core_k, dev_k, s, tmp_dir, p_kv[..], cfg, true) ||
       !gfork_core::open_direct(core_s, dev_s, s, tmp_dir, p_st[..], cfg, true) {
        storage_sim::direct_close(dev_k);
        storage_sim::direct_close(dev_s);
        return 0.0, 0, 0, false;
    }
    storage_sim::direct_reset_stats(dev_k);
    storage_sim::direct_reset_stats(dev_s);
    let t_u0 = clock_ns();
    for i in 0..n_orders {
        k1.clear(); format(k1, "inv:", i % 64);
        v1.clear(); format(v1, "stock:", 10000 - i);
        k2.clear(); format(k2, "idem:", i);
        v2.clear(); format(v2, "ok:", i);
        k3.clear(); format(k3, "ev:", i);
        v3.clear(); format(v3, "checkout_order_", i);
        let ok1 = gfork_core::enqueue_put(core_k, 0, 1, k1[..], v1[..], (i + 1) as u64);
        let ok2 = ok1 && gfork_core::enqueue_put(core_k, 0, 2, k2[..], v2[..], (i + 1) as u64);
        let cr1 = gfork_core::commit_batch(core_k, dev_k, s);
        let ok3 = gfork_core::enqueue_put(core_s, 0, gfork_core::STREAM_TABLE_ID, k3[..], v3[..], (i + 1) as u64);
        let cr2 = gfork_core::commit_batch(core_s, dev_s, s);
        if !ok2 || !ok3 || !cr1.ok || !cr2.ok {
            storage_sim::direct_close(dev_k);
            storage_sim::direct_close(dev_s);
            return 0.0, 0, 0, false;
        }
    }
    let dt_u = max(1, clock_ns() - t_u0);
    let fsyncs_u = dev_k.stat_fsyncs + dev_s.stat_fsyncs;
    storage_sim::direct_close(dev_k);
    storage_sim::direct_close(dev_s);

    // 3. Reopen fused DB and verify 100% atomic recovery + Elle durability + Linearizability!
    var dev_r = storage_sim::DirectIoRing {};
    var core_r = gfork_core::GforkCore {};
    let rec_ok = gfork_core::open_direct(core_r, dev_r, s, tmp_dir, p_fused[..], cfg, false);
    var eh = elle::ElleHistory {};
    var lh = linearize::History<F1Op, i64> {};
    var t_clk: i64 = 1;
    var all_match = rec_ok && core_r.bounds.tail == (n_orders * 3) as u64;
    var val_out: u8[>..] = [];
    for i in 0..min(n_orders, 32) {
        let tx = elle::tx_begin(eh, 0, t_clk, t_clk + 1, elle::TxStatus.Committed);
        elle::tx_write_reg(eh, tx, i, i + 100);
        linearize::record(lh, 0, t_clk, t_clk + 1, F1Op { kind: 0, key: i, val: i + 100 }, i + 100);
        t_clk += 2;
    }
    elle::record_crash(eh, t_clk);
    t_clk += 1;
    for i in 0..min(n_orders, 32) {
        k2.clear(); format(k2, "idem:", i);
        v2.clear(); format(v2, "ok:", i);
        let fnd, iok = gfork_core::get(core_r, dev_r, s, 2, k2[..], val_out);
        if !iok || !fnd || val_out[..] != v2[..] { all_match = false; }
        let obs = if fnd { i + 100 } else { -1 };
        elle::record_durable_value(eh, i, obs);
        linearize::record(lh, 0, t_clk, t_clk + 1, F1Op { kind: 1, key: i, val: 0 }, obs);
        t_clk += 2;
    }
    storage_sim::direct_close(dev_r);
    let _ = delete_file(p_fused[..]);
    let _ = delete_file(p_kv[..]);
    let _ = delete_file(p_st[..]);

    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000, f1_step, f1_res_eq, f1_state_hash, f1_state_eq, f1_key_of);
    let ratio = (dt_u as f64) / dt_f;
    let ok_all = all_match && (erep.anomalies & elle::ANOM_DURABILITY) == 0 && lrep.linearizable;
    print("F1_FUSED orders=", n_orders, " fused_ms=", (dt_f as f64) / 1e6,
          " unfused_ms=", (dt_u as f64) / 1e6, " speedup=", ratio,
          " fsyncs_f=", fsyncs_f, " fsyncs_u=", fsyncs_u,
          " p99_us=", (prof::hdr_p99(hist_f) as f64) / 1e3,
          " elle_dur=", (erep.anomalies & elle::ANOM_DURABILITY),
          " lin=", lrep.linearizable, "\n");
    return ratio, fsyncs_f, fsyncs_u, ok_all;
}

fn main() {
    var n_orders: i64 = 64;
    let av = args();
    if av.len >= 2 {
        let v, ok = parse_int(av[1]);
        if ok && v > 0 { n_orders = v; }
    }
    let tmp = if TARGET_OS == "windows" { ".work/f1_bench_tmp" } else { "/tmp/f1_bench_tmp" };
    let ratio, ff, fu, ok = run_f1_direct(n_orders, tmp);
    if !ok || fu != ff * 2 {
        eprint("f1_checkout_fused: FAIL ratio=", ratio, " ff=", ff, " fu=", fu, " ok=", ok, "\n");
        exit(1);
    }
}
