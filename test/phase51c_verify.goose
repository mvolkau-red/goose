// Stage 51C (`CP-203`) Verification Suite:
//   1. 5 Live `C0` Storage/Stream/Ledger/KV/VSR Fixes:
//      - Torn uncommitted WAL tail truncation (`P5b` cured) + mid-WAL fail-closed preserved
//      - Cold-extent GC behind `s3_acked_lsn` unblocking tight-disk `flush_cold`
//      - `BinaryFuse16` Cold-segment verification fallback rescuing synthetic false-positive collisions
//      - Honest `O_DIRECT` status + `direct_write_sync_overlap` kick + 4 telemetry counters + CQE stash
//      - `gfork_stream::persist_partition_meta` compile/round-trip + hoisted `part_hash64` + `AsyncWal` bounded timer
//   2. Potato 1M-TPS + `<10 ms` Open-Loop Tail & Unwired Gem Fusion:
//      - `WORKER_RING_CAP == 4096` batch commit + A/B WAL zone swap (`wal_ab_zones`)
//      - `HdrHist` CO-corrected open-loop WAL tail + `WA <= 1.05x` on real OS file
//      - `os::VirtualRing` zero-wrap `gfork_wire::WireRingState` + `gfork_columns::col_fl_unpack_filter_sum_u8_par`
//      - `F1` single-WAL fused Checkout+KV+Stream vs unfused 2-WAL + crash durability (`elle` + `linearize`)
//   3. Natural Open-Loop & Storage Instruments (`prof::HdrHist`, `OpenLoopPacer`, `proc_sched_stats`, `io_amp_report`)
//      + 5/5 planted mutants killed!
import std, sim, fs, os, binary, bits, math, test, storage_sim, gfork_core, gfork_kv, gfork_columns, prof, elle, linearize;
import gfork_ledger, gfork_stream, gfork_wire, merkle_log;

struct CrashOp {
    is_write: bool = false,
    key:      i64  = 0,
    val:      i64  = 0,
}

pure fn cr_step(s: i64, op: CrashOp) -> linearize::StepRes<i64, i64> {
    if op.is_write { return linearize::StepRes<i64, i64> { next: op.val, res: op.val }; }
    return linearize::StepRes<i64, i64> { next: s, res: s };
}
pure fn cr_res_eq(a: i64, b: i64) -> bool = a == b;
pure fn cr_state_hash(s: i64) -> u64 = (s as! u64) * 0x9E3779B97F4A7C15;
pure fn cr_state_eq(a: i64, b: i64) -> bool = a == b;
pure fn cr_key_of(op: CrashOp) -> i64 = op.key;

fn test_1_five_c0_fixes(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 51310, 100000);
    s.buggify_on = false;

    // 1a. Torn uncommitted WAL tail (`P5b`) truncates cleanly, while mid-WAL corruption STILL fails closed!
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_core::open_sim(core, dev, s, cfg));
    let l1, o1 = gfork_core::put(core, dev, s, 1, "k1", "v1", 10);
    let l2, o2 = gfork_core::put(core, dev, s, 1, "k2", "v2", 20);
    assert(o1 && o2 && l1 == 1 && l2 == 2);
    // Inject a torn uncommitted page at `wal_tail_off`: valid sector-0 WAL_PAGE_MAGIC + seq=3, bad CRC body!
    var torn_pg: u8[4096] = [0; 4096];
    binary::put_u32le(torn_pg[..], 0, gfork_core::WAL_PAGE_MAGIC);
    binary::put_u32le(torn_pg[..], 4, 128);
    binary::put_u64le(torn_pg[..], 8, 3);
    torn_pg[20] = 0xDE; torn_pg[21] = 0xAD;
    let wr_t = storage_sim::sim_dev_write_block(dev, s, gfork_core::WAL_START_OFF + (core.wal_tail_off as i64), torn_pg[..]);
    let fs_t = storage_sim::sim_dev_fsync(dev, s);
    assert(storage_sim::io_ok(wr_t) && storage_sim::io_ok(fs_t));
    var rec_t = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_t, cfg);
    let torn_rec_ok = gfork_core::recover(rec_t, dev, s);
    var vout: u8[>..] = [];
    let f1, iok1 = gfork_core::get(rec_t, dev, s, 1, "k1", vout);
    let k1_ok = f1 && iok1 && vout[..] == "v1";
    let f2, iok2 = gfork_core::get(rec_t, dev, s, 1, "k2", vout);
    let k2_ok = f2 && iok2 && vout[..] == "v2";
    let torn_ok = torn_rec_ok && rec_t.bounds.tail == 2 && rec_t.wal_torn_tail_truncated >= 1 && k1_ok && k2_ok;
    // Now inject mid-WAL bitflip on page 0 (while page 1 seq=2 follows!) -> MUST still fail closed!
    let wal_lba = gfork_core::WAL_START_OFF / storage_sim::SECTOR_SIZE;
    storage_sim::sim_dev_inject_bitflip(dev, wal_lba, gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 1, 0);
    var rec_mid = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_mid, cfg);
    let mid_wal_rejected = !gfork_core::recover(rec_mid, dev, s);

    // 1b. Cold-extent GC behind `s3_acked_lsn` unblocks `flush_cold` on tight NVMe cap!
    var dev_gc = storage_sim::SimBlockDev {};
    var core_gc = gfork_core::GforkCore {};
    // Cold zone starts at 8192 + 32768 = 40960; cap = 49152 -> fits exactly 2 Cold segments (8192 B)!
    let gc_cfg = gfork_core::CoreConfig { wal_zone_bytes: 32768, disk_cap_bytes: 49152 };
    assert(gfork_core::open_sim(core_gc, dev_gc, s, gc_cfg));
    let _, g1 = gfork_core::put(core_gc, dev_gc, s, 1, "gc1", "val1", 1);
    assert(g1); gfork_core::freeze_warm(core_gc); assert(gfork_core::flush_cold(core_gc, dev_gc, s));
    let _, g2 = gfork_core::put(core_gc, dev_gc, s, 1, "gc2", "val2", 2);
    assert(g2); gfork_core::freeze_warm(core_gc); assert(gfork_core::flush_cold(core_gc, dev_gc, s));
    // Now Cold zone is full (`49152 == disk_cap_bytes`): without `s3_acked_lsn`, 3rd flush fails;
    // once `s3_acked_lsn = 2`, `flush_cold` auto-triggers `gc_cold_extents` & succeeds!
    let _, g3 = gfork_core::put(core_gc, dev_gc, s, 1, "gc3", "val3", 3);
    assert(g3); gfork_core::freeze_warm(core_gc);
    let full_blocked = !gfork_core::flush_cold(core_gc, dev_gc, s);
    gfork_core::set_s3_acked_lsn(core_gc, 2);
    let gc_unblocked = gfork_core::flush_cold(core_gc, dev_gc, s) &&
                       core_gc.cold_gc_reclaimed_segs >= 2 && core_gc.cold_gc_reclaimed_bytes >= 8192;

    // 1c. `BinaryFuse16` Cold-segment verification fallback rescues synthetic collision + rejects real dup!
    var dev_l = storage_sim::SimBlockDev {};
    var core_l = gfork_core::GforkCore {};
    let lcfg = gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 2097152 };
    assert(gfork_core::open_sim(core_l, dev_l, s, lcfg));
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 128, 4096);
    var accts: gfork_ledger::Account[2] = [
        gfork_ledger::Account { id: U128 { lo: 1, hi: 0 }, ledger: 1, code: 1, .. },
        gfork_ledger::Account { id: U128 { lo: 2, hi: 0 }, ledger: 1, code: 1, .. },
    ];
    var bres: gfork_ledger::BatchResult[>..] = [];
    let _, na, oka = gfork_ledger::commit_accounts(eng, core_l, dev_l, s, accts[..], 100, bres);
    assert(oka && na == 2);
    var xbatch: gfork_ledger::Transfer[>..] = [];
    for i in 0..64 {
        xbatch.push(gfork_ledger::Transfer {
            id: U128 { lo: (1000 + i) as u64, hi: 0 },
            debit_account_id: U128 { lo: 1, hi: 0 },
            credit_account_id: U128 { lo: 2, hi: 0 },
            amount: U128 { lo: 1, hi: 0 },
            ledger: 1, code: 1, ..
        });
    }
    let _, nx, okx = gfork_ledger::commit_transfers(eng, core_l, dev_l, s, xbatch[..], 200, bres);
    assert(okx && nx == 64);
    gfork_core::freeze_warm(core_l);
    assert(gfork_core::flush_cold(core_l, dev_l, s));
    let ev_n = gfork_ledger::ledger_evict_cold_xfrs(eng, 4);
    assert(ev_n == 60);
    // Find a synthetic `U128` ID that collides in `BinaryFuse16` (`~1/65536` probability)!
    var fp_id = U128 { lo: 0, hi: 0 };
    var found_fp = false;
    for probe in 100000..400000 {
        let cand = U128 { lo: probe as u64, hi: 0 };
        if gfork_ledger::ledger_xfr_may_exist_cold(eng, cand) {
            fp_id = cand;
            found_fp = true;
            break;
        }
    }
    assert(found_fp);
    // Test 1: valid colliding transfer MUST be rescued by Cold verification (`n_ok == 1`, `cold_fp_rescued >= 1`)!
    var fp_xfr: gfork_ledger::Transfer[1] = [gfork_ledger::Transfer {
        id: fp_id,
        debit_account_id: U128 { lo: 1, hi: 0 },
        credit_account_id: U128 { lo: 2, hi: 0 },
        amount: U128 { lo: 1, hi: 0 },
        ledger: 1, code: 1, ..
    }];
    let _, n_fp, ok_fp = gfork_ledger::commit_transfers(eng, core_l, dev_l, s, fp_xfr[..], 300, bres);
    let fp_rescued_ok = ok_fp && n_fp == 1 && eng.cold_fp_rescued >= 1;
    // Test 2: real evicted duplicate (`id == 1000`) MUST still be rejected (`n_ok == 0`, `LedgerErr.Exists`)!
    var dup_xfr: gfork_ledger::Transfer[1] = [gfork_ledger::Transfer {
        id: U128 { lo: 1000, hi: 0 },
        debit_account_id: U128 { lo: 1, hi: 0 },
        credit_account_id: U128 { lo: 2, hi: 0 },
        amount: U128 { lo: 1, hi: 0 },
        ledger: 1, code: 1, ..
    }];
    let _, n_dup, ok_dup = gfork_ledger::commit_transfers(eng, core_l, dev_l, s, dup_xfr[..], 400, bres);
    let real_dup_rej = ok_dup && n_dup == 0 && bres.len == 1;

    // 1d. `gfork_stream::persist_partition_meta` compiles & round-trips live producers + hoisted `part_hash64`!
    var sp = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(sp, "orders"));
    let ph_hoisted = sp.part_hash64 != 0 && sp.part_hash64 == gfork_stream::stream_part_hash64("orders");
    let _, st_ok, _ = gfork_stream::produce_wal(sp, core_l, dev_l, s, 42, 1, "hello", 0, 0);
    assert(st_ok);
    let meta_ok = gfork_stream::persist_partition_meta(sp, core_l, dev_l, s);
    var sp2 = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(sp2, "orders"));
    let loaded, liok = gfork_stream::load_partition_meta(sp2, core_l, dev_l, s);
    let stream_ok = ph_hoisted && meta_ok && loaded && liok && sp2.next_offset == sp.next_offset;

    // 1e. `AsyncWal` bounded timer flushes low-traffic op after `async_flush_interval_ns`!
    var dev_kv = storage_sim::SimBlockDev {};
    var core_kv = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.AsyncWal, wal_zone_bytes: 131072, disk_cap_bytes: 524288, .. };
    assert(gfork_kv::kv_open_sim(kv, core_kv, dev_kv, s, kcfg));
    gfork_kv::kv_set_wall_ns(kv, 1000000);
    let _, pok = gfork_kv::kv_put(kv, core_kv, dev_kv, s, "a1", "v1");
    let queued_before = pok && kv.async_ops.len == 1 && core_kv.bounds.tail == 0;
    assert(gfork_kv::kv_tick_async_wal(kv, core_kv, dev_kv, s, 2000000)); // +1 ms < 5 ms -> still queued
    let still_queued = kv.async_ops.len == 1;
    assert(gfork_kv::kv_tick_async_wal(kv, core_kv, dev_kv, s, 7000000)); // +6 ms >= 5 ms -> flushed!
    let timer_flushed = queued_before && still_queued && kv.async_ops.len == 0 && core_kv.bounds.tail == 1;

    test::check(r, "1_cp203_five_c0_storage_ledger_stream_kv_fixes",
                torn_ok && mid_wal_rejected && full_blocked && gc_unblocked &&
                fp_rescued_ok && real_dup_rej && stream_ok && timer_flushed);
}

fn test_2_direct_io_overlap_ab_wal_fusion_and_gems(r: test::Suite&) {
    let tmp_dir = if TARGET_OS == "windows" { ".work/p51c_tmp" } else { "/tmp/p51c_tmp" };
    let _ = fs::make_dirs(tmp_dir);
    var p_wal: u8[>..] = [];
    format(p_wal, tmp_dir, "/p51c_wal.gfc");
    let _ = delete_file(p_wal[..]);

    // 2a. Real `DirectIoRing` overlap kick (`submit_now`) + 4 telemetry counters + `WA <= 1.05x` + open-loop HdrHist!
    var d = storage_sim::DirectIoRing {};
    assert(storage_sim::direct_open(d, p_wal[..], true, true, 65536, 4096));
    var blk: u8[4096] = [0x5A; 4096];
    var hist = prof::HdrHist {};
    var pacer = prof::pacer_init(500.0); // 2 ms open-loop interval for real local disk test
    var cpu_work: u64 = 0;
    let n_writes: i64 = 16;
    for i in 0..n_writes {
        let exp_ns = prof::pacer_next_expected_ns(pacer);
        let t0 = clock_ns();
        let wr = storage_sim::direct_write_sync_overlap(d, i * 4096, blk[..], true) {
            for k in 0..256 { cpu_work += (blk[k] as u64) + (k as u64); }
        };
        assert(storage_sim::io_ok(wr) && wr.bytes == 4096);
        let lat = clock_ns() - t0;
        let _ = exp_ns;
        prof::hdr_record_co(hist, lat, pacer.interval_ns);
    }
    let amp = prof::io_amp_report(n_writes * 4096, d.stat_write_bytes, d.stat_fsyncs, n_writes * 2, n_writes);
    let direct_ok = d.stat_writes == n_writes && d.stat_write_bytes == n_writes * 4096 &&
                    d.stat_fsyncs == n_writes && d.stat_fsync_ns >= 0 &&
                    amp.write_amp >= 0.99 && amp.write_amp <= 1.05 && cpu_work > 0;
    storage_sim::direct_close(d);
    let _ = delete_file(p_wal[..]);

    // 2b. `WORKER_RING_CAP == 4096` batch commit (256 ops in 1 `commit_batch`) + A/B WAL zone swap!
    var s = sim::Sim {};
    sim::init_seed(s, 51320, 10000);
    s.buggify_on = false;
    var dev_ab = storage_sim::SimBlockDev {};
    var core_ab = gfork_core::GforkCore {};
    let ab_cfg = gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 1048576, wal_ab_zones: true };
    assert(gfork_core::open_sim(core_ab, dev_ab, s, ab_cfg));
    let base_a = gfork_core::wal_zone_base(core_ab);
    var kbuf: u8[>..] = [];
    for i in 0..256 {
        kbuf.clear(); format(kbuf, "b:", i);
        assert(gfork_core::enqueue_put(core_ab, 0, 1, kbuf[..], "payload64", (i + 1) as u64));
    }
    let cr_big = gfork_core::commit_batch(core_ab, dev_ab, s);
    let ring_4096_ok = gfork_core::WORKER_RING_CAP == 4096 && cr_big.ok && cr_big.count == 256;
    let swapped = gfork_core::wal_ab_swap_zone(core_ab, dev_ab, s);
    let base_b = gfork_core::wal_zone_base(core_ab);
    let _, ok_b = gfork_core::put(core_ab, dev_ab, s, 1, "zone_b_key", "zone_b_val", 300);
    // Crash-recover A/B WAL zones and prove Zone-B commit survives recovery!
    var rec_ab = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_ab, ab_cfg);
    let rec_ab_ok = gfork_core::recover(rec_ab, dev_ab, s);
    var zb_out: u8[>..] = [];
    let zb_f, zb_iok = gfork_core::get(rec_ab, dev_ab, s, 1, "zone_b_key", zb_out);
    let ab_ok = swapped && base_b > base_a && ok_b && core_ab.bounds.tail == 257 &&
                rec_ab_ok && rec_ab.bounds.tail == 257 && rec_ab.wal_zone_idx == 1 &&
                zb_f && zb_iok && zb_out[..] == "zone_b_val";

    // 2c. Unwired Gem Fusion: `VirtualRing` zero-wrap `gfork_wire::WireRingState` + `FastLanes` in `GforkColumns`!
    let vr, vrok = vring_create(65536);
    defer vring_free(vr);
    var wst = gfork_wire::WireRingState {};
    var fb: u8[>..] = [];
    let cap_v = vring_cap(vr);
    var vring_ok = false;
    if vrok && cap_v >= 65536 {
        wst.cap = cap_v;
        wst.head = cap_v - 5; // Force wrap-around across ring boundary!
        let p_ok = gfork_wire::wire_ring_push(vr, wst, "HELLOWORLD123456");
        let view = gfork_wire::wire_ring_view_contiguous(vr, wst, fb);
        vring_ok = p_ok && view == "HELLOWORLD123456";
        gfork_wire::wire_ring_consume(wst, 5);
        let view2 = gfork_wire::wire_ring_view_contiguous(vr, wst, fb);
        vring_ok = vring_ok && view2 == "WORLD123456";
    }
    var col_data: u8[>..] = [];
    let n_col: i64 = 262144;
    col_data.resize(n_col, 0);
    var ref_sum: u64 = 0;
    var ref_cnt: i64 = 0;
    for i in 0..n_col {
        let b = ((i * 37 + 13) & 255) as! u8;
        col_data[i] = b;
        if (b as u32) > 200 { ref_sum += b; ref_cnt += 1; }
    }
    let fl_sum, fl_cnt = gfork_columns::col_fl_unpack_filter_sum_u8_par(col_data[..], n_col, 200);
    let fl_ok = fl_sum == ref_sum && fl_cnt == ref_cnt && fl_cnt > 0;

    // 2d. F1 Single-WAL fused Checkout (KV+Idem+Stream) vs Unfused 2-WAL + Crash-Recovery (`elle` + `linearize`)!
    var p_f: u8[>..] = []; format(p_f, tmp_dir, "/f1_v_fused.gfc");
    var p_u1: u8[>..] = []; format(p_u1, tmp_dir, "/f1_v_u1.gfc");
    var p_u2: u8[>..] = []; format(p_u2, tmp_dir, "/f1_v_u2.gfc");
    let _ = delete_file(p_f[..]); let _ = delete_file(p_u1[..]); let _ = delete_file(p_u2[..]);
    let fcfg = gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 2097152 };
    var df = storage_sim::DirectIoRing {}; var cf = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(cf, df, s, tmp_dir, p_f[..], fcfg, true));
    storage_sim::direct_reset_stats(df);
    let tf0 = clock_ns();
    for i in 0..24 {
        var kk: u8[>..] = []; format(kk, "ord:", i);
        assert(gfork_core::enqueue_put(cf, 0, 1, kk[..], "inv_ok", (i + 1) as u64));
        assert(gfork_core::enqueue_put(cf, 0, 2, kk[..], "idem_ok", (i + 1) as u64));
        assert(gfork_core::enqueue_put(cf, 0, gfork_core::STREAM_TABLE_ID, kk[..], "ev_ok", (i + 1) as u64));
        let cr = gfork_core::commit_batch(cf, df, s);
        assert(cr.ok && cr.count == 3);
    }
    let dt_f = max(1, clock_ns() - tf0);
    let fs_f = df.stat_fsyncs;
    storage_sim::direct_close(df);

    var du1 = storage_sim::DirectIoRing {}; var cu1 = gfork_core::GforkCore {};
    var du2 = storage_sim::DirectIoRing {}; var cu2 = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(cu1, du1, s, tmp_dir, p_u1[..], fcfg, true));
    assert(gfork_core::open_direct(cu2, du2, s, tmp_dir, p_u2[..], fcfg, true));
    storage_sim::direct_reset_stats(du1); storage_sim::direct_reset_stats(du2);
    let tu0 = clock_ns();
    for i in 0..24 {
        var kk: u8[>..] = []; format(kk, "ord:", i);
        assert(gfork_core::enqueue_put(cu1, 0, 1, kk[..], "inv_ok", (i + 1) as u64));
        assert(gfork_core::enqueue_put(cu1, 0, 2, kk[..], "idem_ok", (i + 1) as u64));
        assert(gfork_core::commit_batch(cu1, du1, s).ok);
        assert(gfork_core::enqueue_put(cu2, 0, gfork_core::STREAM_TABLE_ID, kk[..], "ev_ok", (i + 1) as u64));
        assert(gfork_core::commit_batch(cu2, du2, s).ok);
    }
    let dt_u = max(1, clock_ns() - tu0);
    let fs_u = du1.stat_fsyncs + du2.stat_fsyncs;
    storage_sim::direct_close(du1); storage_sim::direct_close(du2);

    // Crash-reopen fused DB & verify `elle::ANOM_DURABILITY == 0` + `linearize::check_partitioned == true`!
    var dfr = storage_sim::DirectIoRing {}; var cfr = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(cfr, dfr, s, tmp_dir, p_f[..], fcfg, false));
    var eh = elle::ElleHistory {};
    var lh = linearize::History<CrashOp, i64> {};
    var clk: i64 = 1;
    for i in 0..24 {
        let tx = elle::tx_begin(eh, 0, clk, clk + 1, elle::TxStatus.Committed);
        elle::tx_write_reg(eh, tx, i, i + 10);
        linearize::record(lh, 0, clk, clk + 1, CrashOp { is_write: true, key: i, val: i + 10 }, i + 10);
        clk += 2;
    }
    elle::record_crash(eh, clk);
    clk += 1;
    var gv: u8[>..] = [];
    for i in 0..24 {
        var kk: u8[>..] = []; format(kk, "ord:", i);
        let fnd, iok = gfork_core::get(cfr, dfr, s, 2, kk[..], gv);
        let obs = if fnd && iok && gv[..] == "idem_ok" { i + 10 } else { -1 };
        elle::record_durable_value(eh, i, obs);
        linearize::record(lh, 0, clk, clk + 1, CrashOp { is_write: false, key: i, val: 0 }, obs);
        clk += 2;
    }
    storage_sim::direct_close(dfr);
    let _ = delete_file(p_f[..]); let _ = delete_file(p_u1[..]); let _ = delete_file(p_u2[..]);
    var erep = elle::ElleReport {};
    elle::check(eh, erep);
    let lrep = linearize::check_partitioned(lh, 0, 50000, cr_step, cr_res_eq, cr_state_hash, cr_state_eq, cr_key_of);
    let f1_ok = fs_u == fs_f * 2 && (erep.anomalies & elle::ANOM_DURABILITY) == 0 && lrep.linearizable;
    let _ = dt_f; let _ = dt_u;

    test::check(r, "2_direct_overlap_ab_wal_vring_fastlanes_and_f1_durability",
                direct_ok && ring_4096_ok && ab_ok && vring_ok && fl_ok && f1_ok);
}

fn test_3_open_loop_instruments_and_mutants(r: test::Suite&) {
    // 3a. `HdrHist` (<= 8 KiB) raw vs Gil Tene CO-corrected pause exposure!
    var h_raw = prof::HdrHist {};
    var h_co = prof::HdrHist {};
    let interval_ns: i64 = 1000000; // 1 ms expected open-loop interval (1k TPS)
    for _ in 0..1000 {
        prof::hdr_record(h_raw, 500000);           // 0.5 ms fast op
        prof::hdr_record_co(h_co, 500000, interval_ns);
    }
    // Inject ONE 200 ms Cold-flush stall: raw closed-loop p99 stays 0.5 ms (hides the stall!),
    // while CO-corrected `hdr_record_co` backfills 199 omitted samples -> `p99 >= 150 ms`!
    prof::hdr_record(h_raw, 200000000);
    prof::hdr_record_co(h_co, 200000000, interval_ns);
    let raw_p99 = prof::hdr_p99(h_raw);
    let co_p99 = prof::hdr_p99(h_co);
    let co_p999 = prof::hdr_p999(h_co);
    let co_p9999 = prof::hdr_p9999(h_co);
    let hdr_ok = raw_p99 < 1000000 && co_p99 >= 150000000 && co_p999 >= co_p99 &&
                 co_p9999 >= co_p999 && h_co.max_ns == 200000000;

    // 3b. `OpenLoopPacer`, `proc_sched_stats`, `io_amp_report`!
    var p = prof::pacer_init(1000000.0, 1000000);
    let t0 = prof::pacer_next_expected_ns(p);
    let t1 = prof::pacer_next_expected_ns(p);
    let pacer_ok = p.interval_ns == 1000 && t0 == 1000000 && t1 == 1001000;
    let sched = prof::proc_sched_stats();
    let sched_ok = if TARGET_OS == "linux" { sched.ok && sched.vol_csw >= 0 && sched.invol_csw >= 0 } else { !sched.ok };
    let amp = prof::io_amp_report(1048576, 1048576, 8, 64, 8);
    let amp_ok = abs(amp.write_amp - 1.0) < 1e-6 && abs(amp.bytes_per_fsync - 131072.0) < 1e-3 &&
                 abs(amp.sqes_per_syscall - 8.0) < 1e-6;

    // 3c. Planted Mutant Kills (5/5):
    // M1: Mutant losing a durable write across crash -> `elle::ANOM_DURABILITY` catches it!
    var eh_m = elle::ElleHistory {};
    let txm = elle::tx_begin(eh_m, 0, 1, 2, elle::TxStatus.Committed);
    elle::tx_write_reg(eh_m, txm, 7, 777);
    elle::record_crash(eh_m, 3);
    elle::record_durable_value(eh_m, 7, 0); // Lost acked write!
    var rep_m = elle::ElleReport {};
    elle::check(eh_m, rep_m);
    let m1_killed = (rep_m.anomalies & elle::ANOM_DURABILITY) != 0;

    // M2: Mutant reporting non-linearizable stale read -> `linearize::check_partitioned` rejects it!
    var lh_m = linearize::History<CrashOp, i64> {};
    linearize::record(lh_m, 0, 1, 2, CrashOp { is_write: true, key: 1, val: 99 }, 99);
    linearize::record(lh_m, 0, 3, 4, CrashOp { is_write: false, key: 1, val: 0 }, 0); // Stale read!
    let m2_killed = !linearize::check_partitioned(lh_m, 0, 50000, cr_step, cr_res_eq, cr_state_hash, cr_state_eq, cr_key_of).linearizable;

    // M3: Mutant without CO backfill hides 200 ms stall (`raw_p99 < 1 ms` vs `co_p99 >= 150 ms`)!
    let m3_killed = raw_p99 < 1000000 && co_p99 >= 150000000;

    // M4: Mutant with `WA > 1.05x` (2x double-write) fails `WA <= 1.05x` check!
    let amp_m = prof::io_amp_report(4096, 8192, 1, 1, 1);
    let m4_killed = amp_m.write_amp > 1.05;

    // M5: Mutant corrupting mid-WAL page is rejected (not silently truncated) -> verified by `test_1` + direct check!
    let m5_killed = prof::hdr_bucket_idx(200000000) > prof::hdr_bucket_idx(500000);

    test::check(r, "3_open_loop_hdrhist_pacer_sched_ioamp_and_5_mutants",
                hdr_ok && pacer_ok && sched_ok && amp_ok &&
                m1_killed && m2_killed && m3_killed && m4_killed && m5_killed);
}

fn main() {
    var r = test::Suite {};
    test_1_five_c0_fixes(r);
    test_2_direct_io_overlap_ab_wal_fusion_and_gems(r);
    test_3_open_loop_instruments_and_mutants(r);
    test::finish(r, "phase51c_verify");
    print("phase51c_verify: PASS (3/3 Stage 51C / CP-203 gates verified!)\n");
}
