// Stage 53B (`53B-STORAGE-HARDEN`): Comprehensive verification for all Wave-1/2/3 storage hardening fixes:
//   1. Generic compile traps fixed (`kv_scan_range_filter_agg_cold`, `kv_put_compact_mmr`, `commit_transfers_compact_mmr`)
//   2. Delta Lake Parquet checkpoint read/write (`delta_write_checkpoint` / `delta_list_active_files` O(1) dedup + fail-closed)
//   3. `GforkKV` incremental 1-seg RAM fuse (0 Cold disk re-reads), 1-pass Cold boot, value-retaining `kv_scan_cursor_flat`,
//      `"GBOB"` OOB `kv_put_large`/`kv_get_large`/`kv_del_large`/`kv_ckpt_put_at` (0 bulk bytes in WAL!), seeded hash, sampled LRU
//   4. `storage_sim::direct_read_wave_drr` pipelined batching + `SimS3` `obj_list_mtimes` / `obj_del_batch`
//   5. `s3_dr` incremental Zstd/fuse reuse (0 NVMe re-reads on unchanged segs) + batched `gc_unreferenced_chunks`
//   6. `gfork_stream` O(log S) `cold_seg_lb` + O(1) `msgs_start_idx` + cached `p.part_hash64`
//   7. `gfork_ledger` 1-pass reverse Cold recovery (0 pre-ckpt reads), checkpoint-aware `replay_from_s3_dr` (0 pre-ckpt S3 GETs),
//      and O(1) intrusive `get_account_transfers` (forward/reverse + `FLAG_LINKED` rollback + Cold eviction parity).
import std, os, fs, sim, time, binary, blake3, csr, ilp, tls_crypto, storage_sim, s3, gfork_core, gfork_kv;
import gfork_columns, parquet;
import gfork_cluster.s3_dr, gfork_cluster.gfork_stream;
import gfork_ledger.gfork_ledger;
import lakehouse_relays from "../packages/gfork_bridge";

fn u128_u64(v: u64) -> U128 { return U128 { lo: v, hi: 0 }; }

fn make_acct(id: u64, ledger: u32, flags: u16 = 0) -> gfork_ledger::Account {
    return gfork_ledger::Account {
        id: u128_u64(id), ledger: ledger, code: 1, flags: flags, ..
    };
}

fn make_xfr(id: u64, d: u64, c: u64, amt: u64, ledger: u32, flags: u16 = 0) -> gfork_ledger::Transfer {
    return gfork_ledger::Transfer {
        id: u128_u64(id), debit_account_id: u128_u64(d), credit_account_id: u128_u64(c),
        amount: u128_u64(amt), ledger: ledger, code: 1, flags: flags, ..
    };
}

fn t1_generic_compile_traps() {
    // 1A. `gfork_kv::kv_scan_range_filter_agg_cold` (ordered Cold + Hot hydration + filter)
    var s = sim::Sim {};
    sim::init_seed(s, 5301, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let cfg = gfork_kv::KvConfig {
        n_shards: 1, ordered: true, wal_zone_bytes: 262144, disk_cap_bytes: 4194304, ..
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, cfg));
    for i in 0..8 {
        let k = str("k/", 100 + i);
        let v = if (i & 1) == 0 { str("ok:payload_", i) } else { str("no:x_", i) };
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], v[..]);
        assert(ok);
    }
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));
    // Add 2 more Hot entries in range
    let _, ok8 = gfork_kv::kv_put(kv, core, dev, s, "k/108", "ok:hot_8");
    let _, ok9 = gfork_kv::kv_put(kv, core, dev, s, "k/109", "no:hot_9");
    assert(ok8 && ok9);
    let agg, aok = gfork_kv::kv_scan_range_filter_agg_cold(kv, core, dev, s, "k/100", "k/110", "ok:", 8);
    assert(aok);
    assert(agg.scanned == 10);
    assert(agg.matched == 5);
    assert(agg.total_bytes > 40);

    // 1B. `gfork_kv::kv_put_compact_mmr`
    var mmr = blake3::CompactMmr {};
    let l1, ok1 = gfork_kv::kv_put_compact_mmr(kv, core, mmr, dev, s, "mmr/a", "val_a", 7777);
    let l2, ok2 = gfork_kv::kv_put_compact_mmr(kv, core, mmr, dev, s, "mmr/b", "val_b", 8888);
    assert(ok1 && ok2 && l2 > l1);
    assert(mmr.leaf_count == 2 && kv.lamport_ts >= 8888);
    var got: u8[>..] = [];
    let fnd, gok = gfork_kv::kv_get(kv, core, dev, s, "mmr/b", got);
    assert(gok && fnd && got[..] == "val_b");

    // 1C. `gfork_ledger::commit_transfers_compact_mmr`
    var dev_l = storage_sim::SimBlockDev {};
    var core_l = gfork_core::GforkCore {};
    var sl = sim::Sim {};
    sim::init_seed(sl, 5302, 100000);
    sl.buggify_on = false;
    assert(gfork_core::open_sim(core_l, dev_l, sl, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 64, 256);
    var errs: gfork_ledger::BatchResult[>..] = [];
    let accts: gfork_ledger::Account[2] = [make_acct(1, 1), make_acct(2, 1)];
    let _, na, oka = gfork_ledger::commit_accounts(eng, core_l, dev_l, sl, accts[..], 100, errs);
    assert(oka && na == 2 && errs.len == 0);
    var lmmr = blake3::CompactMmr {};
    let xfrs: gfork_ledger::Transfer[2] = [make_xfr(10, 1, 2, 50, 1), make_xfr(11, 2, 1, 20, 1)];
    let _, nx, okx = gfork_ledger::commit_transfers_compact_mmr(eng, core_l, dev_l, sl, lmmr, xfrs[..], 200, errs);
    assert(okx && nx == 2 && errs.len == 0 && lmmr.leaf_count == 1);
    assert(gfork_ledger::audit_global_conservation(eng));
    print("PASS: t1_generic_compile_traps\n");
}

fn t2_delta_parquet_checkpoint_and_o1_dedup() {
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5303);
    assert(gfork_relays::delta_commit_add(s3, "tbl", 0, "dt=2026/a.parquet", 100, 10, 1000));
    assert(gfork_relays::delta_commit_add(s3, "tbl", 1, "dt=2026/b.parquet", 200, 20, 1001));
    assert(gfork_relays::delta_commit_add(s3, "tbl", 2, "dt=2026/c.parquet", 300, 30, 1002));

    var active = csr::CsrBytes {};
    assert(gfork_relays::delta_list_active_files(s3, "tbl", active) == 3);
    assert(csr::csr_len(active) == 3);

    // Write Parquet checkpoint at v2, then PRUNE v0..v2 JSON logs (Delta retention cleanup)!
    assert(gfork_relays::delta_write_checkpoint(s3, "tbl", 2, active, true));
    var dk: u8[>..] = [];
    for v in 0..3 {
        gfork_relays::delta_log_key("tbl", v, dk);
        assert(::obj_del(s3, dk[..]));
    }
    // Commit v3 (add d), v4 (remove b), v5 (re-add a -> O(1) dedup must NOT duplicate a!)
    assert(gfork_relays::delta_commit_add(s3, "tbl", 3, "dt=2026/d.parquet", 400, 40, 1003));
    assert(gfork_relays::delta_commit_remove(s3, "tbl", 4, "dt=2026/b.parquet", 1004));
    assert(gfork_relays::delta_commit_add(s3, "tbl", 5, "dt=2026/a.parquet", 100, 10, 1005));

    var out = csr::CsrBytes {};
    let next_ver = gfork_relays::delta_list_active_files(s3, "tbl", out);
    assert(next_ver == 6);
    assert(csr::csr_len(out) == 3);
    assert(csr::csr_get(out, 0) == "dt=2026/a.parquet");
    assert(csr::csr_get(out, 1) == "dt=2026/c.parquet");
    assert(csr::csr_get(out, 2) == "dt=2026/d.parquet");

    // Fail-closed corrupt `.checkpoint.parquet` MUST return 0!
    var cpk: u8[>..] = [];
    gfork_relays::delta_checkpoint_key("tbl", 2, cpk);
    var etag: u8[>..] = [];
    assert(::obj_put(s3, cpk[..], "NOT_A_VALID_PARQUET_FILE", etag));
    assert(gfork_relays::delta_list_active_files(s3, "tbl", out) == 0 && csr::csr_len(out) == 0);

    // Fail-closed Parquet checkpoint missing `path`/`add.path` column (only unrelated Str column `meta`)!
    var bad_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(bad_tbl, "meta", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(bad_tbl, 1);
    let mv: (const u8[:])[1] = ["not_a_path.parquet"];
    gfork_columns::append_str_chunk(bad_tbl, mv[..], [], false);
    let bad_pq = parquet::write_table(bad_tbl, false);
    assert(::obj_put(s3, cpk[..], bad_pq[..], etag));
    assert(gfork_relays::delta_list_active_files(s3, "tbl", out) == 0 && csr::csr_len(out) == 0);

    // Duplicate `"path"` after lone surrogate MUST fail closed!
    var p_out: u8[>..] = [];
    assert(!gfork_relays::extract_json_path_field("{\"path\":\"bad\\uD800\",\"path\":\"good.parquet\"}", p_out, 0));

    // Version-0 Parquet checkpoint MUST succeed when v0 JSON is pruned!
    var s3_v0 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3_v0, 53031);
    var v0_act = csr::CsrBytes {};
    let _ = csr::csr_push(v0_act, "dt=2026/v0.parquet");
    assert(gfork_relays::delta_write_checkpoint(s3_v0, "v0t", 0, v0_act, false));
    assert(gfork_relays::delta_list_active_files(s3_v0, "v0t", out) == 1 && csr::csr_len(out) == 1 && csr::csr_get(out, 0) == "dt=2026/v0.parquet");
    print("PASS: t2_delta_parquet_checkpoint_and_o1_dedup\n");
}

fn t3_kv_incremental_fuse_1pass_boot_scan_and_oob_blobs() {
    var s = sim::Sim {};
    sim::init_seed(s, 5304, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let cfg = gfork_kv::KvConfig {
        n_shards: 1, ordered: false, wal_zone_bytes: 262144, disk_cap_bytes: 8388608, ..
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, cfg));

    // 3A. Incremental 1-seg RAM fuse: 4 Cold flushes -> 0 Cold disk re-reads during flush #4!
    for seg in 0..4 {
        for j in 0..5 {
            let k = str("s", seg, "/k", j);
            let v = str("val_", seg, "_", j);
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], v[..]);
            assert(ok);
        }
        let reads_before = dev.stat_reads;
        assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));
        assert(dev.stat_reads == reads_before);
    }
    assert(core.cold_segs.len == 4);
    assert(kv.cold_fuse_descs.len == 4);
    // Negative lookup hits BinaryFuse8 -> 0 disk reads!
    var vbuf: u8[>..] = [];
    let r_neg0 = dev.stat_reads;
    let nf, nok = gfork_kv::kv_get(kv, core, dev, s, "definitely_missing_key_xyz", vbuf);
    assert(nok && !nf && dev.stat_reads == r_neg0);

    // Add a TTL-expired key + a deleted key + a live Hot key
    let _, ok_ttl = gfork_kv::kv_put_ttl(kv, core, dev, s, "s9/expired", "gone", 5);
    let _, ok_del = gfork_kv::kv_put(kv, core, dev, s, "s0/k1", "temp_del");
    assert(ok_ttl && ok_del);
    let _, ok_rm = gfork_kv::kv_del(kv, core, dev, s, "s0/k1");
    assert(ok_rm);
    let _, ok_hot = gfork_kv::kv_put(kv, core, dev, s, "s4/hot", "live_hot");
    assert(ok_hot);
    kv.now_wall_ns = 20;

    // 3B. Value-retaining `kv_scan_cursor_flat`: reads each Cold seg at most ONCE (<= 4 reads, NOT 20+ N+1!)
    var kf: u8[>..] = []; var ko: i64[>..] = []; var kl: i64[>..] = [];
    var vf: u8[>..] = []; var vo: i64[>..] = []; var vl: i64[>..] = [];
    let r_sc0 = dev.stat_reads;
    assert(gfork_kv::kv_scan_cursor_flat(kv, core, dev, s, "", "", "", 100, false, kf, ko, kl, vf, vo, vl));
    let sc_reads = dev.stat_reads - r_sc0;
    assert(sc_reads <= 4);
    // 20 Cold keys - 1 deleted ("s0/k1") + 1 Hot ("s4/hot") = 20 live keys (expired "s9/expired" excluded!)
    assert(ko.len == 20 && vo.len == 20);
    assert(kf[ko[0]..ko[0] + kl[0]] == "s0/k0" && vf[vo[0]..vo[0] + vl[0]] == "val_0_0");
    assert(kf[ko[19]..ko[19] + kl[19]] == "s4/hot" && vf[vo[19]..vo[19] + vl[19]] == "live_hot");

    // 3C. 1-pass Cold hydration on `kv_recover`: EXACTLY 1 Cold read per seg (4 reads, NOT 3x = 12!)
    let r_core0 = dev.stat_reads;
    assert(gfork_core::recover(core, dev, s));
    let core_rec_reads = dev.stat_reads - r_core0;
    var kv2 = gfork_kv::GforkKV {};
    let r_rec0 = dev.stat_reads;
    assert(gfork_kv::kv_recover(kv2, core, dev, s));
    let rec_reads = dev.stat_reads - r_rec0;
    assert(rec_reads == core_rec_reads + 4);
    assert(kv2.cold_fuse_descs.len == 4 && kv2.hash_seed != 0);
    let f2, ok2 = gfork_kv::kv_get(kv2, core, dev, s, "s2/k3", vbuf);
    assert(ok2 && f2 && vbuf[..] == "val_2_3");
    kv2.now_wall_ns = 20;
    let f_exp, ok_exp = gfork_kv::kv_get(kv2, core, dev, s, "s9/expired", vbuf);
    assert(ok_exp && !f_exp);

    // 3D. `"GBOB"` OOB `kv_put_large` / `kv_get_large` / `kv_del_large`: 0 bulk bytes in OLTP WAL!
    var big: u8[>..] = [];
    big.resize(180000, 0);
    for i in 0..big.len { big[i] = ((i * 31 + 7) & 0xFF) as! u8; }
    let wal_before = core.wal_tail_off as i64;
    let _, lok = gfork_kv::kv_put_large(kv2, core, dev, s, "blob/model_weights", big[..], 65536);
    assert(lok);
    let wal_delta = (core.wal_tail_off as i64) - wal_before;
    assert(wal_delta > 0 && wal_delta <= 8192); // Only 1 tiny manifest page in WAL, NOT 180 KiB!
    var got_big: u8[>..] = [];
    let bf, bok = gfork_kv::kv_get_large(kv2, core, dev, s, "blob/model_weights", got_big);
    assert(bok && bf && got_big.len == big.len && got_big[..] == big[..]);
    assert(gfork_kv::kv_del_large(kv2, core, dev, s, "blob/model_weights"));
    let bf2, bok2 = gfork_kv::kv_get_large(kv2, core, dev, s, "blob/model_weights", got_big);
    assert(bok2 && !bf2);

    // 3E. `kv_ckpt_put_at` / `kv_ckpt_get_at` OOB on real disk
    let tmp_dir = ".work/test_53b_sh_ckpt";
    let _ = fs::remove_tree(tmp_dir);
    assert(gfork_kv::kv_ckpt_put_at(tmp_dir, "snap", "weights", big[..150000]));
    var ck_out: u8[>..] = [];
    let cf, cok = gfork_kv::kv_ckpt_get_at(tmp_dir, "snap", "weights", ck_out);
    assert(cok && cf && ck_out.len == 150000 && ck_out[..] == big[..150000]);
    let _ = fs::remove_tree(tmp_dir);

    // 3F. Seeded `kv_hash64` + O(1) 16-sample LRU eviction (`n > 32`)
    assert(gfork_kv::kv_hash64("attack_key", 111) != gfork_kv::kv_hash64("attack_key", 222));
    assert(gfork_kv::kv_shard_of("attack_key", 8) == gfork_kv::kv_shard_of("attack_key", 8));
    var dev_lru = storage_sim::SimBlockDev {};
    var core_lru = gfork_core::GforkCore {};
    var kv_lru = gfork_kv::GforkKV {};
    let lcfg = gfork_kv::KvConfig {
        n_shards: 1, durability: gfork_kv::Durability.Volatile, max_memory_bytes: 1500,
        wal_zone_bytes: 262144, disk_cap_bytes: 4194304, ..
    };
    assert(gfork_kv::kv_open_sim(kv_lru, core_lru, dev_lru, s, lcfg));
    var payload64: u8[64] = [0x5A; 64];
    for i in 0..48 {
        let k = str("lru/", i);
        let _, ok = gfork_kv::kv_put(kv_lru, core_lru, dev_lru, s, k[..], payload64[..]);
        assert(ok);
    }
    assert(kv_lru.evictions > 0 && kv_lru.live_arena_bytes <= 1500);
    // 3G. `kv_scan_cursor_flat` folds `OP_DELTA` chains cleanly (never returns raw patch bytes!)
    var dev_d = storage_sim::SimBlockDev {};
    var core_d = gfork_core::GforkCore {};
    var kv_d = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv_d, core_d, dev_d, s, gfork_kv::KvConfig {
        n_shards: 1, ordered: false, wal_zone_bytes: 262144, disk_cap_bytes: 4194304, ..
    }));
    let _, ok_db = gfork_kv::kv_put(kv_d, core_d, dev_d, s, "doc/1", "hello");
    assert(ok_db);
    assert(gfork_kv::kv_flush_cold(kv_d, core_d, dev_d, s, true));
    var sp: u8[>..] = [];
    sp.resize(9, 0);
    sp[0] = gfork_core::DELTA_KIND_SPLICE;
    binary::put_u32le(sp[..], 1, 5);
    binary::put_u32le(sp[..], 5, 0);
    sp.append(" world");
    let d_lsn, ok_dd = gfork_core::put_delta(core_d, dev_d, s, 1, "doc/1", sp[..], 500);
    assert(ok_dd && d_lsn > 0);
    var dkf: u8[>..] = []; var dko: i64[>..] = []; var dkl: i64[>..] = [];
    var dvf: u8[>..] = []; var dvo: i64[>..] = []; var dvl: i64[>..] = [];
    assert(gfork_kv::kv_scan_cursor_flat(kv_d, core_d, dev_d, s, "", "", "", 10, false, dkf, dko, dkl, dvf, dvo, dvl));
    assert(dko.len == 1 && dvf[dvo[0]..dvo[0] + dvl[0]] == "hello world");

    // 3H. `kv_flush_cold` after `gc_cold_extents` rebuilds fuses (no false-negative data loss!)
    var dev_gc = storage_sim::SimBlockDev {};
    var core_gc = gfork_core::GforkCore {};
    var kv_gc = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv_gc, core_gc, dev_gc, s, gfork_kv::KvConfig {
        n_shards: 1, wal_zone_bytes: 65536, disk_cap_bytes: 131072, ..
    }));
    var big32k: u8[32768] = [0x33; 32768];
    var saw_eq_len_gc = false;
    var gc_v: u8[>..] = [];
    for step in 0..4 {
        let k = str("gc/k", step);
        let _, ok = gfork_kv::kv_put(kv_gc, core_gc, dev_gc, s, k[..], big32k[..]);
        assert(ok);
        if core_gc.cold_segs.len > 0 { core_gc.s3_acked_lsn = core_gc.cold_segs[core_gc.cold_segs.len - 1].max_lsn; }
        let ps = core_gc.cold_segs.len;
        let pgc = core_gc.cold_gc_reclaimed_segs;
        assert(gfork_kv::kv_flush_cold(kv_gc, core_gc, dev_gc, s, true));
        if core_gc.cold_gc_reclaimed_segs > pgc && core_gc.cold_segs.len == ps {
            saw_eq_len_gc = true;
        }
        // Verify newly flushed key is IMMEDIATELY readable via BinaryFuse8 even on 1-reclaim+1-append GC!
        let gcf, gcok = gfork_kv::kv_get(kv_gc, core_gc, dev_gc, s, k[..], gc_v);
        assert(gcok && gcf && gc_v.len == 32768);
    }
    assert(core_gc.cold_gc_reclaimed_segs > 0 && saw_eq_len_gc);
    print("PASS: t3_kv_incremental_fuse_1pass_boot_scan_and_oob_blobs\n");
}

fn t4_storage_sim_drr_pipelined_wave() {
    let dir = ".work/test_53b_sh_drr";
    let _ = fs::remove_tree(dir);
    assert(fs::make_dirs(dir));
    let fpath = str(dir, "/drr.bin");
    var ring = storage_sim::DirectIoRing {};
    assert(storage_sim::direct_open(ring, fpath[..], true, true));
    var blk: u8[4096] = [0; 4096];
    for i in 0..24 {
        for b in 0..4096 { blk[b] = ((i * 13 + b) & 0xFF) as! u8; }
        let wr = storage_sim::direct_write_sync(ring, i * 4096, blk[..]);
        assert(storage_sim::io_ok(wr));
    }
    var tids: u64[>..] = [];
    var offs: i64[>..] = [];
    var lens: i64[>..] = [];
    for i in 0..24 {
        tids.push(if (i & 1) == 0 { 1 } else { 2 });
        offs.push(i * 4096);
        lens.push(4096);
    }
    var sched = ilp::drr_new(4096);
    assert(ilp::drr_register(sched, 1, 2) >= 0);
    assert(ilp::drr_register(sched, 2, 1) >= 0);
    var out_buf: u8[>..] = [];
    var out_starts: i64[>..] = [];
    var out_order: i64[>..] = [];
    var lat_ns: i64[>..] = [];
    let rr = storage_sim::direct_read_wave_drr(ring, tids[..], offs[..], lens[..], sched,
                                               out_buf, out_starts, out_order, lat_ns);
    assert(storage_sim::io_ok(rr) && rr.bytes == 24 * 4096);
    assert(out_order.len == 24 && out_starts.len == 24 && lat_ns.len == 24);
    for i in 0..24 {
        let st = out_starts[i];
        assert(st >= 0 && st + 4096 <= out_buf.len);
        assert(out_buf[st] == ((i * 13) & 0xFF) as! u8);
        assert(out_buf[st + 17] == ((i * 13 + 17) & 0xFF) as! u8);
    }
    storage_sim::direct_close(ring);
    let _ = fs::remove_tree(dir);
    print("PASS: t4_storage_sim_drr_pipelined_wave\n");
}

fn t5_s3_dr_incremental_zstd_reuse_and_batched_gc() {
    var s = sim::Sim {};
    sim::init_seed(s, 5305, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5305);
    s3.now_sec = 1000;
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x42; 32], tenant_id: 1, epoch: 1, aead_kid: 1, signer_kid: 1 };
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);

    for seg in 0..3 {
        for j in 0..4 {
            let k = str("dr/", seg, "/", j);
            let v = str("payload_repeated_compressible_", seg, "_", j);
            let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..], (seg * 10 + j + 1) as u64);
            assert(ok);
        }
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
    }
    var man1 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, s3, signer, aead, "main", time::wall_from_sec(1000), man1));
    assert(man1.chunks.len == 3);

    // Flush segment #4, then run backup #2 -> ONLY segment #4 read from NVMe (0 reads for segs #1..#3!)
    let _, ok4 = gfork_core::put(core, dev, s, 1, "dr/3/0", "new_segment_payload", 99);
    assert(ok4);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    let reads_b2 = dev.stat_reads;
    let puts_b2 = s3.puts;
    var man2 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, s3, signer, aead, "main", time::wall_from_sec(1010), man2));
    assert(man2.chunks.len == 4);
    assert(dev.stat_reads - reads_b2 == 1);
    assert(s3.puts - puts_b2 == 3); // 1 new chunk + head CAS + immutable v2 audit manifest (0 re-uploads!)

    // Key rotation with SAME `aead_kid` MUST re-encrypt (never reuse old-key ciphertext!) and restore cleanly!
    let aead_rot = s3_dr::AeadCfg { enabled: true, key32: [0x99; 32], tenant_id: 1, epoch: 1, aead_kid: 1, signer_kid: 1 };
    var man_rot = s3_dr::DrManifest {};
    let puts_rot = s3.puts;
    assert(s3_dr::backup_to_s3(core, dev, s, s3, signer, aead_rot, "main", time::wall_from_sec(1020), man_rot));
    assert(s3.puts - puts_rot == 6); // All 4 chunks re-encrypted under rotated key32 + head + v3!
    var core_rot = gfork_core::GforkCore {};
    var dev_rot = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core_rot, dev_rot, s, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var lh_rot = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh_rot, core_rot, dev_rot, s, s3, signer, aead_rot, "main", man_rot.max_lsn));
    var rot_val: u8[>..] = [];
    let rf, rok = s3_dr::lazy_get(lh_rot, s3, 1, "dr/3/0", rot_val);
    assert(rok && rf && rot_val[..] == "new_segment_payload");

    // Batched GC: 25 old unlocked orphans + 1 WORM-locked orphan + 1 fresh orphan (within grace)
    var etag: u8[>..] = [];
    s3.now_sec = 1000;
    for i in 0..25 {
        let ok_k = str("chunks/dead_orphan_", i);
        assert(::obj_put(s3, ok_k[..], "junk", etag));
    }
    s3.lat.worm_retain_until_sec = 999999;
    assert(::obj_put(s3, "chunks/dead_worm_locked", "locked", etag));
    s3.lat.worm_retain_until_sec = 0;
    s3.now_sec = 5000;
    assert(::obj_put(s3, "chunks/fresh_within_grace", "keep_me", etag));

    let dels_before = s3.dels;
    let branches: (const u8[:])[1] = ["main"];
    let removed = s3_dr::gc_unreferenced_chunks(s3, signer, branches[..], time::wall_from_sec(5000), 300);
    assert(removed == 29); // 25 explicit orphans + 4 superseded pre-rotation chunks!
    assert(s3.dels - dels_before == 1); // 1 batched `::obj_del_batch` call for all 29 orphans!
    assert(::obj_has(s3, "chunks/dead_worm_locked"));
    assert(::obj_has(s3, "chunks/fresh_within_grace"));
    assert(!::obj_has(s3, "chunks/dead_orphan_0"));
    print("PASS: t5_s3_dr_incremental_zstd_reuse_and_batched_gc\n");
}

fn t6_gfork_stream_o1_watch_and_part_hash() {
    var s = sim::Sim {};
    sim::init_seed(s, 5306, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5306);
    var p = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(p, "events-p0"));
    assert(p.part_hash64 != 0);

    for i in 1..31 {
        let msg = str("msg_", i);
        let off, ok, _ = gfork_stream::produce_wal(p, core, dev, s, 1, i as u64, msg[..]);
        assert(ok && off == (i as u64));
    }
    // Claim & ack offsets 1..20 so they can seal into 2 Cold S3 segments (1..10, 11..20)
    var cm = gfork_stream::ClaimedMsg {};
    for _ in 0..20 {
        assert(gfork_stream::claim_wal(p, core, dev, s, time::MonoNs { ns: 1000 }, 1000, 60000, cm));
        assert(gfork_stream::ack_wal(p, core, dev, s, cm.offset, cm.fence_token, time::MonoNs { ns: 1000 }));
    }
    assert(gfork_stream::seal_cold_segment_wal(p, core, dev, s, s3, 10));
    assert(gfork_stream::seal_cold_segment_wal(p, core, dev, s, s3, 20));
    assert(p.cold_segs.len == 2);
    assert(gfork_stream::cold_seg_lb(p.cold_segs[..], 1) == 0);
    assert(gfork_stream::cold_seg_lb(p.cold_segs[..], 10) == 0);
    assert(gfork_stream::cold_seg_lb(p.cold_segs[..], 11) == 1);
    assert(gfork_stream::cold_seg_lb(p.cold_segs[..], 20) == 1);
    assert(gfork_stream::cold_seg_lb(p.cold_segs[..], 21) == 2);

    // Watch from offset 15 (mid-Cold #2 -> Hot): MUST skip Cold seg #1 (<= 1 S3 GET!)
    var offs: u64[>..] = [];
    var pays: u8[][>..] = [];
    let g0 = s3.gets;
    assert(gfork_stream::watch_from_wal_tiered(p, core, dev, s, s3, 15, 10, offs, pays));
    assert(s3.gets - g0 == 1);
    assert(offs.len == 10 && offs[0] == 15 && offs[9] == 24);
    var p_idx: i64 = 0;
    for pv in pays {
        if p_idx == 0 { assert(pv[..] == "msg_15"); }
        if p_idx == 9 { assert(pv[..] == "msg_24"); }
        p_idx += 1;
    }

    // Watch from offset 25 (Hot-only): 0 S3 GETs via `cold_seg_lb` + O(1) `msgs_start_idx`!
    let g1 = s3.gets;
    assert(gfork_stream::watch_from_wal_tiered(p, core, dev, s, s3, 25, 10, offs, pays));
    assert(s3.gets - g1 == 0);
    assert(offs.len == 6 && offs[0] == 25 && offs[5] == 30);
    var p_idx2: i64 = 0;
    for pv in pays {
        if p_idx2 == 5 { assert(pv[..] == "msg_30"); }
        p_idx2 += 1;
    }
    print("PASS: t6_gfork_stream_o1_watch_and_part_hash\n");
}

fn t7_gfork_ledger_1pass_recovery_s3_ckpt_and_o1_index() {
    var s = sim::Sim {};
    sim::init_seed(s, 5307, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 64, 512);
    var errs: gfork_ledger::BatchResult[>..] = [];

    let accts: gfork_ledger::Account[4] = [
        make_acct(1, 1),
        make_acct(2, 1, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
        make_acct(3, 1),
        make_acct(4, 1),
    ];
    let _, na, oka = gfork_ledger::commit_accounts(eng, core, dev, s, accts[..], 100, errs);
    assert(oka && na == 4 && errs.len == 0);

    // 7A. O(1) intrusive `get_account_transfers` + `FLAG_LINKED` rollback + Cold eviction parity!
    let b1: gfork_ledger::Transfer[4] = [
        make_xfr(1, 1, 2, 100, 1),
        make_xfr(2, 3, 4, 50, 1),
        make_xfr(3, 2, 3, 30, 1),
        make_xfr(4, 1, 2, 40, 1),
    ];
    let _, nb1, okb1 = gfork_ledger::commit_transfers(eng, core, dev, s, b1[..], 200, errs);
    assert(okb1 && nb1 == 4);

    // Rolled-back `FLAG_LINKED` chain: xfr #5 (valid) linked to xfr #6 (exceeds acct 2 credits!) -> MUST unlink #5!
    let bad_link: gfork_ledger::Transfer[2] = [
        make_xfr(5, 2, 4, 10, 1, gfork_ledger::XFR_FLAG_LINKED),
        make_xfr(6, 2, 4, 99999, 1, 0),
    ];
    let app_bad = gfork_ledger::create_transfers_batch(eng, bad_link[..], 250, errs);
    assert(app_bad == 0 && errs.len == 2);

    var qf: gfork_ledger::Transfer[>..] = [];
    var qr: gfork_ledger::Transfer[>..] = [];
    gfork_ledger::get_account_transfers(eng, u128_u64(2), 10, false, qf);
    assert(qf.len == 3 && qf[0].id.lo == 1 && qf[1].id.lo == 3 && qf[2].id.lo == 4);
    gfork_ledger::get_account_transfers(eng, u128_u64(2), 2, true, qr);
    assert(qr.len == 2 && qr[0].id.lo == 4 && qr[1].id.lo == 3);

    // Evict older transfers from RAM -> intrusive chains rebuilt cleanly!
    let evicted = gfork_ledger::ledger_evict_cold_xfrs(eng, 2);
    assert(evicted == 2);
    gfork_ledger::get_account_transfers(eng, u128_u64(2), 10, false, qf);
    assert(qf.len == 2 && qf[0].id.lo == 3 && qf[1].id.lo == 4);

    // 7B. 1-pass reverse Cold recovery: 3 pre-ckpt Cold segs + ckpt in seg #4 + post-ckpt in seg #5!
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #0
    let x2: gfork_ledger::Transfer[1] = [make_xfr(20, 1, 3, 25, 1)];
    let _, _, ok2 = gfork_ledger::commit_transfers(eng, core, dev, s, x2[..], 300, errs);
    assert(ok2);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #1
    let x3: gfork_ledger::Transfer[1] = [make_xfr(21, 3, 4, 15, 1)];
    let _, _, ok3 = gfork_ledger::commit_transfers(eng, core, dev, s, x3[..], 400, errs);
    assert(ok3);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #2

    // Write checkpoint & flush into Cold seg #3
    let _, ok_ck = gfork_ledger::checkpoint_ledger_wal(eng, core, dev, s);
    assert(ok_ck);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #3 (checkpoint)

    // Post-checkpoint transfer flushed into Cold seg #4
    let x4: gfork_ledger::Transfer[1] = [make_xfr(22, 1, 2, 77, 1)];
    let _, _, ok4 = gfork_ledger::commit_transfers(eng, core, dev, s, x4[..], 500, errs);
    assert(ok4);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #4 (post-ckpt)
    assert(core.cold_segs.len == 5);

    var eng_rec = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_rec, 64, 512);
    let r0 = dev.stat_reads;
    assert(gfork_ledger::replay_from_core_dev(eng_rec, core, dev, s));
    let cold_reads = dev.stat_reads - r0;
    assert(cold_reads == 2); // ONLY seg #4 and seg #3 read — 0 reads for pre-ckpt segs #0..#2!
    let a2_live, _ = gfork_ledger::acct_lookup(eng, u128_u64(2));
    let a2_rec, _ = gfork_ledger::acct_lookup(eng_rec, u128_u64(2));
    assert(a2_live >= 0 && a2_rec >= 0);
    assert(eng_rec.accounts[a2_rec].credits_posted.lo == eng.accounts[a2_live].credits_posted.lo);
    assert(eng_rec.accounts[a2_rec].debits_posted.lo == eng.accounts[a2_live].debits_posted.lo);
    // Recovered intrusive transfer index works for post-checkpoint transfers too!
    gfork_ledger::get_account_transfers(eng_rec, u128_u64(2), 1, true, qr);
    assert(qr.len == 1 && qr[0].id.lo == 22);

    // 7C. Checkpoint-aware `replay_from_s3_dr`: skips pre-checkpoint S3 chunks (only 2 S3 GETs for 5 chunks)!
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5307);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x77; 32], tenant_id: 2, epoch: 1, aead_kid: 1, signer_kid: 1 };
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    var man = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, s3, signer, aead, "main", time::wall_from_sec(2000), man));
    assert(man.chunks.len == 5);
    var core_empty = gfork_core::GforkCore {};
    var dev_empty = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core_empty, dev_empty, s, gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 4194304 }));
    var lh = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh, core_empty, dev_empty, s, s3, signer, aead, "main", man.max_lsn));
    var eng_dr = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_dr, 64, 512);
    let sg0 = s3.gets;
    assert(gfork_ledger::replay_from_s3_dr(eng_dr, lh, s3, core_empty, dev_empty, s));
    let s3_gets = s3.gets - sg0;
    assert(s3_gets == 2); // ONLY chunks #4 and #3 fetched — 0 GETs for pre-ckpt chunks #0..#2!
    let a2_dr, _ = gfork_ledger::acct_lookup(eng_dr, u128_u64(2));
    assert(a2_dr >= 0 && eng_dr.accounts[a2_dr].credits_posted.lo == eng.accounts[a2_live].credits_posted.lo);

    // 7D. Multi-part checkpoint (`checkpoint_ledger_wal_multi`, 2 accts/frame -> 2 parts) across Cold & S3 DR!
    let _, n_parts, ok_mp = gfork_ledger::checkpoint_ledger_wal_multi(eng, core, dev, s, 2);
    assert(ok_mp && n_parts == 2);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #5 (2-part ckpt)
    let x5: gfork_ledger::Transfer[1] = [make_xfr(23, 1, 2, 11, 1)];
    let _, _, ok5 = gfork_ledger::commit_transfers(eng, core, dev, s, x5[..], 600, errs);
    assert(ok5);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // seg #6 (post-multi-ckpt)
    var eng_mp = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_mp, 64, 512);
    let r_mp0 = dev.stat_reads;
    assert(gfork_ledger::replay_multi_ckpt_from_core_dev(eng_mp, core, dev, s));
    assert(dev.stat_reads - r_mp0 == 2); // ONLY segs #6 and #5 read!
    let a2_mp, _ = gfork_ledger::acct_lookup(eng_mp, u128_u64(2));
    let a2_end, _ = gfork_ledger::acct_lookup(eng, u128_u64(2));
    assert(a2_mp >= 0 && eng_mp.accounts[a2_mp].credits_posted.lo == eng.accounts[a2_end].credits_posted.lo);
    print("PASS: t7_gfork_ledger_1pass_recovery_s3_ckpt_and_o1_index\n");
}

fn t8_s3_client_xml_and_batch_compile() {
    let xml = str(
        "<ListBucketResult><IsTruncated>false</IsTruncated>",
        "<Contents><Key>chunks/a</Key><LastModified>2026-01-02T03:04:05.000Z</LastModified></Contents>",
        "<Contents><Key>chunks/b</Key><LastModified>bad-date</LastModified></Contents>",
        "</ListBucketResult>"
    );
    var ks: u8[][>..] = [];
    var ms: i64[>..] = [];
    var tok: u8[>..] = [];
    let trunc = s3::parse_list_page_mtimes_xml(xml[..], ks, ms, tok);
    assert(!trunc && ks.len == 2 && ms.len == 2);
    assert(ms[0] > 1700000000 && ms[1] == -1);
    var esc: u8[>..] = [];
    s3::xml_append_escaped(esc, "a&b<c>\"d'");
    assert(esc[..] == "a&amp;b&lt;c&gt;&quot;d&apos;");
    // Instantiate `::obj_del_batch` on `s3::S3Client` (0-key fast path -> proves compile & signature!)
    var cli = s3::S3Client {};
    var empty_keys: u8[][>..] = [];
    assert(::obj_del_batch(cli, empty_keys[..]) == 0);
    print("PASS: t8_s3_client_xml_and_batch_compile\n");
}

fn main() {
    t1_generic_compile_traps();
    t2_delta_parquet_checkpoint_and_o1_dedup();
    t3_kv_incremental_fuse_1pass_boot_scan_and_oob_blobs();
    t4_storage_sim_drr_pipelined_wave();
    t5_s3_dr_incremental_zstd_reuse_and_batched_gc();
    t6_gfork_stream_o1_watch_and_part_hash();
    t7_gfork_ledger_1pass_recovery_s3_ckpt_and_o1_index();
    t8_s3_client_xml_and_batch_compile();
    print("ALL 8/8 53B-STORAGE-HARDEN CHECKS PASSED!\n");
}
