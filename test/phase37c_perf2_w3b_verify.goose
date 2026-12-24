// Track 37C-Perf-2 Wave 3B Verification Suite:
//   1. `GforkCore` Cold Bloom/offset index (multi-segment cold flush, negative lookup bloom skip
//      with 0 disk reads, positive hit + overwrite ordering, BLAKE3 bitflip detection, post-recover
//      lazy index rebuild).
//   2. `GforkCore` live-watermark `compact_arena` (MVCC reader epoch pinning blocks compaction;
//      releasing epoch reclaims >50% dead arena bytes while preserving all live hot values).
//   3. `GforkKV` 2-level ordered index (128-slot leaf splits over 420 scrambled inserts + updates +
//      tombstones + `kv_scan_range` single-leaf / cross-leaf / capped queries) + `kv_flush_cold`
//      `evict_ram=true` arena compaction & transparent cold reads.
//   4. `gfork_wire` post-`fdatasync` P16 batch commit coalescing (strict RYW linearizability across
//      binary `#bits` and RESP3) + live multi-client `io_ring` server (`gfork_node`-style loop over
//      concurrent TCP clients with split-byte frames, pipelined SET/GET/DEL, and crash recovery).
//   5. `GforkColumns` single-pass vectorized `GroupTile64` GroupBy (`num_groups = 5, 13, 64, 80`
//      on both `Table` and `SoaMorselTable` with nulls & zone pruning) + single-pass
//      `par_hash_join_i64` (unique & duplicate right keys + nulls).
//   6. `SimBlockDev` realistic latency/QD model (default `FaultConfig` bit-identical legacy clock;
//      enabled QD/jitter/fsync/tail latency scaling monotonically and deterministically).
//   7. `bench/tla/tla_bench.goose` `--smoke` end-to-end check (interpreter + Tier-2 parity).
import std, os, fs, sim, test, tcp, io_ring, proc, http, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_columns;

fn detect_goose_exe(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_EXE", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    out.clear();
    if TARGET_OS == "windows" && file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    if TARGET_OS != "windows" && file_exists("build/goose") { out.append("build/goose"); return; }
    out.append("goose");
}

fn make_key(out: u8[>..]&, prefix: const u8[:], idx: i64) {
    out.clear();
    let p = if idx < 10 { "000" } else if idx < 100 { "00" } else if idx < 1000 { "0" } else { "" };
    format(out, prefix, p, idx);
}

fn make_val(out: u8[>..]&, tag: const u8[:], idx: i64, pad_len: i64) {
    out.clear();
    format(out, tag, ":", idx, ":");
    while out.len < pad_len { out.push((97 + ((out.len + idx) % 26)) as! u8); }
}

// ---- Test 1: GforkCore Cold Bloom/Offset Index & Tamper Detection ----
fn test_gfork_core_cold_bloom_and_index(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 777, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);

    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes: 524288,
        disk_cap_bytes: 4 * 1024 * 1024,
        n_workers:      1,
    };
    assert(gfork_core::open_sim(core, dev, s, cfg));

    var k: u8[>..] = [];
    var v: u8[>..] = [];
    // Flush 3 separate cold segments (20 keys each = 60 keys), evicting hot RAM after each flush.
    for seg in 0..3 {
        for j in 0..20 {
            let id = seg * 20 + j;
            make_key(k, "cold:", id);
            make_val(v, "segval", id, 48);
            let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..]);
            assert(ok);
        }
        gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));
    }
    // Overwrite key 5 in a 4th cold segment to verify newest-segment-first resolution.
    make_key(k, "cold:", 5);
    make_val(v, "newer5", 5, 52);
    let _, ok_ow = gfork_core::put(core, dev, s, 1, k[..], v[..]);
    assert(ok_ow);
    gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));
    // Evict remaining hot keys by opening a fresh recovery or verifying cold directly.
    test::check(r, "core_cold_4_segments_indexed",
                core.cold_segs.len == 4 && core.cold_idx.len == 4 && core.cold_idx[0].dir_len == 20,
                str("segs=", core.cold_segs.len, " idx=", core.cold_idx.len));

    // Negative lookups: Bloom filter should reject almost all missing keys with 0 disk reads.
    let skips0 = core.cold_bloom_skips;
    let reads0 = core.cold_disk_reads;
    var out: u8[>..] = [];
    var neg_found: i64 = 0;
    for j in 0..40 {
        make_key(k, "absent_key_xyz:", j);
        let found, ok = gfork_core::get(core, dev, s, 1, k[..], out);
        assert(ok);
        if found { neg_found += 1; }
    }
    let d_skips = core.cold_bloom_skips - skips0;
    let d_reads = core.cold_disk_reads - reads0;
    // 40 keys * 4 segments = 160 segment checks; 128-bit 4-bit bloom has ~2% FP rate per 20-key seg.
    test::check(r, "core_cold_bloom_skips_negative",
                neg_found == 0 && d_skips >= 120 && d_reads < 15,
                str("neg_found=", neg_found, " skips=", d_skips, " disk_reads=", d_reads));

    // Positive lookups across all 60 keys: each hits its exact segment and returns exact value.
    var pos_ok = true;
    for id in 0..60 {
        make_key(k, "cold:", id);
        if id == 5 { make_val(v, "newer5", 5, 52); }
        else { make_val(v, "segval", id, 48); }
        let found, ok = gfork_core::get(core, dev, s, 1, k[..], out);
        if !ok || !found || out[..] != v[..] { pos_ok = false; break; }
    }
    test::check(r, "core_cold_positive_and_overwrite", pos_ok, "cold positive/overwrite mismatch");

    // Post-recover lazy cold index rebuild: recover into a brand new GforkCore instance.
    var core2 = gfork_core::GforkCore {};
    core2.cfg = core.cfg;
    assert(gfork_core::recover(core2, dev, s));
    test::check(r, "core_cold_recover_segments_present", core2.cold_segs.len == 4, str("segs=", core2.cold_segs.len));
    var rec_ok = true;
    for id in [0, 5, 19, 25, 42, 59] {
        make_key(k, "cold:", id);
        if id == 5 { make_val(v, "newer5", 5, 52); }
        else { make_val(v, "segval", id, 48); }
        let found, ok = gfork_core::get(core2, dev, s, 1, k[..], out);
        if !ok || !found || out[..] != v[..] { rec_ok = false; break; }
    }
    let sk2_0 = core2.cold_bloom_skips;
    for j in 0..20 {
        make_key(k, "post_rec_miss:", j);
        let found, ok = gfork_core::get(core2, dev, s, 1, k[..], out);
        if !ok || found { rec_ok = false; }
    }
    test::check(r, "core_cold_lazy_index_after_recover",
                rec_ok && (core2.cold_bloom_skips - sk2_0) >= 50,
                str("rec_ok=", rec_ok, " skips=", core2.cold_bloom_skips - sk2_0));

    // Re-calling `recover()` on a reused `GforkCore` MUST clear stale `cold_idx`/`cold_dir_*`!
    assert(gfork_core::recover(core, dev, s));
    let reused_cleared = core.cold_idx.len == 0 && core.cold_dir_hash.len == 0 && core.cold_bloom_skips == 0;
    make_key(k, "cold:", 5);
    make_val(v, "newer5", 5, 52);
    let rf_reused, rok_reused = gfork_core::get(core, dev, s, 1, k[..], out);
    test::check(r, "core_cold_recover_reused_clears_stale_index",
                reused_cleared && rok_reused && rf_reused && out[..] == v[..],
                str("cleared=", reused_cleared, " rok=", rok_reused, " rf=", rf_reused));

    // BLAKE3 tamper detection MUST still catch silent bitflip inside an indexed cold segment!
    let seg0_lba = (core2.cold_segs[0].disk_off as! i64) / storage_sim::SECTOR_SIZE;
    storage_sim::sim_dev_inject_bitflip(dev, seg0_lba, 128, 3);
    make_key(k, "cold:", 0);
    let _, ok_tamper = gfork_core::get(core2, dev, s, 1, k[..], out);
    test::check(r, "core_cold_blake3_tamper_detected", !ok_tamper, "bitflip in cold segment went undetected");
}

// ---- Test 2: GforkCore Live-Watermark Arena Compaction + MVCC Epoch Pinning ----
fn test_gfork_core_compact_arena(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 778, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);

    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 1048576, disk_cap_bytes: 4 * 1024 * 1024, n_workers: 1 };
    assert(gfork_core::open_sim(core, dev, s, cfg));

    var k: u8[>..] = [];
    var v: u8[>..] = [];
    // Insert 120 keys (~18 KiB arena), then pin an MVCC reader epoch BEFORE flushing to cold.
    for i in 0..120 {
        make_key(k, "evict:", i);
        make_val(v, "coldbody", i, 140);
        let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..]);
        assert(ok);
    }
    let ep = gfork_core::pin_epoch(core.epochs);
    gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));
    // Also insert 5 fresh hot keys that remain live in RAM.
    for i in 0..5 {
        make_key(k, "stay:", i);
        make_val(v, "hotbody", i, 128);
        let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..]);
        assert(ok);
    }
    let before_len = core.kv_arena.len;

    // While MVCC reader epoch is pinned, compaction MUST defer!
    gfork_core::reclaim_epochs(core);
    let pinned_len = core.kv_arena.len;
    test::check(r, "core_compact_respects_mvcc_pin",
                pinned_len == before_len && before_len > 16000,
                str("before=", before_len, " pinned=", pinned_len));

    // Release reader epoch and reclaim -> evicted nodes drop and `kv_arena` shrinks dramatically!
    gfork_core::unpin_epoch(core.epochs, ep);
    gfork_core::reclaim_epochs(core);
    let after_len = core.kv_arena.len;
    var out: u8[>..] = [];
    var all_live = true;
    for i in 0..5 {
        make_key(k, "stay:", i);
        make_val(v, "hotbody", i, 128);
        let found, ok = gfork_core::get(core, dev, s, 1, k[..], out);
        if !ok || !found || out[..] != v[..] { all_live = false; break; }
    }
    // Cold-evicted keys remain readable transparently from cold segments!
    for i in [0, 59, 119] {
        make_key(k, "evict:", i);
        make_val(v, "coldbody", i, 140);
        let found, ok = gfork_core::get(core, dev, s, 1, k[..], out);
        if !ok || !found || out[..] != v[..] { all_live = false; break; }
    }
    test::check(r, "core_compact_reclaims_dead_ram",
                after_len * 3 < before_len && all_live,
                str("before=", before_len, " after=", after_len, " all_live=", all_live));
}

// ---- Test 3: GforkKV 2-Level Ordered Index + Cold Evict Arena Compaction ----
fn test_gfork_kv_ordered_and_compact(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 779, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 4 * 1024 * 1024);

    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    var k: u8[>..] = [];
    var v: u8[>..] = [];
    // Insert 420 keys in scrambled order to force multiple 128-slot leaf splits.
    let n_keys: i64 = 420;
    for i in 0..n_keys {
        let idx = (i * 197 + 13) % n_keys;
        make_key(k, "ord:", idx);
        make_val(v, "v1", idx, 256);
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], v[..]);
        assert(ok);
    }
    // Overwrite every 10th key and delete every 15th key.
    for i in 0..n_keys {
        if (i % 10) == 0 {
            make_key(k, "ord:", i);
            make_val(v, "v2", i, 256);
            let _, ok = gfork_kv::kv_put(kv, core, dev, s, k[..], v[..]);
            assert(ok);
        }
        if (i % 15) == 0 {
            make_key(k, "ord:", i);
            let _, ok = gfork_kv::kv_del(kv, core, dev, s, k[..]);
            assert(ok);
        }
    }

    test::check(r, "kv_2level_leaf_splits_active",
                kv.ord_dir_blk.len >= 4,
                str("leaves=", kv.ord_dir_blk.len));

    // Verify full range scan exact sorted order and tombstone exclusion.
    var idxs: i64[>..] = [];
    gfork_kv::kv_scan_range(kv, "ord:0000", "ord:9999", 1000, idxs);
    var expected_count: i64 = 0;
    var scan_ok = true;
    for i in 0..n_keys {
        if (i % 15) == 0 { continue; }
        if expected_count >= idxs.len { scan_ok = false; break; }
        make_key(k, "ord:", i);
        let ei = idxs[expected_count];
        let ek = kv.arena[kv.ents[ei].key_off..kv.ents[ei].key_off + kv.ents[ei].key_len];
        if ek != k[..] { scan_ok = false; break; }
        expected_count += 1;
    }
    test::check(r, "kv_2level_full_scan_exact",
                scan_ok && idxs.len == expected_count,
                str("got=", idxs.len, " exp=", expected_count, " ok=", scan_ok));

    // Cross-leaf sub-range with limit.
    gfork_kv::kv_scan_range(kv, "ord:0120", "ord:0280", 50, idxs);
    var sub_ok = idxs.len == 50;
    var pos: i64 = 0;
    for i in 120..280 {
        if (i % 15) == 0 { continue; }
        if pos >= 50 { break; }
        make_key(k, "ord:", i);
        let ei = idxs[pos];
        let ek = kv.arena[kv.ents[ei].key_off..kv.ents[ei].key_off + kv.ents[ei].key_len];
        if ek != k[..] { sub_ok = false; break; }
        pos += 1;
    }
    test::check(r, "kv_2level_cross_leaf_subrange_limit", sub_ok, str("len=", idxs.len));

    // Flush cold with `evict_ram = true` -> MUST compact `kv.arena` and serve cold reads!
    let arena_before = kv.arena.len;
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));
    let arena_after = kv.arena.len;
    var out: u8[>..] = [];
    var cold_ok = true;
    for id in [1, 10, 127, 250, 419] {
        make_key(k, "ord:", id);
        if (id % 10) == 0 { make_val(v, "v2", id, 256); }
        else { make_val(v, "v1", id, 256); }
        let found, ok = gfork_kv::kv_get(kv, core, dev, s, k[..], out);
        if !ok || !found || out[..] != v[..] { cold_ok = false; break; }
    }
    // Deleted key must still stay deleted!
    make_key(k, "ord:", 30);
    let del_found, del_ok = gfork_kv::kv_get(kv, core, dev, s, k[..], out);
    test::check(r, "kv_evict_ram_compacts_arena_and_reads_cold",
                arena_after * 4 < arena_before && cold_ok && del_ok && !del_found,
                str("arena_before=", arena_before, " arena_after=", arena_after, " cold_ok=", cold_ok));

    // `kv_shred_del` when `kv_del` triggers arena compaction MUST NOT corrupt other live keys!
    var shred_s = sim::Sim {};
    sim::init_seed(shred_s, 781, 10000);
    var shred_dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(shred_dev, 2 * 1024 * 1024);
    var shred_core = gfork_core::GforkCore {};
    var shred_kv = gfork_kv::GforkKV {};
    let scfg = gfork_kv::KvConfig {
        n_shards:       1,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 131072,
    };
    assert(gfork_kv::kv_open_sim(shred_kv, shred_core, shred_dev, shred_s, scfg));
    var big_v: u8[>..] = [];
    big_v.resize(65536, 0x77);
    let _, ok_s0 = gfork_kv::kv_put(shred_kv, shred_core, shred_dev, shred_s, "dek:secret", big_v[..]);
    let _, ok_s1 = gfork_kv::kv_put(shred_kv, shred_core, shred_dev, shred_s, "live:keep", "precious-live-value");
    assert(ok_s0 && ok_s1);
    let gen_before = shred_kv.arena_gen;
    assert(gfork_kv::kv_shred_del(shred_kv, shred_core, shred_dev, shred_s, "dek:secret"));
    let kept_v, kept_hit = gfork_kv::kv_get_view(shred_kv, "live:keep");
    test::check(r, "kv_shred_del_compaction_safe_preserves_live",
                shred_kv.arena_gen > gen_before && kept_hit && kept_v == "precious-live-value",
                str("gen=", gen_before, "->", shred_kv.arena_gen, " hit=", kept_hit, " val=", kept_v));
}

// ---- Test 4: Wire P16 Post-fdatasync Batch Commit + Multi-Client io_ring Loop ----
fn decode_resp_status(buf: const u8[:], off: i64) -> u8, i64 {
    if off + gfork_wire::RESP_HDR_BYTES > buf.len { return 255, -1; }
    let magic = (buf[off] | ((buf[off + 1] as u16) << 8));
    if magic != gfork_wire::WIRE_MAGIC { return 255, -1; }
    let st = buf[off + 2];
    let vlen = load_le32(buf, off + 16) as i64;
    if off + gfork_wire::RESP_HDR_BYTES + vlen > buf.len { return 255, -1; }
    return st, gfork_wire::RESP_HDR_BYTES + vlen;
}

fn recv_exact(fd: i64, want: i64, out: u8[>..]&) -> bool {
    out.clear();
    var chunk: u8[>..] = [];
    var tries: i64 = 0;
    while out.len < want && tries < 400 {
        chunk.clear();
        let n = tcp::recv(fd, chunk, 4096);
        if n > 0 { out.append(chunk[..]); }
        else { sleep(0.005); tries += 1; }
    }
    return out.len >= want;
}

fn test_wire_batch_and_multiclient_ioring(r: test::Suite&) {
    // 4a. Direct unit verification of P16 SET batch coalescing + RYW linearizability.
    var s = sim::Sim {};
    sim::init_seed(s, 780, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 1024 * 1024);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 131072,
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var k: u8[>..] = [];
    var v: u8[>..] = [];
    for j in 0..16 {
        make_key(k, "bp:", j);
        make_val(v, "val", j, 16);
        gfork_wire::encode_req(gfork_wire::OP_SET, (j + 1) as! u32, k[..], v[..], rx);
    }
    // Interleave a GET for bp:0007 right after the 16 SETs (tests RYW flush!).
    gfork_wire::encode_req(gfork_wire::OP_GET, 99, "bp:0007", "", rx);
    // And a RESP3 P4 batch separately.
    let fsyncs0 = dev.stat_fsyncs;
    let c1, q1 = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, rx[..], tx);
    let fsyncs1 = dev.stat_fsyncs;
    // 16 consecutive SETs MUST coalesce into 1 batch fsync (NOT 16!).
    var pos: i64 = 0;
    var ok_cnt: i64 = 0;
    for _ in 0..16 {
        let st, step = decode_resp_status(tx[..], pos);
        if st == gfork_wire::ST_OK && step > 0 { ok_cnt += 1; pos += step; }
    }
    let st_get, step_get = decode_resp_status(tx[..], pos);
    make_val(v, "val", 7, 16);
    let ryw_ok = st_get == gfork_wire::ST_OK && step_get == gfork_wire::RESP_HDR_BYTES + v.len &&
                 tx[pos + gfork_wire::RESP_HDR_BYTES..pos + gfork_wire::RESP_HDR_BYTES + v.len] == v[..];
    test::check(r, "wire_p16_batch_coalesces_fsync_and_ryw",
                c1 == rx.len && !q1 && ok_cnt == 16 && ryw_ok && (fsyncs1 - fsyncs0) == 1,
                str("ok_cnt=", ok_cnt, " ryw=", ryw_ok, " fsyncs=", fsyncs1 - fsyncs0));

    // RESP3 coalesced batch SET + RYW GET.
    rx.clear();
    tx.clear();
    rx.append("*3\r\n$3\r\nSET\r\n$4\r\nrk01\r\n$5\r\nhello\r\n");
    rx.append("*3\r\n$3\r\nSET\r\n$4\r\nrk02\r\n$5\r\nworld\r\n");
    rx.append("*2\r\n$3\r\nGET\r\n$4\r\nrk02\r\n");
    let fs2 = dev.stat_fsyncs;
    let c2, q2 = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, rx[..], tx);
    let fs3 = dev.stat_fsyncs;
    test::check(r, "resp3_batch_coalesces_fsync_and_ryw",
                c2 == rx.len && !q2 && tx[..] == "+OK\r\n+OK\r\n$5\r\nworld\r\n" && (fs3 - fs2) == 1,
                str("tx=", tx[..], " fsyncs=", fs3 - fs2));

    // 4b. Multi-client live `io_ring` TCP server (concurrent client A + client B + split-byte frame).
    let rx_bufs = if TARGET_OS == "windows" { 64 } else { 32 };
    let ring = io_ring::ring_new(32, rx_bufs, 4096);
    assert(ring > 0);
    defer io_ring::ring_free(ring);
    let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
    let port = io_ring::local_port(ring);
    assert(lfd >= 0 && port > 0);

    // Connect TWO concurrent TCP clients before pumping the server!
    let cfd1, ok1 = tcp::connect("127.0.0.1", port);
    let cfd2, ok2 = tcp::connect("127.0.0.1", port);
    assert(ok1 && ok2);
    defer tcp::close(cfd1);
    defer tcp::close(cfd2);

    // Client 1 sends a split binary SET frame (first 7 bytes, then remainder after server pumps!).
    var c1_req: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_SET, 11, "mc:k1", "alpha", c1_req);
    gfork_wire::encode_req(gfork_wire::OP_SET, 12, "mc:k2", "beta", c1_req);
    assert(tcp::send(cfd1, c1_req[0..7]));

    // Client 2 sends a RESP3 SET + GET concurrently!
    let c2_req = "*3\r\n$3\r\nSET\r\n$5\r\nmc:r1\r\n$4\r\nresp\r\n*2\r\n$3\r\nGET\r\n$5\r\nmc:r1\r\n";
    assert(tcp::send(cfd2, c2_req));

    // Pump server loop (same zero-copy + rem_slab logic as `gfork_node.goose`).
    var kinds: i64[>..] = [];
    var slots: i64[>..] = [];
    var gens:  i64[>..] = [];
    var aux:   i64[>..] = [];
    var lens:  i64[>..] = [];
    var stx:   u8[>..]  = [];
    var scr:   u8[>..]  = [];
    var rem_slab: u8[>..] = [];
    var rem_off:  i64[32] = [0; 32];
    var rem_len:  i64[32] = [0; 32];
    var rem_live: i64 = 0;

    fn pump_once(ring: i64, kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                 dev: storage_sim::SimBlockDev&, s: sim::Sim&,
                 kinds: i64[>..]&, slots: i64[>..]&, gens: i64[>..]&, aux: i64[>..]&, lens: i64[>..]&,
                 stx: u8[>..]&, scr: u8[>..]&, rem_slab: u8[>..]&,
                 rem_off: i64[:], rem_len: i64[:], rem_live: i64&) -> i64 {
        let n = io_ring::wait(ring, kinds, slots, gens, aux, lens, 30);
        for i in 0..n {
            let kk = kinds[i];
            let sl = slots[i];
            let gg = gens[i];
            if sl < 0 || sl >= 32 { continue; }
            if kk == io_ring::EV_ACCEPT {
                let _ = io_ring::submit_recv(ring, sl, gg);
            } else if kk == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sl, aux[i], lens[i]);
                stx.clear();
                var consumed: i64 = 0;
                if rem_len[sl] == 0 {
                    io_ring::with_rx_slice(lease) { bv =>
                        let cc, _ = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, bv, stx);
                        consumed = cc;
                        if consumed < bv.len {
                            let tail = bv[consumed..];
                            rem_off[sl] = rem_slab.len;
                            rem_len[sl] = tail.len;
                            rem_slab.append(tail);
                            rem_live += tail.len;
                        }
                    };
                    io_ring::release(lease);
                } else {
                    scr.clear();
                    scr.append(rem_slab[rem_off[sl]..rem_off[sl] + rem_len[sl]]);
                    rem_live -= rem_len[sl];
                    rem_len[sl] = 0;
                    rem_off[sl] = 0;
                    let _ = io_ring::consume_into(lease, scr);
                    let cc, _ = gfork_wire::dispatch_auto_pipeline(kv, core, dev, s, scr[..], stx);
                    consumed = cc;
                    if consumed < scr.len {
                        let tail = scr[consumed..];
                        rem_off[sl] = rem_slab.len;
                        rem_len[sl] = tail.len;
                        rem_slab.append(tail);
                        rem_live += tail.len;
                    }
                }
                if rem_live == 0 && rem_slab.len > 0 { rem_slab.clear(); }
                if stx.len > 0 { let _ = io_ring::submit_send_recv(ring, sl, gg, stx[..]); }
                else { let _ = io_ring::submit_recv(ring, sl, gg); }
            }
        }
        return n;
    }

    // Pump until both clients accepted, Client 2 answered, and Client 1 partial frame buffered.
    for _ in 0..8 {
        let _ = pump_once(ring, kv, core, dev, s, kinds, slots, gens, aux, lens, stx, scr, rem_slab, rem_off[..], rem_len[..], rem_live);
    }
    var c2_rx: u8[>..] = [];
    let got_c2 = recv_exact(cfd2, 15, c2_rx);
    // Now send remaining bytes of Client 1's split frame!
    assert(tcp::send(cfd1, c1_req[7..]));
    for _ in 0..8 {
        let _ = pump_once(ring, kv, core, dev, s, kinds, slots, gens, aux, lens, stx, scr, rem_slab, rem_off[..], rem_len[..], rem_live);
    }
    var c1_rx: u8[>..] = [];
    let got_c1 = recv_exact(cfd1, gfork_wire::RESP_HDR_BYTES * 2, c1_rx);
    let st1a, s1a = decode_resp_status(c1_rx[..], 0);
    let st1b, _ = decode_resp_status(c1_rx[..], if s1a > 0 { s1a } else { 0 });
    let v_k1, h_k1 = gfork_kv::kv_get_view(kv, "mc:k1");
    let v_k2, h_k2 = gfork_kv::kv_get_view(kv, "mc:k2");
    let v_r1, h_r1 = gfork_kv::kv_get_view(kv, "mc:r1");
    test::check(r, "multiclient_ioring_split_frame_and_concurrent",
                got_c1 && got_c2 && c2_rx[..] == "+OK\r\n$4\r\nresp\r\n" &&
                st1a == gfork_wire::ST_OK && st1b == gfork_wire::ST_OK &&
                h_k1 && v_k1 == "alpha" && h_k2 && v_k2 == "beta" && h_r1 && v_r1 == "resp",
                str("c1=", got_c1, " c2=", got_c2, " c2_rx=", c2_rx[..]));
}

// ---- Test 5: GforkColumns Vectorized GroupTile64 GroupBy & Single-Pass Hash Join ----
fn test_gfork_columns_groupby_and_join(r: test::Suite&) {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_reset(tbl);
    gfork_columns::table_add_col(tbl, "k",   gfork_columns::ColType.I64, true);
    gfork_columns::table_add_col(tbl, "grp", gfork_columns::ColType.U32, true);
    gfork_columns::table_add_col(tbl, "met", gfork_columns::ColType.F32, true);
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.F64, true);
    var soa_tbl = gfork_columns::SoaMorselTable {};

    // Populate 2 row-groups: 1024 + 476 = 1500 rows (tests multi-RG + tail + nulls).
    let rg_sizes: i64[2] = [1024, 476];
    let n_rows: i64 = 1500;
    var row_id: i64 = 0;
    for rgi in 0..2 {
        let nr = rg_sizes[rgi];
        var ks: i64[>..] = [];
        var gs: u32[>..] = [];
        var ms: f32[>..] = [];
        var vs: f64[>..] = [];
        var sm: f32[>..] = [];
        var sv: f64[>..] = [];
        var vm: u64[32] = [0; 32];
        for i in 0..nr {
            let gid = row_id;
            row_id += 1;
            let is_null = (gid % 29) == 0;
            if !is_null { vm[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            let grp = (gid % 80) as! u32;
            let met = ((gid % 100) as f32) * 1.5;
            let val = (gid % 100) as f64 * 2.5 + 1.0;
            ks.push(gid % 120);
            gs.push(grp);
            ms.push(met);
            vs.push(val);
            sm.push(if is_null { -1.0 } else { met });
            sv.push(if is_null { 0.0 } else { val });
        }
        gfork_columns::push_rg_header(tbl, nr);
        gfork_columns::append_i64_chunk(tbl, ks[..], vm[..], true);
        gfork_columns::append_u32_chunk(tbl, gs[..], vm[..], true);
        gfork_columns::append_f32_chunk(tbl, ms[..], vm[..], true);
        gfork_columns::append_f64_chunk(tbl, vs[..], vm[..], true);
        gfork_columns::append_soa_morsel(soa_tbl, gs[..], sm[..], sv[..]);
    }

    // Verify GroupBy across 4 group counts: 5, 13, 64 (exact GroupTile64 boundary), 80 (>64 multi-pass).
    let threshold: f32 = 45.0;
    var gb_ok = true;
    for ng in [5, 13, 64, 80] {
        var ref_sum: f64[>..] = [];
        var ref_cnt: i64[>..] = [];
        ref_sum.resize(ng, 0.0);
        ref_cnt.resize(ng, 0);
        for i in 0..n_rows {
            let is_null = (i % 29) == 0;
            let met = ((i % 100) as f32) * 1.5;
            let val = (i % 100) as f64 * 2.5 + 1.0;
            let grp = i % 80;
            if !is_null && met > threshold && grp >= 0 && grp < ng {
                ref_sum[grp] += val;
                ref_cnt[grp] += 1;
            }
        }
        var t_sum: f64[>..] = [];
        var t_cnt: i64[>..] = [];
        var s_sum: f64[>..] = [];
        var s_cnt: i64[>..] = [];
        gfork_columns::par_filter_groupby_u32_f64(tbl, 2, threshold, 1, ng, 3, t_sum, t_cnt);
        gfork_columns::par_soa_filter_groupby(soa_tbl, threshold, ng, s_sum, s_cnt);
        for g in 0..ng {
            if t_cnt[g] != ref_cnt[g] || s_cnt[g] != ref_cnt[g] { gb_ok = false; break; }
            let dt = t_sum[g] - ref_sum[g];
            let ds = s_sum[g] - ref_sum[g];
            if dt < -1e-6 || dt > 1e-6 || ds < -1e-6 || ds > 1e-6 { gb_ok = false; break; }
        }
        if !gb_ok { break; }
    }
    test::check(r, "columns_grouptile64_table_and_soa_exact", gb_ok, "GroupTile64 mismatch vs scalar reference");

    // Non-null Table explicitly exercises `worker_groupby_tile64`'s vectorized `gt_f32_mask8` fast path
    // plus edge cases (`NaN` row, `NaN` threshold, `u32` group 0xFFFFFFFF, `num_groups == 0`, zone-pruned RG).
    var nn_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(nn_tbl, "grp", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(nn_tbl, "met", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(nn_tbl, "val", gfork_columns::ColType.F64, false);
    // RG 0: 300 rows, metrics in [0..100), row 7 has NaN metric, row 11 has group 0xFFFFFFFF.
    // RG 1: 128 rows, metrics all -5.0 (zone-pruned for thresh = 45.0).
    var nn_g0: u32[>..] = []; var nn_m0: f32[>..] = []; var nn_v0: f64[>..] = [];
    for i in 0..300 {
        nn_g0.push(if i == 11 { 0xFFFFFFFF } else { (i % 70) as! u32 });
        nn_m0.push(if i == 7 { float_text::f32_from_bits(0x7FC00001) } else { (i % 100) * 1.5 });
        nn_v0.push((i % 50) + 1.0);
    }
    gfork_columns::push_rg_header(nn_tbl, 300);
    gfork_columns::append_u32_chunk(nn_tbl, nn_g0[..]);
    gfork_columns::append_f32_chunk(nn_tbl, nn_m0[..]);
    gfork_columns::append_f64_chunk(nn_tbl, nn_v0[..]);
    var nn_g1: u32[128] = [0; 128]; var nn_m1: f32[128] = [-5.0; 128]; var nn_v1: f64[128] = [99.0; 128];
    gfork_columns::push_rg_header(nn_tbl, 128);
    gfork_columns::append_u32_chunk(nn_tbl, nn_g1[..]);
    gfork_columns::append_f32_chunk(nn_tbl, nn_m1[..]);
    gfork_columns::append_f64_chunk(nn_tbl, nn_v1[..]);

    var nn_s: f64[>..] = []; var nn_c: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(nn_tbl, 1, 45.0, 0, 70, 2, nn_s, nn_c);
    var nn_ref_s: f64[70] = [0.0; 70]; var nn_ref_c: i64[70] = [0; 70];
    for i in 0..300 {
        if i == 7 || i == 11 { continue; }
        let m = ((i % 100) as f32) * 1.5;
        if m > 45.0 {
            let g = i % 70;
            nn_ref_s[g] += (i % 50) + 1.0;
            nn_ref_c[g] += 1;
        }
    }
    var nn_ok = nn_s.len == 70 && nn_c.len == 70;
    for g in 0..70 {
        if nn_c[g] != nn_ref_c[g] || abs(nn_s[g] - nn_ref_s[g]) > 1e-6 { nn_ok = false; break; }
    }
    var nan_s: f64[>..] = []; var nan_c: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(nn_tbl, 1, float_text::f32_from_bits(0x7FC00001), 0, 10, 2, nan_s, nan_c);
    for g in 0..10 { if nan_c[g] != 0 { nn_ok = false; } }
    var zero_s: f64[>..] = []; var zero_c: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(nn_tbl, 1, 45.0, 0, 0, 2, zero_s, zero_c);
    if zero_s.len != 0 || zero_c.len != 0 { nn_ok = false; }
    test::check(r, "columns_grouptile64_nonnull_simd_nan_u32max_edge", nn_ok, "non-null SIMD/NaN/u32max GroupTile64 mismatch");

    // Verify single-pass `par_probe_rows_i64` fast path using uniform `[RG_ROWS=2048, 512]` = 2,560 rows!
    var uleft = gfork_columns::Table {};
    gfork_columns::table_add_col(uleft, "k", gfork_columns::ColType.I64, true);
    let u_sizes: i64[2] = [gfork_columns::RG_ROWS, 512];
    let u_total: i64 = gfork_columns::RG_ROWS + 512;
    var lrid: i64 = 0;
    for rgi in 0..2 {
        let nr = u_sizes[rgi];
        var ks: i64[>..] = [];
        var vm: u64[32] = [0; 32];
        for i in 0..nr {
            if (lrid % 29) != 0 { vm[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            ks.push(lrid % 120);
            lrid += 1;
        }
        gfork_columns::push_rg_header(uleft, nr);
        gfork_columns::append_i64_chunk(uleft, ks[..], vm[..], true);
    }

    // Right table with unique keys + one NULL right row (verifying right-side NULLs never join!).
    var dim_u = gfork_columns::Table {};
    gfork_columns::table_add_col(dim_u, "k", gfork_columns::ColType.I64, true);
    var r_unique: i64[>..] = [];
    var rvm: u64[32] = [0; 32];
    for k in 0..60 {
        r_unique.push(k * 2);
        rvm[k >> 6] |= (1 as u64) << ((k & 63) as! u64);
    }
    // Row 60 is NULL with key 1 (odd): MUST NOT match!
    r_unique.push(1);
    gfork_columns::push_rg_header(dim_u, r_unique.len);
    gfork_columns::append_i64_chunk(dim_u, r_unique[..], rvm[..], true);
    let matches_u = gfork_columns::par_hash_join_i64(uleft, 0, dim_u, 0);
    var exp_u: i64 = 0;
    for i in 0..u_total {
        if (i % 29) != 0 && ((i % 120) % 2) == 0 { exp_u += 1; }
    }
    var u_ok = matches_u.len == exp_u;
    if u_ok {
        for m in matches_u {
            let lr = m.left_row;
            let rr = m.right_row;
            if rr >= 60 || (lr % 120) != r_unique[rr] || (lr % 29) == 0 { u_ok = false; break; }
        }
    }
    // Empty table join edge case.
    var empty_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(empty_tbl, "k", gfork_columns::ColType.I64, false);
    if gfork_columns::par_hash_join_i64(empty_tbl, 0, dim_u, 0).len != 0 ||
       gfork_columns::par_hash_join_i64(uleft, 0, empty_tbl, 0).len != 0 { u_ok = false; }
    test::check(r, "columns_single_pass_join_unique_keys", u_ok, str("got=", matches_u.len, " exp=", exp_u));

    // Duplicate right keys (keys 0, 2, 4 appear 3x each) on BOTH uniform (`par_probe_rows_i64`) and non-uniform left tables.
    var dim_d = gfork_columns::Table {};
    gfork_columns::table_add_col(dim_d, "k", gfork_columns::ColType.I64, false);
    let r_dups: i64[9] = [0, 2, 4, 0, 2, 4, 0, 2, 4];
    gfork_columns::push_rg_header(dim_d, 9);
    gfork_columns::append_i64_chunk(dim_d, r_dups[..]);
    let matches_d = gfork_columns::par_hash_join_i64(uleft, 0, dim_d, 0);
    let matches_d2 = gfork_columns::par_hash_join_i64(tbl, 0, dim_d, 0);
    var exp_d: i64 = 0;
    for i in 0..u_total {
        let k = i % 120;
        if (i % 29) != 0 && (k == 0 || k == 2 || k == 4) { exp_d += 3; }
    }
    var exp_d2: i64 = 0;
    for i in 0..n_rows {
        let k = i % 120;
        if (i % 29) != 0 && (k == 0 || k == 2 || k == 4) { exp_d2 += 3; }
    }
    var d_ok = matches_d.len == exp_d && matches_d2.len == exp_d2;
    if d_ok {
        for m in matches_d {
            if (m.left_row % 120) != r_dups[m.right_row] || (m.left_row % 29) == 0 { d_ok = false; break; }
        }
    }
    test::check(r, "columns_single_pass_join_duplicate_keys", d_ok,
                str("u=", matches_d.len, "/", exp_d, " nu=", matches_d2.len, "/", exp_d2));
}

// ---- Test 6: SimBlockDev Realistic Latency & QD Model ----
fn test_sim_block_dev_latency_qd(r: test::Suite&) {
    // 6a. Default `FaultConfig` MUST remain bit-identical to legacy 1ms/op clock with 0 extra PRNG draws.
    var s1 = sim::Sim {};
    var s2 = sim::Sim {};
    sim::init_seed(s1, 999, 1000);
    sim::init_seed(s2, 999, 1000);
    var d1 = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(d1, 65536);
    var blk: u8[512] = [0x5A; 512];
    let _ = storage_sim::sim_dev_write_block(d1, s1, 0, blk[..]);
    let _ = storage_sim::sim_dev_fsync(d1, s1);
    let r1 = sim::next_u64(s1);
    let r2 = sim::next_u64(s2);
    test::check(r, "sim_dev_default_clock_and_prng_bit_identical",
                s1.now_ms == 2 && r1 == r2 && d1.stat_total_io_ms == 2,
                str("now=", s1.now_ms, " r1=", r1, " r2=", r2));

    // 6b. Enabled QD slope + fsync barrier + jitter + p99 tail latency scales monotonically & deterministically.
    let cfg = storage_sim::FaultConfig {
        base_io_ms:     2,
        jitter_ms:      3,
        qd_slope_ms:    4,
        fsync_extra_ms: 10,
        tail_p99_ppm:   200000, // 20% for fast deterministic trigger
        tail_mult:      5,
    };
    var sa = sim::Sim {};
    var sb = sim::Sim {};
    sim::init_seed(sa, 1234, 1000);
    sim::init_seed(sb, 1234, 1000);
    var da = storage_sim::SimBlockDev {};
    var db = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(da, 65536, cfg);
    storage_sim::sim_dev_init(db, 65536, cfg);

    storage_sim::sim_dev_set_qd(da, 8);
    storage_sim::sim_dev_set_qd(db, 8);
    for i in 0..10 {
        let _ = storage_sim::sim_dev_write_block(da, sa, i * 512, blk[..]);
        let _ = storage_sim::sim_dev_write_block(db, sb, i * 512, blk[..]);
    }
    let _ = storage_sim::sim_dev_fsync(da, sa);
    let _ = storage_sim::sim_dev_fsync(db, sb);
    test::check(r, "sim_dev_latency_qd_deterministic_and_scaled",
                sa.now_ms == sb.now_ms && da.stat_total_io_ms == sa.now_ms &&
                da.stat_max_qd >= 8 && da.stat_tail_ios > 0 && da.stat_max_io_ms >= 30,
                str("now=", sa.now_ms, " max_qd=", da.stat_max_qd, " tails=", da.stat_tail_ios, " max_io=", da.stat_max_io_ms));
}

// ---- Test 7: bench/tla/tla_bench.goose --smoke + Baseline Gate ----
fn test_tla_bench_smoke(r: test::Suite&) {
    var exe: u8[>..] = [];
    detect_goose_exe(exe);
    let wdir = ".work/w3b_tla_smoke";
    defer { let _ = fs::remove_tree(wdir); };
    var base_p: u8[>..] = [];
    fs::join(base_p, wdir, "base.json");
    let exe_c: const u8[:] = exe[..];
    let base_c: const u8[:] = base_p[..];
    var o1: u8[>..] = []; var e1: u8[>..] = [];
    let rc1 = proc::run_args([exe_c, "run", "bench/tla/tla_bench.goose", "--",
                              "--goose", exe_c, "--smoke", "--work-dir", wdir,
                              "--save-baseline", base_c], o1, e1);
    var o2: u8[>..] = []; var e2: u8[>..] = [];
    let rc2 = proc::run_args([exe_c, "run", "bench/tla/tla_bench.goose", "--",
                              "--goose", exe_c, "--smoke", "--work-dir", wdir,
                              "--baseline", base_c, "--max-regression", "99"], o2, e2);
    test::check(r, "tla_bench_smoke_interp_and_tier2_parity",
                rc1 == 0 && rc2 == 0 && file_exists(base_c) &&
                find_bytes(o1[..], "[interp] http2_conn:") >= 0 &&
                find_bytes(o1[..], "[tier-2] http2_conn:") >= 0,
                str("rc1=", rc1, " rc2=", rc2, " o1=", o1[..], " e1=", e1[..], " e2=", e2[..]));
}

// ---- Test 8: web::entry_sim Split-Frame H1/H2 + http::find_crlf_fast Boundaries ----
fn test_web_entry_sim_split_h1_h2(r: test::Suite&) {
    // 8a. Direct `http::find_crlf_fast` boundary parity against `http::find_crlf` around 32B crossover.
    var crlf_ok = http::find_crlf_fast("") == -1 &&
                  http::find_crlf_fast("\r") == -1 &&
                  http::find_crlf_fast("\r\n") == 0;
    var buf: u8[>..] = [];
    for pos in [1, 30, 31, 32, 33, 40] {
        buf.clear();
        buf.resize(pos + 6, 'x');
        buf[pos] = '\r';
        buf[pos + 1] = '\n';
        if http::find_crlf_fast(buf[..]) != pos || http::find_crlf(buf[..]) != pos { crlf_ok = false; }
    }
    for nolen in [31, 32, 33, 34, 48] {
        buf.clear();
        buf.resize(nolen, 'a');
        buf[nolen - 1] = '\r';
        if http::find_crlf_fast(buf[..]) != -1 { crlf_ok = false; }
    }
    test::check(r, "http_find_crlf_fast_boundary_parity", crlf_ok, "find_crlf_fast boundary mismatch");

    // 8b. `web::entry_sim` split-frame H1 & H2 deterministic replay.
    var exe: u8[>..] = [];
    detect_goose_exe(exe);
    let wdir = ".work/w3b_web_sim";
    let _ = fs::make_dirs(wdir);
    defer { let _ = fs::remove_tree(wdir); };
    var p_web: u8[>..] = [];
    fs::join(p_web, wdir, "sim_web_h1_h2.goose");
    var p_tr: u8[>..] = [];
    fs::join(p_tr, wdir, "trace.jsonl");
    assert(write_file(p_web[..], """
#platform web(db = false);

#web::get("/health")
fn handle_health(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    web_rt::send_bytes(ctx, port, w, 200, "text/plain", "ok");
}

#web::get("/items/:slug")
fn handle_item(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {
    web_rt::send_bytes(ctx, port, w, 200, "application/json", "{\"ok\":true}");
}
"""));
    let exe_c: const u8[:] = exe[..];
    let p_web_c: const u8[:] = p_web[..];
    let p_tr_c: const u8[:] = p_tr[..];
    var o1: u8[>..] = [];
    var e1: u8[>..] = [];
    var o2: u8[>..] = [];
    var e2: u8[>..] = [];
    let rc1 = proc::run_args([exe_c, "sim", "--seed", "42", "--steps", "30", "--trace", p_tr_c, p_web_c], o1, e1);
    let rc2 = proc::run_args([exe_c, "sim", "--seed", "42", "--steps", "30", p_web_c], o2, e2);
    var tr_txt: u8[>..] = [];
    let got_tr = read_file(p_tr_c, tr_txt);
    test::check(r, "web_entry_sim_split_frame_h1_h2_deterministic",
                rc1 == 0 && rc2 == 0 && o1[..] == o2[..] &&
                find_bytes(o1[..], "web entry_sim: seed=42 steps=30 routes=2 digest=") >= 0 &&
                got_tr && find_bytes(tr_txt[..], "\"h2\":1") >= 0 && find_bytes(tr_txt[..], "\"h2\":0") >= 0 &&
                find_bytes(tr_txt[..], "\"step\":30") >= 0,
                str("rc1=", rc1, " rc2=", rc2, " o1=", o1[..], " e1=", e1[..]));
}

fn main() {
    var r = test::begin();
    test_gfork_core_cold_bloom_and_index(r);
    test_gfork_core_compact_arena(r);
    test_gfork_kv_ordered_and_compact(r);
    test_wire_batch_and_multiclient_ioring(r);
    test_gfork_columns_groupby_and_join(r);
    test_sim_block_dev_latency_qd(r);
    test_tla_bench_smoke(r);
    test_web_entry_sim_split_h1_h2(r);
    let code = test::finish(r, "phase37c_perf2_w3b_verify");
    if code != 0 { exit(code); }
}
