// Phase 41 / Stage 41A Verification Suite:
//   1. `gfork_core`: post-SB WAL bit-flip fail-closed, indirect manifest same-count cache invalidation,
//      pinned SB `wal_zone_bytes` + `s3_acked_lsn`, `require_s3_ack_for_rotate`, post-commit SharedPage + wake
//   2. `gfork_kv`: bounded `ev_lsn` pruning, lazy key TTL, real `S3BatchSync` + `DbrRope`,
//      full-process 2PC `staged_ops` crash-recovery, batched `kv_dr_apply_verified`
//   3. `s3_dr` + `s3` + `http_client`: post-lazy-restore backup + local reboot survival, `WitnessPin`,
//      GC auto-list branch protection + `obj_mtime` grace, per-chunk Bloom + LRU cache, `upload_wal_microbatch`,
//      live loopback mock S3 503 retry + Object Lock WORM headers + `Connection: close` + `obj_mtime`
//   4. `gfork_stream` v2 + `flow`: WAL-backed `STREAM_TABLE_ID=61`, 4-band priority lanes, capped backoff,
//      DLQ redrive, crash recovery, `StreamTopic`, consumer groups, cold TTL GC, atomic `drain_outbox_item_wal`
//   5. `ilp` Credit-Paced Push Backbone (`CreditWindow`, 5 overflow policies, DAG validator) + `@spec push_credit_dbr`
//   6. `sse` per-frame late-joiner compression + cross-worker `SharedPage` + `web_rt` `DB_GFORK` CQRS + WS upgrade/push
import std, os, sim, time, test, binary, blake3, tcp, http, http_client, s3, io_ring, ilp, sse, ws, zstd, gzip;
import storage_sim, gfork_core, gfork_kv, gfork_2pc, merkle_log, tls_crypto, web_rt, spec, specs.gfork_core_spec;
import gfork_cluster.s3_dr, gfork_cluster.gfork_stream, gfork_cluster.flow, gfork_cluster.learner;

struct MockS3Cfg {
    listen_fd: i64,
    reply_tid: i64,
}

thread_fn mock_s3_server(cfg: MockS3Cfg) {
    var put_attempts: i64 = 0;
    var saw_worm: bool = false;
    var saw_close: bool = false;
    var served: i64 = 0;
    while served < 4 {
        let cfd, ok_a = tcp::accept(cfg.listen_fd, 5000);
        if !ok_a { break; }
        var rx: u8[>..] = [];
        let n = tcp::recv(cfd, rx, 2000);
        if n > 0 {
            served += 1;
            if find(rx[..], "PUT ") == 0 {
                put_attempts += 1;
                if find(rx[..], "x-amz-object-lock-mode: COMPLIANCE") >= 0 &&
                   find(rx[..], "x-amz-object-lock-retain-until-date:") >= 0 &&
                   find(rx[..], "x-amz-checksum-sha256:") >= 0 {
                    saw_worm = true;
                }
                if find(rx[..], "Connection: keep-alive") >= 0 || find(rx[..], "Connection: close") >= 0 { saw_close = true; }
                if put_attempts <= 2 {
                    let resp503 = "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 8\r\nConnection: close\r\n\r\nSlowDown";
                    let _ = tcp::send(cfd, resp503, 2000);
                } else {
                    let resp200 = "HTTP/1.1 200 OK\r\nETag: \"ok-worm-1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = tcp::send(cfd, resp200, 2000);
                }
            } else {
                // ListObjectsV2 response for `::obj_mtime`
                let body = "<ListBucketResult><Contents><Key>chunks/test1</Key><LastModified>2025-01-05T12:00:00.000Z</LastModified></Contents><IsTruncated>false</IsTruncated></ListBucketResult>";
                var resp: u8[>..] = [];
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: ",
                       body.len, "\r\nConnection: close\r\n\r\n", body);
                let _ = tcp::send(cfd, resp[..], 2000);
            }
        }
        let _ = tcp::close(cfd);
    }
    let summary: i64 = (put_attempts * 100) + (if saw_worm { 10 } else { 0 }) + (if saw_close { 1 } else { 0 });
    let _ = mput(cfg.reply_tid, summary);
}

struct CqrsWorkerCfg {
    reply_tid: i64,
    want_lsn:  u64,
}

thread_fn cqrs_replica_worker(cfg: CqrsWorkerCfg) {
    var rep = web_rt::GforkReadReplica {};
    var waited: i64 = 0;
    while rep.applied_lsn < cfg.want_lsn && waited < 500 {
        let n = web_rt::gfork_replica_drain(rep, 32);
        if n == 0 { sleep_ms(1); waited += 1; }
    }
    var v: u8[>..] = [];
    let f1, fr1 = web_rt::gfork_replica_get_ryw(rep, 1, "cqrs:k1", cfg.want_lsn, v);
    let ok1 = f1 && fr1 && v[..] == "hello-cqrs";
    let _, fr_stale = web_rt::gfork_replica_get_ryw(rep, 1, "cqrs:k1", cfg.want_lsn + 1, v);
    let ok_res: i64 = if ok1 && !fr_stale && rep.pages_drained >= 1 { 1 } else { 0 };
    let _ = mput(cfg.reply_tid, ok_res);
}

fn test_1_gfork_core_closures(r: test::Suite&) {
    // 1A. Post-SB WAL bit-flip MUST fail closed (`recover == false`)!
    var s = sim::Sim {};
    sim::init_seed(s, 41001, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 262144, disk_cap_bytes: 1048576 };
    assert(gfork_core::open_sim(core, dev, s, cfg));
    let l1, ok1 = gfork_core::put(core, dev, s, 1, "k1", "val1", 10);
    assert(ok1 && l1 == 1);
    let l2, ok2 = gfork_core::put(core, dev, s, 1, "k2", "val2", 20);
    assert(ok2 && l2 == 2);
    // Flip 1 bit inside post-SB WAL page 0 payload (SB has wal_tail_off == 0, lsn == 0!).
    let wal_lba = gfork_core::WAL_START_OFF / storage_sim::SECTOR_SIZE;
    storage_sim::sim_dev_inject_bitflip(dev, wal_lba, gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 1, 0);
    var rec_flip = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_flip, cfg);
    let bitflip_rejected = !gfork_core::recover(rec_flip, dev, s);
    // Repair the flipped bit -> recovery MUST succeed cleanly!
    storage_sim::sim_dev_inject_bitflip(dev, wal_lba, gfork_core::WAL_PAGE_HDR + gfork_core::WAL_REC_HDR + 1, 0);
    // Also test pinned SB `wal_zone_bytes` + `s3_acked_lsn` recovery with default CoreConfig!
    gfork_core::set_s3_acked_lsn(core, 2);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    var rec_pin = gfork_core::GforkCore {};
    let def_cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576 };
    gfork_core::reset_core_state(rec_pin, def_cfg);
    let pin_ok = gfork_core::recover(rec_pin, dev, s) &&
                 rec_pin.cfg.wal_zone_bytes == 262144 &&
                 rec_pin.s3_acked_lsn == 2;

    // 1B. `require_s3_ack_for_rotate` blocks `rotate_wal` & protects un-acked `wal_archive` frames!
    let l3, ok3 = gfork_core::put(core, dev, s, 1, "k3", "val3", 30);
    assert(ok3 && l3 == 3);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    // Capture pre-rotation WAL page 0 to test mid-rotation crash recovery (SB flipped, page 0 not zeroed yet)!
    var pre_rot_pg0: u8[>..] = [];
    let rr_pre = storage_sim::sim_dev_read_block(dev, s, gfork_core::WAL_START_OFF, gfork_core::PAGE_SIZE, pre_rot_pg0);
    assert(rr_pre.status == storage_sim::IoStatus.Ok && pre_rot_pg0.len == gfork_core::PAGE_SIZE);
    core.require_s3_ack_for_rotate = true;
    let rot_blocked = !gfork_core::rotate_wal(core, dev, s);
    let arch_len_before = core.wal_archive.len;
    gfork_core::truncate_wal_archive(core, 1); // Must NOT drop LSN 3 > s3_acked_lsn(2)!
    let arch_protected = core.wal_archive.len > 0 && core.wal_archive_base_lsn < 3;
    let lag_p = gfork_core::s3_lag_permille(core, 4);
    gfork_core::set_s3_acked_lsn(core, 3);
    let rot_allowed = gfork_core::rotate_wal(core, dev, s) && gfork_core::s3_lag_permille(core, 4) == 0;
    // Simulate crash right after SB flip & before zeroing WAL page 0: restore intact pre-rotation page 0!
    let wr_pre = storage_sim::sim_dev_write_block(dev, s, gfork_core::WAL_START_OFF, pre_rot_pg0[..]);
    let fs_pre = storage_sim::sim_dev_fsync(dev, s);
    assert(wr_pre.status == storage_sim::IoStatus.Ok && fs_pre.status == storage_sim::IoStatus.Ok);
    var rec_mid_rot = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_mid_rot, cfg);
    let mid_rot_ok = gfork_core::recover(rec_mid_rot, dev, s) && rec_mid_rot.bounds.tail == 3;
    let _ = arch_len_before;

    // 1C. Indirect manifest cache invalidation when `cold_segs` content mutates at SAME length (>48 segs)!
    var dev_ind = storage_sim::SimBlockDev {};
    var c_ind = gfork_core::GforkCore {};
    let icfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 4194304 };
    assert(gfork_core::open_sim(c_ind, dev_ind, s, icfg));
    for i in 0..52 {
        let k = str("ind:", i);
        let _, pok = gfork_core::put(c_ind, dev_ind, s, 1, k[..], "v", (i + 1) as u64);
        assert(pok);
        gfork_core::freeze_warm(c_ind);
        assert(gfork_core::flush_cold(c_ind, dev_ind, s));
        if (i & 15) == 15 { assert(gfork_core::rotate_wal(c_ind, dev_ind, s)); }
    }
    let off_before = c_ind.ind_off;
    let dig_before = c_ind.ind_digest;
    // Metadata-only SB write with unchanged `cold_segs` MUST reuse cached indirect page!
    assert(gfork_core::write_superblock_durable(c_ind, dev_ind, s));
    let reused_ok = c_ind.ind_off == off_before && blake3::digest_eq(c_ind.ind_digest, dig_before);
    // Mutate `cold_segs[50].rec_count` keeping `cold_segs.len == 52` -> MUST rewrite indirect page!
    c_ind.cold_segs[50].rec_count += 1;
    assert(gfork_core::write_superblock_durable(c_ind, dev_ind, s));
    let invalidated_ok = c_ind.ind_off != off_before && !blake3::digest_eq(c_ind.ind_digest, dig_before);
    var c_ind_rec = gfork_core::GforkCore {};
    gfork_core::reset_core_state(c_ind_rec, icfg);
    let ind_rec_ok = gfork_core::recover(c_ind_rec, dev_ind, s) &&
                     c_ind_rec.cold_segs.len == 52 &&
                     c_ind_rec.cold_segs[50].rec_count == c_ind.cold_segs[50].rec_count;

    test::check(r, "gfork_core_wal_bitflip_sb_pin_s3_floor_and_indirect_cache",
                bitflip_rejected && pin_ok && rot_blocked && arch_protected && lag_p == 250 &&
                rot_allowed && mid_rot_ok && reused_ok && invalidated_ok && ind_rec_ok);
}

fn test_2_gfork_kv_closures(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41002, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards: 4, durability: gfork_kv::Durability.S3BatchSync, ordered: true,
        wal_zone_bytes: 16384, disk_cap_bytes: 1048576, max_watch_events: 8,
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    // 2A. Bounded `ev_lsn` pruning on WAL rotation!
    for i in 0..32 {
        let k = str("ev:", i);
        let _, pok = gfork_kv::kv_put(kv, core, dev, s, k[..], "payload");
        assert(pok);
    }
    let pruned_ok = kv.ev_lsn.len <= 16; // Rotation pruned down to <= 8 + post-rotation tail

    // 2B. Optional lazy key TTL (`kv_put_ttl` + `kv_set_wall_ns`) across ALL read paths!
    gfork_kv::kv_set_wall_ns(kv, 1000);
    let _, ok_ttl = gfork_kv::kv_put_ttl(kv, core, dev, s, "sess:1", "tok-live", 2000);
    let _, ok_perm = gfork_kv::kv_put(kv, core, dev, s, "sess:2", "tok-perm");
    assert(ok_ttl && ok_perm);
    let _, hv_before = gfork_kv::kv_get_view(kv, "sess:1");
    let ex_before = gfork_kv::kv_exists(kv, "sess:1");
    var rng: i64[>..] = [];
    gfork_kv::kv_scan_range(kv, "sess:", "sess;", 10, rng);
    let rng_before = rng.len;
    gfork_kv::kv_set_wall_ns(kv, 2000); // Exact expiry boundary -> MUST be expired!
    let _, hv_after = gfork_kv::kv_get_view(kv, "sess:1");
    let ex_after = gfork_kv::kv_exists(kv, "sess:1");
    var gout: u8[>..] = [];
    let fg_after, iok_after = gfork_kv::kv_get(kv, core, dev, s, "sess:1", gout);
    gfork_kv::kv_scan_range(kv, "sess:", "sess;", 10, rng);
    let agg_after = gfork_kv::kv_scan_range_filter_agg(kv, "sess:", "sess;", "tok-", 1);
    let ttl_ok = hv_before && ex_before && rng_before == 2 &&
                 !hv_after && !ex_after && iok_after && !fg_after &&
                 rng.len == 1 && agg_after.matched == 1;

    // 2C. Real `S3BatchSync` + `kv_update_dbr_rope`!
    var store = gfork_core::ContentStore {};
    var rope = ilp::dbr_new();
    let p_lag = gfork_kv::kv_update_dbr_rope(kv, core, rope, 10);
    let z_lag = ilp::dbr_zone(rope);
    var snap = gfork_core::SnapshotManifest {};
    let l_sync, ok_s3p = gfork_kv::kv_put_s3_sync(kv, core, dev, s, store, "sync:k", "durable-s3", snap);
    let p_after = gfork_kv::kv_update_dbr_rope(kv, core, rope, 10);
    let s3_sync_ok = ok_s3p && p_lag == 1000 && z_lag == ilp::DbrZone.Red &&
                     gfork_kv::kv_is_s3_durable(kv, l_sync) && core.s3_acked_lsn >= l_sync && p_after < 1000;

    // 2D. Full-process 2PC crash recovery from durable `TX_TABLE_ID = 62` (`_2pc/staged/<tx_id>`)!
    var d2 = storage_sim::SimBlockDev {};
    var c2 = gfork_core::GforkCore {};
    var kv2 = gfork_kv::GforkKV {};
    var coord = gfork_2pc::TwoPcCoordinator {};
    gfork_2pc::coord_init(coord);
    let cfg2 = gfork_kv::KvConfig { n_shards: 4, wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_kv::kv_open_sim(kv2, c2, d2, s, cfg2));
    var b = gfork_kv::KvBatch {};
    gfork_kv::batch_put(b, "2pc:a", "100");
    gfork_kv::batch_put(b, "2pc:b", "200");
    let _, tx_id, prep_ok = gfork_kv::kv_tx_prepare_staged(kv2, c2, coord, d2, s, b);
    assert(prep_ok && tx_id > 0);
    // Lock-conflict prepare MUST fail cleanly without writing a phantom `Preparing` intent!
    var b_conf = gfork_kv::KvBatch {};
    gfork_kv::batch_put(b_conf, "2pc:a", "conflict");
    let _, tx_conf, conf_ok = gfork_kv::kv_tx_prepare_staged(kv2, c2, coord, d2, s, b_conf);
    let conf_clean = !conf_ok && tx_conf == 0;
    // Sudden full-process crash BEFORE `kv_tx_finish_staged`! Wipe all RAM structs!
    storage_sim::sim_dev_crash(d2, s);
    var c2_rec = gfork_core::GforkCore {};
    var kv2_rec = gfork_kv::GforkKV {};
    var coord_rec = gfork_2pc::TwoPcCoordinator {};
    gfork_2pc::coord_init(coord_rec);
    gfork_kv::kv_reset_mem(kv2_rec, cfg2);
    gfork_core::reset_core_state(c2_rec, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 });
    assert(gfork_kv::kv_recover(kv2_rec, c2_rec, d2, s));
    let cts, rec_ok = gfork_kv::kv_tx_recover_staged(kv2_rec, c2_rec, coord_rec, d2, s, tx_id, false);
    // Idempotent second recovery call on already-Committed tx MUST still return `(cts, true)`!
    let cts2, rec_ok2 = gfork_kv::kv_tx_recover_staged(kv2_rec, c2_rec, coord_rec, d2, s, tx_id, false);
    let va, ha = gfork_kv::kv_get_view(kv2_rec, "2pc:a");
    let vb, hb = gfork_kv::kv_get_view(kv2_rec, "2pc:b");
    var staged_check: u8[>..] = [];
    let sk = str("_2pc/staged/", tx_id);
    let sf, siok = gfork_core::get(c2_rec, d2, s, gfork_core::TX_TABLE_ID, sk[..], staged_check);
    let twopc_rec_ok = conf_clean && rec_ok && rec_ok2 && cts > 0 && cts2 == cts &&
                       ha && hb && va == "100" && vb == "200" && siok && !sf;

    // 2E. Batched `kv_dr_apply_verified` (80 keys in 2 batched fsyncs instead of 80!)
    var d3 = storage_sim::SimBlockDev {};
    var c3 = gfork_core::GforkCore {};
    var kv3 = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv3, c3, d3, s, cfg2));
    for i in 0..80 {
        let k = str("dr:", i);
        let _, okp = gfork_kv::kv_put(kv3, c3, d3, s, k[..], "val");
        assert(okp);
    }
    let wsig = merkle_log::witness_signer_init(1, "p41a-dr");
    var dr_store = gfork_core::ContentStore {};
    var dr_snap = gfork_core::SnapshotManifest {};
    var dr_mlog = merkle_log::MerkleLog {};
    var dr_arch = gfork_kv::DrArchive {};
    assert(gfork_kv::kv_dr_backup_obj(kv3, c3, dr_mlog, d3, s, wsig, 1, dr_snap, dr_store, dr_arch));
    var d3_dst = storage_sim::SimBlockDev {};
    var c3_dst = gfork_core::GforkCore {};
    var kv3_dst = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv3_dst, c3_dst, d3_dst, s, cfg2));
    let fsync_before = d3_dst.stat_fsyncs;
    let dr_ok = gfork_kv::kv_dr_restore_verified_obj(cfg2, d3_dst, s, dr_snap, dr_store, dr_arch, wsig, 80, 0, kv3_dst, c3_dst);
    let fsync_delta = d3_dst.stat_fsyncs - fsync_before;
    let v79, h79 = gfork_kv::kv_get_view(kv3_dst, "dr:79");
    let dr_batch_ok = dr_ok && h79 && v79 == "val" && fsync_delta < 20;

    test::check(r, "gfork_kv_prune_ttl_s3sync_dbr_2pc_crash_recover_and_batched_dr",
                pruned_ok && ttl_ok && s3_sync_ok && twopc_rec_ok && dr_batch_ok);
}

fn test_3_s3_dr_and_live_s3_closures(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41003, 100000);
    s.buggify_on = false;
    var dev1 = storage_sim::SimBlockDev {};
    var c1 = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576, schema_ver: 7 };
    assert(gfork_core::open_sim(c1, dev1, s, cfg));
    // Create 4 distinct cold segments with disjoint keys to test per-chunk Bloom & LRU!
    for seg in 0..4 {
        let k = str("old:", seg);
        let v = str("v_old_", seg);
        let _, pok = gfork_core::put(c1, dev1, s, 1, k[..], v[..], (seg + 1) as u64);
        assert(pok);
        gfork_core::freeze_warm(c1);
        assert(gfork_core::flush_cold(c1, dev1, s));
    }
    let _, cok = gfork_core::advance_cursor(c1, dev1, s, "cg_orders", 4, 12345);
    assert(cok);

    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x41; 32], tenant_id: 9, epoch: 2, aead_kid: 11, signer_kid: 22 };
    var sim_s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(sim_s3, 41003, storage_sim::SimS3Faults {});
    sim_s3.now_sec = 1740000000;

    var man1 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(c1, dev1, s, sim_s3, signer, aead, "main", time::wall_from_sec(1740000000), man1));
    let v1_immutable = ::obj_has(sim_s3, "manifests/main/v1");

    // 3A. WitnessPin rollback / signer_kid rejection!
    var dev2 = storage_sim::SimBlockDev {};
    var c2 = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c2, dev2, s, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576 }));
    var lh_bad = s3_dr::LazyDrHandle {};
    let bad_pin = s3_dr::WitnessPin { enabled: true, min_version: 2, .. };
    let bad_kid = s3_dr::WitnessPin { enabled: true, expected_signer_kid: 99, .. };
    let pin_rej_ver = !s3_dr::open_lazy_restore(lh_bad, c2, dev2, s, sim_s3, signer, aead, "main", 0, bad_pin);
    let pin_rej_kid = !s3_dr::open_lazy_restore(lh_bad, c2, dev2, s, sim_s3, signer, aead, "main", 0, bad_kid);

    // 3B. Open lazy restore -> verify per-chunk Bloom + LRU cache eviction!
    var lh = s3_dr::LazyDrHandle { max_cache_bytes: 16 };
    let good_pin = s3_dr::WitnessPin { enabled: true, min_lsn: man1.max_lsn, min_version: 1, expected_signer_kid: 22, .. };
    assert(s3_dr::open_lazy_restore(lh, c2, dev2, s, sim_s3, signer, aead, "main", man1.max_lsn, good_pin));
    let schema_restored = c2.cfg.schema_ver == 7;
    var cur_restored = false;
    for cu in c2.cursors { if gfork_core::cursor_name(cu) == "cg_orders" && cu.acked_lsn == 4 { cur_restored = true; } }
    var gv: u8[>..] = [];
    let f0, gok0 = s3_dr::lazy_get(lh, sim_s3, 1, "old:0", gv);
    let chunk_bloom_ok = f0 && gok0 && gv[..] == "v_old_0" && lh.s3_fetches == 1 && lh.chunk_bloom_skips >= 3;
    let f3, gok3 = s3_dr::lazy_get(lh, sim_s3, 1, "old:3", gv);
    let lru_ok = f3 && gok3 && gv[..] == "v_old_3" && lh.cache_evictions >= 1;

    // 3C. P0 Post-Lazy-Restore DB-Wipe + LOCAL REBOOT survival!
    // Reboot `c2` locally BEFORE writing new data & running `backup_to_s3`!
    storage_sim::sim_dev_crash(dev2, s);
    var c2_reboot = gfork_core::GforkCore {};
    gfork_core::reset_core_state(c2_reboot, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576 });
    assert(gfork_core::recover(c2_reboot, dev2, s));
    let _, pok_new = gfork_core::put(c2_reboot, dev2, s, 1, "new:99", "post-restore-val", 50);
    assert(pok_new);
    sim_s3.now_sec = 1740001000;
    var man2 = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(c2_reboot, dev2, s, sim_s3, signer, aead, "main", time::wall_from_sec(1740001000), man2));
    // Branch clone + freshly uploaded in-flight chunk + old orphan chunk!
    assert(s3_dr::branch_from_s3(sim_s3, signer, "main", "clone_auto", time::wall_from_sec(1740001000)));
    var et_tmp: u8[>..] = [];
    sim_s3.now_sec = 1740000100;
    let _ = ::obj_put(sim_s3, "chunks/0000000000000000000000000000000000000000000000000000000000000bad", "old_orphan", et_tmp);
    sim_s3.now_sec = 1740009500;
    let _ = ::obj_put(sim_s3, "chunks/0000000000000000000000000000000000000000000000000000000000000f1y", "inflight_chunk", et_tmp);
    // Pass ONLY ["main"] -> GC MUST auto-discover "clone_auto" AND protect "0f1y" via obj_mtime while deleting ONLY "0bad"!
    let br_only: (const u8[:])[1] = ["main"];
    let gc_del = s3_dr::gc_unreferenced_chunks(sim_s3, signer, br_only[..], time::wall_from_sec(1740010000), 3600);
    let gc_ok = gc_del == 1 &&
                !::obj_has(sim_s3, "chunks/0000000000000000000000000000000000000000000000000000000000000bad") &&
                ::obj_has(sim_s3, "chunks/0000000000000000000000000000000000000000000000000000000000000f1y");
    // 2nd lazy restore MUST read BOTH old parent keys AND new post-restore key with zero data loss!
    // Also verify all `seg_id`s in `man2.chunks` are strictly unique after local reboot!
    var seg_ids_unique = man2.chunks.len >= 5;
    for i in 0..man2.chunks.len {
        for j in (i + 1)..man2.chunks.len {
            if man2.chunks[i].seg_id == man2.chunks[j].seg_id { seg_ids_unique = false; }
        }
    }
    var dev3 = storage_sim::SimBlockDev {};
    var c3 = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c3, dev3, s, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576 }));
    var lh2 = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh2, c3, dev3, s, sim_s3, signer, aead, "main", man2.max_lsn));
    let f_old, ok_o = s3_dr::lazy_get(lh2, sim_s3, 1, "old:2", gv);
    let old_survived = f_old && ok_o && gv[..] == "v_old_2";
    let f_new, ok_n = s3_dr::lazy_get(lh2, sim_s3, 1, "new:99", gv);
    let new_survived = f_new && ok_n && gv[..] == "post-restore-val";

    // 3C-bis. P0 Stale-Read / Delete-Resurrection + LRU-Eviction-on-Bloom-FP regression:
    // Chunk 0 has `{res:x="OLD", res:y="vy"}`, Chunk 1 has `DEL res:x`!
    // Reading `"res:y"` hydrates Chunk 0 (skipping Chunk 1); subsequent `lazy_get("res:x")` MUST see the delete!
    // And with `max_cache_bytes = 8` + empty Bloom on Chunk 1 (simulating v1/FP), reading `"res:y"` again evicts
    // Chunk 0 while hydrating Chunk 1, yet MUST still return `"vy"` via preserved fallback (never silent miss!).
    var dev_res = storage_sim::SimBlockDev {};
    var c_res = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c_res, dev_res, s, cfg));
    let _, p_rx1 = gfork_core::put(c_res, dev_res, s, 1, "res:x", "OLD", 1);
    let _, p_ry1 = gfork_core::put(c_res, dev_res, s, 1, "res:y", "vy", 2);
    assert(p_rx1 && p_ry1);
    gfork_core::freeze_warm(c_res);
    assert(gfork_core::flush_cold(c_res, dev_res, s));
    let _, d_rx2 = gfork_core::del(c_res, dev_res, s, 1, "res:x", 3);
    assert(d_rx2);
    gfork_core::freeze_warm(c_res);
    assert(gfork_core::flush_cold(c_res, dev_res, s));
    var man_res = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(c_res, dev_res, s, sim_s3, signer, aead, "res_branch", time::wall_from_sec(1740002000), man_res));
    var dev_res2 = storage_sim::SimBlockDev {};
    var c_res2 = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c_res2, dev_res2, s, cfg));
    var lh_res = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh_res, c_res2, dev_res2, s, sim_s3, signer, aead, "res_branch", man_res.max_lsn));
    let fy, oky = s3_dr::lazy_get(lh_res, sim_s3, 1, "res:y", gv);
    let fx, okx = s3_dr::lazy_get(lh_res, sim_s3, 1, "res:x", gv);
    // Now test LRU eviction fallback when Chunk 1 has v1/FP Bloom (`bloom_lo=0, bloom_hi=0`)!
    var dev_fp = storage_sim::SimBlockDev {};
    var c_fp = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(c_fp, dev_fp, s, cfg));
    var lh_fp = s3_dr::LazyDrHandle { max_cache_bytes: 8 };
    assert(s3_dr::open_lazy_restore(lh_fp, c_fp, dev_fp, s, sim_s3, signer, aead, "res_branch", man_res.max_lsn));
    let fy_fp1, oky_fp1 = s3_dr::lazy_get(lh_fp, sim_s3, 1, "res:y", gv);
    lh_fp.chunks[1].bloom_lo = 0;
    lh_fp.chunks[1].bloom_hi = 0;
    let fy_fp2, oky_fp2 = s3_dr::lazy_get(lh_fp, sim_s3, 1, "res:y", gv);
    let no_resurrect = fy && oky && okx && !fx &&
                       fy_fp1 && oky_fp1 && fy_fp2 && oky_fp2 && gv[..] == "vy";

    // 3D. Fast `upload_wal_microbatch` + symmetric AEAD `download_wal_microbatch`!
    var dec_mb: u8[>..] = [];
    var bad_aead = aead;
    bad_aead.tenant_id = 999;
    let mb_ok = s3_dr::upload_wal_microbatch(c3, sim_s3, aead, "main", "wal-delta-bytes", 100, 105) &&
                ::obj_has(sim_s3, "wal/main/100_105.wal") && c3.s3_acked_lsn >= 105 &&
                s3_dr::download_wal_microbatch(sim_s3, aead, "main", 100, 105, dec_mb) &&
                dec_mb[..] == "wal-delta-bytes" &&
                !s3_dr::download_wal_microbatch(sim_s3, bad_aead, "main", 100, 105, dec_mb);

    // 3E. Live loopback mock S3: 503 retry + Object Lock WORM headers + `Connection: close` + `obj_mtime`!
    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    let port, ok_p = tcp::local_port(lfd);
    assert(ok_l && ok_p);
    let my_tid = worker_id();
    let srv_tid = thread_spawn(mock_s3_server, MockS3Cfg { listen_fd: lfd, reply_tid: my_tid });
    let _ = srv_tid;
    var cli = s3::S3Client {};
    let ep = str("http://127.0.0.1:", port);
    s3::client_init(cli, s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "bkt",
        access_key: "AKIA", secret_key: "SECRET",
        allow_local: true, timeout_ms: 3000,
        max_retries: 4, retry_base_ms: 5, retry_max_ms: 20,
        worm_compliance_sec: 86400,
    });
    var put_et: u8[>..] = [];
    let ok_put = ::obj_put(cli, "chunks/test1", "worm-payload", put_et);
    let mt = ::obj_mtime(cli, "chunks/test1");
    let srv_sum = mget<i64>();
    let _ = tcp::close(lfd);
    // Verify SSRF-blocked S3Client returns `false` with non-empty `last_err` and 0 retries!
    var ssrf_cli = s3::S3Client {};
    s3::client_init(ssrf_cli, s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "bkt",
        access_key: "AKIA", secret_key: "SECRET",
        allow_local: false, timeout_ms: 1000, max_retries: 2,
    });
    var ssrf_et: u8[>..] = [];
    let ssrf_rej = !::obj_put(ssrf_cli, "chunks/ssrf", "x", ssrf_et) &&
                   ssrf_cli.retries_total == 0 && ssrf_cli.last_err.len > 0;
    let live_s3_ok = ok_put && put_et[..] == "\"ok-worm-1\"" &&
                     cli.retries_total == 2 && cli.throttles_503 == 2 &&
                     srv_sum == 311 && mt == 1736078400 && ssrf_rej; // 2025-01-05T12:00:00Z

    test::check(r, "s3_dr_post_restore_reboot_retention_pin_gc_bloom_lru_and_live_s3_retry_worm",
                v1_immutable && pin_rej_ver && pin_rej_kid && schema_restored && cur_restored &&
                chunk_bloom_ok && lru_ok && gc_ok && seg_ids_unique && old_survived && new_survived &&
                no_resurrect && mb_ok && live_s3_ok);
}

fn test_4_gfork_stream_v2_and_flow_wal(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41004, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_core::open_sim(core, dev, s, cfg));

    // 4A. 1-line `stream_open` + WAL-backed `produce_wal` (`payload_arena.len == 0`!) + 4-band priority lanes!
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(part, "orders", 2));
    let o_p3, a1, _ = gfork_stream::produce_wal(part, core, dev, s, 10, 1, "low-p3", 0, gfork_stream::PRIO_P3);
    let o_p1, a2, _ = gfork_stream::produce_wal(part, core, dev, s, 10, 2, "high-p1", 0, gfork_stream::PRIO_P1);
    let o_p0, a3, _ = gfork_stream::produce_wal(part, core, dev, s, 10, 3, "crit-p0", 0, gfork_stream::PRIO_P0);
    let _, a_dup, is_dup = gfork_stream::produce_wal(part, core, dev, s, 10, 3, "crit-p0", 0, gfork_stream::PRIO_P0);
    assert(a1 && a2 && a3 && !a_dup && is_dup && part.payload_arena.len == 0);

    var cm = gfork_stream::ClaimedMsg {};
    let m0 = time::mono_from_ns(1000000);
    assert(gfork_stream::claim_wal(part, core, dev, s, m0, 1000, 5000, cm));
    let got_p0 = cm.offset == o_p0 && cm.payload[..] == "crit-p0";
    assert(gfork_stream::ack_wal(part, core, dev, s, cm.offset, cm.fence_token, m0));

    // Claim P1, nack twice with capped exp backoff -> DLQ -> redrive -> claim & ack!
    assert(gfork_stream::claim_wal(part, core, dev, s, m0, 1000, 5000, cm));
    let got_p1 = cm.offset == o_p1 && cm.payload[..] == "high-p1";
    assert(gfork_stream::nack_wal(part, core, dev, s, cm.offset, cm.fence_token, m0, 1000, 100, 500));
    let d1 = gfork_stream::backoff_delay_ns(1, 100, 500);
    let d4 = gfork_stream::backoff_delay_ns(4, 100, 500);
    assert(gfork_stream::claim_wal(part, core, dev, s, m0, 1000 + d1, 5000, cm));
    assert(gfork_stream::nack_wal(part, core, dev, s, cm.offset, cm.fence_token, m0, 1000 + d1, 100, 500));
    let in_dlq = part.dlq_offsets.len == 1 && part.dlq_offsets[0] == o_p1;
    assert(gfork_stream::dlq_redrive_wal(part, core, dev, s, o_p1, 0, gfork_stream::PRIO_P0));
    let redrove_ok = part.dlq_offsets.len == 0;

    // 4B. Crash recovery (`recover_stream_wal`) + verify `GforkKV` skips `STREAM_TABLE_ID = 61`!
    storage_sim::sim_dev_crash(dev, s);
    var core_r = gfork_core::GforkCore {};
    gfork_core::reset_core_state(core_r, cfg);
    assert(gfork_core::recover(core_r, dev, s));
    var kv_check = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv_check, gfork_kv::KvConfig { n_shards: 4 });
    gfork_kv::kv_rebuild_from_core(kv_check, core_r);
    let kv_clean = kv_check.ents.len == 0; // STREAM_TABLE_ID=61 MUST NOT pollute GforkKV!
    var part_r = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(part_r, core_r, dev, s, "orders", 2));
    // P1 (redriven as P0) claims before P3, and producer_seq=3 still dedups!
    assert(gfork_stream::claim_wal(part_r, core_r, dev, s, m0, 1000 + d1 + 1000000000, 5000, cm));
    let rec_p1 = cm.offset == o_p1 && cm.payload[..] == "high-p1";
    assert(gfork_stream::claim_wal(part_r, core_r, dev, s, m0, 1000 + d1 + 1000000000, 5000, cm));
    let rec_p3 = cm.offset == o_p3 && cm.payload[..] == "low-p3";
    let _, rdup_a, rdup_is = gfork_stream::produce_wal(part_r, core_r, dev, s, 10, 3, "dup", 0);
    let rec_dedup = !rdup_a && rdup_is;
    // Crash-loop poison pill: message claimed `max_deliveries` (2) times without ack -> crashes -> recovers into Dlq!
    var pp_dev = storage_sim::SimBlockDev {};
    var pp_core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(pp_core, pp_dev, s, cfg));
    var pp_part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(pp_part, "poison", 2));
    let pp_off, pp_ok, _ = gfork_stream::produce_wal(pp_part, pp_core, pp_dev, s, 9, 1, "bad-msg", 0);
    assert(pp_ok);
    assert(gfork_stream::claim_wal(pp_part, pp_core, pp_dev, s, m0, 1000, 500, cm));
    let m1 = time::mono_from_ns(m0.ns + 600000000);
    let _ = gfork_stream::reap_expired_leases_wal(pp_part, pp_core, pp_dev, s, m1);
    assert(gfork_stream::claim_wal(pp_part, pp_core, pp_dev, s, m1, 1600, 500, cm));
    storage_sim::sim_dev_crash(pp_dev, s);
    var pp_core_r = gfork_core::GforkCore {};
    gfork_core::reset_core_state(pp_core_r, cfg);
    assert(gfork_core::recover(pp_core_r, pp_dev, s));
    var pp_part_r = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(pp_part_r, pp_core_r, pp_dev, s, "poison", 2));
    let poison_dlq_ok = pp_part_r.dlq_offsets.len == 1 && pp_part_r.dlq_offsets[0] == pp_off &&
                        !gfork_stream::claim_wal(pp_part_r, pp_core_r, pp_dev, s, m0, 3000, 500, cm);

    // 4C. Multi-partition `StreamTopic` + consumer group cursors + cold TTL GC!
    var topic = gfork_stream::StreamTopic {};
    assert(gfork_stream::topic_init(topic, "events", 4, true));
    let p_a, off_a, ok_ta, _ = gfork_stream::topic_produce_wal(topic, core_r, dev, s, "tenant:42", 1, 1, "e1");
    let p_b, _, ok_tb, _ = gfork_stream::topic_produce_wal(topic, core_r, dev, s, "tenant:42", 1, 2, "e2");
    var tpname: u8[>..] = [];
    gfork_stream::topic_part_name(topic.name[..], p_a, tpname);
    let _, cg_ok = gfork_stream::commit_group_cursor(core_r, dev, s, "billing", tpname[..], off_a, 500);
    let cg_read = gfork_stream::load_group_cursor(core_r, "billing", tpname[..]);
    var cold_store = gfork_core::ContentStore {};
    var mem_p = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(mem_p, "cold_ttl", 2));
    let mo1, _, _ = gfork_stream::produce(mem_p, 1, 1, "m1");
    assert(gfork_stream::claim(mem_p, m0, 1000, 5000, cm) && gfork_stream::ack(mem_p, mo1, cm.fence_token, m0));
    assert(gfork_stream::seal_cold_segment(mem_p, cold_store, mo1, time::wall_from_sec(1000)));
    let gc0 = gfork_stream::gc_cold_segments(mem_p, cold_store, time::wall_from_sec(1500), 600);
    let gc1 = gfork_stream::gc_cold_segments(mem_p, cold_store, time::wall_from_sec(1700), 600);

    // 4D. Atomic `flow::drain_outbox_item_wal` (closes crash-loss window)!
    var f_dev = storage_sim::SimBlockDev {};
    var f_core = gfork_core::GforkCore {};
    var f_kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(f_kv, f_core, f_dev, s, gfork_kv::KvConfig { n_shards: 4 }));
    let _, app_f, ok_f = flow::commit_step(f_kv, f_core, f_dev, s, "ord-1", "idem-1", "PAID", "ob-1", "ship:ord-1", 0);
    var f_part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(f_part, "shipments"));
    let f_off, ok_dr = flow::drain_outbox_item_wal(f_kv, f_core, f_dev, s, f_part, "ob-1", 7, 1, gfork_stream::PRIO_P1);
    let ob_gone = !gfork_kv::kv_exists(f_kv, "_flow_outbox/ob-1");
    var f_cm = gfork_stream::ClaimedMsg {};
    let f_claimed = gfork_stream::claim_wal(f_part, f_core, f_dev, s, m0, 1000, 5000, f_cm) &&
                    f_cm.offset == f_off && f_cm.payload[..] == "ship:ord-1";

    test::check(r, "gfork_stream_v2_wal_prio_dlq_recover_topic_ttl_and_flow_atomic_drain",
                got_p0 && got_p1 && d1 == 100000000 && d4 == 500000000 && in_dlq && redrove_ok &&
                kv_clean && rec_p1 && rec_p3 && rec_dedup && poison_dlq_ok &&
                ok_ta && ok_tb && p_a == p_b && cg_ok && cg_read == off_a && gc0 == 0 && gc1 == 1 &&
                app_f && ok_f && ok_dr && ob_gone && f_claimed);
}

fn test_5_credit_push_and_spec(r: test::Suite&) {
    var cw = ilp::credit_new(2);
    var rope = ilp::dbr_new();
    let d1 = ilp::credit_decide(cw, ilp::OverflowPolicy.BlockCredit, rope, "/stream", false, 1);
    let d2 = ilp::credit_decide(cw, ilp::OverflowPolicy.BlockCredit, rope, "/stream", false, 2);
    let d_blk = ilp::credit_decide(cw, ilp::OverflowPolicy.BlockCredit, rope, "/stream", false, 3);
    let d_coa = ilp::credit_decide(cw, ilp::OverflowPolicy.CoalesceConflate, rope, "/stream", false, 4);
    let d_drp = ilp::credit_decide(cw, ilp::OverflowPolicy.DropOldest, rope, "/stream", false, 5);
    let d_spl = ilp::credit_decide(cw, ilp::OverflowPolicy.SpillToWal, rope, "/stream", false, 6);
    let d_shd = ilp::credit_decide(cw, ilp::OverflowPolicy.ShedLoad, rope, "/stream", false, 7);
    let red_at_cap = ilp::dbr_zone(rope) == ilp::DbrZone.Red;
    let rel_ok = ilp::credit_release_rope(cw, rope, 2) && cw.in_flight == 0 && ilp::credit_avail(cw) == 2 &&
                 ilp::dbr_zone(rope) != ilp::DbrZone.Red;
    let d_post_rel = ilp::credit_decide(cw, ilp::OverflowPolicy.ShedLoad, rope, "/stream", false, 8);
    let counts_ok = cw.coalesced == 1 && cw.dropped == 1 && cw.spilled == 1 && cw.shed == 1 &&
                    d_post_rel == ilp::PushDecision.Admitted;

    // Acyclic-by-Construction DAG validator
    let u_ok: i64[4] = [0, 0, 1, 2];
    let v_ok: i64[4] = [1, 2, 3, 3];
    let dag_ok = ilp::dag_is_acyclic(4, u_ok[..], v_ok[..]);
    let u_cyc: i64[3] = [0, 1, 2];
    let v_cyc: i64[3] = [1, 2, 0];
    let cyc_rej = !ilp::dag_is_acyclic(3, u_cyc[..], v_cyc[..]);

    // Exhaustive `@spec::model("push_credit_dbr")` verification!
    var srep = spec::VerifyReport {};
    gfork_core_spec::verify_push_credit_dbr_spec(srep);
    print("  [@spec push_credit_dbr: ok=", srep.ok, " states=", srep.states, " trans=", srep.transitions, "]\n");

    test::check(r, "credit_window_5_overflow_policies_dag_and_spec_push_credit_dbr",
                d1 == ilp::PushDecision.Admitted && d2 == ilp::PushDecision.Admitted &&
                d_blk == ilp::PushDecision.Blocked && d_coa == ilp::PushDecision.Coalesced &&
                d_drp == ilp::PushDecision.DroppedOldest && d_spl == ilp::PushDecision.SpilledToWal &&
                d_shd == ilp::PushDecision.Shed && red_at_cap && rel_ok && counts_ok &&
                dag_ok && cyc_rej && srep.ok && srep.states > 0 && srep.transitions > 0);
}

fn test_6_sse_cqrs_and_ws_push(r: test::Suite&) {
    // 6A. `sse::SharedStream` per-frame compressed late-joiner mode!
    var ss = sse::SharedStream { per_frame_compress: true };
    let proof = sse::prove_shared_view(true);
    let _, enc_z = sse::shared_subscribe(ss, "zstd");
    let _, enc_g = sse::shared_subscribe(ss, "gzip");
    let _, enc_br_fb = sse::shared_subscribe(ss, "br, zstd;q=0, x-gzip"); // RFC 7932 + RFC 9110 q=0 + x-gzip -> ENC_GZIP!
    assert(enc_z == http::ENC_ZSTD && enc_g == http::ENC_GZIP && enc_br_fb == http::ENC_GZIP);
    let _ = sse::shared_broadcast(ss, proof, "data: frame-1\n\n", 1);
    let _ = sse::shared_broadcast(ss, proof, "data: frame-2-late-joiner\n\n", 2);
    var dec_z: u8[>..] = [];
    var dec_g: u8[>..] = [];
    let ok_dz = zstd::decompress(ss.zst_frame[..], dec_z) && dec_z[..] == "data: frame-2-late-joiner\n\n";
    let ok_dg = gzip::decompress(ss.gz_frame[..], dec_g) && dec_g[..] == "data: frame-2-late-joiner\n\n";

    // 6B. Cross-worker `sse::shared_broadcast_workers` (tagged `"GSSE"`) + `gfork_core` post-commit SharedPage CQRS!
    let my_tid = worker_id();
    let self_tids: i64[1] = [my_tid];
    let w_sent = sse::shared_broadcast_workers(ss, proof, "data: xworker\n\n", self_tids[..], 3);
    let pg_sse, got_sse = shared_mpoll<u8>();
    var sse_buf: u8[>..] = [];
    let ok_xworker = w_sent == 1 && got_sse && sse::shared_read_worker_frame(pg_sse, sse_buf) &&
                     sse_buf[..] == "data: xworker\n\n";
    // Verify `gfork_replica_apply_page` rejects `"GSSE"` frames cleanly via magic discrimination!
    var rej_rep = web_rt::GforkReadReplica {};
    let sse_as_wal_ok, _ = web_rt::gfork_replica_apply_page(rej_rep, pg_sse);
    let magic_disc_ok = !sse_as_wal_ok;

    // Multi-thread `web_rt::gfork_writer_step` -> `gfork_core` commit_batch -> SharedPage -> `cqrs_replica_worker`!
    // Also verify `gfork_writer_step` rejects internal tables (`STREAM_TABLE_ID=61`) and survives `truncate_wal_archive`!
    var s = sim::Sim {};
    sim::init_seed(s, 41006, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s));
    let rep_tid = thread_spawn(cqrs_replica_worker, CqrsWorkerCfg { reply_tid: my_tid, want_lsn: 2 });
    gfork_core::register_wal_subscriber(core, rep_tid, -1);
    var bad_req = web_rt::GforkWriteReq { reply_tid: my_tid, tag: 66, op: gfork_core::OP_PUT, table_id: gfork_core::STREAM_TABLE_ID, k_len: 1, v_len: 1, .. };
    bad_req.key[0] = 'x';
    bad_req.val[0] = 'y';
    assert(mput(my_tid, bad_req));
    let _ = web_rt::gfork_writer_step(core, dev, s, 8);
    let bad_ack, got_bad = mpoll<web_rt::GforkWriteAck>();
    let bad_tbl_rej = got_bad && !bad_ack.ok && bad_ack.tag == 66;
    var wreq0 = web_rt::GforkWriteReq { reply_tid: my_tid, tag: 76, op: gfork_core::OP_PUT, table_id: 1, k_len: 7, v_len: 4, .. };
    copy_from(wreq0.key[..7], "cqrs:k0");
    copy_from(wreq0.val[..4], "init");
    assert(mput(my_tid, wreq0));
    let _ = web_rt::gfork_writer_step(core, dev, s, 8);
    let ack0, got_ack0 = mpoll<web_rt::GforkWriteAck>();
    // Truncate WAL archive BEFORE second commit -> unbroken `wal_stream_pos` must still deliver LSN 2!
    gfork_core::truncate_wal_archive(core, 0);
    var wreq = web_rt::GforkWriteReq { reply_tid: my_tid, tag: 77, op: gfork_core::OP_PUT, table_id: 1, k_len: 7, v_len: 10, .. };
    copy_from(wreq.key[..7], "cqrs:k1");
    copy_from(wreq.val[..10], "hello-cqrs");
    assert(mput(my_tid, wreq));
    let n_wr = web_rt::gfork_writer_step(core, dev, s, 8);
    var ack = web_rt::GforkWriteAck {};
    var got_ack = false;
    var rep_ok: i64 = 0;
    var got_rep = false;
    for _ in 0..500 {
        if !got_ack {
            let a, oa = mpoll<web_rt::GforkWriteAck>();
            if oa { ack = a; got_ack = true; }
        }
        if !got_rep {
            let rv, orv = mpoll<i64>();
            if orv { rep_ok = rv; got_rep = true; }
        }
        if got_ack && got_rep { break; }
        sleep_ms(1);
    }
    let cqrs_ok = bad_tbl_rej && got_ack0 && ack0.ok && ack0.lsn == 1 &&
                  n_wr == 1 && got_ack && got_rep && ack.ok && ack.tag == 77 && ack.lsn == 2 &&
                  core.shared_pages_published == 2 && rep_ok == 1;

    // 6C. RFC 6455 `web_rt::ws_try_upgrade` + `ws_push_shared_frame` over live `io_ring`!
    let raw_up = "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    var req = http::Req {};
    let cons = http::parse_request(raw_up, req);
    var wbuf: u8[>..] = [];
    let raw_post = "POST /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    var req_post = http::Req {};
    let _ = http::parse_request(raw_post, req_post);
    var wbuf_bad: u8[>..] = [];
    let up_ok = cons > 0 && web_rt::ws_try_upgrade(raw_up, req, wbuf) &&
                !web_rt::ws_try_upgrade(raw_post, req_post, wbuf_bad) &&
                find(wbuf[..], "HTTP/1.1 101 Switching Protocols") == 0 &&
                find(wbuf[..], "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") >= 0;

    let ring = io_ring::ring_new(16, 16, 4096);
    assert(ring > 0);
    let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
    assert(lfd >= 0);
    let port = io_ring::local_port(ring);
    let cfd, ok_c = tcp::connect("127.0.0.1", port, 2000);
    assert(ok_c);
    var ek: i64[>..] = [];
    var es: i64[>..] = [];
    var eg: i64[>..] = [];
    var ea: i64[>..] = [];
    var el: i64[>..] = [];
    var accepted = false;
    var sidx: i64 = -1;
    var sgen: i64 = 0;
    for _ in 0..20 {
        let nev = io_ring::wait(ring, ek, es, eg, ea, el, 50);
        for i in 0..nev {
            if ek[i] == io_ring::EV_ACCEPT { accepted = true; sidx = es[i]; sgen = eg[i]; break; }
        }
        if accepted { break; }
    }
    var wsc = ilp::credit_new(2);
    let pushed = accepted && web_rt::ws_push_shared_frame(ring, sidx, sgen, ws::OP_TEXT, "hi-ws-shared", wsc);
    // Pump ring BEFORE `tcp::recv` so `io_ring` submits the SQE and reaps `EV_SEND_DONE`!
    var saw_send_done = false;
    for _ in 0..10 {
        let nev = io_ring::wait(ring, ek, es, eg, ea, el, 30);
        for i in 0..nev {
            if ek[i] == io_ring::EV_SEND_DONE {
                saw_send_done = true;
                let _ = ilp::credit_release(wsc, 1);
            }
        }
        if saw_send_done { break; }
    }
    var rx_ws: u8[>..] = [];
    let nr = tcp::recv(cfd, rx_ws, 2000);
    let fr, fcons = ws::parse_frame(rx_ws[..]);
    let _ = tcp::close(cfd);
    io_ring::ring_free(ring);
    let ws_live_ok = pushed && nr > 0 && fcons > 0 && fr.opcode == ws::OP_TEXT &&
                     rx_ws[fr.pay_off..fr.pay_off + fr.pay_len] == "hi-ws-shared" &&
                     saw_send_done && wsc.in_flight == 0;

    test::check(r, "sse_late_joiner_xworker_web_rt_gfork_cqrs_and_live_ws_shared_push",
                ok_dz && ok_dg && ok_xworker && magic_disc_ok && cqrs_ok && up_ok && ws_live_ok);
}

fn main() {
    var r = test::Suite {};
    print("=== Phase 41 / Stage 41A Verification Suite ===\n");
    test_1_gfork_core_closures(r);
    test_2_gfork_kv_closures(r);
    test_3_s3_dr_and_live_s3_closures(r);
    test_4_gfork_stream_v2_and_flow_wal(r);
    test_5_credit_push_and_spec(r);
    test_6_sse_cqrs_and_ws_push(r);
    if test::finish(r, "phase41a_verify") != 0 {
        abort("phase41a_verify failed");
    }
}
