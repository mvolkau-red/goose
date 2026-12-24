// Stage 34B Comprehensive Verification Suite (`test/phase34b_verify.goose`):
//   1. Tier A-Tooling: `prof::rdtscp()`, `prof::repeat_test`, `os::pin_thread`, `linear HugeBuf`
//   2. Tier A-Tooling: `ilp::prefetch_gather_u64`/`prefetch_pipeline`, `SingleFlight`, O(1) `RollingSet`
//   3. Tier C `@verify::shadow("crc32::crc32c_pure_ref")` (Goose fn + custom `extern fn`)
//   4. Native `@spec::model("gfork_2pc")` exact verification (0 violations, 0 deadlocks, crash witnesses)
//   5. Share-nothing sharded `GforkKV` (1-shard default + 16-shard): Hot zero-copy, Cold O_DIRECT, MLP `mget`
//   6. `ordered = true` branchless `select` range scan & `StrPat` pattern pub/sub (`orders/${region}/${id}`)
//   7. Durable `_cursors`, `_dlq/<group>/<lsn>` poison-pill quarantine/replay, & `_idem/<key>` idempotency
//   8. Cross-shard Durable-Intent 2PC: normal commit, lock-conflict abort, crash-recovery commit & abort
//   9. Total-Cluster-Annihilation PITR DR: positive restore (0 lost acked writes) + fail-closed tamper rejection
//  10. Pipelined `#bits` binary wire + RESP3 + `gfork_ckpt` crash-safe spill/checkpoint recovery
import std, os, fs, sim, time, crc32, prof, ilp, storage_sim, gfork_core, merkle_log, gfork_2pc, gfork_kv, gfork_wire, gfork_ckpt, spec, specs.gfork_2pc_spec;
#import checks;
#check #run checks::verify_shadow_externs();

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

// Pure reference + `@verify::shadow` extern fn test (proves `InjectShadowExtern` works on `extern fn`!)
pure fn popcount_pure_ref(x: u64) -> i64 {
    var n: i64 = 0;
    var v = x;
    while v != 0 {
        n += (v & 1) as! i64;
        v >>= 1;
    }
    return n;
}

@verify::shadow("popcount_pure_ref")
pure extern fn shadow_popcount(x: u64) -> i64 = "gs_popcount";

fn test_1_tier_a_os_prof() {
    let pm = prof::pmu_begin();
    let c0 = prof::rdtscp();
    var acc: u64 = 0;
    for i in 0..1000 { acc ^= (i as! u64) * 2654435761; }
    let c1 = prof::rdtscp();
    let pmu_res = prof::pmu_end(pm);
    req(c1 >= c0 && pmu_res.cycles >= 0, "rdtscp/pmu must be non-decreasing");

    let rep = prof::repeat_test(1024, 4, 20, 16) {
        var s: u64 = 0;
        for i in 0..256 { s += i as! u64; }
        acc ^= s;
    };
    req(rep.iters >= 4 && rep.min_cycles >= 0, "repeat_test invalid");
    var rtxt: u8[>..] = [];
    prof::format_rep(rtxt, "smoke", rep);
    req(find(rtxt[..], "smoke:") >= 0, "format_rep missing label");

    let _ = pin_thread(0);

    let hb, ok = alloc_huge(65536);
    req(ok && huge_len(hb) == 65536 && huge_ptr(hb) != 0, "alloc_huge failed");
    req(huge_write(hb, 4096, "gfork-huge-page-payload"), "huge_write failed");
    req(!huge_write(hb, 65530, "out-of-bounds-payload"), "huge_write must reject OOB");
    var rd: u8[23] = [0; 23];
    req(huge_read(hb, 4096, rd[..]), "huge_read failed");
    req(!huge_read(hb, 65530, rd[..]), "huge_read must reject OOB");
    req(rd[..] == "gfork-huge-page-payload", "huge_read mismatch");
    free_huge(hb);
    print("[1/10] Tier A-Tooling (rdtscp, repeat_test, pin_thread, HugeBuf): PASS (acc=", acc, ")\n");
}

fn test_2_ilp_sf_rolling() {
    var tbl: u64[>..] = [];
    for i in 0..256 { tbl.push((i as! u64) * 7 + 13); }
    let idxs: i64[12] = [0, 255, 17, 99, -1, 300, 42, 128, 7, 19, 200, 3];
    var out: u64[12] = [0; 12];
    ilp::prefetch_gather_u64(tbl[..], idxs[..], out[..]);
    req(out[0] == 13 && out[1] == 255 * 7 + 13 && out[4] == 0 && out[5] == 0 && out[6] == 42 * 7 + 13,
        "prefetch_gather_u64 mismatch");

    var sf = ilp::single_flight_new();
    let sl1, lead1 = ilp::sf_begin(sf, 0xCAFEBABE);
    let sl2, lead2 = ilp::sf_begin(sf, 0xCAFEBABE);
    // Hash-bucket collision (same low 6 bits as 0xCAFEBABE) must NOT clobber sl1!
    let sl3, lead3 = ilp::sf_begin(sf, 0xCAFEBABE + 64);
    req(lead1 && !lead2 && sl1 == sl2 && sf.coalesced == 1, "SingleFlight did not coalesce");
    req(lead3 && sl3 >= 0 && sl3 != sl1, "SingleFlight collision clobbered in-flight key");
    ilp::sf_finish(sf, sl1, 4242);
    ilp::sf_finish(sf, sl3, 9999);
    let fv, fok = ilp::sf_value(sf, sl2);
    let fv3, fok3 = ilp::sf_value(sf, sl3);
    req(fok && fv == 4242 && fok3 && fv3 == 9999, "SingleFlight result missing");
    ilp::sf_reset(sf, sl1);
    ilp::sf_reset(sf, sl3);

    var rs = ilp::RollingSet {};
    ilp::rolling_set_init(rs, 64, 1000, time::MonoNs { ns: 100 });
    req(ilp::rolling_insert(rs, 111, time::MonoNs { ns: 150 }), "first insert should succeed");
    req(!ilp::rolling_insert(rs, 111, time::MonoNs { ns: 200 }), "replay within window must be rejected");
    req(ilp::rolling_contains(rs, 111, time::MonoNs { ns: 1200 }), "item should survive 1 rotation in prev bank");
    req(ilp::rolling_insert(rs, 222, time::MonoNs { ns: 1250 }), "new key in new window");
    req(!ilp::rolling_contains(rs, 111, time::MonoNs { ns: 2300 }), "111 must expire after 2 windows");
    req(ilp::rolling_contains(rs, 222, time::MonoNs { ns: 2300 }), "222 must still be in prev bank");
    req(!ilp::rolling_contains(rs, 222, time::MonoNs { ns: 5000 }), "222 must expire after full jump");
    // Saturation fail-closed test on tiny 16-slot bank (capacity=8 -> cap=16 slots)!
    var tiny_rs = ilp::RollingSet {};
    ilp::rolling_set_init(tiny_rs, 8, 1000, time::MonoNs { ns: 0 });
    for k in 1..17 { req(ilp::rolling_insert(tiny_rs, k as! u64, time::MonoNs { ns: 10 }), "fill tiny bank"); }
    req(!ilp::rolling_insert(tiny_rs, 999, time::MonoNs { ns: 10 }), "saturated RollingSet must fail closed");
    print("[2/10] ILP prefetch_gather, SingleFlight, O(1) RollingSet: PASS\n");
}

fn test_3_tier_c_shadow_verify() {
    let msg = "The quick brown fox jumps over the lazy dog 0123456789!@#$%^&*()";
    let c = crc32::crc32c_update(0, msg);
    req(c == crc32::crc32c_pure_ref(0, msg), "crc32c_update mismatch");
    let p1 = shadow_popcount(0xF0F0_0F0F_AAAA_5555);
    req(p1 == 32, "shadow_popcount mismatch");
    let p2 = shadow_popcount(0);
    req(p2 == 0, "shadow_popcount(0) mismatch");
    print("[3/10] Tier C @verify::shadow (Goose fn + extern fn): PASS\n");
}

fn test_4_spec_gfork_2pc() {
    var r: spec::VerifyReport = spec::VerifyReport { .. };
    gfork_2pc_spec::verify_2pc_spec(r);
    if !r.ok {
        print("FAIL gfork_2pc @spec: ", r.failed_kind, " ", r.failed_name, " ", r.detail, "\n");
    }
    req(r.ok && r.states > 20 && r.transitions > 40, "gfork_2pc @spec failed");
    print("[4/10] @spec::model(\"gfork_2pc\"): PASS (states=", r.states, " trans=", r.transitions,
          " 0 violations, 0 deadlocks, LeadsTo NoIndefinitePreparedLocks)\n");
}

fn test_5_sharded_kv_hot_cold_mlp() {
    var s = sim::Sim {};
    sim::init_seed(s, 34021, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 524288);
    var core = gfork_core::GforkCore {};
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    var kv = gfork_kv::GforkKV {};
    let cfg = gfork_kv::KvConfig {
        n_shards:       16,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        tamper_evident: true,
        wal_zone_bytes: 131072,
    };
    req(gfork_kv::kv_open_sim(kv, core, dev, s, cfg), "kv_open_sim failed");
    var keys_buf: u8[>..] = [];
    var k_offs: i64[>..] = [];
    var k_lens: i64[>..] = [];
    for i in 0..40 {
        let ko = keys_buf.len;
        format(keys_buf, "k:", if i < 10 { "0" } else { "" }, i);
        let kl = keys_buf.len - ko;
        k_offs.push(ko);
        k_lens.push(kl);
        let v = str("val_", i * 3);
        let lsn, ok = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, keys_buf[ko..ko + kl], v[..]);
        req(ok && lsn > 0, "kv_put_merkle failed");
    }
    let v7, hit7 = gfork_kv::kv_get_view(kv, "k:07");
    req(hit7 && v7 == "val_21", "hot kv_get_view mismatch");

    var mget_out: i64[>..] = [];
    gfork_kv::kv_mget_indices(kv, keys_buf[..], k_offs[..], k_lens[..], mget_out);
    req(mget_out.len == 40, "mget len mismatch");
    for i in 0..40 { req(mget_out[i] >= 0, "mget missed live key"); }

    req(gfork_kv::kv_flush_cold(kv, core, dev, s, true), "kv_flush_cold failed");
    let _, still_hot = gfork_kv::kv_get_view(kv, "k:07");
    req(!still_hot, "k:07 should be evicted from hot view");
    var cold_val: u8[>..] = [];
    let found, ok = gfork_kv::kv_get(kv, core, dev, s, "k:07", cold_val);
    req(ok && found && cold_val[..] == "val_21", "Cold O_DIRECT read failed");

    var ip: u8[32][>..] = [];
    req(gfork_kv::kv_get_verified(kv, mlog, 5, ip), "kv_get_verified inclusion proof failed");
    let old_sz = mlog.leaf_count;
    let old_root = merkle_log::root(mlog);
    let _, ok_more = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, "k:99", "after_root");
    req(ok_more, "put after_root failed");
    req(gfork_kv::kv_verify_consistency(kv, mlog, old_sz, old_root), "MMR consistency proof failed");
    print("[5/10] Sharded GforkKV (Hot/Cold O_DIRECT, MLP mget, MMR proof): PASS\n");
}

fn test_6_ordered_range_and_pattern_pubsub() {
    var s = sim::Sim {};
    sim::init_seed(s, 34022, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 262144);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let cfg = gfork_kv::KvConfig { n_shards: 1, ordered: true, tamper_evident: false };
    req(gfork_kv::kv_open_sim(kv, core, dev, s, cfg), "open failed");
    let _, _ = gfork_kv::kv_put(kv, core, dev, s, "orders/us/02", "b");
    let _, _ = gfork_kv::kv_put(kv, core, dev, s, "orders/eu/01", "a");
    let _, _ = gfork_kv::kv_put(kv, core, dev, s, "orders/eu/03", "c");
    let _, _ = gfork_kv::kv_put(kv, core, dev, s, "users/01", "u");

    var rng: i64[>..] = [];
    gfork_kv::kv_scan_range(kv, "orders/eu/", "orders/ez/", 10, rng);
    req(rng.len == 2, "ordered range scan count mismatch");
    req(gfork_kv::entry_key(kv, rng[0]) == "orders/eu/01", "range[0] wrong");
    req(gfork_kv::entry_key(kv, rng[1]) == "orders/eu/03", "range[1] wrong");
    // Delete + reinsert + REAL SwissTable rehash (>180 keys -> tab_cap doubles 256 -> 512)!
    let _, del_ok = gfork_kv::kv_del(kv, core, dev, s, "orders/eu/01");
    req(del_ok, "ordered del failed");
    gfork_kv::kv_scan_range(kv, "orders/eu/", "orders/ez/", 10, rng);
    req(rng.len == 1 && gfork_kv::entry_key(kv, rng[0]) == "orders/eu/03", "ordered del did not prune ord_ents");
    let _, reins_ok = gfork_kv::kv_put(kv, core, dev, s, "orders/eu/01", "a2");
    req(reins_ok, "ordered reinsert failed");
    let cap_before = kv.tab_cap;
    for i in 0..200 {
        let zk = str("z_rehash/", if i < 10 { "00" } else if i < 100 { "0" } else { "" }, i);
        let _, rok = gfork_kv::kv_put(kv, core, dev, s, zk[..], "v");
        req(rok, "rehash put failed");
    }
    req(kv.tab_cap > cap_before, "SwissTable rehash did not trigger");
    gfork_kv::kv_scan_range(kv, "orders/eu/", "orders/ez/", 10, rng);
    req(rng.len == 2 && gfork_kv::entry_key(kv, rng[0]) == "orders/eu/01" &&
        gfork_kv::entry_key(kv, rng[1]) == "orders/eu/03", "ordered index corrupted after rehash");

    var evs: i64[>..] = [];
    gfork_kv::kv_watch_pattern(kv, "orders/$${region}/$${id}", 0, evs);
    req(evs.len == 5, "watch_pattern should match all 5 order put/del/reinsert events");
    req(!gfork_kv::kv_match_pattern("orders/$${region}/$${id}", "users/01"), "pattern matched non-order");
    print("[6/10] Ordered Range Scan (select/cmov + del/reinsert) & Pattern Pub/Sub: PASS\n");
}

fn test_7_cursors_dlq_idem() {
    var s = sim::Sim {};
    sim::init_seed(s, 34023, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 262144);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    req(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 4 }), "open failed");
    let l1, _ = gfork_kv::kv_put(kv, core, dev, s, "events/1", "good");
    let l2, _ = gfork_kv::kv_put(kv, core, dev, s, "events/2", "poison-json");

    let _, dok = gfork_kv::kv_dlq_push(kv, core, dev, s, "billing", l2, "parse_error", "poison-json");
    req(dok, "dlq_push failed");
    req(gfork_kv::kv_cursor_lsn(core, "billing") == l2 && l2 > l1, "cursor did not advance past poison pill");
    var dlqs: i64[>..] = [];
    gfork_kv::kv_dlq_list(kv, "billing", dlqs);
    req(dlqs.len == 1, "dlq_list expected 1 item");
    let _, rok = gfork_kv::kv_dlq_replay(kv, core, dev, s, "billing", l2, "events/2_repaired");
    req(rok, "dlq_replay failed");
    gfork_kv::kv_dlq_list(kv, "billing", dlqs);
    req(dlqs.len == 0, "dlq should be empty after replay");
    let rv, rhit = gfork_kv::kv_get_view(kv, "events/2_repaired");
    req(rhit && rv == "poison-json", "replayed payload mismatch");

    var cached: u8[>..] = [];
    let first1, ok1 = gfork_kv::kv_idem_claim(kv, core, dev, s, "req-abc-123", "{\"charge_id\":99}", cached);
    req(ok1 && first1 && cached[..] == "{\"charge_id\":99}", "first idem claim failed");
    let first2, ok2 = gfork_kv::kv_idem_claim(kv, core, dev, s, "req-abc-123", "{\"charge_id\":100}", cached);
    req(ok2 && !first2 && cached[..] == "{\"charge_id\":99}", "duplicate idem claim must return original response");

    // WAL rotation crash-atomic durable cursor survival (even BEFORE any post-rotation WAL writes!)
    // + `snap_as_of` + `restore_until` after WAL rotation!
    let pre_rot_lsn = kv.global_lsn;
    req(gfork_kv::kv_flush_cold(kv, core, dev, s, false), "flush before rotate_wal failed");
    req(gfork_core::rotate_wal(core, dev, s), "rotate_wal failed");
    // Crash right after rotate_wal (0 post-rotation WAL frames!) -> superblock MUST preserve durable cursor!
    var imm_core = gfork_core::GforkCore {};
    let rcfg = gfork_core::CoreConfig { wal_zone_bytes: core.cfg.wal_zone_bytes, disk_cap_bytes: dev.durable.len };
    gfork_core::reset_core_state(imm_core, rcfg);
    req(gfork_core::recover(imm_core, dev, s), "recover immediately after rotate_wal failed");
    req(gfork_kv::kv_cursor_lsn(imm_core, "billing") == l2, "durable cursor lost on crash right after rotate_wal!");
    // Snapshot right after rotation, then post-rotation write + `restore_until` + crash recovery!
    var rot_store = gfork_core::ContentStore {};
    var rot_snap = gfork_core::SnapshotManifest {};
    req(gfork_core::create_snapshot(core, dev, s, rot_store, rot_snap), "post-rotation snapshot failed");
    let post_lsn, pok_post = gfork_kv::kv_put(kv, core, dev, s, "post_rot", "survived");
    req(pok_post && post_lsn > pre_rot_lsn, "put after rotate_wal failed");
    var rot_pitr = gfork_core::TempSnap {};
    req(gfork_core::restore_until(core.bounds.tail, rot_snap, rot_store, core.wal_archive[..], rot_pitr),
        "restore_until after rotate_wal failed");
    var sv: u8[>..] = [];
    let pr_tid = gfork_kv::kv_table_id(gfork_kv::kv_shard_of("post_rot", 4));
    req(gfork_core::temp_snap_get(rot_pitr, pr_tid, "post_rot", sv) && sv[..] == "survived",
        "restore_until post_rot missing");
    var rec_core = gfork_core::GforkCore {};
    gfork_core::reset_core_state(rec_core, rcfg);
    req(gfork_core::recover(rec_core, dev, s), "recover after rotate_wal failed");
    req(gfork_kv::kv_cursor_lsn(rec_core, "billing") == l2, "durable cursor lost across WAL rotation + crash!");
    var ts_snap = gfork_core::TempSnap {};
    req(gfork_core::snap_as_of(rec_core, dev, s, rec_core.bounds.tail, ts_snap), "snap_as_of after rotate_wal failed");
    req(gfork_core::temp_snap_get(ts_snap, pr_tid, "post_rot", sv) && sv[..] == "survived", "snap_as_of post_rot missing");
    print("[7/10] Durable _cursors (+ crash-atomic WAL rotation & PITR), _dlq, _idem: PASS\n");
}

fn test_8_cross_shard_2pc_and_crash_recovery() {
    var s = sim::Sim {};
    sim::init_seed(s, 34024, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 524288);
    var core = gfork_core::GforkCore {};
    var coord = gfork_2pc::TwoPcCoordinator {};
    gfork_2pc::coord_init(coord);
    var kv = gfork_kv::GforkKV {};
    req(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 16 }), "open failed");

    var b1 = gfork_kv::KvBatch {};
    gfork_kv::batch_put(b1, "acct:alice", "900");
    gfork_kv::batch_put(b1, "acct:bob", "1100");
    let cts1, ok1 = gfork_kv::kv_tx_exec(kv, core, coord, dev, s, b1);
    req(ok1 && cts1 > 0, "2PC commit failed");
    let va, ha = gfork_kv::kv_get_view(kv, "acct:alice");
    let vb, hb = gfork_kv::kv_get_view(kv, "acct:bob");
    req(ha && hb && va == "900" && vb == "1100", "2PC values wrong");

    var b2 = gfork_kv::KvBatch {};
    gfork_kv::batch_put(b2, "acct:alice", "800");
    gfork_kv::batch_put(b2, "acct:bob", "1200");
    let _, _, pok2 = gfork_kv::kv_tx_prepare_staged(kv, core, coord, dev, s, b2);
    req(pok2, "2PC phase-1 prepare failed");
    let _, conflict_ok = gfork_kv::kv_put(kv, core, dev, s, "acct:alice", "race");
    req(!conflict_ok, "conflicting write must not bypass prepared lock");
    let cts2, rok2 = gfork_kv::kv_tx_crash_and_recover(kv, core, coord, dev, s, false);
    req(rok2 && cts2 > cts1, "2PC crash recovery commit failed or non-monotone ts");
    let va2, _ = gfork_kv::kv_get_view(kv, "acct:alice");
    let vb2, _ = gfork_kv::kv_get_view(kv, "acct:bob");
    req(va2 == "800" && vb2 == "1200", "2PC recovered values wrong");

    var b3 = gfork_kv::KvBatch {};
    gfork_kv::batch_put(b3, "acct:alice", "0");
    gfork_kv::batch_put(b3, "acct:bob", "2000");
    let _, _, pok3 = gfork_kv::kv_tx_prepare_staged(kv, core, coord, dev, s, b3);
    req(pok3, "2PC b3 prepare failed");
    let _, rok3 = gfork_kv::kv_tx_crash_and_recover(kv, core, coord, dev, s, true);
    req(!rok3, "forced-abort recovery should return committed=false");
    let va3, _ = gfork_kv::kv_get_view(kv, "acct:alice");
    req(va3 == "800", "aborted 2PC mutated alice!");
    let _, post_ok = gfork_kv::kv_put(kv, core, dev, s, "acct:alice", "805");
    req(post_ok, "lingering prepared lock after 2PC abort!");
    print("[8/10] Cross-shard Durable-Intent 2PC + crash recovery (0 indefinite locks): PASS\n");
}

fn test_9_total_annihilation_pitr_dr() {
    var s = sim::Sim {};
    sim::init_seed(s, 34025, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 524288);
    var core = gfork_core::GforkCore {};
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    var kv = gfork_kv::GforkKV {};
    let cfg = gfork_kv::KvConfig { n_shards: 4, ordered: true, tamper_evident: true };
    req(gfork_kv::kv_open_sim(kv, core, dev, s, cfg), "open failed");
    let signer = merkle_log::witness_signer_init(42, "dr-witness-key");

    for i in 0..10 {
        let k = str("doc/", i);
        let v = str("snap_v", i);
        let _, ok = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, k[..], v[..]);
        req(ok, "pre-snap put failed");
    }
    // Overwrite `doc/0` twice so `arch.max_lsn > live_keys + wal + cursors`, exercising `advance_lsn_floor`!
    let _, ow1 = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, "doc/0", "snap_v0_mid");
    let _, ow2 = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, "doc/0", "snap_v0");
    req(ow1 && ow2, "pre-snap overwrite failed");
    let _, cok = gfork_kv::kv_cursor_advance(kv, core, dev, s, "indexer", kv.global_lsn, 100);
    req(cok, "cursor advance failed");

    var snap = gfork_core::SnapshotManifest {};
    var store = gfork_core::ContentStore {};
    var arch = gfork_kv::DrArchive {};
    req(gfork_kv::kv_dr_backup(kv, core, mlog, dev, s, signer, 42, snap, store, arch), "dr_backup failed");

    let l11, ok11 = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, "doc/10", "wal_v10");
    req(ok11, "post-snap put 10 failed");
    gfork_kv::kv_dr_archive_put(arch, l11, 0, "doc/10", "wal_v10");
    let l12, ok12 = gfork_kv::kv_put_merkle(kv, core, mlog, dev, s, "doc/11", "wal_v11");
    req(ok12, "post-snap put 11 failed");
    gfork_kv::kv_dr_archive_put(arch, l12, 0, "doc/11", "wal_v11");
    // Unsealed archive must be rejected fail-closed!
    var bad_out = gfork_kv::GforkKV {};
    var bad_core = gfork_core::GforkCore {};
    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted unsealed archive!");
    gfork_kv::kv_dr_seal_archive(arch, mlog, signer, 42);

    var restored = gfork_kv::GforkKV {};
    var restored_core = gfork_core::GforkCore {};
    req(gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12, arch.merkle_n,
                                         restored, restored_core),
        "positive DR restore failed");
    let v0, h0 = gfork_kv::kv_get_view(restored, "doc/0");
    let v11, h11 = gfork_kv::kv_get_view(restored, "doc/11");
    req(h0 && v0 == "snap_v0" && h11 && v11 == "wal_v11", "DR lost acked write!");
    req(gfork_kv::kv_cursor_lsn(restored_core, "indexer") >= 10, "DR lost cursor!");
    // Post-DR write & crash recovery MUST NOT regress LSN below `arch.max_lsn`!
    let post_dr_lsn, post_dr_ok = gfork_kv::kv_put(restored, restored_core, dev, s, "doc/post_dr", "ok");
    req(post_dr_ok && post_dr_lsn > arch.max_lsn, "post-DR kv_put regressed LSN!");
    var post_dr_kv = gfork_kv::GforkKV {};
    var post_dr_core = gfork_core::GforkCore {};
    gfork_kv::kv_reset_mem(post_dr_kv, cfg);
    gfork_core::reset_core_state(post_dr_core, gfork_core::CoreConfig { wal_zone_bytes: cfg.wal_zone_bytes, disk_cap_bytes: dev.durable.len });
    req(gfork_kv::kv_recover(post_dr_kv, post_dr_core, dev, s), "post-DR kv_recover failed");
    req(post_dr_kv.global_lsn >= post_dr_lsn, "post-DR kv_recover regressed global_lsn!");

    // Forged SnapshotManifest (same base_lsn, freshly recomputed manifest_hash) MUST be rejected by `snap_hash` binding!
    var forged_snap = gfork_core::SnapshotManifest { base_lsn: snap.base_lsn, .. };
    gfork_core::compute_manifest_hash(forged_snap.base_lsn, forged_snap.segs[..], forged_snap.cursors[..], forged_snap.manifest_hash);
    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, forged_snap, store, arch, signer, l12, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted forged SnapshotManifest!");

    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12 + 5, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted rolled-back LSN!");
    // Mid-stream WAL payload tamper must fail BLAKE3 chain check!
    let saved_byte = arch.wal_frames[arch.wal_frames.len - 1];
    arch.wal_frames[arch.wal_frames.len - 1] ^= 0x01;
    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted mid-stream WAL byte tamper!");
    arch.wal_frames[arch.wal_frames.len - 1] = saved_byte;
    // Archive truncation must fail closed!
    let saved_len = arch.wal_frames.len;
    arch.wal_frames.resize(saved_len - 3, 0);
    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted truncated WAL archive!");
    arch.wal_frames.resize(saved_len, 0);
    arch.merkle_cp.sig[0] ^= 0xFF;
    req(!gfork_kv::kv_dr_restore_verified(cfg, dev, s, snap, store, arch, signer, l12, arch.merkle_n,
                                          bad_out, bad_core),
        "DR accepted forged witness checkpoint!");
    print("[9/10] Total-Cluster-Annihilation PITR DR (+ anti-truncation/tamper/forgery): PASS\n");
}

fn test_10_wire_resp3_and_ckpt() {
    var s = sim::Sim {};
    sim::init_seed(s, 34026, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 262144);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    req(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 4 }), "open failed");

    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_SET, 1, "wk", "hello", rx);
    gfork_wire::encode_req(gfork_wire::OP_GET, 2, "wk", "", rx);
    gfork_wire::encode_req(gfork_wire::OP_INCR, 3, "ctr", "", rx);
    gfork_wire::encode_req(gfork_wire::OP_PING, 4, "", "", rx);
    let cons, quit = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    req(cons == rx.len && !quit, "wire pipeline dispatch failed");
    var pos: i64 = 0;
    var st: u8 = 0;
    var rid: u32 = 0;
    var lsn: u64 = 0;
    var voff: i64 = 0;
    var vlen: i64 = 0;
    req(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, voff, vlen) && rid == 1 && st == 0, "resp 1");
    req(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, voff, vlen) && rid == 2 && tx[voff..voff + vlen] == "hello", "resp 2");
    req(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, voff, vlen) && rid == 3 && tx[voff..voff + vlen] == "1", "resp 3");
    req(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, voff, vlen) && rid == 4 && tx[voff..voff + vlen] == "PONG", "resp 4");

    let rbatch = "*3\r\n$3\r\nSET\r\n$2\r\nr1\r\n$3\r\nfoo\r\n*3\r\n$4\r\nMGET\r\n$2\r\nr1\r\n$2\r\nwk\r\n*2\r\n$4\r\nINCR\r\n$3\r\nctr\r\n*1\r\n$4\r\nPING\r\n";
    tx.clear();
    let rcons, rquit = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, rbatch, tx);
    req(rcons == rbatch.len && !rquit, "RESP3 pipeline failed");
    req(find(tx[..], "+OK\r\n*2\r\n$3\r\nfoo\r\n$5\r\nhello\r\n:2\r\n+PONG\r\n") >= 0, "RESP3 response mismatch");
    // RESP3 INCR on non-integer value must return `-ERR` (not overwrite to 1!)
    tx.clear();
    let bad_incr = "*2\r\n$4\r\nINCR\r\n$2\r\nwk\r\n";
    let ic, _ = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, bad_incr, tx);
    req(ic == bad_incr.len && find(tx[..], "-ERR") >= 0, "RESP3 non-int INCR must return -ERR");
    // RESP3 Cold MGET & EXISTS after flushing to Cold O_DIRECT!
    req(gfork_kv::kv_flush_cold(kv, core, dev, s, true), "flush cold for RESP3 failed");
    tx.clear();
    let cold_cmd = "*3\r\n$4\r\nMGET\r\n$2\r\nr1\r\n$2\r\nwk\r\n*2\r\n$6\r\nEXISTS\r\n$2\r\nwk\r\n";
    let cc, _ = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, cold_cmd, tx);
    req(cc == cold_cmd.len && find(tx[..], "*2\r\n$3\r\nfoo\r\n$5\r\nhello\r\n:1\r\n") >= 0, "RESP3 Cold MGET/EXISTS failed");
    // Malformed RESP3 must abort connection (`quit=true`)!
    tx.clear();
    let _, bad_quit = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, "*99999\r\n", tx);
    req(bad_quit, "malformed RESP3 must signal quit");

    let cdir = ".work/test_34b_ckpt";
    let cfile = str(cdir, "/bfs_test.gforkkv");
    if file_exists(cfile[..]) { let _ = delete_file(cfile[..]); }
    req(gfork_ckpt::ckpt_put_at(cdir, "bfs_test", "spill/0", "chunk_zero_payload"), "ckpt_put_at failed");
    var cgot: u8[>..] = [];
    let cf, cok = gfork_ckpt::ckpt_get_at(cdir, "bfs_test", "spill/0", cgot);
    req(cok && cf && cgot[..] == "chunk_zero_payload", "ckpt recovered payload mismatch");
    // Multi-chunk >4 KiB (10 KiB) spill + crash-atomic versioned overwrite (12 KiB) + corrupt fail-closed test!
    var big_pay: u8[>..] = [];
    for i in 0..10240 { big_pay.push(((i * 31 + 7) & 255) as! u8); }
    req(gfork_ckpt::ckpt_put_at(cdir, "bfs_test", "spill/big", big_pay[..]), "chunked 10KiB ckpt_put_at failed");
    var big_got: u8[>..] = [];
    let bf, bok = gfork_ckpt::ckpt_get_at(cdir, "bfs_test", "spill/big", big_got);
    req(bok && bf && big_got[..] == big_pay[..], "chunked 10KiB ckpt recovery mismatch");
    var big_pay2: u8[>..] = [];
    for i in 0..12288 { big_pay2.push(((i * 17 + 3) & 255) as! u8); }
    req(gfork_ckpt::ckpt_put_at(cdir, "bfs_test", "spill/big", big_pay2[..]), "versioned 12KiB overwrite failed");
    let bf2, bok2 = gfork_ckpt::ckpt_get_at(cdir, "bfs_test", "spill/big", big_got);
    req(bok2 && bf2 && big_got[..] == big_pay2[..], "versioned 12KiB overwrite mismatch");
    // Corrupt image must fail closed (never silently wipe on put or return ok on get)!
    let bad_cfile = str(cdir, "/corrupt_test.gforkkv");
    req(write_file(bad_cfile[..], "not-a-valid-gfork-superblock"), "write corrupt test file");
    req(!gfork_ckpt::ckpt_put_at(cdir, "corrupt_test", "k", "v"), "ckpt_put_at wiped corrupt image!");
    let _, bad_gok = gfork_ckpt::ckpt_get_at(cdir, "corrupt_test", "k", big_got);
    req(!bad_gok, "ckpt_get_at accepted corrupt image!");
    print("[10/10] Pipelined #bits Wire + RESP3 (Cold/ERR) + Versioned 12KiB gfork_ckpt: PASS\n");
}

fn main() {
    test_1_tier_a_os_prof();
    test_2_ilp_sf_rolling();
    test_3_tier_c_shadow_verify();
    test_4_spec_gfork_2pc();
    test_5_sharded_kv_hot_cold_mlp();
    test_6_ordered_range_and_pattern_pubsub();
    test_7_cursors_dlq_idem();
    test_8_cross_shard_2pc_and_crash_recovery();
    test_9_total_annihilation_pitr_dr();
    test_10_wire_resp3_and_ckpt();
    print("ALL 10/10 STAGE 34B VERIFICATION TESTS PASSED!\n");
}
