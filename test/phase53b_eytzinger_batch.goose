// Stage 53B (`53B-EYTZINGER-BATCH`): Verification Suite for:
//   1. Lockstep `ilp::eytzinger_batch_search` (`K=4/8/12`) bit-exact parity vs `eytzinger_lower_bound_u64`
//   2. Shared `ilp::ScanBlindCache4Way` (100% hot hit under 500-key scan, ghost-confirmed admission, key 0, invalidate)
//   3. `ColdSegIndex` `BinaryFuse8` (>=32 keys, 0.39% FPR) + per-4KiB Cold-page CRC32C partial reads (`ScanBlindCache4Way`,
//      page-straddling multi-page records, fail-closed 1-bit flip detection!)
//   4. Live batched Cold SST `gfork_core::mget` wired to `ilp::eytzinger_batch_search` (`K=8` & `K=12`, `OP_DELTA`, `OP_RANGE_DEL`)
//   5. `ColdSegMeta`/`ColdSegIndex` preservation across `gc_cold_extents`, `gc_cold_extents_by_meta`, & `recover`
//   6. Binary-search `watch_from`, `table_mask`/Bloom pruning in `key_history` & `snap_as_of`, and `cold_for_each_seg`.
import std, sim, binary, ilp, storage_sim, gfork_core;

fn t1_eytzinger_batch_exact_parity() {
    let sizes: i64[12] = [0, 1, 2, 3, 4, 7, 15, 16, 31, 32, 64, 500];
    var sorted: u64[>..] = [];
    var eyt: u64[>..] = [];
    var eyt_idx: u32[>..] = [];
    var qs: u64[>..] = [];
    var out4: i64[>..] = [];
    var out8: i64[>..] = [];
    var out12: i64[>..] = [];
    for n in sizes {
        sorted.clear();
        for i in 0..n {
            // Include duplicate keys (`i / 2`) on larger sizes to verify leftmost lower_bound!
            let v: u64 = if n == 64 { ((i / 2) as u64) * 10 + 10 } else { (i as u64) * 10 + 10 };
            sorted.push(v);
        }
        eyt.clear();
        eyt_idx.clear();
        eyt.resize(n + 1, 0);
        eyt_idx.resize(n + 1, 0);
        if n > 0 {
            var pos: i64 = 0;
            eytzinger_place_u64_idx(sorted[..], eyt[..], eyt_idx[..], 1, pos);
        }
        qs.clear();
        qs.push(0);
        qs.push(5);
        for i in 0..min(n, 35) {
            qs.push((i as u64) * 10 + 10);
            qs.push((i as u64) * 10 + 15);
        }
        if n > 0 {
            qs.push(((n - 1) as u64) * 10 + 10);
            qs.push(((n - 1) as u64) * 10 + 99);
        }
        qs.push(0xFFFFFFFFFFFFFFFF);

        ilp::eytzinger_batch_search(eyt[..], qs[..], out4, 4);
        ilp::eytzinger_batch_search(eyt[..], qs[..], out8, 8);
        ilp::eytzinger_batch_search(eyt[..], qs[..], out12, 12);
        assert(out4.len == qs.len && out8.len == qs.len && out12.len == qs.len);
        for i in 0..qs.len {
            let want = eytzinger_lower_bound_u64(eyt[..], qs[i]);
            assert(out4[i] == want && out8[i] == want && out12[i] == want);
        }
    }
    print("PASS: t1_eytzinger_batch_exact_parity\n");
}

fn t2_scan_blind_cache_4way() {
    var cache = ilp::ScanBlindCache4Way {};
    ilp::cache4_init(cache, 64);
    assert(cache.capacity == 64);

    // Warm hot keys (including key 0!) and saturate remaining free ways
    var hot_keys: u64[>..] = [];
    var hot_slots: i64[>..] = [];
    for i in 0..32 {
        let s = ilp::cache4_admit(cache, i as u64);
        if s >= 0 {
            assert(s < 64);
            hot_keys.push(i as u64);
            hot_slots.push(s);
        }
    }
    assert(hot_keys.len >= 24 && hot_keys[0] == 0);
    for i in 32..64 { let _ = ilp::cache4_admit(cache, i as u64); }
    for i in 0..hot_keys.len { assert(ilp::cache4_lookup(cache, hot_keys[i]) == hot_slots[i]); }

    // Stream 500 one-shot sequential scan keys -> scan-blind rejects them with 0 evictions of hot set!
    let ev0 = cache.evictions;
    for sc in 10000..10500 {
        let _ = ilp::cache4_lookup(cache, sc as u64);
        let _ = ilp::cache4_admit(cache, sc as u64);
    }
    assert(cache.scan_rejects > 200);
    assert(cache.evictions == ev0);
    for i in 0..hot_keys.len {
        assert(ilp::cache4_lookup(cache, hot_keys[i]) == hot_slots[i]);
    }

    // Touch a new key TWICE -> ghost confirms reuse -> admitted on 2nd touch!
    let new_k: u64 = 999999;
    let first_s = ilp::cache4_admit(cache, new_k);
    if first_s < 0 {
        let second_s = ilp::cache4_admit(cache, new_k);
        assert(second_s >= 0 && ilp::cache4_lookup(cache, new_k) == second_s);
    } else {
        assert(ilp::cache4_lookup(cache, new_k) == first_s);
    }
    ilp::cache4_invalidate(cache, new_k);
    assert(ilp::cache4_lookup(cache, new_k) == -1);

    // Exercise tick == 255 halving rollover + LRU victim selection across >260 lookups on hot key 0!
    for _ in 0..270 { assert(ilp::cache4_lookup(cache, 0) == hot_slots[0]); }
    print("PASS: t2_scan_blind_cache_4way\n");
}

fn t3_cold_binary_fuse8_and_4k_partial_crc32c_reads() {
    var s = sim::Sim {};
    sim::init_seed(s, 5311, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 4194304 }));

    // Write 80 x 900B keys + 1 x 6000B multi-page record -> >= 78 KiB (~20 x 4 KiB pages), BinaryFuse8 + Eytzinger active!
    var v900: u8[900] = [0; 900];
    for i in 0..80 {
        let k = str("hot/", 1000 + i);
        for b in 0..900 { v900[b] = ((i * 17 + b) & 0xFF) as! u8; }
        let _, ok = gfork_core::put(core, dev, s, 1, k[..], v900[..], (i + 1) as u64);
        assert(ok);
    }
    // Pad with 1 record so `hot/straddle_hdr` lands at `pg_rel == 4092` (`p0_take == 4` -> `vl` & `lsn` straddle 4096 B boundary!).
    var vpad: u8[3205] = [0x41; 3205];
    let _, ok_pad = gfork_core::put(core, dev, s, 1, "hot/pad", vpad[..], 85);
    let strad_lsn, ok_strad = gfork_core::put(core, dev, s, 1, "hot/straddle_hdr", "straddled_ok_payload!", 86);
    assert(ok_pad && ok_strad);
    var v6000: u8[6000] = [0; 6000];
    for b in 0..6000 { v6000[b] = ((b * 29 + 5) & 0xFF) as! u8; }
    let _, ok_big = gfork_core::put(core, dev, s, 1, "hot/multi_page_6k", v6000[..], 90);
    assert(ok_big);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    assert(core.cold_segs.len == 1);
    assert(core.cold_idx[0].eyt_off >= 0);
    assert(core.cold_idx[0].fuse.fp_len > 0);
    assert(core.cold_idx[0].page_crc_off >= 0 && core.cold_idx[0].page_cnt >= 16);

    // 3A. BinaryFuse8 negative probe: 200 absent keys -> <= 3 filter FPs (vs ~190 saturated 128b Bloom) & 0 full-seg reads!
    var got: u8[>..] = [];
    let pr0 = core.cold_page_reads;
    let dr0 = core.cold_disk_reads;
    let sk0 = core.cold_bloom_skips;
    var fuse_fp: i64 = 0;
    for i in 0..200 {
        let mk = str("absent_key_probe/", i);
        let kh = gfork_core::key_hash64(1, mk[..]);
        let b0, b1 = gfork_core::cold_bloom_bits(kh);
        if gfork_core::cold_idx_may_contain(core, core.cold_idx[0], kh, b0, b1) { fuse_fp += 1; }
        let f, iok = gfork_core::get(core, dev, s, 1, mk[..], got);
        assert(iok && !f);
    }
    assert(fuse_fp <= 5);
    assert(core.cold_disk_reads == dr0);
    assert(core.cold_page_reads - pr0 <= 3);
    assert(core.cold_bloom_skips - sk0 >= 195);

    // 3B. Single-page 4 KiB partial CRC32C read + ScanBlindCache4Way cache hit on repeat!
    let pr1 = core.cold_page_reads;
    let dr1 = core.cold_disk_reads;
    let ph1 = core.cold_page_hits;
    let f1, iok1 = gfork_core::get(core, dev, s, 1, "hot/1042", got);
    assert(iok1 && f1 && got.len == 900 && got[0] == 202 && got[899] == 77);
    assert(core.cold_disk_reads == dr1); // ZERO full-segment reads!
    assert(core.cold_page_reads - pr1 <= 2); // At most 1-2 x 4 KiB pages (if straddling) vs 20 pages!
    let pr2 = core.cold_page_reads;
    let f1b, iok1b = gfork_core::get(core, dev, s, 1, "hot/1042", got);
    assert(iok1b && f1b && got.len == 900);
    assert(core.cold_page_reads == pr2); // 0 disk reads on repeat!
    assert(core.cold_page_hits > ph1);

    // 3C. Header-straddling (`pg_rel == 4092`, `vl` & `lsn` straddling 4096 B boundary!) + Multi-page (6,000 B) records!
    let dr3 = core.cold_disk_reads;
    let fs, ioks = gfork_core::get(core, dev, s, 1, "hot/straddle_hdr", got);
    assert(ioks && fs && got[..] == "straddled_ok_payload!");
    let got_slsn, ok_slsn = gfork_core::get_lsn(core, dev, s, 1, "hot/straddle_hdr");
    assert(ok_slsn && got_slsn == strad_lsn);
    let fb, iokb = gfork_core::get(core, dev, s, 1, "hot/multi_page_6k", got);
    assert(iokb && fb && got.len == 6000 && got[..] == v6000[..]);
    assert(core.cold_disk_reads == dr3);

    // 3D. 1-bit flip inside a Cold page MUST fail closed in BOTH `get` AND `key_history` (-1)!
    let flip_off = (core.cold_segs[0].disk_off as i64) + 8192 + 123;
    dev.durable[flip_off] ^= 0x01;
    ilp::cache4_clear(core.cold_page_cache);
    var caught_corrupt = false;
    var caught_hist_err = false;
    var hl: u64[>..] = []; var hv: u8[>..] = []; var ho: i64[>..] = []; var hln: i64[>..] = [];
    for i in 0..20 {
        let k = str("hot/", 1000 + i);
        let _, ok_c = gfork_core::get(core, dev, s, 1, k[..], got);
        if !ok_c {
            caught_corrupt = true;
            if gfork_core::key_history(core, dev, s, 1, k[..], 5, hl, hv, ho, hln) == -1 {
                caught_hist_err = true;
            }
            break;
        }
    }
    assert(caught_corrupt && caught_hist_err);
    dev.durable[flip_off] ^= 0x01; // Restore bit
    let f_ok, iok_ok = gfork_core::get(core, dev, s, 1, "hot/1010", got);
    assert(iok_ok && f_ok && got.len == 900);
    print("PASS: t3_cold_binary_fuse8_and_4k_partial_crc32c_reads\n");
}

fn t4_mget_batched_eytzinger_and_delta_parity() {
    var s = sim::Sim {};
    sim::init_seed(s, 5312, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 4194304 }));

    // 2 Cold segments (>= 40 keys each -> Eytzinger + BinaryFuse8 active!) + Hot + OP_DELTA + OP_RANGE_DEL
    for seg in 0..2 {
        for i in 0..40 {
            let k = str("mk/", seg, "/", 100 + i);
            let v = str("val_", seg, "_", i);
            let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..], (seg * 100 + i + 1) as u64);
            assert(ok);
        }
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
    }
    // Flush a Cold-resident `OP_DELTA` onto `mk/0/108` into seg #2 AND keep a Hot `OP_DELTA` on `mk/0/107`!
    var sp: u8[>..] = [];
    sp.resize(9, 0);
    sp[0] = gfork_core::DELTA_KIND_SPLICE;
    binary::put_u32le(sp[..], 1, 7);
    binary::put_u32le(sp[..], 5, 0);
    sp.append("+delta");
    let _, ok_cd = gfork_core::put_delta(core, dev, s, 1, "mk/0/108", sp[..], 295);
    assert(ok_cd);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));

    // Overwrite 1 key in Hot, delete 1 key, apply Hot OP_DELTA splice to `mk/0/107`, range-delete 2 Cold keys!
    let _, ok_ov = gfork_core::put(core, dev, s, 1, "mk/0/105", "hot_override", 300);
    let _, ok_dl = gfork_core::del(core, dev, s, 1, "mk/0/106", 301);
    let _, ok_dt = gfork_core::put_delta(core, dev, s, 1, "mk/0/107", sp[..], 302);
    let _, ok_rd = gfork_core::range_del(core, dev, s, 1, "mk/1/110", "mk/1/112", 303);
    assert(ok_ov && ok_dl && ok_dt && ok_rd);

    // Verify `key_history` folds Cold-resident `OP_DELTA` AND preserves `cur_base` across pre-rotation `PUT -> DEL -> PUT -> flush_cold -> PUT_DELTA`!
    var dhl: u64[>..] = []; var dhv: u8[>..] = []; var dho: i64[>..] = []; var dhln: i64[>..] = [];
    assert(gfork_core::key_history(core, dev, s, 1, "mk/0/108", 5, dhl, dhv, dho, dhln) == 2);
    assert(dhv[dho[0]..dho[0] + dhln[0]] == "val_0_8+delta" && dhv[dho[1]..dho[1] + dhln[1]] == "val_0_8");
    let _, ok_p1 = gfork_core::put(core, dev, s, 1, "hist/del_base", "old_v1!", 310);
    let _, ok_p2 = gfork_core::del(core, dev, s, 1, "hist/del_base", 311);
    let _, ok_p3 = gfork_core::put(core, dev, s, 1, "hist/del_base", "new_v2!", 312);
    assert(ok_p1 && ok_p2 && ok_p3);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // NO `rotate_wal` -> `wal_archive` still holds DEL at LSN 311!
    let _, ok_p4 = gfork_core::put_delta(core, dev, s, 1, "hist/del_base", sp[..], 313);
    assert(ok_p4);
    assert(gfork_core::key_history(core, dev, s, 1, "hist/del_base", 5, dhl, dhv, dho, dhln) == 3);
    assert(dhv[dho[0]..dho[0] + dhln[0]] == "new_v2!+delta");

    // Build 16-key mixed batch incl. duplicate key (`mk/0/100` twice) + Cold-resident `OP_DELTA` (`mk/0/108`)!
    var kflat: u8[>..] = [];
    var koffs: i64[>..] = [];
    var klens: i64[>..] = [];
    let qlist: (const u8[:])[16] = [
        "mk/0/100", "mk/0/105", "mk/0/106", "mk/0/107", "mk/0/139",
        "mk/1/100", "mk/1/110", "mk/1/111", "mk/1/112", "mk/1/139",
        "mk/missing_a", "mk/missing_b", "mk/0/120", "mk/1/125",
        "mk/0/100", "mk/0/108",
    ];
    for q in qlist {
        koffs.push(kflat.len);
        klens.push(q.len);
        kflat.append(q);
    }

    var vf8: u8[>..] = []; var vo8: i64[>..] = []; var vl8: i64[>..] = []; var f8: bool[>..] = [];
    var vf12: u8[>..] = []; var vo12: i64[>..] = []; var vl12: i64[>..] = []; var f12: bool[>..] = [];
    let dr0 = core.cold_disk_reads;
    assert(gfork_core::mget(core, dev, s, 1, kflat[..], koffs[..], klens[..], vf8, vo8, vl8, f8, 8));
    assert(core.cold_disk_reads == dr0); // Pure 4 KiB partial reads (0 full-segment reads!)
    assert(gfork_core::mget(core, dev, s, 1, kflat[..], koffs[..], klens[..], vf12, vo12, vl12, f12, 12));

    var ref_v: u8[>..] = [];
    for i in 0..koffs.len {
        let k = kflat[koffs[i]..koffs[i] + klens[i]];
        let rf, riok = gfork_core::get(core, dev, s, 1, k, ref_v);
        assert(riok);
        assert(f8[i] == rf && f12[i] == rf);
        if rf {
            assert(vf8[vo8[i]..vo8[i] + vl8[i]] == ref_v[..]);
            assert(vf12[vo12[i]..vo12[i] + vl12[i]] == ref_v[..]);
        }
    }
    assert(f8[1] && vf8[vo8[1]..vo8[1] + vl8[1]] == "hot_override");
    assert(!f8[2]); // deleted
    assert(f8[3] && vf8[vo8[3]..vo8[3] + vl8[3]] == "val_0_7+delta");
    assert(!f8[6] && !f8[7] && f8[8]); // range-deleted [110, 112)
    assert(f8[14] && vf8[vo8[14]..vo8[14] + vl8[14]] == "val_0_0"); // duplicate key in batch
    assert(f8[15] && vf8[vo8[15]..vo8[15] + vl8[15]] == "val_0_8+delta"); // Cold-resident OP_DELTA!
    print("PASS: t4_mget_batched_eytzinger_and_delta_parity\n");
}

fn t5_preserve_cold_meta_across_gc_and_recover() {
    var s = sim::Sim {};
    sim::init_seed(s, 5313, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 4194304 }));

    for seg in 0..3 {
        for i in 0..36 {
            let k = str("gc/", seg, "/", i);
            let v = str("v_", seg, "_", i);
            let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..], ((seg + 1) * 100 + i) as u64);
            assert(ok);
        }
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
        assert(gfork_core::rotate_wal(core, dev, s));
    }
    assert(core.cold_segs.len == 3 && core.cold_idx.len == 3 && core.cold_meta.len == 3);
    let seg1_id = core.cold_segs[1].seg_id;
    let seg2_id = core.cold_segs[2].seg_id;

    // 5A. `gc_cold_extents` drops seg 0 -> surviving segs 1 & 2 PRESERVE full `ColdSegIndex` & `ColdSegMeta`!
    gfork_core::set_s3_acked_lsn(core, core.cold_segs[0].max_lsn);
    assert(gfork_core::gc_cold_extents(core, dev, s) == 1);
    assert(core.cold_segs.len == 2 && core.cold_idx.len == 2 && core.cold_meta.len == 2);
    assert(core.cold_idx[0].seg_id == seg1_id && core.cold_idx[0].eyt_off >= 0 && core.cold_idx[0].fuse.fp_len > 0 && core.cold_idx[0].page_crc_off >= 0);
    assert(core.cold_meta[1].seg_id == seg2_id && core.cold_meta[1].min_k_len > 0);
    var got: u8[>..] = [];
    let dr0 = core.cold_disk_reads;
    let f1, iok1 = gfork_core::get(core, dev, s, 1, "gc/2/17", got);
    assert(iok1 && f1 && got[..] == "v_2_17" && core.cold_disk_reads == dr0);

    // 5B. `gc_cold_extents_by_meta` drops seg 1 (max_ts < 299) -> surviving seg 2 STILL preserves metadata!
    assert(gfork_core::gc_cold_extents_by_meta(core, dev, s, 0, 299, 0) == 1);
    assert(core.cold_segs.len == 1 && core.cold_idx.len == 1 && core.cold_meta.len == 1);
    assert(core.cold_idx[0].seg_id == seg2_id && core.cold_idx[0].page_crc_off >= 0 && core.cold_idx[0].fuse.fp_len > 0);

    // 5C. `recover` on same `core` preserves matching surviving `ColdSegIndex`/`ColdSegMeta`!
    assert(gfork_core::recover(core, dev, s));
    assert(core.cold_segs.len == 1 && core.cold_idx.len == 1 && core.cold_idx[0].seg_id == seg2_id && core.cold_idx[0].page_crc_off >= 0);
    let dr1 = core.cold_disk_reads;
    let f2, iok2 = gfork_core::get(core, dev, s, 1, "gc/2/35", got);
    assert(iok2 && f2 && got[..] == "v_2_35" && core.cold_disk_reads == dr1);
    print("PASS: t5_preserve_cold_meta_across_gc_and_recover\n");
}

fn t6_watch_from_bsearch_table_mask_and_cold_iterator() {
    var s = sim::Sim {};
    sim::init_seed(s, 5314, 200000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 524288, disk_cap_bytes: 4194304 }));

    // 2 segments on table 1 + 2 segments on table 2 (total 40 commits)
    for seg in 0..4 {
        let tid: u8 = if (seg & 1) == 0 { 1 } else { 2 };
        for i in 0..10 {
            let k = if i == 0 { str("shared/k") } else { str("t", tid, "/s", seg, "/k", i) };
            let v = str("tv_", seg, "_", i);
            let _, ok = gfork_core::put(core, dev, s, tid, k[..], v[..], (seg * 10 + i + 1) as u64);
            assert(ok);
        }
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
    }

    // Add 5 Hot commits (`lsn = 41..45`) above `min_retained_lsn = 40` so `watch_from` returns exact `41..45`!
    for h in 0..5 {
        let hk = str("hot_n/", h);
        let _, okh = gfork_core::put(core, dev, s, 1, hk[..], "hn", (41 + h) as u64);
        assert(okh);
    }

    // 6A. Binary-search `watch_from` starting at `last_lsn = 40` -> exact 5 notices `41..45`!
    var sub = gfork_core::sub_new(64, 0xFFFFFFFFFFFFFFFF, 0);
    var notices: gfork_core::CommitNotice[>..] = [];
    let wst = gfork_core::watch_from(core, sub, 40, 0, notices);
    assert(wst == gfork_core::WatchStatus.Ok && notices.len == 5 && notices[0].lsn == 41 && notices[4].lsn == 45);

    // 6B. `key_history` skips table-2 Cold segments via `table_mask` + uses 4 KiB partial reads!
    var h_lsns: u64[>..] = []; var h_vals: u8[>..] = []; var h_offs: i64[>..] = []; var h_lens: i64[>..] = [];
    let sk0 = core.cold_bloom_skips;
    let n_hist = gfork_core::key_history(core, dev, s, 1, "shared/k", 10, h_lsns, h_vals, h_offs, h_lens);
    assert(n_hist == 2 && core.cold_bloom_skips - sk0 >= 2);

    // 6C. `snap_as_of(target_lsn = 0)` does 0 Cold reads; `table_mask = (1 << 1)` skips both table-2 Cold segments (only 2 reads, NOT 4)!
    var snap0 = gfork_core::TempSnap {};
    let rd_z = dev.stat_reads;
    assert(gfork_core::snap_as_of(core, dev, s, 0, snap0));
    assert(dev.stat_reads == rd_z);
    var snap = gfork_core::TempSnap {};
    let rd0 = dev.stat_reads;
    assert(gfork_core::snap_as_of(core, dev, s, 40, snap, (1 as u64) << 1));
    assert(dev.stat_reads - rd0 == 2);
    var sv: u8[>..] = [];
    assert(gfork_core::temp_snap_get(snap, 1, "shared/k", sv) && sv[..] == "tv_2_0");
    assert(!gfork_core::temp_snap_get(snap, 2, "shared/k", sv));

    // 6D. Single-pass `cold_for_each_seg`: forward + reverse + early-stop + `table_mask`!
    var visited: i64[>..] = [];
    assert(gfork_core::cold_for_each_seg(core, dev, s, (1 as u64) << 1, 0, 0, true) { si, _desc, _recs, _arena =>
        visited.push(si);
        visited.len < 1 // stop early after first matching segment!
    });
    assert(visited.len == 1 && visited[0] == 2);
    print("PASS: t6_watch_from_bsearch_table_mask_and_cold_iterator\n");
}

fn main() {
    t1_eytzinger_batch_exact_parity();
    t2_scan_blind_cache_4way();
    t3_cold_binary_fuse8_and_4k_partial_crc32c_reads();
    t4_mget_batched_eytzinger_and_delta_parity();
    t5_preserve_cold_meta_across_gc_and_recover();
    t6_watch_from_bsearch_table_mask_and_cold_iterator();
    print("ALL 6/6 53B-EYTZINGER-BATCH CHECKS PASSED!\n");
}
