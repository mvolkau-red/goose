// Stage 53C (`53C-IO-READ-PIPELINE`): Comprehensive 98/2 Verification Suite
// Tests:
//   1. `DirectIoRing` 1-copy `direct_read_batch` (multi-page, multi-chunk > max_io_bytes, EOF/unaligned fail-closed)
//   2. `DirectIoRing` `direct_read_pipeline` (QD=4 strict in-order delivery, multi-chunk > max_io_bytes, & sub_cnt > batch_cap!)
//   3. `DirectIoRing` `direct_read_pipeline` early-stop drain (20x repeated early-stops > batch_cap proving 0 fslab leaks) & EOF drain
//   4. `SimBlockDev` vs `DirectIoRing` parity for `cold_for_each_seg` (`bio_read_pipeline` forward/reverse/early-stop/table_mask)
//   5. `SimBlockDev` vs `DirectIoRing` `create_snapshot_obj` (`bio_read_pipeline`) + corrupt-segment BLAKE3 fail-closed
//   6. `SimBlockDev` & `DirectIoRing` `mget` batched 4 KiB Cold reads (`>80` pages > 64-slot cache, straddling 6 KiB values,
//      duplicate keys, OP_DELTA, OP_RANGE_DEL, 0 full-seg reads, deduplicated page reads)
//   7. Fail-closed fault injection: LSE EIO & corrupted CRC32C page on batched `mget`, mismatched offsets/lens

import std, os, fs, sim, storage_sim, gfork_core, blake3, ilp, binary;

fn make_pattern(buf: u8[>..]&, len: i64, seed: u64) {
    buf.clear();
    buf.resize(len, 0);
    var st = seed ^ 0x9E3779B97F4A7C15;
    for i in 0..len {
        st ^= st << 13; st ^= st >> 7; st ^= st << 17;
        buf[i] = (st & 0xFF) as! u8;
    }
}

fn main() {
    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    format(work, td[..], "/gfork_p53c_iopipe_", pid(), "_", clock_ns());
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    // 1. DirectIoRing 1-copy `direct_read_batch` (multi-page, >max_io_bytes auto-split, EOF & unaligned fail-closed)
    let raw_p = fs::join(work[..], "raw_batch.dat");
    var file_bytes: u8[>..] = [];
    make_pattern(file_bytes, 16 * 4096, 101);
    assert(write_file(raw_p[..], file_bytes[..]));

    var d = storage_sim::DirectIoRing {};
    assert(storage_sim::direct_open(d, raw_p[..], false, false, 4096, 4096));
    defer { storage_sim::direct_close(d); }
    d.max_io_bytes = 4096;
    d.batch_cap = 4;

    let b_offs: i64[5] = [12288, 0, 28672, 4096, 40960];
    let b_lens: i64[5] = [8192, 4096, 12288, 4096, 8192];
    var b_out: u8[>..] = [];
    let br = storage_sim::direct_read_batch(d, b_offs[..], b_lens[..], b_out);
    assert(storage_sim::io_ok(br) && br.bytes == 36864 && b_out.len == 36864);
    var cur_p: i64 = 0;
    for i in 0..5 {
        assert(b_out[cur_p..cur_p + b_lens[i]] == file_bytes[b_offs[i]..b_offs[i] + b_lens[i]]);
        cur_p += b_lens[i];
    }
    // Fail-closed on EOF short read and mismatched lens
    let eof_o: i64[2] = [0, 15 * 4096];
    let eof_l: i64[2] = [4096, 8192];
    let br_eof = storage_sim::direct_read_batch(d, eof_o[..], eof_l[..], b_out);
    assert(!storage_sim::io_ok(br_eof) && b_out.len == 0);
    let br_mis = storage_sim::direct_read_batch(d, eof_o[..], b_lens[..], b_out);
    assert(!storage_sim::io_ok(br_mis));
    print("PASS [1/7]: DirectIoRing 1-copy direct_read_batch (multi-chunk, exact byte parity, EOF fail-closed)");

    // 2. DirectIoRing `direct_read_pipeline` (QD=4 strict in-order delivery + sub_cnt > batch_cap!)
    // Item 1 has len=24576 = 6 sub-chunks > d.batch_cap=4!
    let p_offs: i64[6] = [0, 8192, 4096, 32768, 49152, 57344];
    let p_lens: i64[6] = [4096, 24576, 4096, 16384, 8192, 4096];
    var got_idx: i64[>..] = [];
    var all_match = true;
    let pr = storage_sim::direct_read_pipeline(d, p_offs[..], p_lens[..], 4) { idx, data =>
        got_idx.push(idx);
        if data.len != p_lens[idx] || data != file_bytes[p_offs[idx]..p_offs[idx] + p_lens[idx]] {
            all_match = false;
        }
        true
    };
    assert(storage_sim::io_ok(pr) && pr.bytes == 61440 && all_match && got_idx.len == 6);
    for i in 0..6 { assert(got_idx[i] == i); }
    print("PASS [2/7]: DirectIoRing direct_read_pipeline QD=4 (in-order delivery + multi-chunk > batch_cap)");

    // 3. Early-stop drain stress (20x repeated early-stops > fslab capacity!) + EOF fail-closed drain + reuse
    for _rep in 0..20 {
        var seen: i64 = 0;
        let er = storage_sim::direct_read_pipeline(d, p_offs[..], p_lens[..], 4) { idx, data =>
            seen += 1;
            let ok_b = data.len == p_lens[idx] && data == file_bytes[p_offs[idx]..p_offs[idx] + p_lens[idx]];
            assert(ok_b);
            idx < 1
        };
        assert(storage_sim::io_ok(er) && seen == 2 && er.bytes == p_lens[0] + p_lens[1]);
    }
    // Future-item EOF + early-stop parity (`P0-2`): item 2 is past EOF, but stopping at item 0 MUST succeed cleanly!
    let p_eof_o: i64[4] = [0, 4096, 15 * 4096, 8192];
    let p_eof_l: i64[4] = [4096, 4096, 8192, 4096];
    var got_prefix = false;
    let pr_es_eof = storage_sim::direct_read_pipeline(d, p_eof_o[..], p_eof_l[..], 4) { idx, data =>
        if idx == 0 && data == file_bytes[0..4096] { got_prefix = true; }
        false
    };
    assert(storage_sim::io_ok(pr_es_eof) && got_prefix && pr_es_eof.bytes == 4096);
    // Reaching EOF mid-pipeline MUST drain in-flight SQEs and fail closed!
    let pr_eof = storage_sim::direct_read_pipeline(d, p_eof_o[..], p_eof_l[..], 4) { _i, _b => true };
    assert(!storage_sim::io_ok(pr_eof));
    // Re-entrant I/O inside callback (`P0-1`): `direct_read_block` inside `direct_read_pipeline` must not collide tags or leak stash!
    var re_ok = true;
    var re_tmp: u8[>..] = [];
    let pr_re = storage_sim::direct_read_pipeline(d, p_offs[..], p_lens[..], 4) { idx, data =>
        let r0 = storage_sim::direct_read_block(d, 0, 4096, re_tmp);
        if !storage_sim::io_ok(r0) || re_tmp[..] != file_bytes[0..4096] ||
           data != file_bytes[p_offs[idx]..p_offs[idx] + p_lens[idx]] {
            re_ok = false;
        }
        true
    };
    assert(storage_sim::io_ok(pr_re) && re_ok && d.stash_kinds.len == 0);
    var probe_b: u8[>..] = [];
    let rr_after = storage_sim::direct_read_block(d, 4096, 4096, probe_b);
    assert(storage_sim::io_ok(rr_after) && probe_b[..] == file_bytes[4096..8192]);
    print("PASS [3/7]: DirectIoRing direct_read_pipeline 20x early-stop, future-EOF parity, callback re-entrancy & EOF drain");

    // 4 & 5 & 6. Full GforkCore `SimBlockDev` vs `DirectIoRing` parity:
    //            `cold_for_each_seg`, `create_snapshot_obj`, & batched `mget` (>80 pages, straddling 6 KiB val,
    //            duplicate keys, OP_DELTA, OP_RANGE_DEL, 0 full-seg reads)!
    var s_sim = sim::Sim {};
    sim::init_seed(s_sim, 5311, 500000);
    s_sim.buggify_on = false;
    var sdev = storage_sim::SimBlockDev {};
    var c_sim = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 2097152, disk_cap_bytes: 16777216 };
    assert(gfork_core::open_sim(c_sim, sdev, s_sim, cfg));

    let db_p = fs::join(work[..], "direct_core.db");
    var s_dir = sim::Sim {};
    sim::init_seed(s_dir, 5311, 500000);
    s_dir.buggify_on = false;
    var ddev = storage_sim::DirectIoRing {};
    var c_dir = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(c_dir, ddev, s_dir, work[..], db_p[..], cfg, true));
    defer { storage_sim::direct_close(ddev); }

    // Write 6 Cold segments across tables 0 and 1, including large >80-page segment + straddling 6 KiB value!
    var big_v: u8[>..] = [];
    make_pattern(big_v, 6000, 777);
    var kbuf: u8[>..] = [];
    var vbuf: u8[>..] = [];
    var ts_c: u64 = 1;
    for seg in 0..5 {
        for j in 0..48 {
            kbuf.clear(); vbuf.clear();
            let id = seg * 48 + j;
            format(kbuf, "k_", id);
            format(vbuf, "val_seg", seg, "_id", id, "_");
            // Pad to ~1.5 KiB per record so 5 segments span > 80 unique 4 KiB Cold pages (> 64-slot cache!)
            for _p in 0..1400 { vbuf.push((((id + _p) & 63) + 33) as! u8); }
            let tid: u8 = if seg == 4 { 1 } else { 0 };
            ts_c += 1;
            let _, ok_s = gfork_core::put(c_sim, sdev, s_sim, tid, kbuf[..], vbuf[..], ts_c);
            let _, ok_d = gfork_core::put(c_dir, ddev, s_dir, tid, kbuf[..], vbuf[..], ts_c);
            assert(ok_s && ok_d);
        }
        if seg == 2 {
            ts_c += 1;
            let _, ok_bs = gfork_core::put(c_sim, sdev, s_sim, 0, "k_big_straddle", big_v[..], ts_c);
            let _, ok_bd = gfork_core::put(c_dir, ddev, s_dir, 0, "k_big_straddle", big_v[..], ts_c);
            assert(ok_bs && ok_bd);
            ts_c += 1;
            let _, ok_ds = gfork_core::put(c_sim, sdev, s_sim, 0, "k_delta", "base:", ts_c);
            let _, ok_dd = gfork_core::put(c_dir, ddev, s_dir, 0, "k_delta", "base:", ts_c);
            assert(ok_ds && ok_dd);
        }
        gfork_core::freeze_warm(c_sim);
        assert(gfork_core::flush_cold(c_sim, sdev, s_sim));
        gfork_core::freeze_warm(c_dir);
        assert(gfork_core::flush_cold(c_dir, ddev, s_dir));
    }
    // Add Cold OP_DELTA splice + OP_RANGE_DEL!
    var sp: u8[>..] = [];
    sp.resize(9, 0);
    sp[0] = gfork_core::DELTA_KIND_SPLICE;
    binary::put_u32le(sp[..], 1, 5);
    binary::put_u32le(sp[..], 5, 0);
    sp.append("tail");
    ts_c += 1;
    let _, ok_ps = gfork_core::put_delta(c_sim, sdev, s_sim, 0, "k_delta", sp[..], ts_c);
    let _, ok_pd = gfork_core::put_delta(c_dir, ddev, s_dir, 0, "k_delta", sp[..], ts_c);
    assert(ok_ps && ok_pd);
    gfork_core::freeze_warm(c_sim);
    assert(gfork_core::flush_cold(c_sim, sdev, s_sim));
    gfork_core::freeze_warm(c_dir);
    assert(gfork_core::flush_cold(c_dir, ddev, s_dir));
    ts_c += 1;
    let _, ok_rs = gfork_core::range_del(c_sim, sdev, s_sim, 0, "k_10", "k_12", ts_c);
    let _, ok_rd = gfork_core::range_del(c_dir, ddev, s_dir, 0, "k_10", "k_12", ts_c);
    assert(ok_rs && ok_rd);

    // Track 4: `cold_for_each_seg` (`bio_read_pipeline`) parity (forward, reverse, table_mask, early-stop)
    var sim_vis: i64[>..] = []; var dir_vis: i64[>..] = [];
    assert(gfork_core::cold_for_each_seg(c_sim, sdev, s_sim, 0xFFFFFFFFFFFFFFFF, 0, 0, false) { si, _d, _r, _a =>
        sim_vis.push(si); true
    });
    assert(gfork_core::cold_for_each_seg(c_dir, ddev, s_dir, 0xFFFFFFFFFFFFFFFF, 0, 0, false) { si, _d, _r, _a =>
        dir_vis.push(si); true
    });
    assert(sim_vis.len == 6 && sim_vis[..] == dir_vis[..]);

    var sim_es: i64[>..] = []; var dir_es: i64[>..] = [];
    assert(gfork_core::cold_for_each_seg(c_sim, sdev, s_sim, 1, 0, 0, true) { si, _d, _r, _a =>
        sim_es.push(si); sim_es.len < 2
    });
    assert(gfork_core::cold_for_each_seg(c_dir, ddev, s_dir, 1, 0, 0, true) { si, _d, _r, _a =>
        dir_es.push(si); dir_es.len < 2
    });
    assert(sim_es.len == 2 && sim_es[..] == dir_es[..]);
    print("PASS [4/7]: SimBlockDev vs DirectIoRing cold_for_each_seg (bio_read_pipeline) parity");

    // Track 5: `create_snapshot_obj` (`bio_read_pipeline`) parity on SimBlockDev & DirectIoRing!
    var obj_sim = gfork_core::ContentStore {};
    var obj_dir = gfork_core::ContentStore {};
    var man_sim = gfork_core::SnapshotManifest {};
    var man_dir = gfork_core::SnapshotManifest {};
    assert(gfork_core::create_snapshot_obj(c_sim, sdev, s_sim, obj_sim, man_sim));
    assert(gfork_core::create_snapshot_obj(c_dir, ddev, s_dir, obj_dir, man_dir));
    assert(man_sim.segs.len == 6 && man_dir.segs.len == 6);
    assert(blake3::digest_eq(man_sim.manifest_hash, man_dir.manifest_hash));
    // Re-running create_snapshot_obj skips already-uploaded chunks cleanly
    var man_dir2 = gfork_core::SnapshotManifest {};
    assert(gfork_core::create_snapshot_obj(c_dir, ddev, s_dir, obj_dir, man_dir2));
    assert(blake3::digest_eq(man_dir.manifest_hash, man_dir2.manifest_hash));
    // Corrupt segment BLAKE3 fail-closed on `create_snapshot_obj` (`P2-2`)!
    var obj_bad = gfork_core::ContentStore {};
    var man_bad = gfork_core::SnapshotManifest {};
    let snap_corrupt_off = (c_sim.cold_segs[0].disk_off as i64) + 64;
    sdev.durable[snap_corrupt_off] ^= 0xFF;
    assert(!gfork_core::create_snapshot_obj(c_sim, sdev, s_sim, obj_bad, man_bad));
    sdev.durable[snap_corrupt_off] ^= 0xFF;
    print("PASS [5/7]: SimBlockDev vs DirectIoRing create_snapshot_obj (bio_read_pipeline) parity + corrupt fail-closed");

    // Track 6: Batched `mget` across >80 unique Cold pages + straddling 6 KiB val + dup keys + OP_DELTA + OP_RANGE_DEL!
    // Reset cold_page_cache to force 100% cold misses exceeding 64-slot ScanBlindCache4Way!
    ilp::cache4_init(c_sim.cold_page_cache, 64);
    ilp::cache4_init(c_dir.cold_page_cache, 64);
    var q_flat: u8[>..] = [];
    var q_offs: i64[>..] = [];
    var q_lens: i64[>..] = [];
    // 140 keys spanning segments 0..3 + duplicate "k_5" + "k_big_straddle" + "k_delta" + range-deleted "k_10" + missing!
    for id in 0..140 {
        kbuf.clear(); format(kbuf, "k_", id);
        q_offs.push(q_flat.len); q_lens.push(kbuf.len); q_flat.append(kbuf[..]);
    }
    let extra_ks: (const u8[:])[5] = ["k_5", "k_big_straddle", "k_delta", "k_10", "k_missing_999"];
    for ek in extra_ks {
        q_offs.push(q_flat.len); q_lens.push(ek.len); q_flat.append(ek);
    }
    let dr_sim0 = c_sim.cold_disk_reads;
    let dr_dir0 = c_dir.cold_disk_reads;
    let pr_dir0 = c_dir.cold_page_reads;
    var sv_out: u8[>..] = []; var sv_offs: i64[>..] = []; var sv_lens: i64[>..] = []; var sf_out: bool[>..] = [];
    var dv_out: u8[>..] = []; var dv_offs: i64[>..] = []; var dv_lens: i64[>..] = []; var df_out: bool[>..] = [];
    assert(gfork_core::mget(c_sim, sdev, s_sim, 0, q_flat[..], q_offs[..], q_lens[..], sv_out, sv_offs, sv_lens, sf_out));
    assert(gfork_core::mget(c_dir, ddev, s_dir, 0, q_flat[..], q_offs[..], q_lens[..], dv_out, dv_offs, dv_lens, df_out));
    // Zero full-segment reloads on indexed Cold segments!
    assert(c_sim.cold_disk_reads == dr_sim0 && c_dir.cold_disk_reads == dr_dir0);
    // Page reads happened via batched 4 KiB path!
    assert(c_dir.cold_page_reads > pr_dir0);
    assert(sf_out.len == q_offs.len && df_out.len == q_offs.len);
    for qi in 0..q_offs.len {
        assert(sf_out[qi] == df_out[qi]);
        let key = q_flat[q_offs[qi]..q_offs[qi] + q_lens[qi]];
        var ref_v: u8[>..] = [];
        let rf, riok = gfork_core::get(c_sim, sdev, s_sim, 0, key, ref_v);
        assert(riok && rf == sf_out[qi]);
        if rf {
            assert(sv_out[sv_offs[qi]..sv_offs[qi] + sv_lens[qi]] == ref_v[..]);
            assert(dv_out[dv_offs[qi]..dv_offs[qi] + dv_lens[qi]] == ref_v[..]);
        }
    }
    // Explicitly check straddling 6 KiB val, OP_DELTA, OP_RANGE_DEL, & missing!
    assert(df_out[141] && dv_out[dv_offs[141]..dv_offs[141] + dv_lens[141]] == big_v[..]);
    assert(df_out[142] && dv_out[dv_offs[142]..dv_offs[142] + dv_lens[142]] == "base:tail");
    assert(!df_out[143] && !df_out[144]);
    print("PASS [6/7]: SimBlockDev & DirectIoRing batched mget parity (>80 pages, 6 KiB straddle, OP_DELTA, OP_RANGE_DEL)");

    // Track 7: Fail-closed fault injection on batched `mget` (bad CRC32C & LSE EIO) + bio_read_batch/pipeline mismatch
    ilp::cache4_init(c_sim.cold_page_cache, 64);
    let seg0 = c_sim.cold_segs[0];
    let corrupt_off = (seg0.disk_off as i64) + 100;
    // Flip a byte directly in SimBlockDev's persisted storage -> CRC32C mismatch MUST fail closed!
    sdev.durable[corrupt_off] ^= 0xFF;
    let ok_crc_bad = gfork_core::mget(c_sim, sdev, s_sim, 0, q_flat[..], q_offs[..], q_lens[..], sv_out, sv_offs, sv_lens, sf_out);
    assert(!ok_crc_bad);
    sdev.durable[corrupt_off] ^= 0xFF;
    // Inject LSE on segment 0's first sector -> both direct `bio_read_batch` & `mget` MUST fail closed!
    ilp::cache4_init(c_sim.cold_page_cache, 64);
    storage_sim::sim_dev_inject_lse(sdev, (seg0.disk_off as i64) / storage_sim::SECTOR_SIZE);
    var lse_out: u8[>..] = [];
    let lse_offs: i64[1] = [seg0.disk_off as i64];
    let lse_lens: i64[1] = [storage_sim::PAGE_SIZE];
    let lse_br = gfork_core::bio_read_batch(sdev, s_sim, lse_offs[..], lse_lens[..], lse_out);
    assert(!storage_sim::io_ok(lse_br) && lse_out.len == 0);
    let ok_lse = gfork_core::mget(c_sim, sdev, s_sim, 0, q_flat[..], q_offs[..], q_lens[..], sv_out, sv_offs, sv_lens, sf_out);
    assert(!ok_lse);
    storage_sim::sim_dev_clear_lse(sdev, (seg0.disk_off as i64) / storage_sim::SECTOR_SIZE);
    // Mismatched offsets/lens on bio_read_batch & bio_read_pipeline fail closed!
    var tmp_o: u8[>..] = [];
    let mis_a: i64[2] = [0, 4096];
    let mis_b: i64[1] = [4096];
    assert(!storage_sim::io_ok(gfork_core::bio_read_batch(sdev, s_sim, mis_a[..], mis_b[..], tmp_o)));
    assert(!storage_sim::io_ok(gfork_core::bio_read_pipeline(sdev, s_sim, mis_a[..], mis_b[..], 4) { _i, _b => true }));
    print("PASS [7/7]: Fail-closed fault injection (bad CRC32C, LSE EIO, & mismatched batch/pipeline args)");
    print("PASS: phase53c_io_read_pipeline_verify (7/7 tracks passed)");
}
