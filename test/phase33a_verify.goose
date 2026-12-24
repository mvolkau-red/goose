// Phase 33A Verification Suite:
//   - Production `DirectIoRing` (`io_ring` `O_DIRECT` + `IORING_OP_READ`/`WRITE`/`FSYNC` + `dir_fsync` / Win IOCP)
//   - `SimBlockDev` killing 6 seeded broken storage mutants (100% kill rate) + A/B Superblock exhaustive crash replay
//   - `SimNet` asymmetric partitions + dup/reorder + `SimClock` ±60s skew + bit-exact `sim_dev_hash` determinism
//   - Dogfoods Stage 32D `#bits` binary frame matching and multi-scrutinee `match`!
import std, os, fs, test, sim, storage_sim;

const SB_MAGIC: u32 = 0x47465342; // "GFSB"
const PG_MAGIC: u32 = 0x47465047; // "GFPG"

fn put_u32_le(buf: u8[>..]&, off: i64, v: u32) {
    buf[off + 0] = (v & 0xFF) as! u8;
    buf[off + 1] = ((v >> 8) & 0xFF) as! u8;
    buf[off + 2] = ((v >> 16) & 0xFF) as! u8;
    buf[off + 3] = ((v >> 24) & 0xFF) as! u8;
}

fn put_u64_le(buf: u8[>..]&, off: i64, v: u64) {
    for i in 0..8 {
        buf[off + i] = ((v >> ((i * 8) as u64)) & 0xFF) as! u8;
    }
}

// Build a 4 KiB self-describing page:
//   bytes [0..4):    magic (u32le)
//   bytes [4..12):   lba (u64le)
//   bytes [12..20):  gen (u64le)
//   bytes [20..28):  payload_val (u64le)
//   bytes [28..4092): fill pattern derived from (gen, payload_val)
//   bytes [4092..4096): CRC32C over bytes [0..4092) (tail sector detects torn writes!)
fn encode_page(out: u8[>..]&, magic: u32, lba: u64, gen: u64, payload_val: u64) {
    out.clear();
    for _ in 0..storage_sim::PAGE_SIZE { out.push(0); }
    put_u32_le(out, 0, magic);
    put_u64_le(out, 4, lba);
    put_u64_le(out, 12, gen);
    put_u64_le(out, 20, payload_val);
    let fill = ((gen ^ payload_val) & 0xFF) as! u8;
    // Stamp every 512 B sector so a torn write changes the CRC across sector boundaries.
    for sec in 0..8 {
        let p = sec * 512 + 32;
        if p < 4092 { out[p] = fill ^ (sec as! u8); }
    }
    let crc = storage_sim::crc32c_chain(out[0..4092], 0);
    put_u32_le(out, 4092, crc);
}

// Decode and validate a 4 KiB self-describing page using Stage 32D `#bits`!
pure fn decode_page(buf: const u8[:], expect_magic: u32, expect_lba: u64) -> u64, u64, bool {
    if buf.len != storage_sim::PAGE_SIZE { return 0, 0, false; }
    let want_crc = storage_sim::crc32c_chain(buf[0..4092], 0);
    match buf {
        #bits(magic: u32le, lba: u64le, gen: u64le, val: u64le, ..rest) => {
            if magic != expect_magic || lba != expect_lba || rest.len != 4068 {
                return 0, 0, false;
            }
            let tail = rest[4064..4068];
            let got_crc = match tail {
                #bits(c: u32le) => c,
                _ => 0 as u32,
            };
            if got_crc == want_crc { return gen, val, true; }
            return 0, 0, false;
        },
        _ => { return 0, 0, false; },
    };
}

// Recover latest valid A/B superblock (LBA 0 or LBA 8) and verify referenced data page matches!
fn recover_ab_store(dev: storage_sim::SimBlockDev&) -> u64, u64, bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 99, 1000);
    var p0: u8[>..] = [];
    var p1: u8[>..] = [];
    let r0 = storage_sim::sim_dev_read_block(dev, s, 0, storage_sim::PAGE_SIZE, p0);
    let r1 = storage_sim::sim_dev_read_block(dev, s, 4096, storage_sim::PAGE_SIZE, p1);
    var g0: u64 = 0; var v0: u64 = 0; var ok0 = false;
    if storage_sim::io_ok(r0) { g0, v0, ok0 = decode_page(p0[..], SB_MAGIC, 0); }
    var g1: u64 = 0; var v1: u64 = 0; var ok1 = false;
    if storage_sim::io_ok(r1) { g1, v1, ok1 = decode_page(p1[..], SB_MAGIC, 8); }
    var best_g: u64 = 0;
    var best_v: u64 = 0;
    var ok = false;
    if ok0 && (!ok1 || g0 >= g1) { best_g = g0; best_v = v0; ok = true; }
    else if ok1 { best_g = g1; best_v = v1; ok = true; }
    if !ok { return 0, 0, false; }
    // Data slot alternates by (best_g % 2): slot 0 at offset 8192 (LBA 16), slot 1 at offset 12288 (LBA 24).
    let d_off = if (best_g % 2) == 0 { 8192 } else { 12288 };
    let d_lba = (d_off / storage_sim::SECTOR_SIZE) as u64;
    var dp: u8[>..] = [];
    let rd = storage_sim::sim_dev_read_block(dev, s, d_off, storage_sim::PAGE_SIZE, dp);
    if !storage_sim::io_ok(rd) { return 0, 0, false; }
    let dg, dv, dok = decode_page(dp[..], PG_MAGIC, d_lba);
    if !dok || dg != best_g || dv != best_v { return 0, 0, false; }
    return best_g, best_v, true;
}

// Single-superblock mutant (always overwrites LBA 0 in place — vulnerable to torn write!).
fn recover_single_sb_mutant(dev: storage_sim::SimBlockDev&) -> bool {
    var s = sim::Sim { .. };
    sim::init_seed(s, 77, 1000);
    var p0: u8[>..] = [];
    let r0 = storage_sim::sim_dev_read_block(dev, s, 0, storage_sim::PAGE_SIZE, p0);
    if !storage_sim::io_ok(r0) { return false; }
    let _, _, ok = decode_page(p0[..], SB_MAGIC, 0);
    return ok;
}

fn main() {
    var t = test::begin(20261218);

    // ------------------------------------------------------------------------
    // 1. Production `DirectIoRing`: real `O_DIRECT` + `io_ring` + `dir_fsync`
    // ------------------------------------------------------------------------
    let root = str(".work/p33a_verify_tmp");
    let _ = make_dir(".work");
    let _ = fs::remove_tree(root[..]);
    let _ = make_dir(root[..]);
    let fpath = str(root[..], "/direct_block.bin");

    var dio = storage_sim::DirectIoRing { .. };
    let opened = storage_sim::direct_open(dio, fpath[..], true, true, 65536, storage_sim::PAGE_SIZE);
    var page_w: u8[>..] = [];
    encode_page(page_w, PG_MAGIC, 0, 1, 0xCAFEBABE);
    let wr = storage_sim::direct_write_block(dio, 0, page_w[..]);
    let fsr = storage_sim::direct_fsync(dio, true);
    let dfs = storage_sim::direct_dir_fsync(root[..]);
    var page_r: u8[>..] = [];
    let rr = storage_sim::direct_read_block(dio, 0, storage_sim::PAGE_SIZE, page_r);
    let rg, rv, rok = decode_page(page_r[..], PG_MAGIC, 0);
    // Unaligned write must be rejected with IoStatus.Unaligned!
    let bad_unaligned = storage_sim::direct_write_block(dio, 13, page_w[0..100]);
    let unaligned_rejected = match bad_unaligned.status {
        .Unaligned => true,
        _          => false,
    };
    storage_sim::direct_close(dio);
    let t1_ok = opened && storage_sim::io_ok(wr) && wr.bytes == storage_sim::PAGE_SIZE
        && storage_sim::io_ok(fsr) && dfs && storage_sim::io_ok(rr) && rr.bytes == storage_sim::PAGE_SIZE
        && rok && rg == 1 && rv == 0xCAFEBABE && unaligned_rejected;
    test::check(t, "1_direct_ioring_odirect_and_dir_fsync", t1_ok);

    // ------------------------------------------------------------------------
    // 2. `SimBlockDev` kills Mutant 1 (missing fsync before manifest flip) &
    //    Mutant 2 (missing parent dir_fsync on new file creation)
    // ------------------------------------------------------------------------
    var s2 = sim::Sim { .. };
    sim::init_seed(s2, 1001, 10000);
    var dev2 = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev2, 65536, storage_sim::FaultConfig { drop_unfsynced_dir_create: true }, true);

    // Mutant 2: writes + fsyncs file, forgets `dir_fsync`, then crashes -> file vanishes!
    var pg: u8[>..] = [];
    encode_page(pg, SB_MAGIC, 0, 1, 42);
    let _ = storage_sim::sim_dev_write_block(dev2, s2, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev2, s2, true);
    storage_sim::sim_dev_crash(dev2, s2);
    var chk2: u8[>..] = [];
    let _ = storage_sim::sim_dev_read_block(dev2, s2, 0, storage_sim::PAGE_SIZE, chk2);
    let _, _, m2_survived = decode_page(chk2[..], SB_MAGIC, 0);
    let mutant2_killed = dev2.file_vanished && !m2_survived;

    // Mutant 1: calls dir_fsync, commits initial v1, then writes data(v2) + manifest(v2) WITHOUT fsync in between.
    storage_sim::sim_dev_init(dev2, 65536, storage_sim::FaultConfig { drop_unfsynced_dir_create: true }, true);
    let _ = storage_sim::sim_dev_dir_fsync(dev2, s2);
    encode_page(pg, PG_MAGIC, 16, 1, 100);
    let _ = storage_sim::sim_dev_write_block(dev2, s2, 8192, pg[..]);
    encode_page(pg, SB_MAGIC, 0, 1, 100);
    let _ = storage_sim::sim_dev_write_block(dev2, s2, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev2, s2, true);
    // Unfsynced v2: pending[0] = data(v2), pending[1] = manifest(v2) -> reorder keeps only bit 1 (manifest)!
    encode_page(pg, PG_MAGIC, 24, 2, 200);
    let _ = storage_sim::sim_dev_write_block(dev2, s2, 12288, pg[..]);
    encode_page(pg, SB_MAGIC, 8, 2, 200);
    let _ = storage_sim::sim_dev_write_block(dev2, s2, 4096, pg[..]);
    storage_sim::sim_dev_crash_plan(dev2, 2, -1, 0); // bit 1 survives, bit 0 dropped!
    let _, _, m1_ok = recover_ab_store(dev2);
    let mutant1_killed = !m1_ok && dev2.stat_reordered == 1;
    test::check(t, "2_sim_kills_missing_fsync_and_dir_fsync", mutant1_killed && mutant2_killed);

    // ------------------------------------------------------------------------
    // 3. `SimBlockDev` kills Mutant 3 (torn 512 B write) & Mutant 4 (bit-flip + LSE `-EIO`)
    // ------------------------------------------------------------------------
    var s3 = sim::Sim { .. };
    sim::init_seed(s3, 2002, 10000);
    var dev3 = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev3, 65536, storage_sim::FaultConfig { .. }, false);
    encode_page(pg, PG_MAGIC, 0, 1, 111);
    let _ = storage_sim::sim_dev_write_block(dev3, s3, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev3, s3, true);
    // Start v2 write, tear after first 2 sectors (mask = 0b11 = 3): header has gen=2, tail has old CRC!
    encode_page(pg, PG_MAGIC, 0, 2, 222);
    let _ = storage_sim::sim_dev_write_block(dev3, s3, 0, pg[..]);
    storage_sim::sim_dev_crash_plan(dev3, 0, 0, 3);
    var torn_buf: u8[>..] = [];
    let _ = storage_sim::sim_dev_read_block(dev3, s3, 0, storage_sim::PAGE_SIZE, torn_buf);
    let _, _, torn_valid = decode_page(torn_buf[..], PG_MAGIC, 0);
    // Verify raw header saw gen=2 (sector 0 landed) while CRC failed (sector 7 stayed old)!
    let header_gen = match torn_buf[12..20] { #bits(g: u64le) => g, _ => 0 as u64 };
    let torn_killed = !torn_valid && header_gen == 2 && dev3.stat_torn == 1;

    // Silent bit-flip on durable sector 3 -> CRC catches corruption.
    encode_page(pg, PG_MAGIC, 0, 3, 333);
    let _ = storage_sim::sim_dev_write_block(dev3, s3, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev3, s3, true);
    storage_sim::sim_dev_inject_bitflip(dev3, 3, 17, 4);
    let _ = storage_sim::sim_dev_read_block(dev3, s3, 0, storage_sim::PAGE_SIZE, torn_buf);
    let _, _, flip_valid = decode_page(torn_buf[..], PG_MAGIC, 0);

    // LSE (`-EIO`) on LBA 2 -> read returns IoStatus.Eio; overwrite heals LBA 2!
    storage_sim::sim_dev_inject_lse(dev3, 2);
    let lse_r = storage_sim::sim_dev_read_block(dev3, s3, 0, storage_sim::PAGE_SIZE, torn_buf);
    let lse_hit = match lse_r.status { .Eio => true, _ => false };
    let _ = storage_sim::sim_dev_write_block(dev3, s3, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev3, s3, true);
    let heal_r = storage_sim::sim_dev_read_block(dev3, s3, 0, storage_sim::PAGE_SIZE, torn_buf);
    let hg, hv, hok = decode_page(torn_buf[..], PG_MAGIC, 0);
    let healed = storage_sim::io_ok(heal_r) && hok && hg == 3 && hv == 333;
    test::check(t, "3_sim_kills_torn_write_bitflip_and_lse", torn_killed && !flip_valid && lse_hit && healed);

    // ------------------------------------------------------------------------
    // 4. `SimBlockDev` kills Mutant 5 (stale/phantom read & misdirected write)
    // ------------------------------------------------------------------------
    var s4 = sim::Sim { .. };
    sim::init_seed(s4, 3003, 10000);
    var dev4 = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev4, 65536, storage_sim::FaultConfig { .. }, false);
    encode_page(pg, PG_MAGIC, 0, 1, 500);
    let _ = storage_sim::sim_dev_write_block(dev4, s4, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev4, s4, true);
    encode_page(pg, PG_MAGIC, 0, 2, 600);
    let _ = storage_sim::sim_dev_write_block(dev4, s4, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev4, s4, true);
    // Pin sector 0 as stale -> sector 0 returns gen=1 while sector 7 has gen=2 CRC -> caught!
    storage_sim::sim_dev_pin_stale_sector(dev4, 0, true);
    var st_buf: u8[>..] = [];
    let _ = storage_sim::sim_dev_read_block(dev4, s4, 0, storage_sim::PAGE_SIZE, st_buf);
    let _, _, stale_valid = decode_page(st_buf[..], PG_MAGIC, 0);
    storage_sim::sim_dev_pin_stale_sector(dev4, 0, false);

    // Misdirected write (100% misdirect_ppm): writing page tagged lba=16 lands elsewhere or drops.
    dev4.cfg.misdirect_ppm = 1000000;
    var mis_caught = false;
    for step in 0..8 {
        encode_page(pg, PG_MAGIC, 16, (10 + step) as u64, 999);
        let _ = storage_sim::sim_dev_write_block(dev4, s4, 8192, pg[..]);
        let _ = storage_sim::sim_dev_fsync(dev4, s4, true);
        let _ = storage_sim::sim_dev_read_block(dev4, s4, 8192, storage_sim::PAGE_SIZE, st_buf);
        let mg, _, mok = decode_page(st_buf[..], PG_MAGIC, 16);
        if !mok || mg != ((10 + step) as u64) { mis_caught = true; break; }
    }
    test::check(t, "4_sim_kills_stale_read_and_misdirected_write",
        !stale_valid && dev4.stat_stale_reads >= 1 && mis_caught && dev4.stat_misdirects >= 1);

    // ------------------------------------------------------------------------
    // 5. Exhaustive Crash-at-Every-Write-Boundary:
    //    Kills single-SB mutant AND proves A/B double-superblock 100% safe!
    // ------------------------------------------------------------------------
    var s5 = sim::Sim { .. };
    sim::init_seed(s5, 4004, 10000);
    var dev_bad = storage_sim::SimBlockDev { .. };
    var dev_scr = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev_bad, 32768, storage_sim::FaultConfig { drop_unfsynced_dir_create: false }, false);
    // Initial valid SB at LBA 0.
    encode_page(pg, SB_MAGIC, 0, 1, 10);
    let _ = storage_sim::sim_dev_write_block(dev_bad, s5, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev_bad, s5, true);
    // Record single-SB in-place overwrite (Mutant 6).
    storage_sim::sim_dev_begin_record(dev_bad);
    encode_page(pg, SB_MAGIC, 0, 2, 20);
    let _ = storage_sim::sim_dev_write_block(dev_bad, s5, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev_bad, s5, true);
    storage_sim::sim_dev_end_record(dev_bad);
    let rep_bad = storage_sim::sim_dev_check_all_boundaries(dev_bad, dev_scr) { d => recover_single_sb_mutant(d) };
    let mutant6_killed = !rep_bad.ok && rep_bad.failed_mode == storage_sim::CRASH_TORN_PREFIX;

    // Now test CORRECT A/B double-superblock + alternating data slot protocol across 4 commits!
    var dev_good = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev_good, 32768, storage_sim::FaultConfig { drop_unfsynced_dir_create: false }, false);
    // Seed valid gen=0 in slot 0 (data @ 8192 LBA 16, SB-A @ 0 LBA 0).
    encode_page(pg, PG_MAGIC, 16, 0, 1000);
    let _ = storage_sim::sim_dev_write_block(dev_good, s5, 8192, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev_good, s5, true);
    encode_page(pg, SB_MAGIC, 0, 0, 1000);
    let _ = storage_sim::sim_dev_write_block(dev_good, s5, 0, pg[..]);
    let _ = storage_sim::sim_dev_fsync(dev_good, s5, true);

    storage_sim::sim_dev_begin_record(dev_good);
    for g in 1..5 {
        let gen = g as u64;
        let val = (1000 + g * 111) as u64;
        let d_off = if (g % 2) == 0 { 8192 } else { 12288 };
        let d_lba = (d_off / storage_sim::SECTOR_SIZE) as u64;
        let sb_off = if (g % 2) == 0 { 0 } else { 4096 };
        let sb_lba = (sb_off / storage_sim::SECTOR_SIZE) as u64;
        // Strict ordering: write data to inactive slot -> fsync -> write inactive SB -> fsync!
        encode_page(pg, PG_MAGIC, d_lba, gen, val);
        let _ = storage_sim::sim_dev_write_block(dev_good, s5, d_off, pg[..]);
        let _ = storage_sim::sim_dev_fsync(dev_good, s5, true);
        encode_page(pg, SB_MAGIC, sb_lba, gen, val);
        let _ = storage_sim::sim_dev_write_block(dev_good, s5, sb_off, pg[..]);
        let _ = storage_sim::sim_dev_fsync(dev_good, s5, true);
    }
    storage_sim::sim_dev_end_record(dev_good);
    let rep_good = storage_sim::sim_dev_check_all_boundaries(dev_good, dev_scr) { d =>
        let rg2, rv2, ok2 = recover_ab_store(d);
        ok2 && rv2 == (1000 + rg2 * 111)
    };
    test::check(t, "5_exhaustive_crash_boundaries_mutant_vs_ab_superblock",
        mutant6_killed && rep_good.ok && rep_good.total_checked == 40);

    // ------------------------------------------------------------------------
    // 6. `SimNet` asymmetric partitions + `SimClock` ±60s skew + bit-exact determinism
    // ------------------------------------------------------------------------
    var s6a = sim::Sim { .. };
    var s6b = sim::Sim { .. };
    sim::init_seed(s6a, 5555, 10000);
    sim::init_seed(s6b, 5555, 10000);
    var net = storage_sim::SimNet { .. };
    storage_sim::sim_net_init(net, 3, storage_sim::NetConfig {
        base_delay_ms: 2, jitter_ms: 4, drop_ppm: 0, dup_ppm: 1000000, reorder_ppm: 500000, slow_ppm: 0,
    });
    // One-way partition: 1 -> 0 blocked, 0 -> 1 allowed!
    storage_sim::sim_net_partition_one_way(net, 1, 0, true);
    storage_sim::sim_net_send(net, s6a, 0, 1, 10, "hello_01");
    storage_sim::sim_net_send(net, s6a, 1, 0, 20, "blocked_10");
    var got_01: i64 = 0;
    var got_10: i64 = 0;
    var psrc: i64 = -1;
    var pdst: i64 = -1;
    var pkind: i64 = -1;
    var pdata: u8[>..] = [];
    while storage_sim::sim_net_deliver_next(net, s6a, psrc, pdst, pkind, pdata) {
        if psrc == 0 && pdst == 1 && pkind == 10 && pdata[..] == "hello_01" { got_01 += 1; }
        if psrc == 1 && pdst == 0 { got_10 += 1; }
    }
    // dup_ppm = 1_000_000 delivers `0 -> 1` twice, while `1 -> 0` is dropped!
    let net_ok = got_01 == 2 && got_10 == 0 && net.stat_dropped == 1 && net.stat_duped == 1;

    var clk = storage_sim::SimClock { .. };
    storage_sim::sim_clock_init(clk, 3, 60000);
    let mono0 = s6a.now_ms;
    storage_sim::sim_clock_jump(clk, 0, 60000);
    storage_sim::sim_clock_jump(clk, 1, -60000);
    let clk_ok = storage_sim::sim_clock_wall_ms(clk, s6a, 0) == mono0 + 60000
        && storage_sim::sim_clock_wall_ms(clk, s6a, 1) == mono0 - 60000
        && s6a.now_ms == mono0;

    // Double-run determinism check under all faults active simultaneously!
    let chaos_cfg = storage_sim::FaultConfig {
        reorder_ppm: 500000, torn_write_ppm: 500000, bitflip_ppm: 250000,
        lse_ppm: 100000, misdirect_ppm: 200000, stale_read_ppm: 250000,
        slow_io_ppm: 300000, base_io_ms: 1, drop_unfsynced_dir_create: false,
    };
    var da = storage_sim::SimBlockDev { .. };
    var db = storage_sim::SimBlockDev { .. };
    sim::init_seed(s6a, 77777, 10000);
    sim::init_seed(s6b, 77777, 10000);
    storage_sim::sim_dev_init(da, 32768, chaos_cfg, false);
    storage_sim::sim_dev_init(db, 32768, chaos_cfg, false);
    var rb_tmp: u8[>..] = [];
    for step in 0..12 {
        encode_page(pg, PG_MAGIC, ((step % 4) * 8) as u64, step as u64, (step * 77) as u64);
        let off = (step % 4) * 4096;
        let _ = storage_sim::sim_dev_write_block(da, s6a, off, pg[..]);
        let _ = storage_sim::sim_dev_write_block(db, s6b, off, pg[..]);
        let _ = storage_sim::sim_dev_read_block(da, s6a, off, storage_sim::PAGE_SIZE, rb_tmp);
        let _ = storage_sim::sim_dev_read_block(db, s6b, off, storage_sim::PAGE_SIZE, rb_tmp);
        if (step % 3) == 2 {
            storage_sim::sim_dev_crash(da, s6a);
            storage_sim::sim_dev_crash(db, s6b);
        }
    }
    let ha = storage_sim::sim_dev_hash(da);
    let hb = storage_sim::sim_dev_hash(db);
    let det_ok = ha == hb && s6a.now_ms == s6b.now_ms && da.stat_slow_ios == db.stat_slow_ios && da.stat_slow_ios > 0;
    test::check(t, "6_simnet_asym_partition_clock_skew_and_determinism", net_ok && clk_ok && det_ok);

    // ------------------------------------------------------------------------
    // 7. Round 1 Audit Regressions: >64 KiB DirectIoRing chunked I/O, >32 KiB torn write (nsec=128),
    //    >64-pending CRASH_REORDER_LATEST, dir_dirty boundary replay, sim_clock_random_jump, SimNet reclaim.
    // ------------------------------------------------------------------------
    let big_path = str(root[..], "/big_direct.bin");
    var dio_big = storage_sim::DirectIoRing { .. };
    let big_open = storage_sim::direct_open(dio_big, big_path[..], true, true, 65536, storage_sim::PAGE_SIZE);
    var big_w: u8[>..] = [];
    for i in 0..81920 { big_w.push(((i * 31 + 7) & 0xFF) as! u8); }
    let bwr = storage_sim::direct_write_block(dio_big, 0, big_w[..]);
    let bfs = storage_sim::direct_fsync(dio_big, true);
    var big_r: u8[>..] = [];
    let brr = storage_sim::direct_read_block(dio_big, 0, 81920, big_r);
    var big_eq = big_r.len == 81920;
    if big_eq {
        for i in 0..81920 { if big_r[i] != big_w[i] { big_eq = false; break; } }
    }
    storage_sim::direct_close(dio_big);
    let r1_big_io = big_open && storage_sim::io_ok(bwr) && bwr.bytes == 81920
        && storage_sim::io_ok(bfs) && storage_sim::io_ok(brr) && big_eq;

    // >32 KiB torn write (64 KiB = 128 sectors): CRASH_TORN_PREFIX lands ONLY sector 0 (sector 64 stays 0!).
    var s7 = sim::Sim { .. };
    sim::init_seed(s7, 9090, 10000);
    var dev_big = storage_sim::SimBlockDev { .. };
    var dev_big_scr = storage_sim::SimBlockDev { .. };
    storage_sim::sim_dev_init(dev_big, 131072, storage_sim::FaultConfig { drop_unfsynced_dir_create: false }, false);
    var blk64: u8[>..] = [];
    for _ in 0..65536 { blk64.push(0xAA); }
    storage_sim::sim_dev_begin_record(dev_big);
    let _ = storage_sim::sim_dev_write_block(dev_big, s7, 0, blk64[..]);
    storage_sim::sim_dev_end_record(dev_big);
    storage_sim::sim_dev_materialize_boundary(dev_big, dev_big_scr, 0, storage_sim::CRASH_TORN_PREFIX);
    let r1_torn64 = dev_big_scr.durable[0] == 0xAA && dev_big_scr.durable[512] == 0 && dev_big_scr.durable[64 * 512] == 0;

    // >64 pending writes: CRASH_REORDER_LATEST on write #69 lands ONLY write #69!
    storage_sim::sim_dev_init(dev_big, 131072, storage_sim::FaultConfig { drop_unfsynced_dir_create: false }, false);
    var sec1: u8[>..] = [];
    for _ in 0..512 { sec1.push(0x55); }
    storage_sim::sim_dev_begin_record(dev_big);
    for k in 0..70 {
        sec1[0] = (k + 1) as! u8;
        let _ = storage_sim::sim_dev_write_block(dev_big, s7, k * 512, sec1[..]);
    }
    storage_sim::sim_dev_end_record(dev_big);
    storage_sim::sim_dev_materialize_boundary(dev_big, dev_big_scr, 69, storage_sim::CRASH_REORDER_LATEST);
    let r1_reord70 = dev_big_scr.durable[0] == 0 && dev_big_scr.durable[69 * 512] == 70 && dev_big_scr.stat_reordered == 1;

    // `dir_dirty` boundary replay: before LOG_DIR_FSYNC file vanishes; after LOG_DIR_FSYNC file survives.
    storage_sim::sim_dev_init(dev_big, 8192, storage_sim::FaultConfig { drop_unfsynced_dir_create: true }, true);
    storage_sim::sim_dev_begin_record(dev_big);
    let _ = storage_sim::sim_dev_write_block(dev_big, s7, 0, sec1[..]);
    let _ = storage_sim::sim_dev_fsync(dev_big, s7, true);
    let _ = storage_sim::sim_dev_dir_fsync(dev_big, s7);
    storage_sim::sim_dev_end_record(dev_big);
    storage_sim::sim_dev_materialize_boundary(dev_big, dev_big_scr, 1, storage_sim::CRASH_BEFORE_WRITE);
    let vanished_before_dfs = dev_big_scr.file_vanished;
    storage_sim::sim_dev_materialize_boundary(dev_big, dev_big_scr, 2, storage_sim::CRASH_BEFORE_WRITE);
    let safe_after_dfs = !dev_big_scr.file_vanished && !dev_big_scr.dir_dirty;

    // `sim_clock_random_jump` bounded in [-max_skew_ms, +max_skew_ms] & `SimNet` payload reclaim.
    var clk_ok7 = true;
    for _ in 0..20 {
        storage_sim::sim_clock_random_jump(clk, s7, 0);
        if clk.offsets_ms[0] < -clk.max_skew_ms || clk.offsets_ms[0] > clk.max_skew_ms { clk_ok7 = false; }
    }
    let net_reclaimed = net.queue.len == 0 && net.payloads.len == 0;
    test::check(t, "7_audit_r1_big_io_torn64_reord70_dir_dirty_clk_reclaim",
        r1_big_io && r1_torn64 && r1_reord70 && vanished_before_dfs && safe_after_dfs && clk_ok7 && net_reclaimed);

    let _ = fs::remove_tree(root[..]);
    exit(test::finish(t, "phase33a_verify"));
}
