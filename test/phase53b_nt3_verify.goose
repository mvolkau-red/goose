// Stage 53B (`53B-NT3`): Verification Gate for:
//   1. Adaptive fused 1-pass 3-way `io_ring::copy_nt_crc32c` bit-exact parity vs `crc32c`
//      across temporal (<256 KiB) & NT (>=256 KiB) paths, odd/unaligned offsets, chained seeds,
//      and overlapping buffers.
//   2. `2 MiB` THP `fslab` (`register_file_slab(h, 4, 1048576)` = 4 MiB) + `O_DIRECT`/async
//      `submit_file_write` / `submit_file_write_sync` / `submit_file_read` round-trips across
//      both `< 64 KiB` WAL (temporal) and `>= 256 KiB` Cold/OOB-blob (64B-aligned NT + sfence).
import std, os, fs, io_ring;

fn fill_pattern(buf: u8[:], seed: u64) {
    var x = seed ^ 0x9E3779B97F4A7C15;
    for i in 0..buf.len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf[i] = (x & 0xFF) as! u8;
    }
}

fn verify_copy_crc(src_full: const u8[:], dst_full: u8[:], s_off: i64, d_off: i64, n: i64, seed: u32) {
    let s = src_full[s_off..s_off + n];
    let d = dst_full[d_off..d_off + n];
    // Poison destination first to prove every byte is written!
    for i in 0..d.len { d[i] = 0xAA; }
    let got = io_ring::copy_nt_crc32c(d, s, seed);
    let exp = crc32c(s, seed);
    assert(got == exp);
    assert(d == s);
}

fn main() {
    // 1. Bit-exact `copy_nt_crc32c` parity across temporal (<256 KiB) & NT (>=256 KiB) crossovers!
    let max_n: i64 = 1048576 + 128;
    var src: u8[>..] = [];
    src.resize(max_n, 0);
    var dst: u8[>..] = [];
    dst.resize(max_n, 0);
    fill_pattern(src[..], 0x53B00001);

    let sizes: i64[21] = [
        0, 1, 7, 8, 63, 64, 65, 255, 256, 767, 768, 769,
        3071, 3072, 3073, 4096, 65536, 262143, 262144, 262145, 1048576 + 13,
    ];
    for sz in sizes {
        verify_copy_crc(src[..], dst[..], 0, 0, sz, 0);
        verify_copy_crc(src[..], dst[..], 3, 1, sz, 0x12345678);
        verify_copy_crc(src[..], dst[..], 17, 63, sz, 0xDEADBEEF);
    }

    // Chained multi-chunk parity (crossing both <256 KiB and >=256 KiB boundaries!)
    let chunk_a: i64 = 300000;
    let chunk_b: i64 = 12345;
    let c1 = io_ring::copy_nt_crc32c(dst[0..chunk_a], src[0..chunk_a], 0);
    let c2 = io_ring::copy_nt_crc32c(dst[chunk_a..chunk_a + chunk_b], src[chunk_a..chunk_a + chunk_b], c1);
    assert(c2 == crc32c(src[0..chunk_a + chunk_b], 0));
    assert(dst[0..chunk_a + chunk_b] == src[0..chunk_a + chunk_b]);

    // Overlapping span safety (forward overlap dst > src, backward overlap dst < src, self-copy dst == src)
    // plus dst.len > src.len trailing-byte sentinel preservation!
    var ov: u8[>..] = [];
    ov.resize(300000, 0);
    fill_pattern(ov[..], 0x53B00002);
    var ov_ref: u8[>..] = [];
    ov_ref.append(ov[..]);
    let exp_ov = crc32c(ov_ref[0..270000], 0);
    let got_ov_fwd = io_ring::copy_nt_crc32c(ov[16..270016], ov[0..270000], 0);
    assert(got_ov_fwd == exp_ov);
    assert(ov[16..270016] == ov_ref[0..270000]);

    // Backward overlap (dst < src) above NT threshold
    ov.clear();
    ov.append(ov_ref[..]);
    let exp_ov_bwd = crc32c(ov_ref[16..270016], 0x11223344);
    let got_ov_bwd = io_ring::copy_nt_crc32c(ov[0..270000], ov[16..270016], 0x11223344);
    assert(got_ov_bwd == exp_ov_bwd);
    assert(ov[0..270000] == ov_ref[16..270016]);

    // Self-copy (dst == src)
    ov.clear();
    ov.append(ov_ref[..]);
    let got_ov_self = io_ring::copy_nt_crc32c(ov[0..270000], ov[0..270000], 0);
    assert(got_ov_self == exp_ov);
    assert(ov[0..270000] == ov_ref[0..270000]);

    // dst.len > src.len must leave trailing bytes untouched
    for i in 0..300 { dst[i] = 0xCC; }
    let got_short = io_ring::copy_nt_crc32c(dst[0..300], src[0..123], 0);
    assert(got_short == crc32c(src[0..123], 0));
    assert(dst[0..123] == src[0..123]);
    for i in 123..300 { assert(dst[i] == 0xCC); }

    // 2. 4 MiB THP `fslab` + `submit_file_write` / `submit_file_write_sync` / `submit_file_read`
    //    across BOTH 4 KiB WAL (temporal) AND 512 KiB Cold/OOB-blob (NT + mandatory sfence)!
    var work: u8[>..] = [];
    format(work, ".work/p53b_nt3_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var fpath: u8[>..] = [];
    fs::join(fpath, work[..], "nt3_blob.dat");

    let ring = io_ring::ring_new(64, 32, 4096);
    assert(ring > 0);
    defer io_ring::ring_free(ring);
    // Register 4 x 1 MiB = 4 MiB fslab (triggers 2 MiB THP alignment + MADV_HUGEPAGE on Linux!)
    assert(io_ring::register_file_slab(ring, 4, 1048576));

    let fd, _ = io_ring::file_open_ex(fpath[..], true, true);
    assert(fd >= 0);
    defer io_ring::file_close(fd);
    let _ = io_ring::register_file_fd(ring, fd);

    var ks: i64[>..] = []; var ss: i64[>..] = []; var gs: i64[>..] = [];
    var aux: i64[>..] = []; var ls: i64[>..] = [];

    // 2a. Small 4 KiB WAL write + sync (temporal DDIO path)
    let wal_len: i64 = 4096;
    assert(io_ring::submit_file_write_sync(ring, fd, 0, src[0..wal_len], true, 101, 102));
    var got_w = false; var got_f = false;
    var spins: i64 = 0;
    while (!got_w || !got_f) && spins < 200 {
        let n = io_ring::wait(ring, ks, ss, gs, aux, ls, 100);
        for i in 0..n {
            if ks[i] == io_ring::EV_FILE_WRITE && ss[i] == 101 { assert(ls[i] == wal_len); got_w = true; }
            if ks[i] == io_ring::EV_FILE_FSYNC && ss[i] == 102 { assert(ls[i] == 0); got_f = true; }
        }
        spins += 1;
    }
    assert(got_w && got_f);

    // 2b. Large 512 KiB Cold/OOB-blob write + sync (`>= 256 KiB` -> 64B-aligned NT + sfence BEFORE ior_u_commit!)
    let cold_off: i64 = 4096;
    let cold_len: i64 = 524288;
    assert(io_ring::submit_file_write_sync(ring, fd, cold_off, src[4096..4096 + cold_len], true, 201, 202));
    got_w = false; got_f = false; spins = 0;
    while (!got_w || !got_f) && spins < 200 {
        let n = io_ring::wait(ring, ks, ss, gs, aux, ls, 100);
        for i in 0..n {
            if ks[i] == io_ring::EV_FILE_WRITE && ss[i] == 201 { assert(ls[i] == cold_len); got_w = true; }
            if ks[i] == io_ring::EV_FILE_FSYNC && ss[i] == 202 { assert(ls[i] == 0); got_f = true; }
        }
        spins += 1;
    }
    assert(got_w && got_f);

    // 2c. Read back BOTH the 4 KiB WAL region and the 512 KiB Cold region and assert bit-exact CRC32C!
    assert(io_ring::submit_file_read(ring, fd, 0, wal_len, 300));
    var rd_wal = false; spins = 0;
    var rbuf: u8[>..] = [];
    while !rd_wal && spins < 200 {
        let n = io_ring::wait(ring, ks, ss, gs, aux, ls, 100);
        for i in 0..n {
            if ks[i] == io_ring::EV_FILE_READ && ss[i] == 300 {
                assert(ls[i] == wal_len);
                let lease = io_ring::acquire_rx(ring, ss[i], aux[i], ls[i]);
                let cp = io_ring::consume_into(lease, rbuf);
                assert(cp == wal_len);
                assert(crc32c(rbuf[..], 0) == crc32c(src[0..wal_len], 0));
                assert(rbuf[..] == src[0..wal_len]);
                rd_wal = true;
            }
        }
        spins += 1;
    }
    assert(rd_wal);

    assert(io_ring::submit_file_read(ring, fd, cold_off, cold_len, 301));
    var rd_ok = false; spins = 0;
    rbuf.clear();
    while !rd_ok && spins < 200 {
        let n = io_ring::wait(ring, ks, ss, gs, aux, ls, 100);
        for i in 0..n {
            if ks[i] == io_ring::EV_FILE_READ && ss[i] == 301 {
                assert(ls[i] == cold_len);
                let lease = io_ring::acquire_rx(ring, ss[i], aux[i], ls[i]);
                let cp = io_ring::consume_into(lease, rbuf);
                assert(cp == cold_len);
                assert(crc32c(rbuf[..], 0) == crc32c(src[4096..4096 + cold_len], 0));
                assert(rbuf[..] == src[4096..4096 + cold_len]);
                rd_ok = true;
            }
        }
        spins += 1;
    }
    assert(rd_ok);

    print("PHASE53B_NT3_VERIFY: PASS (copy_nt_crc32c[21 sizes x 3 aligns + chain + overlap] + 4MiB THP fslab + 4KiB WAL + 512KiB NT O_DIRECT)\n");
}
