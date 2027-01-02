// Phase 54A (`54A-ZSTD-PARITY`) Verification Suite:
//   T1: Shared AVX2 `compress_core::byte_stream_split_4/8` & `unsplit_4/8` (exact parity + fail-closed)
//   T2: Zstd Huffman `& 2047` BCE guards (`!ready`, `mb=0`, `mb=12`, OOB) & 1x/4x/FSE-weights round-trips
//   T3: Zstd Dynamic-FSE + RLE + 15-bit/128 KiB encoder (anti-vacuity mode checks + ratio + streaming)
//   T4: Parquet `ENC_BYTE_STREAM_SPLIT = 9` writer/reader (`write_table`/`write_soa`/`write_cols`,
//       `defs` nulls, all 3 reader paths, ratio check, and fail-closed non-4B/8B + truncated/misaligned guards)
//   T5: TLA+ `TSTS2` snapshot write + `TSTS1`/`TSTS2` load + fail-closed truncation/magic guards + size win
import std;
import os;
import fs;
import proc;
import binary;
import compress_core;
import zstd;
import gfork_columns;
import parquet;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, msg: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        print("FAIL: ", msg);
    }
}

fn scalar_split(src: const u8[:], stride: i64, dst: u8[:]) {
    let n = src.len / stride;
    for i in 0..n {
        for b in 0..stride {
            dst[b * n + i] = src[i * stride + b];
        }
    }
}

fn fill_pattern(buf: u8[:], seed: u64) {
    var x = seed;
    for i in 0..buf.len {
        x = x * 6364136223846793005 + 1442695040888963407;
        buf[i] = ((x >> 33) & 0xFF) as! u8;
    }
}

// ---- T1: Shared AVX2 byte_stream_split_4/8 & unsplit_4/8 ----
fn t1_byte_stream_split_avx2() {
    let lens: i64[16] = [0, 1, 2, 3, 7, 15, 16, 17, 31, 32, 33, 63, 64, 65, 257, 2049];
    for n in lens {
        // 4-byte stride
        var s4: u8[>..] = [];
        var d4: u8[>..] = [];
        var r4: u8[>..] = [];
        var u4: u8[>..] = [];
        s4.resize(n * 4, 0);
        d4.resize(n * 4, 0);
        r4.resize(n * 4, 0);
        u4.resize(n * 4, 0);
        fill_pattern(s4[..], 0x1111 + (n as! u64));
        scalar_split(s4[..], 4, r4[..]);
        check(compress_core::byte_stream_split_4(s4[..], d4[..]), "T1: split_4 ok");
        check(d4[..] == r4[..], "T1: split_4 matches scalar ref");
        check(compress_core::byte_stream_unsplit_4(d4[..], u4[..]), "T1: unsplit_4 ok");
        check(u4[..] == s4[..], "T1: unsplit_4 exact roundtrip");

        // 8-byte stride
        var s8: u8[>..] = [];
        var d8: u8[>..] = [];
        var r8: u8[>..] = [];
        var u8b: u8[>..] = [];
        s8.resize(n * 8, 0);
        d8.resize(n * 8, 0);
        r8.resize(n * 8, 0);
        u8b.resize(n * 8, 0);
        fill_pattern(s8[..], 0x2222 + (n as! u64));
        scalar_split(s8[..], 8, r8[..]);
        check(compress_core::byte_stream_split_8(s8[..], d8[..]), "T1: split_8 ok");
        check(d8[..] == r8[..], "T1: split_8 matches scalar ref");
        check(compress_core::byte_stream_unsplit_8(d8[..], u8b[..]), "T1: unsplit_8 ok");
        check(u8b[..] == s8[..], "T1: unsplit_8 exact roundtrip");
    }

    // Fail-closed guards: misaligned lengths & mismatched dst lengths
    var b5: u8[5] = [1, 2, 3, 4, 5];
    var b4: u8[4] = [0; 4];
    var b8: u8[8] = [0; 8];
    var b7: u8[7] = [0; 7];
    check(!compress_core::byte_stream_split_4(b5[..], b5[..]), "T1: split_4 rejects %4!=0");
    check(!compress_core::byte_stream_unsplit_4(b5[..], b5[..]), "T1: unsplit_4 rejects %4!=0");
    check(!compress_core::byte_stream_split_4(b4[..], b8[..]), "T1: split_4 rejects dst.len!=src.len");
    check(!compress_core::byte_stream_unsplit_4(b4[..], b8[..]), "T1: unsplit_4 rejects dst.len!=src.len");
    check(!compress_core::byte_stream_split_8(b7[..], b7[..]), "T1: split_8 rejects %8!=0");
    check(!compress_core::byte_stream_unsplit_8(b7[..], b7[..]), "T1: unsplit_8 rejects %8!=0");
    check(!compress_core::byte_stream_split_8(b4[..], b4[..]), "T1: split_8 rejects 4B");
    check(!compress_core::byte_stream_split_8(b8[..], b4[..]), "T1: split_8 rejects dst.len!=src.len");
    check(!compress_core::byte_stream_unsplit_8(b8[..], b4[..]), "T1: unsplit_8 rejects dst.len!=src.len");
}

// ---- T2: Zstd Huffman `& 2047` BCE guards & 1x/4x/FSE-weight round-trips ----
fn t2_zstd_huff_guards() {
    // Non-vacuous populated Huffman table (`nb=1, sym='A'`) + valid 4-bit stream (`0x10` -> 4 `'A'`s):
    // First prove positive decode SUCCEEDS with `ready=true, max_bits=4`, then toggle ONE guard at a time!
    let valid_4b: u8[1] = [0x10];
    var dst: u8[16] = [0; 16];

    var ht0 = zstd::HuffTable { .. };
    for i in 0..2048 { ht0.table[i] = (65 << 8) | 1; }
    ht0.ready = true;
    ht0.max_bits = 4;
    check(zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], 0, 4) && dst[0] == 'A' && dst[3] == 'A',
          "T2: anti-vacuity populated table + valid_4b decodes 1x cleanly");
    check(zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 4, 4) && dst[15] == 'A',
          "T2: anti-vacuity populated table + valid_4b decodes 4x cleanly");

    // Toggle ONLY `!ht.ready` (keeps valid `max_bits = 4`!) -> kills M3b
    ht0.ready = false;
    check(!zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], 0, 4), "T2: 1x rejects !ready (mb=4)");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 4, 4), "T2: 4x rejects !ready (mb=4)");

    // Toggle ONLY `mb == 0` (would shift by 64!)
    ht0.ready = true;
    ht0.max_bits = 0;
    check(!zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], 0, 4), "T2: 1x rejects mb=0");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 4, 4), "T2: 4x rejects mb=0");

    // Toggle ONLY `mb == 12` (exceeds 11-bit 2048-entry table!) -> kills M3
    ht0.max_bits = 12;
    check(!zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], 0, 4), "T2: 1x rejects mb=12");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 4, 4), "T2: 4x rejects mb=12");

    // Negative / OOB dst_off / expect_n & 4x chunk/last_chunk OOB
    ht0.max_bits = 4;
    check(!zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], -1, 4), "T2: 1x rejects dst_off<0");
    check(!zstd::huff_decode_1x(ht0, valid_4b[..], dst[..], 14, 4), "T2: 1x rejects expect_n OOB");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], -1, 4), "T2: 4x rejects chunk<0");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 6, 4), "T2: 4x rejects chunk*3>dst.len");
    check(!zstd::huff_decode_4x(ht0, valid_4b[..], valid_4b[..], valid_4b[..], valid_4b[..], dst[..], 4, 8), "T2: 4x rejects last_chunk OOB");

    // P0 fail-closed: malformed `norm` in `fse_write_table_header` must reject cleanly & restore `out.len`
    var bad_out: u8[>..] = [0xAA, 0xBB];
    let bad_n1: i16[8] = [-2, 34, 0, 0, 0, 0, 0, 0];
    check(!zstd::fse_write_table_header(bad_n1[..], 1, 5, bad_out) && bad_out.len == 2, "T2: fse_write_table_header rejects nval<-1");
    let bad_n2: i16[8] = [40, 0, 0, 0, 0, 0, 0, 0];
    check(!zstd::fse_write_table_header(bad_n2[..], 1, 5, bad_out) && bad_out.len == 2, "T2: fse_write_table_header rejects nval>=rem (no inf loop)");
    let bad_n3: i16[8] = [10, 10, 0, 0, 0, 0, 0, 0];
    check(!zstd::fse_write_table_header(bad_n3[..], 1, 5, bad_out) && bad_out.len == 2, "T2: fse_write_table_header rejects bad sum");

    // Valid UTF-8 / binary (>128 symbols, exercises FSE-compressed Huffman weights via shared fse_write_table_header)
    var bin_lit: u8[>..] = [];
    for i in 0..8192 {
        // Skewed distribution covering bytes 0..=250 with no 4B repeats -> forces Huffman 4-stream + FSE weights
        let b: u8 = if (i & 3) == 0 { 0xE2 }
                    else if (i & 3) == 1 { ((i * 7 + (i >> 5)) % 20) as! u8 }
                    else if (i & 7) == 2 { (130 + ((i * 13) % 120)) as! u8 }
                    else { (32 + ((i * 31 + (i >> 3)) % 90)) as! u8 };
        bin_lit.push(b);
    }
    var comp: u8[>..] = [];
    zstd::compress(bin_lit[..], comp);
    var dec: u8[>..] = [];
    check(zstd::decompress(comp[..], dec), "T2: decompress binary/UTF8 Huffman ok");
    check(dec[..] == bin_lit[..], "T2: binary/UTF8 Huffman exact parity");
    check(comp.len < bin_lit.len, "T2: binary/UTF8 Huffman actually compressed");
    // Anti-vacuity: verify ltype == 2 (Compressed Huffman) AND weight header byte hb < 128 (FSE-compressed weights)!
    if comp.len > 15 {
        let l0 = comp[9];
        let ltype = l0 & 3;
        let sfmt = (l0 >> 2) & 3;
        let h_hdr: i64 = if sfmt <= 1 { 3 } else if sfmt == 2 { 4 } else { 5 };
        let hb = comp[9 + h_hdr];
        check(ltype == 2 && hb > 0 && hb < 128, "T2: anti-vacuity FSE-compressed Huffman weights actually emitted (hb<128)");
    } else {
        check(false, "T2: unexpected tiny frame");
    }
}

// Inspects first compressed block's `Symbol_Compression_Modes` byte (returns -1 if no compressed seq block found).
fn inspect_first_seq_modes(frame: const u8[:]) -> i64 {
    if frame.len < 9 { return -1; }
    var p: i64 = 6; // magic(4) + fhd(1) + wd(1)
    while p + 3 <= frame.len {
        let bh: i64 = frame[p] | ((frame[p + 1] as i64) << 8) | ((frame[p + 2] as i64) << 16);
        p += 3;
        let is_last = (bh & 1) != 0;
        let btype = (bh >> 1) & 3;
        let bsz = bh >> 3;
        if btype == 0 {
            p += bsz;
        } else if btype == 1 {
            p += 1;
        } else if btype == 2 {
            if p + bsz > frame.len { return -1; }
            let blk = frame[p..p + bsz];
            // Skip literals section
            if blk.len < 2 { return -1; }
            let ltype = blk[0] & 3;
            let sfmt = (blk[0] >> 2) & 3;
            var lp: i64 = 0;
            if ltype == 0 {
                if sfmt == 0 || sfmt == 2 { lp = 1 + ((blk[0] as i64) >> 3); }
                else if sfmt == 1 { lp = 2 + (((blk[0] as i64) >> 4) | ((blk[1] as i64) << 4)); }
                else { lp = 3 + (((blk[0] as i64) >> 4) | ((blk[1] as i64) << 4) | ((blk[2] as i64) << 12)); }
            } else if ltype == 1 {
                if sfmt == 0 || sfmt == 2 { lp = 2; }
                else if sfmt == 1 { lp = 3; }
                else { lp = 4; }
            } else {
                var csz: i64 = 0;
                if sfmt <= 1 {
                    let v: i64 = blk[0] | ((blk[1] as i64) << 8) | ((blk[2] as i64) << 16);
                    csz = (v >> 14) & 1023;
                    lp = 3 + csz;
                } else if sfmt == 2 {
                    let v = binary::u32le(blk, 0) as i64;
                    csz = (v >> 18) & 16383;
                    lp = 4 + csz;
                } else {
                    let v: u64 = binary::u32le(blk, 0) | ((blk[4] as u64) << 32);
                    csz = ((v >> 22) & 262143) as! i64;
                    lp = 5 + csz;
                }
            }
            if lp >= blk.len { return -1; }
            let b0 = blk[lp] as i64;
            lp += 1;
            var n_seq: i64 = 0;
            if b0 == 0 { n_seq = 0; }
            else if b0 < 128 { n_seq = b0; }
            else if b0 < 255 { n_seq = ((b0 - 128) << 8) + blk[lp]; lp += 1; }
            else { n_seq = blk[lp] + ((blk[lp + 1] as i64) << 8) + 32512; lp += 2; }
            if n_seq > 0 && lp < blk.len {
                return blk[lp];
            }
            p += bsz;
        } else {
            return -1;
        }
        if is_last { break; }
    }
    return -1;
}

// ---- T3: Dynamic-FSE + RLE + 15-bit/128 KiB Zstd Encoder ----
fn t3_zstd_dynamic_fse_and_128k() {
    // 3a. True non-vacuous RLE sequence mode (`mode == 1`, `n_seq >= 8`):
    // 16-byte identical match separated by a 1-byte varying literal -> constant LL=1, ML=16, OF=rep0!
    var rle_src: u8[>..] = [];
    for i in 0..64 {
        rle_src.push(((i * 7 + 33) & 0x7F) as! u8);
        rle_src.append("CONSTANT_MATCH16");
    }
    var rle_comp: u8[>..] = [];
    zstd::compress(rle_src[..], rle_comp);
    let rle_modes = inspect_first_seq_modes(rle_comp[..]);
    let r_ll = (rle_modes >> 6) & 3;
    let r_of = (rle_modes >> 4) & 3;
    let r_ml = (rle_modes >> 2) & 3;
    check(rle_modes > 0 && (r_ll == 1 || r_of == 1 || r_ml == 1),
          "T3a: anti-vacuity RLE_Mode (1) actually emitted in Symbol_Compression_Modes");
    var rle_dec: u8[>..] = [];
    check(zstd::decompress(rle_comp[..], rle_dec), "T3a: decompress RLE-seq ok");
    check(rle_dec[..] == rle_src[..], "T3a: RLE-seq exact parity");

    // P0 fail-closed: `compress_with_bufs` with small `htab` (<1024 and ==2048 on >2048 input) never panics OOB!
    var tiny_ht: i32[512] = [0; 512];
    var mid_ht: i32[2048] = [0; 2048];
    var sc_l: u8[>..] = []; var sc_s: zstd::ZSeq[>..] = []; var sc_p: u8[>..] = []; var sc_h: u8[>..] = [];
    var c_tiny: u8[>..] = []; var d_tiny: u8[>..] = [];
    var buf3k: u8[>..] = [];
    for _ in 0..100 { buf3k.append("0123456789abcdef0123456789ABCDEF"); }
    zstd::compress_with_bufs(tiny_ht[..], sc_l, sc_s, sc_p, sc_h, buf3k[..], c_tiny);
    check(zstd::decompress(c_tiny[..], d_tiny) && d_tiny[..] == buf3k[..], "T3a: compress_with_bufs htab<1024 fail-closed raw parity");
    c_tiny.clear(); d_tiny.clear();
    zstd::compress_with_bufs(mid_ht[..], sc_l, sc_s, sc_p, sc_h, buf3k[..], c_tiny);
    check(zstd::decompress(c_tiny[..], d_tiny) && d_tiny[..] == buf3k[..], "T3a: compress_with_bufs htab=2048 clamps cleanly to 1024");

    // 3b. Dynamic-FSE (mode == 2) + 15-bit/128 KiB multi-block structured JSON/log stream
    var log_src: u8[>..] = [];
    for i in 0..3500 {
        // ~280 KiB structured JSON with varied match lengths, offsets, and literals -> triggers mode==2 Dynamic FSE + >128KiB multi-block!
        format(log_src, "{\"ts\":17988", 10000 + i, ",\"lvl\":\"INFO\",\"svc\":\"node-", i % 19,
               "\",\"lat_us\":", (i * 37) % 997, ",\"ok\":true,\"msg\":\"commit_lsn_", i % 251, "\"}\n");
    }
    var enc = zstd::ZstdEncoder {};
    var log_comp: u8[>..] = [];
    zstd::compress_with_enc(enc, log_src[..], log_comp);
    let modes = inspect_first_seq_modes(log_comp[..]);
    check(modes > 0, "T3b: anti-vacuity non-zero Symbol_Compression_Modes (RLE/DynFSE actually emitted!)");
    let ll_m = (modes >> 6) & 3;
    let of_m = (modes >> 4) & 3;
    let ml_m = (modes >> 2) & 3;
    check(ll_m == 2 || of_m == 2 || ml_m == 2, "T3b: anti-vacuity at least one stream uses FSE_Compressed_Mode (2)");
    var log_dec: u8[>..] = [];
    check(zstd::decompress(log_comp[..], log_dec), "T3b: decompress DynFSE 280KiB ok");
    check(log_dec[..] == log_src[..], "T3b: DynFSE 280KiB exact parity");
    check(log_comp.len * 6 < log_src.len, str("T3b: DynFSE achieves >6x compression (raw=", log_src.len, " comp=", log_comp.len, ")"));

    // Verify ZstdEncoder reuse across large -> small -> large frames (tests htab15 + gen tag)
    let small_src = "hello zstd small payload hello zstd small payload!";
    var small_comp: u8[>..] = [];
    zstd::compress_with_enc(enc, small_src, small_comp);
    var small_dec: u8[>..] = [];
    check(zstd::decompress(small_comp[..], small_dec) && small_dec[..] == small_src, "T3b: ZstdEncoder large->small reuse");

    var log_comp2: u8[>..] = [];
    zstd::compress_with_enc(enc, log_src[..], log_comp2);
    check(log_comp2[..] == log_comp[..], "T3b: ZstdEncoder deterministic across reuses");

    // Distinct second >16 KiB payload on same ZstdEncoder (proves htab15 + tag15/gen15 O(1) isolation!)
    var alt_src: u8[>..] = [];
    for i in 0..600 {
        format(alt_src, "EVENT_B|shard=", i % 13, "|epoch=", i / 17, "|hash=", (i * 9973) % 65521, "|payload=ZSTD15_OK\n");
    }
    var alt_comp: u8[>..] = [];
    var alt_dec: u8[>..] = [];
    enc.gen15 = 65535; // also exercise u16 gen15 wrap-around!
    zstd::compress_with_enc(enc, alt_src[..], alt_comp);
    check(zstd::decompress(alt_comp[..], alt_dec) && alt_dec[..] == alt_src[..], "T3b: ZstdEncoder distinct >16KiB + gen15 wrap parity");

    // Verify ZstdDec streaming pull-iterator on DynFSE multi-block frame
    var d = zstd::ZstdDec { .. };
    var stream_out: u8[>..] = [];
    loop {
        let s_off, e_off, st = zstd::zstd_dec_next(d, log_comp[..]);
        if st < 0 { check(false, "T3b: ZstdDec stream err"); break; }
        if st == 0 { break; }
        stream_out.append(d.win[s_off..e_off]);
    }
    check(stream_out[..] == log_src[..], "T3b: ZstdDec pull-iterator matches DynFSE multi-block");

    // Verify ZstdStream sliding window with DynFSE
    var zs = zstd::ZstdStream { .. };
    var s_comp: u8[>..] = [];
    zstd::zstd_stream_push_flush(zs, log_src[..20000], s_comp);
    zstd::zstd_stream_push_flush(zs, log_src[20000..40000], s_comp);
    zstd::zstd_stream_finish(zs, s_comp);
    var s_dec: u8[>..] = [];
    check(zstd::decompress(s_comp[..], s_dec) && s_dec[..] == log_src[..40000], "T3b: ZstdStream DynFSE parity");

    // Verify direct fse_write_table_header -> fse_read_table roundtrip with norm == -1 and zero runs >= 3
    var norm: i16[20] = [0; 20];
    norm[0] = -1;
    norm[1] = 0; norm[2] = 0; norm[3] = 0; norm[4] = 0; // zero run of 4 (>= 3!)
    norm[5] = 10;
    norm[6] = -1;
    norm[12] = 20; // zero run of 5 + sum = 1 + 10 + 1 + 20 = 32
    var fhdr: u8[>..] = [];
    check(zstd::fse_write_table_header(norm[..], 12, 5, fhdr), "T3c: fse_write_table_header ok");
    var ft = zstd::FseTable { .. };
    let used = zstd::fse_read_table(fhdr[..], 20, 9, ft);
    check(used == fhdr.len && ft.ready && ft.log == 5, "T3c: fse_read_table exact roundtrip");
}

struct SoaRow {
    id: i32 = 0,
    x:  f32 = 0.0,
    y:  f64 = 0.0,
}

root struct ColBundle {
    x: f32[>..] = [],
    y: f64[>..] = [],
}

// Helper: builds a minimal single-column V1 or V2 Parquet file with a given encoding & raw payload.
fn make_synth_parquet_ex(pt: i32, conv: i32, tlen: i32, enc: i32, nrows: i64, payload: const u8[:],
                         def_bytes: const u8[:] = "", num_nulls: i64 = 0, is_v1: bool = false,
                         is_nullable: bool = false) -> u8[>..] {
    var out: u8[>..] = [];
    out.append("PAR1");
    let first_off = out.len;
    let hdr_start = out.len;
    var v1_body: u8[>..] = [];
    if is_v1 {
        if is_nullable {
            binary::write_u32le(v1_body, def_bytes.len as! u32);
            v1_body.append(def_bytes);
        }
        v1_body.append(payload);
    }
    let uncomp_sz: i64 = if is_v1 { v1_body.len } else { def_bytes.len + payload.len };
    var lid: i64 = 0;
    parquet::tc_i32(out, lid, 1, if is_v1 { parquet::PAGE_DATA_V1 } else { parquet::PAGE_DATA_V2 });
    parquet::tc_i32(out, lid, 2, uncomp_sz as! i32);
    parquet::tc_i32(out, lid, 3, uncomp_sz as! i32);
    if is_v1 {
        parquet::tc_field_hdr(out, lid, 5, parquet::CT_STRUCT);
        var v1l: i64 = 0;
        parquet::tc_i32(out, v1l, 1, nrows as! i32);
        parquet::tc_i32(out, v1l, 2, enc);
        parquet::tc_i32(out, v1l, 3, parquet::ENC_RLE);
        parquet::tc_i32(out, v1l, 4, parquet::ENC_RLE);
        out.push(0);
    } else {
        parquet::tc_field_hdr(out, lid, 8, parquet::CT_STRUCT);
        var v2l: i64 = 0;
        parquet::tc_i32(out, v2l, 1, nrows as! i32);
        parquet::tc_i32(out, v2l, 2, num_nulls as! i32);
        parquet::tc_i32(out, v2l, 3, nrows as! i32);
        parquet::tc_i32(out, v2l, 4, enc);
        parquet::tc_i32(out, v2l, 5, def_bytes.len as! i32);
        parquet::tc_i32(out, v2l, 6, 0);
        parquet::tc_bool(out, v2l, 7, false);
        out.push(0);
    }
    out.push(0);
    let hdr_len = out.len - hdr_start;
    if is_v1 {
        out.append(v1_body[..]);
    } else {
        if def_bytes.len > 0 { out.append(def_bytes); }
        out.append(payload);
    }
    let tot_sz = hdr_len + uncomp_sz;

    let footer_start = out.len;
    var flid: i64 = 0;
    parquet::tc_i32(out, flid, 1, if is_v1 { 1 } else { 2 });
    parquet::tc_list_hdr(out, flid, 2, parquet::CT_STRUCT, 2);
    var rlid: i64 = 0;
    parquet::tc_bin(out, rlid, 4, "schema");
    parquet::tc_i32(out, rlid, 5, 1);
    out.push(0);
    var slid: i64 = 0;
    parquet::tc_i32(out, slid, 1, pt);
    if tlen > 0 { parquet::tc_i32(out, slid, 2, tlen); }
    parquet::tc_i32(out, slid, 3, if is_nullable || def_bytes.len > 0 { parquet::REP_OPTIONAL } else { parquet::REP_REQUIRED });
    parquet::tc_bin(out, slid, 4, "c");
    if conv != parquet::CONV_NONE { parquet::tc_i32(out, slid, 6, conv); }
    out.push(0);
    parquet::tc_i64(out, flid, 3, nrows);
    parquet::tc_list_hdr(out, flid, 4, parquet::CT_STRUCT, 1);
    var glid: i64 = 0;
    parquet::tc_list_hdr(out, glid, 1, parquet::CT_STRUCT, 1);
    var clid: i64 = 0;
    parquet::tc_i64(out, clid, 2, first_off);
    parquet::tc_field_hdr(out, clid, 3, parquet::CT_STRUCT);
    var mlid: i64 = 0;
    parquet::tc_i32(out, mlid, 1, pt);
    parquet::tc_list_hdr(out, mlid, 2, parquet::CT_I32, 1);
    gfork_columns::put_uleb128(out, parquet::zz_encode(enc));
    parquet::tc_list_hdr(out, mlid, 3, parquet::CT_BINARY, 1);
    gfork_columns::put_uleb128(out, 1);
    out.push('c');
    parquet::tc_i32(out, mlid, 4, parquet::CODEC_UNCOMPRESSED);
    parquet::tc_i64(out, mlid, 5, nrows);
    parquet::tc_i64(out, mlid, 6, tot_sz);
    parquet::tc_i64(out, mlid, 7, tot_sz);
    parquet::tc_i64(out, mlid, 9, first_off);
    out.push(0);
    out.push(0);
    parquet::tc_i64(out, glid, 2, tot_sz);
    parquet::tc_i64(out, glid, 3, nrows);
    out.push(0);
    out.push(0);
    let footer_len = out.len - footer_start;
    binary::write_u32le(out, footer_len as! u32);
    out.append("PAR1");
    return out;
}

fn make_synth_v2_parquet(pt: i32, conv: i32, enc: i32, nrows: i64, payload: const u8[:],
                         def_bytes: const u8[:] = "", num_nulls: i64 = 0) -> u8[>..] {
    return make_synth_parquet_ex(pt, conv, 0, enc, nrows, payload, def_bytes, num_nulls, false, def_bytes.len > 0);
}

// ---- T4: Parquet ENC_BYTE_STREAM_SPLIT = 9 ----
fn t4_parquet_enc9() {
    // 4a. write_table (use_bss=true vs use_bss=false) with smooth f32/f64 + nullable defs + special IEEE-754 bits
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "k", gfork_columns::ColType.Str, false);
    gfork_columns::table_add_col(tbl, "fx", gfork_columns::ColType.F32, true);
    gfork_columns::table_add_col(tbl, "fy", gfork_columns::ColType.F64, true);

    let nrows: i64 = 1024;
    gfork_columns::push_rg_header(tbl, nrows);
    var ks: (const u8[:])[>..] = [];
    var fxs: f32[>..] = [];
    var fys: f64[>..] = [];
    var vm: u64[>..] = [];
    vm.resize((nrows + 63) / 64, 0);
    var expected_sum: f64 = 0.0;
    var expected_cnt: i64 = 0;
    for i in 0..nrows {
        let is_a = (i % 5) == 0;
        ks.push(if is_a { "hit" } else { "miss" });
        let is_null = (i % 7) == 0;
        if !is_null {
            vm[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
        }
        var vx: f32 = (1000.0 + i * 0.125) as f32;
        var vy: f64 = 10000.0 + i * 0.0625;
        if i == 1 { vx = -0.0; vy = -0.0; }
        else if i == 2 { vx = binary::f32_of_bits(0x7FC00001); vy = binary::f64_of_bits(0x7FF8000000000001); } // qNaN
        else if i == 3 { vx = binary::f32_of_bits(0x7F800000); vy = binary::f64_of_bits(0xFFF0000000000000); } // +Inf / -Inf
        else if i == 4 { vx = binary::f32_of_bits(0x00000001); vy = binary::f64_of_bits(0x0000000000000001); } // subnormal
        fxs.push(vx);
        fys.push(vy);
        if is_a && !is_null && vy == vy {
            expected_sum += vy;
            expected_cnt += 1;
        }
    }
    gfork_columns::append_str_chunk(tbl, ks[..]);
    gfork_columns::append_f32_chunk(tbl, fxs[..], vm[..], true);
    gfork_columns::append_f64_chunk(tbl, fys[..], vm[..], true);

    let pq_bss = parquet::write_table(tbl, true, true);
    let pq_plain = parquet::write_table(tbl, true, false);
    check(pq_bss.len * 2 < pq_plain.len, "T4a: ENC_BYTE_STREAM_SPLIT >2x smaller than PLAIN+Zstd on smooth floats");

    // Anti-vacuity: verify parsed page headers ACTUALLY have ENC_BYTE_STREAM_SPLIT (9)!
    var meta = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(pq_bss[..], meta), "T4a: parse footer ok");
    var ph1 = parquet::PageHdr {};
    var p1 = meta.cols[1].data_page_off;
    check(parquet::parse_page_header(pq_bss[..], p1, ph1) && ph1.v2_enc == parquet::ENC_BYTE_STREAM_SPLIT,
          "T4a: f32 page header is ENC_BYTE_STREAM_SPLIT(9)");
    var ph2 = parquet::PageHdr {};
    var p2 = meta.cols[2].data_page_off;
    check(parquet::parse_page_header(pq_bss[..], p2, ph2) && ph2.v2_enc == parquet::ENC_BYTE_STREAM_SPLIT,
          "T4a: f64 page header is ENC_BYTE_STREAM_SPLIT(9)");

    // Read back via unified `read_table` and check bit-exact IEEE-754 + NULL parity!
    var out_t = gfork_columns::Table {};
    check(parquet::read_table(pq_bss[..], out_t), "T4a: read_table ENC=9 ok");
    check(out_t.total_rows == nrows, "T4a: exact row count");
    let c_fx = gfork_columns::chunk_at(out_t, 0, 1);
    let c_fy = gfork_columns::chunk_at(out_t, 0, 2);
    var bits_ok = true;
    for i in 0..nrows {
        let want_v = (i % 7) != 0;
        if gfork_columns::chunk_is_valid(out_t, c_fx, i) != want_v ||
           gfork_columns::chunk_is_valid(out_t, c_fy, i) != want_v {
            bits_ok = false; break;
        }
        if want_v {
            if binary::bits_of_f32(out_t.f32s[c_fx.off + i]) != binary::bits_of_f32(fxs[i]) ||
               binary::bits_of_f64(out_t.f64s[c_fy.off + i]) != binary::bits_of_f64(fys[i]) {
                bits_ok = false; break;
            }
        }
    }
    check(bits_ok, "T4a: bit-exact f32/f64 (incl. -0.0/qNaN/Inf/subnormal) & defs null parity");

    // 4b. Late-materialization `scan_parquet_str_eq_sum_f64` over ENC=9 F64 column!
    var sstats = parquet::LateMatStats {};
    let lsum, lcnt, lok = parquet::scan_parquet_str_eq_sum_f64(pq_bss[..], "k", "hit", "fy", parquet::PruneMode.Safe, sstats);
    check(lok && lcnt == expected_cnt && abs(lsum - expected_sum) < 1e-6, "T4b: scan_parquet_str_eq_sum_f64 ENC=9 parity");

    // 4c. `write_soa` and `write_cols` emit ENC=9 and roundtrip bit-exact!
    var srows: SoaRow[>..] = [];
    var cb = ColBundle {};
    for i in 0..128 {
        let x: f32 = (50.0 + i * 0.25) as f32;
        let y: f64 = 500.0 + i * 0.125;
        srows.push(SoaRow { id: i as! i32, x: x, y: y });
        cb.x.push(x);
        cb.y.push(y);
    }
    let pq_soa = parquet::write_soa<SoaRow>(srows, true, true);
    var t_soa = gfork_columns::Table {};
    check(parquet::read_table(pq_soa[..], t_soa) && t_soa.total_rows == 128, "T4c: write_soa ENC=9 roundtrip");
    var m_soa = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(pq_soa[..], m_soa), "T4c: soa footer ok");
    var ph_soa = parquet::PageHdr {};
    var ps_off = m_soa.cols[1].data_page_off;
    check(parquet::parse_page_header(pq_soa[..], ps_off, ph_soa) && ph_soa.v2_enc == parquet::ENC_BYTE_STREAM_SPLIT,
          "T4c: write_soa f32 uses ENC=9");

    let pq_cols = parquet::write_cols<ColBundle>(cb, true, true);
    var t_cols = gfork_columns::Table {};
    check(parquet::read_table(pq_cols[..], t_cols) && t_cols.total_rows == 128, "T4c: write_cols ENC=9 roundtrip");
    let cc0 = gfork_columns::chunk_at(t_cols, 0, 0);
    let cc1 = gfork_columns::chunk_at(t_cols, 0, 1);
    check(t_cols.f32s[cc0.off + 127] == cb.x[127] && t_cols.f64s[cc1.off + 127] == cb.y[127], "T4c: write_cols exact values");

    // 4d. `decode_u32_col_chunk` fast path over synthetic ENC=9 U32 pages (non-null, nullable, & all-null!)
    var raw_u32: u8[>..] = [];
    raw_u32.resize(64 * 4, 0);
    for i in 0..64 { binary::put_u32le(raw_u32[..], i * 4, (0x10000 + i * 3) as! u32); }
    var split_u32: u8[>..] = [];
    split_u32.resize(64 * 4, 0);
    check(compress_core::byte_stream_split_4(raw_u32[..], split_u32[..]), "T4d: split u32");
    let pq_u32 = make_synth_v2_parquet(parquet::PT_INT32, parquet::CONV_UINT_32, parquet::ENC_BYTE_STREAM_SPLIT, 64, split_u32[..]);
    var mu32 = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(pq_u32[..], mu32), "T4d: u32 footer ok");
    var got_u32: u32[>..] = [];
    let c0 = mu32.cols[0];
    check(parquet::decode_u32_col_chunk(pq_u32[c0.data_page_off..c0.data_page_off + c0.total_comp_size], c0, false, got_u32), "T4d: decode_u32_col_chunk ENC=9 ok");
    check(got_u32.len == 64 && got_u32[0] == 0x10000 && got_u32[63] == 0x10000 + 63 * 3, "T4d: decode_u32_col_chunk exact values");

    // Nullable `decode_u32_col_chunk` ENC=9 (4 rows: valid, null, valid, null -> nn_count = 2)
    let defs4: u32[4] = [1, 0, 1, 0];
    var def4_b: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(defs4[..], 1, def4_b);
    var raw_u2: u8[8] = [0; 8];
    binary::put_u32le(raw_u2[..], 0, 0xCAFE0001);
    binary::put_u32le(raw_u2[..], 4, 0xCAFE0002);
    var spl_u2: u8[8] = [0; 8];
    check(compress_core::byte_stream_split_4(raw_u2[..], spl_u2[..]), "T4d: split nullable u32");
    let pq_nu = make_synth_v2_parquet(parquet::PT_INT32, parquet::CONV_UINT_32, parquet::ENC_BYTE_STREAM_SPLIT, 4, spl_u2[..], def4_b[..], 2);
    var mnu = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(pq_nu[..], mnu), "T4d: nullable u32 footer ok");
    let cn0 = mnu.cols[0];
    check(parquet::decode_u32_col_chunk(pq_nu[cn0.data_page_off..cn0.data_page_off + cn0.total_comp_size], cn0, true, got_u32), "T4d: nullable decode_u32_col_chunk ENC=9 ok");
    check(got_u32.len == 4 && got_u32[0] == 0xCAFE0001 && got_u32[1] == 0 && got_u32[2] == 0xCAFE0002 && got_u32[3] == 0,
          "T4d: nullable decode_u32_col_chunk exact values");

    // All-null (`nn_count == 0`, 0B payload) ENC=9 page via both `decode_u32_col_chunk` and `read_table`!
    let defs_z: u32[4] = [0, 0, 0, 0];
    var defz_b: u8[>..] = [];
    gfork_columns::encode_rle_hybrid(defs_z[..], 1, defz_b);
    let empty_pay: u8[0] = [];
    let pq_z = make_synth_v2_parquet(parquet::PT_INT32, parquet::CONV_UINT_32, parquet::ENC_BYTE_STREAM_SPLIT, 4, empty_pay[..], defz_b[..], 4);
    var mz = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(pq_z[..], mz), "T4d: all-null footer ok");
    let cz0 = mz.cols[0];
    check(parquet::decode_u32_col_chunk(pq_z[cz0.data_page_off..cz0.data_page_off + cz0.total_comp_size], cz0, true, got_u32) && got_u32.len == 4,
          "T4d: all-null decode_u32_col_chunk ENC=9 ok");
    var tz = gfork_columns::Table {};
    check(parquet::read_table(pq_z[..], tz) && tz.total_rows == 4 && !gfork_columns::chunk_is_valid(tz, gfork_columns::chunk_at(tz, 0, 0), 0),
          "T4d: all-null read_table ENC=9 ok");

    // Parquet V1 DataPage ENC=9 (required & nullable)
    let pq_v1_req = make_synth_parquet_ex(parquet::PT_INT32, parquet::CONV_UINT_32, 0, parquet::ENC_BYTE_STREAM_SPLIT, 64, split_u32[..], "", 0, true, false);
    var tv1r = gfork_columns::Table {};
    check(parquet::read_table(pq_v1_req[..], tv1r) && tv1r.total_rows == 64 && tv1r.u32s[63] == 0x10000 + 63 * 3, "T4d: V1 required ENC=9 ok");
    let pq_v1_opt = make_synth_parquet_ex(parquet::PT_INT32, parquet::CONV_UINT_32, 0, parquet::ENC_BYTE_STREAM_SPLIT, 4, spl_u2[..], def4_b[..], 2, true, true);
    var tv1o = gfork_columns::Table {};
    check(parquet::read_table(pq_v1_opt[..], tv1o) && tv1o.total_rows == 4 && tv1o.u32s[2] == 0xCAFE0002 && !gfork_columns::chunk_is_valid(tv1o, gfork_columns::chunk_at(tv1o, 0, 0), 1),
          "T4d: V1 nullable ENC=9 ok");

    // Also test I64 ENC=9 via read_table
    var raw_i64: u8[>..] = [];
    raw_i64.resize(40 * 8, 0);
    for i in 0..40 { binary::put_u64le(raw_i64[..], i * 8, (-1000 + i * 7) as! u64); }
    var split_i64: u8[>..] = [];
    split_i64.resize(40 * 8, 0);
    check(compress_core::byte_stream_split_8(raw_i64[..], split_i64[..]), "T4d: split i64");
    let pq_i64 = make_synth_v2_parquet(parquet::PT_INT64, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 40, split_i64[..]);
    var ti64 = gfork_columns::Table {};
    check(parquet::read_table(pq_i64[..], ti64) && ti64.total_rows == 40 && ti64.i64s[0] == -1000 && ti64.i64s[39] == -1000 + 39 * 7,
          "T4d: read_table ENC=9 I64 exact");

    // 4e. Fail-closed negative fixtures for ENC=9!
    // (1) Non-4B/8B types: Str (valid 4x8B BSS8 payload so ONLY the allowlist rejects -> kills M8!), Bool, Dec128!
    let fake_str: u8[16] = [0; 16];
    var raw_str32: u8[>..] = [];
    for _ in 0..4 { binary::write_u32le(raw_str32, 4); raw_str32.append("abcd"); }
    var bss_str32: u8[32] = [0; 32];
    check(compress_core::byte_stream_split_8(raw_str32[..], bss_str32[..]), "T4e: build valid 32B BSS8 str payload");
    let bad_str = make_synth_v2_parquet(parquet::PT_BYTE_ARRAY, parquet::CONV_UTF8, parquet::ENC_BYTE_STREAM_SPLIT, 4, bss_str32[..]);
    var tb = gfork_columns::Table {};
    check(!parquet::read_table(bad_str[..], tb), "T4e: ENC=9 rejected on Str");

    let bad_bool = make_synth_v2_parquet(parquet::PT_BOOLEAN, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 8, fake_str[..1]);
    check(!parquet::read_table(bad_bool[..], tb), "T4e: ENC=9 rejected on Bool");

    let fake_dec: u8[64] = [0; 64];
    let bad_dec = make_synth_parquet_ex(parquet::PT_FLBA, parquet::CONV_NONE, 16, parquet::ENC_BYTE_STREAM_SPLIT, 4, fake_dec[..], "", 0, false, false);
    check(!parquet::read_table(bad_dec[..], tb), "T4e: ENC=9 rejected on Dec128 (FLBA16)");

    // (2) Truncated / misaligned rem % stride != 0 (15 bytes for 4 f32s) -> MUST reject!
    let bad_mis = make_synth_v2_parquet(parquet::PT_FLOAT, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 4, fake_str[..15]);
    check(!parquet::read_table(bad_mis[..], tb), "T4e: ENC=9 rejected on rem%4!=0");

    // (3) Extra trailing 4 bytes (rem != nn_count * stride: 20 bytes for 4 f32s -> would corrupt plane offsets!) -> MUST reject!
    let extra20: u8[20] = [0; 20];
    let bad_extra = make_synth_v2_parquet(parquet::PT_FLOAT, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 4, extra20[..]);
    check(!parquet::read_table(bad_extra[..], tb), "T4e: ENC=9 rejected on rem!=nn_count*4");

    // (4) Truncated by 4 bytes (12 bytes for 4 f32s) -> MUST reject!
    let bad_short = make_synth_v2_parquet(parquet::PT_FLOAT, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 4, fake_str[..12]);
    check(!parquet::read_table(bad_short[..], tb), "T4e: ENC=9 rejected on truncated f32 page");

    // (5) Truncated f64 (28 bytes for 4 f64s, rem%8!=0) -> MUST reject!
    let b28: u8[28] = [0; 28];
    let bad_f64 = make_synth_v2_parquet(parquet::PT_DOUBLE, parquet::CONV_NONE, parquet::ENC_BYTE_STREAM_SPLIT, 4, b28[..]);
    check(!parquet::read_table(bad_f64[..], tb), "T4e: ENC=9 rejected on rem%8!=0 f64");

    // (6) `decode_u32_col_chunk` rejects misaligned / truncated ENC=9!
    let bad_u32 = make_synth_v2_parquet(parquet::PT_INT32, parquet::CONV_UINT_32, parquet::ENC_BYTE_STREAM_SPLIT, 4, fake_str[..15]);
    var mbad = parquet::ParquetFileMeta {};
    check(parquet::parse_footer_meta(bad_u32[..], mbad), "T4e: bad_u32 footer parses");
    var dummy_u32: u32[>..] = [];
    let bc0 = mbad.cols[0];
    check(!parquet::decode_u32_col_chunk(bad_u32[bc0.data_page_off..bc0.data_page_off + bc0.total_comp_size], bc0, false, dummy_u32),
          "T4e: decode_u32_col_chunk rejects truncated ENC=9");

    // (7) `scan_parquet_str_eq_sum_f64` rejects truncated ENC=9 measure page (63B != 8*8B)!
    let b63: u8[63] = [0; 63];
    var scan_bad: u8[>..] = [];
    scan_bad.append("PAR1");
    let k_off = scan_bad.len;
    var k_pay: u8[>..] = [];
    for _ in 0..8 { binary::write_u32le(k_pay, 3); k_pay.append("hit"); }
    var klid: i64 = 0;
    parquet::tc_i32(scan_bad, klid, 1, parquet::PAGE_DATA_V2);
    parquet::tc_i32(scan_bad, klid, 2, k_pay.len as! i32);
    parquet::tc_i32(scan_bad, klid, 3, k_pay.len as! i32);
    parquet::tc_field_hdr(scan_bad, klid, 8, parquet::CT_STRUCT);
    var kv2: i64 = 0;
    parquet::tc_i32(scan_bad, kv2, 1, 8); parquet::tc_i32(scan_bad, kv2, 2, 0); parquet::tc_i32(scan_bad, kv2, 3, 8);
    parquet::tc_i32(scan_bad, kv2, 4, parquet::ENC_PLAIN); parquet::tc_i32(scan_bad, kv2, 5, 0); parquet::tc_i32(scan_bad, kv2, 6, 0);
    parquet::tc_bool(scan_bad, kv2, 7, false); scan_bad.push(0); scan_bad.push(0);
    scan_bad.append(k_pay[..]);
    let k_sz = scan_bad.len - k_off;
    let fy_off = scan_bad.len;
    var flid2: i64 = 0;
    parquet::tc_i32(scan_bad, flid2, 1, parquet::PAGE_DATA_V2);
    parquet::tc_i32(scan_bad, flid2, 2, 63);
    parquet::tc_i32(scan_bad, flid2, 3, 63);
    parquet::tc_field_hdr(scan_bad, flid2, 8, parquet::CT_STRUCT);
    var fv2: i64 = 0;
    parquet::tc_i32(scan_bad, fv2, 1, 8); parquet::tc_i32(scan_bad, fv2, 2, 0); parquet::tc_i32(scan_bad, fv2, 3, 8);
    parquet::tc_i32(scan_bad, fv2, 4, parquet::ENC_BYTE_STREAM_SPLIT); parquet::tc_i32(scan_bad, fv2, 5, 0); parquet::tc_i32(scan_bad, fv2, 6, 0);
    parquet::tc_bool(scan_bad, fv2, 7, false); scan_bad.push(0); scan_bad.push(0);
    scan_bad.append(b63[..]);
    let fy_sz = scan_bad.len - fy_off;
    let sfs = scan_bad.len;
    var sfl: i64 = 0;
    parquet::tc_i32(scan_bad, sfl, 1, 2);
    parquet::tc_list_hdr(scan_bad, sfl, 2, parquet::CT_STRUCT, 3);
    var sr: i64 = 0; parquet::tc_bin(scan_bad, sr, 4, "schema"); parquet::tc_i32(scan_bad, sr, 5, 2); scan_bad.push(0);
    var sc0: i64 = 0; parquet::tc_i32(scan_bad, sc0, 1, parquet::PT_BYTE_ARRAY); parquet::tc_i32(scan_bad, sc0, 3, parquet::REP_REQUIRED); parquet::tc_bin(scan_bad, sc0, 4, "k"); parquet::tc_i32(scan_bad, sc0, 6, parquet::CONV_UTF8); scan_bad.push(0);
    var sc1: i64 = 0; parquet::tc_i32(scan_bad, sc1, 1, parquet::PT_DOUBLE); parquet::tc_i32(scan_bad, sc1, 3, parquet::REP_REQUIRED); parquet::tc_bin(scan_bad, sc1, 4, "fy"); scan_bad.push(0);
    parquet::tc_i64(scan_bad, sfl, 3, 8);
    parquet::tc_list_hdr(scan_bad, sfl, 4, parquet::CT_STRUCT, 1);
    var sg: i64 = 0; parquet::tc_list_hdr(scan_bad, sg, 1, parquet::CT_STRUCT, 2);
    var sm0: i64 = 0; parquet::tc_i64(scan_bad, sm0, 2, k_off); parquet::tc_field_hdr(scan_bad, sm0, 3, parquet::CT_STRUCT);
    var sx0: i64 = 0; parquet::tc_i32(scan_bad, sx0, 1, parquet::PT_BYTE_ARRAY); parquet::tc_list_hdr(scan_bad, sx0, 2, parquet::CT_I32, 1); gfork_columns::put_uleb128(scan_bad, 0); parquet::tc_list_hdr(scan_bad, sx0, 3, parquet::CT_BINARY, 1); gfork_columns::put_uleb128(scan_bad, 1); scan_bad.push('k'); parquet::tc_i32(scan_bad, sx0, 4, parquet::CODEC_UNCOMPRESSED); parquet::tc_i64(scan_bad, sx0, 5, 8); parquet::tc_i64(scan_bad, sx0, 6, k_sz); parquet::tc_i64(scan_bad, sx0, 7, k_sz); parquet::tc_i64(scan_bad, sx0, 9, k_off); scan_bad.push(0); scan_bad.push(0);
    var sm1: i64 = 0; parquet::tc_i64(scan_bad, sm1, 2, fy_off); parquet::tc_field_hdr(scan_bad, sm1, 3, parquet::CT_STRUCT);
    var sx1: i64 = 0; parquet::tc_i32(scan_bad, sx1, 1, parquet::PT_DOUBLE); parquet::tc_list_hdr(scan_bad, sx1, 2, parquet::CT_I32, 1); gfork_columns::put_uleb128(scan_bad, parquet::zz_encode(parquet::ENC_BYTE_STREAM_SPLIT)); parquet::tc_list_hdr(scan_bad, sx1, 3, parquet::CT_BINARY, 1); gfork_columns::put_uleb128(scan_bad, 2); scan_bad.append("fy"); parquet::tc_i32(scan_bad, sx1, 4, parquet::CODEC_UNCOMPRESSED); parquet::tc_i64(scan_bad, sx1, 5, 8); parquet::tc_i64(scan_bad, sx1, 6, fy_sz); parquet::tc_i64(scan_bad, sx1, 7, fy_sz); parquet::tc_i64(scan_bad, sx1, 9, fy_off); scan_bad.push(0); scan_bad.push(0);
    parquet::tc_i64(scan_bad, sg, 2, k_sz + fy_sz); parquet::tc_i64(scan_bad, sg, 3, 8); scan_bad.push(0); scan_bad.push(0);
    binary::write_u32le(scan_bad, (scan_bad.len - sfs) as! u32);
    scan_bad.append("PAR1");
    var bad_st = parquet::LateMatStats {};
    let _, _, bad_scan_ok = parquet::scan_parquet_str_eq_sum_f64(scan_bad[..], "k", "hit", "fy", parquet::PruneMode.Off, bad_st);
    check(!bad_scan_ok, "T4e: scan_parquet_str_eq_sum_f64 rejects truncated ENC=9 F64 page");
}

// ---- T5: TLA+ TSTS2 Snapshot Write + TSTS1/TSTS2 Load + Fail-Closed Guards ----
fn t5_tla_tsts2_snapshot() {
    let default_exe = if TARGET_OS == "windows" { "build_win/goose.exe" } else { "build/goose" };
    let exe = env_or("GOOSE_BIN", default_exe);
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var tmpd: u8[>..] = [];
    fs::join(tmpd, td[..], str("gfork_tsts2_", pid(), "_", clock_ns()));
    let _ = make_dir(tmpd[..]);
    defer { let _ = fs::remove_tree(tmpd[..]); }

    var tlc_bin: u8[>..] = [];
    fs::join(tlc_bin, tmpd[..], if TARGET_OS == "windows" { "tlc_tsts2.exe" } else { "tlc_tsts2" });
    var spec_p: u8[>..] = []; fs::join(spec_p, tmpd[..], "cnt.tla");
    var cfg_p: u8[>..] = []; fs::join(cfg_p, tmpd[..], "cnt.cfg");
    var snap2_p: u8[>..] = []; fs::join(snap2_p, tmpd[..], "snap.tsts2");
    var snap1_p: u8[>..] = []; fs::join(snap1_p, tmpd[..], "snap.tsts1");
    var snap_trunc_p: u8[>..] = []; fs::join(snap_trunc_p, tmpd[..], "snap_trunc.tsts2");
    var snap_badmagic_p: u8[>..] = []; fs::join(snap_badmagic_p, tmpd[..], "snap_bad.tsts");

    // Include V_SET (`s`) & V_FUN (`f`) so `words.len > 0` exercises BSS4 split/unsplit on ALL 3 u32 sections!
    let spec = "---- MODULE cnt ----\nEXTENDS Integers\nVARIABLES x, y, s, f\nInit == x = 0 /\\ y = 0 /\\ s = {} /\\ f = [a |-> 0, b |-> 0]\nNext == (x < 40 /\\ x' = x + 1 /\\ y' = y /\\ s' = {x, y} /\\ f' = [a |-> x', b |-> y']) \\/ (y < 40 /\\ y' = y + 1 /\\ x' = x /\\ s' = {x, y} /\\ f' = [a |-> x', b |-> y'])\nInv == x >= 0 /\\ y >= 0 /\\ x + y <= 80 /\\ f.a = x /\\ f.b = y\n====\n";
    let cfg = "INIT Init\nNEXT Next\nINVARIANT Inv\n";
    check(write_file(spec_p[..], spec) && write_file(cfg_p[..], cfg), "T5: write TLA spec/cfg");

    // Build tlc binary once from worktree tools/tla/tlc.goose so all 5 runs test live worktree code fast!
    var b_out: u8[>..] = [];
    var b_err: u8[>..] = [];
    let b_av: (const u8[:])[] = [exe[..], "build", "-O2", "--no-z3", "--no-bce", "tools/tla/tlc.goose", "-o", tlc_bin[..]];
    let b_rc = proc::run_args(b_av[..], b_out, b_err);
    check(b_rc == 0, str("T5: build worktree tlc ok: ", b_err[..]));
    if b_rc != 0 { return; }

    // 1. Run tlc with --save-sts to write a real TSTS2 snapshot with V_SET/V_FUN/sts/parent!
    var out1: u8[>..] = [];
    var err1: u8[>..] = [];
    let av1: (const u8[:])[] = [tlc_bin[..], "--no-deadlock", "--save-sts", snap2_p[..], spec_p[..], cfg_p[..]];
    let rc1 = proc::run_args(av1[..], out1, err1);
    check(rc1 == 0 && find_bytes(out1[..], "distinct states") >= 0, str("T5: tlc --save-sts ok: rc=", rc1, " ", err1[..]));

    // 2. Decompress saved snapshot and verify TSTS2 magic + non-empty words/sts/parent + build TSTS1 compat!
    var comp2: u8[>..] = [];
    check(read_file(snap2_p[..], comp2) && comp2.len > 16, "T5: read saved TSTS2");
    var raw2: u8[>..] = [];
    check(zstd::decompress(comp2[..], raw2, 67108864), "T5: decompress TSTS2 ok");
    check(raw2.len >= 52 && raw2[0..8] == "TSTS2\0\0\0", "T5: saved snapshot has TSTS2 magic");
    if raw2.len < 52 { return; }

    // Reconstruct exact TSTS1 from TSTS2 by unsplitting words/sts/parent
    let s_nv = binary::u32le(raw2[..], 8) as i64;
    let s_rw = binary::u32le(raw2[..], 12) as i64;
    let s_nst = binary::u32le(raw2[..], 16) as i64;
    let s_vhn = binary::u32le(raw2[..], 36) as i64;
    let s_wn = binary::u32le(raw2[..], 40) as i64;
    let s_sbn = binary::u32le(raw2[..], 44) as i64;
    let s_parn = binary::u32le(raw2[..], 48) as i64;
    let w_off = 52 + s_nv + s_vhn * 13;
    let w_len = s_wn * 4;
    let st_off = w_off + w_len + s_sbn;
    let st_len = s_nst * s_rw * 4;
    let p_off = st_off + st_len;
    let p_len = s_parn * 4;
    check(s_nst > 1000 && s_wn > 0 && w_len > 0 && st_len > 0 && p_len > 0, "T5: anti-vacuity non-empty words(V_SET/V_FUN)+sts+parent");
    check(p_off + p_len == raw2.len, "T5: TSTS2 exact raw byte accounting");

    var raw1: u8[>..] = [];
    raw1.append(raw2[..]);
    raw1[0..8].copy_from("TSTS1\0\0\0");
    check(compress_core::byte_stream_unsplit_4(raw2[w_off..w_off + w_len], raw1[w_off..w_off + w_len]), "T5: unsplit words");
    check(compress_core::byte_stream_unsplit_4(raw2[st_off..st_off + st_len], raw1[st_off..st_off + st_len]), "T5: unsplit sts");
    check(compress_core::byte_stream_unsplit_4(raw2[p_off..p_off + p_len], raw1[p_off..p_off + p_len]), "T5: unsplit parent");

    var comp1: u8[>..] = [];
    zstd::compress(raw1[..], comp1);
    check(write_file(snap1_p[..], comp1[..]), "T5: write TSTS1 compat fixture");
    check(comp2.len < comp1.len, "T5: TSTS2 strictly smaller than TSTS1");

    // 3. Reload TSTS2 snapshot via --load-sts -> 0 BFS transitions PASS!
    var out2: u8[>..] = [];
    var err2: u8[>..] = [];
    let av2: (const u8[:])[] = [tlc_bin[..], "--no-deadlock", "--load-sts", snap2_p[..], spec_p[..], cfg_p[..]];
    let rc2 = proc::run_args(av2[..], out2, err2);
    check(rc2 == 0 && find_bytes(out2[..], "0 BFS transitions") >= 0 && find_bytes(out2[..], str(s_nst, " distinct states")) >= 0,
          "T5: --load-sts TSTS2 PASS");

    // 4. Reload backward-compat TSTS1 snapshot -> PASS!
    var out3: u8[>..] = [];
    var err3: u8[>..] = [];
    let av3: (const u8[:])[] = [tlc_bin[..], "--no-deadlock", "--load-sts", snap1_p[..], spec_p[..], cfg_p[..]];
    let rc3 = proc::run_args(av3[..], out3, err3);
    check(rc3 == 0 && find_bytes(out3[..], "0 BFS transitions") >= 0 && find_bytes(out3[..], str(s_nst, " distinct states")) >= 0,
          "T5: --load-sts TSTS1 backward-compat PASS");

    // 5. Fail-closed: truncated TSTS2 (`rem != need`) MUST NOT report 0-BFS snapshot scan!
    var comp_tr: u8[>..] = [];
    zstd::compress(raw2[..raw2.len - 4], comp_tr);
    check(write_file(snap_trunc_p[..], comp_tr[..]), "T5: write truncated TSTS2");
    var out4: u8[>..] = [];
    var err4: u8[>..] = [];
    let av4: (const u8[:])[] = [tlc_bin[..], "--no-deadlock", "--load-sts", snap_trunc_p[..], spec_p[..], cfg_p[..]];
    let rc4 = proc::run_args(av4[..], out4, err4);
    check(rc4 != 0 && find_bytes(out4[..], "0 BFS transitions") < 0, "T5: truncated TSTS2 rejected (never loads corrupted snapshot)");

    // 6. Fail-closed: bad magic `"TSTS3\0\0\0"` over valid unsplit `raw1` body (kills M11!) MUST be rejected!
    var raw_bad: u8[>..] = [];
    raw_bad.append(raw1[..]);
    raw_bad[0..8].copy_from("TSTS3\0\0\0");
    var comp_bad: u8[>..] = [];
    zstd::compress(raw_bad[..], comp_bad);
    check(write_file(snap_badmagic_p[..], comp_bad[..]), "T5: write bad-magic fixture");
    var out5: u8[>..] = [];
    var err5: u8[>..] = [];
    let av5: (const u8[:])[] = [tlc_bin[..], "--no-deadlock", "--load-sts", snap_badmagic_p[..], spec_p[..], cfg_p[..]];
    let rc5 = proc::run_args(av5[..], out5, err5);
    check(rc5 != 0 && find_bytes(out5[..], "0 BFS transitions") < 0, "T5: unknown magic TSTS3 rejected");
}

fn main() {
    t1_byte_stream_split_avx2();
    t2_zstd_huff_guards();
    t3_zstd_dynamic_fse_and_128k();
    t4_parquet_enc9();
    t5_tla_tsts2_snapshot();
    print("phase54a_zstd_parity_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail > 0 { exit(1); }
}
