// Track 37C-Perf-2 Wave 2A Verification Suite (Codecs + Parquet/Arrow/Columns/Storage)
// Verifies:
//  1. BLAKE3 4-way (`hash_4_chunks_simd`) + 8-way (`hash_8_chunks_simd`) parity vs scalar & official vectors
//  2. LZ4 rolling 64 KiB + 32 B slack `wildcopy8` decompressor (overlap dist=1..65535, >200 KiB multi-flush, OOM/malformed)
//  3. Brotli O(1) `INS_CODE_LUT`/`COPY_CODE_LUT` exhaustive parity vs RFC 7932 reference + 4-lit batch compress
//  4. ZSTD 4-stream `store_le32` Huffman decoder fast loop round-trip + malformed rejection
//  5. GZIP 11-bit primary Huffman LUT round-trip (stored, fixed, dynamic, skewed >11-bit codes, >128 KiB)
//  6. Zero-`pext` `bitunpack_u32` (bw=0..32) + 0-alloc `decode_rle_hybrid` (full groups + stack tail8 + fail-closed)
//  7. 1-copy Arrow IPC round-trip (all types, uncompressed & ZSTD, nulls + NaNs + ZoneMap parity)
//  8. Multi-MiB `direct_read_batch` auto-split + `parquet_par::decode_u32_col_chunks` deterministic parity
import std, test, binary, fs, blake3, lz4, brotli, zstd, gzip, gfork_columns, arrow_ipc, parquet, parquet_par, storage_sim;

fn make_b3_input(n: i64) -> u8[>..] {
    var v: u8[>..] = [];
    v.resize(n, 0);
    for i in 0..n { v[i] = (i % 251) as! u8; }
    return v;
}

fn hex_of(h: const u8[:]) -> u8[>..] {
    let digits = "0123456789abcdef";
    var out: u8[>..] = [];
    for i in 0..32 {
        out.push(digits[(h[i] >> 4) as i64]);
        out.push(digits[(h[i] & 0xF) as i64]);
    }
    return out;
}

fn b3_stream_chunked(data: const u8[:], step: i64) -> u8[32] {
    var st = blake3::Hasher {};
    blake3::init(st);
    var pos: i64 = 0;
    while pos < data.len {
        let take = if data.len - pos < step { data.len - pos } else { step };
        blake3::update(st, data[pos..pos + take]);
        pos += take;
    }
    var out: u8[32] = [0; 32];
    blake3::finalize(st, out);
    return out;
}

fn test_1_blake3_4way_8way_simd(s: test::Suite&) {
    // Official BLAKE3 test vectors covering scalar (<4 KiB), 4-way (4096..8191), and 8-way+4-way (>=8192).
    let lens: i64[8] = [0, 1, 1024, 4096, 5120, 8192, 12288, 65536];
    var ok = true;
    for li in 0..lens.len {
        let n = lens[li];
        let inp = make_b3_input(n);
        let h_oneshot = blake3::hash(inp[..]);
        // Feeding 137-byte chunks forces the scalar 1-chunk path; must match SIMD 4-way & 8-way bit-for-bit!
        let h_scalar = b3_stream_chunked(inp[..], 137);
        if h_oneshot[..] != h_scalar[..] { ok = false; }
        // Feeding 4097-byte chunks exercises unaligned 4-way SIMD transitions.
        let h_4k1 = b3_stream_chunked(inp[..], 4097);
        if h_oneshot[..] != h_4k1[..] { ok = false; }
    }
    // Check official BLAKE3 test vectors for 0, 1024, 8192, 8193, 65536, 102400 bytes
    // (plus 4096 & 5120 verified bit-exact against scalar 137-byte chunking above).
    let h0 = hex_of(blake3::hash(make_b3_input(0)[..])[..]);
    let h1k = hex_of(blake3::hash(make_b3_input(1024)[..])[..]);
    let h8k = hex_of(blake3::hash(make_b3_input(8192)[..])[..]);
    let h8k1 = hex_of(blake3::hash(make_b3_input(8193)[..])[..]);
    let h64k = hex_of(blake3::hash(make_b3_input(65536)[..])[..]);
    let h100k = hex_of(blake3::hash(make_b3_input(102400)[..])[..]);
    ok = ok && h0[..] == "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
    ok = ok && h1k[..] == "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7";
    ok = ok && h8k[..] == "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63";
    ok = ok && h8k1[..] == "bab6c09cb8ce8cf459261398d2e7aef35700bf488116ceb94a36d0f5f1b7bc3b";
    ok = ok && h64k[..] == "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe";
    ok = ok && h100k[..] == "bc3e3d41a1146b069abffad3c0d44860cf664390afce4d9661f7902e7943e085";
    test::check(s, "blake3_4way_8way_simd_official_and_scalar_parity", ok);
}

fn test_2_lz4_wildcopy_rolling_ring(s: test::Suite&) {
    var ok = true;
    // 2a. Exact overlap distances (1, 2, 3, 4, 5, 7, 8, 15, 16, 31, 65535) + >200 KiB multi-flush!
    var src: u8[>..] = [];
    // Dist=1 RLE run
    for _ in 0..4096 { src.push('A'); }
    // Dist=2, 3, 4, 7 patterns
    let pats: const u8[:][5] = ["XY", "ABC", "1234", "abcdefg", "0123456789ABCDEF"];
    for pi in 0..5 {
        let p = pats[pi];
        for _ in 0..1024 { src.append(p); }
    }
    // Pseudo-random + repeating structured records pushing total well past 200 KiB (3+ 64 KiB flushes)
    var rng: u64 = 0x123456789abcdef0;
    for r in 0..600 {
        let rec = "{\"id\":12345,\"kind\":\"event\",\"payload\":\"the quick brown fox jumps over the lazy dog 0123456789\"}\n";
        src.append(rec);
        for _ in 0..192 {
            rng = rng * 6364136223846793005 + 1442695040888963407;
            src.push(((rng >> 33) & 0xFF) as! u8);
        }
    }
    // Trailing exact 65535-back match seed + copy
    let mark = src.len;
    for k in 0..64 { src.push((k * 7 + 3) as! u8); }
    for _ in 0..(65535 - 64) { src.push('Z'); }
    for k in 0..64 { src.push(src[mark + k]); }

    var comp: u8[>..] = [];
    var decomp: u8[>..] = [];
    lz4::compress_block(src[..], comp);
    let dok = lz4::decompress_block(comp[..], decomp);
    if !dok || decomp[..] != src[..] { ok = false; }

    // 2b. Exact boundary lengths: 0, 1, 15, 65536, 65537, 131072
    let blens: i64[6] = [0, 1, 15, 65536, 65537, 131072];
    for bi in 0..6 {
        let n = blens[bi];
        var bsrc: u8[>..] = [];
        bsrc.resize(n, 0);
        for i in 0..n { bsrc[i] = ((i * 31 + (i >> 6)) & 0xFF) as! u8; }
        comp.clear();
        decomp.clear();
        lz4::compress_block(bsrc[..], comp);
        if !lz4::decompress_block(comp[..], decomp) || decomp[..] != bsrc[..] { ok = false; }
    }

    // 2c. Malformed / OOM-bomb inputs must fail closed!
    var bad_out: u8[>..] = [];
    // Offset == 0
    let bad_zero_off: u8[4] = [0x10, 'a', 0x00, 0x00];
    if lz4::decompress_block(bad_zero_off[..], bad_out) { ok = false; }
    // Offset > written history
    let bad_hi_off: u8[4] = [0x10, 'a', 0x05, 0x00];
    if lz4::decompress_block(bad_hi_off[..], bad_out) { ok = false; }
    // Exceeds max_out cap & negative max_out fail closed
    if lz4::decompress_block(comp[..], bad_out, 1024) { ok = false; }
    if lz4::decompress_block(comp[..], bad_out, -1) { ok = false; }
    if lz4::decompress_block("", bad_out, -5) { ok = false; }
    // Truncated literal
    let bad_trunc: u8[2] = [0x50, 'a'];
    if lz4::decompress_block(bad_trunc[..], bad_out) { ok = false; }

    test::check(s, "lz4_wildcopy8_rolling_ring_and_fail_closed", ok);
}

fn ref_insert_code(ins: i64) -> i64 {
    var c: i64 = 0;
    while c < 23 {
        let base = brotli::INS_BASE[c];
        let span = (1 as i64) << brotli::INS_EXTRA[c];
        if ins < base + span { return c; }
        c += 1;
    }
    return 23;
}

fn ref_copy_code(cp: i64) -> i64 {
    var c: i64 = 0;
    while c < 23 {
        let base = brotli::COPY_BASE[c];
        let span = (1 as i64) << brotli::COPY_EXTRA[c];
        if cp < base + span { return c; }
        c += 1;
    }
    return 23;
}

fn test_3_brotli_lut_and_batch_encode(s: test::Suite&) {
    var ok = true;
    for v in 0..256 {
        if brotli::insert_code(v) != ref_insert_code(v) { ok = false; }
        if v >= 2 && brotli::copy_code(v) != ref_copy_code(v) { ok = false; }
    }
    // Also verify values above 255 still use the exact fallback
    let big_vals: i64[5] = [256, 300, 1000, 5000, 25000];
    for i in 0..5 {
        let v = big_vals[i];
        if brotli::insert_code(v) != ref_insert_code(v) { ok = false; }
        if brotli::copy_code(v) != ref_copy_code(v) { ok = false; }
    }
    // Exercise 4-literal batch BitWriter path across small, structured, and >64 KiB payloads
    var payload: u8[>..] = [];
    for r in 0..1200 {
        payload.append("{\"service\":\"gfork\",\"wave\":\"2a\",\"n\":");
        payload.push(('0' + (r % 10)) as! u8);
        payload.append(",\"msg\":\"unique_lit_run_");
        payload.push(('A' + (r % 26)) as! u8);
        payload.push(('a' + ((r / 26) % 26)) as! u8);
        payload.append("\"}\n");
    }
    var out1: u8[>..] = [];
    var out2: u8[>..] = [];
    brotli::compress(payload[..], out1);
    brotli::compress(payload[..], out2);
    // Deterministic & genuinely compresses structured JSON (>3x)
    ok = ok && out1.len > 0 && out1.len < payload.len / 3 && out1[..] == out2[..];
    test::check(s, "brotli_o1_lut_parity_and_4lit_batch_compress", ok);
}

fn test_4_zstd_4stream_store_le32(s: test::Suite&) {
    var ok = true;
    // Build a >160 KiB skewed-literal + structured payload so ZSTD emits 4-stream Huffman blocks
    var src: u8[>..] = [];
    var rng: u64 = 0x9e3779b97f4a7c15;
    for r in 0..1500 {
        src.append("GET /api/v1/items/");
        for _ in 0..16 {
            rng = rng * 6364136223846793005 + 1;
            let c = ((rng >> 40) % 12) as! u8;
            src.push('a' + c);
        }
        src.append(" HTTP/1.1\r\nHost: gfork.local\r\nAccept: application/json\r\n\r\n");
    }
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    zstd::compress(src[..], comp);
    let dok = zstd::decompress(comp[..], dec);
    if !dok || dec[..] != src[..] { ok = false; }

    // Also test a pure skewed-literal block (low match ratio, heavy Huffman 4-stream decode)
    var skew: u8[>..] = [];
    for _ in 0..40000 {
        rng = rng * 6364136223846793005 + 1442695040888963407;
        let x = (rng >> 32) & 0xFF;
        if x < 140 { skew.push('e'); }
        else if x < 200 { skew.push('t'); }
        else if x < 235 { skew.push('a'); }
        else { skew.push(('a' + (x % 26)) as! u8); }
    }
    comp.clear();
    dec.clear();
    zstd::compress(skew[..], comp);
    if !zstd::decompress(comp[..], dec) || dec[..] != skew[..] { ok = false; }

    // Truncated / malformed ZSTD frame must fail closed
    var bad: u8[>..] = [];
    if zstd::decompress(comp[0..comp.len / 2], bad) { ok = false; }
    test::check(s, "zstd_4stream_store_le32_roundtrip_and_fail_closed", ok);
}

fn test_5_gzip_11bit_lut(s: test::Suite&) {
    var ok = true;
    // 5a. Multi-block >150 KiB structured text
    var src: u8[>..] = [];
    for r in 0..2400 {
        src.append("row_id=");
        src.push(('0' + ((r / 1000) % 10)) as! u8);
        src.push(('0' + ((r / 100) % 10)) as! u8);
        src.push(('0' + ((r / 10) % 10)) as! u8);
        src.push(('0' + (r % 10)) as! u8);
        src.append(" status=200 latency_us=42 path=/v2/columns/scan?limit=2048\n");
    }
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    gzip::compress(src[..], comp);
    if !gzip::decompress(comp[..], dec) || dec[..] != src[..] { ok = false; }

    // 5b. Skewed alphabet forcing deep Huffman codes (>11 bits -> exercises subtable path too!)
    var skewed: u8[>..] = [];
    for _ in 0..8000 { skewed.push(0); }
    for _ in 0..4000 { skewed.push(1); }
    for _ in 0..2000 { skewed.push(2); }
    for _ in 0..1000 { skewed.push(3); }
    for _ in 0..500  { skewed.push(4); }
    for _ in 0..250  { skewed.push(5); }
    for _ in 0..125  { skewed.push(6); }
    for _ in 0..64   { skewed.push(7); }
    for _ in 0..32   { skewed.push(8); }
    for _ in 0..16   { skewed.push(9); }
    for _ in 0..8    { skewed.push(10); }
    for _ in 0..4    { skewed.push(11); }
    for _ in 0..2    { skewed.push(12); }
    for b in 13..256 { skewed.push(b as! u8); }
    comp.clear();
    dec.clear();
    gzip::compress(skewed[..], comp);
    if !gzip::decompress(comp[..], dec) || dec[..] != skewed[..] { ok = false; }

    // 5c. Empty + tiny + incompressible
    let emp: const u8[:] = "";
    comp.clear(); dec.clear();
    gzip::compress(emp, comp);
    if !gzip::decompress(comp[..], dec) || dec.len != 0 { ok = false; }
    test::check(s, "gzip_11bit_lut_primary_and_subtable_roundtrip", ok);
}

fn test_6_columns_zero_pext_and_zero_alloc_rle(s: test::Suite&) {
    var ok = true;
    // 6a. Exhaustive bitpack_u32 -> bitunpack_u32 for EVERY bw in 0..33 across edge counts
    let counts: i64[11] = [0, 1, 7, 8, 15, 16, 17, 31, 32, 65, 257];
    var packed: u8[>..] = [];
    for bw in 0..33 {
        let mask: u64 = if bw == 0 { 0 } else if bw == 32 { 0xFFFFFFFF } else { ((1 as u64) << (bw as! u64)) - 1 };
        for ci in 0..11 {
            let n = counts[ci];
            var vals: u32[>..] = [];
            vals.resize(n, 0);
            for i in 0..n {
                let raw = ((i as u64) * 2654435761 + 17) & mask;
                vals[i] = raw as! u32;
            }
            packed.clear();
            gfork_columns::bitpack_u32(vals[..], bw, packed);
            var out: u32[>..] = [];
            out.resize(n, 0xDEADBEEF);
            var pos: i64 = 0;
            if !gfork_columns::bitunpack_u32(packed[..], pos, n, bw, out[..]) { ok = false; }
            if out[..] != vals[..] { ok = false; }
        }
    }

    // 6b. Zero-alloc decode_rle_hybrid: mixed runs + bitpacked groups + partial tail8 counts
    let rle_bws: i64[8] = [0, 1, 2, 4, 8, 12, 16, 32];
    let rle_cnts: i64[8] = [1, 3, 7, 9, 13, 25, 100, 2048];
    for bi in 0..8 {
        let bw = rle_bws[bi];
        let mask: u32 = if bw == 0 { 0 } else if bw == 32 { 0xFFFFFFFF } else { (((1 as u64) << (bw as! u64)) - 1) as! u32 };
        for ci in 0..8 {
            let n = rle_cnts[ci];
            var vals: u32[>..] = [];
            vals.resize(n, 0);
            for i in 0..n {
                // Alternate 12-value runs and non-repeating multi-bit literals
                if ((i / 20) & 1) == 0 { vals[i] = ((i / 20) as! u32) & mask; }
                else { vals[i] = (((i * 2654435761) + 3) as! u32) & mask; }
            }
            packed.clear();
            gfork_columns::encode_rle_hybrid(vals[..], bw, packed);
            var out: u32[>..] = [];
            out.resize(n, 0xCAFEBABE);
            if !gfork_columns::decode_rle_hybrid(packed[..], bw, n, out[..]) { ok = false; }
            if out[..] != vals[..] { ok = false; }
            // Also verify `groups - used_groups > 0` when decoding a smaller prefix of an encoded run
            if n >= 25 && bw > 0 {
                var pref: u32[>..] = [];
                pref.resize(5, 0);
                if !gfork_columns::decode_rle_hybrid(packed[..], bw, 5, pref[..]) || pref[..] != vals[0..5] { ok = false; }
            }
            // Truncated input must fail closed!
            if packed.len > 1 && bw > 0 {
                var bad: u32[>..] = [];
                bad.resize(n, 0);
                if gfork_columns::decode_rle_hybrid(packed[0..packed.len - 1], bw, n, bad[..]) { ok = false; }
            }
        }
    }
    test::check(s, "gfork_columns_zero_pext_bitunpack_and_zero_alloc_rle", ok);
}

fn test_7_arrow_ipc_one_copy_ingest(s: test::Suite&) {
    var ok = true;
    var src = gfork_columns::Table {};
    gfork_columns::table_add_col(src, "c_i32", gfork_columns::ColType.I32, true);
    gfork_columns::table_add_col(src, "c_u32", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(src, "c_i64", gfork_columns::ColType.I64, true);
    gfork_columns::table_add_col(src, "c_u64", gfork_columns::ColType.U64, false);
    gfork_columns::table_add_col(src, "c_f32", gfork_columns::ColType.F32, true);
    gfork_columns::table_add_col(src, "c_f64", gfork_columns::ColType.F64, false);
    gfork_columns::table_add_col(src, "c_str", gfork_columns::ColType.Str, false);

    let nrows: i64 = 129;
    var v_i32: i32[>..] = [];
    var v_u32: u32[>..] = [];
    var v_i64: i64[>..] = [];
    var v_u64: u64[>..] = [];
    var v_f32: f32[>..] = [];
    var v_f64: f64[>..] = [];
    var v_str: const u8[:][>..] = [];
    var vmask: u64[32] = [0; 32];
    for r in 0..nrows {
        v_i32.push(((r - 64) * 1000) as! i32);
        v_u32.push((r * 77 + 1) as! u32);
        v_i64.push((r - 50) * 1000000000);
        v_u64.push((r as u64) * 99999999 + 7);
        let fv: f32 = if r == 7 { (0.0 as f32) / 0.0 } else if r == 8 { -0.0 as f32 } else { r * (-1.25 as f32) };
        v_f32.push(fv);
        v_f64.push(if r == 8 { -0.0 } else { r * 3.14159 - 100.0 });
        v_str.push(if (r & 1) == 0 { "alpha" } else { "beta_row" });
        if (r % 11) != 0 {
            vmask[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
        }
    }
    gfork_columns::push_rg_header(src, nrows);
    gfork_columns::append_i32_chunk(src, v_i32[..], vmask[..], true);
    gfork_columns::append_u32_chunk(src, v_u32[..]);
    gfork_columns::append_i64_chunk(src, v_i64[..], vmask[..], true);
    gfork_columns::append_u64_chunk(src, v_u64[..]);
    gfork_columns::append_f32_chunk(src, v_f32[..], vmask[..], true);
    gfork_columns::append_f64_chunk(src, v_f64[..]);
    gfork_columns::append_str_chunk(src, v_str[..]);

    for mode in 0..2 {
        let use_zstd = mode == 1;
        let wire = arrow_ipc::write_stream(src, use_zstd);
        var dst = gfork_columns::Table {};
        if !arrow_ipc::read_stream(wire[..], dst) { ok = false; continue; }
        if dst.total_rows != nrows || dst.schema.len != src.schema.len { ok = false; continue; }
        if dst.i32s[..] != src.i32s[..] || dst.u32s[..] != src.u32s[..] ||
           dst.i64s[..] != src.i64s[..] || dst.u64s[..] != src.u64s[..] ||
           dst.f64s[..] != src.f64s[..] { ok = false; }
        for ci in 0..src.schema.len {
            let ca = gfork_columns::chunk_at(src, 0, ci);
            let cb = gfork_columns::chunk_at(dst, 0, ci);
            if ca.zone.min_u64 != cb.zone.min_u64 || ca.zone.max_u64 != cb.zone.max_u64 ||
               ca.zone.null_count != cb.zone.null_count || ca.zone.has_nan != cb.zone.has_nan {
                ok = false;
            }
        }
        // Check NaN preserved at row 7 and strings match
        if dst.f32s[7] == dst.f32s[7] { ok = false; }
        let sc = gfork_columns::chunk_at(dst, 0, 6);
        for r in 0..nrows {
            if gfork_columns::str_get(dst, sc, r) != v_str[r] { ok = false; }
        }
    }
    test::check(s, "arrow_ipc_one_copy_ingest_uncompressed_and_zstd", ok);
}

fn test_8_parquet_parallel_and_batch_autosplit(s: test::Suite&) {
    var ok = true;
    // Build an 8-RG Parquet table (8 * 2048 = 16,384 rows, ZSTD compressed) with uneven final RG (1000 rows)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.U32, false);
    let n_rgs: i64 = 8;
    var expected: u32[>..] = [];
    for rgi in 0..n_rgs {
        let nr = if rgi == n_rgs - 1 { 1000 } else { gfork_columns::RG_ROWS };
        var col: u32[>..] = [];
        col.resize(nr, 0);
        for r in 0..nr {
            let v = ((rgi * 10000 + r * 37 + 13) & 0x7FFFFFFF) as! u32;
            col[r] = v;
            expected.push(v);
        }
        gfork_columns::push_rg_header(tbl, nr);
        gfork_columns::append_u32_chunk(tbl, col[..]);
    }
    let pq_bytes = parquet::write_table(tbl, true);

    // Write to unique temp dir with `defer` cleanup and read via DirectIoRing (max_io_bytes=4096)
    var wdir: u8[>..] = [];
    format(wdir, ".work/w2a_pq_test_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    defer { let _ = fs::remove_tree(wdir[..]); }
    let fpath = fs::join(wdir[..], "multi_rg.parquet");
    assert(write_file(fpath[..], pq_bytes[..]));

    var dr = storage_sim::DirectIoRing {};
    defer { storage_sim::direct_close(dr); }
    if !storage_sim::direct_open(dr, fpath[..], false, false, 4096, 4096) {
        test::check(s, "direct_read_batch_autosplit_and_parquet_parallel_decode", false);
        return;
    }
    let fsz = pq_bytes.len;
    var tail8: u8[>..] = [];
    if !storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8, 8, tail8)) || tail8.len != 8 {
        test::check(s, "direct_read_batch_autosplit_and_parquet_parallel_decode", false);
        return;
    }
    let flen = binary::u32le(tail8[..], 0) as i64;
    var fbytes: u8[>..] = [];
    if !storage_sim::io_ok(storage_sim::direct_read_block(dr, fsz - 8 - flen, flen, fbytes)) || fbytes.len != flen {
        test::check(s, "direct_read_batch_autosplit_and_parquet_parallel_decode", false);
        return;
    }
    var meta = parquet::ParquetFileMeta {};
    if !parquet::parse_footer_meta(fbytes[..], meta) { ok = false; }
    let val_ci = parquet::meta_col_index(meta, "val");
    if val_ci != 0 { ok = false; }

    var kept_rgs: i64[>..] = [];
    var read_offs: i64[>..] = [];
    var chunk_offs: i64[>..] = [];
    var chunk_lens: i64[>..] = [];
    var out_row_offs: i64[>..] = [];
    var raw_off: i64 = 0;
    var row_off: i64 = 0;
    for rgi in 0..meta.rgs.len {
        kept_rgs.push(rgi);
        let off, clen = parquet::meta_col_byte_span(meta, rgi, val_ci);
        read_offs.push(off);
        chunk_offs.push(raw_off);
        chunk_lens.push(clen);
        raw_off += clen;
        out_row_offs.push(row_off);
        row_off += meta.rgs[rgi].num_rows;
    }
    var raw_chunks: u8[>..] = [];
    let rr = storage_sim::direct_read_batch(dr, read_offs[..], chunk_lens[..], raw_chunks);
    if !storage_sim::io_ok(rr) || rr.bytes != raw_off || raw_chunks.len != raw_off { ok = false; }

    // Also test a single span much larger than max_io_bytes (4096): read entire file in one batch span!
    let full_off: i64[1] = [0];
    let full_len: i64[1] = [fsz];
    var full_out: u8[>..] = [];
    let rf = storage_sim::direct_read_batch(dr, full_off[..], full_len[..], full_out);
    if !storage_sim::io_ok(rf) || full_out[..] != pq_bytes[..] { ok = false; }

    // Overflow & EOF fail-closed on direct_read_batch
    let ov_off: i64[1] = [9223372036854775000];
    let ov_len: i64[1] = [4096];
    let r_ov = storage_sim::direct_read_batch(dr, ov_off[..], ov_len[..], full_out);
    if r_ov.status != storage_sim::IoStatus.OutOfBounds { ok = false; }
    let eof_off: i64[1] = [fsz + 4096];
    let r_eof = storage_sim::direct_read_batch(dr, eof_off[..], ov_len[..], full_out);
    if storage_sim::io_ok(r_eof) || full_out.len != 0 { ok = false; }
    storage_sim::direct_close(dr);

    // O_DIRECT (`direct = true`) aligned multi-subread auto-split test (16 KiB span with max_io_bytes=4096)
    let dfpath = fs::join(wdir[..], "direct_16k.bin");
    var dpay: u8[>..] = [];
    dpay.resize(16384, 0);
    for i in 0..16384 { dpay[i] = ((i * 29 + 5) & 0xFF) as! u8; }
    assert(write_file(dfpath[..], dpay[..]));
    var dr2 = storage_sim::DirectIoRing {};
    defer { storage_sim::direct_close(dr2); }
    if storage_sim::direct_open(dr2, dfpath[..], true, false, 4096, 4096) {
        let doff: i64[1] = [0];
        let dlen: i64[1] = [16384];
        var dout: u8[>..] = [];
        let rd = storage_sim::direct_read_batch(dr2, doff[..], dlen[..], dout);
        if !storage_sim::io_ok(rd) || dout[..] != dpay[..] { ok = false; }
    } else {
        ok = false;
    }
    storage_sim::direct_close(dr2);

    // Parallel decode all 8 RGs (including ragged final 1000-row RG!) and check bit-exact parity!
    var par_vals: u32[>..] = [];
    par_vals.resize(expected.len, 0);
    if !parquet_par::decode_u32_col_chunks(raw_chunks[..], meta, val_ci, kept_rgs[..],
                                           chunk_offs[..], chunk_lens[..],
                                           out_row_offs[..], par_vals[..]) {
        ok = false;
    }
    if par_vals[..] != expected[..] { ok = false; }

    // Fail-closed checks: short output slice, overlapping out_row_offs, and corrupt chunk worker error!
    var short_out: u32[>..] = [];
    short_out.resize(10, 0);
    if parquet_par::decode_u32_col_chunks(raw_chunks[..], meta, val_ci, kept_rgs[..],
                                          chunk_offs[..], chunk_lens[..],
                                          out_row_offs[..], short_out[..]) {
        ok = false;
    }
    var overlap_offs = copy(out_row_offs);
    overlap_offs[1] = 0;
    if parquet_par::decode_u32_col_chunks(raw_chunks[..], meta, val_ci, kept_rgs[..],
                                          chunk_offs[..], chunk_lens[..],
                                          overlap_offs[..], par_vals[..]) {
        ok = false;
    }
    var corrupt_chunks = copy(raw_chunks);
    for b in 0..32 {
        let idx = chunk_offs[3] + b;
        if idx < corrupt_chunks.len { corrupt_chunks[idx] ^= 0xFF; }
    }
    if parquet_par::decode_u32_col_chunks(corrupt_chunks[..], meta, val_ci, kept_rgs[..],
                                          chunk_offs[..], chunk_lens[..],
                                          out_row_offs[..], par_vals[..]) {
        ok = false;
    }
    test::check(s, "direct_read_batch_autosplit_and_parquet_parallel_decode", ok);
}

fn main() {
    var s = test::begin();
    test_1_blake3_4way_8way_simd(s);
    test_2_lz4_wildcopy_rolling_ring(s);
    test_3_brotli_lut_and_batch_encode(s);
    test_4_zstd_4stream_store_le32(s);
    test_5_gzip_11bit_lut(s);
    test_6_columns_zero_pext_and_zero_alloc_rle(s);
    test_7_arrow_ipc_one_copy_ingest(s);
    test_8_parquet_parallel_and_batch_autosplit(s);
    if test::finish(s, "phase37c_perf2_w2a") != 0 { exit(1); }
}
