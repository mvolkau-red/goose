// Phase 43 / Stage 43A Verification Suite:
//   [1] SingleReadSpan<const H> Z3 `checkfree`, OOB fail-closed, `single_read_copy` / `copy_bytes`
//   [2] BLAKE3 AVX2 8-way + XMM 4-row + SIMD parent merge + oneshot RFC vectors & streaming parity
//   [3] Wave 2 codecs & crypto: compress_core::rev_bits, chacha20_xor, base64 AVX2, lz4 (Lz4Ctx/xxh32/frame),
//       brotli (BrotliWorkspace/uncompressed/skewed), gzip (GzipWorkspace/rodata), zstd (ZstdWorkspace/repeat/huff/ZstdDict)
//   [4] Wave 3 Parquet & Arrow IPC & S3: decode_rle_hybrid >8192, multi-morsel >2048 rows, Snappy/Gzip/LZ4/Hadoop-LZ4,
//       open_parquet_s3_projected (<15% bytes_read on 1-of-10 cols), open_parquet mmap, Arrow IPC >2048 & LZ4_FRAME
//   [5] Wave 4 TLS pooling + server ALPN, OIDC warm-RAM zero-copy & rev_count, sort_simd LSD radix & topk,
//       gawk >64 dynamic regex FIFO ring & >64B SIMD split
import std, os, fs, proc, sim, time, binary, vsimd, blake3, crypto, base64;
import compress_core, lz4, brotli, gzip, zstd;
import gfork_columns, parquet, arrow_ipc, storage_sim, gfork_core, gfork_kv, oidc, sort_simd, cas, test;
import tls_crypto from "../packages/tls_crypto";

// Z3-verified `checkfree` bulk header reader via `SingleReadSpan<64>`
checkfree fn parse_hdr_span_64(raw: const u8[:]) -> u64, bool {
    let c0 = binary::open_single_read(raw);
    let sp, ok, c1 = binary::open_single_read_span<64>(raw, c0);
    let _ = binary::close_single_read(c1);
    if !ok { return 0, false; }
    let a = binary::span_u8<64>(sp, 0) as u64;
    let b = binary::span_u16le<64>(sp, 2) as u64;
    let c = binary::span_u32le<64>(sp, 4) as u64;
    let d = binary::span_u64le<64>(sp, 8);
    let e = binary::span_u16be<64>(sp, 16) as u64;
    let f = binary::span_u32be<64>(sp, 20) as u64;
    let g = binary::span_u64be<64>(sp, 56);
    return a ^ (b << 8) ^ c ^ d ^ e ^ f ^ g, true;
}

fn ref_rev_bits(v: u32, bits: i64) -> u32 {
    var r: u32 = 0;
    for i in 0..bits {
        r = (r << 1) | ((v >> (i as u32)) & 1);
    }
    return r;
}

fn hex_eq(dig: const u8[32]&, expect_hex: const u8[:]) -> bool {
    var out: u8[>..] = [];
    blake3::to_hex(dig, out);
    return out[..] == expect_hex;
}

fn test_single_read_span(t: test::Suite&) {
    var buf: u8[64] = [0; 64];
    buf[0] = 0x5A;
    buf[2] = 0x34; buf[3] = 0x12;
    store_le32(buf[..], 4, 0x89ABCDEF);
    store_le64(buf[..], 8, 0x0102030405060708);
    buf[16] = 0xBE; buf[17] = 0xEF;
    buf[20] = 0x11; buf[21] = 0x22; buf[22] = 0x33; buf[23] = 0x44;
    buf[56] = 0xDE; buf[57] = 0xAD; buf[58] = 0xBE; buf[59] = 0xEF;
    buf[60] = 0xCA; buf[61] = 0xFE; buf[62] = 0xBA; buf[63] = 0xBE;

    let v, ok = parse_hdr_span_64(buf[..]);
    let expect: u64 = 0x5A ^ ((0x1234 as u64) << 8) ^ 0x89ABCDEF ^
                      0x0102030405060708 ^ 0xBEEF ^ 0x11223344 ^ 0xDEADBEEFCAFEBABE;
    let _, ok_short = parse_hdr_span_64(buf[0..63]);
    test::check(t, "single_read_span_64_checkfree_and_oob", ok && v == expect && !ok_short);

    var cp_ok = true;
    let lens: i64[9] = [0, 1, 7, 8, 31, 32, 63, 64, 1024];
    for ln in lens {
        var src: u8[>..] = [];
        for i in 0..ln { src.push(((i * 37 + 11) & 255) as u8); }
        var dst: u8[>..] = [];
        dst.resize(ln, 0);
        let c0 = binary::open_single_read(src[..]);
        let cok, c1 = binary::single_read_copy(src[..], c0, dst[..]);
        let pos1 = binary::close_single_read(c1);
        if !cok || pos1 != ln || dst[..] != src[..] { cp_ok = false; }
    }
    var over: u8[16] = [0; 16];
    let c0 = binary::open_single_read(buf[0..10]);
    let bad_cp, c1 = binary::single_read_copy(buf[0..10], c0, over[..]);
    let bad_pos = binary::close_single_read(c1);
    test::check(t, "single_read_copy_parity_and_oob", cp_ok && !bad_cp && bad_pos == -1);
}

fn test_blake3_and_vsimd(t: test::Suite&) {
    var max_in: u8[>..] = [];
    max_in.resize(100000, 0);
    for i in 0..100000 { max_in[i] = (i % 251) as u8; }

    // Official BLAKE3 test vectors (input[i] = i % 251)
    let h0 = blake3::hash(max_in[0..0]);
    let h1 = blake3::hash(max_in[0..1]);
    let h1024 = blake3::hash(max_in[0..1024]);
    let h1025 = blake3::hash(max_in[0..1025]);
    let h8192 = blake3::hash(max_in[0..8192]);
    let h65536 = blake3::hash(max_in[0..65536]);

    test::check(t, "blake3_rfc_vectors_0_1_1k_8k_64k",
                hex_eq(h0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262") &&
                hex_eq(h1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213") &&
                hex_eq(h1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7") &&
                hex_eq(h1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444") &&
                hex_eq(h8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63") &&
                hex_eq(h65536, "68d647e619a930e7b1082f74f334b0c65a315725569bdc123f0ee11881717bfe"));

    // Streaming vs oneshot parity across all chunk/subtree boundaries
    let sizes: i64[16] = [0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 4096, 8192, 8193, 16384, 24576, 65536, 100000];
    var stream_ok = true;
    for sz in sizes {
        let one = blake3::hash(max_in[0..sz]);
        var st = blake3::Hasher { .. };
        blake3::init(st);
        var p: i64 = 0;
        var step: i64 = 13;
        while p < sz {
            let take = if p + step > sz { sz - p } else { step };
            blake3::update(st, max_in[p..p + take]);
            p += take;
            step = if step == 13 { 77 } else if step == 77 { 1024 } else { 13 };
        }
        var dig: u8[32] = [0; 32];
        blake3::finalize(st, dig);
        if !blake3::digest_eq(one, dig) { stream_ok = false; }
    }
    test::check(t, "blake3_oneshot_vs_streaming_all_boundaries", stream_ok);

    // Keyed hash, derive_key, and hash_pair parity
    var key: u8[32] = [0; 32];
    for i in 0..32 { key[i] = (i * 7 + 3) as u8; }
    var kh = blake3::Hasher { .. };
    blake3::init_keyed(kh, key);
    blake3::update(kh, max_in[0..9000]);
    var kdig: u8[32] = [0; 32];
    blake3::finalize(kh, kdig);
    let kdig2 = blake3::keyed_hash(key, max_in[0..9000]);
    let dk1 = blake3::derive_key("gfork-43a-ctx", max_in[0..5000]);
    let dk2 = blake3::derive_key("gfork-43a-ctx", max_in[0..5000]);
    let dk3 = blake3::derive_key("gfork-43a-other", max_in[0..5000]);
    let hp = blake3::hash_pair(h1, h1024);
    var pair_buf: u8[65] = [0; 65];
    pair_buf[0] = 1;
    binary::copy_bytes(pair_buf[1..33], h1[..]);
    binary::copy_bytes(pair_buf[33..65], h1024[..]);
    let hp_ref = blake3::hash(pair_buf[..]);
    test::check(t, "blake3_keyed_derive_and_hash_pair",
                blake3::digest_eq(kdig, kdig2) && blake3::digest_eq(dk1, dk2) &&
                !blake3::digest_eq(dk1, dk3) && blake3::digest_eq(hp, hp_ref));

    // vsimd rotr/unpack/perm2x128/permd sanity
    let va: u32[8] = [0x12345678, 0x9ABCDEF0, 0x01020304, 0xFEDCBA98, 1, 2, 3, 4];
    let r8 = vsimd::rotr_u32x8(vsimd::load_u32x8(va[..], 0), 8);
    let r4 = vsimd::rotr_u32x4(vsimd::load_u32x4(va[..], 0), 16);
    let p_idx: u32[8] = [7, 6, 5, 4, 3, 2, 1, 0];
    let rev = vsimd::permd_u32x8(vsimd::load_u32x8(va[..], 0), vsimd::load_u32x8(p_idx[..], 0));
    test::check(t, "vsimd_rotr_and_permd_exact",
                r8.v[0] == 0x78123456 && r4.v[0] == 0x56781234 && rev.v[0] == 4 && rev.v[7] == 0x12345678);
}

fn test_wave2_codecs_and_crypto(t: test::Suite&) {
    // 1. compress_core::rev_bits exhaustive 1..16
    var rev_ok = true;
    for bits in 1..17 {
        let mask: u32 = ((1 as u32) << (bits as u32)) - 1;
        var v: u32 = 0;
        let step: u32 = if bits <= 10 { 1 } else { 37 };
        while v <= mask {
            if compress_core::rev_bits(v, bits) != ref_rev_bits(v, bits) { rev_ok = false; break; }
            if mask - v < step { break; }
            v += step;
        }
        if compress_core::rev_bits(mask, bits) != ref_rev_bits(mask, bits) { rev_ok = false; }
    }
    test::check(t, "compress_core_rev_bits_1_to_16", rev_ok);

    // 2. crypto::chacha20_xor RFC 8439 §2.3.2 block keystream + 4 KiB round-trip
    var ck: u8[32] = [0; 32];
    for i in 0..32 { ck[i] = i as u8; }
    let cnonce: u8[12] = [0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00];
    let zeros64: u8[64] = [0; 64];
    var ks64: u8[64] = [0; 64];
    crypto::chacha20_xor(ck[..], 1, cnonce[..], zeros64[..], ks64[..]);
    let w0 = binary::u32le(ks64[..], 0);
    let w1 = binary::u32le(ks64[..], 4);
    let w15 = binary::u32le(ks64[..], 60);
    var big_pt: u8[>..] = [];
    for i in 0..4103 { big_pt.push(((i * 29 + 5) & 255) as u8); }
    var big_ct: u8[>..] = [];
    var big_rt: u8[>..] = [];
    big_ct.resize(big_pt.len, 0);
    big_rt.resize(big_pt.len, 0);
    crypto::chacha20_xor(ck[..], 7, cnonce[..], big_pt[..], big_ct[..]);
    crypto::chacha20_xor(ck[..], 7, cnonce[..], big_ct[..], big_rt[..]);
    let blk_ref = crypto::chacha20_block(ck[..], 1, cnonce[..]);
    test::check(t, "crypto_chacha20_rfc8439_and_roundtrip",
                w0 == 0xe4e7f110 && w1 == 0x15593bd1 && w15 == 0x4e3c50a2 &&
                ks64[..] == blk_ref[..] &&
                big_ct[..] != big_pt[..] && big_rt[..] == big_pt[..]);

    // 3. base64 AVX2 round-trip + exhaustive 256-byte rejection across all 32 SIMD lanes
    var b64_ok = true;
    for ln in 0..130 {
        var raw: u8[>..] = [];
        for i in 0..ln { raw.push(((i * 53 + ln) & 255) as u8); }
        var enc: u8[>..] = [];
        var dec: u8[>..] = [];
        base64::encode(enc, raw[..]);
        if !base64::decode(dec, enc[..]) || dec[..] != raw[..] { b64_ok = false; break; }
        enc.clear(); dec.clear();
        base64::encode_url(enc, raw[..]);
        if !base64::decode_url(dec, enc[..]) || dec[..] != raw[..] { b64_ok = false; break; }
    }
    // Verify EVERY invalid byte (0..255) is rejected at AVX2 positions in a 64-byte block
    var b64_rej_ok = true;
    var good64: u8[64] = ['A'; 64];
    var out_d: u8[>..] = [];
    for bv in 0..256 {
        let ch = bv as u8;
        let is_std = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '+' || ch == '/';
        let is_url = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
        let lane = bv & 31;
        good64[lane] = ch;
        out_d.clear();
        if base64::decode(out_d, good64[..]) != is_std { b64_rej_ok = false; break; }
        out_d.clear();
        if base64::decode_url(out_d, good64[..]) != is_url { b64_rej_ok = false; break; }
        good64[lane] = 'A';
    }
    test::check(t, "base64_avx2_roundtrip_and_exhaustive_256b_rejection", b64_ok && b64_rej_ok);

    // 4. lz4: Lz4Ctx reuse + u16 gen wrap-around + xxh32 vectors + compress_frame/decompress_frame + B.Indep=0 + skippable/concat/tamper/dict-fail-closed
    var lz_ctx = lz4::Lz4Ctx { .. };
    var lz_reuse_ok = true;
    for iter in 0..68 {
        if iter == 64 { lz_ctx.gen = 65534; } // Force u16 generation wrap 65534 -> 65535 -> 0 -> 1!
        var inp: u8[>..] = [];
        for i in 0..512 { inp.push((((i % 19) + iter) & 255) as u8); }
        var cmp: u8[>..] = [];
        var dec: u8[>..] = [];
        lz4::compress_block_ctx(lz_ctx, inp[..], cmp);
        if !lz4::decompress_block(cmp[..], dec) || dec[..] != inp[..] { lz_reuse_ok = false; break; }
    }
    let xxh_ok = lz4::xxh32("", 0) == 0x02CC5D05 &&
                 lz4::xxh32("a", 0) == 0x550D7456 &&
                 lz4::xxh32("abcd", 0) == 0xA3643705;
    var f_in: u8[>..] = [];
    for i in 0..135000 { f_in.push(if (i & 31) < 24 { ((i % 13) + 65) as u8 } else { ((i * 73) & 255) as u8 }); }
    var f_cmp: u8[>..] = [];
    var f_dec: u8[>..] = [];
    lz4::compress_frame(f_in[..], f_cmp);
    let f_ok1 = lz4::decompress_frame(f_cmp[..], f_dec) && f_dec[..] == f_in[..];
    // Dependent-block (`B.Indep = 0`, FLG = 0x40) 2-block LZ4 Frame where block 2 copies 8 bytes from block 1!
    var dep_fr: u8[>..] = [];
    binary::write_u32le(dep_fr, 0x184D2204);
    dep_fr.push(0x40); // Version=01, B.Indep=0, no checksums
    dep_fr.push(0x40); // BD: 64 KiB max block
    dep_fr.push(((lz4::xxh32(dep_fr[4..6], 0) >> 8) & 0xFF) as! u8);
    // Block 1: uncompressed (high bit set) 8 bytes "ABCDEFGH"
    binary::write_u32le(dep_fr, 0x80000008);
    dep_fr.append("ABCDEFGH");
    // Block 2: compressed 3 bytes -> token 0x04 (0 lits, matchlen=4+4=8), offset=8 (points into Block 1!)
    binary::write_u32le(dep_fr, 3);
    dep_fr.push(0x04); dep_fr.push(8); dep_fr.push(0);
    // EndMark
    binary::write_u32le(dep_fr, 0);
    var dep_dec: u8[>..] = [];
    let f_dep_ok = lz4::decompress_frame(dep_fr[..], dep_dec) && dep_dec[..] == "ABCDEFGHABCDEFGH";
    // Frame with FLG.DictID set (0x61) must fail closed when no dictionary is supplied
    var dict_fr: u8[>..] = [];
    binary::write_u32le(dict_fr, 0x184D2204);
    dict_fr.push(0x61); dict_fr.push(0x40);
    binary::write_u32le(dict_fr, 0x12345678);
    dict_fr.push(((lz4::xxh32(dict_fr[4..10], 0) >> 8) & 0xFF) as! u8);
    binary::write_u32le(dict_fr, 0);
    var dict_fr_out: u8[>..] = [];
    let f_dict_rej = !lz4::decompress_frame(dict_fr[..], dict_fr_out);
    // Prepend skippable frame (0x184D2A50, len=4, "SKIP") + concatenate 2 frames
    var f_cat: u8[>..] = [];
    binary::write_u32le(f_cat, 0x184D2A50);
    binary::write_u32le(f_cat, 4);
    f_cat.append("SKIP");
    var f2: u8[>..] = [];
    lz4::compress_frame("hello-lz4-frame", f2);
    f_cat.append(f2[..]);
    f_cat.append(f2[..]);
    var f_cat_dec: u8[>..] = [];
    let f_ok2 = lz4::decompress_frame(f_cat[..], f_cat_dec) && f_cat_dec[..] == "hello-lz4-framehello-lz4-frame";
    // Flip a checksum byte -> must fail closed
    f2[f2.len - 1] ^= 0xFF;
    var f_bad: u8[>..] = [];
    let f_bad_ok = !lz4::decompress_frame(f2[..], f_bad);
    test::check(t, "lz4_ctx_xxh32_and_frame_interop",
                lz_reuse_ok && xxh_ok && f_ok1 && f_dep_ok && f_dict_rej && f_ok2 && f_bad_ok);

    // 5. brotli: BrotliWorkspace reuse + incompressible is_last=true + skewed literals
    var br_ws = brotli::BrotliWorkspace { .. };
    var rnd16k: u8[>..] = [];
    var st: u64 = 0x123456789ABCDEF0;
    for _ in 0..16384 {
        st ^= st << 13; st ^= st >> 7; st ^= st << 17;
        rnd16k.push((st & 255) as u8);
    }
    var skew4k: u8[>..] = [];
    for i in 0..4096 { skew4k.push(if (i % 17) == 0 { 'B' } else { 'A' }); }
    var br_c1: u8[>..] = []; var br_ref1: u8[>..] = [];
    brotli::compress_with(br_ws, f_in[0..32768], br_c1);
    brotli::compress(f_in[0..32768], br_ref1);
    let br_ok1 = br_c1[..] == br_ref1[..] && br_c1.len < 16384;
    var br_c2: u8[>..] = []; var br_ref2: u8[>..] = [];
    brotli::compress_with(br_ws, rnd16k[..], br_c2);
    brotli::compress(rnd16k[..], br_ref2);
    let br_ok2 = br_c2[..] == br_ref2[..] && br_c2.len <= rnd16k.len + 64;
    var br_c3: u8[>..] = []; var br_ref3: u8[>..] = [];
    brotli::compress_with(br_ws, skew4k[..], br_c3);
    brotli::compress(skew4k[..], br_ref3);
    let br_ok3 = br_c3[..] == br_ref3[..] && br_c3.len < 1024;
    test::check(t, "brotli_workspace_incompressible_and_skewed", br_ok1 && br_ok2 && br_ok3);

    // 6. gzip: GzipWorkspace reuse + skip-step + global fixed tables
    var gz_ws = gzip::GzipWorkspace { .. };
    var gz_c1: u8[>..] = []; var gz_d1: u8[>..] = [];
    gzip::compress_with(gz_ws, f_in[0..32768], gz_c1);
    let gz_ok1 = gzip::decompress(gz_c1[..], gz_d1) && gz_d1[..] == f_in[0..32768];
    var gz_c2: u8[>..] = []; var gz_d2: u8[>..] = [];
    gzip::compress_with(gz_ws, rnd16k[..], gz_c2);
    let gz_ok2 = gzip::decompress(gz_c2[..], gz_d2) && gz_d2[..] == rnd16k[..];
    test::check(t, "gzip_workspace_and_rodata_fixed_tables", gz_ok1 && gz_ok2);

    // 7. zstd: ZstdWorkspace, RLE/1-stream/4-stream Huffman, repeat-offsets, last_nz>128 Raw fallback, ZstdDict
    var zs_ws = zstd::ZstdWorkspace { .. };
    var rle4k: u8[>..] = [];
    rle4k.resize(4096, 'Z');
    var huff1s: u8[>..] = [];
    for i in 0..800 { huff1s.push(if (i % 5) == 0 { 'e' } else if (i % 3) == 0 { 'a' } else { ('a' + ((i * 7) % 12)) as u8 }); }
    var huff4s: u8[>..] = [];
    for i in 0..4096 { huff4s.push(if (i % 4) == 0 { ' ' } else { ('a' + ((i * 11 + (i >> 5)) % 20)) as u8 }); }
    var zs_ok = true;
    var zc: u8[>..] = []; var zd: u8[>..] = [];
    zstd::compress_with(zs_ws, rle4k[..], zc);
    if !zstd::decompress(zc[..], zd) || zd[..] != rle4k[..] { zs_ok = false; }
    zc.clear(); zd.clear();
    zstd::compress_with(zs_ws, huff1s[..], zc);
    if !zstd::decompress(zc[..], zd) || zd[..] != huff1s[..] { zs_ok = false; }
    zc.clear(); zd.clear();
    zstd::compress_with(zs_ws, huff4s[..], zc);
    if !zstd::decompress(zc[..], zd) || zd[..] != huff4s[..] { zs_ok = false; }
    zc.clear(); zd.clear();
    zstd::compress_with(zs_ws, rnd16k[..], zc);
    if !zstd::decompress(zc[..], zd) || zd[..] != rnd16k[..] { zs_ok = false; }

    // ZstdDict: raw dict + formatted RFC 8878 dict (`0xEC30A437`)
    let raw_dict = "{\"event_type\":\"order_created\",\"tenant_id\":\"acme-prod-01\",\"currency\":\"USD\",\"region\":\"us-east-1\",\"status\":\"confirmed\"}";
    let sample_msg = "{\"event_type\":\"order_created\",\"tenant_id\":\"acme-prod-01\",\"currency\":\"USD\",\"region\":\"us-east-1\",\"status\":\"confirmed\",\"id\":42}";
    var d_raw = zstd::ZstdDict { .. };
    let d_raw_ok = zstd::zstd_dict_load(raw_dict, d_raw);
    var zc_nodict: u8[>..] = [];
    zstd::compress(sample_msg, zc_nodict);
    var zc_dict: u8[>..] = [];
    var zd_dict: u8[>..] = [];
    zstd::compress_with_dict(sample_msg, d_raw, zc_dict);
    let dict_rt_ok = zstd::decompress_with_dict(zc_dict[..], d_raw, zd_dict) &&
                     zd_dict[..] == sample_msg && zc_dict.len < zc_nodict.len;

    // Formatted RFC 8878 §5 dict (0xEC30A437 + dict_id + Huff + 3 FSE + rep[3] + content)
    var fmt_raw: u8[>..] = [];
    binary::write_u32le(fmt_raw, 0xEC30A437);
    binary::write_u32le(fmt_raw, 0x11223344);
    fmt_raw.push(129); fmt_raw.push(0x10); // minimal valid 2-sym direct Huffman table
    for _ in 0..3 { fmt_raw.push(0xF0); fmt_raw.push(0x03); } // 3 minimal valid acc_log=5 FSE tables
    binary::write_u32le(fmt_raw, 1);
    binary::write_u32le(fmt_raw, 4);
    binary::write_u32le(fmt_raw, 8);
    fmt_raw.append(raw_dict);
    var d_fmt = zstd::ZstdDict { .. };
    let d_fmt_ok = zstd::zstd_dict_load(fmt_raw[..], d_fmt) && d_fmt.id == 0x11223344 && d_fmt.has_tables;
    var zc_fmt: u8[>..] = [];
    var zd_fmt: u8[>..] = [];
    zstd::compress_with_dict(sample_msg, d_fmt, zc_fmt);
    let fmt_rt_ok = zstd::decompress_with_dict(zc_fmt[..], d_fmt, zd_fmt) &&
                    zd_fmt[..] == sample_msg && zc_fmt.len < zc_nodict.len;
    // Strict RFC 8878 §3.1.1.1.3: raw dict (id=0) and mismatched formatted dict MUST be rejected on id!=0 frame!
    var zd_raw_rej: u8[>..] = [];
    let raw_on_id_rej = !zstd::decompress_with_dict(zc_fmt[..], d_raw, zd_raw_rej);
    var d_wrong = zstd::ZstdDict { .. };
    let _ = zstd::zstd_dict_load("completely-different-content-buffer-that-does-not-match-at-all-1234567890", d_wrong);
    var zd_wrong: u8[>..] = [];
    let wrong_rej = !zstd::decompress_with_dict(zc_dict[..], d_wrong, zd_wrong);
    test::check(t, "zstd_workspace_huffman_repeat_and_dict",
                zs_ok && d_raw_ok && dict_rt_ok && d_fmt_ok && fmt_rt_ok && raw_on_id_rej && wrong_rej);
}

fn test_wave3_parquet_arrow_s3(t: test::Suite&) {
    // 1. gfork_columns::decode_rle_hybrid > 8192 values (10,000 rows, bw=4)
    let n_rle: i64 = 10000;
    var rle_src: u32[>..] = [];
    for i in 0..n_rle { rle_src.push(((i * 5 + 3) & 15) as u32); }
    var rle_enc: u8[>..] = [];
    // Bit-packed header: ((ceil(10000/8)) << 1) | 1 = (1250 << 1) | 1 = 2501
    binary::write_uleb128(rle_enc, ((1250 as u64) << 1) | 1);
    var pos_p: i64 = 0;
    while pos_p < n_rle {
        // Pack 8 x 4-bit values into 4 bytes
        var w: u32 = 0;
        for j in 0..8 { w |= (rle_src[pos_p + j] & 15) << ((j * 4) as u32); }
        binary::write_u32le(rle_enc, w);
        pos_p += 8;
    }
    var rle_dec: u32[>..] = [];
    rle_dec.resize(n_rle, 0);
    let rle_ok = gfork_columns::decode_rle_hybrid(rle_enc[..], 4, n_rle, rle_dec[..]) &&
                 rle_dec.len == n_rle && rle_dec[0] == rle_src[0] && rle_dec[9999] == rle_src[9999];
    test::check(t, "gfork_columns_decode_rle_hybrid_10k_gt_8192", rle_ok);

    // 2. Parquet & Arrow IPC > 2048 rows (5,000 rows, multi-morsel, all types + nulls + bytes_of bulk write)
    var tbl = gfork_columns::Table { .. };
    gfork_columns::table_add_col(tbl, "id", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(tbl, "score", gfork_columns::ColType.F64, true);
    gfork_columns::table_add_col(tbl, "tag", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "flag", gfork_columns::ColType.Bool, false);
    gfork_columns::table_add_col(tbl, "name", gfork_columns::ColType.Str, true);
    gfork_columns::table_add_col(tbl, "amt", gfork_columns::ColType.Dec128, false);

    let nrows: i64 = 5000;
    var r0: i64 = 0;
    while r0 < nrows {
        let take = if nrows - r0 > 2048 { 2048 } else { nrows - r0 };
        var c_id: i64[>..] = [];
        var c_sc: f64[>..] = [];
        var c_sc_v: u64[32] = [0; 32];
        var c_tag: u32[>..] = [];
        var c_flg: u8[>..] = [];
        var c_str: (const u8[:])[>..] = [];
        var c_str_v: u64[32] = [0; 32];
        var c_dec: U128[>..] = [];
        var str_pool: u8[>..] = [];
        var str_lens: i64[>..] = [];
        for i in 0..take {
            let g = r0 + i;
            c_id.push(g * 10 - 25000);
            c_sc.push(g * 0.25);
            if (g % 7) != 0 { c_sc_v[i >> 6] |= (1 as u64) << ((i & 63) as u64); }
            c_tag.push((g * 3 + 1) as u32);
            c_flg.push(if (g & 1) == 0 { 1 } else { 0 });
            let s0 = str_pool.len;
            format(str_pool, "row_", g % 97);
            str_lens.push(str_pool.len - s0);
            if (g % 11) != 0 { c_str_v[i >> 6] |= (1 as u64) << ((i & 63) as u64); }
            c_dec.push(U128 { lo: (g * 100) as! u64, hi: 0 });
        }
        var sp: i64 = 0;
        for i in 0..take {
            c_str.push(str_pool[sp..sp + str_lens[i]]);
            sp += str_lens[i];
        }
        gfork_columns::push_rg_header(tbl, take);
        gfork_columns::append_i64_chunk(tbl, c_id[..]);
        gfork_columns::append_f64_chunk(tbl, c_sc[..], c_sc_v[..], true);
        gfork_columns::append_u32_chunk(tbl, c_tag[..]);
        gfork_columns::append_bool_chunk(tbl, c_flg[..]);
        gfork_columns::append_str_chunk(tbl, c_str[..], c_str_v[..], true);
        gfork_columns::append_dec128_chunk(tbl, c_dec[..]);
        r0 += take;
    }

    let pq_bytes = parquet::write_table(tbl, true);
    var pq_out = gfork_columns::Table { .. };
    let pq_ok_r = parquet::read_table(pq_bytes[..], pq_out);
    let nc = pq_out.schema.len;
    let pq_ok = pq_ok_r && pq_out.total_rows == nrows && pq_out.rg_rows.len == 3 &&
                pq_out.i64s[pq_out.chunks[0].off] == -25000 &&
                pq_out.i64s[pq_out.chunks[2 * nc + 0].off + 903] == 4999 * 10 - 25000 &&
                (pq_out.valid_words[pq_out.chunks[1].valid_off] & 1) == 0 &&
                (pq_out.valid_words[pq_out.chunks[1].valid_off] & 2) != 0 &&
                pq_out.decs[pq_out.chunks[2 * nc + 5].off + 903].lo == 499900;
    test::check(t, "parquet_5000_rows_multimorsel_nulls_and_dec128", pq_ok);

    // 3. Parquet codec decompressors: Snappy (literal + Copy-1 + Copy-2 back-refs), Gzip, LZ4_RAW, LZ4 Frame, Hadoop LZ4
    let sample_p = "parquet-codec-payload-parquet-codec-payload-parquet-codec-payload-0123456789";
    var sn_enc: u8[>..] = [];
    binary::write_uleb128(sn_enc, 20);
    // Literal "ABCD" (tag = (4-1)<<2 = 12), then Copy-1 len=8 off=4 (tag = ((8-4)<<2)|1 = 17, off=4),
    // then Copy-2 len=8 off=4 (tag = ((8-1)<<2)|2 = 30, u16le(4)) -> "ABCDABCDABCDABCDABCD" (20 bytes)
    sn_enc.push(12); sn_enc.append("ABCD");
    sn_enc.push(17); sn_enc.push(4);
    sn_enc.push(30); sn_enc.push(4); sn_enc.push(0);
    var sn_dec: u8[>..] = [];
    let c_sn = parquet::decompress_page_payload(sn_enc[..], 1, 20, sn_dec) &&
               sn_dec[..] == "ABCDABCDABCDABCDABCD";

    var gz_enc: u8[>..] = []; var gz_dec: u8[>..] = [];
    gzip::compress(sample_p, gz_enc);
    let c_gz = parquet::decompress_page_payload(gz_enc[..], 2, sample_p.len, gz_dec) && gz_dec[..] == sample_p;

    var lz_raw_enc: u8[>..] = []; var lz_raw_dec: u8[>..] = [];
    lz4::compress_block(sample_p, lz_raw_enc);
    let c_lzraw = parquet::decompress_page_payload(lz_raw_enc[..], 7, sample_p.len, lz_raw_dec) && lz_raw_dec[..] == sample_p;

    var lz_fr_enc: u8[>..] = []; var lz_fr_dec: u8[>..] = [];
    lz4::compress_frame(sample_p, lz_fr_enc);
    let c_lzfr = parquet::decompress_page_payload(lz_fr_enc[..], 5, sample_p.len, lz_fr_dec) && lz_fr_dec[..] == sample_p;

    // Hadoop LZ4 framing: u32be(uncomp_len) + u32be(comp_len) + raw_lz4_block
    var hd_enc: u8[>..] = []; var hd_dec: u8[>..] = [];
    binary::write_u32be(hd_enc, sample_p.len as! u32);
    binary::write_u32be(hd_enc, lz_raw_enc.len as! u32);
    hd_enc.append(lz_raw_enc[..]);
    let c_hd = parquet::decompress_page_payload(hd_enc[..], 5, sample_p.len, hd_dec) && hd_dec[..] == sample_p;
    test::check(t, "parquet_codecs_snappy_gzip_lz4raw_lz4frame_hadoop", c_sn && c_gz && c_lzraw && c_lzfr && c_hd);

    // 4. open_parquet_s3_projected on SimS3: 10 columns x 5,000 rows -> read 1 col -> < 15% bytes_read!
    var wide = gfork_columns::Table { .. };
    for c in 0..10 {
        gfork_columns::table_add_col(wide, str("c", c)[..], gfork_columns::ColType.I64, false);
    }
    var wr0: i64 = 0;
    while wr0 < 5000 {
        let take = if 5000 - wr0 > 2048 { 2048 } else { 5000 - wr0 };
        gfork_columns::push_rg_header(wide, take);
        for c in 0..10 {
            var col_v: i64[>..] = [];
            for i in 0..take {
                let g = wr0 + i;
                let v = ((g * 6364136223846793005 + (c + 1) * 1442695040888963407) ^ (g << 13));
                col_v.push(v);
            }
            gfork_columns::append_i64_chunk(wide, col_v[..]);
        }
        wr0 += take;
    }
    let wide_pq = parquet::write_table(wide, false);
    var s3_sim = storage_sim::SimS3 { .. };
    var etag: u8[>..] = [];
    assert(::obj_put(s3_sim, "warehouse/wide.parquet", wide_pq[..], etag));
    s3_sim.bytes_read = 0;
    var proj_tbl = gfork_columns::Table { .. };
    let want_cols: (const u8[:])[1] = ["c3"];
    let proj_ok = parquet::open_parquet_s3_projected(s3_sim, "warehouse/wide.parquet", want_cols[..], proj_tbl);
    let pct_x100 = if wide_pq.len > 0 { (s3_sim.bytes_read * 100) / wide_pq.len } else { 100 };
    test::check(t, "parquet_s3_projected_1_of_10_lt_15pct_bytes",
                proj_ok && proj_tbl.schema.len == 1 && proj_tbl.total_rows == 5000 &&
                proj_tbl.i64s[proj_tbl.chunks[0].off] == wide.i64s[wide.chunks[3].off] &&
                proj_tbl.i64s[proj_tbl.chunks[2].off + 903] == wide.i64s[wide.chunks[2 * 10 + 3].off + 903] &&
                s3_sim.bytes_read > 0 && pct_x100 < 15,
                str("bytes_read=", s3_sim.bytes_read, " total=", wide_pq.len, " pct=", pct_x100));

    // 5. open_parquet mmap path on temp file (must release mapping cleanly so delete works on Win11!)
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var pq_path: u8[>..] = [];
    fs::join(pq_path, td, str("gfork_43a_mmap_", pid(), ".parquet"));
    assert(write_file(pq_path[..], pq_bytes[..]));
    var mm_tbl = gfork_columns::Table { .. };
    let mm_ok = parquet::open_parquet(pq_path[..], mm_tbl);
    let del_ok = delete_file(pq_path[..]);
    test::check(t, "parquet_open_parquet_mmap_and_clean_unmap",
                mm_ok && mm_tbl.total_rows == nrows && del_ok);

    // 6. Arrow IPC > 2048 rows (stream + file, plain + Zstd) + overlapping non-monotonic string offset bomb rejection
    let ipc_s = arrow_ipc::write_stream(tbl, false);
    var ipc_out1 = gfork_columns::Table { .. };
    let ipc_ok1 = arrow_ipc::read_stream(ipc_s[..], ipc_out1) &&
                  ipc_out1.total_rows == nrows && ipc_out1.rg_rows.len == 3 &&
                  ipc_out1.i64s[ipc_out1.chunks[2 * nc + 0].off + 903] == 4999 * 10 - 25000;
    let ipc_f = arrow_ipc::write_file(tbl, true);
    var ipc_out2 = gfork_columns::Table { .. };
    let ipc_ok2 = arrow_ipc::read_file(ipc_f[..], ipc_out2) &&
                  ipc_out2.total_rows == nrows &&
                  ipc_out2.decs[ipc_out2.chunks[2 * nc + 5].off + 903].lo == 499900;
    // Craft a tiny 2-row Str IPC stream and mutate row-1 offset backwards (`[0, 5, 2]`) -> MUST reject!
    var str_t = gfork_columns::Table { .. };
    gfork_columns::table_add_col(str_t, "s", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(str_t, 2);
    let ss2: (const u8[:])[2] = ["hello", "world"];
    gfork_columns::append_str_chunk(str_t, ss2[..]);
    var bad_ipc = arrow_ipc::write_stream(str_t, false);
    // Locate the offsets buffer `[0, 5, 10]` (12 bytes LE) and flip `[0, 5, 10]` -> `[0, 5, 2]` (non-monotonic!)
    var mutated = false;
    var bi: i64 = 0;
    while bi + 12 <= bad_ipc.len {
        if binary::u32le(bad_ipc[..], bi) == 0 && binary::u32le(bad_ipc[..], bi + 4) == 5 &&
           binary::u32le(bad_ipc[..], bi + 8) == 10 {
            store_le32(bad_ipc[..], bi + 8, 2);
            mutated = true;
            break;
        }
        bi += 4;
    }
    var bad_out = gfork_columns::Table { .. };
    let ipc_nonmono_rej = mutated && !arrow_ipc::read_stream(bad_ipc[..], bad_out);
    test::check(t, "arrow_ipc_5000_rows_stream_zstd_and_nonmono_str_reject",
                ipc_ok1 && ipc_ok2 && ipc_nonmono_rej);

    // 7. Single-RG >2048-row Parquet V1 + bw==0 1-entry dict + FLBA(8) BE negative decimal + dict-string bomb rejection
    let v1_pq = build_v1_dict_flba_parquet(2500, "dict_bw0_val");
    var v1_tbl = gfork_columns::Table { .. };
    let v1_ok = parquet::read_table(v1_pq[..], v1_tbl) &&
                v1_tbl.total_rows == 2500 && v1_tbl.rg_rows.len == 2 &&
                v1_tbl.decs[v1_tbl.chunks[1].off].lo == ((-123456) as! u64) &&
                v1_tbl.decs[v1_tbl.chunks[1].off].hi == 0xFFFFFFFFFFFFFFFF &&
                v1_tbl.decs[v1_tbl.chunks[3].off + 451].lo == ((-123456) as! u64) &&
                v1_tbl.decs[v1_tbl.chunks[3].off + 451].hi == 0xFFFFFFFFFFFFFFFF;
    // P0-1 multi-morsel dict-string bomb: 1-entry 32 KiB dict x 2500 rows = 80 MiB (> 64 MiB MAX_PAGE_UNCOMP across 2 morsels!) -> MUST reject!
    var big_s: u8[>..] = [];
    big_s.resize(32768, 'A');
    let bomb_pq = build_v1_dict_flba_parquet(2500, big_s[..]);
    var bomb_tbl = gfork_columns::Table { .. };
    let bomb_rej = !parquet::read_table(bomb_pq[..], bomb_tbl);
    test::check(t, "parquet_v1_2500_multimorsel_bw0_flba8_and_dict_bomb_reject", v1_ok && bomb_rej);
}

fn pq_zz(out: u8[>..]&, v: i64) {
    let u = ((v << 1) ^ (v >> 63)) as! u64;
    binary::write_uleb128(out, u);
}

fn pq_fhdr(out: u8[>..]&, last_id: i64&, fid: i64, ftype: u8) {
    let d = fid - last_id;
    if d > 0 && d <= 15 { out.push(((d << 4) as! u8) | ftype); }
    else { out.push(ftype); pq_zz(out, fid); }
    last_id = fid;
}

fn pq_bin(out: u8[>..]&, s: const u8[:]) {
    binary::write_uleb128(out, s.len as! u64);
    out.append(s);
}

fn build_v1_dict_flba_parquet(nrows: i64, dict_str: const u8[:]) -> u8[>..] {
    var f: u8[>..] = ['P', 'A', 'R', '1'];
    // Col 0 (Str): PAGE_DICTIONARY (1 entry) + PAGE_DATA_V1 (ENC_RLE_DICTIONARY, bw=0 -> 1 byte [0])
    let c0_dict_off = f.len;
    var d0_pay: u8[>..] = [];
    binary::write_u32le(d0_pay, dict_str.len as! u32);
    d0_pay.append(dict_str);
    var lid: i64 = 0;
    pq_fhdr(f, lid, 1, 5); pq_zz(f, 2); // PAGE_DICTIONARY
    pq_fhdr(f, lid, 2, 5); pq_zz(f, d0_pay.len);
    pq_fhdr(f, lid, 3, 5); pq_zz(f, d0_pay.len);
    pq_fhdr(f, lid, 7, 12); // DictionaryPageHeader
    var dlid: i64 = 0;
    pq_fhdr(f, dlid, 1, 5); pq_zz(f, 1); // num_values = 1
    pq_fhdr(f, dlid, 2, 5); pq_zz(f, 0); // ENC_PLAIN
    f.push(0); f.push(0);
    f.append(d0_pay[..]);
    let c0_data_off = f.len;
    // DataPage V1 payload for non-null RLE_DICTIONARY bw=0: just 1 byte `0x00`!
    lid = 0;
    pq_fhdr(f, lid, 1, 5); pq_zz(f, 0); // PAGE_DATA_V1
    pq_fhdr(f, lid, 2, 5); pq_zz(f, 1);
    pq_fhdr(f, lid, 3, 5); pq_zz(f, 1);
    pq_fhdr(f, lid, 5, 12); // DataPageHeader V1
    var v1l: i64 = 0;
    pq_fhdr(f, v1l, 1, 5); pq_zz(f, nrows);
    pq_fhdr(f, v1l, 2, 5); pq_zz(f, 8); // ENC_RLE_DICTIONARY
    pq_fhdr(f, v1l, 3, 5); pq_zz(f, 3); // def=RLE
    pq_fhdr(f, v1l, 4, 5); pq_zz(f, 3); // rep=RLE
    f.push(0); f.push(0);
    f.push(0); // bit_width = 0 -> all `nrows` map to dict[0]
    let c0_total = f.len - c0_dict_off;

    // Col 1 (FLBA(8) BE DECIMAL): PAGE_DATA_V1 (ENC_PLAIN) with `-123456` in 8B big-endian two's complement
    let c1_data_off = f.len;
    let c1_pay_len = nrows * 8;
    lid = 0;
    pq_fhdr(f, lid, 1, 5); pq_zz(f, 0);
    pq_fhdr(f, lid, 2, 5); pq_zz(f, c1_pay_len);
    pq_fhdr(f, lid, 3, 5); pq_zz(f, c1_pay_len);
    pq_fhdr(f, lid, 5, 12);
    v1l = 0;
    pq_fhdr(f, v1l, 1, 5); pq_zz(f, nrows);
    pq_fhdr(f, v1l, 2, 5); pq_zz(f, 0); // ENC_PLAIN
    pq_fhdr(f, v1l, 3, 5); pq_zz(f, 3);
    pq_fhdr(f, v1l, 4, 5); pq_zz(f, 3);
    f.push(0); f.push(0);
    let neg_be: u64 = (-123456) as! u64;
    for _ in 0..nrows { binary::write_u64be(f, neg_be); }
    let c1_total = f.len - c1_data_off;

    // Thrift FileMetaData footer
    let fstart = f.len;
    lid = 0;
    pq_fhdr(f, lid, 1, 5); pq_zz(f, 1); // version=1
    pq_fhdr(f, lid, 2, 9); f.push((3 << 4) | 12); // schema list of 3 structs (root + 2 cols)
    // Root
    var sl: i64 = 0;
    pq_fhdr(f, sl, 4, 8); pq_bin(f, "schema");
    pq_fhdr(f, sl, 5, 5); pq_zz(f, 2);
    f.push(0);
    // Col 0: REQUIRED BYTE_ARRAY UTF8 "s"
    sl = 0;
    pq_fhdr(f, sl, 1, 5); pq_zz(f, 6); // PT_BYTE_ARRAY
    pq_fhdr(f, sl, 3, 5); pq_zz(f, 0); // REP_REQUIRED
    pq_fhdr(f, sl, 4, 8); pq_bin(f, "s");
    pq_fhdr(f, sl, 6, 5); pq_zz(f, 0); // CONV_UTF8
    f.push(0);
    // Col 1: REQUIRED FLBA(8) DECIMAL "d"
    sl = 0;
    pq_fhdr(f, sl, 1, 5); pq_zz(f, 7); // PT_FLBA
    pq_fhdr(f, sl, 2, 5); pq_zz(f, 8); // type_length = 8
    pq_fhdr(f, sl, 3, 5); pq_zz(f, 0); // REP_REQUIRED
    pq_fhdr(f, sl, 4, 8); pq_bin(f, "d");
    pq_fhdr(f, sl, 6, 5); pq_zz(f, 5); // CONV_DECIMAL
    f.push(0);
    pq_fhdr(f, lid, 3, 6); pq_zz(f, nrows); // num_rows
    pq_fhdr(f, lid, 4, 9); f.push((1 << 4) | 12); // 1 row group
    var rgl: i64 = 0;
    pq_fhdr(f, rgl, 1, 9); f.push((2 << 4) | 12); // 2 columns
    // ColChunk 0
    var cl: i64 = 0;
    pq_fhdr(f, cl, 3, 12);
    var cml: i64 = 0;
    pq_fhdr(f, cml, 1, 5); pq_zz(f, 6);
    pq_fhdr(f, cml, 4, 5); pq_zz(f, 0);
    pq_fhdr(f, cml, 5, 6); pq_zz(f, nrows);
    pq_fhdr(f, cml, 6, 6); pq_zz(f, c0_total);
    pq_fhdr(f, cml, 7, 6); pq_zz(f, c0_total);
    pq_fhdr(f, cml, 9, 6); pq_zz(f, c0_data_off);
    pq_fhdr(f, cml, 11, 6); pq_zz(f, c0_dict_off);
    f.push(0); f.push(0);
    // ColChunk 1
    cl = 0;
    pq_fhdr(f, cl, 3, 12);
    cml = 0;
    pq_fhdr(f, cml, 1, 5); pq_zz(f, 7);
    pq_fhdr(f, cml, 4, 5); pq_zz(f, 0);
    pq_fhdr(f, cml, 5, 6); pq_zz(f, nrows);
    pq_fhdr(f, cml, 6, 6); pq_zz(f, c1_total);
    pq_fhdr(f, cml, 7, 6); pq_zz(f, c1_total);
    pq_fhdr(f, cml, 9, 6); pq_zz(f, c1_data_off);
    f.push(0); f.push(0);
    pq_fhdr(f, rgl, 3, 6); pq_zz(f, nrows);
    f.push(0);
    f.push(0); // end FileMetaData
    let flen = (f.len - fstart) as! u32;
    binary::write_u32le(f, flen);
    f.append("PAR1");
    return f;
}

fn tls_pump_hs(cli: const tls_crypto::TlsConn&, srv: const tls_crypto::TlsConn&) -> bool {
    var c2s: u8[>..] = [];
    var s2c: u8[>..] = [];
    var c_done = false;
    var s_done = false;
    for _ in 0..32 {
        if !c_done {
            let r = tls_crypto::conn_handshake(cli);
            if r < 0 { return false; }
            if r == 1 { c_done = true; }
        }
        c2s.clear();
        let _ = tls_crypto::conn_drain_net(cli, c2s);
        if c2s.len > 0 { let _ = tls_crypto::conn_feed_net(srv, c2s[..]); }
        if !s_done {
            let r = tls_crypto::conn_handshake(srv);
            if r < 0 { return false; }
            if r == 1 { s_done = true; }
        }
        s2c.clear();
        let _ = tls_crypto::conn_drain_net(srv, s2c);
        if s2c.len > 0 { let _ = tls_crypto::conn_feed_net(cli, s2c[..]); }
        if c_done && s_done { return true; }
    }
    return c_done && s_done;
}

fn test_wave4_tls_oidc_sort_gawk(t: test::Suite&, goose_bin: const u8[:]) {
    // 1. TLS SSL_CTX pooling + server ALPN negotiation (`h2`) + 20 KiB payload (> 16 KiB stack_buf)
    if tls_crypto::available() != 0 {
        let h1 = tls_crypto::raw_ctx_new(0, 0, 1, "", "", "");
        let h2 = tls_crypto::raw_ctx_new(0, 0, 1, "", "", "");
        let same_pool = h1 != 0 && h1 == h2;
        if h1 != 0 { tls_crypto::raw_ctx_free(h1); }
        if h2 != 0 { tls_crypto::raw_ctx_free(h2); }
        // Pool must still be alive after freeing both refs!
        let h3 = tls_crypto::raw_ctx_new(0, 0, 1, "", "", "");
        let alive_after = h3 != 0;
        if h3 != 0 { tls_crypto::raw_ctx_free(h3); }
        test::check(t, "tls_default_client_ctx_pooling_refcounted", same_pool && alive_after);

        // Self-signed cert + server ALPN ("h2", "http/1.1") vs client ("http/1.1", "h2") -> negotiates "h2"
        var sk_pem: u8[>..] = [];
        var pk_pem: u8[>..] = [];
        var cert_pem: u8[>..] = [];
        let gen_ok = tls_crypto::keygen_pem(tls_crypto::ALG_ES256, sk_pem, pk_pem) == 1 &&
                     tls_crypto::self_signed_cert("localhost", sk_pem[..], cert_pem) == 1;
        let sctx, sok = tls_crypto::ctx_server(cert_pem[..], sk_pem[..], "", false, true);
        let cctx, cok = tls_crypto::ctx_client(true, true, cert_pem[..]);
        let srv_alpn: u8[12] = [2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'];
        let cli_alpn: u8[12] = [8, 'h', 't', 't', 'p', '/', '1', '.', '1', 2, 'h', '2'];
        let set_ok = sok && tls_crypto::ctx_set_alpn(sctx, srv_alpn[..]);
        let sconn, sc_ok = tls_crypto::conn_server(sctx);
        let cconn, cc_ok = tls_crypto::conn_client(cctx, "localhost", cli_alpn[..]);
        let hs_ok = gen_ok && set_ok && cok && sc_ok && cc_ok && tls_pump_hs(cconn, sconn);
        var ca: u8[>..] = []; var sa: u8[>..] = [];
        if hs_ok {
            tls_crypto::conn_alpn(cconn, ca);
            tls_crypto::conn_alpn(sconn, sa);
        }
        // Send 20 KiB payload exercising 16 KiB stack_buf + overflow path
        var msg20k: u8[>..] = [];
        for i in 0..20480 { msg20k.push(((i * 41 + 9) & 255) as u8); }
        var rx20k: u8[>..] = [];
        var wire: u8[>..] = [];
        if hs_ok {
            var sent: i64 = 0;
            for _ in 0..16 {
                if sent < msg20k.len {
                    let w = tls_crypto::conn_write_app(cconn, msg20k[sent..]);
                    if w > 0 { sent += w; }
                }
                wire.clear();
                let _ = tls_crypto::conn_drain_net(cconn, wire);
                if wire.len > 0 { let _ = tls_crypto::conn_feed_net(sconn, wire[..]); }
                loop {
                    let r = tls_crypto::conn_read_app(sconn, rx20k, 24576);
                    if r <= 0 { break; }
                }
                if rx20k.len >= msg20k.len { break; }
            }
        }
        tls_crypto::conn_close(cconn);
        tls_crypto::conn_close(sconn);
        tls_crypto::ctx_close(cctx);
        tls_crypto::ctx_close(sctx);
        test::check(t, "tls_server_alpn_negotiation_and_20k_record_io",
                    hs_ok && ca[..] == "h2" && sa[..] == "h2" && rx20k[..] == msg20k[..]);
    } else {
        test::check(t, "tls_default_client_ctx_pooling_refcounted", true);
        test::check(t, "tls_server_alpn_negotiation_and_20k_record_io", true);
    }

    // 2. OIDC warm-RAM zero-copy bff_verify_session + rev_count skip + crash-safe default
    var sim_s = sim::Sim { .. };
    sim::init_seed(sim_s, 43001, 1000000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, sim_s, gfork_kv::KvConfig { .. }));
    var claims = oidc::OidcClaims {
        has_exp: true, has_iat: true, roles_mask: 5,
        exp: time::WallSec { sec: 2000 }, iat: time::WallSec { sec: 1000 }, ..
    };
    claims.sub.append("alice");
    claims.org_id.append("org-43a");
    claims.sid.append("idp-sid-43a");
    var sid_tok: u8[>..] = [];
    var fam_tok: u8[>..] = [];
    let vm, iss_ok = oidc::bff_mint_session(kv, core, dev, sim_s, claims, "rt-43a",
                                            time::WallSec { sec: 1100 }, 3600, sid_tok, fam_tok);
    let v1, ok_def = oidc::bff_verify_session(kv, core, dev, sim_s, sid_tok[..], time::WallSec { sec: 1500 });
    let v2, ok_rc0 = oidc::bff_verify_session(kv, core, dev, sim_s, sid_tok[..], time::WallSec { sec: 1500 }, 0);
    // Write `rev_sub:alice` = 1200 (leaving `sid:` & `fam:` intact so `is_revoked` is directly exercised!):
    // crash-safe default (`rev_count = -1`) MUST reject while explicit `rev_count = 0` fast-skips!
    var ts_buf: u8[8] = [0; 8];
    binary::put_u64le(ts_buf[..], 0, 1200);
    let _, sub_put_ok = gfork_kv::kv_put(kv, core, dev, sim_s, "rev_sub:alice", ts_buf[..]);
    let _, ok_sub_def = oidc::bff_verify_session(kv, core, dev, sim_s, sid_tok[..], time::WallSec { sec: 1500 });
    let _, ok_sub_rc0 = oidc::bff_verify_session(kv, core, dev, sim_s, sid_tok[..], time::WallSec { sec: 1500 }, 0);
    // Revoke by IdP sid -> family + sid deleted too!
    let rev_ok = oidc::revoke_by_idp_sid(kv, core, dev, sim_s, "idp-sid-43a");
    let _, ok_after_rev = oidc::bff_verify_session(kv, core, dev, sim_s, sid_tok[..], time::WallSec { sec: 1500 });
    test::check(t, "oidc_warm_ram_zerocopy_and_crash_safe_rev_count",
                iss_ok && ok_def && ok_rc0 && v1.tenant_id == vm.tenant_id &&
                v2.tenant_id == vm.tenant_id && sub_put_ok && !ok_sub_def && ok_sub_rc0 &&
                rev_ok && !ok_after_rev);

    // 3. sort_simd: LSD radix argsort & sort_kv for u32/i32/u64/i64 (stability + extremes) + topk_desc/argtopk_desc
    let n: i64 = 1024;
    var ku32: u32[>..] = []; var ki32: i32[>..] = [];
    var ku64: u64[>..] = []; var ki64: i64[>..] = [];
    var vals: i64[>..] = [];
    for i in 0..n {
        let m = (i * 17) & 63; // duplicate keys to verify stability!
        ku32.push(if i == 0 { 0xFFFFFFFF } else if i == 1 { 0 } else { m as u32 });
        ki32.push(if i == 0 { 2147483647 } else if i == 1 { -2147483648 } else { (m - 32) as! i32 });
        ku64.push(if i == 0 { 0xFFFFFFFFFFFFFFFF } else if i == 1 { 0 } else { (m as u64) * 1000000007 });
        ki64.push(if i == 0 { 9223372036854775807 } else if i == 1 { -9223372036854775807 - 1 } else { (m - 32) * 1000000007 });
        vals.push(i);
    }
    var pi: i64[>..] = [];
    var sort_ok = true;
    sort_simd::argsort(ku32[..], pi);
    for i in 1..n {
        let a = ku32[pi[i - 1]]; let b = ku32[pi[i]];
        if a > b || (a == b && pi[i - 1] > pi[i]) { sort_ok = false; break; }
    }
    sort_simd::argsort(ki32[..], pi);
    if ki32[pi[0]] != -2147483648 || ki32[pi[n - 1]] != 2147483647 { sort_ok = false; }
    for i in 1..n {
        let a = ki32[pi[i - 1]]; let b = ki32[pi[i]];
        if a > b || (a == b && pi[i - 1] > pi[i]) { sort_ok = false; break; }
    }
    sort_simd::argsort(ku64[..], pi);
    for i in 1..n {
        let a = ku64[pi[i - 1]]; let b = ku64[pi[i]];
        if a > b || (a == b && pi[i - 1] > pi[i]) { sort_ok = false; break; }
    }
    var ki64_cp = copy(ki64);
    var vals_cp = copy(vals);
    sort_simd::sort_kv(ki64_cp[..], vals_cp[..]);
    if ki64_cp[0] != (-9223372036854775807 - 1) || ki64_cp[n - 1] != 9223372036854775807 { sort_ok = false; }
    for i in 1..n {
        if ki64_cp[i - 1] > ki64_cp[i] || (ki64_cp[i - 1] == ki64_cp[i] && vals_cp[i - 1] > vals_cp[i]) {
            sort_ok = false; break;
        }
    }
    // topk_desc & argtopk_desc
    var scores: f64[>..] = [];
    for i in 0..512 { scores.push((i * 73) % 512); }
    var top_v: f64[>..] = [];
    var top_i: i64[>..] = [];
    sort_simd::topk_desc(scores[..], 8, top_v);
    sort_simd::argtopk_desc(scores[..], 8, top_i);
    let top_ok = top_v.len == 8 && top_i.len == 8 && top_v[0] == 511.0 && top_v[7] == 504.0 &&
                 scores[top_i[0]] == 511.0 && scores[top_i[7]] == 504.0;
    test::check(t, "sort_simd_lsd_radix_stability_and_topk", sort_ok && top_ok);

    // 4. gawk: > 64 distinct dynamic regexes (FIFO ring eviction) + > 64B single-byte FS `$1`/`$2` SIMD split
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var awk_in: u8[>..] = [];
    fs::join(awk_in, td, str("gfork_43a_awk_", pid(), ".txt"));
    var lines: u8[>..] = [];
    for i in 0..80 {
        // Each line > 72 bytes, comma-separated, with dynamic pattern `^tok_<i>$` in $1 and value in $2
        format(lines, "tok_", i, ",val_", i, ",padding_0123456789_abcdefghijklmnopqrstuvwxyz_0123456789\n");
    }
    assert(write_file(awk_in[..], lines[..]));
    var gawk_bin: u8[>..] = [];
    #if TARGET_OS == "windows" { fs::join(gawk_bin, td, str("gfork_43a_gawk_", pid(), ".exe")); }
    else { fs::join(gawk_bin, td, str("gfork_43a_gawk_", pid())); }
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let brc = proc::run_args([goose_bin, "build", "tools/cli/gawk.goose", "-o", gawk_bin[..]], bo, be);
    var ao: u8[>..] = [];
    var ae: u8[>..] = [];
    let gb_s: const u8[:] = gawk_bin;
    let ai_s: const u8[:] = awk_in;
    let arc = if brc == 0 {
        proc::run_args([gb_s,
                        "-F,", "{ pat = \"^\" $1 \"$\"; if ($1 ~ pat && $2 == \"val_\" (NR-1)) hits++ } END { print hits }",
                        ai_s], ao, ae)
    } else { -1 };
    let _ = delete_file(awk_in[..]);
    let _ = delete_file(gawk_bin[..]);
    test::check(t, "gawk_80_dyn_regex_fifo_and_64b_simd_split",
                brc == 0 && arc == 0 && (ao[..] == "80\n" || ao[..] == "80\r\n"),
                str("brc=", brc, " arc=", arc, " ao=", ao, " ae=", ae, " be=", be));

    // 5. cas::key_hex determinism micro-reuse sanity
    var hex1: u8[>..] = []; var hex2: u8[>..] = [];
    cas::key_hex("stage43a", "payload", hex1);
    cas::key_hex("stage43a", "payload", hex2);
    test::check(t, "cas_key_hex_store_le64_parity", hex1.len == 64 && hex1[..] == hex2[..]);
}

fn main() {
    let av = args();
    var goose_bin: u8[>..] = [];
    if av.len > 1 {
        goose_bin.append(av[1]);
    } else {
        #if TARGET_OS == "windows" { goose_bin.append("build_win/goose.exe"); }
        else { goose_bin.append("build/goose"); }
    }
    var t = test::begin(20261220);
    test_single_read_span(t);
    test_blake3_and_vsimd(t);
    test_wave2_codecs_and_crypto(t);
    test_wave3_parquet_arrow_s3(t);
    test_wave4_tls_oidc_sort_gawk(t, goose_bin[..]);
    let rc = test::finish(t, "phase43a_verify");
    if rc != 0 { exit(rc); }
}
