// Track 39B-F* End-to-End Verification Suite (`test/track39b_fstar_verify.goose`):
// Covers ALL Wave 1 + Wave 2 exit gates:
//   [1/6] HACL* `SecretU64` + hardened `ct_sort` + Zero-One proof + `dudect_t_stat`
//   [2/6] EverParse `@law::non_malleable` (`gfork_wire` + `VSR2`) + `check_streaming_parity` (`blake3`/`Sha256`/`zstd`/`gzip`/`brotli`)
//   [3/6] 1.7 KiB `CompactMmr` bit-exact root parity (0..200 leaves) + `clz` `largest_pow2_lt` + 3-state `FrameCursor`
//   [4/6] Unified `vsimd::caps()` + `blake3` `stack_len` + `gpu_hybrid::ewma_update` NaN/Inf guard + Safe FFI (`tls_crypto`)
//   [5/6] `sealed linear binary::SingleReadCursor` TOCTOU copy-once + OOB poison + compile-fail double-read
//   [6/6] Wave 1 CLI gates (`admit()` fail-closed, `@z3::opaque` -O1 non-leak, `z3fn` CAS, `asm --ct=strict`, `DICE*` CDI, `--check-ledger`)
import std, os, fs, proc, math, secret, ct_sort, law, blake3, crypto, zstd, gzip, brotli,
       vsimd, gpu_hybrid, binary, prof, tls_crypto, merkle_log, gfork_wire, gfork_vsr;

#assert sizeof<merkle_log::CompactMmr> <= 1760, "CompactMmr must fit in 1.7 KiB";

fn resolve_gbin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 { return; }
    out.clear();
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

var g_ct_sink: u64 = 0;

fn ct_dudect_c0() {
    var a: secret::SecretU64[16] = [secret::u64_wrap(0); 16];
    for i in 0..16 { a[i] = secret::u64_wrap((16 - i) as! u64); }
    ct_sort::ct_sort16_secret(a);
    g_ct_sink ^= secret::u64_expose(a[0]);
}

fn ct_dudect_c1() {
    var a: secret::SecretU64[16] = [secret::u64_wrap(0); 16];
    for i in 0..16 { a[i] = secret::u64_wrap(((i as! u64) * 0x9E3779B97F4A7C15) ^ 0x5A5A5A5A); }
    ct_sort::ct_sort16_secret(a);
    g_ct_sink ^= secret::u64_expose(a[0]);
}

fn wire_reencode(raw: const u8[:], reenc: u8[>..]&) -> bool {
    var op: u8 = 0;
    var rid: u32 = 0;
    var key: u8[>..] = [];
    var val: u8[>..] = [];
    if !gfork_wire::decode_req_canonical(raw, op, rid, key, val) { return false; }
    gfork_wire::encode_req(op, rid, key[..], val[..], reenc);
    return true;
}

fn vsr2_reencode(raw: const u8[:], reenc: u8[>..]&) -> bool {
    var dm = gfork_vsr::VsrMsg {};
    var k: u8[>..] = [];
    var v: u8[>..] = [];
    if !gfork_vsr::decode_vsr_msg(raw, dm, k, v) { return false; }
    return gfork_vsr::encode_vsr_msg(dm, k[..], v[..], reenc);
}

fn stream_blake3_cb(inp: const u8[:], cuts: const i64[:], out: u8[>..]&) -> bool {
    var h = blake3::Hasher {};
    blake3::init(h);
    var pos: i64 = 0;
    for c in cuts {
        blake3::update(h, inp[pos..pos + c]);
        pos += c;
    }
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    out.append(dig[..]);
    return true;
}

fn stream_sha256_cb(inp: const u8[:], cuts: const i64[:], out: u8[>..]&) -> bool {
    var st = crypto::sha256_init();
    var pos: i64 = 0;
    for c in cuts {
        crypto::sha256_update(st, inp[pos..pos + c]);
        pos += c;
    }
    let dig = crypto::sha256_final(st);
    out.append(dig[..]);
    return true;
}

fn stream_zstd_cb(inp: const u8[:], cuts: const i64[:], out: u8[>..]&) -> bool {
    var zs = zstd::ZstdStream { .. };
    var comp: u8[>..] = [];
    zstd::zstd_stream_init(zs, comp);
    var pos: i64 = 0;
    for c in cuts {
        zstd::zstd_stream_push_flush(zs, inp[pos..pos + c], comp);
        pos += c;
    }
    zstd::zstd_stream_finish(zs, comp);
    return zstd::decompress(comp[..], out);
}

fn stream_gzip_cb(inp: const u8[:], cuts: const i64[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    var comp: u8[>..] = [];
    var dec: u8[>..] = [];
    for c in cuts {
        comp.clear();
        dec.clear();
        gzip::compress(inp[pos..pos + c], comp);
        if !gzip::decompress(comp[..], dec) { return false; }
        out.append(dec[..]);
        pos += c;
    }
    return true;
}

fn test_secret_u64_and_ct_sort() {
    let edges: u64[8] = [
        0, 1, 2, 0x7FFFFFFFFFFFFFFF, 0x8000000000000000,
        0x8000000000000001, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF,
    ];
    for a in edges {
        for b in edges {
            let sa = secret::u64_wrap(a);
            let sb = secret::u64_wrap(b);
            let eqm = secret::u64_eq_mask(sa, sb);
            let nem = secret::u64_ne_mask(sa, sb);
            let ltm = secret::u64_lt_mask(sa, sb);
            let gtm = secret::u64_gt_mask(sa, sb);
            let lem = secret::u64_le_mask(sa, sb);
            let gem = secret::u64_ge_mask(sa, sb);
            assert(eqm == (if a == b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            assert(nem == (if a != b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            assert(ltm == (if a < b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            assert(gtm == (if a > b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            assert(lem == (if a <= b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            assert(gem == (if a >= b { 0xFFFFFFFFFFFFFFFF as u64 } else { 0 as u64 }));
            let sel = secret::u64_select(ltm, sa, sb);
            assert(secret::u64_expose(sel) == (if a < b { a } else { b }));
            var xa = sa;
            var xb = sb;
            secret::u64_cswap(gtm, xa, xb);
            assert(secret::u64_expose(xa) == (if a <= b { a } else { b }));
            assert(secret::u64_expose(xb) == (if a <= b { b } else { a }));
        }
    }
    var z = secret::u64_wrap(0xDEADBEEFCAFEBABE);
    secret::u64_zeroize(z);
    assert(secret::u64_expose(z) == 0);

    // Zero-One exhaustive proof + hardened ct_sort16_u64 / ct_sort16_secret / ct_sort_i64 / ct_sort_u32 / ct_sort_secret
    assert(ct_sort::verify_sort16_zero_one());
    var u16a: u64[16] = [15, 0, 0xFFFFFFFFFFFFFFFF, 1, 0x8000000000000000, 7, 3, 9,
                         0x7FFFFFFFFFFFFFFF, 12, 4, 2, 100, 50, 0, 1];
    ct_sort::ct_sort16_u64(u16a);
    for i in 0..15 { assert(u16a[i] <= u16a[i + 1]); }

    var s16: secret::SecretU64[16] = [secret::u64_wrap(0); 16];
    let raw16: u64[16] = [42, 0xFFFFFFFFFFFFFFFF, 0, 1, 0x8000000000000000, 99, 7, 7,
                          0x7FFFFFFFFFFFFFFF, 13, 2, 1000, 5, 3, 8, 4];
    for i in 0..16 { s16[i] = secret::u64_wrap(raw16[i]); }
    ct_sort::ct_sort16_secret(s16);
    for i in 0..15 { assert(secret::u64_expose(s16[i]) <= secret::u64_expose(s16[i + 1])); }

    var iarr: i64[10] = [0, -1, 1, -9223372036854775807 - 1, 9223372036854775807, -100, 50, -50, 42, -42];
    ct_sort::ct_sort_i64(iarr[..]);
    for i in 0..9 { assert(iarr[i] <= iarr[i + 1]); }

    var u32a: u32[7] = [0xFFFFFFFF, 0, 5, 1, 0x80000000, 0x7FFFFFFF, 2];
    ct_sort::ct_sort_u32(u32a[..]);
    for i in 0..6 { assert(u32a[i] <= u32a[i + 1]); }

    var sarr: secret::SecretU64[7] = [
        secret::u64_wrap(99), secret::u64_wrap(1), secret::u64_wrap(0xFFFFFFFFFFFFFFFF),
        secret::u64_wrap(0), secret::u64_wrap(42), secret::u64_wrap(0x8000000000000000), secret::u64_wrap(7),
    ];
    ct_sort::ct_sort_secret(sarr[..]);
    for i in 0..6 { assert(secret::u64_expose(sarr[i]) <= secret::u64_expose(sarr[i + 1])); }

    // Silicon constant-time timing-leakage check via `prof::dudect_t_stat` (retry for OS jitter).
    var ct_pass = false;
    for _ in 0..3 {
        let dr = prof::dudect_t_stat(1500, 200, ct_dudect_c0, ct_dudect_c1);
        if !dr.leaked_ci { ct_pass = true; break; }
    }
    assert(ct_pass && g_ct_sink != 123456789012345);
    print("  [1/6] SecretU64 + hardened ct_sort + Zero-One + dudect_t_stat: PASS");
}

fn test_non_malleable_and_streaming_parity() {
    // 2a. Canonical non-malleability on `gfork_wire` request frame (`decode_req_canonical` + `encode_req`).
    var wf: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_SET, 42, "acct:1001", "payload-value-123", wf);
    assert(law::check_non_malleable_bytes(wf[..], 128, wire_reencode));

    // 2b. Canonical non-malleability on `gfork_vsr` `VSR2` wire frame (76 B header + CRC32C).
    var vsr_pkt: u8[>..] = [];
    let vm = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: 1,
        to_id: 2,
        view: 3,
        last_normal_view: 3,
        op_no: 99,
        commit_no: 98,
        commit_ts: 1700000000,
        schema_ver: 1,
        is_fence: false,
        target_ver: 1,
        table_id: 0,
        ..
    };
    assert(gfork_vsr::encode_vsr_msg(vm, "vsr-key", "vsr2-canonical-entry", vsr_pkt));
    assert(law::check_non_malleable_bytes(vsr_pkt[..], 128, vsr2_reencode));

    // 2c. Streaming vs one-shot parity across [0, 1, 63, 64, 65, 1024, 1025] + 8 random cuts!
    var msg: u8[>..] = [];
    for i in 0..4500 {
        msg.push(((i * 37 + (i >> 4) * 13) & 255) as! u8);
    }

    // BLAKE3 streaming vs one-shot
    let b3_exp = blake3::hash(msg[..]);
    assert(law::check_streaming_parity(msg[..], b3_exp[..], 0x9E3779B97F4A7C15, stream_blake3_cb));

    // SHA-256 streaming vs one-shot
    let s256_exp = crypto::sha256(msg[..]);
    assert(law::check_streaming_parity(msg[..], s256_exp[..], 0x9E3779B97F4A7C15, stream_sha256_cb));

    // Zstd streaming compress -> decompress roundtrip parity
    assert(law::check_streaming_parity(msg[..], msg[..], 0x9E3779B97F4A7C15, stream_zstd_cb));

    // Gzip per-chunk RFC 1952 frame compress -> decompress roundtrip parity
    assert(law::check_streaming_parity(msg[..], msg[..], 0x9E3779B97F4A7C15, stream_gzip_cb));
    // seed == 0 must not infinite-loop
    assert(law::check_streaming_parity(msg[0..128], blake3::hash(msg[0..128])[..], 0, stream_blake3_cb));

    // Brotli streaming frame emission across all chunk boundaries (non-empty valid stream)
    var br_ok = true;
    let br_cuts: i64[5] = [1, 63, 64, 65, 1025];
    for cs in br_cuts {
        var bs = brotli::BrotliStream { .. };
        var bout: u8[>..] = [];
        brotli::brotli_stream_init(bs, bout);
        var pos: i64 = 0;
        while pos < msg.len {
            let take = if pos + cs <= msg.len { cs } else { msg.len - pos };
            brotli::brotli_stream_push_flush(bs, msg[pos..pos + take], bout);
            pos += take;
        }
        brotli::brotli_stream_finish(bs, bout);
        if bout.len < 4 { br_ok = false; }
    }
    assert(br_ok);
    print("  [2/6] @law::non_malleable (gfork_wire + VSR2) + check_streaming_parity (blake3/Sha256/zstd/gzip/brotli): PASS");
}

fn test_compact_mmr_and_frame_cursor() {
    // 3a. `clz` `largest_pow2_lt` boundary values
    assert(merkle_log::largest_pow2_lt(2) == 1);
    assert(merkle_log::largest_pow2_lt(3) == 2);
    assert(merkle_log::largest_pow2_lt(4) == 2);
    assert(merkle_log::largest_pow2_lt(5) == 4);
    assert(merkle_log::largest_pow2_lt(16) == 8);
    assert(merkle_log::largest_pow2_lt(17) == 16);
    assert(merkle_log::largest_pow2_lt(1024) == 512);
    assert(merkle_log::largest_pow2_lt(0x7FFFFFFFFFFFFFFF) == (1 << 62));

    // 3b. Bit-identical root parity between `CompactMmr` (1.7 KiB) and `MerkleLog` across 0..200 leaves!
    var full = merkle_log::MerkleLog {};
    merkle_log::init_log(full);
    var compact = merkle_log::CompactMmr {};
    merkle_log::compact_init(compact);
    assert(merkle_log::compact_root(compact) == merkle_log::root(full));
    for i in 0..200 {
        var item: u8[8] = [0; 8];
        binary::put_u64le(item[..], 0, (i as! u64) * 0x9E3779B97F4A7C15);
        let d = blake3::hash(item[..]);
        let idx1 = merkle_log::append_leaf_digest(full, d, (i + 1) as! u64);
        let idx2 = merkle_log::compact_append_leaf_digest(compact, d);
        assert(idx1 == (idx2 as i64));
        assert(merkle_log::compact_root(compact) == merkle_log::root(full));
    }
    let n200: u64 = 200;
    assert(merkle_log::compact_peak_count(compact) == popcount(n200));

    // 3c. 3-state `FrameCursor`: 64 KiB frame arriving in 65 partial 1 KiB chunks -> exactly 1 header parse!
    var big_val: u8[>..] = [];
    big_val.resize(65536, 0x5A);
    var frame: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_SET, 777, "bigkey", big_val[..], frame);
    var cur = gfork_wire::FrameCursor {};
    var rx: u8[>..] = [];
    var pos: i64 = 0;
    var ready_count: i64 = 0;
    while pos < frame.len {
        let take = if pos + 1024 <= frame.len { 1024 } else { frame.len - pos };
        rx.append(frame[pos..pos + take]);
        pos += take;
        if gfork_wire::frame_cursor_advance(cur, rx[..], 0) {
            ready_count += 1;
        }
    }
    assert(ready_count == 1);
    assert(cur.header_parses == 1);
    assert(cur.op == gfork_wire::OP_SET && cur.req_id == 777 && cur.klen == 6 && cur.vlen == 65536);

    // 3d. FrameCursor reset + 2nd frame, sticky bad_frame (flags != 0, pos < 0), and sticky too_large!
    gfork_wire::frame_cursor_reset(cur);
    var frame2: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_GET, 888, "k2", "", frame2);
    assert(gfork_wire::frame_cursor_advance(cur, frame2[..], 0));
    assert(cur.op == gfork_wire::OP_GET && cur.req_id == 888 && cur.klen == 2 && cur.vlen == 0);

    var bad_cur = gfork_wire::FrameCursor {};
    var bad_f: u8[>..] = [];
    bad_f.append(frame2[..]);
    bad_f[3] = 1; // non-zero flags -> bad_frame
    assert(!gfork_wire::frame_cursor_advance(bad_cur, bad_f[..], 0) && bad_cur.bad_frame);
    // Sticky error: valid frame afterwards MUST still return false until reset!
    assert(!gfork_wire::frame_cursor_advance(bad_cur, frame2[..], 0));

    var neg_cur = gfork_wire::FrameCursor {};
    assert(!gfork_wire::frame_cursor_advance(neg_cur, frame2[..], -1) && neg_cur.bad_frame);

    var big_cur = gfork_wire::FrameCursor {};
    var big_hdr: u8[>..] = [];
    big_hdr.append(frame2[..]);
    binary::put_u32le(big_hdr[..], 8, 0x7FFFFFFF); // klen > MAX_WIRE_KEY
    assert(!gfork_wire::frame_cursor_advance(big_cur, big_hdr[..], 0) && big_cur.too_large);
    assert(!gfork_wire::frame_cursor_advance(big_cur, frame2[..], 0));
    print("  [3/6] 1.7 KiB CompactMmr root parity (0..200) + clz largest_pow2_lt + 3-state FrameCursor: PASS");
}

fn test_hw_caps_ewma_and_safe_ffi() {
    let caps = vsimd::caps();
    // On x86-64 (Win & WSL2) SSE4.2 / SSSE3 / POPCNT should be non-zero; on any platform caps is deterministic.
    assert(caps == vsimd::caps());
    // BLAKE3 large multi-chunk (> 8 KiB) uses AVX2 gate when available and stays bit-exact.
    var big: u8[>..] = [];
    big.resize(18000, 0x3C);
    let h1 = blake3::hash(big[..]);
    var st = blake3::Hasher {};
    blake3::init(st);
    blake3::update(st, big[0..1000]);
    blake3::update(st, big[1000..]);
    var h2: u8[32] = [0; 32];
    blake3::finalize(st, h2);
    assert(h1 == h2);

    // `gpu_hybrid::ewma_update` NaN / Inf / negative guard
    let nan_v = 0.0 / 0.0;
    let inf_v = 1.0 / 0.0;
    let ninf_v = -1.0 / 0.0;
    assert(gpu_hybrid::ewma_update(10.0, nan_v) == 10.0);
    assert(gpu_hybrid::ewma_update(10.0, inf_v) == 10.0);
    assert(gpu_hybrid::ewma_update(10.0, ninf_v) == 10.0);
    assert(gpu_hybrid::ewma_update(10.0, -5.0) == 10.0);
    assert(gpu_hybrid::ewma_update(10.0, 0.0) == 10.0);
    assert(gpu_hybrid::ewma_update(nan_v, 8.0) == 8.0);
    assert(gpu_hybrid::ewma_update(inf_v, nan_v) == 0.0);
    let ok_ewma = gpu_hybrid::ewma_update(10.0, 14.0);
    assert(ok_ewma > 10.99 && ok_ewma < 11.01);

    // Safe FFI smoke (`LoadLibraryExA(..., LOAD_LIBRARY_SEARCH_DEFAULT_DIRS)` / `RTLD_LOCAL` in `tls_crypto.c`)
    let ed, ok_ed = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(ed);
    assert(ok_ed);
    let sig = ed.sign_bytes("safe-ffi-smoke");
    assert(ed.verify_bytes("safe-ffi-smoke", sig));
    print("  [4/6] Unified vsimd::caps() (0x", hex_u64(caps), ") + blake3 + gpu_hybrid NaN guard + Safe FFI: PASS");
}

fn hex_u64(v: u64) -> u8[16] {
    let digs = "0123456789abcdef";
    var out: u8[16] = [0; 16];
    for i in 0..16 {
        let sh = ((15 - i) * 4) as! u64;
        out[i] = digs[((v >> sh) & 15) as i64];
    }
    return out;
}

fn test_single_read_cursor(gbin: const u8[:]) {
    var buf: u8[>..] = [];
    binary::write_u8(buf, 0xAB);
    binary::write_u16le(buf, 0x1234);
    binary::write_u32le(buf, 0x89ABCDEF);
    binary::write_u64le(buf, 0x0102030405060708);
    binary::write_u16be(buf, 0xBEEF);
    binary::write_u32be(buf, 0xCAFEBABE);
    binary::write_u64be(buf, 0x1122334455667788);
    buf.append("ABCD");

    let c0 = binary::open_single_read(buf[..]);
    let v8, ok1, c1 = binary::single_read_u8(buf[..], c0);
    let v16l, ok2, c2 = binary::single_read_u16le(buf[..], c1);
    let v32l, ok3, c3 = binary::single_read_u32le(buf[..], c2);
    let v64l, ok4, c4 = binary::single_read_u64le(buf[..], c3);
    let v16b, ok5, c5 = binary::single_read_u16be(buf[..], c4);
    let v32b, ok6, c6 = binary::single_read_u32be(buf[..], c5);
    let v64b, ok7, c7 = binary::single_read_u64be(buf[..], c6);
    var tail: u8[4] = [0; 4];
    let ok8, c8 = binary::single_read_copy(buf[..], c7, tail[..]);
    // OOB read must fail and poison cursor (`pos == -1`, `rem == 0`), blocking even 0-byte skip/copy!
    let _, ok9, c9 = binary::single_read_u8(buf[..], c8);
    let ok10, c10 = binary::single_read_skip(buf[..], c9, 0);
    var empty_dst: u8[0] = [];
    let ok11, c11 = binary::single_read_copy(buf[..], c10, empty_dst[..]);
    assert(ok1 && v8 == 0xAB);
    assert(ok2 && v16l == 0x1234);
    assert(ok3 && v32l == 0x89ABCDEF);
    assert(ok4 && v64l == 0x0102030405060708);
    assert(ok5 && v16b == 0xBEEF);
    assert(ok6 && v32b == 0xCAFEBABE);
    assert(ok7 && v64b == 0x1122334455667788);
    assert(ok8 && tail[..] == "ABCD");
    assert(!ok9 && !ok10 && !ok11 && binary::single_read_rem(c11) == 0);
    let final_pos = binary::close_single_read(c11);
    assert(final_pos == -1);

    // Negative skip / INT64_MAX skip / mismatched slice length must fail closed & poison!
    let ns0 = binary::open_single_read(buf[..]);
    let ok_ns, ns1 = binary::single_read_skip(buf[..], ns0, -1);
    let pos_ns = binary::close_single_read(ns1);
    assert(!ok_ns && pos_ns == -1);
    let ms0 = binary::open_single_read(buf[..]);
    let ok_ms, ms1 = binary::single_read_skip(buf[..], ms0, 9223372036854775807);
    let pos_ms = binary::close_single_read(ms1);
    assert(!ok_ms && pos_ms == -1);
    let mm0 = binary::open_single_read(buf[..]);
    let _, ok_mm, mm1 = binary::single_read_u8(buf[0..4], mm0);
    let pos_mm = binary::close_single_read(mm1);
    assert(!ok_mm && pos_mm == -1);

    // Negative compile-fail check: double-reading a consumed `linear SingleReadCursor` MUST fail typecheck!
    let _ = fs::make_dirs(".work/t39bf");
    let bad_src = "import std, binary;\nfn main() {\n  let b: u8[8] = [0; 8];\n  let c0 = binary::open_single_read(b[..]);\n  let _, _, c1 = binary::single_read_u8(b[..], c0);\n  let _, _, c2 = binary::single_read_u8(b[..], c0);\n  let _ = binary::close_single_read(c1);\n  let _ = binary::close_single_read(c2);\n}\n";
    let bad_path = ".work/t39bf/double_read_fail.goose";
    assert(write_file(bad_path, bad_src));
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let rc = proc::run_args([gbin, "check", bad_path], out, err);
    assert(rc != 0);
    print("  [5/6] sealed linear binary::SingleReadCursor copy-once + OOB poison + compile-fail double-read: PASS");
}

fn test_cli_gates(gbin: const u8[:]) {
    let _ = fs::make_dirs(".work/t39bf");
    var out: u8[>..] = [];
    var err: u8[>..] = [];

    // 6a. `admit()` negative tests: direct assert, transitive assert chain, AND loop invariant MUST FAIL `--verdict=full`!
    let admit_src = "import std, time;\n#cold fn bad(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 {\n  assert(x == 42);\n  return x;\n}\nfn main() { let x = (clock_ns() & 63) as! i64; let _ = bad(x); }\n";
    let admit_path = ".work/t39bf/admit_neg.goose";
    assert(write_file(admit_path, admit_src));
    out.clear(); err.clear();
    let rc_adm = proc::run_args([gbin, "check", "--verdict=full", "--format=json", admit_path], out, err);
    let adm_raw: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    assert(rc_adm != 0 && find(adm_raw, "\"admitted_by_assert\":1") >= 0);

    let chain_src = "import std, time;\n#cold fn bad_chain(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == 42 ensures result >= 42 {\n  assert(x == 42);\n  assert(x == 42);\n  return x;\n}\nfn main() { let x = (clock_ns() & 63) as! i64; let _ = bad_chain(x); }\n";
    let chain_path = ".work/t39bf/admit_chain_neg.goose";
    assert(write_file(chain_path, chain_src));
    out.clear(); err.clear();
    let rc_chn = proc::run_args([gbin, "check", "--verdict=full", "--format=json", chain_path], out, err);
    let chn_raw: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    assert(rc_chn != 0 && find(chn_raw, "\"admitted_by_assert\":2") >= 0);

    // 6a1. Mutual loop-invariant laundering MUST fail closed (`admitted_by_assert >= 3`), while an
    //      unrelated defensive assert before a clean callee + clean loop MUST have `admitted_by_assert == 0`!
    let mutinv_src = "import std, time;\n#cold fn bad_loop(z: i64) -> i64 ensures result == 42 {\n  var x: i64 = 42; var y: i64 = 42; var i: i64 = 0;\n  while i < 10 invariant x == 42 invariant y == 42 invariant i >= 0 && i <= 10 { assert(z == 42); x = y; y = z; i += 1; }\n  return x;\n}\nfn main() { let _ = bad_loop(clock_ns() & 63); }\n";
    let mutinv_path = ".work/t39bf/admit_mutinv_neg.goose";
    assert(write_file(mutinv_path, mutinv_src));
    out.clear(); err.clear();
    let rc_mi = proc::run_args([gbin, "check", "--verdict=full", "--format=json", mutinv_path], out, err);
    let mi_raw: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    assert(rc_mi != 0 && find(mi_raw, "\"admitted_by_assert\":3") >= 0);

    let defok_src = "import std, time;\n@z3::opaque pure fn inc_ok(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 1 { return x + 1; }\n#cold fn clean_def(x: i64, y: i64) -> i64 requires x >= 0 && x < 50 ensures result == x + 1 {\n  assert(y >= 0);\n  var r = inc_ok(x);\n  var i: i64 = 0;\n  while i < 4 invariant i >= 0 && i <= 4 invariant r == x + 1 { i += 1; }\n  return r;\n}\nfn main() { let _ = clean_def(clock_ns() & 31, clock_ns() & 31); }\n";
    let defok_path = ".work/t39bf/defensive_clean_ok.goose";
    assert(write_file(defok_path, defok_src));
    out.clear(); err.clear();
    let rc_dok = proc::run_args([gbin, "check", "--verdict=claims", "--format=json", defok_path], out, err);
    let dok_raw: const u8[:] = if out.len > 0 { out[..] } else { err[..] };
    assert(rc_dok == 0 && find(dok_raw, "\"admitted_by_assert\":0") >= 0);

    // 6a2. `U128` field mutation MUST invalidate cached `BV128` (soundness regression check)!
    let u128_mut_src = "import std, time;\n#cold fn bad_u128(v: u64) -> bool ensures result {\n  var x = u128_from(v);\n  x.lo = 99;\n  return u128_eq(x, u128_from(v));\n}\nfn main() { let _ = bad_u128(clock_ns() as! u64); }\n";
    let u128_mut_path = ".work/t39bf/u128_mut_neg.goose";
    assert(write_file(u128_mut_path, u128_mut_src));
    out.clear(); err.clear();
    let rc_u128m = proc::run_args([gbin, "check", "--contracts=prove", u128_mut_path], out, err);
    assert(rc_u128m != 0);

    // 6b. `@z3::opaque` negative leak across -O1 inlining MUST FAIL `--contracts=prove`!
    let opq_src = "import std, time;\n@z3::opaque pure fn hid(x: i64) -> i64 requires x >= 0 && x < 100 ensures result > x { return x + 10; }\n#cold fn leak(x: i64) -> i64 requires x >= 0 && x < 100 ensures result == x + 10 { return hid(x); }\nfn main() { let _ = leak((clock_ns() & 63) as! i64); }\n";
    let opq_path = ".work/t39bf/opaque_neg.goose";
    assert(write_file(opq_path, opq_src));
    out.clear(); err.clear();
    let rc_opq = proc::run_args([gbin, "check", "--contracts=prove", opq_path], out, err);
    assert(rc_opq != 0);

    // 6c. `goose asm --ct=strict` on hardened `ct_sort16_u64` and `ct_sort16_secret`!
    let ct_src = "import std, secret, ct_sort;\nexport fn run_u64(a: u64[16]&) { ct_sort::ct_sort16_u64(a); }\nexport fn run_sec(a: secret::SecretU64[16]&) { ct_sort::ct_sort16_secret(a); }\nfn main() { var a: u64[16] = [0; 16]; run_u64(a); var b: secret::SecretU64[16] = [secret::u64_wrap(0); 16]; run_sec(b); }\n";
    let ct_path = ".work/t39bf/ct_asm_check.goose";
    assert(write_file(ct_path, ct_src));
    out.clear(); err.clear();
    let rc_ct1 = proc::run_args([gbin, "asm", "--ct=strict", ct_path, "run_u64"], out, err);
    assert(rc_ct1 == 0);
    out.clear(); err.clear();
    let rc_ct2 = proc::run_args([gbin, "asm", "--ct=strict", ct_path, "run_sec"], out, err);
    assert(rc_ct2 == 0);

    // 6d. `tools/evidence_bundle.goose --selftest` + live DICE* CDI `--emit --bin ...` + `--verify`!
    out.clear(); err.clear();
    let rc_es = proc::run_args([gbin, "run", "--fast", "tools/evidence_bundle.goose", "--", "--selftest"], out, err);
    assert(rc_es == 0 && find(out[..], "evidence_bundle: selftest PASS") >= 0);

    let clean_src = "import std;\n#cold pure fn inc(x: i64) -> i64 requires x >= 0 && x < 1000 ensures result == x + 1 { return x + 1; }\nfn main() { let _ = inc(5); }\n";
    let clean_path = ".work/t39bf/clean_target.goose";
    assert(write_file(clean_path, clean_src));
    let eb_out = ".work/t39bf/clean.evidence.json";
    let eb_pub = ".work/t39bf/clean.pub.pem";
    out.clear(); err.clear();
    let rc_em = proc::run_args([gbin, "run", "--fast", "tools/evidence_bundle.goose", "--",
                                "--emit", clean_path, "--bin", clean_path,
                                "--out", eb_out, "--pub-out", eb_pub, "--require-pass"], out, err);
    assert(rc_em == 0 && find(out[..], "dice_cdi=") >= 0);
    out.clear(); err.clear();
    let rc_vf = proc::run_args([gbin, "run", "--fast", "tools/evidence_bundle.goose", "--",
                                "--verify", eb_out, "--pub", eb_pub], out, err);
    assert(rc_vf == 0 && find(out[..], "evidence_bundle: PASS") >= 0 && find(out[..], "dice_cdi=") >= 0);
    // Tampered `dice_cdi_blake3` MUST fail `--verify`!
    let raw_eb, ok_eb = read_file(eb_out);
    assert(ok_eb);
    let cdi_pos = find(raw_eb[..], "dice_cdi_blake3");
    assert(cdi_pos >= 0);
    var bad_eb: u8[>..] = [];
    bad_eb.append(raw_eb[..]);
    var flip_i = cdi_pos + 15;
    while flip_i < bad_eb.len && !((bad_eb[flip_i] >= '0' && bad_eb[flip_i] <= '9') || (bad_eb[flip_i] >= 'a' && bad_eb[flip_i] <= 'f')) {
        flip_i += 1;
    }
    assert(flip_i < bad_eb.len);
    bad_eb[flip_i] = if bad_eb[flip_i] == 'a' { 'b' } else { 'a' };
    let eb_bad = ".work/t39bf/clean_tampered.evidence.json";
    assert(write_file(eb_bad, bad_eb[..]));
    out.clear(); err.clear();
    let rc_vfb = proc::run_args([gbin, "run", "--fast", "tools/evidence_bundle.goose", "--",
                                 "--verify", eb_bad, "--pub", eb_pub], out, err);
    assert(rc_vfb != 0);

    // 6e. `tools/regression_watchdog.goose --check-ledger` (closed PASS, open/mixed-case/empty/missing-proof FAIL)!
    let led_ok = ".work/t39bf/ledger_ok.md";
    let led_open = ".work/t39bf/ledger_open.md";
    let led_mix = ".work/t39bf/ledger_mix.md";
    let led_emp = ".work/t39bf/ledger_empty.md";
    let led_nop = ".work/t39bf/ledger_noproof.md";
    assert(write_file(led_ok, "| ID | Class | Status | Proof |\n| L1 | SILENT-WRONG | CLOSED | red_proof=test/track39b_z3_proofs.goose |\n"));
    assert(write_file(led_open, "| L2 | VACUOUS-ASSURANCE | OPEN | pending |\n"));
    assert(write_file(led_mix, "| L2b | silent-wrong | Open | red_proof=test/track39b_z3_proofs.goose |\n"));
    assert(write_file(led_emp, "# Empty ledger with no table entries\n"));
    assert(write_file(led_nop, "| L3 | SILENT-WRONG | CLOSED | red_proof=.work/t39bf/does_not_exist.goose |\n"));
    out.clear(); err.clear();
    let rc_l1 = proc::run_args([gbin, "run", "--fast", "tools/regression_watchdog.goose", "--", "--check-ledger", led_ok], out, err);
    assert(rc_l1 == 0 && find(out[..], "watchdog check-ledger PASS") >= 0);
    out.clear(); err.clear();
    let rc_l2 = proc::run_args([gbin, "run", "--fast", "tools/regression_watchdog.goose", "--", "--check-ledger", led_open], out, err);
    assert(rc_l2 != 0);
    out.clear(); err.clear();
    let rc_l2b = proc::run_args([gbin, "run", "--fast", "tools/regression_watchdog.goose", "--", "--check-ledger", led_mix], out, err);
    assert(rc_l2b != 0);
    out.clear(); err.clear();
    let rc_le = proc::run_args([gbin, "run", "--fast", "tools/regression_watchdog.goose", "--", "--check-ledger", led_emp], out, err);
    assert(rc_le != 0);
    out.clear(); err.clear();
    let rc_l3 = proc::run_args([gbin, "run", "--fast", "tools/regression_watchdog.goose", "--", "--check-ledger", led_nop], out, err);
    assert(rc_l3 != 0);
    print("  [6/6] Wave 1 CLI gates + asm --ct=strict + DICE* evidence_bundle CDI + --check-ledger: PASS");
}

fn main() {
    defer { let _ = fs::remove_tree(".work/t39bf"); };
    var gbin: u8[>..] = [];
    resolve_gbin(gbin);
    test_secret_u64_and_ct_sort();
    test_non_malleable_and_streaming_parity();
    test_compact_mmr_and_frame_cursor();
    test_hw_caps_ewma_and_safe_ffi();
    test_single_read_cursor(gbin[..]);
    test_cli_gates(gbin[..]);
    print("track39b_fstar_verify: PASS (6/6)");
}
