// Stage 54A (`54A-HW-CRYPTO-GOOSE`): SHA-NI Crypto Wiring, Skovoroda Hex Unification,
// Wire AEAD (`WIRE_FLAG_AEAD=4`), Cold-Scan `PREFETCHNTA`, & `verify_hw_leaves` ISA+C-Leaf Pinning.
//
// Proves:
//   T1: Skovoroda branchless `binary::append_hex` / `append_hex_u64` + 1L `crypto::to_hex` delegate (0..255 + 0..4096B)
//   T2: SHA-NI-wired `crypto::sha256` / streaming `Sha256` / `hmac_sha256` / `pbkdf2_hmac_sha256` (NIST FIPS 180-4 & RFC 4231)
//   T3: `crypto::aes128_gcm_seal/open`, `aes_hash64`, `aes128_ctr_nt_crc32c` (NIST SP 800-38D + fail-closed + tamper zeroize)
//   T4: `gfork_wire` `WIRE_FLAG_AEAD=4` E2E pipeline (+ LZ4, + EXT/tenant, tampered tag/AAD, downgrade block, key zeroize)
//   T5: `gfork_columns::par_filter_sum_f64` hot (<4 MiB) & cold (>=4 MiB) `PREFETCHNTA` bit-exact parity
//   T6: `tools/verify_hw_leaves.goose` `--self-test` + live `--no-cache --format=json` ISA audit & C-leaf `.text` BLAKE3 pins

import std;
import os;
import proc;
import binary;
import crypto;
import sim;
import storage_sim;
import gfork_core;
import gfork_kv;
import gfork_wire;
import gfork_columns;
import cas;
import json;

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, msg: const u8[:]) {
    if cond {
        g_pass += 1;
    } else {
        g_fail += 1;
        eprint("FAIL: ", msg);
    }
}

fn ref_hex_byte(b: u8, hi_out: u8&, lo_out: u8&) {
    let lut = "0123456789abcdef";
    hi_out = lut[(b >> 4) as i64];
    lo_out = lut[(b & 15) as i64];
}

fn must_hex(hex: const u8[:]) -> u8[] {
    var out: u8[>..] = [];
    assert(binary::decode_hex(hex, out));
    return out[..];
}

fn test_t1_skovoroda_hex() {
    // Exhaustive 0x00..0xFF verification for both `binary::append_hex` and `crypto::to_hex`!
    var all256: u8[256] = [0; 256];
    for i in 0..256 { all256[i] = i as! u8; }
    var h_bin: u8[>..] = [];
    var h_cry: u8[>..] = [];
    binary::append_hex(h_bin, all256[..]);
    crypto::to_hex(all256[..], h_cry);
    check(h_bin.len == 512 && h_cry.len == 512, "t1: 256-byte hex len == 512");
    check(h_bin[..] == h_cry[..], "t1: binary::append_hex == crypto::to_hex on all 256 bytes");
    var all_match = true;
    for i in 0..256 {
        var hi: u8 = 0;
        var lo: u8 = 0;
        ref_hex_byte(i as! u8, hi, lo);
        if h_bin[i * 2] != hi || h_bin[i * 2 + 1] != lo { all_match = false; }
    }
    check(all_match, "t1: exact reference match on all 256 byte values");

    // Round-trip via decode_hex + append preservation across sizes 0..4096
    let sizes: i64[10] = [0, 1, 7, 15, 16, 31, 32, 63, 255, 4096];
    var src: u8[>..] = [];
    var dec: u8[>..] = [];
    var sizes_ok = true;
    for sz in sizes {
        src.clear();
        for k in 0..sz { src.push(((k * 37 + 13) & 255) as! u8); }
        h_bin.clear(); h_bin.append("pfx:");
        h_cry.clear(); h_cry.append("pfx:");
        binary::append_hex(h_bin, src[..]);
        crypto::to_hex(src[..], h_cry);
        if h_bin[..] != h_cry[..] || h_bin.len != 4 + sz * 2 { sizes_ok = false; }
        dec.clear();
        if !binary::decode_hex(h_bin[4..], dec) || dec[..] != src[..] { sizes_ok = false; }
    }
    check(sizes_ok, "t1: sizes 0..4096 append preservation + decode_hex round-trip");

    // `append_hex_u64` edge values
    var u0: u8[>..] = [];
    var u1: u8[>..] = [];
    var u2: u8[>..] = [];
    binary::append_hex_u64(u0, 0);
    binary::append_hex_u64(u1, 0x0123456789abcdef);
    binary::append_hex_u64(u2, 0xffffffffffffffff);
    check(u0[..] == "0000000000000000", "t1: append_hex_u64(0)");
    check(u1[..] == "0123456789abcdef", "t1: append_hex_u64(0x0123456789abcdef)");
    check(u2[..] == "ffffffffffffffff", "t1: append_hex_u64(u64::MAX)");
}

fn test_t2_shani_sha256_and_hmac() {
    var hex: u8[>..] = [];
    // NIST FIPS 180-4 empty, "abc", 56B 2-block
    crypto::sha256_hex("", hex);
    check(hex[..] == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "t2: sha256('')");
    hex.clear();
    crypto::sha256_hex("abc", hex);
    check(hex[..] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "t2: sha256('abc')");
    hex.clear();
    crypto::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", hex);
    check(hex[..] == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "t2: sha256(56B 2-block)");

    // Misaligned + multi-block (0..4096 B) streaming vs one-shot parity
    var buf: u8[>..] = [];
    buf.resize(4105, 0);
    for i in 0..4105 { buf[i] = ((i * 73 + 19) & 255) as! u8; }
    var stream_ok = true;
    let chunks: i64[6] = [1, 7, 63, 64, 65, 257];
    for mis in 0..4 {
        let slice = buf[mis..mis + 4096];
        let oneshot = crypto::sha256(slice);
        for cs in chunks {
            var st = crypto::sha256_init();
            var off: i64 = 0;
            while off < slice.len {
                let take = min(cs, slice.len - off);
                crypto::sha256_update(st, slice[off..off + take]);
                off += take;
            }
            let dig = crypto::sha256_final(st);
            if dig[..] != oneshot[..] { stream_ok = false; }
        }
    }
    check(stream_ok, "t2: streaming Sha256 == one-shot across misalignments 0..3 & chunk sizes");

    // Fail-closed `sha256_block` on negative offset or short slice
    let iv = crypto::sha256_init().h;
    let r_neg = crypto::sha256_block(iv, buf[..64], -1);
    let r_short = crypto::sha256_block(iv, buf[..63], 0);
    let r_oob = crypto::sha256_block(iv, buf[..64], 1);
    var fc_ok = true;
    for i in 0..8 {
        if r_neg[i] != iv[i] || r_short[i] != iv[i] || r_oob[i] != iv[i] { fc_ok = false; }
    }
    check(fc_ok, "t2: sha256_block fail-closed leaves state unchanged on bad off/len");

    // `sha256_zeroize` wipes state + buffer + lengths
    var zst = crypto::sha256_init();
    crypto::sha256_update(zst, "sensitive-hmac-midstate-seed");
    crypto::sha256_zeroize(zst);
    var zst_ok = zst.buf_len == 0 && zst.total_len == 0;
    for w in zst.h { if w != 0 { zst_ok = false; } }
    for b in zst.buf { if b != 0 { zst_ok = false; } }
    check(zst_ok, "t2: sha256_zeroize wipes h, buf, and lengths");

    // RFC 4231 HMAC-SHA256 Test Case 1 & 2
    let k1 = must_hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
    let m1 = crypto::hmac_sha256(k1[..], "Hi There");
    hex.clear(); crypto::to_hex(m1[..], hex);
    check(hex[..] == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "t2: RFC4231 HMAC-SHA256 TC1");
    let m2 = crypto::hmac_sha256("Jefe", "what do ya want for nothing?");
    hex.clear(); crypto::to_hex(m2[..], hex);
    check(hex[..] == "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", "t2: RFC4231 HMAC-SHA256 TC2");
}

fn test_t3_aes128_gcm_and_hash() {
    // NIST SP 800-38D Test Case 1 (zero key/iv/aad/pt)
    let k0 = must_hex("00000000000000000000000000000000");
    let n0 = must_hex("000000000000000000000000");
    let t0_exp = must_hex("58e2fccefa7e3061367f1d57a4e7455a");
    var ct: u8[>..] = [];
    var pt: u8[>..] = [];
    check(crypto::aes128_gcm_seal(k0[..], n0[..], "", "", ct), "t3: GCM NIST TC1 seal");
    check(ct.len == 16 && ct[..] == t0_exp[..], "t3: GCM NIST TC1 tag");
    check(crypto::aes128_gcm_open(k0[..], n0[..], "", ct[..], pt) && pt.len == 0, "t3: GCM NIST TC1 open");

    // NIST SP 800-38D Test Case 4 (60B PT + 20B AAD)
    let k4 = must_hex("feffe9928665731c6d6a8f9467308308");
    let n4 = must_hex("cafebabefacedbaddecaf888");
    let p4 = must_hex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
    let a4 = must_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
    let c4_exp = must_hex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091");
    let t4_exp = must_hex("5bc94fbc3221a5db94fae95ae7121a47");
    ct.clear(); pt.clear();
    check(crypto::aes128_gcm_seal(k4[..], n4[..], a4[..], p4[..], ct), "t3: GCM NIST TC4 seal");
    check(ct.len == 76 && ct[0..60] == c4_exp[..] && ct[60..76] == t4_exp[..], "t3: GCM NIST TC4 ct+tag exact");
    check(crypto::aes128_gcm_open(k4[..], n4[..], a4[..], ct[..], pt) && pt[..] == p4[..], "t3: GCM NIST TC4 open exact");

    // Fail-closed parameter validation: bad key len, bad nonce len, short ct_and_tag
    var tmp: u8[>..] = [];
    check(!crypto::aes128_gcm_seal(k4[..15], n4[..], "", p4[..], tmp) && tmp.len == 0, "t3: reject 15B key seal");
    check(!crypto::aes128_gcm_seal(k4[..], n4[..11], "", p4[..], tmp) && tmp.len == 0, "t3: reject 11B nonce seal");
    check(!crypto::aes128_gcm_open(k4[..15], n4[..], "", ct[..], tmp) && tmp.len == 0, "t3: reject 15B key open");
    check(!crypto::aes128_gcm_open(k4[..], n4[..11], "", ct[..], tmp) && tmp.len == 0, "t3: reject 11B nonce open");
    check(!crypto::aes128_gcm_open(k4[..], n4[..], "", ct[..15], tmp) && tmp.len == 0, "t3: reject <16B ct_and_tag");

    // Anti-vacuity tampered tag / tampered ct / tampered AAD rollback + zeroize check!
    var bad_tag: u8[>..] = [];
    bad_tag.append(ct[..]);
    bad_tag[bad_tag.len - 1] ^= 0x01;
    pt.clear();
    pt.append("KEEP");
    check(!crypto::aes128_gcm_open(k4[..], n4[..], a4[..], bad_tag[..], pt), "t3: reject tampered tag");
    check(pt[..] == "KEEP", "t3: tampered tag rolls back out to prefix");
    // Re-expand `pt` without overwriting via sentinel check? Even better: test raw open directly on dirty buffer!
    var dirty_dst: u8[60] = [0xA5; 60];
    let rc_raw = crypto::aes128_gcm_open_raw(k4[..], n4[..], a4[..], dirty_dst[..], bad_tag[0..60], bad_tag[60..76]);
    var zeroed = rc_raw == 0;
    for b in dirty_dst { if b != 0 { zeroed = false; } }
    check(zeroed, "t3: tampered tag fail-closed zeroizes entire dst buffer (0 plaintext/sentinel leak)");

    var bad_aad: u8[>..] = [];
    bad_aad.append(a4[..]);
    bad_aad[0] ^= 0x80;
    check(!crypto::aes128_gcm_open(k4[..], n4[..], bad_aad[..], ct[..], pt) && pt[..] == "KEEP", "t3: reject tampered AAD");
    var bad_ct: u8[>..] = [];
    bad_ct.append(ct[..]);
    bad_ct[17] ^= 0x04;
    check(!crypto::aes128_gcm_open(k4[..], n4[..], a4[..], bad_ct[..], pt) && pt[..] == "KEEP", "t3: reject tampered ciphertext");

    // 0..4096 B + misaligned slices round-trip for GCM, aes_hash64, and aes128_ctr_nt_crc32c
    var big: u8[>..] = [];
    big.resize(4104, 0);
    for i in 0..4104 { big[i] = ((i * 59 + 11) & 255) as! u8; }
    let lens: i64[10] = [0, 1, 7, 15, 16, 31, 64, 255, 1025, 4096];
    var sweep_ok = true;
    for ln in lens {
        let src = big[3..3 + ln];
        let aad = big[5..5 + (ln % 37)];
        ct.clear(); pt.clear();
        if !crypto::aes128_gcm_seal(k4[..], n4[..], aad, src, ct) { sweep_ok = false; }
        if !crypto::aes128_gcm_open(k4[..], n4[..], aad, ct[..], pt) { sweep_ok = false; }
        if pt[..] != src { sweep_ok = false; }
        var c_dst: u8[>..] = [];
        c_dst.resize(ln, 0);
        let crc_v, ok_c = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 2, 0x12345678, c_dst[..], src);
        let crc_v0, ok_c0 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 2, 0, c_dst[..], src);
        if !ok_c || !ok_c0 || crc_v0 != crc32c(c_dst[..]) || (if ln == 0 { crc_v != 0x12345678 } else { crc_v == crc_v0 }) { sweep_ok = false; }
        var dec_c: u8[>..] = [];
        dec_c.resize(ln, 0);
        let _, ok_c2 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 2, 0x12345678, dec_c[..], c_dst[..]);
        if !ok_c || !ok_c2 || dec_c[..] != src { sweep_ok = false; }
    }
    check(sweep_ok, "t3: 0..4096B misaligned AES-GCM & AES-CTR+CRC32C parity sweep");

    // 0-byte plaintext tampered tag rejection
    var z_ct: u8[>..] = [];
    assert(crypto::aes128_gcm_seal(k4[..], n4[..], a4[..], "", z_ct));
    z_ct[0] ^= 0x01;
    pt.clear();
    pt.append("KEEP");
    check(!crypto::aes128_gcm_open(k4[..], n4[..], a4[..], z_ct[..], pt) && pt[..] == "KEEP", "t3: 0B plaintext tampered tag rejected");

    // >= 256 KiB adaptive NT-store path round-trip for GCM and CTR+CRC32C
    let nt_n: i64 = 262144 + 19;
    var nt_src: u8[>..] = [];
    nt_src.resize(nt_n, 0);
    for i in 0..nt_n { nt_src[i] = ((i * 131 + 7) & 255) as! u8; }
    ct.clear(); pt.clear();
    check(crypto::aes128_gcm_seal(k4[..], n4[..], a4[..], nt_src[..], ct), "t3: >=256KiB NT AES-GCM seal");
    check(crypto::aes128_gcm_open(k4[..], n4[..], a4[..], ct[..], pt) && pt[..] == nt_src[..], "t3: >=256KiB NT AES-GCM open");
    var nt_ctr: u8[>..] = [];
    nt_ctr.resize(nt_n, 0);
    let nt_crc, nt_ok = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 2, 0, nt_ctr[..], nt_src[..]);
    var nt_dec: u8[>..] = [];
    nt_dec.resize(nt_n, 0);
    let _, nt_ok2 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 2, 0, nt_dec[..], nt_ctr[..]);
    check(nt_ok && nt_ok2 && nt_crc == crc32c(nt_ctr[..]) && nt_dec[..] == nt_src[..], "t3: >=256KiB NT AES-CTR+CRC32C round-trip");

    // `aes128_ctr_nt_crc32c` fail-closed on bad len/key/nonce & 32-bit counter wraparound
    var s1: u8[17] = [0; 17];
    let s2: u8[18] = [0; 18];
    let _, bad_ctr1 = crypto::aes128_ctr_nt_crc32c(k4[..15], n4[..], 1, 0, s1[..], s1[..]);
    let _, bad_ctr2 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..11], 1, 0, s1[..], s1[..]);
    let _, bad_ctr3 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 1, 0, s1[..], s2[..]);
    let _, bad_ctr4 = crypto::aes128_ctr_nt_crc32c(k4[..], n4[..], 0xFFFFFFFF, 0, s1[..], s1[..]);
    check(!bad_ctr1 && !bad_ctr2 && !bad_ctr3 && !bad_ctr4, "t3: aes128_ctr_nt_crc32c fail-closed on bad key/nonce/len/ctr-wrap");

    // `aes_hash64` seed sensitivity + misalignment parity
    let h0 = crypto::aes_hash64(big[5..69], 0x1111, 0x2222);
    var aligned: u8[64] = [0; 64];
    copy_from(aligned[..], big[5..69]);
    let h0_al = crypto::aes_hash64(aligned[..], 0x1111, 0x2222);
    let h1 = crypto::aes_hash64(aligned[..], 0x1112, 0x2222);
    let h2 = crypto::aes_hash64(aligned[..], 0x1111, 0x2223);
    check(h0 == h0_al && h0 != h1 && h0 != h2 && h1 != h2, "t3: aes_hash64 alignment parity + seed0/seed1 sensitivity");
}

fn test_t4_wire_flag_aead() {
    var s = sim::Sim {}; sim::init_seed(s, 42, 1000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 65536);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { n_shards: 2, durability: gfork_kv::Durability.QuorumSync, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    let key16 = must_hex("00112233445566778899aabbccddeeff");
    let n_set = must_hex("0102030405060708090a0b01");
    let n_get = must_hex("0102030405060708090a0b02");
    let n_lz4 = must_hex("0102030405060708090a0b03");
    let n_ext = must_hex("0102030405060708090a0b04");

    var sc = gfork_wire::WireScratch {};
    check(!gfork_wire::wire_scratch_set_aead_key(sc, key16[..15], true), "t4: reject 15B wire AEAD key");
    check(gfork_wire::wire_scratch_set_aead_key(sc, key16[..], true), "t4: set 16B wire AEAD key + require_aead");

    // 1. Plaintext downgrade attack MUST fail with AEAD_REQUIRED when require_aead == true!
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_SET, 10, "k_plain", "v_plain", rx);
    let c0, cl0 = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(c0 == rx.len && !cl0, "t4: plaintext downgrade handled cleanly");
    var rpos: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0;
    var rval: u8[>..] = [];
    check(gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval), "t4: decode AEAD_REQUIRED resp");
    check(rst == gfork_wire::ST_ERR && rval[..] == "AEAD_REQUIRED", "t4: plaintext blocked with AEAD_REQUIRED");
    check(!gfork_kv::kv_exists(kv, "k_plain"), "t4: rejected plaintext OP_SET did not mutate KV");

    // 2. AEAD OP_SET + AEAD OP_GET round-trip (encrypted BOTH ways!)
    let nonce_before_2 = sc.aead_tx_nonce;
    rx.clear(); tx.clear();
    check(gfork_wire::encode_req_aead(gfork_wire::OP_SET, 0, 11, "secret_k", "top-secret-payload-54a", key16[..], n_set[..], rx), "t4: encode AEAD OP_SET");
    check(gfork_wire::encode_req_aead(gfork_wire::OP_GET, 0, 12, "secret_k", "", key16[..], n_get[..], rx), "t4: encode AEAD OP_GET");
    // Verify plaintext payload does NOT appear on the wire!
    check(find_bytes(rx[..], "top-secret-payload-54a") < 0, "t4: ciphertext hides plaintext on wire");
    let c1, cl1 = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(c1 == rx.len && !cl1, "t4: AEAD SET+GET dispatched");
    check(find_bytes(tx[..], "top-secret-payload-54a") < 0, "t4: AEAD GET response hides plaintext on wire");
    // Plain non-AEAD `decode_resp_val` MUST reject AEAD response (no silent misparse!)
    rpos = 0;
    check(!gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rpos == 0, "t4: plain decode_resp_val rejects AEAD resp");
    // `decode_resp_val_aead` decrypts BOTH responses cleanly AND verifies distinct monotonic TX nonces (no GCM nonce reuse!)
    let f1_start = rpos;
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval), "t4: decode AEAD SET resp");
    check(rst == gfork_wire::ST_OK && rrid == 11 && rval[..] == "OK", "t4: AEAD SET resp OK");
    let f2_start = rpos;
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval), "t4: decode AEAD GET resp");
    check(rst == gfork_wire::ST_OK && rrid == 12 && rval[..] == "top-secret-payload-54a", "t4: AEAD GET resp decrypted exact");
    check(tx[f1_start + gfork_wire::RESP_HDR_BYTES..f1_start + gfork_wire::RESP_HDR_BYTES + 12] !=
          tx[f2_start + gfork_wire::RESP_HDR_BYTES..f2_start + gfork_wire::RESP_HDR_BYTES + 12],
          "t4: pipelined AEAD responses use distinct 12B nonces (no GCM nonce reuse)");
    check(sc.aead_tx_nonce == nonce_before_2 + 2, "t4: sc.aead_tx_nonce incremented by exact frame count");

    // Reject illegal extra_flags (`WIRE_FLAG_MORE`/`WIRE_FLAG_EXT`) & `decode_req_stream_chunks` rejecting `WIRE_FLAG_AEAD`
    var bad_fl_out: u8[>..] = [];
    check(!gfork_wire::encode_req_aead(gfork_wire::OP_SET, gfork_wire::WIRE_FLAG_MORE, 1, "k", "v", key16[..], n_set[..], bad_fl_out), "t4: encode_req_aead rejects WIRE_FLAG_MORE");
    check(!gfork_wire::encode_resp_aead(gfork_wire::ST_OK, gfork_wire::WIRE_FLAG_EXT, 1, 1, "v", key16[..], n_set[..], bad_fl_out), "t4: encode_resp_aead rejects WIRE_FLAG_EXT");
    var st_pos: i64 = 0; var st_op: u8 = 0; var st_rid: u32 = 0; var st_k: u8[>..] = []; var st_p: u8[>..] = [];
    check(!gfork_wire::decode_req_stream_chunks(rx[..], st_pos, st_op, st_rid, st_k, st_p), "t4: decode_req_stream_chunks rejects WIRE_FLAG_AEAD");

    // 3. Combined `WIRE_FLAG_AEAD | WIRE_FLAG_LZ4` on 3 KiB compressible value
    var big_v: u8[>..] = [];
    for i in 0..3072 { big_v.push((65 + (i % 13)) as! u8); }
    rx.clear(); tx.clear();
    check(gfork_wire::encode_req_aead(gfork_wire::OP_SET, gfork_wire::WIRE_FLAG_LZ4, 13, "k_lz4", big_v[..], key16[..], n_lz4[..], rx), "t4: encode AEAD+LZ4 OP_SET");
    check(rx.len < 1500, "t4: AEAD+LZ4 compressed payload before sealing");
    let c2, cl2 = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(c2 == rx.len && !cl2, "t4: AEAD+LZ4 SET dispatched");
    var got_lz4: u8[>..] = [];
    let flz, ok_lz = gfork_kv::kv_get(kv, core, dev, s, "k_lz4", got_lz4);
    check(ok_lz && flz && got_lz4[..] == big_v[..], "t4: AEAD+LZ4 stored exact uncompressed value");

    // 4. Combined `WIRE_FLAG_EXT | WIRE_FLAG_AEAD` with multi-tenant isolation + non-SET/GET AEAD ops (OP_INCR, OP_DEL, OP_DOC_PUT/GET)
    sc.multi_tenant = true;
    rx.clear(); tx.clear();
    let ext = gfork_wire::WireExtHdr { trace_hi: 1, trace_lo: 2, span_id: 3, min_lsn: 0, tenant_id: 77 };
    check(gfork_wire::encode_req_ext_aead(gfork_wire::OP_SET, 0, 14, ext, "tk", "tenant77_secret", key16[..], n_ext[..], rx), "t4: encode EXT+AEAD OP_SET");
    let c3, cl3 = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(c3 == rx.len && !cl3, "t4: EXT+AEAD SET dispatched");
    sc.multi_tenant = false;

    // Non-SET/GET AEAD ops: OP_INCR, OP_DEL, OP_DOC_PUT, OP_DOC_GET MUST seal responses with WIRE_FLAG_AEAD!
    rx.clear(); tx.clear();
    check(gfork_wire::encode_req_aead(gfork_wire::OP_INCR, 0, 20, "ctr_aead", "", key16[..], n_set[..], rx), "t4: encode AEAD OP_INCR");
    check(gfork_wire::encode_req_aead(gfork_wire::OP_DOC_PUT, 0, 21, "doc_aead", "{\"secret\":\"doc-hidden-54a\"}", key16[..], n_get[..], rx), "t4: encode AEAD OP_DOC_PUT");
    check(gfork_wire::encode_req_aead(gfork_wire::OP_DOC_GET, 0, 22, "doc_aead", "", key16[..], n_lz4[..], rx), "t4: encode AEAD OP_DOC_GET");
    check(gfork_wire::encode_req_aead(gfork_wire::OP_DEL, 0, 23, "ctr_aead", "", key16[..], n_ext[..], rx), "t4: encode AEAD OP_DEL");
    let c_misc, cl_misc = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(c_misc == rx.len && !cl_misc, "t4: AEAD INCR/DOC/DEL dispatched");
    check(find_bytes(tx[..], "doc-hidden-54a") < 0, "t4: AEAD OP_DOC_GET response hides plaintext on wire");
    rpos = 0;
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval) && rst == gfork_wire::ST_OK && rrid == 20 && rval[..] == "1", "t4: AEAD OP_INCR resp decrypted");
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval) && rst == gfork_wire::ST_OK && rrid == 21, "t4: AEAD OP_DOC_PUT resp decrypted");
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval) && rst == gfork_wire::ST_OK && rrid == 22 && find_bytes(rval[..], "doc-hidden-54a") >= 0, "t4: AEAD OP_DOC_GET resp decrypted exact");
    check(gfork_wire::decode_resp_val_aead(tx[..], rpos, key16[..], rst, rrid, rlsn, rval) && rst == gfork_wire::ST_OK && rrid == 23 && rval[..] == "1", "t4: AEAD OP_DEL resp decrypted");
    check(sc.aead_tmp.len == 0 && sc.lz4_tmp.len == 0 && sc.val_tmp.len == 0, "t4: scratch buffers zeroized & cleared after AEAD pipeline");

    // 4b. `dispatch_auto_pipeline_with` rejects plaintext RESP3 bypass when `require_aead == true`!
    var rsc = gfork_wire::RespScratch {};
    tx.clear();
    let c_resp, cl_resp = gfork_wire::dispatch_auto_pipeline_with(kv, core, dev, s, "*1\r\n$4\r\nPING\r\n", tx, sc, rsc);
    check(c_resp == 0 && cl_resp, "t4: dispatch_auto_pipeline_with rejects RESP3 under require_aead");

    // 4c. Forged EXT+AEAD frame (`min_lsn = 999999`) MUST return BAD_AEAD + close WITHOUT mutating `sc.traced_ops`!
    let prev_traced = sc.traced_ops;
    rx.clear(); tx.clear();
    let ext_hi = gfork_wire::WireExtHdr { trace_hi: 9, trace_lo: 9, span_id: 9, min_lsn: 999999, tenant_id: 0 };
    assert(gfork_wire::encode_req_ext_aead(gfork_wire::OP_GET, 0, 24, ext_hi, "secret_k", "", key16[..], n_ext[..], rx));
    rx[rx.len - 1] ^= 0x01; // forge tag
    let _, cl_fext = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    rpos = 0;
    check(cl_fext && gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rval[..] == "BAD_AEAD", "t4: forged EXT+AEAD returns BAD_AEAD (not STALE_LSN)");
    check(sc.traced_ops == prev_traced, "t4: forged EXT+AEAD did not mutate sc.traced_ops");

    // 4d. Nonce exhaustion (`aead_tx_nonce = 0`) MUST fail closed with `close == true` and emit 0 plaintext!
    let saved_nonce = sc.aead_tx_nonce;
    sc.aead_tx_nonce = 0;
    rx.clear(); tx.clear();
    assert(gfork_wire::encode_req_aead(gfork_wire::OP_GET, 0, 25, "secret_k", "", key16[..], n_get[..], rx));
    let _, cl_nox = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    check(cl_nox && tx.len == 0, "t4: nonce exhaustion fails closed with close=true & 0 leaked bytes");
    sc.aead_tx_nonce = saved_nonce;

    // 5. Adversarial tampered tag & tampered AAD (req_id flip + key byte flip) MUST fail closed with BAD_AEAD + close!
    rx.clear(); tx.clear();
    assert(gfork_wire::encode_req_aead(gfork_wire::OP_SET, 0, 15, "k_tamper", "should_not_commit", key16[..], n_set[..], rx));
    var rx_tag: u8[>..] = []; rx_tag.append(rx[..]);
    rx_tag[rx_tag.len - 1] ^= 0xFF; // flip last tag byte
    let _, cl_tag = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx_tag[..], tx, sc);
    rpos = 0;
    check(cl_tag && gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rst == gfork_wire::ST_ERR && rval[..] == "BAD_AEAD", "t4: tampered tag rejected with BAD_AEAD + close");
    check(!gfork_kv::kv_exists(kv, "k_tamper"), "t4: tampered tag did not mutate KV");
    check(sc.aead_tmp.len == 0, "t4: aead_tmp cleared after tampered tag");

    tx.clear();
    var rx_aad: u8[>..] = []; rx_aad.append(rx[..]);
    rx_aad[4] ^= 0x01; // flip req_id byte in header (covered by AAD!)
    let _, cl_aad = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx_aad[..], tx, sc);
    rpos = 0;
    check(cl_aad && gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rst == gfork_wire::ST_ERR && rval[..] == "BAD_AEAD", "t4: tampered header AAD rejected with BAD_AEAD");
    check(!gfork_kv::kv_exists(kv, "k_tamper"), "t4: tampered header AAD did not mutate KV");

    tx.clear();
    var rx_key: u8[>..] = []; rx_key.append(rx[..]);
    rx_key[16] ^= 0x01; // flip first key byte (covered by AAD!)
    let _, cl_key = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx_key[..], tx, sc);
    rpos = 0;
    check(cl_key && gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rst == gfork_wire::ST_ERR && rval[..] == "BAD_AEAD", "t4: tampered key AAD rejected with BAD_AEAD");

    // 6. `encode_resp_aead` + `WIRE_FLAG_LZ4` round-trip, plaintext downgrade reject, tampered tag & corrupt LZ4 inside AEAD!
    var aead_lz4_resp: u8[>..] = [];
    check(gfork_wire::encode_resp_aead(gfork_wire::ST_OK, gfork_wire::WIRE_FLAG_LZ4, 98, 7, big_v[..], key16[..], n_lz4[..], aead_lz4_resp), "t4: encode AEAD+LZ4 resp");
    check(aead_lz4_resp.len < 1500, "t4: AEAD+LZ4 resp compressed before sealing");
    rpos = 0;
    check(gfork_wire::decode_resp_val_aead(aead_lz4_resp[..], rpos, key16[..], rst, rrid, rlsn, rval) && rst == gfork_wire::ST_OK && rrid == 98 && rlsn == 7 && rval[..] == big_v[..], "t4: decode AEAD+LZ4 resp exact");

    var plain_resp: u8[>..] = [];
    gfork_wire::encode_resp(gfork_wire::ST_OK, 99, 5, "plaintext_downgrade", plain_resp);
    rpos = 0; rval.clear(); rval.append("OLD");
    check(!gfork_wire::decode_resp_val_aead(plain_resp[..], rpos, key16[..], rst, rrid, rlsn, rval) && rpos == 0 && rval.len == 0, "t4: decode_resp_val_aead rejects plaintext downgrade");

    var aead_resp: u8[>..] = [];
    assert(gfork_wire::encode_resp_aead(gfork_wire::ST_OK, 0, 99, 5, "secret_resp", key16[..], n_get[..], aead_resp));
    aead_resp[aead_resp.len - 1] ^= 0x40;
    rpos = 0;
    check(!gfork_wire::decode_resp_val_aead(aead_resp[..], rpos, key16[..], rst, rrid, rlsn, rval) && rpos == 0 && rval.len == 0, "t4: decode_resp_val_aead rejects tampered tag");

    // 7. `wire_scratch_zeroize_keys` zeroes key material, resets `aead_tx_nonce = 0`, and disables AEAD cleanly
    gfork_wire::wire_scratch_zeroize_keys(sc);
    var key_z = !sc.has_aead_key && !sc.require_aead && sc.aead_tx_nonce == 0;
    for b in sc.aead_key { if b != 0 { key_z = false; } }
    check(key_z, "t4: wire_scratch_zeroize_keys wipes aead_key & resets flags+nonce");

    // Fail-closed when AEAD frame arrives with no key configured
    tx.clear();
    let _, cl_nokey = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, sc);
    rpos = 0;
    check(cl_nokey && gfork_wire::decode_resp_val(tx[..], rpos, rst, rrid, rlsn, rval) && rval[..] == "BAD_AEAD", "t4: AEAD frame rejected when !has_aead_key");
}

fn test_t5_columns_cold_prefetch_parity() {
    // 1. Hot (<4 MiB) + short edge chunks (0, 1, 7, 31 rows) + `same_col` (`key_col == val_col`)
    var hot_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(hot_tbl, "k", gfork_columns::ColType.F64);
    gfork_columns::table_add_col(hot_tbl, "v", gfork_columns::ColType.F64);
    let edge_lens: i64[4] = [0, 1, 7, 31];
    var hot_ks: f64[>..] = [];
    var hot_vs: f64[>..] = [];
    var hot_exp_s: f64 = 0.0;
    var hot_exp_c: i64 = 0;
    var hot_same_s: f64 = 0.0;
    for el in edge_lens {
        hot_ks.clear(); hot_vs.clear();
        for i in 0..el {
            let k = (45 + i * 3) as f64;
            let v = (i + 1) as f64;
            hot_ks.push(k); hot_vs.push(v);
            if k > 50.0 { hot_exp_s += v; hot_exp_c += 1; hot_same_s += k; }
        }
        gfork_columns::push_rg_header(hot_tbl, el);
        gfork_columns::append_f64_chunk(hot_tbl, hot_ks[..]);
        gfork_columns::append_f64_chunk(hot_tbl, hot_vs[..]);
    }
    let hs, hc = gfork_columns::par_filter_sum_f64(hot_tbl, 0, 50.0, 1);
    let hs_same, hc_same = gfork_columns::par_filter_sum_f64(hot_tbl, 0, 50.0, 0);
    check(hc == hot_exp_c && hs == hot_exp_s && hc_same == hot_exp_c && hs_same == hot_same_s,
          "t5: hot (<4 MiB) + short edge chunks (0/1/7/31) + same_col parity");
    let tz = gfork_columns::f64_to_zone_u64(50.0);
    var edge_nta_ok = true;
    for rg in 0..4 {
        let ec0 = gfork_columns::chunk_at(hot_tbl, rg, 0);
        let ec1 = gfork_columns::chunk_at(hot_tbl, rg, 1);
        let a_s, a_c = gfork_columns::morsel_filter_sum_f64(hot_tbl.f64s[..], hot_tbl.valid_words[..], ec0, ec1, 50.0, tz, false);
        let b_s, b_c = gfork_columns::morsel_filter_sum_f64(hot_tbl.f64s[..], hot_tbl.valid_words[..], ec0, ec1, 50.0, tz, true);
        if a_s != b_s || a_c != b_c { edge_nta_ok = false; }
    }
    check(edge_nta_ok, "t5: short edge chunks (0/1/7/31) use_nta=true == false exact");

    // 2. Cold (>=4 MiB: 130 * 2048 * 2 f64 = 532,480 f64s >= 524,288) scan + slab-tail chunk (`rg=129`) + `same_col`!
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "k", gfork_columns::ColType.F64);
    gfork_columns::table_add_col(tbl, "v", gfork_columns::ColType.F64);
    var ks: f64[>..] = [];
    var vs: f64[>..] = [];
    let rg_rows: i64 = gfork_columns::RG_ROWS;
    var exp_sum: f64 = 0.0;
    var exp_cnt: i64 = 0;
    for rg in 0..130 {
        ks.clear(); vs.clear();
        for i in 0..rg_rows {
            let k = (((rg * rg_rows + i) * 17) % 100) as f64;
            let v = (((rg * rg_rows + i) * 31) % 16) as f64;
            ks.push(k);
            vs.push(v);
            if k > 50.0 { exp_sum += v; exp_cnt += 1; }
        }
        gfork_columns::push_rg_header(tbl, ks.len);
        gfork_columns::append_f64_chunk(tbl, ks[..]);
        gfork_columns::append_f64_chunk(tbl, vs[..]);
    }
    check(tbl.f64s.len >= 524288, "t5: table exceeds 4 MiB cold-scan threshold");
    let got_sum, got_cnt = gfork_columns::par_filter_sum_f64(tbl, 0, 50.0, 1);
    check(got_cnt == exp_cnt && got_sum == exp_sum, "t5: >=4 MiB cold par_filter_sum_f64 bit-exact parity");
    // Exercise explicit `use_nta = true` on BOTH first chunk (`rg=0`), last slab-tail chunk (`rg=129`), and `same_col`!
    let c0 = gfork_columns::chunk_at(tbl, 0, 0);
    let c1 = gfork_columns::chunk_at(tbl, 0, 1);
    let cl0 = gfork_columns::chunk_at(tbl, 129, 0);
    let cl1 = gfork_columns::chunk_at(tbl, 129, 1);
    let s_off, cnt_off = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], c0, c1, 50.0, tz, false);
    let s_on, cnt_on = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], c0, c1, 50.0, tz, true);
    let sl_off, cntl_off = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], cl0, cl1, 50.0, tz, false);
    let sl_on, cntl_on = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], cl0, cl1, 50.0, tz, true);
    let ss_off, cnts_off = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], c0, c0, 50.0, tz, false);
    let ss_on, cnts_on = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], c0, c0, 50.0, tz, true);
    check(s_off == s_on && cnt_off == cnt_on && cnt_on > 0 &&
          sl_off == sl_on && cntl_off == cntl_on && ss_off == ss_on && cnts_off == cnts_on,
          "t5: morsel_filter_sum_f64 use_nta=true == false on head, slab-tail, and same_col");

    // Fail-closed bounds guard on malformed ChunkMeta (`vc.len < kc.len` & OOB `k_off + n > f64s.len`)
    var bad_vc = c1;
    bad_vc.len = c0.len - 1;
    let bs1, bc1 = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], c0, bad_vc, 50.0, tz, false);
    var bad_kc = c0;
    bad_kc.off = tbl.f64s.len - 10;
    let bs2, bc2 = gfork_columns::morsel_filter_sum_f64(tbl.f64s[..], tbl.valid_words[..], bad_kc, c1, 50.0, tz, true);
    check(bs1 == 0.0 && bc1 == 0 && bs2 == 0.0 && bc2 == 0,
          "t5: morsel_filter_sum_f64 fail-closed on vc.len < kc.len & OOB offset");
}

fn test_t6_verify_hw_leaves_isa_and_pins() {
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    check(gbin.len > 0, "t6: resolve_goose_bin found goose");
    let gb: const u8[:] = gbin[..];

    // 1. `--self-test` verifies all 9 planted fault rejections (incl. ISA missing & C-leaf drift!)
    let st_r = proc::run([gb, "run", "--no-z3", "--no-bce", "tools/verify_hw_leaves.goose", "--", "--self-test", "--format=json"]);
    check(st_r.code == 0, "t6: verify_hw_leaves --self-test exit 0");
    check(find_bytes(st_r.out[..], "\"ok\":true") >= 0, "t6: verify_hw_leaves --self-test ok:true");

    // 2. Live `--no-cache --format=json` into isolated temp CAS dir verifies HW==SW A/B + ISA audit + 3 C-leaf BLAKE3 pins!
    var cas_tmp: u8[>..] = [];
    format(cas_tmp, temp_dir(), "/gfork_54a_hw_cas_", clock_ns());
    defer {
        var rdir: u8[>..] = [];
        format(rdir, cas_tmp[..], "/receipts");
        var ents: u8[>..] = [];
        if list_dir(rdir[..], ents) {
            each_split(ents[..], '\n') { e =>
                if e.len > 0 {
                    var fp: u8[>..] = [];
                    format(fp, rdir[..], "/", e);
                    let _ = delete_file(fp[..]);
                }
            };
        }
        let _ = delete_dir(rdir[..]);
        let _ = delete_dir(cas_tmp[..]);
    }
    let cd: const u8[:] = cas_tmp[..];
    let live_r = proc::run([gb, "run", "--no-z3", "--no-bce", "tools/verify_hw_leaves.goose", "--",
                            "--no-cache", "--cas-dir", cd, "--format=json"]);
    if live_r.code != 0 {
        eprint("t6 verify_hw_leaves live stderr:\n", live_r.err[..], "\nstdout:\n", live_r.out[..]);
    }
    check(live_r.code == 0, "t6: live verify_hw_leaves --no-cache exit 0");
    check(find_bytes(live_r.out[..], "\"ok\":true") >= 0, "t6: live verify_hw_leaves ok:true");
    check(find_bytes(live_r.out[..], "\"isa_ok\":true") >= 0, "t6: live verify_hw_leaves isa_ok:true");
    check(find_bytes(live_r.out[..], "\"c_leaf_pins\":{") >= 0, "t6: receipt JSON has c_leaf_pins");
    var j_nodes: json::Node[>..] = [];
    var j_dec: u8[>..] = [];
    let root, jerr = json::parse(live_r.out[..], j_nodes, j_dec);
    check(jerr.len == 0, "t6: live verify_hw_leaves JSON parses cleanly");
    let pins = json::member(root, "c_leaf_pins");
    let p_utf8, ok_pu = json::as_string(json::member(pins, "gs_valid_utf8"));
    let p_sha, ok_ps = json::as_string(json::member(pins, "gs_sha256"));
    let p_aes, ok_pa = json::as_string(json::member(pins, "gs_aes_gcm"));
    check(ok_pu && ok_ps && ok_pa && p_utf8.len == 64 && p_sha.len == 64 && p_aes.len == 64, "t6: all 3 C-leaf BLAKE3 pins are 64-hex");
    check(p_utf8 != p_sha && p_sha != p_aes && p_utf8 != p_aes, "t6: all 3 C-leaf BLAKE3 pins distinct");
    let isa = json::member(root, "isa_audit");
    let n_sha, _ = json::as_i64(json::member(isa, "sha256"));
    let n_aes, _ = json::as_i64(json::member(isa, "aesenc"));
    let n_crc, _ = json::as_i64(json::member(isa, "crc32"));
    let n_psh, _ = json::as_i64(json::member(isa, "vpshufb"));
    let n_pad, _ = json::as_i64(json::member(isa, "vpadd"));
    let n_fma, _ = json::as_i64(json::member(isa, "vfmadd"));
    #if TARGET_ARCH == "x86_64" {
        check(n_sha > 0 && n_aes > 0 && n_crc > 0 && n_psh > 0 && n_pad > 0 && n_fma > 0,
              "t6: x86_64 ISA audit proved sha256/aesenc/crc32/vpshufb/vpadd/vfmadd");
    }
    let rkey, ok_rk = json::as_string(json::member(root, "receipt_key"));
    var rcpt_raw: u8[>..] = [];
    check(ok_rk && rkey.len == 64 && cas::get_receipt(rkey, rcpt_raw, cd) &&
          find_bytes(rcpt_raw[..], p_utf8) >= 0 && find_bytes(rcpt_raw[..], p_sha) >= 0 &&
          find_bytes(rcpt_raw[..], p_aes) >= 0,
          "t6: persisted gfork.receipt.v1 contains all 3 C-leaf .text BLAKE3 pins");
}

fn main() {
    test_t1_skovoroda_hex();
    test_t2_shani_sha256_and_hmac();
    test_t3_aes128_gcm_and_hash();
    test_t4_wire_flag_aead();
    test_t5_columns_cold_prefetch_parity();
    test_t6_verify_hw_leaves_isa_and_pins();
    print("phase54a_hw_crypto_goose_verify: PASS=", g_pass, " FAIL=", g_fail);
    if g_fail != 0 { exit(1); }
}
