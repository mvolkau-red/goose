// Stage 54A (`54A-HW-CRYPTO-AEAD`): C Runtime CPUID Leaf-7 Fix, SHA-NI/AES-NI/NT-AEAD,
// AMD-Victim-L3 PREFETCHNTA, 64KiB Win32 Commit & io_ring ior_nt_caps Dedup Verification.
//
// Proves:
//   T1: CPUID caps (GS_CAP_AES/SHA/VICTIM_L3 + AVX2/FMA leaf-7 guard) & 12-way GOOSE_NO_HW closure
//   T2: FIPS 180-4 SHA-256 (1-blk, 2-blk, 4 KiB, unaligned non-64B-mult) HW == SW + fail-closed
//   T3: Keyed AES-NI gs_aes_hash64 HW == SW exact parity across 0..4096B, misaligned & seed0/seed1
//   T4: Triple-fused gs_aes128_ctr_nt_crc32c FIPS 197 + 0xFFFFFFFE wrap + 256KiB aligned/misaligned/64B-peel NT
//   T5: 1-pass gs_aes128_gcm_seal_nt / gs_aes128_gcm_open NIST SP 800-38D Cases 1-4 + 85B AAD + 256KiB NT + tamper zeroize
//   T6: io_ring ior_copy_nt_crc32c + goose_ior_nt_caps exact GOOSE_NO_HW mirror + gs_prefetch_nta_amd_slice smoke

import std;
import os;
import proc;
import vsimd;
import http_io;

const CAP_AES: u64 = 1 << 13;
const CAP_SHA: u64 = 1 << 14;
const CAP_VICTIM_L3: u64 = 1 << 15;

extern fn hw_caps_rt() -> u64 = "gs_hw_caps_rt";
extern fn sha256_blocks(st0: u32&, blocks: const u8[:]) -> i64 = "gs_sha256_blocks";
pure extern fn aes_hash64(data: const u8[:], seed0: u64, seed1: u64) -> u64 = "gs_aes_hash64";
extern fn aes128_ctr_nt_crc32c(key16: const u8[:], nonce12: const u8[:], init_ctr: u32,
                               init_crc: u32, dst: u8[:], src: const u8[:]) -> u32 = "gs_aes128_ctr_nt_crc32c";
extern fn aes128_gcm_seal_nt(key16: const u8[:], nonce12: const u8[:], aad: const u8[:],
                             dst: u8[:], src: const u8[:], tag16: u8[:]) -> i64 = "gs_aes128_gcm_seal_nt";
extern fn aes128_gcm_open(key16: const u8[:], nonce12: const u8[:], aad: const u8[:],
                          dst: u8[:], src: const u8[:], tag16: u8[:]) -> i64 = "gs_aes128_gcm_open";
extern fn prefetch_nta_amd_slice(buf: const u8[:], off: i64) = "gs_prefetch_nta_amd_slice";
pure extern fn crc32c_hw(init_crc: u32, data: const u8[:]) -> u32 = "gs_crc32c_hw";

fn hex_nibble(c: u8) -> u8 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return (c - 'a') + 10; }
    if c >= 'A' && c <= 'F' { return (c - 'A') + 10; }
    assert(false);
    return 0;
}

fn from_hex(s: const u8[:]) -> u8[] {
    assert((s.len & 1) == 0);
    var out: u8[>..] = [];
    var i: i64 = 0;
    while i < s.len {
        out.push((hex_nibble(s[i]) << 4) | hex_nibble(s[i + 1]));
        i += 2;
    }
    return out[..];
}

fn eq_bytes(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i] != b[i] { return false; }
    }
    return true;
}

fn all_zero(a: const u8[:]) -> bool {
    for i in 0..a.len {
        if a[i] != 0 { return false; }
    }
    return true;
}

fn sha256_init() -> u32[8] {
    return [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
}

fn sha256_digest(msg: const u8[:]) -> u32[8] {
    var st = sha256_init();
    var off: i64 = 0;
    let full = (msg.len / 64) * 64;
    if full > 0 {
        let nb = sha256_blocks(st[0], msg[..full]);
        assert(nb == full / 64);
        off = full;
    }
    let rem = msg.len - off;
    var tail: u8[128] = [0; 128];
    for i in 0..rem { tail[i] = msg[off + i]; }
    tail[rem] = 0x80;
    let total_blk: i64 = if rem < 56 { 64 } else { 128 };
    let bit_len = (msg.len as! u64) * 8;
    for i in 0..8 {
        tail[total_blk - 8 + i] = ((bit_len >> (((7 - i) * 8) as! u64)) & 255) as! u8;
    }
    let nb_tail = sha256_blocks(st[0], tail[..total_blk]);
    assert(nb_tail == total_blk / 64);
    return st;
}

fn expected_ior_caps(caps: u64) -> u32 {
    var e: u32 = 0;
    if (caps & vsimd::CAP_NT) != 0 { e |= 1; }
    if (caps & vsimd::CAP_AVX2) != 0 { e |= 2; }
    if (caps & vsimd::CAP_SSE42) != 0 { e |= 4; }
    if (caps & vsimd::CAP_PCLMUL) != 0 { e |= 8; }
    return e;
}

fn find_goose_bin() -> u8[] {
    var exe: u8[>..] = [];
    if env("GOOSE_BIN", exe) && exe.len > 0 { return exe[..]; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win_fast/goose.exe") { return "build_win_fast/goose.exe"; }
        if file_exists("build_win/goose.exe") { return "build_win/goose.exe"; }
        return "goose.exe";
    } else {
        if file_exists("build/goose") { return "build/goose"; }
        return "goose";
    }
}

fn build_env_block(no_hw: const u8[:]) -> u8[] {
    var out: u8[>..] = [];
    var std_v: u8[>..] = [];
    if env("GOOSE_STDLIB", std_v) && std_v.len > 0 {
        out.append("GOOSE_STDLIB=");
        out.append(std_v[..]);
        out.push(0);
    } else {
        out.append("GOOSE_STDLIB=stdlib");
        out.push(0);
    }
    out.append("GOOSE_NO_HW=");
    out.append(no_hw);
    out.push(0);
    return out[..];
}

// Compute deterministic digest across ALL crypto/NT/io_ring primitives for HW vs SW parity!
fn compute_parity_signature(deep_nt: bool) -> u8[] {
    // 1. SHA-256 4 KiB multi-block (all 8 state words checked!)
    var msg4k: u8[>..] = [];
    msg4k.resize(4096, 0);
    for i in 0..4096 { msg4k[i] = ((i * 73 + 19) & 255) as! u8; }
    let sh = sha256_digest(msg4k[..]);

    // 2. Keyed gs_aes_hash64 across sizes 0..4096 + misaligned slices
    let sizes: i64[13] = [0, 1, 7, 15, 16, 17, 31, 32, 63, 64, 65, 255, 4096];
    var h_acc: u64 = 0;
    for sz in sizes {
        let h1 = aes_hash64(msg4k[..sz], 0x0123456789abcdef, 0xfedcba9876543210);
        h_acc ^= h1 + ((sz as! u64) * 0x9e3779b97f4a7c15);
        if sz + 3 <= 4096 {
            let h2 = aes_hash64(msg4k[3..(3 + sz)], 0x1111222233334444, 0x5555666677778888);
            h_acc = (h_acc << 7) | (h_acc >> 57);
            h_acc ^= h2;
        }
    }

    // 3. CTR 32-bit counter wraparound (0xFFFFFFFE -> 0xFFFFFFFF -> 0x00000000 -> 0x00000003)
    let key = from_hex("feffe9928665731c6d6a8f9467308308");
    let nonce = from_hex("cafebabefacedbaddecaf888");
    var wrap_ct: u8[95] = [0; 95];
    let wrap_crc = aes128_ctr_nt_crc32c(key[..], nonce[..], 0xFFFFFFFE, 0x44332211, wrap_ct[..], msg4k[..95]);
    assert(wrap_crc == crc32c_hw(0x44332211, wrap_ct[..]));
    let wrap_hash = aes_hash64(wrap_ct[..], 0x1212, 0x3434);

    // 4. Triple-fused gs_aes128_ctr_nt_crc32c across 256KiB+31:
    //    - 16B-aligned-non-64B-aligned dst[16..] exercises 64B WC cache-line peel + NT loop!
    //    - misaligned dst[1..] + src[3..] exercises NT alignment fail-safe fallback!
    let big_n: i64 = 262144 + 31;
    var pt: u8[>..] = [];
    pt.resize(big_n + 32, 0);
    for i in 0..pt.len { pt[i] = ((i * 131 + 7) & 255) as! u8; }
    var ct_ctr: u8[>..] = [];
    ct_ctr.resize(big_n + 32, 0);
    let ctr_crc = aes128_ctr_nt_crc32c(key[..], nonce[..], 2, 0x12345678, ct_ctr[16..(16 + big_n)], pt[..big_n]);
    assert(ctr_crc == crc32c_hw(0x12345678, ct_ctr[16..(16 + big_n)]));
    let ctr_ct_hash = aes_hash64(ct_ctr[16..(16 + big_n)], 0xaaaa, 0xbbbb);

    var ct_mis: u8[>..] = [];
    ct_mis.resize(big_n + 16, 0);
    let mis_crc = aes128_ctr_nt_crc32c(key[..], nonce[..], 2, 0x12345678, ct_mis[1..(1 + big_n)], pt[..big_n]);
    assert(mis_crc == ctr_crc);
    assert(eq_bytes(ct_mis[1..(1 + big_n)], ct_ctr[16..(16 + big_n)]));

    // 5. 1-pass gs_aes128_gcm_seal_nt + gs_aes128_gcm_open on 256KiB+31 with 85B multi-block AAD
    //    and 16B-aligned-non-64B-aligned dst[16..] (exercises 64B peel + 4-way GHASH + NT store!)
    var aad85: u8[85] = [0; 85];
    for i in 0..85 { aad85[i] = ((i * 41 + 9) & 255) as! u8; }
    var ct_gcm: u8[>..] = [];
    ct_gcm.resize(big_n + 32, 0);
    var tag: u8[16] = [0; 16];
    assert(aes128_gcm_seal_nt(key[..], nonce[..], aad85[..], ct_gcm[16..(16 + big_n)], pt[..big_n], tag[..]) == 1);
    var dec: u8[>..] = [];
    dec.resize(big_n + 16, 0);
    assert(aes128_gcm_open(key[..], nonce[..], aad85[..], dec[..big_n], ct_gcm[16..(16 + big_n)], tag[..]) == 1);
    assert(eq_bytes(dec[..big_n], pt[..big_n]));
    let gcm_ct_hash = aes_hash64(ct_gcm[16..(16 + big_n)], 0xcccc, 0xdddd);
    let gcm_tag_hash = aes_hash64(tag[..], 0xeeee, 0xffff);

    if deep_nt {
        // Misaligned dst[7..] + src[3..] GCM at >= 256KiB + empty AAD + tamper NT zeroize
        let empty_aad: const u8[:] = "";
        var tag_e: u8[16] = [0; 16];
        assert(aes128_gcm_seal_nt(key[..], nonce[..], empty_aad, ct_mis[7..(7 + big_n)], pt[3..(3 + big_n)], tag_e[..]) == 1);
        assert(aes128_gcm_open(key[..], nonce[..], empty_aad, dec[..big_n], ct_mis[7..(7 + big_n)], tag_e[..]) == 1);
        assert(eq_bytes(dec[..big_n], pt[3..(3 + big_n)]));
        // Tampered tag on >= 256KiB output exercises gs_secure_zero -> gs_zero_nt_bytes!
        tag_e[0] ^= 1;
        dec[0] = 0xAA;
        dec[big_n - 1] = 0xBB;
        assert(aes128_gcm_open(key[..], nonce[..], empty_aad, dec[..big_n], ct_mis[7..(7 + big_n)], tag_e[..]) == 0);
        assert(all_zero(dec[..big_n]));

        // In-place 256KiB CTR & GCM round-trip (dst == src disables NT cleanly)
        var ip: u8[>..] = [];
        ip.append(pt[..big_n]);
        let ip_crc = aes128_ctr_nt_crc32c(key[..], nonce[..], 2, 0x12345678, ip[..], ip[..]);
        assert(ip_crc == ctr_crc);
        assert(eq_bytes(ip[..], ct_ctr[16..(16 + big_n)]));
        assert(aes128_gcm_seal_nt(key[..], nonce[..], empty_aad, ip[..], ip[..], tag_e[..]) == 1);
        assert(aes128_gcm_open(key[..], nonce[..], empty_aad, ip[..], ip[..], tag_e[..]) == 1);
        assert(eq_bytes(ip[..], ct_ctr[16..(16 + big_n)]));
    }

    // 6. http_io::ior_copy_nt_crc32c on 256KiB+31
    var io_dst: u8[>..] = [];
    io_dst.resize(big_n, 0);
    let io_crc = http_io::ior_copy_nt_crc32c(0x87654321, io_dst[..], pt[..big_n]);
    assert(io_crc == crc32c_hw(0x87654321, pt[..big_n]));
    assert(eq_bytes(io_dst[..], pt[..big_n]));

    return str("SH=", sh[0], ":", sh[1], ":", sh[2], ":", sh[3], ":", sh[4], ":", sh[5], ":", sh[6], ":", sh[7],
               " H=", h_acc, " W=", wrap_crc, ":", wrap_hash, " CTR=", ctr_crc, ":", ctr_ct_hash,
               " GCM=", gcm_ct_hash, ":", gcm_tag_hash, " IO=", io_crc);
}

fn test_t2_sha256_vectors_and_fail_closed(quiet: bool) {
    // NIST FIPS 180-4 "abc"
    let d_abc = sha256_digest("abc");
    assert(d_abc[0] == 0xba7816bf && d_abc[1] == 0x8f01cfea && d_abc[2] == 0x414140de && d_abc[3] == 0x5dae2223);
    assert(d_abc[4] == 0xb00361a3 && d_abc[5] == 0x96177a9c && d_abc[6] == 0xb410ff61 && d_abc[7] == 0xf20015ad);

    // NIST FIPS 180-4 2-block 56-byte vector
    let d_2blk = sha256_digest("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq");
    assert(d_2blk[0] == 0x248d6a61 && d_2blk[1] == 0xd20638b8 && d_2blk[2] == 0xe5c02693 && d_2blk[3] == 0x0c3e6039);
    assert(d_2blk[4] == 0xa33ce459 && d_2blk[5] == 0x64ff2167 && d_2blk[6] == 0xf6ecedd4 && d_2blk[7] == 0x19db06c1);

    // Fail-closed: empty & < 64B slices return 0 and leave ALL 8 state words untouched
    let init = sha256_init();
    var st = init;
    let empty: const u8[:] = "";
    assert(sha256_blocks(st[0], empty) == 0);
    for i in 0..8 { assert(st[i] == init[i]); }
    let short_buf: u8[63] = [0x42; 63];
    assert(sha256_blocks(st[0], short_buf[..]) == 0);
    for i in 0..8 { assert(st[i] == init[i]); }

    // Unaligned non-multiple-of-64 slice (130B at offset 3): processes 2 blocks, ignores trailing 2 bytes
    var raw: u8[140] = [0; 140];
    for i in 0..140 { raw[i] = ((i * 19 + 5) & 255) as! u8; }
    raw[131] = 0xDE;
    raw[132] = 0xAD;
    var st_130 = init;
    var st_128 = init;
    assert(sha256_blocks(st_130[0], raw[3..133]) == 2);
    assert(sha256_blocks(st_128[0], raw[3..131]) == 2);
    for i in 0..8 { assert(st_130[i] == st_128[i]); }

    if !quiet { print("  [PASS] T2: SHA-256 FIPS 180-4 vectors + unaligned non-64B + fail-closed"); }
}

fn test_t3_aes_hash64_properties(quiet: bool) {
    let empty: const u8[:] = "";
    let h_e0 = aes_hash64(empty, 0, 0);
    let h_e1 = aes_hash64(empty, 1, 0);
    let h_e2 = aes_hash64(empty, 0, 1);
    assert(h_e0 != h_e1 && h_e0 != h_e2 && h_e1 != h_e2);

    // Both seed0 and seed1 key sensitivity & single-bit avalanche on 100B payload
    var buf: u8[100] = [0; 100];
    for i in 0..100 { buf[i] = (i * 5 + 3) as! u8; }
    let h_a = aes_hash64(buf[..], 0xdeadbeefcafebabe, 0x0123456789abcdef);
    let h_k0 = aes_hash64(buf[..], 0xdeadbeefcafebabf, 0x0123456789abcdef);
    let h_k1 = aes_hash64(buf[..], 0xdeadbeefcafebabe, 0x0123456789abcdee);
    assert(h_a != h_k0 && h_a != h_k1 && h_k0 != h_k1);
    buf[77] ^= 1;
    let h_b = aes_hash64(buf[..], 0xdeadbeefcafebabe, 0x0123456789abcdef);
    assert(h_a != h_b);

    // Misaligned slice produces identical hash as aligned copy
    var aligned: u8[64] = [0; 64];
    for i in 0..64 { aligned[i] = buf[5 + i]; }
    assert(aes_hash64(buf[5..69], 42, 99) == aes_hash64(aligned[..], 42, 99));
    if !quiet { print("  [PASS] T3: keyed gs_aes_hash64 seed0/seed1 sensitivity & misalignment parity"); }
}

fn test_t4_aes128_ctr_nt_crc32c(quiet: bool) {
    // NIST FIPS 197 Appendix B block vector via zero plaintext
    let fips_key = from_hex("2b7e151628aed2a6abf7158809cf4f3c");
    let fips_nonce = from_hex("3243f6a8885a308d313198a2");
    let fips_exp = from_hex("3925841d02dc09fbdc118597196a0b32");
    let zeros16: u8[16] = [0; 16];
    var out16: u8[16] = [0; 16];
    let c16 = aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 0xe0370734, 0, out16[..], zeros16[..]);
    assert(eq_bytes(out16[..], fips_exp[..]));
    assert(c16 == crc32c_hw(0, fips_exp[..]));

    // In-place encryption & decryption round-trip + misaligned slices
    var buf: u8[137] = [0; 137];
    var orig: u8[137] = [0; 137];
    for i in 0..137 { buf[i] = ((i * 29 + 11) & 255) as! u8; orig[i] = buf[i]; }
    let crc_enc = aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0x99887766, buf[3..134], buf[3..134]);
    assert(crc_enc == crc32c_hw(0x99887766, buf[3..134]));
    assert(!eq_bytes(buf[3..134], orig[3..134]));
    let _ = aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0, buf[3..134], buf[3..134]);
    assert(eq_bytes(buf[3..134], orig[3..134]));

    // Fail-closed: both overlap directions, dst_len < src_len, empty src, bad key/nonce len
    var ov: u8[64] = [0xaa; 64];
    assert(aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0x55aa55aa, ov[4..36], ov[0..32]) == 0x55aa55aa);
    assert(aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0x55aa55aa, ov[0..32], ov[4..36]) == 0x55aa55aa);
    assert(ov[4] == 0xaa && ov[0] == 0xaa);
    assert(aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0x77665544, out16[..15], zeros16[..]) == 0x77665544);
    let empty: const u8[:] = "";
    assert(aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..], 1, 0x77665544, out16[..], empty) == 0x77665544);
    assert(aes128_ctr_nt_crc32c(fips_key[..15], fips_nonce[..], 1, 0x11223344, out16[..], zeros16[..]) == 0x11223344);
    assert(aes128_ctr_nt_crc32c(fips_key[..], fips_nonce[..11], 1, 0x11223344, out16[..], zeros16[..]) == 0x11223344);
    if !quiet { print("  [PASS] T4: triple-fused gs_aes128_ctr_nt_crc32c FIPS 197 + in-place + fail-closed"); }
}

fn verify_gcm_case(key_h: const u8[:], iv_h: const u8[:],
                   aad_h: const u8[:], pt_h: const u8[:], ct_h: const u8[:], tag_h: const u8[:]) {
    let key = from_hex(key_h);
    let iv = from_hex(iv_h);
    let aad = from_hex(aad_h);
    let pt = from_hex(pt_h);
    let exp_ct = from_hex(ct_h);
    let exp_tag = from_hex(tag_h);

    var ct: u8[>..] = [];
    ct.resize(pt.len, 0);
    var tag: u8[16] = [0; 16];
    assert(aes128_gcm_seal_nt(key[..], iv[..], aad[..], ct[..], pt[..], tag[..]) == 1);
    assert(eq_bytes(ct[..], exp_ct[..]));
    assert(eq_bytes(tag[..], exp_tag[..]));

    var dec: u8[>..] = [];
    dec.resize(pt.len, 0x55);
    assert(aes128_gcm_open(key[..], iv[..], aad[..], dec[..], ct[..], tag[..]) == 1);
    assert(eq_bytes(dec[..], pt[..]));

    // Tampered tag (byte 0 and byte 15) -> fail-closed returns 0 AND zeroizes dst
    var bad_tag: u8[16] = [0; 16];
    for i in 0..16 { bad_tag[i] = tag[i]; }
    bad_tag[15] ^= 1;
    for i in 0..dec.len { dec[i] = 0x77; }
    assert(aes128_gcm_open(key[..], iv[..], aad[..], dec[..], ct[..], bad_tag[..]) == 0);
    assert(all_zero(dec[..]));
    bad_tag[15] ^= 1;
    bad_tag[0] ^= 0x80;
    for i in 0..dec.len { dec[i] = 0x77; }
    assert(aes128_gcm_open(key[..], iv[..], aad[..], dec[..], ct[..], bad_tag[..]) == 0);
    assert(all_zero(dec[..]));

    // Wrong key & wrong nonce -> fail-closed returns 0 AND zeroizes dst
    var bad_key: u8[16] = [0; 16];
    for i in 0..16 { bad_key[i] = key[i]; }
    bad_key[0] ^= 1;
    for i in 0..dec.len { dec[i] = 0x44; }
    assert(aes128_gcm_open(bad_key[..], iv[..], aad[..], dec[..], ct[..], tag[..]) == 0);
    assert(all_zero(dec[..]));

    var bad_iv: u8[12] = [0; 12];
    for i in 0..12 { bad_iv[i] = iv[i]; }
    bad_iv[0] ^= 1;
    for i in 0..dec.len { dec[i] = 0x33; }
    assert(aes128_gcm_open(key[..], bad_iv[..], aad[..], dec[..], ct[..], tag[..]) == 0);
    assert(all_zero(dec[..]));

    // Tampered ciphertext (when non-empty) -> fail-closed returns 0 AND zeroizes dst
    if ct.len > 0 {
        var bad_ct: u8[>..] = [];
        bad_ct.append(ct[..]);
        bad_ct[ct.len - 1] ^= 0x80;
        for i in 0..dec.len { dec[i] = 0x99; }
        assert(aes128_gcm_open(key[..], iv[..], aad[..], dec[..], bad_ct[..], tag[..]) == 0);
        assert(all_zero(dec[..]));
    }

    // Tampered AAD (when non-empty) -> fail-closed returns 0 AND zeroizes dst
    if aad.len > 0 {
        var bad_aad: u8[>..] = [];
        bad_aad.append(aad[..]);
        bad_aad[0] ^= 1;
        for i in 0..dec.len { dec[i] = 0x66; }
        assert(aes128_gcm_open(key[..], iv[..], bad_aad[..], dec[..], ct[..], tag[..]) == 0);
        assert(all_zero(dec[..]));
    }
}

fn test_t5_aes128_gcm_nist_and_tamper(quiet: bool) {
    // NIST SP 800-38D Test Case 1: empty PT, empty AAD
    verify_gcm_case(
        "00000000000000000000000000000000", "000000000000000000000000",
        "", "", "", "58e2fccefa7e3061367f1d57a4e7455a");
    // NIST SP 800-38D Test Case 2: 16B zero PT, empty AAD
    verify_gcm_case(
        "00000000000000000000000000000000", "000000000000000000000000",
        "", "00000000000000000000000000000000",
        "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf");
    // NIST SP 800-38D Test Case 3: 64B PT, empty AAD (exercises 4-way GHASH!)
    verify_gcm_case(
        "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4");
    // NIST SP 800-38D Test Case 4: 60B PT + 20B AAD (non-16B-aligned tails!)
    verify_gcm_case(
        "feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47");

    // In-place GCM seal/open + in-place tamper zeroize + multi-block 85B AAD + both overlap dirs + short dst
    let key = from_hex("feffe9928665731c6d6a8f9467308308");
    let iv = from_hex("cafebabefacedbaddecaf888");
    var aad85: u8[85] = [0; 85];
    for i in 0..85 { aad85[i] = ((i * 23 + 3) & 255) as! u8; }
    var buf: u8[73] = [0; 73];
    var orig: u8[73] = [0; 73];
    for i in 0..73 { buf[i] = ((i * 17 + 5) & 255) as! u8; orig[i] = buf[i]; }
    var tag: u8[16] = [0; 16];
    assert(aes128_gcm_seal_nt(key[..], iv[..], aad85[..], buf[..], buf[..], tag[..]) == 1);
    assert(!eq_bytes(buf[..], orig[..]));
    // In-place tamper must fail closed and zeroize buf!
    var ip_tamper: u8[73] = [0; 73];
    for i in 0..73 { ip_tamper[i] = buf[i]; }
    var bad_tag: u8[16] = [0; 16];
    for i in 0..16 { bad_tag[i] = tag[i]; }
    bad_tag[0] ^= 1;
    assert(aes128_gcm_open(key[..], iv[..], aad85[..], ip_tamper[..], ip_tamper[..], bad_tag[..]) == 0);
    assert(all_zero(ip_tamper[..]));

    assert(aes128_gcm_open(key[..], iv[..], aad85[..], buf[..], buf[..], tag[..]) == 1);
    assert(eq_bytes(buf[..], orig[..]));

    // Fail-closed: both overlap directions, dst_len < src_len, bad key/nonce/tag lens on seal & open
    assert(aes128_gcm_seal_nt(key[..], iv[..], aad85[..], buf[1..65], buf[0..64], tag[..]) == 0);
    assert(aes128_gcm_seal_nt(key[..], iv[..], aad85[..], buf[0..64], buf[1..65], tag[..]) == 0);
    assert(aes128_gcm_open(key[..], iv[..], aad85[..], buf[1..65], buf[0..64], tag[..]) == 0);
    assert(aes128_gcm_open(key[..], iv[..], aad85[..], buf[0..64], buf[1..65], tag[..]) == 0);
    assert(aes128_gcm_seal_nt(key[..], iv[..], aad85[..], buf[..72], orig[..], tag[..]) == 0);
    assert(aes128_gcm_open(key[..], iv[..], aad85[..], buf[..72], orig[..], tag[..]) == 0);
    assert(aes128_gcm_seal_nt(key[..15], iv[..], aad85[..], buf[..], orig[..], tag[..]) == 0);
    assert(aes128_gcm_open(key[..], iv[..11], aad85[..], buf[..], orig[..], tag[..]) == 0);
    assert(aes128_gcm_open(key[..], iv[..], aad85[..], buf[..], orig[..], tag[..15]) == 0);
    if !quiet { print("  [PASS] T5: NIST SP 800-38D AES-128-GCM Cases 1-4 + 85B AAD + in-place tamper zeroize"); }
}

fn test_t6_io_ring_and_prefetch_nta_amd(quiet: bool) {
    let caps = vsimd::caps();
    assert(http_io::ior_nt_caps() == expected_ior_caps(caps));

    var small: u8[4096] = [0; 4096];
    var small_dst: u8[4096] = [0; 4096];
    for i in 0..4096 { small[i] = ((i * 37 + 1) & 255) as! u8; }
    let c_small = http_io::ior_copy_nt_crc32c(0x11223344, small_dst[..], small[..]);
    assert(c_small == crc32c_hw(0x11223344, small[..]));
    assert(eq_bytes(small_dst[..], small[..]));

    // AuthenticAMD-only PREFETCHNTA wrapper: valid, edge, and out-of-bounds offsets must never fault
    prefetch_nta_amd_slice(small[..], 0);
    prefetch_nta_amd_slice(small[..], 4095);
    prefetch_nta_amd_slice(small[..], -1);
    prefetch_nta_amd_slice(small[..], 4096);
    if !quiet { print("  [PASS] T6: io_ring ior_nt_caps mirror + ior_copy_nt_crc32c + gs_prefetch_nta_amd_slice"); }
}

fn parse_u64_field(s: const u8[:], tag: const u8[:]) -> u64 {
    let p = find_bytes(s, tag);
    assert(p >= 0);
    var v: u64 = 0;
    var i = p + tag.len;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        v = v * 10 + (s[i] - '0');
        i += 1;
    }
    return v;
}

fn probe_caps(probe_bin: const u8[:], no_hw: const u8[:], base_sig: const u8[:], deep: bool) -> u64 {
    let env_blk = build_env_block(no_hw);
    let mode: const u8[:] = if deep { "--probe-deep" } else { "--probe" };
    let r = proc::run([probe_bin, mode], "", env_blk[..]);
    assert(r.code == 0);
    assert(find_bytes(r.out[..], base_sig) >= 0);
    let c = parse_u64_field(r.out[..], "CAPS=");
    let ic = parse_u64_field(r.out[..], "IOR=") as! u32;
    assert(ic == expected_ior_caps(c));
    return c;
}

fn test_t1_caps_and_cross_env_hw_sw_parity() {
    let c_inline = vsimd::caps();
    let c_rt = hw_caps_rt();
    assert(c_inline == c_rt);
    let base_sig = compute_parity_signature(true);

    // Compile THIS test file once to a native AOT binary and re-run it with `--probe`
    // across 12 `GOOSE_NO_HW` isolation envs for bit-exact HW == SW parity & cap closure.
    let exe = find_goose_bin();
    let tmp = temp_dir();
    let pid_v = pid();
    let probe_bin_path = str(tmp, "/p54a_hw_crypto_probe_", pid_v, if TARGET_OS == "windows" { ".exe" } else { "" });
    defer {
        let _ = delete_file(probe_bin_path[..]);
    }
    let exe_s: const u8[:] = exe[..];
    let bin_s: const u8[:] = probe_bin_path[..];
    let env_build = build_env_block("");
    let br = proc::run([exe_s, "build", "-O2", "--no-z3", "--no-bce", "-o", bin_s, "test/phase54a_hw_crypto_verify.goose"], "", env_build[..]);
    if br.code != 0 {
        print("probe build failed: ", br.err[..]);
        assert(false);
    }

    let cd = probe_caps(bin_s, "", base_sig[..], true);
    let ca = probe_caps(bin_s, "aes", base_sig[..], false);
    let cs = probe_caps(bin_s, "sha", base_sig[..], false);
    let cp = probe_caps(bin_s, "pclmul", base_sig[..], false);
    let c4 = probe_caps(bin_s, "sse42", base_sig[..], false);
    let c3 = probe_caps(bin_s, "ssse3", base_sig[..], false);
    let c2 = probe_caps(bin_s, "avx2", base_sig[..], false);
    let cf = probe_caps(bin_s, "fma", base_sig[..], false);
    let cn = probe_caps(bin_s, "nt", base_sig[..], true);
    let cv1 = probe_caps(bin_s, "pnta", base_sig[..], false);
    let cv2 = probe_caps(bin_s, "victim_l3", base_sig[..], false);
    let cz = probe_caps(bin_s, "all", base_sig[..], true);

    assert(cd == c_inline);
    assert(cz == 0);
    // Independence: `aes`, `sha`, `pclmul`, `sse42`, `fma`, `pnta`, `victim_l3` clear ONLY their own bit!
    assert(ca == (cd & ~CAP_AES));
    assert(cs == (cd & ~CAP_SHA));
    assert(cp == (cd & ~vsimd::CAP_PCLMUL));
    assert(c4 == (cd & ~vsimd::CAP_SSE42));
    assert(cf == (cd & ~vsimd::CAP_FMA));
    assert(cv1 == (cd & ~CAP_VICTIM_L3));
    assert(cv2 == (cd & ~CAP_VICTIM_L3));
    // Closure: `nt` -> NT|VICTIM_L3; `avx2` -> AVX2|AVX512|FMA; `ssse3` -> SSSE3|AVX2|AVX512|FMA|SHA
    assert(cn == (cd & ~(vsimd::CAP_NT | CAP_VICTIM_L3)));
    assert(c2 == (cd & ~(vsimd::CAP_AVX2 | vsimd::CAP_AVX512 | vsimd::CAP_FMA)));
    assert(c3 == (cd & ~(vsimd::CAP_SSSE3 | vsimd::CAP_AVX2 | vsimd::CAP_AVX512 | vsimd::CAP_FMA | CAP_SHA)));
    #if TARGET_ARCH == "x86_64" {
        assert((cd & vsimd::CAP_NT) != 0);
        // Leaf-7 & AES-NI non-vacuity guard: any BMI12 x86-64 CPU (Haswell+/Zen+) has AVX2, FMA, AES & PCLMUL!
        if (cd & vsimd::CAP_BMI12) != 0 {
            assert((cd & vsimd::CAP_AVX2) != 0 && (cd & vsimd::CAP_FMA) != 0);
            assert((cd & CAP_AES) != 0 && (cd & vsimd::CAP_PCLMUL) != 0);
            assert(ca != cd && cp != cd && c2 != cd && cf != cd);
        }
    }
    print("  [PASS] T1: CPUID caps (0x", hex_u64(cd), ") & 12-way GOOSE_NO_HW closure + bit-exact HW==SW parity");
}

fn hex_u64(v: u64) -> u8[] {
    let digits = "0123456789abcdef";
    var out: u8[>..] = [];
    var started = false;
    var sh: i64 = 60;
    while sh >= 0 {
        let nib = ((v >> (sh as! u64)) & 15) as! i64;
        if nib != 0 || started || sh == 0 {
            out.push(digits[nib]);
            started = true;
        }
        sh -= 4;
    }
    return out[..];
}

fn main() {
    let av = args();
    if av.len > 1 && (eq_bytes(av[1], "--probe") || eq_bytes(av[1], "--probe-deep")) {
        let deep = eq_bytes(av[1], "--probe-deep");
        let c0 = vsimd::caps();
        let c1 = hw_caps_rt();
        assert(c0 == c1);
        test_t2_sha256_vectors_and_fail_closed(true);
        test_t3_aes_hash64_properties(true);
        test_t4_aes128_ctr_nt_crc32c(true);
        test_t5_aes128_gcm_nist_and_tamper(true);
        test_t6_io_ring_and_prefetch_nta_amd(true);
        let sig = compute_parity_signature(deep);
        print("CAPS=", c0, " IOR=", http_io::ior_nt_caps(), " ", sig[..]);
        return;
    }
    print("=== Stage 54A: 54A-HW-CRYPTO-AEAD Verification ===");
    test_t2_sha256_vectors_and_fail_closed(false);
    test_t3_aes_hash64_properties(false);
    test_t4_aes128_ctr_nt_crc32c(false);
    test_t5_aes128_gcm_nist_and_tamper(false);
    test_t6_io_ring_and_prefetch_nta_amd(false);
    test_t1_caps_and_cross_env_hw_sw_parity();
    print("=== ALL 54A-HW-CRYPTO-AEAD TESTS PASSED ===");
}
