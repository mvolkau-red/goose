// Phase 34A1 / Phase 43A: Pure-Goose BLAKE3-256
// (Scalar + 4-Row XMM Single-Chunk SIMD + 4-Way SIMD128 + 8-Way AVX2 Transpose/vpshufb + SIMD Parent Merging).
// Verified bit-exact against official BLAKE3 v1.0 test vectors (standard, keyed, derive-key,
// single-block, multi-chunk Merkle tree, and large multi-megabyte segments).
import std, vsimd, binary;

namespace blake3;

const OUT_LEN:   i64 = 32;
const KEY_LEN:   i64 = 32;
const BLOCK_LEN: i64 = 64;
const CHUNK_LEN: i64 = 1024;

const CHUNK_START:         u32 = 1;
const CHUNK_END:           u32 = 2;
const PARENT:              u32 = 4;
const ROOT:                u32 = 8;
const KEYED_HASH:          u32 = 16;
const DERIVE_KEY_CONTEXT:  u32 = 32;
const DERIVE_KEY_MATERIAL: u32 = 64;

const IV0: u32 = 0x6A09E667;
const IV1: u32 = 0xBB67AE85;
const IV2: u32 = 0x3C6EF372;
const IV3: u32 = 0xA54FF53A;
const IV4: u32 = 0x510E527F;
const IV5: u32 = 0x9B05688C;
const IV6: u32 = 0x1F83D9AB;
const IV7: u32 = 0x5BE0CD19;

// Explicit message word schedule across all 7 BLAKE3 rounds (eliminates runtime permutation array).
// Round 0: 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
// Round 1: 2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8
// Round 2: 3,4,10,12,13,2,7,14,6,5,9,0,11,15,8,1
// Round 3: 10,7,12,9,14,3,13,15,4,0,11,2,5,8,1,6
// Round 4: 12,13,9,11,15,10,14,8,7,2,5,3,0,1,6,4
// Round 5: 9,14,11,5,8,12,15,1,13,3,0,10,2,6,4,7
// Round 6: 11,15,5,0,1,9,8,6,14,10,2,12,3,4,7,13

pure inline fn rd32_le(data: const u8[:], p: i64) -> u32 {
    return load_le32(data, p) as! u32;
}

inline fn wr32_le(out: u8[:], p: i64, v: u32) {
    store_le32(out, p, v);
}

pure inline fn rotr16(x: u32) -> u32 { (x >> 16) | (x << 16) }
pure inline fn rotr12(x: u32) -> u32 { (x >> 12) | (x << 20) }
pure inline fn rotr8(x: u32) -> u32  { (x >> 8) | (x << 24) }
pure inline fn rotr7(x: u32) -> u32  { (x >> 7) | (x << 25) }

inline fn g_scalar(v: u32[16]&, a: i64, b: i64, c: i64, d: i64, mx: u32, my: u32) {
    v[a] = v[a] + v[b] + mx;
    v[d] = rotr16(v[d] ^ v[a]);
    v[c] = v[c] + v[d];
    v[b] = rotr12(v[b] ^ v[c]);
    v[a] = v[a] + v[b] + my;
    v[d] = rotr8(v[d] ^ v[a]);
    v[c] = v[c] + v[d];
    v[b] = rotr7(v[b] ^ v[c]);
}

inline fn round_scalar(v: u32[16]&, m: const u32[16]&,
                       p0: i64, p1: i64, p2: i64, p3: i64,
                       p4: i64, p5: i64, p6: i64, p7: i64,
                       p8: i64, p9: i64, p10: i64, p11: i64,
                       p12: i64, p13: i64, p14: i64, p15: i64) {
    g_scalar(v, 0, 4, 8, 12, m[p0], m[p1]);
    g_scalar(v, 1, 5, 9, 13, m[p2], m[p3]);
    g_scalar(v, 2, 6, 10, 14, m[p4], m[p5]);
    g_scalar(v, 3, 7, 11, 15, m[p6], m[p7]);
    g_scalar(v, 0, 5, 10, 15, m[p8], m[p9]);
    g_scalar(v, 1, 6, 11, 12, m[p10], m[p11]);
    g_scalar(v, 2, 7, 8, 13, m[p12], m[p13]);
    g_scalar(v, 3, 4, 9, 14, m[p14], m[p15]);
}

inline fn compress_cv_scalar(cv: const u32[8]&, m: const u32[16]&, counter: u64,
                             block_len: u32, flags: u32, out_cv: u32[8]&) {
    var v: u32[16] = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        IV0, IV1, IV2, IV3,
        (counter & 0xFFFFFFFF) as! u32,
        ((counter >> 32) & 0xFFFFFFFF) as! u32,
        block_len,
        flags,
    ];
    round_scalar(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round_scalar(v, m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8);
    round_scalar(v, m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1);
    round_scalar(v, m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6);
    round_scalar(v, m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4);
    round_scalar(v, m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7);
    round_scalar(v, m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13);
    for i in 0..8 {
        out_cv[i] = v[i] ^ v[i + 8];
    }
    secure_zero_u32_raw(v[0], 16);
}

inline fn compress_xof_block_scalar(cv: const u32[8]&, m: const u32[16]&, counter: u64,
                                    block_len: u32, flags: u32, out64: u8[64]&) {
    var v: u32[16] = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        IV0, IV1, IV2, IV3,
        (counter & 0xFFFFFFFF) as! u32,
        ((counter >> 32) & 0xFFFFFFFF) as! u32,
        block_len,
        flags,
    ];
    round_scalar(v, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
    round_scalar(v, m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8);
    round_scalar(v, m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1);
    round_scalar(v, m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6);
    round_scalar(v, m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4);
    round_scalar(v, m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7);
    round_scalar(v, m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13);
    for i in 0..8 {
        wr32_le(out64[..], i * 4, v[i] ^ v[i + 8]);
        wr32_le(out64[..], (i + 8) * 4, v[i + 8] ^ cv[i]);
    }
    secure_zero_u32_raw(v[0], 16);
}

pure extern fn ct_barrier_u64(x: u64) -> u64 = "gs_ct_barrier_u64";
extern fn secure_zero_u32_raw(p: u32&, n: i64) = "gs_secure_zero_u32";

// 4-row 128-bit SIMD single-block compressor (r0..r3 in 4 XMM/V128/NEON registers, zero spills).
// Only invoked when `CAP_AVX2 | CAP_WASM128 | CAP_NEON` is active (all guaranteed little-endian).
inline fn shuf_u32x4(x: vsimd::u32x4, mask: vsimd::u8x16) -> vsimd::u32x4 {
    return vsimd::u8x16_as_u32x4(vsimd::pshufb_u8x16(vsimd::u32x4_as_u8x16(x), mask));
}

inline fn round_row4(r0: vsimd::u32x4&, r1: vsimd::u32x4&, r2: vsimd::u32x4&, r3: vsimd::u32x4&,
                     m: const u32[16]&,
                     p0: i64, p1: i64, p2: i64, p3: i64,
                     p4: i64, p5: i64, p6: i64, p7: i64,
                     p8: i64, p9: i64, p10: i64, p11: i64,
                     p12: i64, p13: i64, p14: i64, p15: i64,
                     rot16: vsimd::u8x16, rot8: vsimd::u8x16,
                     shl1: vsimd::u8x16, shl2: vsimd::u8x16, shl3: vsimd::u8x16) {
    let mxc = vsimd::u32x4 { v: [m[p0], m[p2], m[p4], m[p6]] };
    let myc = vsimd::u32x4 { v: [m[p1], m[p3], m[p5], m[p7]] };
    r0 = r0 + r1 + mxc;
    r3 = shuf_u32x4(r3 ^ r0, rot16);
    r2 = r2 + r3;
    r1 = vsimd::rotr_u32x4(r1 ^ r2, 12);
    r0 = r0 + r1 + myc;
    r3 = shuf_u32x4(r3 ^ r0, rot8);
    r2 = r2 + r3;
    r1 = vsimd::rotr_u32x4(r1 ^ r2, 7);

    r1 = shuf_u32x4(r1, shl1);
    r2 = shuf_u32x4(r2, shl2);
    r3 = shuf_u32x4(r3, shl3);

    let mxd = vsimd::u32x4 { v: [m[p8], m[p10], m[p12], m[p14]] };
    let myd = vsimd::u32x4 { v: [m[p9], m[p11], m[p13], m[p15]] };
    r0 = r0 + r1 + mxd;
    r3 = shuf_u32x4(r3 ^ r0, rot16);
    r2 = r2 + r3;
    r1 = vsimd::rotr_u32x4(r1 ^ r2, 12);
    r0 = r0 + r1 + myd;
    r3 = shuf_u32x4(r3 ^ r0, rot8);
    r2 = r2 + r3;
    r1 = vsimd::rotr_u32x4(r1 ^ r2, 7);

    r1 = shuf_u32x4(r1, shl3);
    r2 = shuf_u32x4(r2, shl2);
    r3 = shuf_u32x4(r3, shl1);
}

inline fn compress_cv_row4_masks(r0_in: vsimd::u32x4, r1_in: vsimd::u32x4,
                                 m: const u32[16]&, counter: u64,
                                 block_len: u32, flags: u32,
                                 rot16: vsimd::u8x16, rot8: vsimd::u8x16,
                                 shl1: vsimd::u8x16, shl2: vsimd::u8x16, shl3: vsimd::u8x16,
                                 r0_out: vsimd::u32x4&, r1_out: vsimd::u32x4&) {
    var r0 = r0_in;
    var r1 = r1_in;
    var r2 = vsimd::u32x4 { v: [IV0, IV1, IV2, IV3] };
    var r3 = vsimd::u32x4 { v: [
        (counter & 0xFFFFFFFF) as! u32,
        ((counter >> 32) & 0xFFFFFFFF) as! u32,
        block_len,
        flags,
    ] };
    round_row4(r0, r1, r2, r3, m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7, rot16, rot8, shl1, shl2, shl3);
    round_row4(r0, r1, r2, r3, m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13, rot16, rot8, shl1, shl2, shl3);
    r0_out = r0 ^ r2;
    r1_out = r1 ^ r3;
}

inline fn compress_cv_row4_in(r0_in: vsimd::u32x4, r1_in: vsimd::u32x4,
                              m: const u32[16]&, counter: u64,
                              block_len: u32, flags: u32,
                              r0_out: vsimd::u32x4&, r1_out: vsimd::u32x4&) {
    let rot16 = vsimd::u8x16 { v: [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13] };
    let rot8  = vsimd::u8x16 { v: [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12] };
    let shl1  = vsimd::u8x16 { v: [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3] };
    let shl2  = vsimd::u8x16 { v: [8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7] };
    let shl3  = vsimd::u8x16 { v: [12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] };
    compress_cv_row4_masks(r0_in, r1_in, m, counter, block_len, flags, rot16, rot8, shl1, shl2, shl3, r0_out, r1_out);
}

inline fn words_from_block(blk: const u8[:], m: u32[16]&) {
    var pbuf: u8[64] = [0; 64];
    defer secure_zero(pbuf[..]);
    let n = if blk.len > 64 { 64 } else { blk.len };
    var i: i64 = 0;
    while i + 8 <= n {
        store_le64(pbuf[..], i, load_le64(blk, i));
        i += 8;
    }
    while i < n {
        pbuf[i] = blk[i];
        i += 1;
    }
    for w in 0..16 {
        m[w] = rd32_le(pbuf[..], w * 4);
    }
}

simd fn hash_chunk_row4_simd(key: const u32[8]&, chunk: const u8[:], counter: u64,
                             flags: u32, is_root: bool, out_cv: u32[8]&) {
    let rot16 = vsimd::u8x16 { v: [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13] };
    let rot8  = vsimd::u8x16 { v: [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12] };
    let shl1  = vsimd::u8x16 { v: [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3] };
    let shl2  = vsimd::u8x16 { v: [8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7] };
    let shl3  = vsimd::u8x16 { v: [12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11] };
    var r0 = vsimd::u32x4 { v: [key[0], key[1], key[2], key[3]] };
    var r1 = vsimd::u32x4 { v: [key[4], key[5], key[6], key[7]] };
    var m: u32[16] = [0; 16];
    // CP-152: Dedicated single-block `<= 64 B` fast path (eliminates loop & flag branching for 64 B messages!).
    if chunk.len <= BLOCK_LEN {
        if chunk.len == BLOCK_LEN {
            for w in 0..16 { m[w] = rd32_le(chunk, w * 4); }
        } else if chunk.len > 0 {
            words_from_block(chunk, m);
        }
        var f = flags | CHUNK_START | CHUNK_END;
        if is_root { f |= ROOT; }
        compress_cv_row4_masks(r0, r1, m, counter, chunk.len as! u32, f, rot16, rot8, shl1, shl2, shl3, r0, r1);
        for i in 0..4 { out_cv[i] = r0.v[i]; out_cv[4 + i] = r1.v[i]; }
        return;
    }
    var off: i64 = 0;
    while off < chunk.len {
        let rem = chunk.len - off;
        let blen = if rem > BLOCK_LEN { BLOCK_LEN } else { rem };
        if blen == BLOCK_LEN {
            for w in 0..16 { m[w] = rd32_le(chunk, off + w * 4); }
        } else {
            words_from_block(chunk[off..off + blen], m);
        }
        var f = flags;
        if off == 0 { f |= CHUNK_START; }
        if off + blen == chunk.len {
            f |= CHUNK_END;
            if is_root { f |= ROOT; }
        }
        compress_cv_row4_masks(r0, r1, m, counter, blen as! u32, f, rot16, rot8, shl1, shl2, shl3, r0, r1);
        off += blen;
    }
    for i in 0..4 { out_cv[i] = r0.v[i]; out_cv[4 + i] = r1.v[i]; }
}

fn hash_chunk_scalar(key: const u32[8]&, chunk: const u8[:], counter: u64,
                     flags: u32, is_root: bool, out_cv: u32[8]&) {
    if (vsimd::caps() & (vsimd::CAP_AVX2 | vsimd::CAP_WASM128 | vsimd::CAP_NEON)) != 0 {
        hash_chunk_row4_simd(key, chunk, counter, flags, is_root, out_cv);
        return;
    }
    var cv: u32[8] = [key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]];
    var m: u32[16] = [0; 16];
    if chunk.len == 0 {
        var f = flags | CHUNK_START | CHUNK_END;
        if is_root { f |= ROOT; }
        compress_cv_scalar(cv, m, counter, 0, f, out_cv);
        return;
    }
    var off: i64 = 0;
    while off < chunk.len {
        let rem = chunk.len - off;
        let blen = if rem > BLOCK_LEN { BLOCK_LEN } else { rem };
        if blen == BLOCK_LEN {
            for w in 0..16 { m[w] = rd32_le(chunk, off + w * 4); }
        } else {
            words_from_block(chunk[off..off + blen], m);
        }
        var f = flags;
        if off == 0 { f |= CHUNK_START; }
        if off + blen == chunk.len {
            f |= CHUNK_END;
            if is_root { f |= ROOT; }
        }
        compress_cv_scalar(cv, m, counter, blen as! u32, f, cv);
        off += blen;
    }
    out_cv = cv;
}

simd fn parent_cv_row4_simd(left: const u32[8]&, right: const u32[8]&, key: const u32[8]&,
                            flags: u32, is_root: bool, out_cv: u32[8]&) {
    let m: u32[16] = [
        left[0], left[1], left[2], left[3], left[4], left[5], left[6], left[7],
        right[0], right[1], right[2], right[3], right[4], right[5], right[6], right[7],
    ];
    var f = flags | PARENT;
    if is_root { f |= ROOT; }
    var r0 = vsimd::u32x4 { v: [key[0], key[1], key[2], key[3]] };
    var r1 = vsimd::u32x4 { v: [key[4], key[5], key[6], key[7]] };
    compress_cv_row4_in(r0, r1, m, 0, BLOCK_LEN as! u32, f, r0, r1);
    for i in 0..4 { out_cv[i] = r0.v[i]; out_cv[4 + i] = r1.v[i]; }
}

inline fn parent_cv(left: const u32[8]&, right: const u32[8]&, key: const u32[8]&,
                    flags: u32, is_root: bool, out_cv: u32[8]&) {
    if (vsimd::caps() & (vsimd::CAP_AVX2 | vsimd::CAP_WASM128 | vsimd::CAP_NEON)) != 0 {
        parent_cv_row4_simd(left, right, key, flags, is_root, out_cv);
        return;
    }
    let m: u32[16] = [
        left[0], left[1], left[2], left[3], left[4], left[5], left[6], left[7],
        right[0], right[1], right[2], right[3], right[4], right[5], right[6], right[7],
    ];
    var f = flags | PARENT;
    if is_root { f |= ROOT; }
    compress_cv_scalar(key, m, 0, BLOCK_LEN as! u32, f, out_cv);
}

// ---- 8-way AVX2 SIMD chunk & parent compression ----
// Contiguous 32B loads + 8x8 AVX2 transpose (unpacklo/hi_u32 -> unpacklo/hi_u64 -> perm2x128),
// single 32B-aligned `m: u32x8[16]` buffer, and single-instruction `vpshufb` for rotr16/rotr8!
inline fn rotr16_u32x8(x: vsimd::u32x8, mask: vsimd::u8x32) -> vsimd::u32x8 {
    return vsimd::u8x32_as_u32x8(vsimd::pshufb_u8x32(vsimd::u32x8_as_u8x32(x), mask));
}

inline fn rotr8_u32x8(x: vsimd::u32x8, mask: vsimd::u8x32) -> vsimd::u32x8 {
    return vsimd::u8x32_as_u32x8(vsimd::pshufb_u8x32(vsimd::u32x8_as_u8x32(x), mask));
}

inline fn transpose_8x8_u32x8(r0: vsimd::u32x8, r1: vsimd::u32x8, r2: vsimd::u32x8, r3: vsimd::u32x8,
                              r4: vsimd::u32x8, r5: vsimd::u32x8, r6: vsimd::u32x8, r7: vsimd::u32x8,
                              out: vsimd::u32x8[:], base: i64) {
    let t0 = vsimd::unpacklo_u32x8(r0, r1);
    let t1 = vsimd::unpackhi_u32x8(r0, r1);
    let t2 = vsimd::unpacklo_u32x8(r2, r3);
    let t3 = vsimd::unpackhi_u32x8(r2, r3);
    let t4 = vsimd::unpacklo_u32x8(r4, r5);
    let t5 = vsimd::unpackhi_u32x8(r4, r5);
    let t6 = vsimd::unpacklo_u32x8(r6, r7);
    let t7 = vsimd::unpackhi_u32x8(r6, r7);

    let s0 = vsimd::unpacklo_u64_u32x8(t0, t2);
    let s1 = vsimd::unpackhi_u64_u32x8(t0, t2);
    let s2 = vsimd::unpacklo_u64_u32x8(t1, t3);
    let s3 = vsimd::unpackhi_u64_u32x8(t1, t3);
    let s4 = vsimd::unpacklo_u64_u32x8(t4, t6);
    let s5 = vsimd::unpackhi_u64_u32x8(t4, t6);
    let s6 = vsimd::unpacklo_u64_u32x8(t5, t7);
    let s7 = vsimd::unpackhi_u64_u32x8(t5, t7);

    out[base + 0] = vsimd::perm2x128_lo_u32x8(s0, s4);
    out[base + 1] = vsimd::perm2x128_lo_u32x8(s1, s5);
    out[base + 2] = vsimd::perm2x128_lo_u32x8(s2, s6);
    out[base + 3] = vsimd::perm2x128_lo_u32x8(s3, s7);
    out[base + 4] = vsimd::perm2x128_hi_u32x8(s0, s4);
    out[base + 5] = vsimd::perm2x128_hi_u32x8(s1, s5);
    out[base + 6] = vsimd::perm2x128_hi_u32x8(s2, s6);
    out[base + 7] = vsimd::perm2x128_hi_u32x8(s3, s7);
}

inline fn g_8x(va: vsimd::u32x8&, vb: vsimd::u32x8&, vc: vsimd::u32x8&, vd: vsimd::u32x8&,
               mx: vsimd::u32x8, my: vsimd::u32x8,
               rot16: vsimd::u8x32, rot8: vsimd::u8x32) {
    va = va + vb + mx;
    vd = rotr16_u32x8(vd ^ va, rot16);
    vc = vc + vd;
    vb = vsimd::rotr_u32x8(vb ^ vc, 12);
    va = va + vb + my;
    vd = rotr8_u32x8(vd ^ va, rot8);
    vc = vc + vd;
    vb = vsimd::rotr_u32x8(vb ^ vc, 7);
}

inline fn round_8x(v0: vsimd::u32x8&, v1: vsimd::u32x8&, v2: vsimd::u32x8&, v3: vsimd::u32x8&,
                   v4: vsimd::u32x8&, v5: vsimd::u32x8&, v6: vsimd::u32x8&, v7: vsimd::u32x8&,
                   v8: vsimd::u32x8&, v9: vsimd::u32x8&, v10: vsimd::u32x8&, v11: vsimd::u32x8&,
                   v12: vsimd::u32x8&, v13: vsimd::u32x8&, v14: vsimd::u32x8&, v15: vsimd::u32x8&,
                   m: const vsimd::u32x8[16]&,
                   p0: i64, p1: i64, p2: i64, p3: i64, p4: i64, p5: i64, p6: i64, p7: i64,
                   p8: i64, p9: i64, p10: i64, p11: i64, p12: i64, p13: i64, p14: i64, p15: i64,
                   rot16: vsimd::u8x32, rot8: vsimd::u8x32) {
    g_8x(v0, v4, v8, v12, m[p0], m[p1], rot16, rot8);
    g_8x(v1, v5, v9, v13, m[p2], m[p3], rot16, rot8);
    g_8x(v2, v6, v10, v14, m[p4], m[p5], rot16, rot8);
    g_8x(v3, v7, v11, v15, m[p6], m[p7], rot16, rot8);
    g_8x(v0, v5, v10, v15, m[p8], m[p9], rot16, rot8);
    g_8x(v1, v6, v11, v12, m[p10], m[p11], rot16, rot8);
    g_8x(v2, v7, v8, v13, m[p12], m[p13], rot16, rot8);
    g_8x(v3, v4, v9, v14, m[p14], m[p15], rot16, rot8);
}

inline fn compress_block_8x(cv0: vsimd::u32x8&, cv1: vsimd::u32x8&, cv2: vsimd::u32x8&, cv3: vsimd::u32x8&,
                            cv4: vsimd::u32x8&, cv5: vsimd::u32x8&, cv6: vsimd::u32x8&, cv7: vsimd::u32x8&,
                            t_lo: vsimd::u32x8, t_hi: vsimd::u32x8, f: u32,
                            m: const vsimd::u32x8[16]&,
                            rot16: vsimd::u8x32, rot8: vsimd::u8x32) {
    var v0 = cv0; var v1 = cv1; var v2 = cv2; var v3 = cv3;
    var v4 = cv4; var v5 = cv5; var v6 = cv6; var v7 = cv7;
    var v8  = vsimd::splat_u32x8(IV0);
    var v9  = vsimd::splat_u32x8(IV1);
    var v10 = vsimd::splat_u32x8(IV2);
    var v11 = vsimd::splat_u32x8(IV3);
    var v12 = t_lo;
    var v13 = t_hi;
    var v14 = vsimd::splat_u32x8(64);
    var v15 = vsimd::splat_u32x8(f);

    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7, rot16, rot8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13, rot16, rot8);

    cv0 = v0 ^ v8;
    cv1 = v1 ^ v9;
    cv2 = v2 ^ v10;
    cv3 = v3 ^ v11;
    cv4 = v4 ^ v12;
    cv5 = v5 ^ v13;
    cv6 = v6 ^ v14;
    cv7 = v7 ^ v15;
}

extern fn avx2_blake3_hash8(blk8k: const u8[:], base_counter: u64, key0: const u32&, flags: u32, out_cv0: u32&) = "gs_avx2_blake3_hash8";

simd fn hash_8_chunks_simd(blk8k: const u8[:], base_counter: u64,
                           key: const u32[8]&, flags: u32, out_cvs: u32[64]&) {
    if blk8k.len < 8192 { return; }
    #if !BUILD_RELEASE {
        avx2_blake3_hash8(blk8k, base_counter, key[0], flags, out_cvs[0]);
        return;
    }
    let rot16 = vsimd::u8x32 { v: [
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    ] };
    let rot8 = vsimd::u8x32 { v: [
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
    ] };
    var cv0 = vsimd::splat_u32x8(key[0]);
    var cv1 = vsimd::splat_u32x8(key[1]);
    var cv2 = vsimd::splat_u32x8(key[2]);
    var cv3 = vsimd::splat_u32x8(key[3]);
    var cv4 = vsimd::splat_u32x8(key[4]);
    var cv5 = vsimd::splat_u32x8(key[5]);
    var cv6 = vsimd::splat_u32x8(key[6]);
    var cv7 = vsimd::splat_u32x8(key[7]);

    var t_lo = vsimd::u32x8 { v: [0; 8] };
    var t_hi = vsimd::u32x8 { v: [0; 8] };
    for l in 0..8 {
        let c = base_counter + (l as u64);
        t_lo.v[l] = (c & 0xFFFFFFFF) as! u32;
        t_hi.v[l] = ((c >> 32) & 0xFFFFFFFF) as! u32;
    }

    var m: vsimd::u32x8[16] = [vsimd::u32x8 { v: [0; 8] }; 16];
    let has_le = (vsimd::caps() & (vsimd::CAP_AVX2 | vsimd::CAP_WASM128 | vsimd::CAP_NEON)) != 0;

    for blk in 0..16 {
        let boff = blk * BLOCK_LEN;
        if has_le {
            transpose_8x8_u32x8(
                vsimd::load_u32x8_le(blk8k, 0 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 1 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 2 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 3 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 4 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 5 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 6 * CHUNK_LEN + boff),
                vsimd::load_u32x8_le(blk8k, 7 * CHUNK_LEN + boff),
                m[..], 0);
            transpose_8x8_u32x8(
                vsimd::load_u32x8_le(blk8k, 0 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 1 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 2 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 3 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 4 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 5 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 6 * CHUNK_LEN + boff + 32),
                vsimd::load_u32x8_le(blk8k, 7 * CHUNK_LEN + boff + 32),
                m[..], 8);
        } else {
            for l in 0..8 {
                let p = l * CHUNK_LEN + boff;
                for w in 0..16 { m[w].v[l] = rd32_le(blk8k, p + w * 4); }
            }
        }
        var f = flags;
        if blk == 0 { f |= CHUNK_START; }
        if blk == 15 { f |= CHUNK_END; }
        compress_block_8x(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, t_lo, t_hi, f, m, rot16, rot8);
    }
    var out_t: vsimd::u32x8[8] = [vsimd::u32x8 { v: [0; 8] }; 8];
    transpose_8x8_u32x8(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, out_t[..], 0);
    for l in 0..8 {
        vsimd::store_u32x8(out_cvs[..], l * 8, out_t[l]);
    }
}

// 8-way AVX2 SIMD parent merger: merges 16 child CVs (`in_cvs[in_off .. in_off + 128]`)
// into 8 parent CVs (`out_cvs[out_off .. out_off + 64]`) in a single 8-way compression.
simd fn parent_8x_simd(in_cvs: const u32[:], in_off: i64,
                       key: const u32[8]&, flags: u32,
                       out_cvs: u32[:], out_off: i64) {
    if in_off < 0 || in_off + 128 > in_cvs.len || out_off < 0 || out_off + 64 > out_cvs.len { return; }
    let rot16 = vsimd::u8x32 { v: [
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
        2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13,
    ] };
    let rot8 = vsimd::u8x32 { v: [
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
        1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12,
    ] };
    var m: vsimd::u32x8[16] = [vsimd::u32x8 { v: [0; 8] }; 16];
    // Left children at even indices (0, 2, 4, 6, 8, 10, 12, 14) -> m[0..8].
    transpose_8x8_u32x8(
        vsimd::load_u32x8(in_cvs, in_off + 0),
        vsimd::load_u32x8(in_cvs, in_off + 16),
        vsimd::load_u32x8(in_cvs, in_off + 32),
        vsimd::load_u32x8(in_cvs, in_off + 48),
        vsimd::load_u32x8(in_cvs, in_off + 64),
        vsimd::load_u32x8(in_cvs, in_off + 80),
        vsimd::load_u32x8(in_cvs, in_off + 96),
        vsimd::load_u32x8(in_cvs, in_off + 112),
        m[..], 0);
    // Right children at odd indices (1, 3, 5, 7, 9, 11, 13, 15) -> m[8..16].
    transpose_8x8_u32x8(
        vsimd::load_u32x8(in_cvs, in_off + 8),
        vsimd::load_u32x8(in_cvs, in_off + 24),
        vsimd::load_u32x8(in_cvs, in_off + 40),
        vsimd::load_u32x8(in_cvs, in_off + 56),
        vsimd::load_u32x8(in_cvs, in_off + 72),
        vsimd::load_u32x8(in_cvs, in_off + 88),
        vsimd::load_u32x8(in_cvs, in_off + 104),
        vsimd::load_u32x8(in_cvs, in_off + 120),
        m[..], 8);
    var cv0 = vsimd::splat_u32x8(key[0]);
    var cv1 = vsimd::splat_u32x8(key[1]);
    var cv2 = vsimd::splat_u32x8(key[2]);
    var cv3 = vsimd::splat_u32x8(key[3]);
    var cv4 = vsimd::splat_u32x8(key[4]);
    var cv5 = vsimd::splat_u32x8(key[5]);
    var cv6 = vsimd::splat_u32x8(key[6]);
    var cv7 = vsimd::splat_u32x8(key[7]);
    let zero = vsimd::splat_u32x8(0);
    compress_block_8x(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, zero, zero, flags | PARENT, m, rot16, rot8);
    var out_t: vsimd::u32x8[8] = [vsimd::u32x8 { v: [0; 8] }; 8];
    transpose_8x8_u32x8(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, out_t[..], 0);
    for l in 0..8 {
        vsimd::store_u32x8(out_cvs, out_off + l * 8, out_t[l]);
    }
}

// ---- 4-way 128-bit SIMD chunk & parent compression ----
inline fn g_4x(va: vsimd::u32x4&, vb: vsimd::u32x4&, vc: vsimd::u32x4&, vd: vsimd::u32x4&,
               mx: vsimd::u32x4, my: vsimd::u32x4,
               rot16: vsimd::u8x16, rot8: vsimd::u8x16) {
    va = va + vb + mx;
    vd = shuf_u32x4(vd ^ va, rot16);
    vc = vc + vd;
    vb = vsimd::rotr_u32x4(vb ^ vc, 12);
    va = va + vb + my;
    vd = shuf_u32x4(vd ^ va, rot8);
    vc = vc + vd;
    vb = vsimd::rotr_u32x4(vb ^ vc, 7);
}

inline fn round_4x(v0: vsimd::u32x4&, v1: vsimd::u32x4&, v2: vsimd::u32x4&, v3: vsimd::u32x4&,
                   v4: vsimd::u32x4&, v5: vsimd::u32x4&, v6: vsimd::u32x4&, v7: vsimd::u32x4&,
                   v8: vsimd::u32x4&, v9: vsimd::u32x4&, v10: vsimd::u32x4&, v11: vsimd::u32x4&,
                   v12: vsimd::u32x4&, v13: vsimd::u32x4&, v14: vsimd::u32x4&, v15: vsimd::u32x4&,
                   m: const vsimd::u32x4[16]&,
                   p0: i64, p1: i64, p2: i64, p3: i64, p4: i64, p5: i64, p6: i64, p7: i64,
                   p8: i64, p9: i64, p10: i64, p11: i64, p12: i64, p13: i64, p14: i64, p15: i64,
                   rot16: vsimd::u8x16, rot8: vsimd::u8x16) {
    g_4x(v0, v4, v8, v12, m[p0], m[p1], rot16, rot8);
    g_4x(v1, v5, v9, v13, m[p2], m[p3], rot16, rot8);
    g_4x(v2, v6, v10, v14, m[p4], m[p5], rot16, rot8);
    g_4x(v3, v7, v11, v15, m[p6], m[p7], rot16, rot8);
    g_4x(v0, v5, v10, v15, m[p8], m[p9], rot16, rot8);
    g_4x(v1, v6, v11, v12, m[p10], m[p11], rot16, rot8);
    g_4x(v2, v7, v8, v13, m[p12], m[p13], rot16, rot8);
    g_4x(v3, v4, v9, v14, m[p14], m[p15], rot16, rot8);
}

inline fn compress_block_4x(cv0: vsimd::u32x4&, cv1: vsimd::u32x4&, cv2: vsimd::u32x4&, cv3: vsimd::u32x4&,
                            cv4: vsimd::u32x4&, cv5: vsimd::u32x4&, cv6: vsimd::u32x4&, cv7: vsimd::u32x4&,
                            t_lo: vsimd::u32x4, t_hi: vsimd::u32x4, f: u32,
                            m: const vsimd::u32x4[16]&,
                            rot16: vsimd::u8x16, rot8: vsimd::u8x16) {
    var v0 = cv0; var v1 = cv1; var v2 = cv2; var v3 = cv3;
    var v4 = cv4; var v5 = cv5; var v6 = cv6; var v7 = cv7;
    var v8  = vsimd::splat_u32x4(IV0);
    var v9  = vsimd::splat_u32x4(IV1);
    var v10 = vsimd::splat_u32x4(IV2);
    var v11 = vsimd::splat_u32x4(IV3);
    var v12 = t_lo;
    var v13 = t_hi;
    var v14 = vsimd::splat_u32x4(64);
    var v15 = vsimd::splat_u32x4(f);

    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7, rot16, rot8);
    round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m, 11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13, rot16, rot8);

    cv0 = v0 ^ v8;
    cv1 = v1 ^ v9;
    cv2 = v2 ^ v10;
    cv3 = v3 ^ v11;
    cv4 = v4 ^ v12;
    cv5 = v5 ^ v13;
    cv6 = v6 ^ v14;
    cv7 = v7 ^ v15;
}

simd fn hash_4_chunks_simd(blk4k: const u8[:], base_counter: u64,
                           key: const u32[8]&, flags: u32, out_cvs: u32[32]&) {
    if blk4k.len < 4096 { return; }
    let rot16 = vsimd::u8x16 { v: [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13] };
    let rot8  = vsimd::u8x16 { v: [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12] };
    var cv0 = vsimd::splat_u32x4(key[0]);
    var cv1 = vsimd::splat_u32x4(key[1]);
    var cv2 = vsimd::splat_u32x4(key[2]);
    var cv3 = vsimd::splat_u32x4(key[3]);
    var cv4 = vsimd::splat_u32x4(key[4]);
    var cv5 = vsimd::splat_u32x4(key[5]);
    var cv6 = vsimd::splat_u32x4(key[6]);
    var cv7 = vsimd::splat_u32x4(key[7]);
    var t_lo = vsimd::u32x4 { v: [0; 4] };
    var t_hi = vsimd::u32x4 { v: [0; 4] };
    for l in 0..4 {
        let c = base_counter + (l as u64);
        t_lo.v[l] = (c & 0xFFFFFFFF) as! u32;
        t_hi.v[l] = ((c >> 32) & 0xFFFFFFFF) as! u32;
    }
    var m: vsimd::u32x4[16] = [vsimd::u32x4 { v: [0; 4] }; 16];
    for blk in 0..16 {
        let boff = blk * BLOCK_LEN;
        for l in 0..4 {
            let p = l * CHUNK_LEN + boff;
            for w in 0..16 { m[w].v[l] = rd32_le(blk4k, p + w * 4); }
        }
        var f = flags;
        if blk == 0 { f |= CHUNK_START; }
        if blk == 15 { f |= CHUNK_END; }
        compress_block_4x(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, t_lo, t_hi, f, m, rot16, rot8);
    }
    for l in 0..4 {
        out_cvs[l * 8 + 0] = cv0.v[l]; out_cvs[l * 8 + 1] = cv1.v[l];
        out_cvs[l * 8 + 2] = cv2.v[l]; out_cvs[l * 8 + 3] = cv3.v[l];
        out_cvs[l * 8 + 4] = cv4.v[l]; out_cvs[l * 8 + 5] = cv5.v[l];
        out_cvs[l * 8 + 6] = cv6.v[l]; out_cvs[l * 8 + 7] = cv7.v[l];
    }
}

// 4-way 128-bit SIMD parent merger: merges 8 child CVs into 4 parent CVs in one 4-way pass.
simd fn parent_4x_simd(in_cvs: const u32[:], in_off: i64,
                       key: const u32[8]&, flags: u32,
                       out_cvs: u32[:], out_off: i64) {
    if in_off < 0 || in_off + 64 > in_cvs.len || out_off < 0 || out_off + 32 > out_cvs.len { return; }
    let rot16 = vsimd::u8x16 { v: [2, 3, 0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13] };
    let rot8  = vsimd::u8x16 { v: [1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12] };
    var m: vsimd::u32x4[16] = [vsimd::u32x4 { v: [0; 4] }; 16];
    for l in 0..4 {
        let base = in_off + l * 16;
        for w in 0..8 {
            m[w].v[l] = in_cvs[base + w];
            m[8 + w].v[l] = in_cvs[base + 8 + w];
        }
    }
    var cv0 = vsimd::splat_u32x4(key[0]);
    var cv1 = vsimd::splat_u32x4(key[1]);
    var cv2 = vsimd::splat_u32x4(key[2]);
    var cv3 = vsimd::splat_u32x4(key[3]);
    var cv4 = vsimd::splat_u32x4(key[4]);
    var cv5 = vsimd::splat_u32x4(key[5]);
    var cv6 = vsimd::splat_u32x4(key[6]);
    var cv7 = vsimd::splat_u32x4(key[7]);
    let zero = vsimd::splat_u32x4(0);
    compress_block_4x(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, zero, zero, flags | PARENT, m, rot16, rot8);
    for l in 0..4 {
        out_cvs[out_off + l * 8 + 0] = cv0.v[l]; out_cvs[out_off + l * 8 + 1] = cv1.v[l];
        out_cvs[out_off + l * 8 + 2] = cv2.v[l]; out_cvs[out_off + l * 8 + 3] = cv3.v[l];
        out_cvs[out_off + l * 8 + 4] = cv4.v[l]; out_cvs[out_off + l * 8 + 5] = cv5.v[l];
        out_cvs[out_off + l * 8 + 6] = cv6.v[l]; out_cvs[out_off + l * 8 + 7] = cv7.v[l];
    }
}

// ---- Subtree helpers for zero-Hasher one-shot tree hashing ----
fn reduce_4_cvs(cvs: const u32[:], key: const u32[8]&, flags: u32, is_root: bool, out_cv: u32[8]&) {
    var l0: u32[8] = [0; 8]; var r0: u32[8] = [0; 8];
    var l1: u32[8] = [0; 8]; var r1: u32[8] = [0; 8];
    for i in 0..8 {
        l0[i] = cvs[i]; r0[i] = cvs[8 + i];
        l1[i] = cvs[16 + i]; r1[i] = cvs[24 + i];
    }
    var p0: u32[8] = [0; 8];
    var p1: u32[8] = [0; 8];
    parent_cv(l0, r0, key, flags, false, p0);
    parent_cv(l1, r1, key, flags, false, p1);
    parent_cv(p0, p1, key, flags, is_root, out_cv);
}

fn reduce_8_cvs(cvs: const u32[:], key: const u32[8]&, flags: u32, is_root: bool, out_cv: u32[8]&) {
    var p4: u32[32] = [0; 32];
    parent_4x_simd(cvs, 0, key, flags, p4[..], 0);
    reduce_4_cvs(p4[..], key, flags, is_root, out_cv);
}

fn hash_64_chunks_subtree(blk64k: const u8[:], base_counter: u64, key: const u32[8]&,
                          flags: u32, is_root: bool, out_cv: u32[8]&) {
    var lvl0: u32[512] = [0; 512];
    var tmp8: u32[64] = [0; 64];
    for g in 0..8 {
        let off = g * 8192;
        hash_8_chunks_simd(blk64k[off..off + 8192], base_counter + ((g * 8) as u64), key, flags, tmp8);
        for w in 0..64 { lvl0[g * 64 + w] = tmp8[w]; }
    }
    var lvl1: u32[256] = [0; 256];
    for g in 0..4 {
        parent_8x_simd(lvl0[..], g * 128, key, flags, lvl1[..], g * 64);
    }
    var lvl2: u32[128] = [0; 128];
    parent_8x_simd(lvl1[..], 0, key, flags, lvl2[..], 0);
    parent_8x_simd(lvl1[..], 128, key, flags, lvl2[..], 64);
    var lvl3: u32[64] = [0; 64];
    parent_8x_simd(lvl2[..], 0, key, flags, lvl3[..], 0);
    reduce_8_cvs(lvl3[..], key, flags, is_root, out_cv);
}

fn push_subtree_cv(cv_stack: u32[432]&, stack_len: i64&, chunk_counter: u64&,
                   sub_chunks: u64, sub_shift: u64, new_cv_in: const u32[8]&,
                   key: const u32[8]&, flags: u32) {
    var cur = new_cv_in;
    chunk_counter += sub_chunks;
    var total = chunk_counter >> sub_shift;
    var left: u32[8] = [0; 8];
    while (total & 1) == 0 && stack_len > 0 {
        stack_len -= 1;
        let base = stack_len * 8;
        for i in 0..8 { left[i] = cv_stack[base + i]; }
        parent_cv(left, cur, key, flags, false, cur);
        total >>= 1;
    }
    let dst = stack_len * 8;
    for i in 0..8 { cv_stack[dst + i] = cur[i]; }
    stack_len += 1;
}

fn finish_oneshot_stack(cv_stack: const u32[432]&, stack_len: i64, final_cv: const u32[8]&,
                        key: const u32[8]&, flags: u32, out: u8[32]&) {
    var cur = final_cv;
    var sp = stack_len;
    var left: u32[8] = [0; 8];
    while sp > 1 {
        sp -= 1;
        for i in 0..8 { left[i] = cv_stack[sp * 8 + i]; }
        parent_cv(left, cur, key, flags, false, cur);
    }
    for i in 0..8 { left[i] = cv_stack[i]; }
    var root_cv: u32[8] = [0; 8];
    parent_cv(left, cur, key, flags, true, root_cv);
    for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
}

struct Cv8 {
    w: u32[8] = [0; 8],
}

// Pure associative 64-chunk subtree hasher (reuses unrolled `compress_pure`, 100% `par for` eligible!).
pure fn hash_64_chunks_subtree_pure(blk64k: const u8[:], base_counter: u64, key: const u32[8]&,
                                    flags: u32) -> Cv8 {
    let key_w: u32[8] = key;
    var lvl: u32[512] = [0; 512];
    var m: u32[16] = [0; 16];
    for c in 0..64 {
        let coff = c * CHUNK_LEN;
        var cv = key_w;
        let ctr = base_counter + (c as u64);
        for b in 0..16 {
            let boff = coff + b * BLOCK_LEN;
            for w in 0..16 { m[w] = rd32_le(blk64k, boff + w * 4); }
            var f = flags;
            if b == 0 { f |= CHUNK_START; }
            if b == 15 { f |= CHUNK_END; }
            cv = compress_pure(cv, m, ctr, BLOCK_LEN as! u32, f);
        }
        for i in 0..8 { lvl[c * 8 + i] = cv[i]; }
    }
    var cnt: i64 = 64;
    while cnt > 1 {
        let half = cnt >> 1;
        for p in 0..half {
            for i in 0..8 {
                m[i] = lvl[p * 16 + i];
                m[8 + i] = lvl[p * 16 + 8 + i];
            }
            let pcv = compress_pure(key_w, m, 0, BLOCK_LEN as! u32, flags | PARENT);
            for i in 0..8 { lvl[p * 8 + i] = pcv[i]; }
        }
        cnt = half;
    }
    return Cv8 { w: [lvl[0], lvl[1], lvl[2], lvl[3], lvl[4], lvl[5], lvl[6], lvl[7]] };
}

// One-shot tree hasher: zero 2.8 KiB `Hasher` init, zero discarded chunk on exact 8 KiB/64 KiB,
// and 8-way/4-way SIMD parent reduction (7 SIMD parent calls vs 63 scalar for 64 KiB!).
fn hash_tree_oneshot(key: const u32[8]&, flags: u32, data: const u8[:], out: u8[32]&) {
    let n = data.len;
    if n <= CHUNK_LEN {
        var root_cv: u32[8] = [0; 8];
        hash_chunk_scalar(key, data, 0, flags, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
        return;
    }
    let has_avx2 = (vsimd::caps() & vsimd::CAP_AVX2) != 0;
    if has_avx2 && n == 65536 {
        var root_cv: u32[8] = [0; 8];
        hash_64_chunks_subtree(data, 0, key, flags, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
        return;
    }
    if has_avx2 && n == 8192 {
        var cvs8: u32[64] = [0; 64];
        hash_8_chunks_simd(data, 0, key, flags, cvs8);
        var root_cv: u32[8] = [0; 8];
        reduce_8_cvs(cvs8[..], key, flags, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
        return;
    }
    if n == 4096 {
        var cvs4: u32[32] = [0; 32];
        hash_4_chunks_simd(data, 0, key, flags, cvs4);
        var root_cv: u32[8] = [0; 8];
        reduce_4_cvs(cvs4[..], key, flags, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
        return;
    }

    var cv_stack: u32[432] = [0; 432];
    var stack_len: i64 = 0;
    var chunk_counter: u64 = 0;
    var off: i64 = 0;
    var sub_cv: u32[8] = [0; 8];

    // CP-152: Associative parallel Merkle 64 KiB subtree batch for large inputs on non-AVX2 CPUs
    // (on AVX2 CPUs, 8-way AVX2 `hash_64_chunks_subtree` runs at ~3.8-4.5 GB/s > 12T scalar!).
    #if TARGET_OS != "wasi" {
        if !has_avx2 && n >= 262144 {
            let n64 = n / 65536;
            var par_cvs: Cv8[>..] = [];
            par_cvs.resize(n64, Cv8 {});
            par for g in 0..n64 {
                let goff = g * 65536;
                par_cvs[g] = hash_64_chunks_subtree_pure(data[goff..goff + 65536], (g * 64) as u64, key, flags);
            }
            for g in 0..n64 {
                sub_cv = par_cvs[g].w;
                let is_last = ((g + 1) * 65536 == n);
                if is_last {
                    finish_oneshot_stack(cv_stack, stack_len, sub_cv, key, flags, out);
                    return;
                }
                push_subtree_cv(cv_stack, stack_len, chunk_counter, 64, 6, sub_cv, key, flags);
                off += 65536;
            }
        }
    }

    // Greedily consume aligned complete power-of-2 subtrees: 64 KiB -> 8 KiB -> 4 KiB -> 1 KiB -> tail.
    if has_avx2 {
        while off + 65536 <= n {
            let is_last = (off + 65536 == n);
            let is_root = is_last && stack_len == 0;
            hash_64_chunks_subtree(data[off..off + 65536], chunk_counter, key, flags, is_root, sub_cv);
            if is_last {
                if is_root {
                    for w in 0..8 { wr32_le(out[..], w * 4, sub_cv[w]); }
                } else {
                    finish_oneshot_stack(cv_stack, stack_len, sub_cv, key, flags, out);
                }
                return;
            }
            push_subtree_cv(cv_stack, stack_len, chunk_counter, 64, 6, sub_cv, key, flags);
            off += 65536;
        }
        var cvs8: u32[64] = [0; 64];
        while off + 8192 <= n {
            let is_last = (off + 8192 == n);
            let is_root = is_last && stack_len == 0;
            hash_8_chunks_simd(data[off..off + 8192], chunk_counter, key, flags, cvs8);
            reduce_8_cvs(cvs8[..], key, flags, is_root, sub_cv);
            if is_last {
                if is_root {
                    for w in 0..8 { wr32_le(out[..], w * 4, sub_cv[w]); }
                } else {
                    finish_oneshot_stack(cv_stack, stack_len, sub_cv, key, flags, out);
                }
                return;
            }
            push_subtree_cv(cv_stack, stack_len, chunk_counter, 8, 3, sub_cv, key, flags);
            off += 8192;
        }
    }
    var cvs4: u32[32] = [0; 32];
    while off + 4096 <= n {
        let is_last = (off + 4096 == n);
        let is_root = is_last && stack_len == 0;
        hash_4_chunks_simd(data[off..off + 4096], chunk_counter, key, flags, cvs4);
        reduce_4_cvs(cvs4[..], key, flags, is_root, sub_cv);
        if is_last {
            if is_root {
                for w in 0..8 { wr32_le(out[..], w * 4, sub_cv[w]); }
            } else {
                finish_oneshot_stack(cv_stack, stack_len, sub_cv, key, flags, out);
            }
            return;
        }
        push_subtree_cv(cv_stack, stack_len, chunk_counter, 4, 2, sub_cv, key, flags);
        off += 4096;
    }
    while off + CHUNK_LEN < n {
        hash_chunk_scalar(key, data[off..off + CHUNK_LEN], chunk_counter, flags, false, sub_cv);
        push_subtree_cv(cv_stack, stack_len, chunk_counter, 1, 0, sub_cv, key, flags);
        off += CHUNK_LEN;
    }
    // Final chunk (1 ..= 1024 bytes).
    let is_root = stack_len == 0;
    hash_chunk_scalar(key, data[off..n], chunk_counter, flags, is_root, sub_cv);
    if is_root {
        for w in 0..8 { wr32_le(out[..], w * 4, sub_cv[w]); }
    } else {
        finish_oneshot_stack(cv_stack, stack_len, sub_cv, key, flags, out);
    }
}

struct Hasher {
    key:           u32[8]   = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7],
    flags:         u32      = 0,
    cv_stack:      u32[432] = [0; 432],
    stack_len:     i64      = 0,
    chunk_counter: u64      = 0,
    buf:           u8[1024] = [0; 1024],
    buf_len:       i64      = 0,
}

fn init(h: Hasher&) {
    h.key = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    h.flags = 0;
    h.stack_len = 0;
    h.chunk_counter = 0;
    h.buf_len = 0;
}

fn init_keyed(h: Hasher&, key_bytes: const u8[32]&) {
    init(h);
    for w in 0..8 { h.key[w] = rd32_le(key_bytes[..], w * 4); }
    h.flags = KEYED_HASH;
}

fn init_derive_key(h: Hasher&, context: const u8[:]) {
    let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    var ctx_key: u8[32] = [0; 32];
    hash_tree_oneshot(iv, DERIVE_KEY_CONTEXT, context, ctx_key);
    init(h);
    for w in 0..8 { h.key[w] = rd32_le(ctx_key[..], w * 4); }
    h.flags = DERIVE_KEY_MATERIAL;
}

fn push_chunk_cv(h: Hasher&, new_cv_in: const u32[8]&)
    requires h.stack_len >= 0 && h.stack_len < 54
{
    var cur = new_cv_in;
    var total = h.chunk_counter + 1;
    var left: u32[8] = [0; 8];
    while (total & 1) == 0 && h.stack_len > 0 {
        h.stack_len -= 1;
        let base = h.stack_len * 8;
        for i in 0..8 { left[i] = h.cv_stack[base + i]; }
        parent_cv(left, cur, h.key, h.flags, false, cur);
        total >>= 1;
    }
    let dst = h.stack_len * 8;
    for i in 0..8 { h.cv_stack[dst + i] = cur[i]; }
    h.stack_len += 1;
    h.chunk_counter += 1;
}

fn update(h: Hasher&, input: const u8[:]) {
    var off: i64 = 0;
    let n = input.len;
    let has_avx2 = (vsimd::caps() & vsimd::CAP_AVX2) != 0;
    while off < n {
        if h.buf_len == CHUNK_LEN {
            var cv: u32[8] = [0; 8];
            hash_chunk_scalar(h.key, h.buf[..], h.chunk_counter, h.flags, false, cv);
            push_chunk_cv(h, cv);
            h.buf_len = 0;
        }
        if has_avx2 && h.buf_len == 0 && (n - off) > 65536 && (h.chunk_counter & 63) == 0 {
            var sub_cv: u32[8] = [0; 8];
            hash_64_chunks_subtree(input[off..off + 65536], h.chunk_counter, h.key, h.flags, false, sub_cv);
            push_subtree_cv(h.cv_stack, h.stack_len, h.chunk_counter, 64, 6, sub_cv, h.key, h.flags);
            off += 65536;
            continue;
        }
        if has_avx2 && h.buf_len == 0 && (n - off) >= 8 * CHUNK_LEN {
            if (n - off) > 8 * CHUNK_LEN && (h.chunk_counter & 7) == 0 {
                var cvs: u32[64] = [0; 64];
                hash_8_chunks_simd(input[off..off + 8 * CHUNK_LEN], h.chunk_counter, h.key, h.flags, cvs);
                var sub_cv: u32[8] = [0; 8];
                reduce_8_cvs(cvs[..], h.key, h.flags, false, sub_cv);
                push_subtree_cv(h.cv_stack, h.stack_len, h.chunk_counter, 8, 3, sub_cv, h.key, h.flags);
                off += 8 * CHUNK_LEN;
                continue;
            }
            var cvs: u32[64] = [0; 64];
            hash_8_chunks_simd(input[off..off + 8 * CHUNK_LEN], h.chunk_counter, h.key, h.flags, cvs);
            let n_push = if (n - off) > 8 * CHUNK_LEN { 8 } else { 7 };
            var lane_cv: u32[8] = [0; 8];
            for l in 0..n_push {
                for w in 0..8 { lane_cv[w] = cvs[l * 8 + w]; }
                push_chunk_cv(h, lane_cv);
            }
            off += n_push * CHUNK_LEN;
            continue;
        }
        if h.buf_len == 0 && (n - off) >= 4 * CHUNK_LEN {
            if (n - off) > 4 * CHUNK_LEN && (h.chunk_counter & 3) == 0 {
                var cvs4: u32[32] = [0; 32];
                hash_4_chunks_simd(input[off..off + 4 * CHUNK_LEN], h.chunk_counter, h.key, h.flags, cvs4);
                var sub_cv: u32[8] = [0; 8];
                reduce_4_cvs(cvs4[..], h.key, h.flags, false, sub_cv);
                push_subtree_cv(h.cv_stack, h.stack_len, h.chunk_counter, 4, 2, sub_cv, h.key, h.flags);
                off += 4 * CHUNK_LEN;
                continue;
            }
            var cvs4: u32[32] = [0; 32];
            hash_4_chunks_simd(input[off..off + 4 * CHUNK_LEN], h.chunk_counter, h.key, h.flags, cvs4);
            let n_push = if (n - off) > 4 * CHUNK_LEN { 4 } else { 3 };
            var lane_cv: u32[8] = [0; 8];
            for l in 0..n_push {
                for w in 0..8 { lane_cv[w] = cvs4[l * 8 + w]; }
                push_chunk_cv(h, lane_cv);
            }
            off += n_push * CHUNK_LEN;
            continue;
        }
        if h.buf_len == 0 && (n - off) > CHUNK_LEN {
            var cv: u32[8] = [0; 8];
            hash_chunk_scalar(h.key, input[off..off + CHUNK_LEN], h.chunk_counter, h.flags, false, cv);
            push_chunk_cv(h, cv);
            off += CHUNK_LEN;
            continue;
        }
        let want = CHUNK_LEN - h.buf_len;
        let take = if (n - off) < want { n - off } else { want };
        var i: i64 = 0;
        while i + 8 <= take {
            store_le64(h.buf[..], h.buf_len + i, load_le64(input, off + i));
            i += 8;
        }
        while i < take {
            h.buf[h.buf_len + i] = input[off + i];
            i += 1;
        }
        h.buf_len += take;
        off += take;
    }
}

fn finalize(h: const Hasher&, out: u8[32]&) {
    var root_cv: u32[8] = [0; 8];
    if h.stack_len == 0 {
        hash_chunk_scalar(h.key, h.buf[..h.buf_len], h.chunk_counter, h.flags, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
    } else {
        var cur: u32[8] = [0; 8];
        hash_chunk_scalar(h.key, h.buf[..h.buf_len], h.chunk_counter, h.flags, false, cur);
        finish_oneshot_stack(h.cv_stack, h.stack_len, cur, h.key, h.flags, out);
    }
}

// Stage 53C (`53C-HYDRO-SECRET-HARDEN`): Arbitrary-length BLAKE3 XOF output (spec §2.1, seekable 64B root blocks).
fn finalize_xof(h: const Hasher&, out: u8[:]) {
    if out.len <= 0 { return; }
    var root_cv: u32[8] = h.key;
    var root_m: u32[16] = [0; 16];
    var root_blen: u32 = 0;
    var root_flags: u32 = h.flags | ROOT;
    defer {
        secure_zero_u32_raw(root_cv[0], 8);
        secure_zero_u32_raw(root_m[0], 16);
    }
    if h.stack_len == 0 {
        var pos: i64 = 0;
        var blk_idx: i64 = 0;
        while pos + BLOCK_LEN < h.buf_len {
            for w in 0..16 { root_m[w] = rd32_le(h.buf[..], pos + w * 4); }
            var f = h.flags;
            if blk_idx == 0 { f |= CHUNK_START; }
            compress_cv_scalar(root_cv, root_m, h.chunk_counter, BLOCK_LEN as! u32, f, root_cv);
            pos += BLOCK_LEN;
            blk_idx += 1;
        }
        let rem = h.buf_len - pos;
        words_from_block(h.buf[pos..h.buf_len], root_m);
        root_blen = rem as! u32;
        root_flags = h.flags | CHUNK_END | ROOT;
        if blk_idx == 0 { root_flags |= CHUNK_START; }
    } else {
        var cur: u32[8] = [0; 8];
        hash_chunk_scalar(h.key, h.buf[..h.buf_len], h.chunk_counter, h.flags, false, cur);
        var sp = h.stack_len;
        var left: u32[8] = [0; 8];
        while sp > 1 {
            sp -= 1;
            for i in 0..8 { left[i] = h.cv_stack[sp * 8 + i]; }
            parent_cv(left, cur, h.key, h.flags, false, cur);
        }
        for i in 0..8 {
            root_m[i] = h.cv_stack[i];
            root_m[8 + i] = cur[i];
        }
        root_blen = BLOCK_LEN as! u32;
        root_flags = h.flags | PARENT | ROOT;
        secure_zero_u32_raw(cur[0], 8);
        secure_zero_u32_raw(left[0], 8);
    }
    var blk64: u8[64] = [0; 64];
    defer secure_zero(blk64[..]);
    var written: i64 = 0;
    var out_ctr: u64 = 0;
    while written < out.len {
        compress_xof_block_scalar(root_cv, root_m, out_ctr, root_blen, root_flags, blk64);
        let take = min(64, out.len - written);
        out[written..written + take].copy_from(blk64[..take]);
        written += take;
        out_ctr += 1;
    }
}

fn hasher_zeroize(h: Hasher&) {
    secure_zero_u32_raw(h.key[0], 8);
    secure_zero_u32_raw(h.cv_stack[0], 432);
    secure_zero(h.buf[..]);
    h.buf_len = 0;
    h.stack_len = 0;
}

inline fn xof_single_block(key: const u32[8]&, flags: u32, data: const u8[:], out: u8[:]) {
    var m: u32[16] = [0; 16];
    var blk64: u8[64] = [0; 64];
    defer {
        secure_zero_u32_raw(m[0], 16);
        secure_zero(blk64[..]);
    }
    words_from_block(data, m);
    let f = flags | CHUNK_START | CHUNK_END | ROOT;
    var written: i64 = 0;
    var out_ctr: u64 = 0;
    while written < out.len {
        compress_xof_block_scalar(key, m, out_ctr, data.len as! u32, f, blk64);
        let take = min(64, out.len - written);
        out[written..written + take].copy_from(blk64[..take]);
        written += take;
        out_ctr += 1;
    }
}

fn xof(data: const u8[:], out: u8[:]) {
    if out.len <= 0 { return; }
    if data.len <= BLOCK_LEN {
        let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
        xof_single_block(iv, 0, data, out);
        return;
    }
    var h = Hasher {};
    init(h);
    update(h, data);
    finalize_xof(h, out);
}

fn keyed_xof(key_bytes: const u8[32]&, data: const u8[:], out: u8[:]) {
    if out.len <= 0 { return; }
    if data.len <= BLOCK_LEN {
        var key: u32[8] = [0; 8];
        defer secure_zero_u32_raw(key[0], 8);
        for w in 0..8 { key[w] = rd32_le(key_bytes[..], w * 4); }
        xof_single_block(key, KEYED_HASH, data, out);
        return;
    }
    var h = Hasher {};
    defer hasher_zeroize(h);
    init_keyed(h, key_bytes);
    update(h, data);
    finalize_xof(h, out);
}

fn derive_key_xof(context: const u8[:], key_material: const u8[:], out: u8[:]) {
    if out.len <= 0 { return; }
    var h = Hasher {};
    defer hasher_zeroize(h);
    init_derive_key(h, context);
    update(h, key_material);
    finalize_xof(h, out);
}

fn hash_into(data: const u8[:], out: u8[32]&) {
    let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    hash_tree_oneshot(iv, 0, data, out);
}

fn hash(data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    hash_into(data, out);
    return out;
}

// Stage 44A (`CP-014a`): 100% `pure fn` BLAKE3-256 (0 extern/FFI/globals -> `--comptime-pure --comptime-strict` safe!).
pure fn compress_pure(cv: u32[8], m_in: u32[16], counter: u64, block_len: u32, flags: u32) -> u32[8] {
    var v: u32[16] = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        IV0, IV1, IV2, IV3,
        (counter & 0xFFFFFFFF) as! u32, ((counter >> 32) & 0xFFFFFFFF) as! u32,
        block_len, flags,
    ];
    var m = m_in;
    let perm: u8[16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
    for r in 0..7 {
        v[0] = v[0] + v[4] + m[0];  v[12] = rotr16(v[12] ^ v[0]); v[8]  = v[8]  + v[12]; v[4] = rotr12(v[4] ^ v[8]);
        v[0] = v[0] + v[4] + m[1];  v[12] = rotr8(v[12] ^ v[0]);  v[8]  = v[8]  + v[12]; v[4] = rotr7(v[4] ^ v[8]);
        v[1] = v[1] + v[5] + m[2];  v[13] = rotr16(v[13] ^ v[1]); v[9]  = v[9]  + v[13]; v[5] = rotr12(v[5] ^ v[9]);
        v[1] = v[1] + v[5] + m[3];  v[13] = rotr8(v[13] ^ v[1]);  v[9]  = v[9]  + v[13]; v[5] = rotr7(v[5] ^ v[9]);
        v[2] = v[2] + v[6] + m[4];  v[14] = rotr16(v[14] ^ v[2]); v[10] = v[10] + v[14]; v[6] = rotr12(v[6] ^ v[10]);
        v[2] = v[2] + v[6] + m[5];  v[14] = rotr8(v[14] ^ v[2]);  v[10] = v[10] + v[14]; v[6] = rotr7(v[6] ^ v[10]);
        v[3] = v[3] + v[7] + m[6];  v[15] = rotr16(v[15] ^ v[3]); v[11] = v[11] + v[15]; v[7] = rotr12(v[7] ^ v[11]);
        v[3] = v[3] + v[7] + m[7];  v[15] = rotr8(v[15] ^ v[3]);  v[11] = v[11] + v[15]; v[7] = rotr7(v[7] ^ v[11]);

        v[0] = v[0] + v[5] + m[8];  v[15] = rotr16(v[15] ^ v[0]); v[10] = v[10] + v[15]; v[5] = rotr12(v[5] ^ v[10]);
        v[0] = v[0] + v[5] + m[9];  v[15] = rotr8(v[15] ^ v[0]);  v[10] = v[10] + v[15]; v[5] = rotr7(v[5] ^ v[10]);
        v[1] = v[1] + v[6] + m[10]; v[12] = rotr16(v[12] ^ v[1]); v[11] = v[11] + v[12]; v[6] = rotr12(v[6] ^ v[11]);
        v[1] = v[1] + v[6] + m[11]; v[12] = rotr8(v[12] ^ v[1]);  v[11] = v[11] + v[12]; v[6] = rotr7(v[6] ^ v[11]);
        v[2] = v[2] + v[7] + m[12]; v[13] = rotr16(v[13] ^ v[2]); v[8]  = v[8]  + v[13]; v[7] = rotr12(v[7] ^ v[8]);
        v[2] = v[2] + v[7] + m[13]; v[13] = rotr8(v[13] ^ v[2]);  v[8]  = v[8]  + v[13]; v[7] = rotr7(v[7] ^ v[8]);
        v[3] = v[3] + v[4] + m[14]; v[14] = rotr16(v[14] ^ v[3]); v[9]  = v[9]  + v[14]; v[4] = rotr12(v[4] ^ v[9]);
        v[3] = v[3] + v[4] + m[15]; v[14] = rotr8(v[14] ^ v[3]);  v[9]  = v[9]  + v[14]; v[4] = rotr7(v[4] ^ v[9]);
        if r < 6 {
            var nm: u32[16] = [0; 16];
            for k in 0..16 { nm[k] = m[perm[k]]; }
            m = nm;
        }
    }
    return [
        v[0] ^ v[8], v[1] ^ v[9], v[2] ^ v[10], v[3] ^ v[11],
        v[4] ^ v[12], v[5] ^ v[13], v[6] ^ v[14], v[7] ^ v[15],
    ];
}

pure fn chunk_cv_pure(data: const u8[:], off: i64, len: i64, counter: u64, is_root: bool) -> u32[8] {
    var cv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    var pos: i64 = 0;
    var blk_idx: i64 = 0;
    while true {
        var rem = len - pos;
        if rem > 64 { rem = 64; }
        var m: u32[16] = [0; 16];
        for w in 0..16 {
            let bo = w * 4;
            var word: u32 = 0;
            if bo < rem     { let b0: u32 = data[off + pos + bo]; word |= b0; }
            if bo + 1 < rem { word |= (data[off + pos + bo + 1] as u32) << 8; }
            if bo + 2 < rem { word |= (data[off + pos + bo + 2] as u32) << 16; }
            if bo + 3 < rem { word |= (data[off + pos + bo + 3] as u32) << 24; }
            m[w] = word;
        }
        let is_last = pos + rem >= len;
        var fl: u32 = 0;
        if blk_idx == 0 { fl |= CHUNK_START; }
        if is_last {
            fl |= CHUNK_END;
            if is_root { fl |= ROOT; }
        }
        cv = compress_pure(cv, m, counter, rem as! u32, fl);
        if is_last { break; }
        pos += 64;
        blk_idx += 1;
    }
    return cv;
}

pure fn hash_pure(data: const u8[:]) -> u8[32] {
    let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    var final_cv: u32[8] = iv;
    if data.len <= CHUNK_LEN {
        final_cv = chunk_cv_pure(data, 0, data.len, 0, true);
    } else {
        var cv_stack: u32[432] = [0; 432];
        var stack_len: i64 = 0;
        var pos: i64 = 0;
        var cidx: u64 = 0;
        while pos + CHUNK_LEN < data.len {
            var cur = chunk_cv_pure(data, pos, CHUNK_LEN, cidx, false);
            pos += CHUNK_LEN;
            cidx += 1;
            var total = cidx;
            while (total & 1) == 0 && stack_len > 0 {
                stack_len -= 1;
                let base = stack_len * 8;
                var pm: u32[16] = [0; 16];
                for w in 0..8 {
                    pm[w] = cv_stack[base + w];
                    pm[8 + w] = cur[w];
                }
                cur = compress_pure(iv, pm, 0, 64, PARENT);
                total >>= 1;
            }
            let dst = stack_len * 8;
            for w in 0..8 { cv_stack[dst + w] = cur[w]; }
            stack_len += 1;
        }
        var cur = chunk_cv_pure(data, pos, data.len - pos, cidx, false);
        while stack_len > 0 {
            stack_len -= 1;
            let base = stack_len * 8;
            var pm: u32[16] = [0; 16];
            for w in 0..8 {
                pm[w] = cv_stack[base + w];
                pm[8 + w] = cur[w];
            }
            let fl = if stack_len == 0 { PARENT | ROOT } else { PARENT };
            cur = compress_pure(iv, pm, 0, 64, fl);
        }
        final_cv = cur;
    }
    var out: u8[32] = [0; 32];
    for w in 0..8 {
        let x = final_cv[w];
        out[w * 4]     = (x & 255) as! u8;
        out[w * 4 + 1] = ((x >> 8) & 255) as! u8;
        out[w * 4 + 2] = ((x >> 16) & 255) as! u8;
        out[w * 4 + 3] = ((x >> 24) & 255) as! u8;
    }
    return out;
}

fn keyed_hash(key_bytes: const u8[32]&, data: const u8[:]) -> u8[32] {
    var key: u32[8] = [0; 8];
    defer secure_zero_u32_raw(key[0], 8);
    for w in 0..8 { key[w] = rd32_le(key_bytes[..], w * 4); }
    var out: u8[32] = [0; 32];
    hash_tree_oneshot(key, KEYED_HASH, data, out);
    return out;
}

fn derive_key(context: const u8[:], key_material: const u8[:]) -> u8[32] {
    let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    var ctx_key: u8[32] = [0; 32];
    var key: u32[8] = [0; 8];
    defer {
        secure_zero(ctx_key[..]);
        secure_zero_u32_raw(key[0], 8);
    }
    hash_tree_oneshot(iv, DERIVE_KEY_CONTEXT, context, ctx_key);
    for w in 0..8 { key[w] = rd32_le(ctx_key[..], w * 4); }
    var out: u8[32] = [0; 32];
    hash_tree_oneshot(key, DERIVE_KEY_MATERIAL, key_material, out);
    return out;
}

// Domain-separated Merkle node combiner (`0x01 || left || right`) for RFC 6962 / MMR proofs.
fn hash_pair(left: const u8[32]&, right: const u8[32]&) -> u8[32] {
    var buf: u8[65] = [0; 65];
    buf[0] = 1;
    store_le64(buf[..], 1, load_le64(left[..], 0));
    store_le64(buf[..], 9, load_le64(left[..], 8));
    store_le64(buf[..], 17, load_le64(left[..], 16));
    store_le64(buf[..], 25, load_le64(left[..], 24));
    store_le64(buf[..], 33, load_le64(right[..], 0));
    store_le64(buf[..], 41, load_le64(right[..], 8));
    store_le64(buf[..], 49, load_le64(right[..], 16));
    store_le64(buf[..], 57, load_le64(right[..], 24));
    let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
    var root_cv: u32[8] = [0; 8];
    hash_chunk_scalar(iv, buf[..], 0, 0, true, root_cv);
    var out: u8[32] = [0; 32];
    for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
    return out;
}

@constant_time
pure abortfree fn digest_eq(a: const u8[32]&, b: const u8[32]&) -> bool {
    var diff: u64 = 0;
    for i in 0..32 { diff |= a[i] ^ b[i]; }
    let v = ct_barrier_u64(diff);
    let nz = (v | (0 - v)) >> 63;
    return (~(0 - ct_barrier_u64(nz))) != 0;
}

fn to_hex(digest: const u8[32]&, out: u8[>..]&) {
    binary::append_hex(out, digest[..]);
}

fn hash_hex(data: const u8[:], out: u8[>..]&) {
    let d = hash(data);
    to_hex(d, out);
}

// ============================================================================
// Stage 52B (`CP-205`, Cone-0): 1,736 B Fixed-RAM Frontier-Only RFC 6962 `CompactMmr`
// Shared by `gfork_core`, `gfork_columns`, `gfork_kv`, `gfork_ledger`, & `merkle_log`
// (0 `stdlib -> packages` coupling, 11,060x RAM cut vs `merkle_log::nodes`!).
// ============================================================================
const COMPACT_MMR_MAX_PEAKS: i64 = 54;
const MMR_MAX_PROOF_NODES:   i64 = 64;

struct CompactMmr {
    peaks:      u8[32][54] = [[0; 32]; 54],
    leaf_count: u64        = 0,
}

// Flat `<= 2,056 B` (`<= 8 KiB`) zero-heap-alloc consistency / inclusion proof sibling pool.
struct MmrConsProof {
    hashes: u8[32][64] = [[0; 32]; 64],
    len:    i64        = 0,
}

fn mmr_init(m: CompactMmr&) {
    let z: u8[32] = [0; 32];
    for i in 0..COMPACT_MMR_MAX_PEAKS { m.peaks[i] = z; }
    m.leaf_count = 0;
}

fn mmr_leaf_hash(raw_digest: const u8[32]&) -> u8[32] {
    var buf: u8[33] = [0; 33];
    buf[0] = 0x00;
    for i in 0..32 { buf[1 + i] = raw_digest[i]; }
    return hash(buf[..]);
}

fn mmr_append(m: CompactMmr&, raw_digest: const u8[32]&) -> u64 {
    let idx = m.leaf_count;
    if idx >= ((1 as u64) << 54) - 1 { return idx; }
    var h = mmr_leaf_hash(raw_digest);
    var lvl: i64 = 0;
    var c = idx;
    while (c & 1) == 1 && lvl + 1 < COMPACT_MMR_MAX_PEAKS {
        h = hash_pair(m.peaks[lvl], h);
        c >>= 1;
        lvl += 1;
    }
    m.peaks[lvl] = h;
    m.leaf_count = idx + 1;
    return idx;
}

// Appends one leaf while streaming every newly formed `(pos, hash)` node into an optional Cold MMR Slab buffer.
fn mmr_append_recorded(m: CompactMmr&, raw_digest: const u8[32]&,
                       out_pos: i64[>..]&, out_hash: u8[32][>..]&) -> u64 {
    let idx = m.leaf_count;
    if idx >= ((1 as u64) << 54) - 1 { return idx; }
    var h = mmr_leaf_hash(raw_digest);
    var lvl: i64 = 0;
    var c = idx;
    out_pos.push(((2 * (c as! i64) + 1) << lvl) - 1);
    out_hash.push(h);
    while (c & 1) == 1 && lvl + 1 < COMPACT_MMR_MAX_PEAKS {
        h = hash_pair(m.peaks[lvl], h);
        c >>= 1;
        lvl += 1;
        out_pos.push(((2 * (c as! i64) + 1) << lvl) - 1);
        out_hash.push(h);
    }
    m.peaks[lvl] = h;
    m.leaf_count = idx + 1;
    return idx;
}

fn mmr_root(m: const CompactMmr&) -> u8[32] {
    if m.leaf_count == 0 { return hash(""); }
    var have = false;
    var acc: u8[32] = [0; 32];
    var bits = m.leaf_count;
    var lvl: i64 = 0;
    while bits != 0 && lvl < COMPACT_MMR_MAX_PEAKS {
        if (bits & 1) != 0 {
            if !have { acc = m.peaks[lvl]; have = true; }
            else { acc = hash_pair(m.peaks[lvl], acc); }
        }
        bits >>= 1;
        lvl += 1;
    }
    return acc;
}

pure fn mmr_peak_count(m: const CompactMmr&) -> i64 {
    return popcount(m.leaf_count);
}

// Compact canonical encoding of `CompactMmr`: `[leaf_count:u64le][peak_0:32B ... peak_{k-1}:32B]` (only active bits!).
fn mmr_encode_compact(m: const CompactMmr&, out: u8[>..]&) {
    let base = out.len;
    out.resize(base + 8, 0);
    binary::put_u64le(out[..], base, m.leaf_count);
    var bits = m.leaf_count;
    var lvl: i64 = 0;
    while bits != 0 && lvl < COMPACT_MMR_MAX_PEAKS {
        if (bits & 1) != 0 { out.append(m.peaks[lvl][..]); }
        bits >>= 1;
        lvl += 1;
    }
}

fn mmr_decode_compact(buf: const u8[:], m: CompactMmr&) -> bool {
    mmr_init(m);
    if buf.len < 8 { return false; }
    let lc = binary::u64le(buf, 0);
    if lc >= (1 as u64) << 54 { return false; }
    let npeaks = popcount(lc);
    if buf.len < 8 + npeaks * 32 { return false; }
    m.leaf_count = lc;
    var pos: i64 = 8;
    var bits = lc;
    var lvl: i64 = 0;
    while bits != 0 && lvl < COMPACT_MMR_MAX_PEAKS {
        if (bits & 1) != 0 {
            for j in 0..32 { m.peaks[lvl][j] = buf[pos + j]; }
            pos += 32;
        }
        bits >>= 1;
        lvl += 1;
    }
    return true;
}

// RFC 6962 inclusion proof verification over a flat `MmrConsProof` sibling pool (`0` heap allocs!).
fn mmr_verify_inclusion(leaf_index: i64, tree_size: i64, raw_digest: const u8[32]&,
                        proof: const MmrConsProof&, expected_root: const u8[32]&) -> bool {
    if leaf_index < 0 || tree_size <= 0 || leaf_index >= tree_size || proof.len < 0 || proof.len > MMR_MAX_PROOF_NODES {
        return false;
    }
    var fn_idx = leaf_index;
    var sn = tree_size - 1;
    var r = mmr_leaf_hash(raw_digest);
    for pi in 0..proof.len {
        if sn == 0 { return false; }
        let p = proof.hashes[pi];
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = hash_pair(p, r);
            while fn_idx != 0 && (fn_idx & 1) == 0 { fn_idx >>= 1; sn >>= 1; }
        } else {
            r = hash_pair(r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    return sn == 0 && digest_eq(r, expected_root);
}

// RFC 6962 consistency proof verification (`old_size <= new_size`, `0` heap allocs!).
fn mmr_verify_consistency(old_size: i64, new_size: i64,
                          old_root: const u8[32]&, new_root: const u8[32]&,
                          proof: const MmrConsProof&) -> bool {
    if old_size < 0 || new_size < old_size || proof.len < 0 || proof.len > MMR_MAX_PROOF_NODES { return false; }
    if old_size == 0 { return proof.len == 0; }
    if old_size == new_size { return proof.len == 0 && digest_eq(old_root, new_root); }
    if proof.len == 0 { return false; }
    var fn_idx = old_size - 1;
    var sn = new_size - 1;
    while (fn_idx & 1) == 1 { fn_idx >>= 1; sn >>= 1; }
    var p_start: i64 = 0;
    var fr: u8[32] = old_root;
    var sr: u8[32] = old_root;
    if (old_size & (old_size - 1)) != 0 {
        fr = proof.hashes[0];
        sr = proof.hashes[0];
        p_start = 1;
    }
    for pi in p_start..proof.len {
        if sn == 0 { return false; }
        let c = proof.hashes[pi];
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = hash_pair(c, fr);
            sr = hash_pair(c, sr);
            while fn_idx != 0 && (fn_idx & 1) == 0 { fn_idx >>= 1; sn >>= 1; }
        } else {
            sr = hash_pair(sr, c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    return sn == 0 && digest_eq(fr, old_root) && digest_eq(sr, new_root);
}
