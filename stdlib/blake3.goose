// Phase 34A1: Pure-Goose BLAKE3-256 (Scalar + 8-Way AVX2 `simd fn` Chunk Batching).
// Verified bit-exact against official BLAKE3 v1.0 test vectors (standard, keyed, derive-key,
// single-block, multi-chunk Merkle tree, and large multi-megabyte segments).
import std, vsimd;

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
    out[p] = (v & 0xFF) as! u8;
    out[p + 1] = ((v >> 8) & 0xFF) as! u8;
    out[p + 2] = ((v >> 16) & 0xFF) as! u8;
    out[p + 3] = ((v >> 24) & 0xFF) as! u8;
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

fn round_scalar(v: u32[16]&, m: const u32[16]&,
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

fn compress_cv(cv: const u32[8]&, m: const u32[16]&, counter: u64,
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
}

fn words_from_block(blk: const u8[:], m: u32[16]&) {
    var pbuf: u8[64] = [0; 64];
    let n = if blk.len > 64 { 64 } else { blk.len };
    for i in 0..n { pbuf[i] = blk[i]; }
    for w in 0..16 {
        m[w] = rd32_le(pbuf[..], w * 4);
    }
}

fn hash_chunk_scalar(key: const u32[8]&, chunk: const u8[:], counter: u64,
                          flags: u32, is_root: bool, out_cv: u32[8]&) {
    var cv: u32[8] = [key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]];
    var m: u32[16] = [0; 16];
    if chunk.len == 0 {
        var f = flags | CHUNK_START | CHUNK_END;
        if is_root { f |= ROOT; }
        compress_cv(cv, m, counter, 0, f, out_cv);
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
        compress_cv(cv, m, counter, blen as! u32, f, cv);
        off += blen;
    }
    out_cv = cv;
}

fn parent_cv(left: const u32[8]&, right: const u32[8]&, key: const u32[8]&,
                  flags: u32, is_root: bool, out_cv: u32[8]&) {
    var m: u32[16] = [
        left[0], left[1], left[2], left[3], left[4], left[5], left[6], left[7],
        right[0], right[1], right[2], right[3], right[4], right[5], right[6], right[7],
    ];
    var f = flags | PARENT;
    if is_root { f |= ROOT; }
    compress_cv(key, m, 0, BLOCK_LEN as! u32, f, out_cv);
}

// 8-way AVX2 SIMD chunk compression: processes 8 contiguous 1024-byte chunks (8 KiB)
// in lockstep across 8 SIMD lanes (`u32[8]` per state word -> 256-bit `ymm` registers).
// `hash_8_chunks_simd` (`simd fn`) keeps `cv0..cv7` in 256-bit registers across all 16 blocks
// while inlining `compress_block_8x` (7 zero-copy schedule rounds).
inline fn g_8x(va: u32[8]&, vb: u32[8]&, vc: u32[8]&, vd: u32[8]&,
               mx: const u32[8]&, my: const u32[8]&) {
    for l in 0..8 {
        va[l] = va[l] + vb[l] + mx[l];
        let x = vd[l] ^ va[l];
        vd[l] = (x >> 16) | (x << 16);
        vc[l] = vc[l] + vd[l];
        let y = vb[l] ^ vc[l];
        vb[l] = (y >> 12) | (y << 20);
        va[l] = va[l] + vb[l] + my[l];
        let z = vd[l] ^ va[l];
        vd[l] = (z >> 8) | (z << 24);
        vc[l] = vc[l] + vd[l];
        let w = vb[l] ^ vc[l];
        vb[l] = (w >> 7) | (w << 25);
    }
}

inline fn round_8x(v0: u32[8]&, v1: u32[8]&, v2: u32[8]&, v3: u32[8]&,
                   v4: u32[8]&, v5: u32[8]&, v6: u32[8]&, v7: u32[8]&,
                   v8: u32[8]&, v9: u32[8]&, v10: u32[8]&, v11: u32[8]&,
                   v12: u32[8]&, v13: u32[8]&, v14: u32[8]&, v15: u32[8]&,
                   m0: const u32[8]&, m1: const u32[8]&, m2: const u32[8]&, m3: const u32[8]&,
                   m4: const u32[8]&, m5: const u32[8]&, m6: const u32[8]&, m7: const u32[8]&,
                   m8: const u32[8]&, m9: const u32[8]&, m10: const u32[8]&, m11: const u32[8]&,
                   m12: const u32[8]&, m13: const u32[8]&, m14: const u32[8]&, m15: const u32[8]&) {
    g_8x(v0, v4, v8, v12, m0, m1);
    g_8x(v1, v5, v9, v13, m2, m3);
    g_8x(v2, v6, v10, v14, m4, m5);
    g_8x(v3, v7, v11, v15, m6, m7);
    g_8x(v0, v5, v10, v15, m8, m9);
    g_8x(v1, v6, v11, v12, m10, m11);
    g_8x(v2, v7, v8, v13, m12, m13);
    g_8x(v3, v4, v9, v14, m14, m15);
}

// Inline 8-way SIMD block compressor (inlined directly into `simd fn hash_8_chunks_simd`
// so `cv0..cv7` stay live in YMM registers across all 16 blocks with 0 per-block call overhead).
inline fn compress_block_8x(cv0: u32[8]&, cv1: u32[8]&, cv2: u32[8]&, cv3: u32[8]&,
                            cv4: u32[8]&, cv5: u32[8]&, cv6: u32[8]&, cv7: u32[8]&,
                            t_lo: const u32[8]&, t_hi: const u32[8]&, f: u32,
                            m0: const u32[8]&, m1: const u32[8]&, m2: const u32[8]&, m3: const u32[8]&,
                            m4: const u32[8]&, m5: const u32[8]&, m6: const u32[8]&, m7: const u32[8]&,
                            m8: const u32[8]&, m9: const u32[8]&, m10: const u32[8]&, m11: const u32[8]&,
                            m12: const u32[8]&, m13: const u32[8]&, m14: const u32[8]&, m15: const u32[8]&) {
    var v0 = cv0;
    var v1 = cv1;
    var v2 = cv2;
    var v3 = cv3;
    var v4 = cv4;
    var v5 = cv5;
    var v6 = cv6;
    var v7 = cv7;
    var v8:  u32[8] = [IV0; 8];
    var v9:  u32[8] = [IV1; 8];
    var v10: u32[8] = [IV2; 8];
    var v11: u32[8] = [IV3; 8];
    var v12 = t_lo;
    var v13 = t_hi;
    var v14: u32[8] = [64; 8];
    var v15: u32[8] = [f; 8];

    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m3, m4, m10, m12, m13, m2, m7, m14, m6, m5, m9, m0, m11, m15, m8, m1);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m10, m7, m12, m9, m14, m3, m13, m15, m4, m0, m11, m2, m5, m8, m1, m6);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m12, m13, m9, m11, m15, m10, m14, m8, m7, m2, m5, m3, m0, m1, m6, m4);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m9, m14, m11, m5, m8, m12, m15, m1, m13, m3, m0, m10, m2, m6, m4, m7);
    round_8x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
             m11, m15, m5, m0, m1, m9, m8, m6, m14, m10, m2, m12, m3, m4, m7, m13);

    for l in 0..8 {
        cv0[l] = v0[l] ^ v8[l];
        cv1[l] = v1[l] ^ v9[l];
        cv2[l] = v2[l] ^ v10[l];
        cv3[l] = v3[l] ^ v11[l];
        cv4[l] = v4[l] ^ v12[l];
        cv5[l] = v5[l] ^ v13[l];
        cv6[l] = v6[l] ^ v14[l];
        cv7[l] = v7[l] ^ v15[l];
    }
}

simd fn hash_8_chunks_simd(blk8k: const u8[:], base_counter: u64,
                           key: const u32[8]&, flags: u32, out_cvs: u32[64]&) {
    if blk8k.len < 8192 { return; }
    var cv0: u32[8] = [key[0]; 8];
    var cv1: u32[8] = [key[1]; 8];
    var cv2: u32[8] = [key[2]; 8];
    var cv3: u32[8] = [key[3]; 8];
    var cv4: u32[8] = [key[4]; 8];
    var cv5: u32[8] = [key[5]; 8];
    var cv6: u32[8] = [key[6]; 8];
    var cv7: u32[8] = [key[7]; 8];

    var t_lo: u32[8] = [0; 8];
    var t_hi: u32[8] = [0; 8];
    for l in 0..8 {
        let c = base_counter + (l as u64);
        t_lo[l] = (c & 0xFFFFFFFF) as! u32;
        t_hi[l] = ((c >> 32) & 0xFFFFFFFF) as! u32;
    }

    var m0:  u32[8] = [0; 8];
    var m1:  u32[8] = [0; 8];
    var m2:  u32[8] = [0; 8];
    var m3:  u32[8] = [0; 8];
    var m4:  u32[8] = [0; 8];
    var m5:  u32[8] = [0; 8];
    var m6:  u32[8] = [0; 8];
    var m7:  u32[8] = [0; 8];
    var m8:  u32[8] = [0; 8];
    var m9:  u32[8] = [0; 8];
    var m10: u32[8] = [0; 8];
    var m11: u32[8] = [0; 8];
    var m12: u32[8] = [0; 8];
    var m13: u32[8] = [0; 8];
    var m14: u32[8] = [0; 8];
    var m15: u32[8] = [0; 8];

    for blk in 0..16 {
        let boff = blk * BLOCK_LEN;
        for l in 0..8 {
            let p = l * CHUNK_LEN + boff;
            m0[l] = load_le32(blk8k, p + 0) as! u32;
            m1[l] = load_le32(blk8k, p + 4) as! u32;
            m2[l] = load_le32(blk8k, p + 8) as! u32;
            m3[l] = load_le32(blk8k, p + 12) as! u32;
            m4[l] = load_le32(blk8k, p + 16) as! u32;
            m5[l] = load_le32(blk8k, p + 20) as! u32;
            m6[l] = load_le32(blk8k, p + 24) as! u32;
            m7[l] = load_le32(blk8k, p + 28) as! u32;
            m8[l] = load_le32(blk8k, p + 32) as! u32;
            m9[l] = load_le32(blk8k, p + 36) as! u32;
            m10[l] = load_le32(blk8k, p + 40) as! u32;
            m11[l] = load_le32(blk8k, p + 44) as! u32;
            m12[l] = load_le32(blk8k, p + 48) as! u32;
            m13[l] = load_le32(blk8k, p + 52) as! u32;
            m14[l] = load_le32(blk8k, p + 56) as! u32;
            m15[l] = load_le32(blk8k, p + 60) as! u32;
        }
        var f = flags;
        if blk == 0 { f |= CHUNK_START; }
        if blk == 15 { f |= CHUNK_END; }
        compress_block_8x(cv0, cv1, cv2, cv3, cv4, cv5, cv6, cv7, t_lo, t_hi, f,
                          m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
    }
    for l in 0..8 {
        out_cvs[l * 8 + 0] = cv0[l];
        out_cvs[l * 8 + 1] = cv1[l];
        out_cvs[l * 8 + 2] = cv2[l];
        out_cvs[l * 8 + 3] = cv3[l];
        out_cvs[l * 8 + 4] = cv4[l];
        out_cvs[l * 8 + 5] = cv5[l];
        out_cvs[l * 8 + 6] = cv6[l];
        out_cvs[l * 8 + 7] = cv7[l];
    }
}

// 4-way 128-bit SIMD chunk compressor (lifts 4 KiB GforkCore cold pages, s3_dr, merkle_log, & 4..7 KiB tails!).
inline fn g_4x(a: u32[4]&, b: u32[4]&, c: u32[4]&, d: u32[4]&, mx: const u32[4]&, my: const u32[4]&) {
    for l in 0..4 {
        a[l] = a[l] + b[l] + mx[l];
        d[l] = rotr16(d[l] ^ a[l]);
        c[l] = c[l] + d[l];
        b[l] = rotr12(b[l] ^ c[l]);
        a[l] = a[l] + b[l] + my[l];
        d[l] = rotr8(d[l] ^ a[l]);
        c[l] = c[l] + d[l];
        b[l] = rotr7(b[l] ^ c[l]);
    }
}

inline fn round_4x(v0: u32[4]&, v1: u32[4]&, v2: u32[4]&, v3: u32[4]&,
                   v4: u32[4]&, v5: u32[4]&, v6: u32[4]&, v7: u32[4]&,
                   v8: u32[4]&, v9: u32[4]&, v10: u32[4]&, v11: u32[4]&,
                   v12: u32[4]&, v13: u32[4]&, v14: u32[4]&, v15: u32[4]&,
                   m0: const u32[4]&, m1: const u32[4]&, m2: const u32[4]&, m3: const u32[4]&,
                   m4: const u32[4]&, m5: const u32[4]&, m6: const u32[4]&, m7: const u32[4]&,
                   m8: const u32[4]&, m9: const u32[4]&, m10: const u32[4]&, m11: const u32[4]&,
                   m12: const u32[4]&, m13: const u32[4]&, m14: const u32[4]&, m15: const u32[4]&) {
    g_4x(v0, v4, v8, v12, m0, m1);
    g_4x(v1, v5, v9, v13, m2, m3);
    g_4x(v2, v6, v10, v14, m4, m5);
    g_4x(v3, v7, v11, v15, m6, m7);
    g_4x(v0, v5, v10, v15, m8, m9);
    g_4x(v1, v6, v11, v12, m10, m11);
    g_4x(v2, v7, v8, v13, m12, m13);
    g_4x(v3, v4, v9, v14, m14, m15);
}

simd fn hash_4_chunks_simd(blk4k: const u8[:], base_counter: u64,
                           key: const u32[8]&, flags: u32, out_cvs: u32[32]&) {
    if blk4k.len < 4096 { return; }
    var cv0: u32[4] = [key[0]; 4];
    var cv1: u32[4] = [key[1]; 4];
    var cv2: u32[4] = [key[2]; 4];
    var cv3: u32[4] = [key[3]; 4];
    var cv4: u32[4] = [key[4]; 4];
    var cv5: u32[4] = [key[5]; 4];
    var cv6: u32[4] = [key[6]; 4];
    var cv7: u32[4] = [key[7]; 4];
    var t_lo: u32[4] = [0; 4];
    var t_hi: u32[4] = [0; 4];
    for l in 0..4 {
        let c = base_counter + (l as u64);
        t_lo[l] = (c & 0xFFFFFFFF) as! u32;
        t_hi[l] = ((c >> 32) & 0xFFFFFFFF) as! u32;
    }
    var m0:  u32[4] = [0; 4]; var m1:  u32[4] = [0; 4]; var m2:  u32[4] = [0; 4]; var m3:  u32[4] = [0; 4];
    var m4:  u32[4] = [0; 4]; var m5:  u32[4] = [0; 4]; var m6:  u32[4] = [0; 4]; var m7:  u32[4] = [0; 4];
    var m8:  u32[4] = [0; 4]; var m9:  u32[4] = [0; 4]; var m10: u32[4] = [0; 4]; var m11: u32[4] = [0; 4];
    var m12: u32[4] = [0; 4]; var m13: u32[4] = [0; 4]; var m14: u32[4] = [0; 4]; var m15: u32[4] = [0; 4];
    for blk in 0..16 {
        let boff = blk * BLOCK_LEN;
        for l in 0..4 {
            let p = l * CHUNK_LEN + boff;
            m0[l]  = load_le32(blk4k, p + 0)  as! u32; m1[l]  = load_le32(blk4k, p + 4)  as! u32;
            m2[l]  = load_le32(blk4k, p + 8)  as! u32; m3[l]  = load_le32(blk4k, p + 12) as! u32;
            m4[l]  = load_le32(blk4k, p + 16) as! u32; m5[l]  = load_le32(blk4k, p + 20) as! u32;
            m6[l]  = load_le32(blk4k, p + 24) as! u32; m7[l]  = load_le32(blk4k, p + 28) as! u32;
            m8[l]  = load_le32(blk4k, p + 32) as! u32; m9[l]  = load_le32(blk4k, p + 36) as! u32;
            m10[l] = load_le32(blk4k, p + 40) as! u32; m11[l] = load_le32(blk4k, p + 44) as! u32;
            m12[l] = load_le32(blk4k, p + 48) as! u32; m13[l] = load_le32(blk4k, p + 52) as! u32;
            m14[l] = load_le32(blk4k, p + 56) as! u32; m15[l] = load_le32(blk4k, p + 60) as! u32;
        }
        var f = flags;
        if blk == 0 { f |= CHUNK_START; }
        if blk == 15 { f |= CHUNK_END; }
        var v0 = cv0; var v1 = cv1; var v2 = cv2; var v3 = cv3;
        var v4 = cv4; var v5 = cv5; var v6 = cv6; var v7 = cv7;
        var v8:  u32[4] = [IV0; 4]; var v9:  u32[4] = [IV1; 4];
        var v10: u32[4] = [IV2; 4]; var v11: u32[4] = [IV3; 4];
        var v12 = t_lo; var v13 = t_hi; var v14: u32[4] = [64; 4]; var v15: u32[4] = [f; 4];
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m0, m1, m2, m3, m4, m5, m6, m7, m8, m9, m10, m11, m12, m13, m14, m15);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m2, m6, m3, m10, m7, m0, m4, m13, m1, m11, m12, m5, m9, m14, m15, m8);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m3, m4, m10, m12, m13, m2, m7, m14, m6, m5, m9, m0, m11, m15, m8, m1);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m10, m7, m12, m9, m14, m3, m13, m15, m4, m0, m11, m2, m5, m8, m1, m6);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m12, m13, m9, m11, m15, m10, m14, m8, m7, m2, m5, m3, m0, m1, m6, m4);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m9, m14, m11, m5, m8, m12, m15, m1, m13, m3, m0, m10, m2, m6, m4, m7);
        round_4x(v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15,
                 m11, m15, m5, m0, m1, m9, m8, m6, m14, m10, m2, m12, m3, m4, m7, m13);
        for l in 0..4 {
            cv0[l] = v0[l] ^ v8[l];   cv1[l] = v1[l] ^ v9[l];
            cv2[l] = v2[l] ^ v10[l];  cv3[l] = v3[l] ^ v11[l];
            cv4[l] = v4[l] ^ v12[l];  cv5[l] = v5[l] ^ v13[l];
            cv6[l] = v6[l] ^ v14[l];  cv7[l] = v7[l] ^ v15[l];
        }
    }
    for l in 0..4 {
        out_cvs[l * 8 + 0] = cv0[l]; out_cvs[l * 8 + 1] = cv1[l];
        out_cvs[l * 8 + 2] = cv2[l]; out_cvs[l * 8 + 3] = cv3[l];
        out_cvs[l * 8 + 4] = cv4[l]; out_cvs[l * 8 + 5] = cv5[l];
        out_cvs[l * 8 + 6] = cv6[l]; out_cvs[l * 8 + 7] = cv7[l];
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
    var ctx_h = Hasher { .. };
    ctx_h.flags = DERIVE_KEY_CONTEXT;
    update(ctx_h, context);
    var ctx_key: u8[32] = [0; 32];
    finalize(ctx_h, ctx_key);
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
        if has_avx2 && h.buf_len == 0 && (n - off) >= 8 * CHUNK_LEN {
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
        for i in 0..take {
            h.buf[h.buf_len + i] = input[off + i];
        }
        h.buf_len += take;
        off += take;
    }
}

fn finalize(h: const Hasher&, out: u8[32]&) {
    var root_cv: u32[8] = [0; 8];
    if h.stack_len == 0 {
        hash_chunk_scalar(h.key, h.buf[..h.buf_len], h.chunk_counter, h.flags, true, root_cv);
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
        for i in 0..8 { left[i] = h.cv_stack[i]; }
        parent_cv(left, cur, h.key, h.flags, true, root_cv);
    }
    for w in 0..8 {
        wr32_le(out[..], w * 4, root_cv[w]);
    }
}

fn hash_into(data: const u8[:], out: u8[32]&) {
    // Fast path for <= 1 KiB inputs (avoids 2.8 KiB `Hasher` zero-init & buffer copy).
    if data.len <= CHUNK_LEN {
        let iv: u32[8] = [IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7];
        var root_cv: u32[8] = [0; 8];
        hash_chunk_scalar(iv, data, 0, 0, true, root_cv);
        for w in 0..8 { wr32_le(out[..], w * 4, root_cv[w]); }
        return;
    }
    var h = Hasher { .. };
    update(h, data);
    finalize(h, out);
}

fn hash(data: const u8[:]) -> u8[32] {
    var out: u8[32] = [0; 32];
    hash_into(data, out);
    return out;
}

fn keyed_hash(key_bytes: const u8[32]&, data: const u8[:]) -> u8[32] {
    var h = Hasher { .. };
    init_keyed(h, key_bytes);
    update(h, data);
    var out: u8[32] = [0; 32];
    finalize(h, out);
    return out;
}

fn derive_key(context: const u8[:], key_material: const u8[:]) -> u8[32] {
    var h = Hasher { .. };
    init_derive_key(h, context);
    update(h, key_material);
    var out: u8[32] = [0; 32];
    finalize(h, out);
    return out;
}

// Domain-separated Merkle node combiner (`0x01 || left || right`) for RFC 6962 / MMR proofs.
fn hash_pair(left: const u8[32]&, right: const u8[32]&) -> u8[32] {
    var buf: u8[65] = [0; 65];
    buf[0] = 1;
    for i in 0..32 {
        buf[1 + i] = left[i];
        buf[33 + i] = right[i];
    }
    return hash(buf[..]);
}

@constant_time
pure fn digest_eq(a: const u8[32]&, b: const u8[32]&) -> bool {
    var diff: u64 = 0;
    for i in 0..32 { diff |= a[i] ^ b[i]; }
    return ct_mask(diff == 0) != 0;
}

fn to_hex(digest: const u8[32]&, out: u8[>..]&) {
    let hex = "0123456789abcdef";
    for b in digest {
        out.push(hex[(b >> 4) as i64]);
        out.push(hex[(b & 0x0F) as i64]);
    }
}

fn hash_hex(data: const u8[:], out: u8[>..]&) {
    let d = hash(data);
    to_hex(d, out);
}
