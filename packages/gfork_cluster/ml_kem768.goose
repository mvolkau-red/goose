// Stage 50C (`CP-195b`): Pure-Goose FIPS 203 `ML-KEM-768` (Kyber-768) + FIPS 202 Keccak/SHA3/SHAKE
// (`packages/gfork_cluster/ml_kem768.goose`, 0 C lines, `checkfree` + `@constant_time("strict")` leaves!).
// Exact FIPS 203 parameters: n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4.
// Sizes: ek = 1,184 B, dk = 2,400 B, ct = 1,088 B, ss = 32 B.
namespace ml_kem768;

import std;

const N:        i64 = 256;
const K:        i64 = 3;
const Q:        i32 = 3329;
const Q_INV_U:  u32 = 62209; // -3327 mod 2^16, satisfies 3329 * (-3327) == 1 (mod 2^16)
const MONT_R2:  i32 = 1353;  // 2^32 mod 3329
const F_INV:    i32 = 1441;  // 128^-1 * 2^32 mod 3329

const EK_BYTES: i64 = 1184; // 3 * 384 + 32
const DK_BYTES: i64 = 2400; // 1152 + 1184 + 32 + 32
const CT_BYTES: i64 = 1088; // 3 * 320 + 128
const SS_BYTES: i64 = 32;

// ============================================================================
// 1. Pure-Goose FIPS 202 Keccak-f[1600], SHA3-256, SHA3-512, SHAKE128, SHAKE256
// ============================================================================

const KECCAK_RC: u64[24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_ROT: u64[24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const KECCAK_PI: i64[24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

pure inline fn rotl64(x: u64, r: u64) -> u64 {
    return (x << r) | (x >> (64 - r));
}

fn keccak_f1600(st: u64[25]&) {
    var bc: u64[5] = [0; 5];
    for r in 0..24 {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
            st[i]      ^= t;
            st[i + 5]  ^= t;
            st[i + 10] ^= t;
            st[i + 15] ^= t;
            st[i + 20] ^= t;
        }
        // Rho + Pi
        var t = st[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let tmp = st[j];
            st[j] = rotl64(t, KECCAK_ROT[i]);
            t = tmp;
        }
        // Chi
        for row in 0..5 {
            let b = row * 5;
            for i in 0..5 { bc[i] = st[b + i]; }
            for i in 0..5 {
                st[b + i] = bc[i] ^ ((~bc[(i + 1) % 5]) & bc[(i + 2) % 5]);
            }
        }
        // Iota
        st[0] ^= KECCAK_RC[r];
    }
}

fn keccak_sponge(rate: i64, domain: u8, input: const u8[:], out: u8[:]) {
    var st: u64[25] = [0; 25];
    var pos: i64 = 0;
    while pos + rate <= input.len {
        for i in 0..(rate / 8) {
            let b0 = pos + i * 8;
            let w = input[b0]
                  | ((input[b0 + 1] as u64) << 8)
                  | ((input[b0 + 2] as u64) << 16)
                  | ((input[b0 + 3] as u64) << 24)
                  | ((input[b0 + 4] as u64) << 32)
                  | ((input[b0 + 5] as u64) << 40)
                  | ((input[b0 + 6] as u64) << 48)
                  | ((input[b0 + 7] as u64) << 56);
            st[i] ^= w;
        }
        keccak_f1600(st);
        pos += rate;
    }
    var blk: u8[200] = [0; 200];
    let rem = input.len - pos;
    for i in 0..rem { blk[i] = input[pos + i]; }
    blk[rem] ^= domain;
    blk[rate - 1] ^= 0x80;
    for i in 0..(rate / 8) {
        let b0 = i * 8;
        let w = blk[b0]
              | ((blk[b0 + 1] as u64) << 8)
              | ((blk[b0 + 2] as u64) << 16)
              | ((blk[b0 + 3] as u64) << 24)
              | ((blk[b0 + 4] as u64) << 32)
              | ((blk[b0 + 5] as u64) << 40)
              | ((blk[b0 + 6] as u64) << 48)
              | ((blk[b0 + 7] as u64) << 56);
        st[i] ^= w;
    }
    keccak_f1600(st);

    var out_pos: i64 = 0;
    while out_pos < out.len {
        let take = min(rate, out.len - out_pos);
        for i in 0..take {
            let wi = i >> 3;
            let sh = ((i & 7) * 8) as! u64;
            out[out_pos + i] = ((st[wi] >> sh) & 0xFF) as! u8;
        }
        out_pos += take;
        if out_pos < out.len { keccak_f1600(st); }
    }
}

fn sha3_256(inp: const u8[:], out: u8[:]) {
    assert(out.len >= 32);
    keccak_sponge(136, 0x06, inp, out[0..32]);
}
fn sha3_512(inp: const u8[:], out: u8[:]) {
    assert(out.len >= 64);
    keccak_sponge(72,  0x06, inp, out[0..64]);
}
fn shake128(inp: const u8[:], out: u8[:]) { keccak_sponge(168, 0x1F, inp, out); }
fn shake256(inp: const u8[:], out: u8[:]) { keccak_sponge(136, 0x1F, inp, out); }

// ============================================================================
// 2. Comptime FIPS 203 Bit-Reversed NTT Twiddles & Constant-Time Modular Math
// ============================================================================

pure fn bitrev7(x: i64) -> i64 {
    var r: i64 = 0;
    for i in 0..7 {
        if ((x >> i) & 1) != 0 { r |= 1 << (6 - i); }
    }
    return r;
}

pure fn pow_mod_q(base: i64, exp: i64) -> i64 {
    var r: i64 = 1;
    var b = base % 3329;
    var e = exp;
    while e > 0 {
        if (e & 1) != 0 { r = (r * b) % 3329; }
        b = (b * b) % 3329;
        e >>= 1;
    }
    return r;
}

pure fn build_zetas_mont() -> i16[128] {
    var out: i16[128] = [0; 128];
    for i in 0..128 {
        let z = (pow_mod_q(17, bitrev7(i)) * 2285) % 3329; // zeta^br7(i) * R mod q
        let centered = if z > 1664 { z - 3329 } else { z };
        out[i] = centered as! i16;
    }
    return out;
}

// Exact FIPS 203 / Kyber Montgomery-domain bit-reversed twiddle table:
// `ZETAS[k] = centered((17^bitrev7(k) * 2^16) mod 3329)` (verified against `build_zetas_mont()` in tests!).
const ZETAS: i16[128] = [
    -1044,  -758,  -359, -1517,  1493,  1422,   287,   202,
     -171,   622,  1577,   182,   962, -1202, -1474,  1468,
      573, -1325,   264,   383,  -829,  1458, -1602,  -130,
     -681,  1017,   732,   608, -1542,   411,  -205, -1571,
     1223,   652,  -552,  1015, -1293,  1491,  -282, -1544,
      516,    -8,  -320,  -666, -1618, -1162,   126,  1469,
     -853,   -90,  -271,   830,   107, -1421,  -247,  -951,
     -398,   961, -1508,  -725,   448, -1065,   677, -1275,
    -1103,   430,   555,   843, -1251,   871,  1550,   105,
      422,   587,   177,  -235,  -291,  -460,  1574,  1653,
     -246,   778,  1159,  -147,  -777,  1483,  -602,  1119,
    -1590,   644,  -872,   349,   418,   329,  -156,   -75,
      817,  1097,   603,   610,  1322, -1285, -1465,   384,
    -1215,  -136,  1218, -1335,  -874,   220, -1187, -1659,
    -1185, -1530, -1278,   794, -1510,  -854,  -870,   478,
     -108,  -308,   996,   991,   958, -1460,  1522,  1628,
];

// Constant-time Montgomery reduction: computes `a * 2^-16 mod 3329` with 0 branches & 0 overflow traps.
@constant_time("strict")
pure inline fn mont_reduce(a: i32) -> i16 {
    let t_u = (((a as! u32) * Q_INV_U) & 0xFFFF) as! u16;
    let t = (t_u as! i16) as i32;
    return ((a - t * Q) >> 16) as! i16;
}

// Constant-time Barrett reduction: reduces signed `a` near `(-q/2, q/2]`.
@constant_time("strict")
pure inline fn barrett_reduce(a: i16) -> i16 {
    let v: i32 = 20159; // round(2^26 / 3329)
    let t = ((v * a + (1 << 25)) >> 26) * Q;
    return (a - t) as! i16;
}

// Constant-time canonical reduction into `[0, 3328]`.
@constant_time("strict")
pure inline fn csubq_pos(a: i16) -> u16 {
    var x = barrett_reduce(a) as i32;
    x += (x >> 31) & Q;
    x -= Q;
    x += (x >> 31) & Q;
    return x as! u16;
}

struct Poly {
    c: i16[256] = [0; 256],
}

// Forward 256-point Cooley-Tukey NTT (auto-vectorized by Clang 23, `@constant_time("strict")`).
@constant_time("strict")
fn ntt_poly(r: Poly&) {
    var k: i64 = 1;
    var len: i64 = 128;
    while len >= 2 {
        var start: i64 = 0;
        while start < 256 {
            let zeta = ZETAS[k] as i32;
            k += 1;
            for j in start..(start + len) {
                let t = mont_reduce(zeta * r.c[j + len]);
                r.c[j + len] = r.c[j] - t;
                r.c[j] = r.c[j] + t;
            }
            start += 2 * len;
        }
        len >>= 1;
    }
    for i in 0..256 { r.c[i] = barrett_reduce(r.c[i]); }
}

// Inverse 256-point Gentleman-Sande NTT + `F_INV = 128^-1 * R^2 mod q` scaling (outputs `x * R mod q`!).
@constant_time("strict")
fn inv_ntt_poly(r: Poly&) {
    var k: i64 = 127;
    var len: i64 = 2;
    while len <= 128 {
        var start: i64 = 0;
        while start < 256 {
            let zeta = ZETAS[k] as i32;
            k -= 1;
            for j in start..(start + len) {
                let t = r.c[j];
                r.c[j] = barrett_reduce(t + r.c[j + len]);
                r.c[j + len] = mont_reduce(zeta * (r.c[j + len] - t));
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    for j in 0..256 {
        r.c[j] = mont_reduce(r.c[j] * F_INV);
    }
}

@constant_time("strict")
pure inline fn basemul_pair(a0: i16, a1: i16, b0: i16, b1: i16, zeta: i32) -> i16, i16 {
    let p0 = mont_reduce((a1 as i32) * b1);
    let r0 = mont_reduce(p0 * zeta) + mont_reduce((a0 as i32) * b0);
    let r1 = mont_reduce((a0 as i32) * b1) + mont_reduce((a1 as i32) * b0);
    return r0, r1;
}

// Multiplies two NTT-domain polynomials (output scaled by `R^-1` per standard ML-KEM convention).
@constant_time("strict")
fn poly_basemul_mont(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..64 {
        let z = ZETAS[64 + i] as i32;
        let idx0 = 4 * i;
        let r0, r1 = basemul_pair(a.c[idx0], a.c[idx0 + 1], b.c[idx0], b.c[idx0 + 1], z);
        out.c[idx0] = r0;
        out.c[idx0 + 1] = r1;
        let r2, r3 = basemul_pair(a.c[idx0 + 2], a.c[idx0 + 3], b.c[idx0 + 2], b.c[idx0 + 3], -z);
        out.c[idx0 + 2] = r2;
        out.c[idx0 + 3] = r3;
    }
}

@constant_time("strict")
fn poly_add(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..256 { out.c[i] = barrett_reduce(a.c[i] + b.c[i]); }
}

@constant_time("strict")
fn poly_sub(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..256 { out.c[i] = barrett_reduce(a.c[i] - b.c[i]); }
}

@constant_time("strict")
fn poly_tomont(r: Poly&) {
    for i in 0..256 { r.c[i] = mont_reduce(r.c[i] * MONT_R2); }
}

// ============================================================================
// 3. FIPS 203 Samplers (`SampleNTT`, `SamplePolyCBD2`) & Compression Codecs
// ============================================================================

// Rejection-samples a uniform NTT-domain polynomial from streaming `SHAKE128(rho || j || i)` (FIPS 203 Alg. 7).
// Squeezes 168-byte blocks in a loop until all 256 coefficients `< 3329` are populated (never truncates!).
fn sample_ntt(rho: const u8[:], j_idx: u8, i_idx: u8, out: Poly&) {
    var st: u64[25] = [0; 25];
    var blk: u8[168] = [0; 168];
    for t in 0..32 { blk[t] = rho[t]; }
    blk[32] = j_idx;
    blk[33] = i_idx;
    blk[34] = 0x1F;
    blk[167] = 0x80;
    for i in 0..21 {
        let b0 = i * 8;
        let w = blk[b0]
              | ((blk[b0 + 1] as u64) << 8)
              | ((blk[b0 + 2] as u64) << 16)
              | ((blk[b0 + 3] as u64) << 24)
              | ((blk[b0 + 4] as u64) << 32)
              | ((blk[b0 + 5] as u64) << 40)
              | ((blk[b0 + 6] as u64) << 48)
              | ((blk[b0 + 7] as u64) << 56);
        st[i] ^= w;
    }
    var cnt: i64 = 0;
    while cnt < 256 {
        keccak_f1600(st);
        var xof: u8[168] = [0; 168];
        for i in 0..168 {
            let wi = i >> 3;
            let sh = ((i & 7) * 8) as! u64;
            xof[i] = ((st[wi] >> sh) & 0xFF) as! u8;
        }
        var pos: i64 = 0;
        while cnt < 256 && pos + 3 <= 168 {
            let b0 = xof[pos] as i32;
            let b1 = xof[pos + 1] as i32;
            let b2 = xof[pos + 2] as i32;
            pos += 3;
            let d1 = b0 | ((b1 & 0x0F) << 8);
            let d2 = (b1 >> 4) | (b2 << 4);
            if d1 < Q { out.c[cnt] = d1 as! i16; cnt += 1; }
            if cnt < 256 && d2 < Q { out.c[cnt] = d2 as! i16; cnt += 1; }
        }
    }
}

// Constant-time Centered Binomial Distribution `eta = 2` from 128-byte `SHAKE256(sigma || nonce)`.
@constant_time("strict")
fn sample_cbd2(sigma: const u8[:], nonce: u8, out: Poly&) {
    var seed: u8[33] = [0; 33];
    for t in 0..32 { seed[t] = sigma[t]; }
    seed[32] = nonce;
    var buf: u8[128] = [0; 128];
    shake256(seed[..], buf[..]);
    for i in 0..128 {
        let b = buf[i] as i32;
        let a0 = (b & 1) + ((b >> 1) & 1);
        let b0 = ((b >> 2) & 1) + ((b >> 3) & 1);
        let a1 = ((b >> 4) & 1) + ((b >> 5) & 1);
        let b1 = ((b >> 6) & 1) + ((b >> 7) & 1);
        out.c[2 * i]     = (a0 - b0) as! i16;
        out.c[2 * i + 1] = (a1 - b1) as! i16;
    }
}

@constant_time("strict")
fn byte_encode12(p: const Poly&, out: u8[:]) {
    for i in 0..128 {
        let t0 = csubq_pos(p.c[2 * i]) as u32;
        let t1 = csubq_pos(p.c[2 * i + 1]) as u32;
        out[3 * i]     = (t0 & 0xFF) as! u8;
        out[3 * i + 1] = (((t0 >> 8) & 0x0F) | ((t1 & 0x0F) << 4)) as! u8;
        out[3 * i + 2] = ((t1 >> 4) & 0xFF) as! u8;
    }
}

fn byte_decode12(inp: const u8[:], out: Poly&) -> bool {
    var ok = true;
    for i in 0..128 {
        let b0 = inp[3 * i] as i32;
        let b1 = inp[3 * i + 1] as i32;
        let b2 = inp[3 * i + 2] as i32;
        let t0 = b0 | ((b1 & 0x0F) << 8);
        let t1 = (b1 >> 4) | (b2 << 4);
        if t0 >= Q || t1 >= Q { ok = false; }
        out.c[2 * i]     = t0 as! i16;
        out.c[2 * i + 1] = t1 as! i16;
    }
    return ok;
}

@constant_time("strict")
pure inline fn compress_d(x: u16, d: u64) -> u32 {
    // Exact constant-time Barrett replacement for `round(2^d * x / 3329) mod 2^d` (ZERO hardware division!).
    // `20642679 = ceil(2^36 / 3329)`: bit-exact for every `x in 0..3328` and `d in 1..11`.
    let num = ((((x as u64) << d) + 1664) * 20642679) >> 36;
    return (num & (((1 as u64) << d) - 1)) as! u32;
}

@constant_time("strict")
pure inline fn decompress_d(y: u32, d: u64) -> i16 {
    let num = ((y as u64) * 3329 + ((1 as u64) << (d - 1))) >> d;
    return num as! i16;
}

@constant_time("strict")
fn poly_compress_d10(p: const Poly&, out: u8[:]) {
    for i in 0..64 {
        let t0 = compress_d(csubq_pos(p.c[4 * i]), 10);
        let t1 = compress_d(csubq_pos(p.c[4 * i + 1]), 10);
        let t2 = compress_d(csubq_pos(p.c[4 * i + 2]), 10);
        let t3 = compress_d(csubq_pos(p.c[4 * i + 3]), 10);
        out[5 * i]     = (t0 & 0xFF) as! u8;
        out[5 * i + 1] = (((t0 >> 8) & 0x03) | ((t1 & 0x3F) << 2)) as! u8;
        out[5 * i + 2] = (((t1 >> 6) & 0x0F) | ((t2 & 0x0F) << 4)) as! u8;
        out[5 * i + 3] = (((t2 >> 4) & 0x3F) | ((t3 & 0x03) << 6)) as! u8;
        out[5 * i + 4] = ((t3 >> 2) & 0xFF) as! u8;
    }
}

@constant_time("strict")
fn poly_decompress_d10(inp: const u8[:], out: Poly&) {
    for i in 0..64 {
        let b0 = inp[5 * i] as u32;
        let b1 = inp[5 * i + 1] as u32;
        let b2 = inp[5 * i + 2] as u32;
        let b3 = inp[5 * i + 3] as u32;
        let b4 = inp[5 * i + 4] as u32;
        let t0 = b0 | ((b1 & 0x03) << 8);
        let t1 = (b1 >> 2) | ((b2 & 0x0F) << 6);
        let t2 = (b2 >> 4) | ((b3 & 0x3F) << 4);
        let t3 = (b3 >> 6) | (b4 << 2);
        out.c[4 * i]     = decompress_d(t0, 10);
        out.c[4 * i + 1] = decompress_d(t1, 10);
        out.c[4 * i + 2] = decompress_d(t2, 10);
        out.c[4 * i + 3] = decompress_d(t3, 10);
    }
}

@constant_time("strict")
fn poly_compress_d4(p: const Poly&, out: u8[:]) {
    for i in 0..128 {
        let t0 = compress_d(csubq_pos(p.c[2 * i]), 4);
        let t1 = compress_d(csubq_pos(p.c[2 * i + 1]), 4);
        out[i] = ((t0 & 0x0F) | ((t1 & 0x0F) << 4)) as! u8;
    }
}

@constant_time("strict")
fn poly_decompress_d4(inp: const u8[:], out: Poly&) {
    for i in 0..128 {
        let b = inp[i] as u32;
        out.c[2 * i]     = decompress_d(b & 0x0F, 4);
        out.c[2 * i + 1] = decompress_d((b >> 4) & 0x0F, 4);
    }
}

@constant_time("strict")
fn poly_from_msg(msg32: const u8[:], out: Poly&) {
    for i in 0..32 {
        let b = msg32[i] as i32;
        for j in 0..8 {
            let mask = -((b >> j) & 1);
            out.c[8 * i + j] = (mask & 1665) as! i16; // (q + 1) / 2 = 1665
        }
    }
}

@constant_time("strict")
fn poly_to_msg(p: const Poly&, out32: u8[:]) {
    for i in 0..32 {
        var byte_v: u8 = 0;
        for j in 0..8 {
            let bit = compress_d(csubq_pos(p.c[8 * i + j]), 1) & 1;
            byte_v |= (bit as! u8) << (j as! u8);
        }
        out32[i] = byte_v;
    }
}

// ============================================================================
// 4. FIPS 203 `ML-KEM-768` KeyGen, Encaps, Decaps (Fujisaki-Okamoto CT Implicit Reject)
// ============================================================================

fn k_pke_encrypt(ek: const u8[:], m32: const u8[:], r32: const u8[:], ct_out: u8[:]) -> bool {
    if ek.len != EK_BYTES || m32.len != 32 || r32.len != 32 || ct_out.len != CT_BYTES { return false; }
    var t_hat: Poly[3] = [Poly {}; 3];
    for i in 0..3 {
        if !byte_decode12(ek[i * 384..(i + 1) * 384], t_hat[i]) { return false; }
    }
    let rho = ek[1152..1184];
    var r_vec: Poly[3] = [Poly {}; 3];
    var e1: Poly[3] = [Poly {}; 3];
    var e2 = Poly {};
    for i in 0..3 {
        sample_cbd2(r32, i as! u8, r_vec[i]);
        ntt_poly(r_vec[i]);
        sample_cbd2(r32, (3 + i) as! u8, e1[i]);
    }
    sample_cbd2(r32, 6, e2);

    var a_ij = Poly {};
    var prod = Poly {};
    for i in 0..3 {
        var acc = Poly {};
        for j in 0..3 {
            sample_ntt(rho, i as! u8, j as! u8, a_ij); // A^T[i][j] = A[j][i]
            poly_basemul_mont(a_ij, r_vec[j], prod);
            poly_add(acc, prod, acc);
        }
        inv_ntt_poly(acc);
        poly_add(acc, e1[i], acc);
        poly_compress_d10(acc, ct_out[i * 320..(i + 1) * 320]);
    }
    var v = Poly {};
    for i in 0..3 {
        poly_basemul_mont(t_hat[i], r_vec[i], prod);
        poly_add(v, prod, v);
    }
    inv_ntt_poly(v);
    var mp = Poly {};
    poly_from_msg(m32, mp);
    poly_add(v, e2, v);
    poly_add(v, mp, v);
    poly_compress_d4(v, ct_out[960..1088]);
    return true;
}

@constant_time("strict")
fn k_pke_decrypt(dk_pke: const u8[:], ct: const u8[:], m_out: u8[:]) -> bool {
    if dk_pke.len != 1152 || ct.len != CT_BYTES || m_out.len != 32 { return false; }
    var u_vec: Poly[3] = [Poly {}; 3];
    var s_hat: Poly[3] = [Poly {}; 3];
    for i in 0..3 {
        poly_decompress_d10(ct[i * 320..(i + 1) * 320], u_vec[i]);
        ntt_poly(u_vec[i]);
        let _ = byte_decode12(dk_pke[i * 384..(i + 1) * 384], s_hat[i]);
    }
    var v = Poly {};
    poly_decompress_d4(ct[960..1088], v);
    var acc = Poly {};
    var prod = Poly {};
    for i in 0..3 {
        poly_basemul_mont(s_hat[i], u_vec[i], prod);
        poly_add(acc, prod, acc);
    }
    inv_ntt_poly(acc);
    var w = Poly {};
    poly_sub(v, acc, w);
    poly_to_msg(w, m_out);
    return true;
}

// FIPS 203 `ML-KEM.KeyGen_internal(d, z)`: deterministic keygen from 32 B `d` & 32 B `z`.
fn keygen(d32: const u8[:], z32: const u8[:], ek_out: u8[>..]&, dk_out: u8[>..]&) -> bool {
    if d32.len != 32 || z32.len != 32 { return false; }
    ek_out.clear(); ek_out.resize(EK_BYTES, 0);
    dk_out.clear(); dk_out.resize(DK_BYTES, 0);
    // FIPS 203 §7.1: `(rho, sigma) = G(d || k)` with k=3!
    var d_k: u8[33] = [0; 33];
    for i in 0..32 { d_k[i] = d32[i]; }
    d_k[32] = 3;
    var g_out: u8[64] = [0; 64];
    sha3_512(d_k[..], g_out[..]);
    let rho = g_out[0..32];
    let sigma = g_out[32..64];

    var s_hat: Poly[3] = [Poly {}; 3];
    var e_hat: Poly[3] = [Poly {}; 3];
    for i in 0..3 {
        sample_cbd2(sigma, i as! u8, s_hat[i]);
        ntt_poly(s_hat[i]);
        sample_cbd2(sigma, (3 + i) as! u8, e_hat[i]);
        ntt_poly(e_hat[i]);
        byte_encode12(s_hat[i], dk_out[i * 384..(i + 1) * 384]);
    }
    var a_ij = Poly {};
    var prod = Poly {};
    for i in 0..3 {
        var t_i = Poly {};
        for j in 0..3 {
            sample_ntt(rho, j as! u8, i as! u8, a_ij); // A[i][j]
            poly_basemul_mont(a_ij, s_hat[j], prod);
            poly_add(t_i, prod, t_i);
        }
        poly_tomont(t_i);
        poly_add(t_i, e_hat[i], t_i);
        byte_encode12(t_i, ek_out[i * 384..(i + 1) * 384]);
    }
    for i in 0..32 { ek_out[1152 + i] = rho[i]; }
    // Assemble dk = dk_pke (1152) || ek (1184) || H(ek) (32) || z (32)
    for i in 0..EK_BYTES { dk_out[1152 + i] = ek_out[i]; }
    sha3_256(ek_out[..], dk_out[2336..2368]);
    for i in 0..32 { dk_out[2368 + i] = z32[i]; }
    secure_zero(g_out[..]);
    secure_zero(d_k[..]);
    return true;
}

// FIPS 203 `ML-KEM.Encaps_internal(ek, m)`: returns `(ct[1088], ss[32])`.
fn encaps(ek: const u8[:], m32: const u8[:], ct_out: u8[>..]&, ss_out: u8[>..]&) -> bool {
    if ek.len != EK_BYTES || m32.len != 32 { return false; }
    ct_out.clear(); ct_out.resize(CT_BYTES, 0);
    ss_out.clear(); ss_out.resize(SS_BYTES, 0);
    var buf: u8[64] = [0; 64];
    for i in 0..32 { buf[i] = m32[i]; }
    sha3_256(ek, buf[32..64]);
    var kr: u8[64] = [0; 64];
    sha3_512(buf[..], kr[..]);
    let ok = k_pke_encrypt(ek, m32, kr[32..64], ct_out[..]);
    if !ok {
        secure_zero(kr[..]);
        ct_out.clear();
        ss_out.clear();
        return false;
    }
    for i in 0..32 { ss_out[i] = kr[i]; }
    secure_zero(kr[..]);
    return true;
}

// FIPS 203 `ML-KEM.Decaps_internal(dk, ct)`: constant-time implicit rejection on invalid/tampered `ct`!
@constant_time("strict")
fn decaps(dk: const u8[:], ct: const u8[:], ss_out: u8[>..]&) -> bool {
    if dk.len != DK_BYTES || ct.len != CT_BYTES { return false; }
    ss_out.clear(); ss_out.resize(SS_BYTES, 0);
    let dk_pke = dk[0..1152];
    let ek = dk[1152..2336];
    let h_ek = dk[2336..2368];
    let z = dk[2368..2400];
    // FIPS 203 §7.3 Decaps input check: verify stored `H(ek) == SHA3-256(ek)`!
    var h_chk: u8[32] = [0; 32];
    sha3_256(ek, h_chk[..]);
    var h_diff: u32 = 0;
    for i in 0..32 { h_diff |= h_chk[i] ^ h_ek[i]; }
    if h_diff != 0 { return false; }

    var mp: u8[32] = [0; 32];
    if !k_pke_decrypt(dk_pke, ct, mp[..]) { return false; }

    var buf: u8[64] = [0; 64];
    for i in 0..32 { buf[i] = mp[i]; }
    for i in 0..32 { buf[32 + i] = h_ek[i]; }
    var kr: u8[64] = [0; 64];
    sha3_512(buf[..], kr[..]);

    var ct_check: u8[1088] = [0; 1088];
    let ok_re = k_pke_encrypt(ek, mp[..], kr[32..64], ct_check[..]);

    // Implicit rejection key: `K_bar = SHAKE256(z || ct)` (always computed in constant time!).
    var rej_in: u8[1120] = [0; 1120];
    for i in 0..32 { rej_in[i] = z[i]; }
    for i in 0..CT_BYTES { rej_in[32 + i] = ct[i]; }
    var k_bar: u8[32] = [0; 32];
    shake256(rej_in[..], k_bar[..]);

    // Constant-time equality mask: `fail_mask = 0xFF` if `ct != ct_check || !ok_re`, else `0x00`.
    var diff: u32 = if ok_re { 0 } else { 1 };
    for i in 0..CT_BYTES {
        diff |= ct[i] ^ ct_check[i];
    }
    let nz = ((diff | (0 - diff)) >> 31) & 1; // 1 if mismatch, 0 if exact match
    let fail_mask = (0 - nz) as! u8;
    for i in 0..32 {
        ss_out[i] = (kr[i] & (~fail_mask)) | (k_bar[i] & fail_mask);
    }
    secure_zero(mp[..]);
    secure_zero(buf[..]);
    secure_zero(kr[..]);
    secure_zero(k_bar[..]);
    secure_zero(rej_in[..]);
    secure_zero(ct_check[..]);
    return true;
}
