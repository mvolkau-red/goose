// Stage 50C (`CP-195b`): Pure-Goose FIPS 203 `ML-KEM-768` (Kyber-768) + FIPS 202 Keccak/SHA3/SHAKE
// (`packages/gfork_cluster/ml_kem768.goose`, 0 C lines, `checkfree` + `@constant_time("strict")` leaves!).
// Exact FIPS 203 parameters: n=256, k=3, q=3329, eta1=2, eta2=2, du=10, dv=4.
// Sizes: ek = 1,184 B, dk = 2,400 B, ct = 1,088 B, ss = 32 B.
namespace ml_kem768;

import std, os, crypto, secret;

const N:        i64 = 256;
const K:        i64 = 3;
const Q:        i32 = 3329;
const Q_INV_U:  u32 = 62209; // -3327 mod 2^16, satisfies 3329 * (-3327) == 1 (mod 2^16)
const MONT_R2:  i32 = 1353;  // 2^32 mod 3329
const F_INV:    i32 = 1441;  // 128^-1 * 2^32 mod 3329

const EK_BYTES:   i64 = 1184; // 3 * 384 + 32
const DK_BYTES:   i64 = 2400; // 1152 + 1184 + 32 + 32
const CT_BYTES:   i64 = 1088; // 3 * 320 + 128
const SS_BYTES:   i64 = 32;
const SEED_BYTES: i64 = 64;   // 32 B d || 32 B z (FIPS 203 seed-form private key)

extern fn zero_i16_raw(p: i16&, n: i64) = "gs_secure_zero_i16";
extern fn zero_u64_raw(p: u64&, n: i64) = "gs_secure_zero_u64";

// `#secret` sealed wrappers for zero-leak secret taint tracking across keygen/encaps/decaps.
// `DecapsKey` splits secret (`dk_pke`, `z`) from public (`ek`, `h_ek`) so 1-CFA `#secret` taint
// statically proves 0 secret-dependent branches across the entire decapsulation path!
#secret
sealed struct SecretSeed64 {
    d: u8[32] = [0; 32],
    z: u8[32] = [0; 32],
}

sealed struct DecapsKey {
    #secret dk_pke: u8[1152] = [0; 1152],
    ek:             u8[1184] = [0; 1184],
    h_ek:           u8[32]   = [0; 32],
    #secret z:      u8[32]   = [0; 32],
}

#secret
sealed struct SharedSecret {
    data: u8[32] = [0; 32],
}

fn seed64_from_bytes(src: const u8[:]) -> SecretSeed64, bool {
    var out = SecretSeed64 {};
    if src.len != SEED_BYTES { return out, false; }
    out.d[..].copy_from(src[0..32]);
    out.z[..].copy_from(src[32..64]);
    return out, true;
}

fn seed64_random() -> SecretSeed64, bool {
    var out = SecretSeed64 {};
    var raw: u8[64] = [0; 64];
    defer secure_zero(raw[..]);
    if !random_bytes(raw[..]) { return out, false; }
    out.d[..].copy_from(raw[0..32]);
    out.z[..].copy_from(raw[32..64]);
    return out, true;
}

fn seed64_zeroize(s: SecretSeed64&) {
    secure_zero(s.d[..]);
    secure_zero(s.z[..]);
}

fn dk_new() -> DecapsKey = DecapsKey {};
pure fn dk_ek(dk: const DecapsKey&) -> const u8[:] = dk.ek[..];
fn dk_zeroize(dk: DecapsKey&) {
    secure_zero(dk.dk_pke[..]);
    secure_zero(dk.z[..]);
    secure_zero(dk.ek[..]);
    secure_zero(dk.h_ek[..]);
}

fn ss_new() -> SharedSecret = SharedSecret {};
pure fn ss_expose(ss: const SharedSecret&) -> const u8[:] = ss.data[..];
fn ss_zeroize(ss: SharedSecret&) { secure_zero(ss.data[..]); }

@constant_time("loop")
pure abortfree fn ss_eq(a: const SharedSecret&, b: const SharedSecret&) -> bool {
    var diff: u64 = 0;
    for i in 0..32 { diff |= a.data[i] ^ b.data[i]; }
    return (~secret::u64_nz_mask(diff)) != 0;
}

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

@constant_time("loop")
fn keccak_f1600_k<const SEC: bool>(st: u64[25]&) {
    var bc: u64[5] = [0; 5];
    for r in 0..24 {
        // Theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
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
            st[j] = rotl(t, KECCAK_ROT[i]);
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
    let _ = SEC;
    zero_u64_raw(bc[0], 5);
}

@constant_time("loop")
fn keccak_f1600(st: u64[25]&) {
    keccak_f1600_k<false>(st);
}

fn keccak_sponge_k<const SEC: bool>(rate: i64, domain: u8, input: const u8[:], out: u8[:]) {
    var st: u64[25] = [0; 25];
    var blk: u8[200] = [0; 200];
    defer {
        secure_zero(blk[..]);
        zero_u64_raw(st[0], 25);
    }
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
        keccak_f1600_k<SEC>(st);
        pos += rate;
    }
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
    keccak_f1600_k<SEC>(st);

    var out_pos: i64 = 0;
    while out_pos < out.len {
        let take = min(rate, out.len - out_pos);
        for i in 0..take {
            let wi = i >> 3;
            let sh = ((i & 7) * 8) as! u64;
            out[out_pos + i] = ((st[wi] >> sh) & 0xFF) as! u8;
        }
        out_pos += take;
        if out_pos < out.len { keccak_f1600_k<SEC>(st); }
    }
}

fn keccak_sponge(rate: i64, domain: u8, input: const u8[:], out: u8[:]) {
    keccak_sponge_k<false>(rate, domain, input, out);
}

fn sha3_256(inp: const u8[:], out: u8[:]) {
    assert(out.len >= 32);
    keccak_sponge_k<false>(136, 0x06, inp, out[0..32]);
}
fn sha3_512_k<const SEC: bool>(inp: const u8[:], out: u8[:]) {
    assert(out.len >= 64);
    keccak_sponge_k<SEC>(72, 0x06, inp, out[0..64]);
}
fn sha3_512(inp: const u8[:], out: u8[:]) { sha3_512_k<false>(inp, out); }
fn shake128(inp: const u8[:], out: u8[:]) { keccak_sponge_k<false>(168, 0x1F, inp, out); }
fn shake256_k<const SEC: bool>(inp: const u8[:], out: u8[:]) { keccak_sponge_k<SEC>(136, 0x1F, inp, out); }
fn shake256(inp: const u8[:], out: u8[:]) { shake256_k<false>(inp, out); }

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

// Constant-time Montgomery reduction: computes `a * 2^-16 mod 3329` with 0 branches & 0 overflow traps across ALL `i32`.
@constant_time("strict")
pure abortfree inline fn mont_reduce(a: i32) -> i16 {
    let t_u = ((((a as! u32) & 0xFFFF) * Q_INV_U) & 0xFFFF) as! u16;
    let t_s: i16 = t_u as! i16;
    let tq: i32 = t_s * Q;
    return ((a as i64 - tq) >> 16) as! i16;
}

// Constant-time Barrett reduction: reduces signed `a` into `[-1664, 1664]`.
@constant_time("strict")
pure abortfree inline fn barrett_reduce(a: i16) -> i16 {
    let v: i32 = 20159; // round(2^26 / 3329)
    let t = ((v * a + (1 << 25)) >> 26) * Q;
    return (a - t) as! i16;
}

// Constant-time canonical reduction into `[0, 3328]`.
@constant_time("strict")
pure abortfree inline fn csubq_pos(a: i16) -> u16 {
    var x = barrett_reduce(a) as i32;
    x += (x >> 31) & Q;
    x -= Q;
    x += (x >> 31) & Q;
    return x as! u16;
}

struct Poly {
    c: i16[256] = [0; 256],
}

inline fn zero_poly(p: Poly&) {
    zero_i16_raw(p.c[0], 256);
}

// Fixed-stage 0-trap Cooley-Tukey butterfly stage (`LEN in {128, 64, 32, 16, 8, 4, 2}`).
@constant_time("loop")
abortfree inline fn ntt_stage<const LEN: i64>(r: Poly&)
    #requires LEN == 128 || LEN == 64 || LEN == 32 || LEN == 16 || LEN == 8 || LEN == 4 || LEN == 2
{
    const NB: i64 = 128 / LEN;
    for b in 0..NB {
        let zeta = ZETAS[NB + b] as i32;
        let start = b * (2 * LEN);
        for j in 0..LEN {
            let idx = start + j;
            let u = r.c[idx + LEN] as i32;
            let t = mont_reduce(zeta * u);
            let cur = r.c[idx] as i32;
            r.c[idx + LEN] = (cur - t) as! i16;
            r.c[idx] = (cur + t) as! i16;
        }
    }
}

// Forward 256-point Cooley-Tukey NTT (fixed-stage `abortfree`, 0 traps, `@constant_time("loop")`).
@constant_time("loop")
abortfree fn ntt_poly(r: Poly&) {
    ntt_stage<128>(r);
    ntt_stage<64>(r);
    ntt_stage<32>(r);
    ntt_stage<16>(r);
    ntt_stage<8>(r);
    ntt_stage<4>(r);
    ntt_stage<2>(r);
    for i in 0..256 { r.c[i] = barrett_reduce(r.c[i]); }
}

// Fixed-stage 0-trap Gentleman-Sande inverse butterfly stage (`LEN in {2, 4, 8, 16, 32, 64, 128}`).
@constant_time("loop")
abortfree inline fn inv_ntt_stage<const LEN: i64>(r: Poly&)
    #requires LEN == 128 || LEN == 64 || LEN == 32 || LEN == 16 || LEN == 8 || LEN == 4 || LEN == 2
{
    const NB: i64 = 128 / LEN;
    for b in 0..NB {
        let zeta = ZETAS[2 * NB - 1 - b] as i32;
        let start = b * (2 * LEN);
        for j in 0..LEN {
            let idx = start + j;
            let t = r.c[idx] as i32;
            let u = r.c[idx + LEN] as i32;
            r.c[idx] = barrett_reduce((t + u) as! i16);
            r.c[idx + LEN] = mont_reduce(zeta * (u - t));
        }
    }
}

// Inverse 256-point Gentleman-Sande NTT + `F_INV = 128^-1 * R^2 mod q` scaling (`abortfree`, 0 traps!).
@constant_time("loop")
abortfree fn inv_ntt_poly(r: Poly&) {
    inv_ntt_stage<2>(r);
    inv_ntt_stage<4>(r);
    inv_ntt_stage<8>(r);
    inv_ntt_stage<16>(r);
    inv_ntt_stage<32>(r);
    inv_ntt_stage<64>(r);
    inv_ntt_stage<128>(r);
    for j in 0..256 {
        r.c[j] = mont_reduce(r.c[j] * F_INV);
    }
}

@constant_time("strict")
pure abortfree inline fn basemul_pair(a0: i16, a1: i16, b0: i16, b1: i16, zeta: i16) -> i16, i16 {
    let p0 = mont_reduce((a1 as i32) * b1);
    let r0 = ((mont_reduce((p0 as i32) * zeta) as i32) + mont_reduce((a0 as i32) * b0)) as! i16;
    let r1 = ((mont_reduce((a0 as i32) * b1) as i32) + mont_reduce((a1 as i32) * b0)) as! i16;
    return r0, r1;
}

// Multiplies two NTT-domain polynomials (output scaled by `R^-1` per standard ML-KEM convention).
@constant_time("loop")
fn poly_basemul_mont(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..64 {
        let z = ZETAS[64 + i];
        let idx0 = 4 * i;
        let r0, r1 = basemul_pair(a.c[idx0], a.c[idx0 + 1], b.c[idx0], b.c[idx0 + 1], z);
        out.c[idx0] = r0;
        out.c[idx0 + 1] = r1;
        let r2, r3 = basemul_pair(a.c[idx0 + 2], a.c[idx0 + 3], b.c[idx0 + 2], b.c[idx0 + 3], (-(z as i32)) as! i16);
        out.c[idx0 + 2] = r2;
        out.c[idx0 + 3] = r3;
    }
}

@constant_time("loop")
fn poly_add(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..256 { out.c[i] = barrett_reduce(a.c[i] + b.c[i]); }
}

@constant_time("loop")
fn poly_sub(a: const Poly&, b: const Poly&, out: Poly&) {
    for i in 0..256 { out.c[i] = barrett_reduce(a.c[i] - b.c[i]); }
}

@constant_time("loop")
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
@constant_time("loop")
fn sample_cbd2_k<const SEC: bool>(sigma: const u8[:], nonce: u8, out: Poly&) {
    var seed: u8[33] = [0; 33];
    var buf: u8[128] = [0; 128];
    defer {
        secure_zero(seed[..]);
        secure_zero(buf[..]);
    }
    for t in 0..32 { seed[t] = sigma[t]; }
    seed[32] = nonce;
    shake256_k<SEC>(seed[..], buf[..]);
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

@constant_time("loop")
fn sample_cbd2(sigma: const u8[:], nonce: u8, out: Poly&) {
    sample_cbd2_k<false>(sigma, nonce, out);
}

@constant_time("loop")
fn byte_encode12(p: const Poly&, out: u8[:]) {
    for i in 0..128 {
        let t0 = csubq_pos(p.c[2 * i]) as u32;
        let t1 = csubq_pos(p.c[2 * i + 1]) as u32;
        out[3 * i]     = (t0 & 0xFF) as! u8;
        out[3 * i + 1] = (((t0 >> 8) & 0x0F) | ((t1 & 0x0F) << 4)) as! u8;
        out[3 * i + 2] = ((t1 >> 4) & 0xFF) as! u8;
    }
}

// Branchless barrier-hardened 12-bit polynomial decoder for secret `dk_pke` (0 secret branches, 4096/4096 exact).
// Returns `0` iff `inp.len >= 384` and all 256 decoded 12-bit coefficients are strictly `< Q` (`3329`), else `~0`.
@constant_time("loop")
abortfree fn byte_decode12_ct(inp: const u8[:], out: Poly&) -> u64 {
    if inp.len < 384 { return 0xFFFFFFFFFFFFFFFF; }
    var bad: u64 = 0;
    for i in 0..128 {
        let b0 = inp[3 * i] as u64;
        let b1 = inp[3 * i + 1] as u64;
        let b2 = inp[3 * i + 2] as u64;
        let t0 = b0 | ((b1 & 0x0F) << 8);
        let t1 = (b1 >> 4) | (b2 << 4);
        bad |= ~secret::u64_lt_raw_mask(t0, Q as u64);
        bad |= ~secret::u64_lt_raw_mask(t1, Q as u64);
        out.c[2 * i]     = t0 as! i16;
        out.c[2 * i + 1] = t1 as! i16;
    }
    return secret::u64_nz_mask(bad);
}

fn byte_decode12(inp: const u8[:], out: Poly&) -> bool {
    if inp.len < 384 { return false; }
    return secret::declassify(byte_decode12_ct(inp, out)) == 0;
}

// FIPS 203 §7.2 encapsulation key modulus check: verifies `ek.len == 1184` and all 768 12-bit coeffs `< 3329`.
fn validate_ek(ek: const u8[:]) -> bool {
    if ek.len != EK_BYTES { return false; }
    var tmp = Poly {};
    for i in 0..3 {
        if secret::declassify(byte_decode12_ct(ek[i * 384..(i + 1) * 384], tmp)) != 0 { return false; }
    }
    return true;
}

@constant_time("strict")
pure abortfree inline fn compress_d<const D: u64>(x: u16) -> u32
    #requires D >= 1 && D <= 11, "compress_d D must be in 1..=11"
{
    // Exact constant-time Barrett replacement for `round(2^D * x / 3329) mod 2^D` (ZERO hardware division!).
    // `20642679 = ceil(2^36 / 3329)`: bit-exact for every `x in 0..3328` and `D in 1..11`.
    let num = ((((x as u64) << D) + 1664) * 20642679) >> 36;
    return (num & (((1 as u64) << D) - 1)) as! u32;
}

@constant_time("strict")
pure abortfree inline fn decompress_d<const D: u64>(y: u32) -> i16
    #requires D >= 1 && D <= 11, "decompress_d D must be in 1..=11"
{
    let ym = (y & (((1 as u32) << (D as! u32)) - 1)) as u64;
    let num = (ym * 3329 + ((1 as u64) << (D - 1))) >> D;
    return num as! i16;
}

// Z3-verified range contracts for Montgomery/Barrett/canonical reduction, NTT ArrayValHull & compression leaves (0 B in release!).
pure fn prove_mont_range(a: i32) -> i16
    requires a >= -109084671 && a <= 109084671
    ensures result >= -3328 && result <= 3328
{
    return mont_reduce(a);
}

pure fn prove_barrett_range(a: i16) -> i16
    ensures result >= -1664 && result <= 1664
{
    return barrett_reduce(a);
}

fn prove_ntt_barrett_hull(r: Poly&, k: i64) -> i16
    requires k >= 0 && k < 256
    ensures result >= -1664 && result <= 1664
{
    ntt_stage<128>(r);
    ntt_stage<64>(r);
    ntt_stage<32>(r);
    ntt_stage<16>(r);
    ntt_stage<8>(r);
    ntt_stage<4>(r);
    ntt_stage<2>(r);
    for i in 0..256 { r.c[i] = barrett_reduce(r.c[i]); }
    return r.c[k];
}

fn prove_inv_ntt_mont_hull(r: Poly&, k: i64) -> i16
    requires k >= 0 && k < 256
    ensures result >= -3328 && result <= 3328
{
    inv_ntt_stage<2>(r);
    inv_ntt_stage<4>(r);
    inv_ntt_stage<8>(r);
    inv_ntt_stage<16>(r);
    inv_ntt_stage<32>(r);
    inv_ntt_stage<64>(r);
    inv_ntt_stage<128>(r);
    for j in 0..256 { r.c[j] = mont_reduce(r.c[j] * F_INV); }
    return r.c[k];
}

fn prove_csubq_hull(r: Poly&, out: u16[256]&, k: i64) -> u16
    requires k >= 0 && k < 256
    ensures result < 3329
{
    for i in 0..256 { out[i] = csubq_pos(r.c[i]); }
    return out[k];
}

pure fn prove_csubq_range(a: i16) -> u16
    ensures result < 3329
{
    return csubq_pos(a);
}

pure fn prove_compress_d10_range(x: u16) -> u32
    ensures result < 1024
{
    return compress_d<10>(x);
}

pure fn prove_decompress_d10_range(y: u32) -> i16
    ensures result >= 0 && result <= 3329
{
    return decompress_d<10>(y);
}

@constant_time("loop")
fn poly_compress_d10(p: const Poly&, out: u8[:]) {
    for i in 0..64 {
        let t0 = compress_d<10>(csubq_pos(p.c[4 * i]));
        let t1 = compress_d<10>(csubq_pos(p.c[4 * i + 1]));
        let t2 = compress_d<10>(csubq_pos(p.c[4 * i + 2]));
        let t3 = compress_d<10>(csubq_pos(p.c[4 * i + 3]));
        out[5 * i]     = (t0 & 0xFF) as! u8;
        out[5 * i + 1] = (((t0 >> 8) & 0x03) | ((t1 & 0x3F) << 2)) as! u8;
        out[5 * i + 2] = (((t1 >> 6) & 0x0F) | ((t2 & 0x0F) << 4)) as! u8;
        out[5 * i + 3] = (((t2 >> 4) & 0x3F) | ((t3 & 0x03) << 6)) as! u8;
        out[5 * i + 4] = ((t3 >> 2) & 0xFF) as! u8;
    }
}

@constant_time("loop")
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
        out.c[4 * i]     = decompress_d<10>(t0);
        out.c[4 * i + 1] = decompress_d<10>(t1);
        out.c[4 * i + 2] = decompress_d<10>(t2);
        out.c[4 * i + 3] = decompress_d<10>(t3);
    }
}

@constant_time("loop")
fn poly_compress_d4(p: const Poly&, out: u8[:]) {
    for i in 0..128 {
        let t0 = compress_d<4>(csubq_pos(p.c[2 * i]));
        let t1 = compress_d<4>(csubq_pos(p.c[2 * i + 1]));
        out[i] = ((t0 & 0x0F) | ((t1 & 0x0F) << 4)) as! u8;
    }
}

@constant_time("loop")
fn poly_decompress_d4(inp: const u8[:], out: Poly&) {
    for i in 0..128 {
        let b = inp[i] as u32;
        out.c[2 * i]     = decompress_d<4>(b & 0x0F);
        out.c[2 * i + 1] = decompress_d<4>((b >> 4) & 0x0F);
    }
}

@constant_time("loop")
fn poly_from_msg(msg32: const u8[:], out: Poly&) {
    for i in 0..32 {
        let b = msg32[i] as i32;
        for j in 0..8 {
            let mask = -((b >> j) & 1);
            out.c[8 * i + j] = (mask & 1665) as! i16; // (q + 1) / 2 = 1665
        }
    }
}

@constant_time("loop")
fn poly_to_msg(p: const Poly&, out32: u8[:]) {
    for i in 0..32 {
        var byte_v: u8 = 0;
        for j in 0..8 {
            let bit = compress_d<1>(csubq_pos(p.c[8 * i + j])) & 1;
            byte_v |= (bit as! u8) << (j as! u8);
        }
        out32[i] = byte_v;
    }
}

// ============================================================================
// 4. FIPS 203 `ML-KEM-768` KeyGen, Encaps, Decaps (Fujisaki-Okamoto CT Implicit Reject)
// ============================================================================

// Internal encryption over already-validated `ek` (`ek.len == EK_BYTES`, all coeffs `< Q`): void so secret `m32`/`r32` never taint a branch return!
fn k_pke_encrypt_checked<const SEC: bool>(ek: const u8[:], m32: const u8[:], r32: const u8[:], ct_out: u8[:]) {
    var t_hat: Poly[3] = [Poly {}; 3];
    for i in 0..3 {
        let _ = byte_decode12_ct(ek[i * 384..(i + 1) * 384], t_hat[i]);
    }
    let rho = ek[1152..1184];
    var r_vec: Poly[3] = [Poly {}; 3];
    var e1: Poly[3] = [Poly {}; 3];
    var e2 = Poly {};
    var a_ij = Poly {};
    var prod = Poly {};
    var acc = Poly {};
    var v = Poly {};
    var mp = Poly {};
    defer {
        for i in 0..3 { zero_poly(r_vec[i]); zero_poly(e1[i]); }
        zero_poly(e2); zero_poly(prod); zero_poly(acc); zero_poly(v); zero_poly(mp);
    }
    for i in 0..3 {
        sample_cbd2_k<SEC>(r32, i as! u8, r_vec[i]);
        ntt_poly(r_vec[i]);
        sample_cbd2_k<SEC>(r32, (3 + i) as! u8, e1[i]);
    }
    sample_cbd2_k<SEC>(r32, 6, e2);

    for i in 0..3 {
        acc = Poly {};
        for j in 0..3 {
            sample_ntt(rho, i as! u8, j as! u8, a_ij); // A^T[i][j] = A[j][i]
            poly_basemul_mont(a_ij, r_vec[j], prod);
            poly_add(acc, prod, acc);
        }
        inv_ntt_poly(acc);
        poly_add(acc, e1[i], acc);
        poly_compress_d10(acc, ct_out[i * 320..(i + 1) * 320]);
    }
    for i in 0..3 {
        poly_basemul_mont(t_hat[i], r_vec[i], prod);
        poly_add(v, prod, v);
    }
    inv_ntt_poly(v);
    poly_from_msg(m32, mp);
    poly_add(v, e2, v);
    poly_add(v, mp, v);
    poly_compress_d4(v, ct_out[960..1088]);
}

fn k_pke_encrypt(ek: const u8[:], m32: const u8[:], r32: const u8[:], ct_out: u8[:]) -> bool {
    if !validate_ek(ek) || m32.len != 32 || r32.len != 32 || ct_out.len != CT_BYTES { return false; }
    k_pke_encrypt_checked<false>(ek, m32, r32, ct_out);
    return true;
}

@constant_time("loop")
fn k_pke_decrypt(dk_pke: const u8[:], ct: const u8[:], m_out: u8[:]) -> bool {
    if dk_pke.len != 1152 || ct.len != CT_BYTES || m_out.len != 32 { return false; }
    var u_vec: Poly[3] = [Poly {}; 3];
    var s_hat: Poly[3] = [Poly {}; 3];
    var v = Poly {};
    var acc = Poly {};
    var prod = Poly {};
    var w = Poly {};
    defer {
        for i in 0..3 { zero_poly(s_hat[i]); zero_poly(u_vec[i]); }
        zero_poly(v); zero_poly(acc); zero_poly(prod); zero_poly(w);
    }
    for i in 0..3 {
        poly_decompress_d10(ct[i * 320..(i + 1) * 320], u_vec[i]);
        ntt_poly(u_vec[i]);
        let _ = byte_decode12_ct(dk_pke[i * 384..(i + 1) * 384], s_hat[i]);
    }
    poly_decompress_d4(ct[960..1088], v);
    for i in 0..3 {
        poly_basemul_mont(s_hat[i], u_vec[i], prod);
        poly_add(acc, prod, acc);
    }
    inv_ntt_poly(acc);
    poly_sub(v, acc, w);
    poly_to_msg(w, m_out);
    return true;
}

// FIPS 203 `ML-KEM.KeyGen_internal(d, z)`: deterministic keygen from 32 B `d` & 32 B `z`.
fn keygen_core<const SEC: bool>(d32: const u8[:], z32: const u8[:], ek_out: u8[>..]&, dk_out: u8[>..]&) -> bool {
    let _ = SEC;
    if d32.len != 32 || z32.len != 32 { return false; }
    ek_out.clear(); ek_out.resize(EK_BYTES, 0);
    dk_out.clear(); dk_out.resize(DK_BYTES, 0);
    // FIPS 203 §7.1: `(rho, sigma) = G(d || k)` with k=3!
    var d_k: u8[33] = [0; 33];
    var g_out: u8[64] = [0; 64];
    var s_hat: Poly[3] = [Poly {}; 3];
    var e_hat: Poly[3] = [Poly {}; 3];
    var a_ij = Poly {};
    var prod = Poly {};
    var t_i = Poly {};
    defer {
        for i in 0..3 { zero_poly(s_hat[i]); zero_poly(e_hat[i]); }
        zero_poly(prod); zero_poly(t_i);
        secure_zero(g_out[..]);
        secure_zero(d_k[..]);
    }
    for i in 0..32 { d_k[i] = d32[i]; }
    d_k[32] = 3;
    sha3_512_k<SEC>(d_k[..], g_out[..]);
    // FIPS 203 §7.1 explicit declassification boundary: `rho` is the public matrix seed published in `ek[1152..1184]`.
    var rho: u8[32] = [0; 32];
    for i in 0..32 { rho[i] = secret::declassify(g_out[i]); }
    let sigma = g_out[32..64];

    for i in 0..3 {
        sample_cbd2_k<SEC>(sigma, i as! u8, s_hat[i]);
        ntt_poly(s_hat[i]);
        sample_cbd2_k<SEC>(sigma, (3 + i) as! u8, e_hat[i]);
        ntt_poly(e_hat[i]);
        byte_encode12(s_hat[i], dk_out[i * 384..(i + 1) * 384]);
    }
    var ek_blk: u8[384] = [0; 384];
    for i in 0..3 {
        t_i = Poly {};
        for j in 0..3 {
            sample_ntt(rho[..], j as! u8, i as! u8, a_ij); // A[i][j]
            poly_basemul_mont(a_ij, s_hat[j], prod);
            poly_add(t_i, prod, t_i);
        }
        poly_tomont(t_i);
        poly_add(t_i, e_hat[i], t_i);
        // FIPS 203 §7.1 explicit declassification boundary: `t_hat = A*s + e` is the public encapsulation key `ek`.
        byte_encode12(t_i, ek_blk[..]);
        for bi in 0..384 { ek_out[i * 384 + bi] = secret::declassify(ek_blk[bi]); }
    }
    for i in 0..32 { ek_out[1152 + i] = rho[i]; }
    // Assemble dk = dk_pke (1152) || ek (1184) || H(ek) (32) || z (32)
    for i in 0..EK_BYTES { dk_out[1152 + i] = ek_out[i]; }
    var h_ek_tmp: u8[32] = [0; 32];
    sha3_256(ek_out[..], h_ek_tmp[..]);
    for i in 0..32 { dk_out[2336 + i] = secret::declassify(h_ek_tmp[i]); }
    for i in 0..32 { dk_out[2368 + i] = z32[i]; }
    return true;
}

fn keygen(d32: const u8[:], z32: const u8[:], ek_out: u8[>..]&, dk_out: u8[>..]&) -> bool {
    return keygen_core<false>(d32, z32, ek_out, dk_out);
}

// FIPS 203 64-byte `(d || z)` seed-form keygen (recommended storage format per FIPS 203 §3.3).
fn keygen_from_seed(seed64: const u8[:], ek_out: u8[>..]&, dk_out: u8[>..]&) -> bool {
    if seed64.len != SEED_BYTES { return false; }
    return keygen_core<false>(seed64[0..32], seed64[32..64], ek_out, dk_out);
}

// FIPS 203 `ML-KEM.KeyGen()` using fail-closed OS CSPRNG (`random_bytes`).
fn keygen_random(ek_out: u8[>..]&, dk_out: u8[>..]&) -> bool {
    var seed64: u8[64] = [0; 64];
    defer secure_zero(seed64[..]);
    if !random_bytes(seed64[..]) { return false; }
    return keygen_core<false>(seed64[0..32], seed64[32..64], ek_out, dk_out);
}

// `#secret`-typed keygen from `SecretSeed64` returning sealed `DecapsKey` (secret `dk_pke`/`z`, public `ek`/`h_ek`).
fn keygen_secret(seed: const SecretSeed64&, ek_out: u8[>..]&, dk_out: DecapsKey&) -> bool {
    var ek_tmp: u8[>..] = [];
    var dk_tmp: u8[>..] = [];
    defer secure_zero(dk_tmp[..]);
    if !keygen_core<true>(seed.d[..], seed.z[..], ek_tmp, dk_tmp) || dk_tmp.len != DK_BYTES { return false; }
    ek_out.clear();
    ek_out.resize(EK_BYTES, 0);
    for i in 0..EK_BYTES { ek_out[i] = secret::declassify(ek_tmp[i]); }
    dk_out.dk_pke[..].copy_from(dk_tmp[0..1152]);
    for i in 0..EK_BYTES { dk_out.ek[i] = ek_out[i]; }
    for i in 0..32 { dk_out.h_ek[i] = secret::declassify(dk_tmp[2336 + i]); }
    dk_out.z[..].copy_from(dk_tmp[2368..2400]);
    return true;
}

// FIPS 203 `ML-KEM.Encaps_internal(ek, m)`: validates `ek` (§7.2 strict `< 3329`), returns `(ct[1088], ss[32])`.
fn encaps(ek: const u8[:], m32: const u8[:], ct_out: u8[>..]&, ss_out: u8[>..]&) -> bool {
    if !validate_ek(ek) || m32.len != 32 { return false; }
    ct_out.clear(); ct_out.resize(CT_BYTES, 0);
    ss_out.clear(); ss_out.resize(SS_BYTES, 0);
    var buf: u8[64] = [0; 64];
    var kr: u8[64] = [0; 64];
    defer {
        secure_zero(buf[..]);
        secure_zero(kr[..]);
    }
    for i in 0..32 { buf[i] = m32[i]; }
    sha3_256(ek, buf[32..64]);
    sha3_512(buf[..], kr[..]);
    k_pke_encrypt_checked<false>(ek, m32, kr[32..64], ct_out[..]);
    for i in 0..32 { ss_out[i] = kr[i]; }
    return true;
}

// FIPS 203 `ML-KEM.Encaps(ek)` using fail-closed OS CSPRNG (`random_bytes`).
fn encaps_random(ek: const u8[:], ct_out: u8[>..]&, ss_out: u8[>..]&) -> bool {
    if !validate_ek(ek) { return false; }
    var m32: u8[32] = [0; 32];
    defer secure_zero(m32[..]);
    if !random_bytes(m32[..]) { return false; }
    return encaps(ek, m32[..], ct_out, ss_out);
}

// Core barrier-hardened constant-time ML-KEM-768 decapsulation split by secret (`dk_pke`, `z`) vs public (`ek`, `h_ek`).
@constant_time("loop")
fn decaps_parts<const SEC: bool>(dk_pke: const u8[:], ek: const u8[:], h_ek: const u8[:], z: const u8[:],
                                 ct: const u8[:], ss_out: u8[:]) -> bool {
    let _ = SEC;
    if dk_pke.len != 1152 || ek.len != EK_BYTES || h_ek.len != 32 || z.len != 32 || ct.len != CT_BYTES || ss_out.len != SS_BYTES {
        return false;
    }
    // FIPS 203 §7.3 Decaps input check on public `ek`/`h_ek`: strict modulus check + barrier-hardened `H(ek) == SHA3-256(ek)`!
    var ek_pub: u8[1184] = [0; 1184];
    for i in 0..EK_BYTES { ek_pub[i] = secret::declassify(ek[i]); }
    var hek_pub: u8[32] = [0; 32];
    for i in 0..32 { hek_pub[i] = secret::declassify(h_ek[i]); }
    if !validate_ek(ek_pub[..]) { return false; }
    var h_chk: u8[32] = [0; 32];
    defer secure_zero(h_chk[..]);
    sha3_256(ek_pub[..], h_chk[..]);
    if !crypto::ct_eq(h_chk[..], hek_pub[..]) { return false; }

    var mp: u8[32] = [0; 32];
    var buf: u8[64] = [0; 64];
    var kr: u8[64] = [0; 64];
    var ct_check: u8[1088] = [0; 1088];
    var rej_in: u8[1120] = [0; 1120];
    var k_bar: u8[32] = [0; 32];
    defer {
        secure_zero(mp[..]);
        secure_zero(buf[..]);
        secure_zero(kr[..]);
        secure_zero(k_bar[..]);
        secure_zero(rej_in[..]);
        secure_zero(ct_check[..]);
    }
    let _ = k_pke_decrypt(dk_pke, ct, mp[..]);

    for i in 0..32 { buf[i] = mp[i]; }
    for i in 0..32 { buf[32 + i] = hek_pub[i]; }
    sha3_512_k<SEC>(buf[..], kr[..]);

    k_pke_encrypt_checked<SEC>(ek_pub[..], mp[..], kr[32..64], ct_check[..]);

    // Implicit rejection key: `K_bar = SHAKE256(z || ct)` (always computed in constant time!).
    for i in 0..32 { rej_in[i] = z[i]; }
    for i in 0..CT_BYTES { rej_in[32 + i] = ct[i]; }
    shake256_k<SEC>(rej_in[..], k_bar[..]);

    // Barrier-hardened constant-time equality mask: `fail_mask = 0xFF` if `ct != ct_check`, else `0x00`.
    var diff: u64 = 0;
    for i in 0..CT_BYTES {
        diff |= ct[i] ^ ct_check[i];
    }
    let fail_mask = (secret::u64_nz_mask(diff) & 0xFF) as! u8;
    let keep_mask = ~fail_mask;
    for i in 0..32 {
        ss_out[i] = (kr[i] & keep_mask) | (k_bar[i] & fail_mask);
    }
    return true;
}

// FIPS 203 `ML-KEM.Decaps_internal(dk, ct)`: barrier-hardened constant-time implicit rejection!
@constant_time("loop")
fn decaps(dk: const u8[:], ct: const u8[:], ss_out: u8[>..]&) -> bool {
    if dk.len != DK_BYTES || ct.len != CT_BYTES { return false; }
    ss_out.clear(); ss_out.resize(SS_BYTES, 0);
    var ss_raw: u8[32] = [0; 32];
    defer secure_zero(ss_raw[..]);
    if !decaps_parts<false>(dk[0..1152], dk[1152..2336], dk[2336..2368], dk[2368..2400], ct, ss_raw[..]) {
        ss_out.clear();
        return false;
    }
    // Raw byte-buffer API releases bytes to caller; use `decaps_secret` to keep `#secret SharedSecret` taint!
    for i in 0..32 { ss_out[i] = secret::declassify(ss_raw[i]); }
    return true;
}

// FIPS 203 64-byte `(d || z)` seed-form decapsulation (expands transiently & zeroizes stack `dk`).
fn decaps_from_seed(seed64: const u8[:], ct: const u8[:], ss_out: u8[>..]&) -> bool {
    if seed64.len != SEED_BYTES || ct.len != CT_BYTES { return false; }
    var ek_tmp: u8[>..] = [];
    var dk_tmp: u8[>..] = [];
    defer {
        secure_zero(dk_tmp[..]);
        secure_zero(ek_tmp[..]);
    }
    if !keygen_from_seed(seed64, ek_tmp, dk_tmp) { return false; }
    return decaps(dk_tmp[..], ct, ss_out);
}

// `#secret`-typed decapsulation into sealed `SharedSecret` (1-CFA `#secret`-clean!).
fn decaps_secret(dk: const DecapsKey&, ct: const u8[:], ss_out: SharedSecret&) -> bool {
    return decaps_parts<true>(dk.dk_pke[..], dk.ek[..], dk.h_ek[..], dk.z[..], ct, ss_out.data[..]);
}
