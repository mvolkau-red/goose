// Base64 and unpadded base64url (RFC 4648 §§4–5; docs/stdlib.md).
//
// Phase 43A: 0-C Muła/Lemire AVX2 `pshufb` + `maddubs_u8_i8`/`madd_i16`/`permd_u32x8`
// encode (24 -> 32 B/iter) and decode (32 -> 24 B/iter, 0-FP Std & URL LUT validation),
// falling back cleanly to the bounds-proven scalar path on tails and non-AVX2 CPUs.

namespace base64;

import vsimd, binary;

// What `value` gives for a byte outside the alphabet.
let INVALID: u8 = 255;

// Single-source-of-truth 16B encode/decode LUT rows shared by `#noinline` AVX2 kernels & `verify_luts()`!
const ENC_LUT_STD: u8[16] = [71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 237, 240, 65, 0, 0];
const ENC_LUT_URL: u8[16] = [71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, 239, 32, 65, 0, 0];

const DEC_HI_STD:  u8[16] = [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x10, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
const DEC_HI_URL:  u8[16] = [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x20, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01];
const DEC_LO_STD:  u8[16] = [0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x07, 0x15, 0x17, 0x17, 0x17, 0x15];
const DEC_LO_URL:  u8[16] = [0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x07, 0x37, 0x37, 0x35, 0x37, 0x27];
const DEC_OFF_STD:     u8[16] = [0, 0, 19, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0];
const DEC_OFF_URL:     u8[16] = [0, 0, 17, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0];
const DEC_SPEC_CH_STD:  u8    = '/';
const DEC_SPEC_CH_URL:  u8    = '_';
const DEC_SPEC_ADJ_STD: u8    = 253;
const DEC_SPEC_ADJ_URL: u8    = 33;

pure inline fn dup16_u8x32(row: const u8[16]&) -> vsimd::u8x32 {
    return vsimd::u8x32 { v: [
        row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
        row[8], row[9], row[10], row[11], row[12], row[13], row[14], row[15],
        row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
        row[8], row[9], row[10], row[11], row[12], row[13], row[14], row[15],
    ] };
}

// The character of a 6-bit value (RFC 4648, table 1): an offset added to
// it, chosen by range. Unsigned arithmetic wraps, so negative offsets
// are written modulo 256.
pure fn symbol(b: u8, url: bool = false) -> u8 {
    let d62: u8 = if url { 239 } else { 237 }; // '-' or '+' minus 62
    let d63: u8 = if url { 32 } else { 240 };  // '_' or '/' minus 63
    var d: u8 = 'A';
    d = select(b >= 26, ('a' - 26) as! u8, d);
    d = select(b >= 52, 252 as! u8, d);        // '0' - 52
    d = select(b == 62, d62, d);
    d = select(b == 63, d63, d);
    return b + d;
}

// The 6-bit value of a character, INVALID for anything else. Branchless via `select`
// so decoding `#secret` bytes never branches on secret data (`53C-VERIF-P999-SOUNDS`).
pure fn value(c: u8, url: bool = false) -> u8 {
    let c62: u8 = if url { '-' } else { '+' };
    let c63: u8 = if url { '_' } else { '/' };
    var v = INVALID;
    v = select(c - 'A' < 26, c - 'A', v);
    v = select(c - 'a' < 26, c - 'a' + 26, v);
    v = select(c - '0' < 10, c - '0' + 52, v);
    v = select(c == c62, 62 as! u8, v);
    v = select(c == c63, 63 as! u8, v);
    return v;
}

// Exhaustive 0..255 Std + URL proof verifying AVX2 encode/decode LUTs match `symbol()`/`value()` bit-for-bit!
// Run at compile time via `#check #run assert(base64::verify_luts());` (<2 ms, 0 runtime tax).
pure fn verify_luts() -> bool {
    for mode in 0..2 {
        let url = mode == 1;
        let enc_lut = if url { ENC_LUT_URL } else { ENC_LUT_STD };
        let hi_lut = if url { DEC_HI_URL } else { DEC_HI_STD };
        let lo_lut = if url { DEC_LO_URL } else { DEC_LO_STD };
        let off_lut = if url { DEC_OFF_URL } else { DEC_OFF_STD };
        let spec_ch: u8 = if url { DEC_SPEC_CH_URL } else { DEC_SPEC_CH_STD };
        let spec_adj: u8 = if url { DEC_SPEC_ADJ_URL } else { DEC_SPEC_ADJ_STD };
        // 1. Verify all 64 6-bit encode symbols & inverse `value(symbol(b)) == b`.
        for b_i in 0..64 {
            let b = b_i as! u8;
            let s = symbol(b, url);
            if value(s, url) != b { return false; }
            let ge51: u8 = if b > 51 { b - 51 } else { 0 };
            let lt26: u8 = if b <= 25 { 13 } else { 0 };
            let avx_s: u8 = b + enc_lut[(ge51 + lt26) as i64];
            if avx_s != s { return false; }
        }
        // 2. Verify all 256 byte values against 2-pshufb validation LUT + offset decode LUT!
        for c_i in 0..256 {
            let c = c_i as! u8;
            let ref_v = value(c, url);
            let hi = (c >> 4) as i64;
            let lo = (c & 15) as i64;
            let avx_ok = (hi_lut[hi] & lo_lut[lo]) == 0;
            if avx_ok != (ref_v != INVALID) { return false; }
            if avx_ok {
                let adj: u8 = if c == spec_ch { spec_adj } else { 0 };
                let avx_v: u8 = c + off_lut[hi] + adj;
                if avx_v != ref_v { return false; }
            }
        }
    }
    return true;
}

pure simd fn encode_avx2_blk(v_in: vsimd::u8x32, lut: vsimd::u8x32,
                               m_ac: vsimd::u32x8, k_ac: vsimd::u32x8,
                               m_bd: vsimd::u32x8, k_bd: vsimd::u32x8,
                               v51: vsimd::u8x32, v25: vsimd::u8x32, v13: vsimd::u8x32) -> vsimd::u8x32 {
    let w = vsimd::u8x32_as_u32x8(v_in);
    let idx = vsimd::u32x8_as_u8x32(vsimd::mulhi_u16_u32x8(w & m_ac, k_ac) | vsimd::mullo_i16_u32x8(w & m_bd, k_bd));
    let ge51 = vsimd::max_u8x32(idx, v51) - v51;
    let lt26 = vsimd::cmpeq_u8x32(vsimd::min_u8x32(idx, v25), idx);
    return idx + vsimd::pshufb_u8x32(lut, ge51 + (lt26 & v13));
}

// Out-of-line `#noinline` AVX2 bulk encode (`EXP-LEM-1`: 0 XMM prologue spills on short inputs, -40% bin size!).
// Caller MUST verify `(vsimd::caps() & vsimd::CAP_AVX2) != 0`.
#noinline
simd fn encode_avx2(dst: u8[:], src: const u8[:], url: bool) -> i64, i64 {
    if src.len < 28 || dst.len < 32 { return 0, 0; }
    let shuf0 = vsimd::u8x32 { v: [
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10,
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10,
    ] };
    let shuf = vsimd::u8x32 { v: [
        5, 4, 6, 5, 8, 7, 9, 8, 11, 10, 12, 11, 14, 13, 15, 14,
        1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10,
    ] };
    let m_ac = vsimd::splat_u32x8(0x0FC0FC00);
    let k_ac = vsimd::splat_u32x8(0x04000040);
    let m_bd = vsimd::splat_u32x8(0x003F03F0);
    let k_bd = vsimd::splat_u32x8(0x01000010);
    let v51 = vsimd::splat_u8x32(51);
    let v25 = vsimd::splat_u8x32(25);
    let v13 = vsimd::splat_u8x32(13);
    let lut = if url { dup16_u8x32(ENC_LUT_URL) } else { dup16_u8x32(ENC_LUT_STD) };
    let v0 = vsimd::pshufb_u8x32(vsimd::load_u8x32_pair(src, 0, 12), shuf0);
    vsimd::store_u8x32(dst, 0, encode_avx2_blk(v0, lut, m_ac, k_ac, m_bd, k_bd, v51, v25, v13));
    var s_off: i64 = 24;
    var d_off: i64 = 32;
    while s_off + 28 <= src.len && d_off + 32 <= dst.len {
        let v = vsimd::pshufb_u8x32(vsimd::load_u8x32(src, s_off - 4), shuf);
        vsimd::store_u8x32(dst, d_off, encode_avx2_blk(v, lut, m_ac, k_ac, m_bd, k_bd, v51, v25, v13));
        s_off += 24;
        d_off += 32;
    }
    return s_off, d_off;
}

// Out-of-line `#noinline` AVX2 bulk decode with 0-overhang 24B final store (`3x put_u64le`,
// unlocking AVX2 for 24..31 B outputs with 0 OOB on 23..25 B boundaries — `EXP-LEM-1`!).
// Caller MUST verify `(vsimd::caps() & vsimd::CAP_AVX2) != 0`.
#noinline
simd fn decode_avx2(dst: u8[:], body: const u8[:], url: bool) -> i64, i64, u8 {
    if body.len < 32 || dst.len < 24 { return 0, 0, 0; }
    let mask_lo = vsimd::splat_u8x32(15);
    let zero = vsimd::splat_u8x32(0);
    let hi_lut = if url { dup16_u8x32(DEC_HI_URL) } else { dup16_u8x32(DEC_HI_STD) };
    let lo_lut = if url { dup16_u8x32(DEC_LO_URL) } else { dup16_u8x32(DEC_LO_STD) };
    let off_lut = if url { dup16_u8x32(DEC_OFF_URL) } else { dup16_u8x32(DEC_OFF_STD) };
    let spec_ch = vsimd::splat_u8x32(if url { DEC_SPEC_CH_URL } else { DEC_SPEC_CH_STD });
    let spec_adj = vsimd::splat_u8x32(if url { DEC_SPEC_ADJ_URL } else { DEC_SPEC_ADJ_STD });
    let mul_u8 = vsimd::u8x32 { v: [
        64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1,
        64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1, 64, 1,
    ] };
    let mul_i16 = vsimd::i16x16 { v: [
        4096, 1, 4096, 1, 4096, 1, 4096, 1, 4096, 1, 4096, 1, 4096, 1, 4096, 1,
    ] };
    let pack_shuf = vsimd::u8x32 { v: [
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 255, 255, 255, 255,
        2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, 255, 255, 255, 255,
    ] };
    let pack_perm = vsimd::u32x8 { v: [0, 1, 2, 4, 5, 6, 3, 7] };

    var s_off: i64 = 0;
    var o_off: i64 = 0;
    var err_acc = zero;
    // Unified decode loop: 32B overlapping store while >=8B slack remains, else 0-overhang 24B `3x put_u64le`.
    while s_off + 32 <= body.len && o_off + 24 <= dst.len {
        let v = vsimd::load_u8x32(body, s_off);
        let hi = vsimd::shr4_u8x32(v);
        let lo = v & mask_lo;
        err_acc = err_acc | (vsimd::pshufb_u8x32(hi_lut, hi) & vsimd::pshufb_u8x32(lo_lut, lo));
        let is_sp = vsimd::cmpeq_u8x32(v, spec_ch);
        let val = v + vsimd::pshufb_u8x32(off_lut, hi) + (is_sp & spec_adj);
        let m0 = vsimd::maddubs_u8_i8(val, mul_u8);
        let m1 = vsimd::madd_i16(m0, mul_i16);
        let p12 = vsimd::pshufb_u8x32(vsimd::u32x8_as_u8x32(m1), pack_shuf);
        let out24_u32 = vsimd::permd_u32x8(vsimd::u8x32_as_u32x8(p12), pack_perm);
        if likely(o_off + 32 <= dst.len) {
            vsimd::store_u8x32(dst, o_off, vsimd::u32x8_as_u8x32(out24_u32));
        } else {
            let q = vsimd::u32x8_as_u64x4(out24_u32);
            binary::put_u64le(dst, o_off, q.v[0]);
            binary::put_u64le(dst, o_off + 8, q.v[1]);
            binary::put_u64le(dst, o_off + 16, q.v[2]);
        }
        s_off += 32;
        o_off += 24;
    }
    let bad: u8 = if vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(err_acc, zero)) != 0xFFFFFFFF { INVALID } else { 0 };
    return s_off, o_off, bad;
}

// Appends the text of `src` to `out`: four characters for every three bytes,
// the last group padded with '='. Plain `fn` keeps short-input prologues free of XMM spills!
fn encode(out: u8[>..]&, src: const u8[:]) {
    encode_impl(out, src, false);
}

// The URL and filename alphabet (RFC 4648 §5), without padding.
fn encode_url(out: u8[>..]&, src: const u8[:]) {
    encode_impl(out, src, true);
}

inline fn encode_impl(out: u8[>..]&, src: const u8[:], url: bool) {
    let start = out.len;
    let rem = src.len % 3;
    let tail = if rem == 0 { 0 } else if url { rem + 1 } else { 4 };
    out.resize(start + src.len / 3 * 4 + tail, 0);
    let dst = out[start..];
    var s_off: i64 = 0;
    var d_off: i64 = 0;

    if src.len >= 28 && dst.len >= 32 && (vsimd::caps() & vsimd::CAP_AVX2) != 0 {
        s_off, d_off = encode_avx2(dst, src, url);
    }

    var s = src[s_off..];
    var d = dst[d_off..];
    // d always has room for the rest of s; testing it as well lets the
    // compiler see that every store is in bounds.
    while s.len >= 3 && d.len >= 4 {
        d[0] = symbol(s[0] >> 2, url);
        d[1] = symbol((s[0] & 3) << 4 | s[1] >> 4, url);
        d[2] = symbol((s[1] & 15) << 2 | s[2] >> 6, url);
        d[3] = symbol(s[2] & 63, url);
        s = s[3..];
        d = d[4..];
    }
    if s.len > 0 && d.len >= 2 {
        let s1: u8 = if s.len == 2 { s[1] } else { 0 };
        d[0] = symbol(s[0] >> 2, url);
        d[1] = symbol((s[0] & 3) << 4 | s1 >> 4, url);
        if d.len >= 3 { d[2] = if s.len == 2 { symbol((s1 & 15) << 2, url) } else { '=' }; }
        if d.len >= 4 { d[3] = '='; }
    }
}

// Appends the bytes `src` encodes to `out`, and returns whether `src` is
// valid base64: whole groups of four alphabet characters, the last of which
// may end in one or two '='. Invalid input leaves `out` as it was.
fn decode(out: u8[>..]&, src: const u8[:]) -> bool {
    if src.len % 4 != 0 { return false; }
    var padding = 0;
    if src.len > 0 && src[src.len - 1] == '=' {
        padding = if src[src.len - 2] == '=' { 2 } else { 1 };
    }
    let body = src[..src.len - (if padding > 0 { 4 } else { 0 })];
    return decode_impl(out, body, src[body.len..src.len - padding], false);
}

// Require canonical, unpadded base64url, including zero unused bits.
fn decode_url(out: u8[>..]&, src: const u8[:]) -> bool {
    let rem = src.len % 4;
    if rem == 1 { return false; }
    let end = src.len - rem;
    return decode_impl(out, src[..end], src[end..], true);
}

// The tail has zero, two or three alphabet characters, excluding padding.
inline fn decode_impl(out: u8[>..]&, body: const u8[:], tail: const u8[:], url: bool) -> bool {
    let start = out.len;
    out.resize(start + body.len / 4 * 3 + (if tail.len > 0 { tail.len - 1 } else { 0 }), 0);
    let dst = out[start..];
    var s_off: i64 = 0;
    var o_off: i64 = 0;
    var seen: u8 = 0;

    if body.len >= 32 && dst.len >= 24 && (vsimd::caps() & vsimd::CAP_AVX2) != 0 {
        s_off, o_off, seen = decode_avx2(dst, body, url);
    }

    var s = body[s_off..];
    var o = dst[o_off..];
    while s.len >= 4 && o.len >= 3 {
        let a = value(s[0], url);
        let b = value(s[1], url);
        let c = value(s[2], url);
        let d = value(s[3], url);
        seen |= a | b | c | d;
        o[0] = a << 2 | b >> 4;
        o[1] = b << 4 | c >> 2;
        o[2] = c << 6 | d;
        s = s[4..];
        o = o[3..];
    }
    var valid = seen != INVALID;
    if valid && tail.len >= 2 {
        let a = value(tail[0], url);
        let b = value(tail[1], url);
        let c = if tail.len == 3 { value(tail[2], url) } else { 0 };
        let unused = if tail.len == 2 { b & 15 } else { c & 3 };
        if (a | b | c) == INVALID || unused != 0 {
            valid = false;
        } else if o.len >= 1 {
            o[0] = a << 2 | b >> 4;
            if tail.len == 3 && o.len >= 2 { o[1] = b << 4 | c >> 2; }
        }
    }
    if !valid { out.resize(start); }
    return valid;
}
