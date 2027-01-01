// Base64 and unpadded base64url (RFC 4648 §§4–5; docs/stdlib.md).
//
// Phase 43A: 0-C Muła/Lemire AVX2 `pshufb` + `maddubs_u8_i8`/`madd_i16`/`permd_u32x8`
// encode (24 -> 32 B/iter) and decode (32 -> 24 B/iter, 0-FP Std & URL LUT validation),
// falling back cleanly to the bounds-proven scalar path on tails and non-AVX2 CPUs.

namespace base64;

import std, vsimd;

// What `value` gives for a byte outside the alphabet.
let INVALID: u8 = 255;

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

// Appends the text of `src` to `out`: four characters for every three bytes,
// the last group padded with '='.
simd fn encode(out: u8[>..]&, src: const u8[:]) {
    encode_impl(out, src, false);
}

// The URL and filename alphabet (RFC 4648 §5), without padding.
simd fn encode_url(out: u8[>..]&, src: const u8[:]) {
    encode_impl(out, src, true);
}

// Inline into each simd function so its alphabet is fixed throughout the loop.
inline fn encode_impl(out: u8[>..]&, src: const u8[:], url: bool) {
    let start = out.len;
    let rem = src.len % 3;
    let tail = if rem == 0 { 0 } else if url { rem + 1 } else { 4 };
    out.resize(start + src.len / 3 * 4 + tail, 0);
    let dst = out[start..];
    var s_off: i64 = 0;
    var d_off: i64 = 0;

    if (vsimd::caps() & vsimd::CAP_AVX2) != 0 && src.len >= 28 && dst.len >= 32 {
        // 5-op Muła AVX2 encode (`EXP-AP2`: `mulhi_u16` + `mullo_i16`, 100% `#secret`-safe):
        // Lowered guard `34 -> 28B` handles 32B SHA-256/OIDC/S3 digests via zero-OOB
        // two-16B-lane load at offsets `(0, 12)` (`src[0..28]`), then `-4` aligned 32B loads!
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
        let c62: u8 = if url { 239 } else { 237 };
        let c63: u8 = if url { 32 } else { 240 };
        let lut = vsimd::u8x32 { v: [
            71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, c62, c63, 65, 0, 0,
            71, 252, 252, 252, 252, 252, 252, 252, 252, 252, 252, c62, c63, 65, 0, 0,
        ] };
        // Peel the first 24 B iteration (zero-OOB `load_u8x32_pair(0, 12)` + `shuf0`) so the
        // hot loop runs branch-free with aligned `-4` 32 B loads!
        {
            let v = vsimd::pshufb_u8x32(vsimd::load_u8x32_pair(src, 0, 12), shuf0);
            let w = vsimd::u8x32_as_u32x8(v);
            let idx = vsimd::u32x8_as_u8x32(vsimd::mulhi_u16_u32x8(w & m_ac, k_ac) | vsimd::mullo_i16_u32x8(w & m_bd, k_bd));
            let ge51 = vsimd::max_u8x32(idx, v51) - v51;
            let lt26 = vsimd::cmpeq_u8x32(vsimd::min_u8x32(idx, v25), idx);
            vsimd::store_u8x32(dst, 0, idx + vsimd::pshufb_u8x32(lut, ge51 + (lt26 & v13)));
            s_off = 24;
            d_off = 32;
        }
        while s_off + 28 <= src.len && d_off + 32 <= dst.len {
            let v = vsimd::pshufb_u8x32(vsimd::load_u8x32(src, s_off - 4), shuf);
            let w = vsimd::u8x32_as_u32x8(v);
            let idx = vsimd::u32x8_as_u8x32(vsimd::mulhi_u16_u32x8(w & m_ac, k_ac) | vsimd::mullo_i16_u32x8(w & m_bd, k_bd));
            let ge51 = vsimd::max_u8x32(idx, v51) - v51;
            let lt26 = vsimd::cmpeq_u8x32(vsimd::min_u8x32(idx, v25), idx);
            vsimd::store_u8x32(dst, d_off, idx + vsimd::pshufb_u8x32(lut, ge51 + (lt26 & v13)));
            s_off += 24;
            d_off += 32;
        }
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
simd fn decode(out: u8[>..]&, src: const u8[:]) -> bool {
    if src.len % 4 != 0 { return false; }
    var padding = 0;
    if src.len > 0 && src[src.len - 1] == '=' {
        padding = if src[src.len - 2] == '=' { 2 } else { 1 };
    }
    let body = src[..src.len - (if padding > 0 { 4 } else { 0 })];
    return decode_impl(out, body, src[body.len..src.len - padding], false);
}

// Require canonical, unpadded base64url, including zero unused bits.
simd fn decode_url(out: u8[>..]&, src: const u8[:]) -> bool {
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
    // Validity is accumulated rather than tested per group, which keeps the
    // loop free of exits: values fit in six bits, so only an INVALID among
    // them ORs to INVALID.
    var seen: u8 = 0;

    if (vsimd::caps() & vsimd::CAP_AVX2) != 0 && body.len >= 32 && dst.len >= 32 {
        let mask_lo = vsimd::splat_u8x32(15);
        let zero = vsimd::splat_u8x32(0);
        // 0-FP 2-pshufb validation LUTs covering all 256 byte values for Std and URL.
        let hi_lut = if url {
            vsimd::u8x32 { v: [
                0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x20,
                0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x20,
                0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            ] }
        } else {
            vsimd::u8x32 { v: [
                0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x10,
                0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x08, 0x10,
                0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
            ] }
        };
        let lo_lut = if url {
            vsimd::u8x32 { v: [
                0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
                0x03, 0x03, 0x07, 0x37, 0x37, 0x35, 0x37, 0x27,
                0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
                0x03, 0x03, 0x07, 0x37, 0x37, 0x35, 0x37, 0x27,
            ] }
        } else {
            vsimd::u8x32 { v: [
                0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
                0x03, 0x03, 0x07, 0x15, 0x17, 0x17, 0x17, 0x15,
                0x0B, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
                0x03, 0x03, 0x07, 0x15, 0x17, 0x17, 0x17, 0x15,
            ] }
        };
        let off_lut = if url {
            vsimd::u8x32 { v: [
                0, 0, 17, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 17, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0,
            ] }
        } else {
            vsimd::u8x32 { v: [
                0, 0, 19, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 19, 4, 191, 191, 185, 185, 0, 0, 0, 0, 0, 0, 0, 0,
            ] }
        };
        let spec_ch = vsimd::splat_u8x32(if url { '_' } else { '/' });
        let spec_adj = vsimd::splat_u8x32(if url { 33 } else { 253 });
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

        var err_acc = zero;
        while s_off + 32 <= body.len && o_off + 32 <= dst.len {
            let v = vsimd::load_u8x32(body, s_off);
            let hi = vsimd::shr4_u8x32(v);
            let lo = v & mask_lo;
            err_acc = err_acc | (vsimd::pshufb_u8x32(hi_lut, hi) & vsimd::pshufb_u8x32(lo_lut, lo));
            let is_sp = vsimd::cmpeq_u8x32(v, spec_ch);
            let val = v + vsimd::pshufb_u8x32(off_lut, hi) + (is_sp & spec_adj);
            let m0 = vsimd::maddubs_u8_i8(val, mul_u8);
            let m1 = vsimd::madd_i16(m0, mul_i16);
            let p12 = vsimd::pshufb_u8x32(vsimd::u32x8_as_u8x32(m1), pack_shuf);
            let out24 = vsimd::u32x8_as_u8x32(vsimd::permd_u32x8(vsimd::u8x32_as_u32x8(p12), pack_perm));
            vsimd::store_u8x32(dst, o_off, out24);
            s_off += 32;
            o_off += 24;
        }
        if vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(err_acc, zero)) != 0xFFFFFFFF {
            seen = INVALID;
        }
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
