// The Goose standard library: `swar` — SIMD Within A Register (64-bit
// lane-parallel bit operations). Every kernel is pure, branchless, portable
// across all targets, and mechanically verifiable by Goose's Z3 contract tier.

namespace swar;

import std;

// Lane constants for 8-bit (8 lanes), 4-bit (16 lanes), and 16-bit (4 lanes).
const L8:  u64 = 0x0101010101010101;
const H8:  u64 = 0x8080808080808080;
const L4:  u64 = 0x1111111111111111;
const H4:  u64 = 0x8888888888888888;
const L16: u64 = 0x0001000100010001;
const H16: u64 = 0x8000800080008000;

// Broadcast a single lane value to all lanes of a u64 (1 multiply).
pure fn broadcast8(b: u8) -> u64 { b * L8 }
pure fn broadcast4(nib: u8) -> u64 { (nib & 15) * L4 }
pure fn broadcast16(v: u16) -> u64 { v * L16 }

// Fast first-zero-byte detector (non-zero iff some byte is 0; exact for the
// lowest matching lane, may set higher bits above a 0x00 byte).
pure fn has_zero8(x: u64) -> u64 { (x - L8) & ~x & H8 }

// Exact all-lanes equality (Knuth TAOCP 4A / zoo::swar::equals): bit 7 of
// lane k is 1 iff lane k of a equals lane k of b; all other bits are 0.
// Zero false positives in higher lanes.
pure fn eq8(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H8 & ~(d | ((d | H8) - L8));
}

pure fn eq4(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H4 & ~(d | ((d | H4) - L4));
}

pure fn eq16(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H16 & ~(d | ((d | H16) - L16));
}

// Fast unsigned >= across 8 byte lanes when bit 7 of every lane is 0 in both
// operands (3 ops total). Result is a BooleanSWAR (MSB of each lane).
pure fn ge8_msb_off(a: u64, b: u64) -> u64
    requires(a & H8) == 0 && (b & H8) == 0
{
    return H8 & ((H8 | a) - b);
}

// Fast unsigned >= across 16 nibble lanes when bit 3 of every nibble is 0.
pure fn ge4_msb_off(a: u64, b: u64) -> u64
    requires(a & H4) == 0 && (b & H4) == 0
{
    return H4 & ((H4 | a) - b);
}

// Full-width unsigned >= across all 8 byte lanes (Knuth TAOCP 4A p. 152).
// Result has bit 7 of lane k set iff byte k of a >= byte k of b.
pure fn ge8(a: u64, b: u64) -> u64 {
    let z = (a | H8) - (b & ~H8);
    let lt = H8 & ~((a | ~b) & (~b | z) & (a | z));
    return H8 ^ lt;
}

pure fn lt8(a: u64, b: u64) -> u64 { H8 ^ ge8(a, b) }
pure fn gt8(a: u64, b: u64) -> u64 { H8 ^ ge8(b, a) }
pure fn le8(a: u64, b: u64) -> u64 { ge8(b, a) }

// Exact lane-wise range check: bit 7 of lane k is 1 iff lo <= byte k <= hi.
pure fn in_range8(x: u64, lo: u8, hi: u8) -> u64 {
    return ge8(x, broadcast8(lo)) & ge8(broadcast8(hi), x);
}

// Expand a BooleanSWAR (bit 7 of each byte lane) into a full-byte mask
// (0x80 -> 0xFF, 0x00 -> 0x00) for branchless lane-wise selection.
// Carry-free 3-step doubling (zero inter-lane carries; instant for Z3 bit-blasting).
pure fn msb_to_mask8(b: u64) -> u64 {
    var m = b & H8;
    m |= m >> 1;
    m |= m >> 2;
    m |= m >> 4;
    return m;
}

// Branchless 8-byte lane select: byte k is a[k] where bit 7 of cond[k] is 1,
// else b[k].
pure fn select8(cond: u64, a: u64, b: u64) -> u64 {
    let m = msb_to_mask8(cond);
    return (a & m) | (b & ~m);
}

// Carry-free wrapping addition and borrow-free wrapping subtraction across 8
// independent byte lanes (no bleed between adjacent lanes).
@associative
@commutative
@monoid(0)
pure fn add8_wrap(a: u64, b: u64) -> u64 {
    return ((a & ~H8) + (b & ~H8)) ^ ((a ^ b) & H8);
}

pure fn sub8_wrap(a: u64, b: u64) -> u64 {
    return ((a | H8) - (b & ~H8)) ^ ((a ^ ~b) & H8);
}

// Carry-free unsigned saturating addition across 8 independent byte lanes.
// Proven associative, commutative, and monoid(0) by Z3.
@associative
@commutative
@monoid(0)
pure fn add8_sat(a: u64, b: u64) -> u64 {
    let lo = (a & ~H8) + (b & ~H8);
    let sum = lo ^ ((a ^ b) & H8);
    let ovf = ((a & b) | ((a | b) & ~sum)) & H8;
    return sum | msb_to_mask8(ovf);
}

// Compress bit 7 of each of the 8 byte lanes into bits 0..7 of the result
// (bit k of result == bit 7 of byte k).
pure fn compress_msb8(m: u64) -> u64 {
    return (((m & H8) >> 7) * 0x0102040810204080) >> 56;
}

// Index 0..7 of the lowest set lane in a non-zero 8-byte BooleanSWAR mask.
pure fn first_lane8(m: u64) -> i64
    requires m != 0
{ ctz(m) >> 3 }

// Branchless 8-byte ASCII lowercase fold ('A'..'Z' -> 'a'..'z', all other bytes unchanged).
// 5 ALU ops, 0 branches, 0 inter-lane carry bleed (proved over all 2^64 inputs by Z3).
pure fn ascii_lower8(w: u64) -> u64 {
    let m = w & ~H8;
    let is_upper = ~w & (m + broadcast8(63)) & ~(m + broadcast8(37)) & H8;
    return w | (is_upper >> 2);
}

// Eisel-Lemire SWAR 8-digit ASCII decimal validator & parser (0 branches).
pure fn is_eight_digits(w: u64) -> bool {
    return ((w & 0xF0F0F0F0F0F0F0F0)
            | (((w + 0x0606060606060606) & 0xF0F0F0F0F0F0F0F0) >> 4))
           == 0x3333333333333333;
}

pure fn parse_eight_digits(w: u64) -> u64 {
    var v = w - 0x3030303030303030;
    v = (v * 10 + (v >> 8)) & 0x00FF00FF00FF00FF;
    v = (v * 100 + (v >> 16)) & 0x0000FFFF0000FFFF;
    return (v * 10000 + (v >> 32)) & 0x00000000FFFFFFFF;
}

// Inclusive prefix-XOR across 64 bits (6 shifts + 6 XORs, 0 branches).
// Bit i of result is XOR of bits 0..=i of w (quote-region mask for CSV/JSON).
pure fn prefix_xor64(w: u64) -> u64 {
    var x = w;
    x ^= x << 1;
    x ^= x << 2;
    x ^= x << 4;
    x ^= x << 8;
    x ^= x << 16;
    x ^= x << 32;
    return x;
}

// Langdale-Lemire odd-length backslash carry propagation (simdjson §3.1.1).
// Given 64-bit backslash mask `bs` and `prev_escaped` (0 or 1), returns
// (escaped_mask, next_prev_escaped) where bit i of escaped_mask is 1 iff
// position i is escaped by an immediately preceding odd run of backslashes.
pure fn odd_backslash_mask(bs: u64, prev_escaped: u64) -> u64, u64 {
    let pe = prev_escaped & 1;
    let bs_eff = bs & ~pe;
    let starts = bs_eff & ~(bs_eff << 1);
    let even_starts = starts & 0x5555555555555555;
    let odd_starts = starts & 0xAAAAAAAAAAAAAAAA;
    let even_carries = bs_eff + even_starts;
    let odd_carries = bs_eff + odd_starts;
    let next_escaped: u64 = if odd_carries < bs_eff { 1 } else { 0 };
    let escaped = pe
                | ((even_carries ^ bs_eff) & 0xAAAAAAAAAAAAAAAA)
                | ((odd_carries ^ bs_eff) & 0x5555555555555555);
    return escaped, next_escaped;
}

// Broadword select64 (Vigna / Knuth, 0 loops, 0 pdep): returns the 0-based bit
// position (0..63) of the k-th set bit in w, or 64 if k >= popcount(w).
pure fn select64(w: u64, k: u64) -> u64 {
    if w == 0 || k >= (popcount(w) as! u64) { return 64; }
    var s = w - ((w & 0xAAAAAAAAAAAAAAAA) >> 1);
    s = (s & 0x3333333333333333) + ((s >> 2) & 0x3333333333333333);
    s = ((s + (s >> 4)) & 0x0F0F0F0F0F0F0F0F) * L8;
    let byte_idx = first_lane8(H8 & ((H8 | s) - broadcast8((k + 1) as! u8)));
    let prev_cnt = if byte_idx == 0 { 0 } else { (s >> (((byte_idx - 1) * 8) as! u64)) & 0xFF };
    var rem = k - prev_cnt;
    var b = (w >> ((byte_idx * 8) as! u64)) & 0xFF;
    var bit: u64 = 0;
    let lo4 = popcount(b & 0x0F) as! u64;
    if rem >= lo4 { rem -= lo4; b >>= 4; bit += 4; }
    let lo2 = popcount(b & 0x03) as! u64;
    if rem >= lo2 { rem -= lo2; b >>= 2; bit += 2; }
    let lo1 = b & 1;
    if rem >= lo1 { bit += 1; }
    return (byte_idx as! u64) * 8 + bit;
}

// Host SIMD scanners & universal 16-byte shuffle (SSE2/SSSE3/NEON, exposed to AOT + TinyCC JIT).
pure extern fn html_escape_scan(s: const u8[:]) -> i64 = "gs_html_escape_scan";
pure extern fn http_find_crlf(s: const u8[:]) -> i64 = "gs_http_find_crlf";
extern fn lut16(lut: const u8[:], idx: const u8[:], out: u8[:]) = "gs_lut16";

// Fast hex encoder powered by `swar::lut16` (`pshufb` 16 bytes -> 32 hex chars per call).
fn hex_encode_lut16(src: const u8[:], out: u8[>..]&) {
    let hex_lut = "0123456789abcdef";
    var nibs: u8[64] = [0; 64];
    var enc:  u8[64] = [0; 64];
    var i:    i64    = 0;
    while i < src.len {
        let chunk = min(32, src.len - i);
        for k in 0..chunk {
            let b = src[i + k];
            nibs[k * 2] = b >> 4;
            nibs[k * 2 + 1] = b & 15;
        }
        lut16(hex_lut, nibs[..chunk * 2], enc[..chunk * 2]);
        out.append(enc[..chunk * 2]);
        i += chunk;
    }
}
