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
fn broadcast8(b: u8) -> u64 { b * L8 }
fn broadcast4(nib: u8) -> u64 { (nib & 15) * L4 }
fn broadcast16(v: u16) -> u64 { v * L16 }

// Fast first-zero-byte detector (non-zero iff some byte is 0; exact for the
// lowest matching lane, may set higher bits above a 0x00 byte).
fn has_zero8(x: u64) -> u64 { (x - L8) & ~x & H8 }

// Exact all-lanes equality (Knuth TAOCP 4A / zoo::swar::equals): bit 7 of
// lane k is 1 iff lane k of a equals lane k of b; all other bits are 0.
// Zero false positives in higher lanes.
fn eq8(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H8 & ~(d | ((d | H8) - L8));
}

fn eq4(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H4 & ~(d | ((d | H4) - L4));
}

fn eq16(a: u64, b: u64) -> u64 {
    let d = a ^ b;
    return H16 & ~(d | ((d | H16) - L16));
}

// Fast unsigned >= across 8 byte lanes when bit 7 of every lane is 0 in both
// operands (3 ops total). Result is a BooleanSWAR (MSB of each lane).
fn ge8_msb_off(a: u64, b: u64) -> u64
    requires (a & H8) == 0 && (b & H8) == 0
{
    return H8 & ((H8 | a) - b);
}

// Fast unsigned >= across 16 nibble lanes when bit 3 of every nibble is 0.
fn ge4_msb_off(a: u64, b: u64) -> u64
    requires (a & H4) == 0 && (b & H4) == 0
{
    return H4 & ((H4 | a) - b);
}

// Full-width unsigned >= across all 8 byte lanes (Knuth TAOCP 4A p. 152).
// Result has bit 7 of lane k set iff byte k of a >= byte k of b.
fn ge8(a: u64, b: u64) -> u64 {
    let z = (a | H8) - (b & ~H8);
    let lt = H8 & ~((a | ~b) & (~b | z) & (a | z));
    return H8 ^ lt;
}

fn lt8(a: u64, b: u64) -> u64 { H8 ^ ge8(a, b) }
fn gt8(a: u64, b: u64) -> u64 { H8 ^ ge8(b, a) }
fn le8(a: u64, b: u64) -> u64 { ge8(b, a) }

// Exact lane-wise range check: bit 7 of lane k is 1 iff lo <= byte k <= hi.
fn in_range8(x: u64, lo: u8, hi: u8) -> u64 {
    return ge8(x, broadcast8(lo)) & ge8(broadcast8(hi), x);
}

// Expand a BooleanSWAR (bit 7 of each byte lane) into a full-byte mask
// (0x80 -> 0xFF, 0x00 -> 0x00) for branchless lane-wise selection.
fn msb_to_mask8(b: u64) -> u64 {
    let h = b & H8;
    return (h - (h >> 7)) | h;
}

// Branchless 8-byte lane select: byte k is a[k] where bit 7 of cond[k] is 1,
// else b[k].
fn select8(cond: u64, a: u64, b: u64) -> u64 {
    let m = msb_to_mask8(cond);
    return (a & m) | (b & ~m);
}

// Carry-free wrapping addition and borrow-free wrapping subtraction across 8
// independent byte lanes (no bleed between adjacent lanes).
fn add8_wrap(a: u64, b: u64) -> u64 {
    return ((a & ~H8) + (b & ~H8)) ^ ((a ^ b) & H8);
}

fn sub8_wrap(a: u64, b: u64) -> u64 {
    return ((a | H8) - (b & ~H8)) ^ ((a ^ ~b) & H8);
}

// Compress bit 7 of each of the 8 byte lanes into bits 0..7 of the result
// (bit k of result == bit 7 of byte k).
fn compress_msb8(m: u64) -> u64 {
    return (((m & H8) >> 7) * 0x0102040810204080) >> 56;
}

// Index 0..7 of the lowest set lane in a non-zero 8-byte BooleanSWAR mask.
fn first_lane8(m: u64) -> i64 { ctz(m) >> 3 }

// Host SIMD scanners (SSE2 on x86-64, exposed to both AOT and TinyCC JIT).
pure extern fn html_escape_scan(s: const u8[:]) -> i64 = "gs_html_escape_scan";
pure extern fn http_find_crlf(s: const u8[:]) -> i64 = "gs_http_find_crlf";
