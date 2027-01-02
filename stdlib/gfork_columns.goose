// GforkColumns — Zero-SQL In-Process Columnar Analytical Engine (Phase 35 / Stage 35A).
// Flat-slab `root struct Table` with immutable 2,048-row row-groups (0 per-chunk heap allocs),
// 128B-aligned `soa struct` morsels, NaN-safe totalOrder zone maps with -0.0 == +0.0
// canonicalization, FOR+BitPack / Hybrid RLE / Adaptive Bounded Streaming Dict
// (1-entry MRU, max_str_len=32, max_cap=4096, max_probe=16 -> RAW_VARLEN bailout) / Zstd
// codecs, Tier B AVX2/SWAR predicate filters + zero-pext compaction, and par-for morsel
// aggregations, GroupBy, hash joins, and SIMD OrderBy/TopK.
import std;
import math;
import binary;
import bits;
import vsimd;
import sort_simd;
import search;
import regex;
import blake3;
import ilp;
import time;
import json;
import csr;
import crc32;

namespace gfork_columns;

const RG_ROWS: i64 = 2048;
const RG_WORDS: i64 = 32; // 2048 / 64

// Adaptive Bounded Streaming Dict caps (SepStringHashPool-inspired DoS/OOM bounds).
const DICT_MAX_STR_LEN: i64 = 32;
const DICT_MAX_CAP: i64 = 4096;
const DICT_MAX_PROBE: i64 = 16;
const DICT_SLOTS: i64 = 8192; // 2x DICT_MAX_CAP => <=50% load factor

enum ColType { I32, I64, U32, U64, F32, F64, Bool, Str, Dec128, Jsonb }
enum Codec { Plain, ForBitpack, Rle, Dict, RawVarlen, Zstd, Fsst, Alp, Dod64, Alprd, FastLanesBool, FastLanesDict }

// ---- NaN-safe totalOrder & SQL -0.0 == +0.0 Canonicalization ----
pure fn i32_to_sortable_u64(x: i32) -> u64 {
    return (x as! u32) ^ 0x80000000;
}
pure fn i64_to_sortable_u64(x: i64) -> u64 {
    return (x as! u64) ^ 0x8000000000000000;
}
pure fn canon_f32(x: f32) -> f32 {
    return if x == 0.0 { 0.0 } else { x };
}
pure fn canon_f64(x: f64) -> f64 {
    return if x == 0.0 { 0.0 } else { x };
}
pure fn f32_to_zone_u64(x: f32) -> u64 {
    return f32_to_sortable_u32(canon_f32(x));
}
pure fn f64_to_zone_u64(x: f64) -> u64 {
    return f64_to_sortable_u64(canon_f64(x));
}

// Per-column zone map over a 2,048-row immutable row-group.
struct ZoneMap {
    min_u64:        u64  = ~0 as u64,
    max_u64:        u64  = 0,
    null_count:     i64  = 0,
    non_null_count: i64  = 0,
    has_nan:        bool = false,
}

inline fn zone_update(z: ZoneMap&, key: u64) {
    if z.non_null_count == 0 {
        z.min_u64 = key;
        z.max_u64 = key;
    } else {
        if key < z.min_u64 { z.min_u64 = key; }
        if key > z.max_u64 { z.max_u64 = key; }
    }
    z.non_null_count += 1;
}

pure fn zone_may_match_eq(z: const ZoneMap&, key: u64) -> bool {
    return z.non_null_count > 0 && key >= z.min_u64 && key <= z.max_u64;
}
pure fn zone_may_match_gt(z: const ZoneMap&, key: u64) -> bool {
    return z.non_null_count > 0 && z.max_u64 > key;
}
pure fn zone_may_match_ge(z: const ZoneMap&, key: u64) -> bool {
    return z.non_null_count > 0 && z.max_u64 >= key;
}
pure fn zone_may_match_lt(z: const ZoneMap&, key: u64) -> bool {
    return z.non_null_count > 0 && z.min_u64 < key;
}
pure fn zone_may_match_le(z: const ZoneMap&, key: u64) -> bool {
    return z.non_null_count > 0 && z.min_u64 <= key;
}
pure fn zone_may_match_between(z: const ZoneMap&, lo: u64, hi: u64) -> bool {
    return z.non_null_count > 0 && lo <= hi && z.max_u64 >= lo && z.min_u64 <= hi;
}

// ---- Stack-Resident 2,048-Row Selection Bitmask (256 B, 0 heap allocs) ----
struct SelMask {
    len:   i64     = 0,
    words: u64[32] = [0; 32],
}

inline fn sel_all(n: i64) -> SelMask {
    assert(n >= 0 && n <= RG_ROWS);
    var m = SelMask { len: n, words: [0; 32] };
    let full = n >> 6;
    for w in 0..full { m.words[w] = ~0 as u64; }
    let rem = n & 63;
    if rem > 0 { m.words[full] = ((1 as u64) << (rem as! u64)) - 1; }
    return m;
}

inline fn sel_and(a: const SelMask&, b: const SelMask&) -> SelMask {
    let n = if a.len < b.len { a.len } else { b.len };
    var out = SelMask { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = a.words[w] & b.words[w]; }
    return out;
}

inline fn sel_or(a: const SelMask&, b: const SelMask&) -> SelMask {
    let n = if a.len < b.len { a.len } else { b.len };
    var out = SelMask { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = a.words[w] | b.words[w]; }
    let rem = n & 63;
    if rem > 0 { out.words[nw - 1] &= ((1 as u64) << (rem as! u64)) - 1; }
    return out;
}

inline fn sel_count(m: const SelMask&) -> i64 {
    let nw = (m.len + 63) >> 6;
    var c: i64 = 0;
    for w in 0..nw { c += popcount(m.words[w]); }
    return c;
}

inline fn sel_get(m: const SelMask&, idx: i64) -> bool {
    if idx < 0 || idx >= m.len { return false; }
    return ((m.words[idx >> 6] >> ((idx & 63) as! u64)) & 1) != 0;
}

// Expands SelMask into row indices using shared Tier B `vsimd::mask_to_indices_u32`.
simd fn sel_to_indices(m: const SelMask&, out: u32[:]) -> i64
requires out.len >= RG_ROWS {
    assert(out.len >= m.len);
    let nw = (m.len + 63) >> 6;
    var n: i64 = 0;
    for w in 0..nw {
        let word = m.words[w];
        if word != 0 {
            if out.len - n >= 64 {
                n += vsimd::mask_to_indices_u32_in(word, (w << 6) as! u32, out[n..]);
            } else {
                var tmp: u32[64] = [0; 64];
                let k = vsimd::mask_to_indices_u32_in(word, (w << 6) as! u32, tmp[..]);
                for j in 0..k { out[n + j] = tmp[j]; }
                n += k;
            }
        }
    }
    return n;
}

// ---- Adaptive Bounded Streaming Dict Intern Pool ----
root struct DictPool {
    dict_offs:  u32[>..] = [],
    dict_data:  u8[>..]  = [],
    slots_hash: u64[>..] = [],
    slots_code: i32[>..] = [],
    dict_count: i64      = 0,
    last_code:  i32      = -1,
    last_off:   u32      = 0,
    last_len:   u32      = 0,
    bailed:     bool     = false,
}

fn dict_pool_init(p: DictPool&) {
    p.dict_offs.clear();
    p.dict_data.clear();
    p.dict_offs.push(0);
    p.slots_hash.clear();
    p.slots_code.clear();
    p.slots_hash.resize(DICT_SLOTS, 0);
    p.slots_code.resize(DICT_SLOTS, -1);
    p.dict_count = 0;
    p.last_code = -1;
    p.last_off = 0;
    p.last_len = 0;
    p.bailed = false;
}

inline fn dict_hash_bytes(s: const u8[:]) -> u64 {
    // Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): `std::hash` is already FoldHash; drop redundant Murmur3 finalizer (-5G).
    return hash(s) | 1;
}

inline fn dict_eq(data: const u8[:], off: u32, slen: u32, s: const u8[:]) -> bool {
    let o: i64 = off;
    let n: i64 = slen;
    return n == s.len && data[o..o + n] == s;
}

// Interns `s` into bounded `DictPool`, returning code >= 0 or -1 on bailout to RAW_VARLEN.
fn dict_intern(p: DictPool&, s: const u8[:]) -> i32 {
    if p.bailed { return -1; }
    if s.len > DICT_MAX_STR_LEN { p.bailed = true; return -1; }
    if p.last_code >= 0 && dict_eq(p.dict_data[..], p.last_off, p.last_len, s) {
        return p.last_code;
    }
    let h = dict_hash_bytes(s);
    let mask = (DICT_SLOTS - 1) as! u64;
    var slot = (h & mask) as! i64;
    for _ in 0..DICT_MAX_PROBE {
        let sh = p.slots_hash[slot];
        if sh == 0 {
            if p.dict_count >= DICT_MAX_CAP { p.bailed = true; return -1; }
            let code = p.dict_count as! i32;
            let off = p.dict_data.len as! u32;
            p.dict_data.append(s);
            p.dict_offs.push(p.dict_data.len as! u32);
            p.dict_count += 1;
            p.slots_hash[slot] = h;
            p.slots_code[slot] = code;
            p.last_code = code;
            p.last_off = off;
            p.last_len = s.len as! u32;
            return code;
        }
        if sh == h {
            let code = p.slots_code[slot];
            let off = p.dict_offs[code as i64];
            let slen = p.dict_offs[(code as i64) + 1] - off;
            if dict_eq(p.dict_data[..], off, slen, s) {
                p.last_code = code;
                p.last_off = off;
                p.last_len = slen;
                return code;
            }
        }
        slot = (slot + 1) & (DICT_SLOTS - 1);
    }
    p.bailed = true;
    return -1;
}

// ---- Bit-Width, BitPacking (FOR + BitPack) & Parquet-Compatible Hybrid RLE/BitPack ----
pure fn bit_width_u64(v: u64) -> i64 {
    if v == 0 { return 0; }
    return 64 - clz(v);
}

inline fn put_uleb128(out: u8[>..]&, v0: u64) {
    binary::write_uleb128(out, v0);
}

inline fn read_uleb128(buf: const u8[:], pos: i64&) -> u64, bool {
    let v, n, ok = binary::read_uleb128(buf, pos);
    if ok { pos += n; }
    return v, ok;
}

simd fn bitpack_u32(vals: const u32[:], bw: i64, out: u8[>..]&) {
    assert(bw >= 0 && bw <= 32);
    if bw == 0 || vals.len == 0 { return; }
    let n = vals.len;
    var i: i64 = 0;
    if bw == 8 {
        while i + 8 <= n {
            var w: u64 = 0;
            for k in 0..8 { w |= ((vals[i + k] & 0xFF) as u64) << ((k * 8) as! u64); }
            binary::write_u64le(out, w);
            i += 8;
        }
    } else if bw == 4 {
        while i + 16 <= n {
            var lo: u64 = 0;
            var hi: u64 = 0;
            for k in 0..8 {
                lo |= ((vals[i + k] & 0xF) as u64) << ((k * 4) as! u64);
                hi |= ((vals[i + 8 + k] & 0xF) as u64) << ((k * 4) as! u64);
            }
            binary::write_u64le(out, lo | (hi << 32));
            i += 16;
        }
    } else if bw == 1 {
        while i + 64 <= n {
            var w: u64 = 0;
            for k in 0..64 { w |= ((vals[i + k] & 1) as u64) << (k as! u64); }
            binary::write_u64le(out, w);
            i += 64;
        }
    }
    var acc: u64 = 0;
    var bits: i64 = 0;
    let mask: u64 = if bw == 32 { 0xFFFFFFFF } else { ((1 as u64) << (bw as! u64)) - 1 };
    while i < n {
        let v64: u64 = vals[i];
        acc |= (v64 & mask) << (bits as! u64);
        bits += bw;
        while bits >= 8 {
            out.push((acc & 0xFF) as! u8);
            acc >>= 8;
            bits -= 8;
        }
        i += 1;
    }
    if bits > 0 { out.push((acc & 0xFF) as! u8); }
}

// Stage 43D (`CP-116`, `CP-204`): Compile-time `<const BW: i64>` 64-bit `load_le64` bit-unpacker!
// Unpacks arbitrary bit-widths `1..32` at 8 values per iteration via 64-bit unaligned loads (`3-6x` faster!).
simd fn bitunpack_u32_bw<const BW: i64>(src: const u8[:], pos: i64&, count: i64, dst: u32[:]) -> bool {
    if BW < 0 || BW > 32 || count < 0 || count > dst.len || pos < 0 || pos > src.len { return false; }
    if BW == 0 {
        for i in 0..count { dst[i] = 0; }
        return true;
    }
    let need_bytes = (count >> 3) * BW + (((count & 7) * BW + 7) >> 3);
    if need_bytes > src.len - pos { return false; }
    let end_pos = pos + need_bytes;
    let mask: u64 = if BW == 32 { 0xFFFFFFFF } else { ((1 as u64) << (BW as! u64)) - 1 };
    var bit_pos: i64 = 0;
    var i: i64 = 0;
    // Fast 64-bit load loop whenever `[pos + byte_off .. +8)` lies strictly inside `src`!
    while i < count {
        let byte_off = bit_pos >> 3;
        if pos + byte_off + 8 > src.len { break; }
        let sh = (bit_pos & 7) as! u64;
        let w = load_le64(src, pos + byte_off) >> sh;
        dst[i] = (w & mask) as! u32;
        bit_pos += BW;
        i += 1;
    }
    // Tail fallback for last <= 7 bytes at end of `src`.
    if i < count {
        var bpos = pos + (bit_pos >> 3);
        var brem = bit_pos & 7;
        var acc: u64 = if bpos < end_pos { (src[bpos] as u64) >> (brem as! u64) } else { 0 };
        var bits: i64 = if bpos < end_pos { 8 - brem } else { 0 };
        if bpos < end_pos { bpos += 1; }
        while i < count {
            while bits < BW {
                if bpos >= end_pos { return false; }
                acc |= (src[bpos] as u64) << (bits as! u64);
                bpos += 1;
                bits += 8;
            }
            dst[i] = (acc & mask) as! u32;
            acc >>= (BW as! u64);
            bits -= BW;
            i += 1;
        }
    }
    pos = end_pos;
    return true;
}

simd fn bitunpack_u32(src: const u8[:], pos: i64&, count: i64, bw: i64, dst: u32[:]) -> bool {
    if bw < 0 || bw > 32 || count < 0 || count > dst.len || pos < 0 || pos > src.len { return false; }
    if bw == 0 {
        for i in 0..count { dst[i] = 0; }
        return true;
    }
    let need_bytes = (count >> 3) * bw + (((count & 7) * bw + 7) >> 3);
    if need_bytes > src.len - pos { return false; }
    let end_pos = pos + need_bytes;
    var i: i64 = 0;
    if bw == 1 {
        while i + 64 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..64 { dst[i + k] = ((w >> (k as! u64)) & 1) as! u32; }
            i += 64;
        }
    } else if bw == 2 {
        while i + 32 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..32 { dst[i + k] = ((w >> ((k * 2) as! u64)) & 3) as! u32; }
            i += 32;
        }
    } else if bw == 4 {
        // Zero-`pext` nibble unpack (avoids 18-cycle AMD Zen PEXT microcode stall).
        while i + 16 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..16 { dst[i + k] = ((w >> ((k * 4) as! u64)) & 0xF) as! u32; }
            i += 16;
        }
    } else if bw == 8 {
        while i + 8 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..8 { dst[i + k] = ((w >> ((k * 8) as! u64)) & 0xFF) as! u32; }
            i += 8;
        }
    } else if bw == 16 {
        while i + 4 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..4 { dst[i + k] = ((w >> ((k * 16) as! u64)) & 0xFFFF) as! u32; }
            i += 4;
        }
    } else if bw == 32 {
        while i + 2 <= count {
            let w = load_le64(src, pos);
            pos += 8;
            dst[i]     = (w & 0xFFFFFFFF) as! u32;
            dst[i + 1] = (w >> 32) as! u32;
            i += 2;
        }
    } else {
        // Stage 43D (`CP-116`): 64-bit `load_le64` arbitrary-`bw` unpack (replaces byte-at-a-time loop!).
        let mask_g: u64 = ((1 as u64) << (bw as! u64)) - 1;
        var bit_pos: i64 = 0;
        while i < count {
            let bo = bit_pos >> 3;
            if pos + bo + 8 > src.len { break; }
            let w = load_le64(src, pos + bo) >> ((bit_pos & 7) as! u64);
            dst[i] = (w & mask_g) as! u32;
            bit_pos += bw;
            i += 1;
        }
        if i < count {
            var bpos = pos + (bit_pos >> 3);
            var brem = bit_pos & 7;
            var acc: u64 = if bpos < end_pos { (src[bpos] as u64) >> (brem as! u64) } else { 0 };
            var bits: i64 = if bpos < end_pos { 8 - brem } else { 0 };
            if bpos < end_pos { bpos += 1; }
            while i < count {
                while bits < bw {
                    if bpos >= end_pos { return false; }
                    acc |= (src[bpos] as u64) << (bits as! u64);
                    bpos += 1;
                    bits += 8;
                }
                dst[i] = (acc & mask_g) as! u32;
                acc >>= (bw as! u64);
                bits -= bw;
                i += 1;
            }
        }
        pos = end_pos;
        return true;
    }
    var acc: u64 = 0;
    var bits: i64 = 0;
    let mask: u64 = if bw == 32 { 0xFFFFFFFF } else { ((1 as u64) << (bw as! u64)) - 1 };
    while i < count {
        while bits < bw {
            if pos >= end_pos { return false; }
            acc |= (src[pos] as u64) << (bits as! u64);
            pos += 1;
            bits += 8;
        }
        dst[i] = (acc & mask) as! u32;
        acc >>= (bw as! u64);
        bits -= bw;
        i += 1;
    }
    pos = end_pos;
    return true;
}

// Stage 43D (`CP-116`): Fused `v - lo` FOR bitpacking (0 temp `deltas` heap allocation!).
simd fn bitpack_u32_for(vals: const u32[:], lo: u32, bw: i64, out: u8[>..]&) {
    if bw <= 0 || bw > 32 || vals.len == 0 { return; }
    let n = vals.len;
    let need_bytes = (n >> 3) * bw + (((n & 7) * bw + 7) >> 3);
    let base_out = out.len;
    out.resize(base_out + need_bytes, 0);
    var wpos = base_out;
    let mask: u64 = if bw >= 32 { 0xFFFFFFFF } else { ((1 as u64) << (bw as! u64)) - 1 };
    var acc: u64 = 0;
    var bits: i64 = 0;
    for v in vals {
        acc |= ((v - lo) & mask) << (bits as! u64);
        bits += bw;
        if bits >= 32 {
            store_le32(out[..], wpos, (acc & 0xFFFFFFFF) as! u32);
            wpos += 4;
            acc >>= 32;
            bits -= 32;
        }
    }
    while bits > 0 {
        out[wpos] = (acc & 0xFF) as! u8;
        wpos += 1;
        acc >>= 8;
        bits -= 8;
    }
}

simd fn encode_for_u32(vals: const u32[:], out: u8[>..]&) {
    let n = vals.len;
    binary::write_u32le(out, n as! u32);
    if n == 0 { binary::write_u32le(out, 0); out.push(0); return; }
    var lo = vals[0];
    var hi = vals[0];
    for v in vals {
        if v < lo { lo = v; }
        if v > hi { hi = v; }
    }
    let bw = bit_width_u64(hi - lo);
    binary::write_u32le(out, lo);
    out.push(bw as! u8);
    if bw == 0 { return; }
    bitpack_u32_for(vals, lo, bw, out);
}

simd fn decode_for_u32(src: const u8[:], out: u32[>..]&, max_n: i64 = 67108864) -> bool {
    if src.len < 9 { return false; }
    let n = binary::u32le(src, 0) as i64;
    let base = binary::u32le(src, 4);
    let bw = src[8] as i64;
    if bw < 0 || bw > 32 || n < 0 || n > max_n { return false; }
    if bw > 0 && ((n * bw + 7) >> 3) > src.len - 9 { return false; }
    out.resize(n, 0);
    if n == 0 { return true; }
    if bw == 0 {
        for i in 0..n { out[i] = base; }
        return true;
    }
    var pos: i64 = 9;
    if !bitunpack_u32(src, pos, n, bw, out[..]) { return false; }
    let vbase = vsimd::splat_u32x8(base);
    var i: i64 = 0;
    while i + 8 <= n {
        let v = vsimd::load_u32x8(out[..], i) + vbase;
        vsimd::store_u32x8(out[..], i, v);
        i += 8;
    }
    while i < n { out[i] += base; i += 1; }
    return true;
}

fn encode_rle_hybrid(vals: const u32[:], bw: i64, out: u8[>..]&) {
    assert(bw >= 0 && bw <= 32);
    let n = vals.len;
    if n == 0 { return; }
    let val_bytes = (bw + 7) >> 3;
    var i: i64 = 0;
    while i < n {
        let v = vals[i];
        var run: i64 = 1;
        while i + run < n && vals[i + run] == v { run += 1; }
        if run >= 8 || bw == 0 {
            put_uleb128(out, (run as! u64) << 1);
            for b in 0..val_bytes { out.push(((v >> ((b * 8) as! u32)) & 0xFF) as! u8); }
            i += run;
        } else {
            let start = i;
            var lit: i64 = 0;
            while i < n && lit < 512 {
                let cv = vals[i];
                var r: i64 = 1;
                while i + r < n && vals[i + r] == cv && r < 8 { r += 1; }
                if r >= 8 && (lit & 7) == 0 && lit > 0 { break; }
                i += 1;
                lit += 1;
            }
            let groups = (lit + 7) >> 3;
            put_uleb128(out, ((groups as! u64) << 1) | 1);
            var padded: u32[>..] = [];
            padded.resize(groups * 8, 0);
            for k in 0..lit { padded[k] = vals[start + k]; }
            bitpack_u32(padded[..], bw, out);
        }
    }
}

fn decode_rle_hybrid(src: const u8[:], bw: i64, count: i64, out: u32[:]) -> bool {
    if bw < 0 || bw > 32 || count < 0 || count > out.len { return false; }
    let val_bytes = (bw + 7) >> 3;
    var pos: i64 = 0;
    var written: i64 = 0;
    while written < count {
        let h, ok = read_uleb128(src, pos);
        if !ok { return false; }
        if (h & 1) == 0 {
            let run = (h >> 1) as! i64;
            if run <= 0 || val_bytes > src.len - pos { return false; }
            var v: u32 = 0;
            for b in 0..val_bytes {
                v |= (src[pos + b] as u32) << ((b * 8) as! u32);
            }
            pos += val_bytes;
            let rem = count - written;
            let take = if run < rem { run } else { rem };
            for k in 0..take { out[written + k] = v; }
            written += take;
        } else {
            let groups = (h >> 1) as! i64;
            if groups <= 0 || groups > 1048576 { return false; }
            let need_bytes = groups * bw;
            if need_bytes > src.len - pos { return false; }
            let run_end = pos + need_bytes;
            let total_vals = groups * 8;
            let rem = count - written;
            if total_vals <= rem {
                if !bitunpack_u32(src, pos, total_vals, bw, out[written..written + total_vals]) { return false; }
                written += total_vals;
            } else {
                let full_groups = rem >> 3;
                let full = full_groups << 3;
                if full > 0 {
                    if !bitunpack_u32(src, pos, full, bw, out[written..written + full]) { return false; }
                    written += full;
                }
                let left_rem = count - written;
                if left_rem > 0 {
                    var tail8: u32[8] = [0; 8];
                    if !bitunpack_u32(src, pos, 8, bw, tail8[..]) { return false; }
                    for k in 0..left_rem { out[written + k] = tail8[k]; }
                    written += left_rem;
                }
            }
            pos = run_end;
        }
    }
    return true;
}

// ---- Stage 53B: Zero-Materialization `RleRunIter` (O(1) per RLE run, 0 intermediate `u32[:]` buffer!) ----
#cold
pure fn z3_prove_rle_run_bounds(pos: i64, need: i64, src_len: i64, take: i64, rem: i64) -> bool
    requires pos >= 0 && need >= 0 && src_len >= 0 && pos <= src_len && need <= src_len - pos &&
             take >= 0 && rem >= 0 && take <= rem
    ensures result
{
    return (pos + need) <= src_len && (rem - take) >= 0;
}

struct RleRunIter {
    bw:        i64 = 0,
    val_bytes: i64 = 0,
    pos:       i64 = 0,
    rem:       i64 = 0,
    bp_left:   i64 = 0,
    bp_end:    i64 = 0,
    err:       bool = false,
}

pure fn rle_iter_init(bw: i64, count: i64) -> RleRunIter {
    if bw < 0 || bw > 32 || count < 0 {
        return RleRunIter { err: true, .. };
    }
    return RleRunIter {
        bw: bw,
        val_bytes: (bw + 7) >> 3,
        pos: 0,
        rem: count,
        bp_left: 0,
        bp_end: 0,
        err: false,
    };
}

// Advances one step: either ONE O(1) constant RLE run (`is_rle == true`, `out_cnt == run`)
// OR up to 8 bitpacked values in `bp8[0..out_cnt]` (`is_rle == false`).
// Returns `false` on EOF (`it.rem == 0 && !it.err`) OR malformed stream (`it.err == true`).
fn rle_iter_next(src: const u8[:], it: RleRunIter&, is_rle: bool&, rle_val: u32&,
                 out_cnt: i64&, bp8: u32[8]&) -> bool {
    out_cnt = 0;
    if it.err || it.rem <= 0 { return false; }
    if it.bp_left > 0 {
        let take = if it.bp_left < 8 { it.bp_left } else { 8 };
        let eff = if take < it.rem { take } else { it.rem };
        if !bitunpack_u32(src, it.pos, 8, it.bw, bp8[..]) {
            it.err = true;
            return false;
        }
        it.bp_left -= take;
        it.rem -= eff;
        if it.bp_left == 0 || it.rem == 0 { it.pos = it.bp_end; }
        is_rle = false;
        out_cnt = eff;
        return true;
    }
    let h, ok = read_uleb128(src, it.pos);
    if !ok { it.err = true; return false; }
    if (h & 1) == 0 {
        let run = (h >> 1) as! i64;
        if run <= 0 || it.val_bytes > src.len - it.pos { it.err = true; return false; }
        var v: u32 = 0;
        for b in 0..it.val_bytes {
            v |= (src[it.pos + b] as u32) << ((b * 8) as! u32);
        }
        it.pos += it.val_bytes;
        let take = if run < it.rem { run } else { it.rem };
        it.rem -= take;
        is_rle = true;
        rle_val = v;
        out_cnt = take;
        return true;
    }
    let groups = (h >> 1) as! i64;
    if groups <= 0 || groups > 1048576 { it.err = true; return false; }
    let need_bytes = groups * it.bw;
    if need_bytes > src.len - it.pos { it.err = true; return false; }
    it.bp_end = it.pos + need_bytes;
    it.bp_left = groups * 8;
    let take = if it.bp_left < 8 { it.bp_left } else { 8 };
    let eff = if take < it.rem { take } else { it.rem };
    if !bitunpack_u32(src, it.pos, 8, it.bw, bp8[..]) {
        it.err = true;
        return false;
    }
    it.bp_left -= take;
    it.rem -= eff;
    if it.bp_left == 0 || it.rem == 0 { it.pos = it.bp_end; }
    is_rle = false;
    out_cnt = eff;
    return true;
}

// Sets contiguous bit range `[start..start + cnt)` in `words` in O(cnt / 64) word ops!
inline fn bitset_set_range(words: u64[:], start: i64, cnt: i64) {
    if cnt <= 0 { return; }
    var pos = start;
    let end = start + cnt;
    let w0 = pos >> 6;
    let b0 = pos & 63;
    let w1 = (end - 1) >> 6;
    let b1 = (end - 1) & 63;
    if w0 == w1 {
        let len_b = end - pos;
        let m: u64 = if len_b >= 64 { 0xFFFFFFFFFFFFFFFF } else { (((1 as u64) << (len_b as! u64)) - 1) << (b0 as! u64) };
        words[w0] |= m;
        return;
    }
    words[w0] |= (0xFFFFFFFFFFFFFFFF) << (b0 as! u64);
    for w in (w0 + 1)..w1 { words[w] = 0xFFFFFFFFFFFFFFFF; }
    let tail_m: u64 = if b1 == 63 { 0xFFFFFFFFFFFFFFFF } else { ((1 as u64) << ((b1 + 1) as! u64)) - 1 };
    words[w1] |= tail_m;
}

// Zero-materialization `RleRunIter` dictionary-run filter pushdown + dynamic observed dict-ID bitmap!
// Evaluates O(1) per RLE run (word-filling `out_sel` on hit, skipping on miss) without allocating `u32[count]`.
fn rle_dict_filter_pushdown(src: const u8[:], bw: i64, count: i64, dict_count: i64,
                            hit_mask: const u64[:], out_sel: u64[>..]&, obs_mask: u64[>..]&) -> i64, bool {
    out_sel.clear();
    obs_mask.clear();
    if count < 0 || dict_count < 0 { return 0, false; }
    let nw = (count + 63) >> 6;
    out_sel.resize(nw, 0);
    let dn = (dict_count + 63) >> 6;
    obs_mask.resize(dn, 0);
    if count == 0 { return 0, true; }
    var it = rle_iter_init(bw, count);
    var is_rle = false;
    var rle_val: u32 = 0;
    var cnt: i64 = 0;
    var bp8: u32[8] = [0; 8];
    var row: i64 = 0;
    var matched: i64 = 0;
    while rle_iter_next(src, it, is_rle, rle_val, cnt, bp8) {
        if is_rle {
            let cid: i64 = rle_val;
            if cid >= dict_count { return 0, false; }
            obs_mask[cid >> 6] |= (1 as u64) << ((cid & 63) as! u64);
            let hw = cid >> 6;
            if hw < hit_mask.len && ((hit_mask[hw] >> ((cid & 63) as! u64)) & 1) != 0 {
                bitset_set_range(out_sel[..], row, cnt);
                matched += cnt;
            }
            row += cnt;
        } else {
            for k in 0..cnt {
                let cid: i64 = bp8[k];
                if cid >= dict_count { return 0, false; }
                obs_mask[cid >> 6] |= (1 as u64) << ((cid & 63) as! u64);
                let hw = cid >> 6;
                if hw < hit_mask.len && ((hit_mask[hw] >> ((cid & 63) as! u64)) & 1) != 0 {
                    out_sel[row >> 6] |= (1 as u64) << ((row & 63) as! u64);
                    matched += 1;
                }
                row += 1;
            }
        }
    }
    if it.err || row != count { return 0, false; }
    return matched, true;
}

// Shared unsigned lexicographic byte-range pruning predicate (`op`: 0=EQ, 1=LT, 2=LE, 3=GT, 4=GE, 5=PREFIX).
pure fn byte_range_may_match(min_b: const u8[:], max_b: const u8[:], op: i32, needle: const u8[:]) -> bool {
    if op == 0 { // EQ: min <= needle <= max
        return compare(needle, min_b) >= 0 && compare(needle, max_b) <= 0;
    }
    if op == 1 { // LT: min < needle
        return compare(min_b, needle) < 0;
    }
    if op == 2 { // LE: min <= needle
        return compare(min_b, needle) <= 0;
    }
    if op == 3 { // GT: max > needle
        return compare(max_b, needle) > 0;
    }
    if op == 4 { // GE: max >= needle
        return compare(max_b, needle) >= 0;
    }
    if op == 5 { // PREFIX: max >= needle && min[..min(min.len, needle.len)] <= needle
        if needle.len == 0 { return true; }
        if compare(max_b, needle) < 0 { return false; }
        let plen = if min_b.len < needle.len { min_b.len } else { needle.len };
        return compare(min_b[..plen], needle[..plen]) <= 0;
    }
    return true;
}

// ---- Flat-Slab Columnar Storage (`root struct Table`, 0 per-chunk heap allocs) ----
struct ColSpec {
    col_type: ColType = ColType.I64,
    nullable: bool    = false,
    name_off: i64     = 0,
    name_len: i64     = 0,
}

// Stage 43D (Pulled `50B` Core): Zero-`trusted` Slice-Bound Columnar Witnesses (`SortedI64Slice`, `NoNullNoNanF64Slice`)!
sealed struct SortedI64Slice {
    raw: const i64[:] = [],
}

pure fn validate_sorted_i64(s: const i64[:]) -> SortedI64Slice, bool {
    for i in 1..s.len {
        if s[i] < s[i - 1] { return SortedI64Slice { raw: s[0..0] }, false; }
    }
    return SortedI64Slice { raw: s }, true;
}

pure inline fn sorted_i64_view(w: SortedI64Slice) -> const i64[:] {
    return w.raw;
}

sealed struct NoNullNoNanF64Slice {
    raw: const f64[:] = [],
}

pure fn validate_finite_f64(s: const f64[:]) -> NoNullNoNanF64Slice, bool {
    for x in s {
        if (x - x) != 0.0 { return NoNullNoNanF64Slice { raw: s[0..0] }, false; } // rejects both NaN and +/-Inf!
    }
    return NoNullNoNanF64Slice { raw: s }, true;
}

pure inline fn finite_f64_view(w: NoNullNoNanF64Slice) -> const f64[:] {
    return w.raw;
}

// Stage 43D (`CP-210b`): Hot fields (`col_type, codec, len, off, valid_off, has_null, fuse_idx, ngram_idx`) packed into CL0 (<= 64 B)!
struct ChunkMeta {
    col_type:   ColType = ColType.I64,
    codec:      Codec   = Codec.Plain,
    len:        i64     = 0,  // CL0: row count
    off:        i64     = 0,  // CL0: start index into typed slab (or u32s for Dict codes, str_offs for RawVarlen)
    valid_off:  i64     = -1, // CL0: -1 if non-null; else start index in tbl.valid_words
    has_null:   bool    = false,
    fuse_idx:   i32     = -1, // Stage 43C: optional `bits::BinaryFuse8` dictionary-pruning filter index
    ngram_idx:  i32     = -1, // Stage 54B: optional 256 B (`32x u64`) `ngrambf_v1` 3-gram bloom index
    // CL1 (Cold metadata & ZoneMap):
    dict_off:   i64     = 0,  // start index into dict_offs (has dict_count + 1 entries)
    dict_count: i64     = 0,
    str_base:   i64     = 0,  // base offset into str_data or dict_data
    zone:       ZoneMap = ZoneMap {},
}

// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): ClickHouse-style 256 B (`32 x u64`) Split-Block 3-gram Bloom (`ngrambf_v1`).
// Uses raw byte 3-grams (no ASCII case folding -> 100% UTF-8 safe, 0 FN); bypasses needles < 3 bytes fail-closed.
struct NgramBf256 {
    words: u64[32] = [0; 32],
}

pure inline fn ngrambf_slot_mask(b0: u8, b1: u8, b2: u8) -> i64, u64 {
    let g: u32 = b0 | ((b1 as u32) << 8) | ((b2 as u32) << 16);
    var h = g * 0x9E3779B1;
    h ^= h >> 16;
    let blk = ((h >> 27) & 31) as i64;
    let bit1 = ((h >> 6) & 63) as u64;
    let bit2 = (h & 63) as u64;
    return blk, ((1 as u64) << bit1) | ((1 as u64) << bit2);
}

inline fn ngrambf_add_str(bloom: u64[:], s: const u8[:]) {
    if bloom.len < 32 || s.len < 3 { return; }
    let lim = s.len - 2;
    for i in 0..lim {
        let blk, mask = ngrambf_slot_mask(s[i], s[i + 1], s[i + 2]);
        bloom[blk] |= mask;
    }
}

pure inline fn ngrambf_may_contain(bloom: const u64[:], needle: const u8[:]) -> bool {
    // Fail-closed: needles < 3 bytes or missing bloom bypass the filter (`true`).
    if bloom.len < 32 || needle.len < 3 { return true; }
    let lim = needle.len - 2;
    for i in 0..lim {
        let blk, mask = ngrambf_slot_mask(needle[i], needle[i + 1], needle[i + 2]);
        if (bloom[blk] & mask) != mask { return false; }
    }
    return true;
}

inline fn ngrambf_v1_add(bf: NgramBf256&, s: const u8[:]) {
    ngrambf_add_str(bf.words[..], s);
}

pure inline fn ngrambf_v1_may_contain(bf: const NgramBf256&, needle: const u8[:]) -> bool {
    return ngrambf_may_contain(bf.words[..], needle);
}

pure inline fn chunk_ngram_may_contain(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:]) -> bool {
    if cm.ngram_idx < 0 || needle.len < 3 { return true; }
    let boff = (cm.ngram_idx as i64) * 32;
    if boff < 0 || boff + 32 > tbl.ngram_blooms.len { return true; }
    return ngrambf_may_contain(tbl.ngram_blooms[boff..boff + 32], needle);
}

// Stage 52B (`CP-207a`, `T5b`): Sparse per-RG `ShredColEntry` (`8.6x` RAM cut, lazy `present_words` vs `null_words`,
// cross-RG `i64 -> f64 -> JSONB` type-drift fallback — NEVER mutates rectangular `Table.schema`!).
const SHRED_I64:   u8 = 1;
const SHRED_F64:   u8 = 2;
const SHRED_STR:   u8 = 3;
const SHRED_BOOL:  u8 = 4;
const SHRED_JSONB: u8 = 5;

const SHRED_STATE_MISSING: u8 = 0;
const SHRED_STATE_NULL:    u8 = 1;
const SHRED_STATE_VALUE:   u8 = 2;

struct ShredColEntry {
    rg_id:       i32     = 0,
    col_id:      i32     = 0,
    path_off:    i32     = 0,
    path_len:    i32     = 0,
    kind:        u8      = SHRED_JSONB,
    data_off:    i64     = 0,
    str_base:    i64     = 0,
    data_len:    i32     = 0,
    present_off: i32     = -1, // -1 iff 100% of rows in RG have this path present (0 B!)
    null_off:    i32     = -1, // -1 iff 0 rows in RG have explicit JSON `null` (0 B!)
    zone:        ZoneMap = ZoneMap {},
}

root struct Table {
    schema:      ColSpec[>..]   = [],
    name_pool:   u8[>..]        = [],
    rg_rows:     i64[>..]       = [],
    chunks:      ChunkMeta[>..] = [], // flat [rg_i * schema.len + ci]
    valid_words: u64[>..]       = [], // 32 u64 words per nullable chunk (0 bytes for non-null!)
    total_rows:  i64            = 0,
    read_lsn:    u64            = 0,  // Stage 40C: monotonic causal RYW watermark from `WalLearner`!
    // Contiguous typed slabs (zero nested heap allocations)
    i32s:       i32[>..]       = [],
    i64s:       i64[>..]       = [],
    u32s:       u32[>..]       = [],
    u64s:       u64[>..]       = [],
    f32s:       f32[>..]       = [],
    f64s:       f64[>..]       = [],
    bools:      u8[>..]        = [],
    decs:       U128[>..]      = [],
    str_offs:   u32[>..]       = [],
    str_data:   u8[>..]        = [],
    dict_offs:  u32[>..]       = [],
    dict_data:  u8[>..]        = [],
    // Stage 43C: Shared `bits::BinaryFuse8` flat-slab dictionary/string filters (3-probe O(1) RG pruning!)
    dict_fuse_descs: bits::BinaryFuseDesc[>..] = [],
    dict_fuse_fp:    u8[>..]                   = [],
    // Stage 43D: FSST tables, ALP compressed slab, per-RG BLAKE3 digests & inline RFC-6962 MMR (0 packages/ imports!)
    fsst_tables:     FsstTable[>..]            = [],
    alp_data:        u8[>..]                   = [],
    rg_digests:      u8[32][>..]               = [],
    rg_mmr:          RgCompactMmr              = RgCompactMmr {},
    // Stage 52B (`CP-207a`, `T5b`): Sparse per-RG `ShredColDir` (NEVER mutates rectangular `Table.schema`!)
    shred_dirs:      ShredColEntry[>..]        = [],
    shred_paths:     u8[>..]                   = [],
    shred_present:   u64[>..]                  = [], // lazy 32-word present bitmap (`0`=missing, `1`=present)
    shred_nulls:     u64[>..]                  = [], // lazy 32-word null bitmap (`1`=explicit JSON null)
    // Stage 52B (`CP-207a`): Packed Bool/Dict FastLanes & TS (`Dod64`/`ALPrd`/`Ribbon8`/`PEF128`) slabs
    packed_bits:     u64[>..]                  = [],
    ts_slab:         u8[>..]                   = [],
    // Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): 256 B (`32 x u64`) per-RG `ngrambf_v1` 3-gram blooms (`0.125 B/row`)
    ngram_blooms:    u64[>..]                  = [],
}

fn table_reset(tbl: Table&) {
    tbl.schema.clear();
    tbl.name_pool.clear();
    tbl.rg_rows.clear();
    tbl.chunks.clear();
    tbl.valid_words.clear();
    tbl.total_rows = 0;
    tbl.read_lsn = 0;
    tbl.dict_fuse_descs.clear();
    tbl.dict_fuse_fp.clear();
    tbl.fsst_tables.clear();
    tbl.alp_data.clear();
    tbl.rg_digests.clear();
    rg_mmr_init(tbl.rg_mmr);
    tbl.shred_dirs.clear();
    tbl.shred_paths.clear();
    tbl.shred_present.clear();
    tbl.shred_nulls.clear();
    tbl.packed_bits.clear();
    tbl.ts_slab.clear();
    tbl.ngram_blooms.clear();
    tbl.i32s.clear();
    tbl.i64s.clear();
    tbl.u32s.clear();
    tbl.u64s.clear();
    tbl.f32s.clear();
    tbl.f64s.clear();
    tbl.bools.clear();
    tbl.decs.clear();
    tbl.str_offs.clear();
    tbl.str_data.clear();
    tbl.dict_offs.clear();
    tbl.dict_data.clear();
}

fn table_add_col(tbl: Table&, name: const u8[:], col_type: ColType, nullable: bool = false) {
    let off = tbl.name_pool.len;
    for b in name { tbl.name_pool.push(b); }
    tbl.schema.push(ColSpec {
        col_type: col_type,
        nullable: nullable,
        name_off: off,
        name_len: name.len,
    });
}

inline fn col_name(tbl: const Table&, ci: i64) -> const u8[:] {
    let sp = tbl.schema[ci];
    return tbl.name_pool[sp.name_off..sp.name_off + sp.name_len];
}

// Lookup column index by name (-1 if not found).
pure fn col_index(tbl: const Table&, name: const u8[:]) -> i64 {
    for i in 0..tbl.schema.len {
        let sp = tbl.schema[i];
        let nm = tbl.name_pool[sp.name_off..sp.name_off + sp.name_len];
        if nm.len == name.len && compare(nm, name) == 0 { return i; }
    }
    return -1;
}

inline fn chunk_at(tbl: const Table&, rg_i: i64, ci: i64) -> const ChunkMeta& {
    return tbl.chunks[rg_i * tbl.schema.len + ci];
}

pure fn valid_at(vwords: const u64[:], voff: i64, row: i64) -> bool {
    if voff < 0 { return true; }
    return ((vwords[voff + (row >> 6)] >> ((row & 63) as! u64)) & 1) != 0;
}

inline fn chunk_is_valid(tbl: const Table&, cm: const ChunkMeta&, row: i64) -> bool {
    return valid_at(tbl.valid_words[..], cm.valid_off, row);
}

inline fn str_get(tbl: const Table&, cm: const ChunkMeta&, row: i64) -> const u8[:] {
    if cm.codec == Codec.Dict {
        let code: i64 = tbl.u32s[cm.off + row];
        let s = cm.str_base + tbl.dict_offs[cm.dict_off + code];
        let e = cm.str_base + tbl.dict_offs[cm.dict_off + code + 1];
        return tbl.dict_data[s..e];
    }
    if cm.codec == Codec.FastLanesDict {
        let code: i64 = tbl.ts_slab[cm.off + row];
        let s = cm.str_base + tbl.dict_offs[cm.dict_off + code];
        let e = cm.str_base + tbl.dict_offs[cm.dict_off + code + 1];
        return tbl.dict_data[s..e];
    }
    let s = cm.str_base + tbl.str_offs[cm.off + row];
    let e = cm.str_base + tbl.str_offs[cm.off + row + 1];
    return tbl.str_data[s..e];
}

// Canonical codec-aware string row reader handling ALL string codecs (`Dict`, `FastLanesDict`, `Fsst`, `RawVarlen`, `Plain`).
inline fn str_get_scratch(tbl: const Table&, cm: const ChunkMeta&, row: i64, scratch: u8[>..]&) -> const u8[:] {
    if cm.codec == Codec.Fsst {
        if fsst_get_row(tbl, cm, row, scratch) { return scratch[..]; }
        scratch.clear();
        return scratch[..];
    }
    return str_get(tbl, cm, row);
}

inline fn dict_entry(tbl: const Table&, cm: const ChunkMeta&, code: i64) -> const u8[:] {
    let s = cm.str_base + tbl.dict_offs[cm.dict_off + code];
    let e = cm.str_base + tbl.dict_offs[cm.dict_off + code + 1];
    return tbl.dict_data[s..e];
}

fn init_chunk_meta(tbl: Table&, ct: ColType, n: i64, valid_mask: const u64[:], has_null: bool) -> ChunkMeta {
    assert(n >= 0 && n <= RG_ROWS);
    var cm = ChunkMeta { col_type: ct, codec: Codec.Plain, len: n, valid_off: -1, has_null: has_null };
    if has_null {
        cm.valid_off = tbl.valid_words.len;
        let nw = (n + 63) >> 6;
        for w in 0..nw { tbl.valid_words.push(if w < valid_mask.len { valid_mask[w] } else { 0 }); }
    }
    return cm;
}

fn push_rg_header(tbl: Table&, num_rows: i64) {
    assert(num_rows >= 0 && num_rows <= RG_ROWS);
    tbl.rg_rows.push(num_rows);
    tbl.total_rows += num_rows;
}

// ---- Chunk Appenders (compute NaN-safe totalOrder zone maps once at ingest) ----
fn append_i32_chunk(tbl: Table&, vals: const i32[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.I32, vals.len, valid_mask, has_null);
    cm.off = tbl.i32s.len;
    for i in 0..vals.len {
        tbl.i32s.push(vals[i]);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, i32_to_sortable_u64(vals[i])); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_u32_chunk(tbl: Table&, vals: const u32[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.U32, vals.len, valid_mask, has_null);
    cm.off = tbl.u32s.len;
    for i in 0..vals.len {
        tbl.u32s.push(vals[i]);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, vals[i]); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_i64_chunk(tbl: Table&, vals: const i64[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.I64, vals.len, valid_mask, has_null);
    cm.off = tbl.i64s.len;
    for i in 0..vals.len {
        tbl.i64s.push(vals[i]);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, i64_to_sortable_u64(vals[i])); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_u64_chunk(tbl: Table&, vals: const u64[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.U64, vals.len, valid_mask, has_null);
    cm.off = tbl.u64s.len;
    for i in 0..vals.len {
        tbl.u64s.push(vals[i]);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, vals[i]); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_f32_chunk(tbl: Table&, vals: const f32[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.F32, vals.len, valid_mask, has_null);
    cm.off = tbl.f32s.len;
    for i in 0..vals.len {
        let x = vals[i];
        tbl.f32s.push(x);
        if !chunk_is_valid(tbl, cm, i) { cm.zone.null_count += 1; }
        else if x != x { cm.zone.has_nan = true; }
        else { zone_update(cm.zone, f32_to_zone_u64(x)); }
    }
    tbl.chunks.push(cm);
}

fn append_f64_chunk(tbl: Table&, vals: const f64[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.F64, vals.len, valid_mask, has_null);
    cm.off = tbl.f64s.len;
    for i in 0..vals.len {
        let x = vals[i];
        tbl.f64s.push(x);
        if !chunk_is_valid(tbl, cm, i) { cm.zone.null_count += 1; }
        else if x != x { cm.zone.has_nan = true; }
        else { zone_update(cm.zone, f64_to_zone_u64(x)); }
    }
    tbl.chunks.push(cm);
}

// 1-copy Little-Endian raw-buffer chunk appenders (eliminates intermediate typed arrays on Arrow IPC ingest).
fn append_i32_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 4 { return false; }
    var cm = init_chunk_meta(tbl, ColType.I32, n, valid_mask, has_null);
    let base = tbl.i32s.len;
    cm.off = base;
    tbl.i32s.resize(base + n, 0);
    for i in 0..n {
        let v = load_le32(raw, i * 4) as! i32;
        tbl.i32s[base + i] = v;
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, i32_to_sortable_u64(v)); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_u32_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 4 { return false; }
    var cm = init_chunk_meta(tbl, ColType.U32, n, valid_mask, has_null);
    let base = tbl.u32s.len;
    cm.off = base;
    tbl.u32s.resize(base + n, 0);
    for i in 0..n {
        let v = load_le32(raw, i * 4) as! u32;
        tbl.u32s[base + i] = v;
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, v); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_i64_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 8 { return false; }
    var cm = init_chunk_meta(tbl, ColType.I64, n, valid_mask, has_null);
    let base = tbl.i64s.len;
    cm.off = base;
    tbl.i64s.resize(base + n, 0);
    for i in 0..n {
        let v = load_le64(raw, i * 8) as! i64;
        tbl.i64s[base + i] = v;
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, i64_to_sortable_u64(v)); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_u64_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 8 { return false; }
    var cm = init_chunk_meta(tbl, ColType.U64, n, valid_mask, has_null);
    let base = tbl.u64s.len;
    cm.off = base;
    tbl.u64s.resize(base + n, 0);
    for i in 0..n {
        let v = load_le64(raw, i * 8);
        tbl.u64s[base + i] = v;
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, v); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_f32_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 4 { return false; }
    var cm = init_chunk_meta(tbl, ColType.F32, n, valid_mask, has_null);
    let base = tbl.f32s.len;
    cm.off = base;
    tbl.f32s.resize(base + n, 0.0);
    for i in 0..n {
        let x = binary::f32_of_bits(load_le32(raw, i * 4) as! u32);
        tbl.f32s[base + i] = x;
        if !chunk_is_valid(tbl, cm, i) { cm.zone.null_count += 1; }
        else if x != x { cm.zone.has_nan = true; }
        else { zone_update(cm.zone, f32_to_zone_u64(x)); }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_f64_chunk_le(tbl: Table&, raw: const u8[:], n: i64, valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    if n < 0 || n > RG_ROWS || n > raw.len / 8 { return false; }
    var cm = init_chunk_meta(tbl, ColType.F64, n, valid_mask, has_null);
    let base = tbl.f64s.len;
    cm.off = base;
    tbl.f64s.resize(base + n, 0.0);
    for i in 0..n {
        let x = binary::f64_of_bits(load_le64(raw, i * 8));
        tbl.f64s[base + i] = x;
        if !chunk_is_valid(tbl, cm, i) { cm.zone.null_count += 1; }
        else if x != x { cm.zone.has_nan = true; }
        else { zone_update(cm.zone, f64_to_zone_u64(x)); }
    }
    tbl.chunks.push(cm);
    return true;
}

fn append_bool_chunk(tbl: Table&, vals: const u8[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.Bool, vals.len, valid_mask, has_null);
    cm.off = tbl.bools.len;
    for i in 0..vals.len {
        let b: u8 = if vals[i] != 0 { 1 } else { 0 };
        tbl.bools.push(b);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, b); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_dec128_chunk(tbl: Table&, vals: const U128[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.Dec128, vals.len, valid_mask, has_null);
    cm.off = tbl.decs.len;
    for i in 0..vals.len {
        tbl.decs.push(vals[i]);
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, vals[i].hi); }
        else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

// Appends string chunk via Adaptive Bounded Streaming Dict (auto-fallback to RawVarlen).
fn append_str_chunk(tbl: Table&, strs: const u8[:][:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.Str, strs.len, valid_mask, has_null);
    var pool = DictPool {};
    dict_pool_init(pool);
    var codes: u32[>..] = [];
    codes.resize(strs.len, 0);
    for i in 0..strs.len {
        if !chunk_is_valid(tbl, cm, i) {
            cm.zone.null_count += 1;
            continue;
        }
        cm.zone.non_null_count += 1;
        if !pool.bailed {
            let code = dict_intern(pool, strs[i]);
            if code >= 0 { codes[i] = code as! u32; }
        }
    }
    if !pool.bailed {
        cm.codec = Codec.Dict;
        cm.off = tbl.u32s.len;
        tbl.u32s.append(codes[..]);
        cm.dict_off = tbl.dict_offs.len;
        cm.dict_count = pool.dict_count;
        cm.str_base = tbl.dict_data.len;
        tbl.dict_offs.append(pool.dict_offs[..]);
        tbl.dict_data.append(pool.dict_data[..]);
        if cm.dict_count > 0 {
            var dkhs: u64[>..] = [];
            for di in 0..cm.dict_count {
                dkhs.push(dict_hash_bytes(dict_entry(tbl, cm, di)));
            }
            let fidx = tbl.dict_fuse_descs.len as! i32;
            if bits::bf8_append_slab(dkhs[..], tbl.dict_fuse_descs, tbl.dict_fuse_fp) {
                cm.fuse_idx = fidx;
            }
        }
    } else {
        cm.codec = Codec.RawVarlen;
        cm.off = tbl.str_offs.len;
        cm.str_base = tbl.str_data.len;
        var rel: u32 = 0;
        tbl.str_offs.push(0);
        var skhs: u64[>..] = [];
        let ng_off = tbl.ngram_blooms.len;
        cm.ngram_idx = (ng_off / 32) as! i32;
        tbl.ngram_blooms.resize(ng_off + 32, 0);
        for i in 0..strs.len {
            if chunk_is_valid(tbl, cm, i) {
                tbl.str_data.append(strs[i]);
                rel += strs[i].len as! u32;
                skhs.push(dict_hash_bytes(strs[i]));
                ngrambf_add_str(tbl.ngram_blooms[ng_off..ng_off + 32], strs[i]);
            }
            tbl.str_offs.push(rel);
        }
        if skhs.len > 0 {
            let fidx = tbl.dict_fuse_descs.len as! i32;
            if bits::bf8_append_slab(skhs[..], tbl.dict_fuse_descs, tbl.dict_fuse_fp) {
                cm.fuse_idx = fidx;
            }
        }
    }
    tbl.chunks.push(cm);
}

// Registers a shared RG-level dictionary + `BinaryFuse8` ONCE in `tbl` so all 2,048-row morsels
// in a multi-morsel Parquet RG share `(dict_off, dict_count, str_base, fuse_idx)` with 0 re-hashing!
fn register_shared_dict(tbl: Table&, d_offs: const u32[:], d_data: const u8[:]) -> i64, i64, i64, i32 {
    assert(d_offs.len >= 1);
    let dict_off = tbl.dict_offs.len;
    let dict_count = d_offs.len - 1;
    let str_base = tbl.dict_data.len;
    tbl.dict_offs.append(d_offs);
    tbl.dict_data.append(d_data);
    var fuse_idx: i32 = -1;
    if dict_count > 0 {
        var dkhs: u64[>..] = [];
        for di in 0..dict_count {
            let s = str_base + tbl.dict_offs[dict_off + di];
            let e = str_base + tbl.dict_offs[dict_off + di + 1];
            dkhs.push(dict_hash_bytes(tbl.dict_data[s..e]));
        }
        let fidx = tbl.dict_fuse_descs.len as! i32;
        if bits::bf8_append_slab(dkhs[..], tbl.dict_fuse_descs, tbl.dict_fuse_fp) {
            fuse_idx = fidx;
        }
    }
    return dict_off, dict_count, str_base, fuse_idx;
}

fn append_dict_str_chunk_shared(tbl: Table&, codes: const u32[:],
                                dict_off: i64, dict_count: i64, str_base: i64, fuse_idx: i32,
                                valid_mask: const u64[:], has_null: bool) {
    var cm = init_chunk_meta(tbl, ColType.Str, codes.len, valid_mask, has_null);
    cm.codec = Codec.Dict;
    cm.off = tbl.u32s.len;
    tbl.u32s.append(codes);
    if !has_null {
        cm.zone.non_null_count = codes.len;
    } else {
        for i in 0..codes.len {
            if chunk_is_valid(tbl, cm, i) { cm.zone.non_null_count += 1; }
            else { cm.zone.null_count += 1; }
        }
    }
    cm.dict_off = dict_off;
    cm.dict_count = dict_count;
    cm.str_base = str_base;
    cm.fuse_idx = fuse_idx;
    tbl.chunks.push(cm);
}

fn append_dict_fastlanes_u8_chunk_shared(tbl: Table&, codes_u8: const u8[:],
                                         dict_off: i64, dict_count: i64, str_base: i64, fuse_idx: i32,
                                         valid_mask: const u64[:], has_null: bool) {
    assert(dict_count >= 0 && dict_count <= 256);
    var cm = init_chunk_meta(tbl, ColType.Str, codes_u8.len, valid_mask, has_null);
    cm.codec = Codec.FastLanesDict;
    cm.off = tbl.ts_slab.len;
    tbl.ts_slab.append(codes_u8);
    if !has_null {
        for b in codes_u8 { zone_update(cm.zone, b); }
    } else {
        for i in 0..codes_u8.len {
            if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, codes_u8[i]); }
            else { cm.zone.null_count += 1; }
        }
    }
    cm.dict_off = dict_off;
    cm.dict_count = dict_count;
    cm.str_base = str_base;
    cm.fuse_idx = fuse_idx;
    tbl.chunks.push(cm);
}

// Direct Dict append (zero re-hashing when loading Parquet RLE_DICTIONARY pages!).
fn append_dict_str_chunk(tbl: Table&, codes: const u32[:], d_offs: const u32[:], d_data: const u8[:],
                         valid_mask: const u64[:], has_null: bool) {
    let doff, dcnt, sbase, fidx = register_shared_dict(tbl, d_offs, d_data);
    append_dict_str_chunk_shared(tbl, codes, doff, dcnt, sbase, fidx, valid_mask, has_null);
}

// ---- 95/5 Auto-Chunking Column Appenders (handles ANY length, including > 2,048 rows!) ----
fn prepare_auto_col(tbl: Table&, name: const u8[:], ct: ColType, n: i64) -> i64, bool {
    if n < 0 || col_index(tbl, name) >= 0 { return 0, false; }
    let old_ncols = tbl.schema.len;
    if old_ncols == 0 {
        if tbl.rg_rows.len != 0 || tbl.chunks.len != 0 { return 0, false; }
        var off: i64 = 0;
        while off < n {
            let take = min(RG_ROWS, n - off);
            push_rg_header(tbl, take);
            off += take;
        }
    } else {
        if n != tbl.total_rows || tbl.chunks.len != tbl.rg_rows.len * old_ncols { return 0, false; }
    }
    table_add_col(tbl, name, ct, false);
    return old_ncols, true;
}

// Z3-proved re-stride index bijection for appending a column to a `(nrg x old_ncols)` chunk grid.
pure fn restride_chunk_idx(rg: i64, ci: i64, old_ncols: i64, nrg: i64) -> i64
    requires 0 <= rg && rg < nrg && 0 <= ci && ci <= old_ncols && 0 <= old_ncols && old_ncols <= 1024 && nrg <= 1024
    ensures result >= 0 && result < nrg * (old_ncols + 1)
{
    return rg * (old_ncols + 1) + ci;
}

fn restride_appended_col(tbl: Table&, old_ncols: i64) {
    let nrg = tbl.rg_rows.len;
    if old_ncols == 0 || nrg == 0 { return; }
    let new_base = nrg * old_ncols;
    var re: ChunkMeta[>..] = [];
    for rg in 0..nrg {
        for ci in 0..old_ncols { re.push(tbl.chunks[rg * old_ncols + ci]); }
        re.push(tbl.chunks[new_base + rg]);
    }
    tbl.chunks.clear();
    for c in re { tbl.chunks.push(c); }
}

fn append_col_i32(tbl: Table&, name: const u8[:], vals: const i32[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.I32, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_i32_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_u32(tbl: Table&, name: const u8[:], vals: const u32[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.U32, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_u32_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_i64(tbl: Table&, name: const u8[:], vals: const i64[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.I64, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_i64_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_u64(tbl: Table&, name: const u8[:], vals: const u64[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.U64, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_u64_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_f32(tbl: Table&, name: const u8[:], vals: const f32[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.F32, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_f32_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_f64(tbl: Table&, name: const u8[:], vals: const f64[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.F64, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_f64_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_bool(tbl: Table&, name: const u8[:], vals: const u8[:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.Bool, vals.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_bool_chunk(tbl, vals[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

fn append_col_str(tbl: Table&, name: const u8[:], strs: const u8[:][:]) -> bool {
    let old_ncols, ok = prepare_auto_col(tbl, name, ColType.Str, strs.len);
    if !ok { return false; }
    var off: i64 = 0;
    for rgn in tbl.rg_rows {
        append_str_chunk(tbl, strs[off..off + rgn]);
        off += rgn;
    }
    restride_appended_col(tbl, old_ncols);
    return true;
}

inline fn sel_mask_valid(m: SelMask&, tbl: const Table&, cm: const ChunkMeta&) {
    if cm.has_null {
        let nw = (cm.len + 63) >> 6;
        for w in 0..nw { m.words[w] &= tbl.valid_words[cm.valid_off + w]; }
    }
}

// ---- Tier B AVX2/SWAR Predicate Filters -> 2,048-bit SelMask ----
simd fn filter_gt_u32(tbl: const Table&, cm: const ChunkMeta&, thresh: u32) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if !zone_may_match_gt(cm.zone, thresh) { return m; }
    let vals = tbl.u32s[cm.off..cm.off + cm.len];
    let n = cm.len;
    let vt = vsimd::splat_u32x8(thresh);
    var i: i64 = 0;
    while i + 8 <= n {
        let v = vsimd::load_u32x8(vals, i);
        let b8 = vsimd::movemask_u32x8(vsimd::cmpgt_u32x8(v, vt)) as u64;
        m.words[i >> 6] |= b8 << ((i & 63) as! u64);
        i += 8;
    }
    while i < n {
        if vals[i] > thresh { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        i += 1;
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

// CP-200 (`S3a`): Direct branchless AVX2 value-compacting filter (`cmpgt_u32x8 + permd + COMPACT_LUT_8`, `0` `pextq`).
fn filter_gt_compact_u32(tbl: const Table&, cm: const ChunkMeta&, thresh: u32, out_vals: u32[>..]&) -> i64 {
    if !zone_may_match_gt(cm.zone, thresh) || cm.len <= 0 { return 0; }
    if cm.has_null && cm.valid_off >= 0 {
        let base = out_vals.len;
        let vals = tbl.u32s[cm.off..cm.off + cm.len];
        for i in 0..cm.len {
            let vw = tbl.valid_words[cm.valid_off + (i >> 6)];
            let is_valid = ((vw >> ((i & 63) as! u64)) & 1) != 0;
            if is_valid && vals[i] > thresh { out_vals.push(vals[i]); }
        }
        return out_vals.len - base;
    }
    return vsimd::filter_gt_compact_u32(tbl.u32s[cm.off..cm.off + cm.len], thresh, out_vals);
}

simd fn filter_eq_u32(tbl: const Table&, cm: const ChunkMeta&, target: u32) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if !zone_may_match_eq(cm.zone, target) { return m; }
    let vals = tbl.u32s[cm.off..cm.off + cm.len];
    let n = cm.len;
    let vt = vsimd::splat_u32x8(target);
    var i: i64 = 0;
    while i + 8 <= n {
        let v = vsimd::load_u32x8(vals, i);
        let b8 = vsimd::movemask_u32x8(vsimd::cmpeq_u32x8(v, vt)) as u64;
        m.words[i >> 6] |= b8 << ((i & 63) as! u64);
        i += 8;
    }
    while i < n {
        if vals[i] == target { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        i += 1;
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

simd fn filter_gt_f32(tbl: const Table&, cm: const ChunkMeta&, thresh: f32) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if thresh != thresh { return m; }
    if !zone_may_match_gt(cm.zone, f32_to_zone_u64(thresh)) { return m; }
    let vals = tbl.f32s[cm.off..cm.off + cm.len];
    let n = cm.len;
    let vt = vsimd::splat_f32x8(thresh);
    var i: i64 = 0;
    while i + 8 <= n {
        let v = vsimd::load_f32x8(vals, i);
        let b8 = vsimd::movemask_f32x8(vsimd::cmplt_f32x8(vt, v)) as u64;
        m.words[i >> 6] |= b8 << ((i & 63) as! u64);
        i += 8;
    }
    while i < n {
        if vals[i] > thresh { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        i += 1;
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

simd fn filter_gt_f64(tbl: const Table&, cm: const ChunkMeta&, thresh: f64) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if thresh != thresh { return m; }
    if !zone_may_match_gt(cm.zone, f64_to_zone_u64(thresh)) { return m; }
    let vals = tbl.f64s[cm.off..cm.off + cm.len];
    let n = cm.len;
    let vt = vsimd::splat_f64x4(thresh);
    var i: i64 = 0;
    while i + 4 <= n {
        let v = vsimd::load_f64x4(vals, i);
        let b4 = vsimd::movemask_f64x4(vsimd::cmplt_f64x4(vt, v)) as u64;
        m.words[i >> 6] |= b4 << ((i & 63) as! u64);
        i += 4;
    }
    while i < n {
        if vals[i] > thresh { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        i += 1;
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

simd fn filter_eq_f64(tbl: const Table&, cm: const ChunkMeta&, target: f64) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if target != target { return m; }
    if !zone_may_match_eq(cm.zone, f64_to_zone_u64(target)) { return m; }
    let vals = tbl.f64s[cm.off..cm.off + cm.len];
    let n = cm.len;
    let vt = vsimd::splat_f64x4(target);
    var i: i64 = 0;
    while i + 4 <= n {
        let v = vsimd::load_f64x4(vals, i);
        let b4 = vsimd::movemask_f64x4(vsimd::cmpeq_f64x4(v, vt)) as u64;
        m.words[i >> 6] |= b4 << ((i & 63) as! u64);
        i += 4;
    }
    while i < n {
        if vals[i] == target { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        i += 1;
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

simd fn filter_str_eq(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:]) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 { return m; }
    // Stage 43C: O(1) 3-probe `bits::BinaryFuse8` negative-lookup RG prune!
    if cm.fuse_idx >= 0 && cm.fuse_idx < tbl.dict_fuse_descs.len {
        if !bits::bf8_slab_contains(tbl.dict_fuse_descs[cm.fuse_idx], tbl.dict_fuse_fp[..], dict_hash_bytes(needle)) {
            return m;
        }
    }
    if cm.codec == Codec.Dict {
        var found: i64 = -1;
        for d in 0..cm.dict_count {
            let sv = dict_entry(tbl, cm, d);
            if sv.len == needle.len && compare(sv, needle) == 0 { found = d; break; }
        }
        if found < 0 { return m; }
        let codes = tbl.u32s[cm.off..cm.off + cm.len];
        let vt = vsimd::splat_u32x8(found as! u32);
        var i: i64 = 0;
        while i + 8 <= cm.len {
            let v = vsimd::load_u32x8(codes, i);
            let b8 = vsimd::movemask_u32x8(vsimd::cmpeq_u32x8(v, vt)) as u64;
            m.words[i >> 6] |= b8 << ((i & 63) as! u64);
            i += 8;
        }
        while i < cm.len {
            if codes[i] == (found as! u32) { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            i += 1;
        }
    } else if cm.codec == Codec.FastLanesDict {
        var found: i64 = -1;
        for d in 0..cm.dict_count {
            let sv = dict_entry(tbl, cm, d);
            if sv.len == needle.len && compare(sv, needle) == 0 { found = d; break; }
        }
        if found < 0 { return m; }
        let codes = tbl.ts_slab[cm.off..cm.off + cm.len];
        let vt = vsimd::splat_u8x32(found as! u8);
        var i: i64 = 0;
        while i + 32 <= cm.len {
            let b32 = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(vsimd::load_u8x32(codes, i), vt)) as u64;
            m.words[i >> 6] |= b32 << ((i & 63) as! u64);
            i += 32;
        }
        while i < cm.len {
            if codes[i] == (found as! u8) { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            i += 1;
        }
    } else if cm.codec == Codec.Fsst {
        return filter_str_fsst_eq(tbl, cm, needle);
    } else {
        for i in 0..cm.len {
            if chunk_is_valid(tbl, cm, i) {
                let s = str_get(tbl, cm, i);
                if s.len == needle.len && compare(s, needle) == 0 {
                    m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
                }
            }
        }
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

// Shared 512 B stack `u64[64]` dictionary-code bitmask scanner (0 heap allocs for `dict_count <= 4096`;
// single-hit delegates directly to AVX2 `vsimd::cmpeq_u32x8`!).
simd fn scan_dict_bitmask(codes: const u32[:], dict_count: i64, mask: const u64[:],
                          hit_count: i64, single_code: u32, m: SelMask&) {
    let n = codes.len;
    let max_c = min(dict_count, mask.len * 64);
    if n <= 0 || n > RG_ROWS || max_c <= 0 { return; }
    if hit_count == 1 {
        let target = vsimd::splat_u32x8(single_code);
        var i: i64 = 0;
        while i + 8 <= n {
            let eq = vsimd::cmpeq_u32x8(vsimd::load_u32x8(codes, i), target);
            let bm = vsimd::movemask_u32x8(eq) as u64;
            if bm != 0 { m.words[i >> 6] |= bm << ((i & 63) as! u64); }
            i += 8;
        }
        while i < n {
            if codes[i] == single_code { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            i += 1;
        }
        return;
    }
    if max_c <= 64 {
        let w0 = mask[0];
        for i in 0..n {
            let c: i64 = codes[i];
            if c < max_c && ((w0 >> (c as! u64)) & 1) != 0 {
                m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
            }
        }
        return;
    }
    for i in 0..n {
        let c: i64 = codes[i];
        if c < max_c && ((mask[c >> 6] >> ((c & 63) as! u64)) & 1) != 0 {
            m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
        }
    }
}

// FastLanes `u8` dictionary-code bitmask scanner (32 lanes/iter AVX2 `vsimd::cmpeq_u8x32` on single hit!).
simd fn scan_dict_u8_bitmask(codes: const u8[:], dict_count: i64, mask: const u64[:],
                             hit_count: i64, single_code: u8, m: SelMask&) {
    let n = codes.len;
    let max_c = min(dict_count, mask.len * 64);
    if n <= 0 || n > RG_ROWS || max_c <= 0 { return; }
    if hit_count == 1 {
        let target = vsimd::splat_u8x32(single_code);
        var i: i64 = 0;
        while i + 32 <= n {
            let bm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(vsimd::load_u8x32(codes, i), target)) as u64;
            if bm != 0 { m.words[i >> 6] |= bm << ((i & 63) as! u64); }
            i += 32;
        }
        while i < n {
            if codes[i] == single_code { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
            i += 1;
        }
        return;
    }
    for i in 0..n {
        let c: i64 = codes[i];
        if c < max_c && ((mask[c >> 6] >> ((c & 63) as! u64)) & 1) != 0 {
            m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
        }
    }
}

// Frequency score for hoisting the 2 rarest anchor bytes of `needle` (lower = rarer).
pure fn byte_rarity_rank(b: u8) -> i64 {
    if b == 32 || b == 101 || b == 116 || b == 97 || b == 111 || b == 105 || b == 110 || b == 115 || b == 114 { return 9; } // space, e,t,a,o,i,n,s,r
    if b == 47 || b == 46 || b == 45 || b == 95 || b == 104 || b == 108 || b == 99 || b == 100 { return 7; } // /.-_hlcd
    if b >= 48 && b <= 57 { return 5; } // digits
    if b >= 97 && b <= 122 { return 4; } // other lowercase
    if b >= 65 && b <= 90 { return 3; } // uppercase
    return 1; // rare punctuation / high bytes
}

pure fn pick_rare_pair(needle: const u8[:]) -> i64, i64 {
    if needle.len <= 1 { return 0, 0; }
    var p0: i64 = 0;
    var r0: i64 = byte_rarity_rank(needle[0]);
    for i in 1..needle.len {
        let ri = byte_rarity_rank(needle[i]);
        if ri < r0 { r0 = ri; p0 = i; }
    }
    var p1: i64 = if p0 == 0 { needle.len - 1 } else { 0 };
    var r1: i64 = byte_rarity_rank(needle[p1]);
    var best_dist: i64 = if p1 > p0 { p1 - p0 } else { p0 - p1 };
    for i in 0..needle.len {
        if i == p0 { continue; }
        let ri = byte_rarity_rank(needle[i]);
        let d = if i > p0 { i - p0 } else { p0 - i };
        if ri < r1 || (ri == r1 && needle[i] != needle[p0] && needle[p1] == needle[p0]) ||
           (ri == r1 && (needle[i] != needle[p0]) == (needle[p1] != needle[p0]) && d > best_dist) {
            r1 = ri; p1 = i; best_dist = d;
        }
    }
    return p0, p1;
}

// Hoisted 2-byte rare-pair AVX2 substring search (`EXP-ZD3`: 1.39x Win11 / 8.61x vs memmem Zen 2).
simd fn str_contains_avx2_2b(sv: const u8[:], needle: const u8[:],
                             p0: i64, p1: i64, v0: vsimd::u8x32, v1: vsimd::u8x32, b0: u8, b1: u8) -> bool {
    let nlen = needle.len;
    if nlen == 0 { return true; }
    if sv.len < nlen { return false; }
    let lim = sv.len - nlen + 1;
    var pos: i64 = 0;
    while pos + 32 <= lim {
        let eq0 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(sv, pos + p0), v0);
        let eq1 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(sv, pos + p1), v1);
        var bm = vsimd::movemask_u8x32(vsimd::and_u8x32(eq0, eq1));
        while bm != 0 {
            let bit = ctz(bm);
            bm &= bm - 1;
            let cand = pos + bit;
            if nlen <= 2 || compare(sv[cand..cand + nlen], needle) == 0 { return true; }
        }
        pos += 32;
    }
    while pos < lim {
        if sv[pos + p0] == b0 && sv[pos + p1] == b1 {
            if nlen <= 2 || compare(sv[pos..pos + nlen], needle) == 0 { return true; }
        }
        pos += 1;
    }
    return false;
}

// Locate the row owning byte offset `cand` inside a monotonic `RawVarlen`/`Plain` string slab.
pure fn slab_row_for_pos(str_offs: const u32[:], cm_off: i64, cm_len: i64,
                         off0: i64, cur_row: i64, cand: i64) -> i64 {
    var r = cur_row;
    if r < cm_len && str_offs[cm_off + r + 1] - off0 > cand { return r; }
    r += 1;
    if r < cm_len && str_offs[cm_off + r + 1] - off0 > cand { return r; }
    var lo = r;
    var hi = cm_len - 1;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if str_offs[cm_off + mid + 1] - off0 <= cand { lo = mid + 1; }
        else { hi = mid; }
    }
    return lo;
}

// Clean-room contiguous RG-slab 2-byte rare-pair AVX2 prefilter for `RawVarlen`/`Plain` strings.
// Strictly rejects cross-row matches (`cand + needle.len <= row_end`).
simd fn scan_raw_slab_contains(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:],
                               p0: i64, p1: i64, v0: vsimd::u8x32, v1: vsimd::u8x32,
                               b0: u8, b1: u8, m: SelMask&) -> bool {
    let nlen = needle.len;
    if nlen <= 0 || p0 < 0 || p1 < 0 || p0 >= nlen || p1 >= nlen { return false; }
    if cm.len <= 0 || cm.len > RG_ROWS || cm.off < 0 || cm.off + cm.len >= tbl.str_offs.len { return false; }
    let off0 = tbl.str_offs[cm.off] as i64;
    let off_end = tbl.str_offs[cm.off + cm.len] as i64;
    if off_end < off0 || cm.str_base < 0 || cm.str_base + off_end > tbl.str_data.len { return false; }
    let slab = tbl.str_data[cm.str_base + off0..cm.str_base + off_end];
    if slab.len < nlen { return true; }
    let lim = slab.len - nlen + 1;
    var pos: i64 = 0;
    var row: i64 = 0;
    while pos + 32 <= lim {
        let eq0 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(slab, pos + p0), v0);
        let eq1 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(slab, pos + p1), v1);
        var bm = vsimd::movemask_u8x32(vsimd::and_u8x32(eq0, eq1));
        while bm != 0 {
            let bit = ctz(bm);
            bm &= bm - 1;
            let cand = pos + bit;
            row = slab_row_for_pos(tbl.str_offs[..], cm.off, cm.len, off0, row, cand);
            let wbit = (1 as u64) << ((row & 63) as! u64);
            if (m.words[row >> 6] & wbit) != 0 { continue; }
            let row_end = tbl.str_offs[cm.off + row + 1] - off0;
            if cand + nlen <= row_end && (nlen <= 2 || compare(slab[cand..cand + nlen], needle) == 0)
               && chunk_is_valid(tbl, cm, row) {
                m.words[row >> 6] |= wbit;
            }
        }
        pos += 32;
    }
    while pos < lim {
        if slab[pos + p0] == b0 && slab[pos + p1] == b1 {
            row = slab_row_for_pos(tbl.str_offs[..], cm.off, cm.len, off0, row, pos);
            let wbit = (1 as u64) << ((row & 63) as! u64);
            if (m.words[row >> 6] & wbit) == 0 {
                let row_end = tbl.str_offs[cm.off + row + 1] - off0;
                if pos + nlen <= row_end && (nlen <= 2 || compare(slab[pos..pos + nlen], needle) == 0)
                   && chunk_is_valid(tbl, cm, row) {
                    m.words[row >> 6] |= wbit;
                }
            }
        }
        pos += 1;
    }
    return true;
}

// Clean-room contiguous RG-slab `PrefixLit` AVX2 prefilter for `filter_str_regex` on `RawVarlen`/`Plain`.
simd fn scan_raw_slab_regex_prefix(tbl: const Table&, cm: const ChunkMeta&,
                                   re: const regex::Regex&, m: SelMask&) -> bool {
    if re.nullable || re.skip != regex::Skip.PrefixLit || re.prefix_lit.len < 2 { return false; }
    if cm.len <= 0 || cm.len > RG_ROWS || cm.off < 0 || cm.off + cm.len >= tbl.str_offs.len { return false; }
    let off0 = tbl.str_offs[cm.off] as i64;
    let off_end = tbl.str_offs[cm.off + cm.len] as i64;
    if off_end < off0 || cm.str_base < 0 || cm.str_base + off_end > tbl.str_data.len { return false; }
    let slab = tbl.str_data[cm.str_base + off0..cm.str_base + off_end];
    let lit = re.prefix_lit[..];
    let llen = lit.len;
    if slab.len < llen { return true; }
    let p0, p1 = pick_rare_pair(lit);
    let b0 = lit[p0];
    let b1 = lit[p1];
    let v0 = vsimd::splat_u8x32(b0);
    let v1 = vsimd::splat_u8x32(b1);
    let lim = slab.len - llen + 1;
    var pos: i64 = 0;
    var row: i64 = 0;
    var last_checked: i64 = -1;
    while pos + 32 <= lim {
        let eq0 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(slab, pos + p0), v0);
        let eq1 = vsimd::cmpeq_u8x32(vsimd::load_u8x32(slab, pos + p1), v1);
        var bm = vsimd::movemask_u8x32(vsimd::and_u8x32(eq0, eq1));
        while bm != 0 {
            let bit = ctz(bm);
            bm &= bm - 1;
            let cand = pos + bit;
            row = slab_row_for_pos(tbl.str_offs[..], cm.off, cm.len, off0, row, cand);
            if row == last_checked { continue; }
            let row_start = tbl.str_offs[cm.off + row] - off0;
            let row_end = tbl.str_offs[cm.off + row + 1] - off0;
            if cand + llen <= row_end && (llen <= 2 || compare(slab[cand..cand + llen], lit) == 0) {
                last_checked = row;
                if chunk_is_valid(tbl, cm, row) && regex::matches(re, slab[row_start..row_end]) {
                    m.words[row >> 6] |= (1 as u64) << ((row & 63) as! u64);
                }
            }
        }
        pos += 32;
    }
    while pos < lim {
        if slab[pos + p0] == b0 && slab[pos + p1] == b1 {
            row = slab_row_for_pos(tbl.str_offs[..], cm.off, cm.len, off0, row, pos);
            if row != last_checked {
                let row_start = tbl.str_offs[cm.off + row] - off0;
                let row_end = tbl.str_offs[cm.off + row + 1] - off0;
                if pos + llen <= row_end && (llen <= 2 || compare(slab[pos..pos + llen], lit) == 0) {
                    last_checked = row;
                    if chunk_is_valid(tbl, cm, row) && regex::matches(re, slab[row_start..row_end]) {
                        m.words[row >> 6] |= (1 as u64) << ((row & 63) as! u64);
                    }
                }
            }
        }
        pos += 1;
    }
    return true;
}

fn filter_str_contains(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:]) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 { return m; }
    if needle.len == 0 {
        m = sel_all(cm.len);
        sel_mask_valid(m, tbl, cm);
        return m;
    }
    if !chunk_ngram_may_contain(tbl, cm, needle) { return m; }
    let p0, p1 = pick_rare_pair(needle);
    let b0 = needle[p0];
    let b1 = needle[p1];
    let v0 = vsimd::splat_u8x32(b0);
    let v1 = vsimd::splat_u8x32(b1);
    if cm.codec == Codec.Dict && cm.dict_count <= DICT_MAX_CAP {
        var bmask: u64[64] = [0; 64];
        var hit_cnt: i64 = 0;
        var single_code: u32 = 0;
        for d in 0..cm.dict_count {
            if str_contains_avx2_2b(dict_entry(tbl, cm, d), needle, p0, p1, v0, v1, b0, b1) {
                bmask[d >> 6] |= (1 as u64) << ((d & 63) as! u64);
                hit_cnt += 1;
                single_code = d as! u32;
            }
        }
        if hit_cnt == 0 { return m; }
        scan_dict_bitmask(tbl.u32s[cm.off..cm.off + cm.len], cm.dict_count, bmask[..], hit_cnt, single_code, m);
    } else if cm.codec == Codec.FastLanesDict {
        var bmask: u64[4] = [0; 4];
        var hit_cnt: i64 = 0;
        var single_code: u8 = 0;
        let nd = min(cm.dict_count, 256);
        for d in 0..nd {
            if str_contains_avx2_2b(dict_entry(tbl, cm, d), needle, p0, p1, v0, v1, b0, b1) {
                bmask[d >> 6] |= (1 as u64) << ((d & 63) as! u64);
                hit_cnt += 1;
                single_code = d as! u8;
            }
        }
        if hit_cnt == 0 { return m; }
        scan_dict_u8_bitmask(tbl.ts_slab[cm.off..cm.off + cm.len], nd, bmask[..], hit_cnt, single_code, m);
    } else if cm.codec == Codec.Dict {
        var hit: u8[>..] = [];
        hit.resize(cm.dict_count, 0);
        var any_hit = false;
        for d in 0..cm.dict_count {
            if str_contains_avx2_2b(dict_entry(tbl, cm, d), needle, p0, p1, v0, v1, b0, b1) { hit[d] = 1; any_hit = true; }
        }
        if !any_hit { return m; }
        for i in 0..cm.len {
            let code: i64 = tbl.u32s[cm.off + i];
            if code < cm.dict_count && hit[code] != 0 { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        }
    } else if cm.codec == Codec.Fsst {
        if cm.dict_off >= 0 && cm.dict_off < tbl.fsst_tables.len {
            var scratch: u8[>..] = [];
            for i in 0..cm.len {
                if !chunk_is_valid(tbl, cm, i) { continue; }
                let s = cm.str_base + tbl.str_offs[cm.off + i];
                let e = cm.str_base + tbl.str_offs[cm.off + i + 1];
                let clen = e - s;
                if clen > 134217728 { continue; }
                let need = clen * 8 + 8;
                if scratch.len < need { scratch.resize(need, 0); }
                let wpos = fsst_decompress_into(tbl.fsst_tables[cm.dict_off], tbl.str_data[s..e], scratch[..], 0);
                if wpos >= 0 && str_contains_avx2_2b(scratch[0..wpos], needle, p0, p1, v0, v1, b0, b1) {
                    m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
                }
            }
        }
    } else {
        if !((cm.codec == Codec.RawVarlen || cm.codec == Codec.Plain)
             && scan_raw_slab_contains(tbl, cm, needle, p0, p1, v0, v1, b0, b1, m)) {
            for i in 0..cm.len {
                if chunk_is_valid(tbl, cm, i) {
                    let sv = str_get(tbl, cm, i);
                    if str_contains_avx2_2b(sv, needle, p0, p1, v0, v1, b0, b1) {
                        m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
                    }
                }
            }
        }
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

fn filter_str_regex(tbl: const Table&, cm: const ChunkMeta&, re: const regex::Regex&) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 { return m; }
    if cm.codec == Codec.Dict && cm.dict_count <= DICT_MAX_CAP {
        var bmask: u64[64] = [0; 64];
        var hit_cnt: i64 = 0;
        var single_code: u32 = 0;
        for d in 0..cm.dict_count {
            if regex::matches(re, dict_entry(tbl, cm, d)) {
                bmask[d >> 6] |= (1 as u64) << ((d & 63) as! u64);
                hit_cnt += 1;
                single_code = d as! u32;
            }
        }
        if hit_cnt == 0 { return m; }
        scan_dict_bitmask(tbl.u32s[cm.off..cm.off + cm.len], cm.dict_count, bmask[..], hit_cnt, single_code, m);
    } else if cm.codec == Codec.FastLanesDict {
        var bmask: u64[4] = [0; 4];
        var hit_cnt: i64 = 0;
        var single_code: u8 = 0;
        let nd = min(cm.dict_count, 256);
        for d in 0..nd {
            if regex::matches(re, dict_entry(tbl, cm, d)) {
                bmask[d >> 6] |= (1 as u64) << ((d & 63) as! u64);
                hit_cnt += 1;
                single_code = d as! u8;
            }
        }
        if hit_cnt == 0 { return m; }
        scan_dict_u8_bitmask(tbl.ts_slab[cm.off..cm.off + cm.len], nd, bmask[..], hit_cnt, single_code, m);
    } else if cm.codec == Codec.Dict {
        var hit: u8[>..] = [];
        hit.resize(cm.dict_count, 0);
        var any_hit = false;
        for d in 0..cm.dict_count {
            if regex::matches(re, dict_entry(tbl, cm, d)) { hit[d] = 1; any_hit = true; }
        }
        if !any_hit { return m; }
        for i in 0..cm.len {
            let code: i64 = tbl.u32s[cm.off + i];
            if code < cm.dict_count && hit[code] != 0 { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        }
    } else if cm.codec == Codec.Fsst {
        if cm.dict_off >= 0 && cm.dict_off < tbl.fsst_tables.len {
            var scratch: u8[>..] = [];
            for i in 0..cm.len {
                if !chunk_is_valid(tbl, cm, i) { continue; }
                let s = cm.str_base + tbl.str_offs[cm.off + i];
                let e = cm.str_base + tbl.str_offs[cm.off + i + 1];
                let clen = e - s;
                if clen > 134217728 { continue; }
                let need = clen * 8 + 8;
                if scratch.len < need { scratch.resize(need, 0); }
                let wpos = fsst_decompress_into(tbl.fsst_tables[cm.dict_off], tbl.str_data[s..e], scratch[..], 0);
                if wpos >= 0 && regex::matches(re, scratch[0..wpos]) {
                    m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
                }
            }
        }
    } else {
        if !((cm.codec == Codec.RawVarlen || cm.codec == Codec.Plain)
             && scan_raw_slab_regex_prefix(tbl, cm, re, m)) {
            for i in 0..cm.len {
                if chunk_is_valid(tbl, cm, i) && regex::matches(re, str_get(tbl, cm, i)) {
                    m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
                }
            }
        }
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

// Direct compressed-domain Dictionary-Code GroupBy (0 string decompression; aggregates directly on `dict_code`!).
fn filter_dict_groupby_f64(tbl: const Table&, str_cm: const ChunkMeta&, val_cm: const ChunkMeta&,
                           pred_cm: const ChunkMeta&, thresh: f32,
                           out_sums: f64[>..]&, out_counts: i64[>..]&) -> bool {
    out_sums.clear();
    out_counts.clear();
    if str_cm.codec != Codec.Dict || str_cm.dict_count <= 0 { return false; }
    if val_cm.col_type != ColType.F64 || val_cm.codec != Codec.Plain { return false; }
    if pred_cm.col_type != ColType.F32 || pred_cm.codec != Codec.Plain { return false; }
    let n = str_cm.len;
    if n < 0 || val_cm.len != n || pred_cm.len != n { return false; }
    if str_cm.off < 0 || str_cm.off > tbl.u32s.len - n ||
       val_cm.off < 0 || val_cm.off > tbl.f64s.len - n ||
       pred_cm.off < 0 || pred_cm.off > tbl.f32s.len - n {
        return false;
    }
    out_sums.resize(str_cm.dict_count, 0.0);
    out_counts.resize(str_cm.dict_count, 0);
    if n == 0 || thresh != thresh { return true; }
    if !zone_may_match_gt(pred_cm.zone, f32_to_zone_u64(thresh)) { return true; }
    let check_null = str_cm.has_null || val_cm.has_null || pred_cm.has_null;
    for r in 0..n {
        if check_null && (!chunk_is_valid(tbl, str_cm, r) ||
                          !chunk_is_valid(tbl, val_cm, r) ||
                          !chunk_is_valid(tbl, pred_cm, r)) {
            continue;
        }
        if tbl.f32s[pred_cm.off + r] > thresh {
            let code: i64 = tbl.u32s[str_cm.off + r];
            if code >= 0 && code < str_cm.dict_count {
                out_sums[code] += tbl.f64s[val_cm.off + r];
                out_counts[code] += 1;
            }
        }
    }
    return true;
}

// Track 37C-Perf-3: Branchless AVX2 `fma_f32x8` & `fma_f64x4` fused filter-score-aggregate!
// shortcut: `filter_score_agg_f32` accumulates hits in `f32x8` before widening to `f64` for peak SIMD throughput;
// use `filter_score_agg_f64` when full 53-bit summation precision across large `n` is required.
simd fn filter_score_agg_f32(a: const f32[:], b: const f32[:], c: const f32[:], thresh: f32) -> f64, i64 {
    let n = a.len;
    if n <= 0 || b.len != n || c.len != n { return 0.0, 0; }
    let vt = vsimd::splat_f32x8(thresh);
    let vz = vsimd::splat_f32x8(0.0);
    var acc = vz;
    var hits: i64 = 0;
    var i: i64 = 0;
    while i + 8 <= n {
        let va = vsimd::load_f32x8(a, i);
        let vb = vsimd::load_f32x8(b, i);
        let vc = vsimd::load_f32x8(c, i);
        let score = vsimd::fma_f32x8(va, vb, vc);
        let mask = vsimd::cmplt_f32x8(vt, score);
        let bm = vsimd::movemask_f32x8(mask);
        if bm != 0 {
            acc = acc + vsimd::blendv_f32x8(vz, score, mask);
            hits += popcount(bm);
        }
        i += 8;
    }
    var sum: f64 = vsimd::hsum_f32x8(acc);
    while i < n {
        let s = mul_add(a[i], b[i], c[i]);
        if s > thresh { sum += s; hits += 1; }
        i += 1;
    }
    return sum, hits;
}

simd fn filter_score_agg_f64(a: const f64[:], b: const f64[:], c: const f64[:], thresh: f64) -> f64, i64 {
    let n = a.len;
    if n <= 0 || b.len != n || c.len != n { return 0.0, 0; }
    let vt = vsimd::splat_f64x4(thresh);
    let vz = vsimd::splat_f64x4(0.0);
    var acc = vz;
    var hits: i64 = 0;
    var i: i64 = 0;
    while i + 4 <= n {
        let va = vsimd::load_f64x4(a, i);
        let vb = vsimd::load_f64x4(b, i);
        let vc = vsimd::load_f64x4(c, i);
        let score = vsimd::fma_f64x4(va, vb, vc);
        let mask = vsimd::cmplt_f64x4(vt, score);
        let bm = vsimd::movemask_f64x4(mask);
        if bm != 0 {
            acc = acc + vsimd::blendv_f64x4(vz, score, mask);
            hits += popcount(bm);
        }
        i += 4;
    }
    var sum: f64 = vsimd::hsum_f64x4(acc);
    while i < n {
        let s = mul_add(a[i], b[i], c[i]);
        if s > thresh { sum += s; hits += 1; }
        i += 1;
    }
    return sum, hits;
}

// CPU reference matching `gpu_hybrid::k_hybrid_quant_scan_u32` (packed 4x`i8` per `u32`).
pure fn quant_scan_i8x4_cpu(packed_q: const u32[:], w_packed: u32, min_dot: i32) -> i64 {
    let w0: i32 = ((w_packed << 24) as! i32) >> 24;
    let w1: i32 = ((w_packed << 16) as! i32) >> 24;
    let w2: i32 = ((w_packed << 8) as! i32) >> 24;
    let w3: i32 = (w_packed as! i32) >> 24;
    var hits: i64 = 0;
    for q in packed_q {
        let q0: i32 = ((q << 24) as! i32) >> 24;
        let q1: i32 = ((q << 16) as! i32) >> 24;
        let q2: i32 = ((q << 8) as! i32) >> 24;
        let q3: i32 = (q as! i32) >> 24;
        if q0 * w0 + q1 * w1 + q2 * w2 + q3 * w3 >= min_dot { hits += 1; }
    }
    return hits;
}

// Zero-pext SIMD column compaction helpers (delegating to `sort_simd::compact_*`).
simd fn compact_col_u32(tbl: const Table&, cm: const ChunkMeta&, sel: const SelMask&, dst: u32[:]) -> i64 {
    return sort_simd::compact_u32(tbl.u32s[cm.off..cm.off + cm.len], sel.words[..], dst);
}
simd fn compact_col_f32(tbl: const Table&, cm: const ChunkMeta&, sel: const SelMask&, dst: f32[:]) -> i64 {
    return sort_simd::compact_f32(tbl.f32s[cm.off..cm.off + cm.len], sel.words[..], dst);
}
simd fn compact_col_u64(tbl: const Table&, cm: const ChunkMeta&, sel: const SelMask&, dst: u64[:]) -> i64 {
    return sort_simd::compact_u64(tbl.u64s[cm.off..cm.off + cm.len], sel.words[..], dst);
}

// ---- Zero-SQL Parallel Morsel Execution (`par for`, Zone-Map Skip, @monoid 4x ILP) ----
@monoid(0)
pure fn agg_add_u64(a: u64, b: u64) -> u64 { return a + b; }

fn sum_u64_chunk_ilp(vals: const u64[:]) -> u64 {
    var acc: u64 = 0;
    for v in vals { acc = agg_add_u64(acc, v); }
    return acc;
}

// `53A-NARROW-SIMD`: 32-wide `u8` `maddubs_u8_i8` filtered sum (exact 2048-row morsel: `64 * 510 = 32,640 <= 32,767`!).
// Uses branchless unsigned `!(min_u8(v, thresh) == v)` mask -> `maddubs` -> `madd_i16` (`2.45-3.19x` L1/L2, `1.29-1.56x` DRAM!).
pure simd fn col_fl_unpack_filter_sum_u8_u32(packed: const u8[:], n: i64, thresh: u32) -> u64, i64 {
    let lim = min(n, packed.len);
    if lim <= 0 || thresh >= 255 { return 0, 0; }
    let vt = vsimd::splat_u8x32(thresh as! u8);
    let ones_u8 = vsimd::splat_u8x32(1);
    let ones_i16 = vsimd::splat_i16x16(1);
    let ff_u8 = vsimd::splat_u8x32(0xFF);
    var sum: u64 = 0;
    var cnt: i64 = 0;
    var acc32 = vsimd::splat_u32x8(0);
    var flushes32: i64 = 0;
    var i: i64 = 0;
    while i + 32 <= lim {
        var acc16 = vsimd::splat_i16x16(0);
        var inner: i64 = 0;
        // 64 * 32 = 2048 rows max per inner morsel (`64 * 510 = 32,640 <= i16::MAX`, zero overflow!).
        while inner < 64 && i + 32 <= lim {
            let v = vsimd::load_u8x32(packed, i);
            let le_m = vsimd::cmpeq_u8x32(vsimd::min_u8x32(v, vt), v);
            let gt_m = vsimd::xor_u8x32(le_m, ff_u8);
            let bm = vsimd::movemask_u8x32(gt_m);
            cnt += popcount(bm);
            let masked = vsimd::and_u8x32(v, gt_m);
            acc16 = vsimd::add_i16x16(acc16, vsimd::maddubs_u8_i8(masked, ones_u8));
            inner += 1;
            i += 32;
        }
        acc32 = vsimd::add_u32x8(acc32, vsimd::madd_i16(acc16, ones_i16));
        flushes32 += 1;
        if flushes32 >= 16384 {
            for l in 0..8 { sum += acc32.v[l]; }
            acc32 = vsimd::splat_u32x8(0);
            flushes32 = 0;
        }
    }
    for l in 0..8 { sum += acc32.v[l]; }
    while i < lim {
        let x = packed[i] as u32;
        if x > thresh { sum += x; cnt += 1; }
        i += 1;
    }
    return sum, cnt;
}

// `53A-NARROW-SIMD`: 16-wide `u16` `madd_i16` filtered sum (`2.75-3.48x`!).
// Splits every matched `u16` into `lo15 = x & 0x7FFF` (exact non-negative `i16` for `madd_i16`) + bit-15 count (`<< 15`),
// guaranteeing 100% overflow-free exact `u64` accumulation across the entire `0..65535` unsigned range!
pure simd fn col_fl_unpack_filter_sum_u16_u64(vals: const u16[:], n: i64, thresh: u32) -> u64, i64 {
    let lim = min(n, vals.len);
    if lim <= 0 || thresh >= 65535 { return 0, 0; }
    let t16 = thresh as! u16;
    let ones_i16 = vsimd::splat_i16x16(1);
    var sum: u64 = 0;
    var hi15_cnt: u64 = 0;
    var cnt: i64 = 0;
    var acc32 = vsimd::splat_u32x8(0);
    var batch: i64 = 0;
    var i: i64 = 0;
    while i + 16 <= lim {
        let v = vsimd::load_u16x16(vals, i);
        var lo15 = vsimd::i16x16 { v: [0; 16] };
        var c_loc: i64 = 0;
        var h_loc: u64 = 0;
        for l in 0..16 {
            let x = v.v[l];
            let m = x > t16;
            c_loc += select(m, 1, 0);
            let mv: u16 = select(m, x, 0 as u16);
            lo15.v[l] = (mv & 0x7FFF) as! i16;
            h_loc += (mv >> 15);
        }
        cnt += c_loc;
        hi15_cnt += h_loc;
        acc32 = vsimd::add_u32x8(acc32, vsimd::madd_i16(lo15, ones_i16));
        batch += 1;
        if batch >= 32768 {
            for l in 0..8 { sum += acc32.v[l]; }
            acc32 = vsimd::splat_u32x8(0);
            batch = 0;
        }
        i += 16;
    }
    for l in 0..8 { sum += acc32.v[l]; }
    sum += hi15_cnt << 15;
    while i < lim {
        let x = vals[i];
        if x > t16 { sum += x; cnt += 1; }
        i += 1;
    }
    return sum, cnt;
}

// `53A-NARROW-SIMD`: Default in-lane `vpunpckldq/hdq + vpaddq` `u32 -> u64` sum (honors `kill_LN1`/`kill_LN2`:
// 0 blocking, 0 overflow limits, exact `u64` accumulation!).
pure simd fn col_sum_u32_to_u64(vals: const u32[:], n: i64) -> u64 {
    let lim = min(n, vals.len);
    if lim <= 0 { return 0; }
    let zero = vsimd::splat_u32x8(0);
    var acc_lo = vsimd::splat_u64x4(0);
    var acc_hi = vsimd::splat_u64x4(0);
    var i: i64 = 0;
    while i + 8 <= lim {
        let v = vsimd::load_u32x8(vals, i);
        let lo = vsimd::u32x8_as_u64x4(vsimd::unpacklo_u32x8(v, zero));
        let hi = vsimd::u32x8_as_u64x4(vsimd::unpackhi_u32x8(v, zero));
        acc_lo = vsimd::u64x4 { v: [acc_lo.v[0] + lo.v[0], acc_lo.v[1] + lo.v[1], acc_lo.v[2] + lo.v[2], acc_lo.v[3] + lo.v[3]] };
        acc_hi = vsimd::u64x4 { v: [acc_hi.v[0] + hi.v[0], acc_hi.v[1] + hi.v[1], acc_hi.v[2] + hi.v[2], acc_hi.v[3] + hi.v[3]] };
        i += 8;
    }
    var sum = vsimd::hsum_u64x4(acc_lo) + vsimd::hsum_u64x4(acc_hi);
    while i < lim { sum += vals[i]; i += 1; }
    return sum;
}

// `53A-NARROW-SIMD`: ZoneMap-guarded `u32` chunk sum with O(1) constant-chunk skip (`min==max && !has_null`)
// and 24-bit zero-widening `u32x8` fast path (`max_u64 <= 0xFFFFFF` && `len <= 2048` => `256 * 0xFFFFFF < 2^32`, 0 overflow!).
// When `cm.has_null` is true, filters rows via `valid_words` (fail-closed returns 0 if `valid_words` is missing/short).
pure simd fn col_sum_u32_zoned(vals: const u32[:], cm: const ChunkMeta&,
                               valid_words: const u64[:] = []) -> u64 {
    if cm.len <= 0 || cm.zone.non_null_count <= 0 { return 0; }
    if !cm.has_null && cm.zone.non_null_count == cm.len && cm.zone.min_u64 == cm.zone.max_u64 {
        return (cm.len as! u64) * cm.zone.min_u64;
    }
    if cm.off < 0 || cm.off >= vals.len { return 0; }
    let lim = min(cm.len, vals.len - cm.off);
    if lim <= 0 { return 0; }
    let sl = vals[cm.off..cm.off + lim];
    if !cm.has_null && cm.zone.non_null_count == cm.len {
        if cm.zone.max_u64 <= 0xFFFFFF && lim <= RG_ROWS {
            var acc = vsimd::splat_u32x8(0);
            var i: i64 = 0;
            while i + 8 <= lim {
                acc = vsimd::add_u32x8(acc, vsimd::load_u32x8(sl, i));
                i += 8;
            }
            var sum: u64 = 0;
            for l in 0..8 { sum += acc.v[l]; }
            while i < lim { sum += sl[i]; i += 1; }
            return sum;
        }
        return col_sum_u32_to_u64(sl, lim);
    }
    // Nullable chunk: require caller's validity bitmap and exclude NULL payloads!
    let need_w = (lim + 63) >> 6;
    if cm.valid_off < 0 || cm.valid_off + need_w > valid_words.len { return 0; }
    var sum: u64 = 0;
    for i in 0..lim {
        if valid_at(valid_words, cm.valid_off, i) { sum += sl[i]; }
    }
    return sum;
}

// Multi-core `par for` fused FastLanes unpack+filter+sum over disjoint 64 KiB L1/L2-resident tiles!
fn col_fl_unpack_filter_sum_u8_par(packed: const u8[:], n: i64, thresh: u32) -> u64, i64 {
    let lim = min(n, packed.len);
    if lim < 131072 { return col_fl_unpack_filter_sum_u8_u32(packed, lim, thresh); }
    let tile: i64 = 65536;
    let n_tiles = (lim + tile - 1) / tile;
    var t_sums: u64[>..] = [];
    var t_cnts: i64[>..] = [];
    t_sums.resize(n_tiles, 0);
    t_cnts.resize(n_tiles, 0);
    par for ti in 0..n_tiles {
        let lo = ti * tile;
        let hi = min(lim, lo + tile);
        let s, c = col_fl_unpack_filter_sum_u8_u32(packed[lo..hi], hi - lo, thresh);
        t_sums[ti] = s;
        t_cnts[ti] = c;
    }
    var sum: u64 = 0;
    var cnt: i64 = 0;
    for ti in 0..n_tiles { sum += t_sums[ti]; cnt += t_cnts[ti]; }
    return sum, cnt;
}

const COL_CAP_VICTIM_L3: u64 = 1 << 15; // AuthenticAMD victim-L3 CPUID cap (`54A-HW-CRYPTO-AEAD`)
const COL_NTA_COLD_F64_MIN: i64 = 524288; // 4 MiB of f64 (`>= 4 MiB` cold scan threshold; 0% tax on Intel/hot L3)
pure extern fn col_prefetch_nta_amd_slice(buf: const u8[:], off: i64) = "gs_prefetch_nta_amd_slice";

#align(128)
struct FilterSumSlot {
    sum: f64 = 0.0,
    cnt: i64 = 0,
}

pure simd fn morsel_filter_sum_f64_dense<const NTA: i64>(ks: const f64[:], vs: const f64[:],
                                                         same_col: bool, thresh: f64) -> f64, i64 {
    let n = min(ks.len, vs.len);
    var s0: f64 = 0.0; var s1: f64 = 0.0; var s2: f64 = 0.0; var s3: f64 = 0.0;
    var c0: i64 = 0;   var c1: i64 = 0;   var c2: i64 = 0;   var c3: i64 = 0;
    var r: i64 = 0;
    #if NTA != 0 {
        let k_raw = bytes_of(ks);
        let v_raw = bytes_of(vs);
        while r + 8 <= n {
            if r + 32 < n {
                col_prefetch_nta_amd_slice(k_raw, (r + 32) * 8);
                if !same_col { col_prefetch_nta_amd_slice(v_raw, (r + 32) * 8); }
            }
            for step in 0..2 {
                let p = r + step * 4;
                let m0 = ks[p] > thresh;
                let m1 = ks[p + 1] > thresh;
                let m2 = ks[p + 2] > thresh;
                let m3 = ks[p + 3] > thresh;
                s0 += select(m0, vs[p], 0.0);
                s1 += select(m1, vs[p + 1], 0.0);
                s2 += select(m2, vs[p + 2], 0.0);
                s3 += select(m3, vs[p + 3], 0.0);
                c0 += select(m0, 1, 0);
                c1 += select(m1, 1, 0);
                c2 += select(m2, 1, 0);
                c3 += select(m3, 1, 0);
            }
            r += 8;
        }
    }
    while r + 4 <= n {
        let m0 = ks[r] > thresh;
        let m1 = ks[r + 1] > thresh;
        let m2 = ks[r + 2] > thresh;
        let m3 = ks[r + 3] > thresh;
        s0 += select(m0, vs[r], 0.0);
        s1 += select(m1, vs[r + 1], 0.0);
        s2 += select(m2, vs[r + 2], 0.0);
        s3 += select(m3, vs[r + 3], 0.0);
        c0 += select(m0, 1, 0);
        c1 += select(m1, 1, 0);
        c2 += select(m2, 1, 0);
        c3 += select(m3, 1, 0);
        r += 4;
    }
    var s = (s0 + s1) + (s2 + s3);
    var cnt = c0 + c1 + c2 + c3;
    while r < n {
        if ks[r] > thresh {
            s += vs[r];
            cnt += 1;
        }
        r += 1;
    }
    return s, cnt;
}

pure simd fn morsel_filter_sum_f64(f64s: const f64[:], vwords: const u64[:],
                                   kc: const ChunkMeta&, vc: const ChunkMeta&,
                                   thresh: f64, t_zone: u64, use_nta: bool = false) -> f64, i64 {
    if !zone_may_match_gt(kc.zone, t_zone) { return 0.0, 0; }
    let n = kc.len;
    let k_off = kc.off;
    let v_off = vc.off;
    if n <= 0 || vc.len < n || k_off < 0 || v_off < 0 || k_off + n > f64s.len || v_off + n > f64s.len {
        return 0.0, 0;
    }
    let ks = f64s[k_off..k_off + n];
    let vs = f64s[v_off..v_off + n];
    if !kc.has_null && !vc.has_null {
        if use_nta {
            return morsel_filter_sum_f64_dense<1>(ks, vs, k_off == v_off, thresh);
        }
        return morsel_filter_sum_f64_dense<0>(ks, vs, k_off == v_off, thresh);
    }
    var s: f64 = 0.0;
    var cnt: i64 = 0;
    let nn = min(ks.len, vs.len);
    for r in 0..nn {
        if valid_at(vwords, kc.valid_off, r) && valid_at(vwords, vc.valid_off, r) && ks[r] > thresh {
            s += vs[r];
            cnt += 1;
        }
    }
    return s, cnt;
}

fn par_filter_sum_f64_inner(f64s: const f64[:], vwords: const u64[:], chunks: const ChunkMeta[:],
                            nrg: i64, ncols: i64, key_col: i64, thresh: f64, val_col: i64) -> f64, i64 {
    var slots: FilterSumSlot[>..] = [];
    slots.resize(nrg, FilterSumSlot {});
    let t_zone = f64_to_zone_u64(thresh);
    var scanned_rows: i64 = 0;
    for rg_i in 0..nrg { scanned_rows += chunks[rg_i * ncols + key_col].len; }
    let scanned_f64 = scanned_rows * (if key_col == val_col { 1 } else { 2 });
    let use_nta = (vsimd::caps() & COL_CAP_VICTIM_L3) != 0 && scanned_f64 >= COL_NTA_COLD_F64_MIN;
    par for rg_i in 0..nrg {
        let s, c = morsel_filter_sum_f64(f64s, vwords,
                                         chunks[rg_i * ncols + key_col],
                                         chunks[rg_i * ncols + val_col], thresh, t_zone, use_nta);
        slots[rg_i].sum = s;
        slots[rg_i].cnt = c;
    }
    var total_sum: f64 = 0.0;
    var total_cnt: i64 = 0;
    for i in 0..nrg {
        total_sum += slots[i].sum;
        total_cnt += slots[i].cnt;
    }
    return total_sum, total_cnt;
}

fn par_filter_sum_f64(tbl: const Table&, key_col: i64, thresh: f64, val_col: i64) -> f64, i64 {
    let nrg = tbl.rg_rows.len;
    if nrg == 0 || thresh != thresh { return 0.0, 0; }
    return par_filter_sum_f64_inner(tbl.f64s[..], tbl.valid_words[..], tbl.chunks[..],
                                    nrg, tbl.schema.len, key_col, thresh, val_col);
}

// 1024-byte (8 x 128B cache-line pairs) worker-local 64-group accumulator (`#align(128)` -> 0 false sharing,
// fits native & WASM stack budget, eliminates 8-group multi-pass rescans and 8-way branch chains).
#align(128) struct GroupTile64 {
    sums:   f64[64] = [0.0; 64],
    counts: i64[64] = [0; 64],
}

// 4096-byte cache-line-aligned worker-local 256-group accumulator (`<= NATIVE_VALUE_LIMIT`,
// 4x fewer rescans for G > 64 and single-pass for G <= 256 on native targets!).
#align(128) struct GroupTile256 {
    sums:   f64[256] = [0.0; 256],
    counts: i64[256] = [0; 256],
}

// AVX2 explicit 8-wide float compare+movemask (used on non-`par` SIMD paths).
inline fn gt_f32_mask8(p: const f32[:], r: i64, thresh: f32) -> u64 {
    return vsimd::movemask_f32x8(vsimd::cmplt_f32x8(vsimd::splat_f32x8(thresh), vsimd::load_f32x8(p, r)));
}

// Pure AVX2/SIMD128 8-wide float `>` movemask for `par for` workers (`CP-123a`: zero scalar branches!).
pure inline fn gt_f32_mask8_par(p: const f32[:], r: i64, thresh: f32) -> u64 {
    return vsimd::cmpgt_mask8_f32_pure(p, r, thresh);
}

simd fn worker_groupby_tile64(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                              vwords: const u64[:], chunks: const ChunkMeta[:],
                              rg_lo: i64, rg_hi: i64, ncols: i64,
                              pred_col: i64, thresh: f32, t_zone: u64,
                              group_col: i64, val_col: i64, g_base: i64) -> GroupTile64 {
    // `53A-NARROW-SIMD`: 4-lane `+64B`-staggered anti-STLF banks (stride `72` x 8B = `576 B`, `576 % 2048 != 0`,
    // `4 * 576 = 2304 B <= 16 KiB` L1D) eliminating 2K/4K aliasing & skewed same-key STLF stalls (`2.05-2.36x`!).
    var sums_b: f64[288] = [0.0; 288];
    var cnts_b: i64[288] = [0; 288];
    var bank: i64 = 0;
    for rg_i in rg_lo..rg_hi {
        let pc = chunks[rg_i * ncols + pred_col];
        if !zone_may_match_gt(pc.zone, t_zone) { continue; }
        let gc = chunks[rg_i * ncols + group_col];
        let vc = chunks[rg_i * ncols + val_col];
        let n = pc.len;
        let p_off = pc.off;
        let g_off = gc.off;
        let v_off = vc.off;
        if !pc.has_null && !gc.has_null && !vc.has_null {
            let p_sl = f32s[p_off..p_off + n];
            var r: i64 = 0;
            while r + 8 <= n {
                var m = gt_f32_mask8_par(p_sl, r, thresh);
                while m != 0 {
                    let lane = ctz(m);
                    let idx = r + lane;
                    let g = u32s[g_off + idx] - g_base;
                    if g >= 0 && g < 64 {
                        let slot = bank * 72 + g;
                        sums_b[slot] += f64s[v_off + idx];
                        cnts_b[slot] += 1;
                        bank = (bank + 1) & 3;
                    }
                    m &= m - 1;
                }
                r += 8;
            }
            while r < n {
                if p_sl[r] > thresh {
                    let g = u32s[g_off + r] - g_base;
                    if g >= 0 && g < 64 {
                        let slot = bank * 72 + g;
                        sums_b[slot] += f64s[v_off + r];
                        cnts_b[slot] += 1;
                        bank = (bank + 1) & 3;
                    }
                }
                r += 1;
            }
        } else {
            for r in 0..n {
                if !valid_at(vwords, pc.valid_off, r) ||
                   !valid_at(vwords, gc.valid_off, r) ||
                   !valid_at(vwords, vc.valid_off, r) {
                    continue;
                }
                if f32s[p_off + r] > thresh {
                    let g = u32s[g_off + r] - g_base;
                    if g >= 0 && g < 64 {
                        let slot = bank * 72 + g;
                        sums_b[slot] += f64s[v_off + r];
                        cnts_b[slot] += 1;
                        bank = (bank + 1) & 3;
                    }
                }
            }
        }
    }
    var sums: f64[64] = [0.0; 64];
    var counts: i64[64] = [0; 64];
    for g in 0..64 {
        sums[g] = (sums_b[g] + sums_b[72 + g]) + (sums_b[144 + g] + sums_b[216 + g]);
        counts[g] = (cnts_b[g] + cnts_b[72 + g]) + (cnts_b[144 + g] + cnts_b[216 + g]);
    }
    return GroupTile64 { sums: sums, counts: counts };
}

inline fn tile64_merge(t: const GroupTile64&, g_base: i64, num_groups: i64,
                       out_sums: f64[>..]&, out_counts: i64[>..]&) {
    let lim = min(64, num_groups - g_base);
    for g in 0..lim {
        out_sums[g_base + g] += t.sums[g];
        out_counts[g_base + g] += t.counts[g];
    }
}

simd fn worker_groupby_tile256(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                               vwords: const u64[:], chunks: const ChunkMeta[:],
                               rg_lo: i64, rg_hi: i64, ncols: i64,
                               pred_col: i64, thresh: f32, t_zone: u64,
                               group_col: i64, val_col: i64, g_base: i64) -> GroupTile256 {
    var sums: f64[256] = [0.0; 256];
    var counts: i64[256] = [0; 256];
    for rg_i in rg_lo..rg_hi {
        let pc = chunks[rg_i * ncols + pred_col];
        if !zone_may_match_gt(pc.zone, t_zone) { continue; }
        let gc = chunks[rg_i * ncols + group_col];
        let vc = chunks[rg_i * ncols + val_col];
        let n = pc.len;
        let p_off = pc.off;
        let g_off = gc.off;
        let v_off = vc.off;
        if !pc.has_null && !gc.has_null && !vc.has_null {
            let p_sl = f32s[p_off..p_off + n];
            var r: i64 = 0;
            while r + 8 <= n {
                var m = gt_f32_mask8_par(p_sl, r, thresh);
                while m != 0 {
                    let lane = ctz(m);
                    let idx = r + lane;
                    let g = u32s[g_off + idx] - g_base;
                    if g >= 0 && g < 256 {
                        sums[g] += f64s[v_off + idx];
                        counts[g] += 1;
                    }
                    m &= m - 1;
                }
                r += 8;
            }
            while r < n {
                if p_sl[r] > thresh {
                    let g = u32s[g_off + r] - g_base;
                    if g >= 0 && g < 256 {
                        sums[g] += f64s[v_off + r];
                        counts[g] += 1;
                    }
                }
                r += 1;
            }
        } else {
            for r in 0..n {
                if !valid_at(vwords, pc.valid_off, r) ||
                   !valid_at(vwords, gc.valid_off, r) ||
                   !valid_at(vwords, vc.valid_off, r) {
                    continue;
                }
                if f32s[p_off + r] > thresh {
                    let g = u32s[g_off + r] - g_base;
                    if g >= 0 && g < 256 {
                        sums[g] += f64s[v_off + r];
                        counts[g] += 1;
                    }
                }
            }
        }
    }
    return GroupTile256 { sums: sums, counts: counts };
}

inline fn tile256_merge(t: const GroupTile256&, g_base: i64, num_groups: i64,
                        out_sums: f64[>..]&, out_counts: i64[>..]&) {
    let lim = min(256, num_groups - g_base);
    for g in 0..lim {
        out_sums[g_base + g] += t.sums[g];
        out_counts[g_base + g] += t.counts[g];
    }
}

simd fn direct_groupby_single(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                              vwords: const u64[:], chunks: const ChunkMeta[:],
                              nrg: i64, ncols: i64, pred_col: i64, thresh: f32, t_zone: u64,
                              group_col: i64, num_groups: i64, val_col: i64,
                              out_sums: f64[:], out_counts: i64[:]) {
    for rg_i in 0..nrg {
        let pc = chunks[rg_i * ncols + pred_col];
        if !zone_may_match_gt(pc.zone, t_zone) { continue; }
        let gc = chunks[rg_i * ncols + group_col];
        let vc = chunks[rg_i * ncols + val_col];
        let n = pc.len;
        let p_off = pc.off;
        let g_off = gc.off;
        let v_off = vc.off;
        if !pc.has_null && !gc.has_null && !vc.has_null {
            let p_sl = f32s[p_off..p_off + n];
            var r: i64 = 0;
            while r + 8 <= n {
                var m = gt_f32_mask8(p_sl, r, thresh);
                while m != 0 {
                    let lane = ctz(m);
                    let idx = r + lane;
                    let g = u32s[g_off + idx] as i64;
                    if g >= 0 && g < num_groups {
                        out_sums[g] += f64s[v_off + idx];
                        out_counts[g] += 1;
                    }
                    m &= m - 1;
                }
                r += 8;
            }
            while r < n {
                if p_sl[r] > thresh {
                    let g = u32s[g_off + r] as i64;
                    if g >= 0 && g < num_groups {
                        out_sums[g] += f64s[v_off + r];
                        out_counts[g] += 1;
                    }
                }
                r += 1;
            }
        } else {
            for r in 0..n {
                if !valid_at(vwords, pc.valid_off, r) ||
                   !valid_at(vwords, gc.valid_off, r) ||
                   !valid_at(vwords, vc.valid_off, r) {
                    continue;
                }
                if f32s[p_off + r] > thresh {
                    let g = u32s[g_off + r] as i64;
                    if g >= 0 && g < num_groups {
                        out_sums[g] += f64s[v_off + r];
                        out_counts[g] += 1;
                    }
                }
            }
        }
    }
}

// Stage 53B (`PartLog64`): Flat-slab single-pass 64-partition lock-free scatter + parallel reduce for `num_groups > 256`
// (0 nested resizable structs, `.chunk(wi, nw)` & `.chunk(p, 64)` compiler-proved race-free, 0 table rescans!).
struct DensePairU32 { grp: u32 = 0, val: f64 = 0.0 }
struct PartHist64 { offs: i64[65] = [0; 65], ok: u8 = 1 }
struct DenseSlotAcc { sum: f64 = 0.0, cnt: i64 = 0 }

fn worker_hist_dense_part64(f32s: const f32[:], u32s: const u32[:],
                            vwords: const u64[:], chunks: const ChunkMeta[:],
                            lo_rg: i64, hi_rg: i64, ncols: i64, pred_col: i64, thresh: f32,
                            t_zone: u64, group_col: i64, num_groups: i64, val_col: i64,
                            chunk_sz: i64) -> PartHist64 {
    var h = PartHist64 {};
    var cnts: i64[64] = [0; 64];
    for rg_i in lo_rg..hi_rg {
        let base = rg_i * ncols;
        let pc = chunks[base + pred_col];
        if !zone_may_match_gt(pc.zone, t_zone) { continue; }
        let gc = chunks[base + group_col];
        let vc = chunks[base + val_col];
        let n = pc.len;
        for r in 0..n {
            if !valid_at(vwords, pc.valid_off, r) || !valid_at(vwords, gc.valid_off, r) ||
               !valid_at(vwords, vc.valid_off, r) { continue; }
            if f32s[pc.off + r] > thresh {
                let g: i64 = u32s[gc.off + r];
                if g < num_groups { cnts[g / chunk_sz] += 1; }
            }
        }
    }
    var acc: i64 = 0;
    for p in 0..64 { h.offs[p] = acc; acc += cnts[p]; }
    h.offs[64] = acc;
    return h;
}

fn worker_scatter_dense_part64(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                               vwords: const u64[:], chunks: const ChunkMeta[:],
                               lo_rg: i64, hi_rg: i64, ncols: i64, pred_col: i64, thresh: f32,
                               t_zone: u64, group_col: i64, num_groups: i64, val_col: i64,
                               chunk_sz: i64, h: const PartHist64&, dst: DensePairU32[:]) {
    var cur: i64[64] = [0; 64];
    for p in 0..64 { cur[p] = h.offs[p]; }
    for rg_i in lo_rg..hi_rg {
        let base = rg_i * ncols;
        let pc = chunks[base + pred_col];
        if !zone_may_match_gt(pc.zone, t_zone) { continue; }
        let gc = chunks[base + group_col];
        let vc = chunks[base + val_col];
        let n = pc.len;
        for r in 0..n {
            if !valid_at(vwords, pc.valid_off, r) || !valid_at(vwords, gc.valid_off, r) ||
               !valid_at(vwords, vc.valid_off, r) { continue; }
            if f32s[pc.off + r] > thresh {
                let gu = u32s[gc.off + r];
                let g: i64 = gu;
                if g < num_groups {
                    let p = g / chunk_sz;
                    let idx = cur[p];
                    cur[p] = idx + 1;
                    dst[idx] = DensePairU32 { grp: gu, val: f64s[vc.off + r] };
                }
            }
        }
    }
}

fn par_filter_groupby_inner(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                            vwords: const u64[:], chunks: const ChunkMeta[:],
                            nrg: i64, ncols: i64, pred_col: i64, thresh: f32,
                            group_col: i64, num_groups: i64, val_col: i64,
                            out_sums: f64[>..]&, out_counts: i64[>..]&) {
    if nrg <= 0 || num_groups <= 0 { return; }
    let t_zone = f32_to_zone_u64(thresh);
    let hw = max(hardware_threads(), 1);
    let nw = min(hw, nrg);
    if nw == 1 {
        direct_groupby_single(f32s, u32s, f64s, vwords, chunks, nrg, ncols,
                              pred_col, thresh, t_zone, group_col, num_groups, val_col,
                              out_sums[..], out_counts[..]);
        return;
    }
    if num_groups <= 64 {
        var partials: GroupTile64[>..] = [];
        partials.resize(nw, GroupTile64 {});
        par for wi in 0..nw {
            let lo = (wi * nrg) / nw;
            let hi = ((wi + 1) * nrg) / nw;
            partials[wi] = worker_groupby_tile64(
                f32s, u32s, f64s, vwords, chunks,
                lo, hi, ncols, pred_col, thresh, t_zone,
                group_col, val_col, 0);
        }
        for wi in 0..nw {
            tile64_merge(partials[wi], 0, num_groups, out_sums, out_counts);
        }
        return;
    }
    if num_groups <= 256 {
        #if TARGET_OS != "wasi" {
            var partials: GroupTile256[>..] = [];
            partials.resize(nw, GroupTile256 {});
            par for wi in 0..nw {
                let lo = (wi * nrg) / nw;
                let hi = ((wi + 1) * nrg) / nw;
                partials[wi] = worker_groupby_tile256(
                    f32s, u32s, f64s, vwords, chunks,
                    lo, hi, ncols, pred_col, thresh, t_zone,
                    group_col, val_col, 0);
            }
            for wi in 0..nw {
                tile256_merge(partials[wi], 0, num_groups, out_sums, out_counts);
            }
            return;
        }
    }
    // Single-pass flat-slab `PartLog64` for unbounded `num_groups > 256` (0 table rescans!).
    let chunk_sz = (num_groups + 63) / 64;
    var whists: PartHist64[>..] = [];
    whists.resize(nw, PartHist64 {});
    par for wi in 0..nw {
        let lo = (wi * nrg) / nw;
        let hi = ((wi + 1) * nrg) / nw;
        whists[wi] = worker_hist_dense_part64(f32s, u32s, vwords, chunks,
                                              lo, hi, ncols, pred_col, thresh, t_zone,
                                              group_col, num_groups, val_col, chunk_sz);
    }
    var stride: i64 = 0;
    for wi in 0..nw { if whists[wi].offs[64] > stride { stride = whists[wi].offs[64]; } }
    if stride == 0 { return; }
    var all_pairs: DensePairU32[>..] = [];
    all_pairs.resize(nw * stride, DensePairU32 {});
    par for wi in 0..nw {
        let lo = (wi * nrg) / nw;
        let hi = ((wi + 1) * nrg) / nw;
        let my_dst = all_pairs.chunk(wi, nw);
        worker_scatter_dense_part64(f32s, u32s, f64s, vwords, chunks,
                                    lo, hi, ncols, pred_col, thresh, t_zone,
                                    group_col, num_groups, val_col, chunk_sz, whists[wi], my_dst);
    }
    var all_slots: DenseSlotAcc[>..] = [];
    all_slots.resize(64 * chunk_sz, DenseSlotAcc {});
    par for p in 0..64 {
        let g0 = p * chunk_sz;
        let g1 = min(num_groups, g0 + chunk_sz);
        let my_out = all_slots.chunk(p, 64);
        if g1 > g0 {
            for wi in 0..nw {
                let wbase = wi * stride;
                let s = whists[wi].offs[p];
                let e = whists[wi].offs[p + 1];
                for idx in s..e {
                    let pair = all_pairs[wbase + idx];
                    let loc = pair.grp - g0;
                    my_out[loc].sum += pair.val;
                    my_out[loc].cnt += 1;
                }
            }
        }
    }
    for p in 0..64 {
        let g0 = p * chunk_sz;
        let g1 = min(num_groups, g0 + chunk_sz);
        let pbase = p * chunk_sz;
        for loc in 0..(g1 - g0) {
            out_sums[g0 + loc] += all_slots[pbase + loc].sum;
            out_counts[g0 + loc] += all_slots[pbase + loc].cnt;
        }
    }
}

fn par_filter_groupby_u32_f64(tbl: const Table&, pred_col: i64, thresh: f32,
                              group_col: i64, num_groups: i64, val_col: i64,
                              out_sums: f64[>..]&, out_counts: i64[>..]&) {
    out_sums.clear();
    out_counts.clear();
    if num_groups <= 0 { return; }
    out_sums.resize(num_groups, 0.0);
    out_counts.resize(num_groups, 0);
    let nrg = tbl.rg_rows.len;
    if nrg == 0 || thresh != thresh { return; }
    par_filter_groupby_inner(tbl.f32s[..], tbl.u32s[..], tbl.f64s[..], tbl.valid_words[..],
                             tbl.chunks[..], nrg, tbl.schema.len, pred_col, thresh,
                             group_col, num_groups, val_col, out_sums, out_counts);
}

// O(num_row_groups) zone-map cardinality inference for `u32` group columns (capped at 1M groups).
pure fn infer_num_groups_u32(tbl: const Table&, group_col: i64) -> i64 {
    let ncols = tbl.schema.len;
    let nrg = tbl.rg_rows.len;
    if group_col < 0 || group_col >= ncols || nrg == 0 || tbl.chunks.len < nrg * ncols { return 0; }
    if tbl.schema[group_col].col_type != ColType.U32 { return 0; }
    var any = false;
    var max_g: u64 = 0;
    for rgi in 0..nrg {
        let z = tbl.chunks[rgi * ncols + group_col].zone;
        if z.non_null_count > 0 {
            if !any || z.max_u64 > max_g { max_g = z.max_u64; any = true; }
        }
    }
    if !any { return 0; }
    if max_g >= 1048575 { return 1048576; }
    return (max_g as! i64) + 1;
}

// 95/5 zero-config parallel filter + group-by: validates column types & chunk grid, auto-infers `num_groups`.
fn par_filter_groupby_auto(tbl: const Table&, pred_col: i64, thresh: f32,
                           group_col: i64, val_col: i64,
                           out_sums: f64[>..]&, out_counts: i64[>..]&) -> bool {
    let ncols = tbl.schema.len;
    let nrg = tbl.rg_rows.len;
    if pred_col < 0 || pred_col >= ncols || group_col < 0 || group_col >= ncols ||
       val_col < 0 || val_col >= ncols || tbl.chunks.len < nrg * ncols ||
       tbl.schema[pred_col].col_type != ColType.F32 ||
       tbl.schema[group_col].col_type != ColType.U32 ||
       tbl.schema[val_col].col_type != ColType.F64 {
        out_sums.clear();
        out_counts.clear();
        return false;
    }
    let ng = infer_num_groups_u32(tbl, group_col);
    par_filter_groupby_u32_f64(tbl, pred_col, thresh, group_col, ng, val_col, out_sums, out_counts);
    return true;
}

// 95/5 named-column parallel filter + group-by: resolves column indices, validates types, AND infers `num_groups`!
fn par_filter_groupby_by_name(tbl: const Table&, pred_name: const u8[:], thresh: f32,
                              group_name: const u8[:], val_name: const u8[:],
                              out_sums: f64[>..]&, out_counts: i64[>..]&) -> bool {
    let pc = col_index(tbl, pred_name);
    let gc = col_index(tbl, group_name);
    let vc = col_index(tbl, val_name);
    return par_filter_groupby_auto(tbl, pc, thresh, gc, vc, out_sums, out_counts);
}

struct JoinMatch {
    left_row:  i64,
    right_row: i64,
}

pure fn hash_i64(k: i64) -> u64 {
    var x = (k as! u64) + 0x9E3779B97F4A7C15;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

fn par_probe_words_i64(l_i64s: const i64[:], vwords: const u64[:], l_chunks: const ChunkMeta[:],
                       l_ncols: i64, l_col: i64, heads: const i32[:], r_keys: const i64[:],
                       r_next: const i32[:], mask: u64, nwords: i64, hit_words: distinct u64[:]) {
    par for wid in 0..nwords {
        let rg_i = wid >> 5;
        hit_words[wid] = probe_word64_i64(l_i64s, vwords, l_chunks[rg_i * l_ncols + l_col],
                                          wid & 31, heads, r_keys, r_next, mask);
    }
}
pure fn probe_word64_i64(l_i64s: const i64[:], vwords: const u64[:], c: const ChunkMeta&, w: i64,
                         heads: const i32[:], r_keys: const i64[:], r_next: const i32[:],
                         mask: u64) -> u64 {
    let r0 = w << 6;
    if r0 >= c.len { return 0; }
    let r1 = if r0 + 64 < c.len { r0 + 64 } else { c.len };
    var hits: u64 = 0;
    for i in r0..r1 {
        if i + 8 < r1 {
            let pslot = (hash_i64(l_i64s[c.off + i + 8]) & mask) as! i64;
            prefetch_read(heads[pslot], 3);
        }
        if !valid_at(vwords, c.valid_off, i) { continue; }
        let k = l_i64s[c.off + i];
        var cur: i64 = heads[(hash_i64(k) & mask) as! i64];
        while cur >= 0 {
            if r_keys[cur] == k {
                hits |= (1 as u64) << ((i - r0) as! u64);
                break;
            }
            cur = r_next[cur];
        }
    }
    return hits;
}

struct JoinHits8 {
    h0: i32 = -1, h1: i32 = -1, h2: i32 = -1, h3: i32 = -1,
    h4: i32 = -1, h5: i32 = -1, h6: i32 = -1, h7: i32 = -1,
}

pure inline fn probe_chain_i32(k: i64, head: i32, r_keys: const i64[:], r_next: const i32[:]) -> i32 {
    var cur: i64 = head;
    while cur >= 0 {
        if r_keys[cur] == k { return cur as! i32; }
        cur = r_next[cur];
    }
    return -1;
}

// True 2-hop 8-lane AMAC probe: prefetches all 8 `heads[]` buckets concurrently, then all 8 `r_keys[]`
// targets concurrently, then resolves all 8 chains into a 32 B POD `JoinHits8` (100% `par for`-pure!).
pure fn probe_8rows_amac_i64(l_i64s: const i64[:], vwords: const u64[:], c: const ChunkMeta&,
                             loc0: i64, heads: const i32[:], r_keys: const i64[:], r_next: const i32[:],
                             mask: u64) -> JoinHits8 {
    let n = c.len;
    let base = c.off + loc0;
    let v0 = loc0 + 0 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 0));
    let v1 = loc0 + 1 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 1));
    let v2 = loc0 + 2 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 2));
    let v3 = loc0 + 3 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 3));
    let v4 = loc0 + 4 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 4));
    let v5 = loc0 + 5 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 5));
    let v6 = loc0 + 6 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 6));
    let v7 = loc0 + 7 < n && (!c.has_null || valid_at(vwords, c.valid_off, loc0 + 7));
    let k0 = if v0 { l_i64s[base + 0] } else { 0 };
    let k1 = if v1 { l_i64s[base + 1] } else { 0 };
    let k2 = if v2 { l_i64s[base + 2] } else { 0 };
    let k3 = if v3 { l_i64s[base + 3] } else { 0 };
    let k4 = if v4 { l_i64s[base + 4] } else { 0 };
    let k5 = if v5 { l_i64s[base + 5] } else { 0 };
    let k6 = if v6 { l_i64s[base + 6] } else { 0 };
    let k7 = if v7 { l_i64s[base + 7] } else { 0 };
    let s0 = if v0 { (hash_i64(k0) & mask) as! i64 } else { 0 };
    let s1 = if v1 { (hash_i64(k1) & mask) as! i64 } else { 0 };
    let s2 = if v2 { (hash_i64(k2) & mask) as! i64 } else { 0 };
    let s3 = if v3 { (hash_i64(k3) & mask) as! i64 } else { 0 };
    let s4 = if v4 { (hash_i64(k4) & mask) as! i64 } else { 0 };
    let s5 = if v5 { (hash_i64(k5) & mask) as! i64 } else { 0 };
    let s6 = if v6 { (hash_i64(k6) & mask) as! i64 } else { 0 };
    let s7 = if v7 { (hash_i64(k7) & mask) as! i64 } else { 0 };
    // Hop 1: 8-way parallel temporal prefetch (`PREFETCHT0` per `52B-NT1` — never evict hot HT buckets!)
    if v0 { prefetch_read(heads[s0], 3); }
    if v1 { prefetch_read(heads[s1], 3); }
    if v2 { prefetch_read(heads[s2], 3); }
    if v3 { prefetch_read(heads[s3], 3); }
    if v4 { prefetch_read(heads[s4], 3); }
    if v5 { prefetch_read(heads[s5], 3); }
    if v6 { prefetch_read(heads[s6], 3); }
    if v7 { prefetch_read(heads[s7], 3); }
    let d0: i32 = if v0 { heads[s0] } else { -1 };
    let d1: i32 = if v1 { heads[s1] } else { -1 };
    let d2: i32 = if v2 { heads[s2] } else { -1 };
    let d3: i32 = if v3 { heads[s3] } else { -1 };
    let d4: i32 = if v4 { heads[s4] } else { -1 };
    let d5: i32 = if v5 { heads[s5] } else { -1 };
    let d6: i32 = if v6 { heads[s6] } else { -1 };
    let d7: i32 = if v7 { heads[s7] } else { -1 };
    // Hop 2: 8-way parallel temporal prefetch of `r_keys[d0..d7]`
    if d0 >= 0 { prefetch_read(r_keys[d0], 3); }
    if d1 >= 0 { prefetch_read(r_keys[d1], 3); }
    if d2 >= 0 { prefetch_read(r_keys[d2], 3); }
    if d3 >= 0 { prefetch_read(r_keys[d3], 3); }
    if d4 >= 0 { prefetch_read(r_keys[d4], 3); }
    if d5 >= 0 { prefetch_read(r_keys[d5], 3); }
    if d6 >= 0 { prefetch_read(r_keys[d6], 3); }
    if d7 >= 0 { prefetch_read(r_keys[d7], 3); }
    return JoinHits8 {
        h0: if d0 >= 0 { probe_chain_i32(k0, d0, r_keys, r_next) } else { -1 },
        h1: if d1 >= 0 { probe_chain_i32(k1, d1, r_keys, r_next) } else { -1 },
        h2: if d2 >= 0 { probe_chain_i32(k2, d2, r_keys, r_next) } else { -1 },
        h3: if d3 >= 0 { probe_chain_i32(k3, d3, r_keys, r_next) } else { -1 },
        h4: if d4 >= 0 { probe_chain_i32(k4, d4, r_keys, r_next) } else { -1 },
        h5: if d5 >= 0 { probe_chain_i32(k5, d5, r_keys, r_next) } else { -1 },
        h6: if d6 >= 0 { probe_chain_i32(k6, d6, r_keys, r_next) } else { -1 },
        h7: if d7 >= 0 { probe_chain_i32(k7, d7, r_keys, r_next) } else { -1 },
    };
}

// Stage 43D (`CP-210b`): 8-lane AMAC parallel probe over compact `i32` heads/links (`-50%` RAM)!
fn par_probe_rows_i64(l_i64s: const i64[:], vwords: const u64[:], l_chunks: const ChunkMeta[:],
                      l_ncols: i64, l_col: i64, heads: const i32[:], r_keys: const i64[:],
                      r_next: const i32[:], mask: u64, nblks: i64, hits8: distinct JoinHits8[:]) {
    par for blk in 0..nblks {
        let row0 = blk << 3;
        let rg_i = row0 >> 11;
        let loc0 = row0 & 2047;
        hits8[blk] = probe_8rows_amac_i64(l_i64s, vwords, l_chunks[rg_i * l_ncols + l_col],
                                          loc0, heads, r_keys, r_next, mask);
    }
}

fn par_hash_join_i64(left: const Table&, l_col: i64, right: const Table&, r_col: i64) -> JoinMatch[>..] {
    var result: JoinMatch[>..] = [];
    if left.total_rows == 0 || right.total_rows == 0 { return result; }
    var cap: i64 = 16;
    while cap < right.total_rows * 2 { cap <<= 1; }
    let mask = (cap - 1) as! u64;
    var heads: i32[>..] = [];
    heads.resize(cap, -1);
    var r_keys: i64[>..] = [];
    var r_next: i32[>..] = [];
    r_keys.resize(right.total_rows, 0);
    r_next.resize(right.total_rows, -1);
    var has_dups = false;
    var r_row: i64 = 0;
    let r_ncols = right.schema.len;
    for rgi in 0..right.rg_rows.len {
        let c = right.chunks[rgi * r_ncols + r_col];
        for i in 0..c.len {
            if chunk_is_valid(right, c, i) {
                let k = right.i64s[c.off + i];
                let slot = (hash_i64(k) & mask) as! i64;
                if !has_dups {
                    var scan: i64 = heads[slot];
                    while scan >= 0 {
                        if r_keys[scan] == k { has_dups = true; break; }
                        scan = r_next[scan];
                    }
                }
                r_keys[r_row] = k;
                r_next[r_row] = heads[slot];
                heads[slot] = r_row as! i32;
            }
            r_row += 1;
        }
    }
    let nrg = left.rg_rows.len;
    let l_ncols = left.schema.len;
    var uniform_rgs = true;
    for rg_i in 0..nrg {
        if rg_i + 1 < nrg && left.rg_rows[rg_i] != RG_ROWS {
            uniform_rgs = false;
            break;
        }
    }
    if uniform_rgs {
        let nblks = (left.total_rows + 7) >> 3;
        var hits8: JoinHits8[>..] = [];
        hits8.resize(nblks, JoinHits8 {});
        par_probe_rows_i64(left.i64s[..], left.valid_words[..], left.chunks[..], l_ncols, l_col,
                           heads[..], r_keys[..], r_next[..], mask, nblks, hits8[..]);
        for blk in 0..nblks {
            let b = hits8[blk];
            let hs: i32[8] = [b.h0, b.h1, b.h2, b.h3, b.h4, b.h5, b.h6, b.h7];
            let base = blk << 3;
            for lane in 0..8 {
                let row = base + lane;
                if row >= left.total_rows { break; }
                var cur: i64 = hs[lane];
                if cur < 0 { continue; }
                result.push(JoinMatch { left_row: row, right_row: cur });
                if has_dups {
                    let k = r_keys[cur];
                    cur = r_next[cur];
                    while cur >= 0 {
                        if r_keys[cur] == k {
                            result.push(JoinMatch { left_row: row, right_row: cur });
                        }
                        cur = r_next[cur];
                    }
                }
            }
        }
        return result;
    }
    var l_bases: i64[>..] = [];
    l_bases.resize(nrg, 0);
    var acc_r: i64 = 0;
    for rg_i in 0..nrg {
        l_bases[rg_i] = acc_r;
        acc_r += left.rg_rows[rg_i];
    }
    let nwords = nrg * RG_WORDS;
    var hit_words: u64[>..] = [];
    hit_words.resize(nwords, 0);
    par_probe_words_i64(left.i64s[..], left.valid_words[..], left.chunks[..], l_ncols, l_col,
                        heads[..], r_keys[..], r_next[..], mask, nwords, hit_words[..]);
    for rg_i in 0..nrg {
        let c = left.chunks[rg_i * l_ncols + l_col];
        let base = l_bases[rg_i];
        let nw = (c.len + 63) >> 6;
        for w in 0..nw {
            var word = hit_words[rg_i * RG_WORDS + w];
            while word != 0 {
                let i = (w << 6) + ctz(word);
                let k = left.i64s[c.off + i];
                var cur: i64 = heads[(hash_i64(k) & mask) as! i64];
                while cur >= 0 {
                    if r_keys[cur] == k {
                        result.push(JoinMatch { left_row: base + i, right_row: cur });
                    }
                    cur = r_next[cur];
                }
                word &= word - 1;
            }
        }
    }
    return result;
}

inline fn topk_f64_worse(va: f64, ra: i64, vb: f64, rb: i64) -> bool {
    if va != vb { return va < vb; }
    return ra > rb;
}

inline fn topk_f64_sift_down(h_vals: f64[:], h_rows: i64[:], n: i64, i0: i64) {
    var i = i0;
    loop {
        let l = i * 2 + 1;
        if l >= n { break; }
        let r = l + 1;
        var best = l;
        if r < n && topk_f64_worse(h_vals[r], h_rows[r], h_vals[l], h_rows[l]) {
            best = r;
        }
        if !topk_f64_worse(h_vals[best], h_rows[best], h_vals[i], h_rows[i]) { break; }
        let tv = h_vals[i]; h_vals[i] = h_vals[best]; h_vals[best] = tv;
        let tr = h_rows[i]; h_rows[i] = h_rows[best]; h_rows[best] = tr;
        i = best;
    }
}

// 4-lane AVX2 `cmplt_f64x4` fast-skip for non-null Top-K chunks once the min-heap is full (`CP-132`).
simd fn topk_f64_scan_full(vals: const f64[:], off: i64, n: i64, row_base: i64,
                           h_vals: f64[:], h_rows: i64[:], k: i64) {
    var thresh = h_vals[0];
    var vt = vsimd::splat_f64x4(thresh);
    var i: i64 = 0;
    while i + 4 <= n {
        let vx = vsimd::load_f64x4(vals, off + i);
        let bm = vsimd::movemask_f64x4(vsimd::cmplt_f64x4(vt, vx));
        if bm != 0 {
            var m = bm;
            while m != 0 {
                let lane = ctz(m);
                let x = vals[off + i + lane];
                if x > h_vals[0] {
                    h_vals[0] = x;
                    h_rows[0] = row_base + i + lane;
                    topk_f64_sift_down(h_vals, h_rows, k, 0);
                    thresh = h_vals[0];
                    vt = vsimd::splat_f64x4(thresh);
                }
                m &= m - 1;
            }
        }
        i += 4;
    }
    while i < n {
        let x = vals[off + i];
        if x > h_vals[0] {
            h_vals[0] = x;
            h_rows[0] = row_base + i;
            topk_f64_sift_down(h_vals, h_rows, k, 0);
        }
        i += 1;
    }
}

// Stage 43B/43E: Streaming `O(k)` min-heap + ZoneMap skip + 4-lane AVX2 `cmplt_f64x4` fast-skip!
fn topk_rows_f64(tbl: const Table&, col: i64, k: i64, idx_out: i64[>..]&) {
    idx_out.clear();
    if k <= 0 || tbl.rg_rows.len == 0 { return; }
    let ncols = tbl.schema.len;
    if col < 0 || col >= ncols { return; }
    var h_vals: f64[>..] = [];
    var h_rows: i64[>..] = [];
    var row_base: i64 = 0;
    for rgi in 0..tbl.rg_rows.len {
        let c = tbl.chunks[rgi * ncols + col];
        if c.zone.non_null_count == 0 {
            row_base += c.len;
            continue;
        }
        // Monotonic row indices guarantee any later row with x == h_vals[0] has a larger row id and loses tie-break!
        if h_vals.len == k && !zone_may_match_gt(c.zone, f64_to_zone_u64(h_vals[0])) {
            row_base += c.len;
            continue;
        }
        if !c.has_null {
            let off = c.off;
            if h_vals.len == k {
                topk_f64_scan_full(tbl.f64s[..], off, c.len, row_base, h_vals[..], h_rows[..], k);
            } else {
                var i: i64 = 0;
                while i < c.len && h_vals.len < k {
                    let x = tbl.f64s[off + i];
                    if x == x {
                        var j = h_vals.len;
                        h_vals.push(x);
                        h_rows.push(row_base + i);
                        while j > 0 {
                            let p = (j - 1) >> 1;
                            if !topk_f64_worse(h_vals[j], h_rows[j], h_vals[p], h_rows[p]) { break; }
                            let tv = h_vals[j]; h_vals[j] = h_vals[p]; h_vals[p] = tv;
                            let tr = h_rows[j]; h_rows[j] = h_rows[p]; h_rows[p] = tr;
                            j = p;
                        }
                    }
                    i += 1;
                }
                if i < c.len && h_vals.len == k {
                    topk_f64_scan_full(tbl.f64s[..], off + i, c.len - i, row_base + i, h_vals[..], h_rows[..], k);
                }
            }
        } else {
            for i in 0..c.len {
                if !chunk_is_valid(tbl, c, i) { continue; }
                let x = tbl.f64s[c.off + i];
                if x != x { continue; }
                let row = row_base + i;
                if h_vals.len < k {
                    var j = h_vals.len;
                    h_vals.push(x);
                    h_rows.push(row);
                    while j > 0 {
                        let p = (j - 1) >> 1;
                        if !topk_f64_worse(h_vals[j], h_rows[j], h_vals[p], h_rows[p]) { break; }
                        let tv = h_vals[j]; h_vals[j] = h_vals[p]; h_vals[p] = tv;
                        let tr = h_rows[j]; h_rows[j] = h_rows[p]; h_rows[p] = tr;
                        j = p;
                    }
                } else if x > h_vals[0] {
                    h_vals[0] = x;
                    h_rows[0] = row;
                    topk_f64_sift_down(h_vals[..], h_rows[..], k, 0);
                }
            }
        }
        row_base += c.len;
    }
    let m = h_rows.len;
    if m == 0 { return; }
    var sz = m;
    while sz > 1 {
        sz -= 1;
        let tv = h_vals[0]; h_vals[0] = h_vals[sz]; h_vals[sz] = tv;
        let tr = h_rows[0]; h_rows[0] = h_rows[sz]; h_rows[sz] = tr;
        topk_f64_sift_down(h_vals[..], h_rows[..], sz, 0);
    }
    for j in 0..m { idx_out.push(h_rows[j]); }
}

// 128-byte aligned SoA 2,048-row morsel table (`GS_ASSUME_ALIGNED(..., 128)` emitted automatically).
soa struct MorselRow {
    grp:    u32,
    metric: f32,
    val:    f64,
}

root struct SoaMorselTable {
    rows:     MorselRow[>..] = [],
    zones:    ZoneMap[>..]   = [], // 1 zone map per 2,048-row morsel
    starts:   i64[>..]       = [],
    lens:     i64[>..]       = [],
    max_grp:  u32            = 0,
    has_rows: bool           = false,
}

fn append_soa_morsel(st: SoaMorselTable&, grps: const u32[:], metrics: const f32[:], vals: const f64[:]) {
    let n = grps.len;
    assert(n >= 0 && n <= RG_ROWS && metrics.len == n && vals.len == n);
    let base = st.rows.len;
    var zm = ZoneMap {};
    for i in 0..n {
        let g = grps[i];
        let x = metrics[i];
        if !st.has_rows || g > st.max_grp { st.max_grp = g; st.has_rows = true; }
        st.rows.push(MorselRow { grp: g, metric: x, val: vals[i] });
        if x != x { zm.has_nan = true; }
        else { zone_update(zm, f32_to_zone_u64(x)); }
    }
    st.starts.push(base);
    st.lens.push(n);
    st.zones.push(zm);
}

simd fn worker_soa_groupby_tile64(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                                  zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                                  m_lo: i64, m_hi: i64, thresh: f32, t_zone: u64, g_base: i64) -> GroupTile64 {
    var sums: f64[64] = [0.0; 64];
    var counts: i64[64] = [0; 64];
    for mi in m_lo..m_hi {
        if !zone_may_match_gt(zones[mi], t_zone) { continue; }
        let s0 = starts[mi];
        let n = lens[mi];
        let m_sl = metrics[s0..s0 + n];
        var r: i64 = 0;
        while r + 8 <= n {
            var m = gt_f32_mask8_par(m_sl, r, thresh);
            while m != 0 {
                let lane = ctz(m);
                let idx = s0 + r + lane;
                let g = grps[idx] - g_base;
                if g >= 0 && g < 64 {
                    sums[g] += vals[idx];
                    counts[g] += 1;
                }
                m &= m - 1;
            }
            r += 8;
        }
        while r < n {
            if m_sl[r] > thresh {
                let g = grps[s0 + r] - g_base;
                if g >= 0 && g < 64 {
                    sums[g] += vals[s0 + r];
                    counts[g] += 1;
                }
            }
            r += 1;
        }
    }
    return GroupTile64 { sums: sums, counts: counts };
}

simd fn worker_soa_groupby_tile256(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                                   zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                                   m_lo: i64, m_hi: i64, thresh: f32, t_zone: u64, g_base: i64) -> GroupTile256 {
    var sums: f64[256] = [0.0; 256];
    var counts: i64[256] = [0; 256];
    for mi in m_lo..m_hi {
        if !zone_may_match_gt(zones[mi], t_zone) { continue; }
        let s0 = starts[mi];
        let n = lens[mi];
        let m_sl = metrics[s0..s0 + n];
        var r: i64 = 0;
        while r + 8 <= n {
            var m = gt_f32_mask8_par(m_sl, r, thresh);
            while m != 0 {
                let lane = ctz(m);
                let idx = s0 + r + lane;
                let g = grps[idx] - g_base;
                if g >= 0 && g < 256 {
                    sums[g] += vals[idx];
                    counts[g] += 1;
                }
                m &= m - 1;
            }
            r += 8;
        }
        while r < n {
            if m_sl[r] > thresh {
                let g = grps[s0 + r] - g_base;
                if g >= 0 && g < 256 {
                    sums[g] += vals[s0 + r];
                    counts[g] += 1;
                }
            }
            r += 1;
        }
    }
    return GroupTile256 { sums: sums, counts: counts };
}

simd fn direct_soa_groupby_single(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                                  zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                                  thresh: f32, t_zone: u64, num_groups: i64,
                                  out_sums: f64[:], out_counts: i64[:]) {
    for mi in 0..zones.len {
        if !zone_may_match_gt(zones[mi], t_zone) { continue; }
        let s0 = starts[mi];
        let n = lens[mi];
        let m_sl = metrics[s0..s0 + n];
        var r: i64 = 0;
        while r + 8 <= n {
            var m = gt_f32_mask8(m_sl, r, thresh);
            while m != 0 {
                let lane = ctz(m);
                let idx = s0 + r + lane;
                let g = grps[idx] as i64;
                if g >= 0 && g < num_groups {
                    out_sums[g] += vals[idx];
                    out_counts[g] += 1;
                }
                m &= m - 1;
            }
            r += 8;
        }
        while r < n {
            if m_sl[r] > thresh {
                let g = grps[s0 + r] as i64;
                if g >= 0 && g < num_groups {
                    out_sums[g] += vals[s0 + r];
                    out_counts[g] += 1;
                }
            }
            r += 1;
        }
    }
}

inline fn sparse512_acc(g: i64, v: f64, num_groups: i64,
                        my_k: i32[:], my_s: f64[:], my_c: i64[:], used: i64&) -> bool {
    if g < 0 || g >= num_groups { return true; }
    if g > 2147483647 { return false; }
    let g32 = g as! i32;
    var slot = ((((g as u32) * 0x9E3779B1) >> 23) & 511) as i64;
    for _ in 0..32 {
        let k = my_k[slot];
        if k == g32 {
            my_s[slot] += v;
            my_c[slot] += 1;
            return true;
        }
        if k < 0 {
            if used >= 320 { return false; }
            my_k[slot] = g32;
            my_s[slot] = v;
            my_c[slot] = 1;
            used += 1;
            return true;
        }
        slot = (slot + 1) & 511;
    }
    return false;
}

// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): Single-pass L1D 512-slot open-addressed sparse accumulator
// eliminating the `while g_base < num_groups` multi-pass rescan cliff (e.g., 1-tuple `grp[0]=65536` = 102.7x!).
// Returns `0` on complete single-pass accumulation, or `1` if >320 distinct active groups trigger dense fallback.
simd fn worker_soa_groupby_sparse512(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                                     zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                                     m_lo: i64, m_hi: i64, thresh: f32, t_zone: u64, num_groups: i64,
                                     my_k: i32[:], my_s: f64[:], my_c: i64[:]) -> i64 {
    if my_k.len < 512 || my_s.len < 512 || my_c.len < 512 { return 1; }
    var used: i64 = 0;
    for mi in m_lo..m_hi {
        if !zone_may_match_gt(zones[mi], t_zone) { continue; }
        let s0 = starts[mi];
        let n = lens[mi];
        let m_sl = metrics[s0..s0 + n];
        var r: i64 = 0;
        while r + 8 <= n {
            var m = gt_f32_mask8_par(m_sl, r, thresh);
            while m != 0 {
                let lane = ctz(m);
                let idx = s0 + r + lane;
                if !sparse512_acc(grps[idx], vals[idx], num_groups, my_k, my_s, my_c, used) { return 1; }
                m &= m - 1;
            }
            r += 8;
        }
        while r < n {
            if m_sl[r] > thresh {
                let idx = s0 + r;
                if !sparse512_acc(grps[idx], vals[idx], num_groups, my_k, my_s, my_c, used) { return 1; }
            }
            r += 1;
        }
    }
    return 0;
}

simd fn worker_soa_groupby_dense_slice(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                                       zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                                       m_lo: i64, m_hi: i64, thresh: f32, t_zone: u64, num_groups: i64,
                                       my_s: f64[:], my_c: i64[:]) {
    if my_s.len < num_groups || my_c.len < num_groups { return; }
    for mi in m_lo..m_hi {
        if !zone_may_match_gt(zones[mi], t_zone) { continue; }
        let s0 = starts[mi];
        let n = lens[mi];
        let m_sl = metrics[s0..s0 + n];
        var r: i64 = 0;
        while r + 8 <= n {
            var m = gt_f32_mask8_par(m_sl, r, thresh);
            while m != 0 {
                let lane = ctz(m);
                let idx = s0 + r + lane;
                let g = grps[idx] as i64;
                if g >= 0 && g < num_groups {
                    my_s[g] += vals[idx];
                    my_c[g] += 1;
                }
                m &= m - 1;
            }
            r += 8;
        }
        while r < n {
            if m_sl[r] > thresh {
                let g = grps[s0 + r] as i64;
                if g >= 0 && g < num_groups {
                    my_s[g] += vals[s0 + r];
                    my_c[g] += 1;
                }
            }
            r += 1;
        }
    }
}

fn par_soa_groupby_inner(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                         zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                         thresh: f32, num_groups: i64, out_sums: f64[>..]&, out_counts: i64[>..]&) {
    let nm = zones.len;
    if nm <= 0 || num_groups <= 0 || out_sums.len < num_groups || out_counts.len < num_groups ||
       starts.len < nm || lens.len < nm || thresh != thresh {
        return;
    }
    let t_zone = f32_to_zone_u64(thresh);
    let hw = max(hardware_threads(), 1);
    let nw = min(hw, nm);
    if nw == 1 {
        direct_soa_groupby_single(grps, metrics, vals, zones, starts, lens, thresh, t_zone, num_groups,
                                  out_sums[..], out_counts[..]);
        return;
    }
    if num_groups <= 64 {
        var partials: GroupTile64[>..] = [];
        partials.resize(nw, GroupTile64 {});
        par for wi in 0..nw {
            let lo = (wi * nm) / nw;
            let hi = ((wi + 1) * nm) / nw;
            partials[wi] = worker_soa_groupby_tile64(grps, metrics, vals, zones, starts, lens,
                                                     lo, hi, thresh, t_zone, 0);
        }
        for wi in 0..nw {
            tile64_merge(partials[wi], 0, num_groups, out_sums, out_counts);
        }
        return;
    }
    #if TARGET_OS != "wasi" {
        if num_groups <= 256 {
            var partials: GroupTile256[>..] = [];
            partials.resize(nw, GroupTile256 {});
            par for wi in 0..nw {
                let lo = (wi * nm) / nw;
                let hi = ((wi + 1) * nm) / nw;
                partials[wi] = worker_soa_groupby_tile256(grps, metrics, vals, zones, starts, lens,
                                                          lo, hi, thresh, t_zone, 0);
            }
            for wi in 0..nw {
                tile256_merge(partials[wi], 0, num_groups, out_sums, out_counts);
            }
            return;
        }
    }
    // Single-pass L1D sparse open-addressed fallback for `num_groups > 256` (or `> 64` on WASI).
    if num_groups <= 2147483647 {
        var ht_k: i32[>..] = []; ht_k.resize(nw * 512, -1);
        var ht_s: f64[>..] = []; ht_s.resize(nw * 512, 0.0);
        var ht_c: i64[>..] = []; ht_c.resize(nw * 512, 0);
        var ovf:  i64[>..] = []; ovf.resize(nw, 0);
        par for wi in 0..nw {
            let lo = (wi * nm) / nw;
            let hi = ((wi + 1) * nm) / nw;
            let my_k = ht_k.chunk(wi, nw);
            let my_s = ht_s.chunk(wi, nw);
            let my_c = ht_c.chunk(wi, nw);
            ovf[wi] = worker_soa_groupby_sparse512(grps, metrics, vals, zones, starts, lens,
                                                   lo, hi, thresh, t_zone, num_groups, my_k, my_s, my_c);
        }
        var any_ovf = false;
        for wi in 0..nw { if ovf[wi] != 0 { any_ovf = true; break; } }
        if !any_ovf {
            for wi in 0..nw {
                let base = wi * 512;
                for s in 0..512 {
                    let g = ht_k[base + s] as i64;
                    if g >= 0 && g < num_groups {
                        out_sums[g] += ht_s[base + s];
                        out_counts[g] += ht_c[base + s];
                    }
                }
            }
            return;
        }
    }
    // True dense high-cardinality (>320 distinct active groups/worker): single-pass dense parallel (64B-padded) or direct O(N).
    let max_per_w = 262144 / nw;
    if num_groups <= max_per_w {
        let stride = (num_groups + 7) & ~7;
        if stride <= max_per_w {
            var d_s: f64[>..] = []; d_s.resize(nw * stride, 0.0);
            var d_c: i64[>..] = []; d_c.resize(nw * stride, 0);
            par for wi in 0..nw {
                let lo = (wi * nm) / nw;
                let hi = ((wi + 1) * nm) / nw;
                let my_s = d_s.chunk(wi, nw);
                let my_c = d_c.chunk(wi, nw);
                worker_soa_groupby_dense_slice(grps, metrics, vals, zones, starts, lens,
                                               lo, hi, thresh, t_zone, num_groups, my_s, my_c);
            }
            for wi in 0..nw {
                let base = wi * stride;
                for g in 0..num_groups {
                    if d_c[base + g] != 0 {
                        out_sums[g] += d_s[base + g];
                        out_counts[g] += d_c[base + g];
                    }
                }
            }
            return;
        }
    }
    direct_soa_groupby_single(grps, metrics, vals, zones, starts, lens, thresh, t_zone, num_groups,
                              out_sums[..], out_counts[..]);
}

fn par_soa_filter_groupby(st: const SoaMorselTable&, thresh: f32, num_groups: i64,
                          out_sums: f64[>..]&, out_counts: i64[>..]&) {
    out_sums.clear();
    out_counts.clear();
    if num_groups <= 0 { return; }
    out_sums.resize(num_groups, 0.0);
    out_counts.resize(num_groups, 0);
    if st.zones.len == 0 || thresh != thresh { return; }
    par_soa_groupby_inner(st.rows.grp[..], st.rows.metric[..], st.rows.val[..],
                          st.zones[..], st.starts[..], st.lens[..],
                          thresh, num_groups, out_sums, out_counts);
}

// 95/5 auto-inferred SoA parallel filter + group-by (tracks `st.max_grp` automatically!).
fn par_soa_filter_groupby_auto(st: const SoaMorselTable&, thresh: f32,
                               out_sums: f64[>..]&, out_counts: i64[>..]&) {
    let ng = if !st.has_rows { 0 } else if st.max_grp >= 1048575 { 1048576 } else { (st.max_grp as i64) + 1 };
    par_soa_filter_groupby(st, thresh, ng, out_sums, out_counts);
}

// ============================================================================
// Stage 40C: Shared 4-Bit FastScan Scoring & Single-LSN `WalLearner` RYW Consumer
// ============================================================================
// Reuses `vsimd::fastscan32_lut4_acc` (4x memory bandwidth relief over `f32` scans!).
// Preconditions: `lut32[i] <= 60` (`4*60 <= 255`), `0 <= cbytes <= 16_777_216` even, finite `scale`/`bias`.
simd fn fastscan32_score_u4(lut32: const u8[:], packed_blk: const u8[:], cbytes: i64,
                            n_vecs: i64, scale: f32, bias: f32, scores_out: f32[:]) {
    assert(n_vecs >= 0 && n_vecs <= 32 && scores_out.len >= n_vecs);
    assert(scale == scale && scale >= -1.0e30 && scale <= 1.0e30);
    assert(bias == bias && bias >= -1.0e30 && bias <= 1.0e30);
    if n_vecs == 0 { return; }
    var totals: u32[32] = [0; 32];
    vsimd::fastscan32_lut4_acc(lut32, packed_blk, cbytes, totals[..]);
    for i in 0..n_vecs {
        scores_out[i] = totals[i] * scale + bias;
    }
}

// Encodes a 3-column analytical WAL delta row `(grp: u32, metric: f32, val: f64)` (16 B).
fn table_encode_wal_row_u32_f32_f64(grp: u32, metric: f32, val: f64, out: u8[>..]&) {
    out.clear();
    out.resize(16, 0);
    binary::put_u32le(out[..], 0, grp);
    binary::put_u32le(out[..], 4, binary::bits_of_f32(metric));
    binary::put_u64le(out[..], 8, binary::bits_of_f64(val));
}

// Pure-stdlib `WalLearner` RYW consumer for `Table` (matches `learner_apply_wal_chunk_with<F>` signature).
// Appends a 1-row row-group matching a `(U32, F32, F64)` schema on `OP_PUT (1)` and advances `tbl.read_lsn`
// monotonically on `OP_PUT` / `OP_DEL (2)` so OLTP + OLAP + Search share ONE single-LSN causal frontier!
fn table_apply_wal_op(tbl: Table&, op: u8, table_id: u8, lsn: u64,
                      key: const u8[:], val: const u8[:], target_table_id: u8 = 3) -> bool {
    let _ = key.len;
    // Idempotent replay guard: already-applied `lsn <= tbl.read_lsn` is a clean no-op!
    if lsn > 0 && lsn <= tbl.read_lsn { return true; }
    if table_id != target_table_id {
        if lsn > tbl.read_lsn { tbl.read_lsn = lsn; }
        return true;
    }
    if op == 2 { // OP_DEL tombstone advances RYW watermark cleanly
        if lsn > tbl.read_lsn { tbl.read_lsn = lsn; }
        return true;
    }
    if op == 1 {
        if val.len != 16 || tbl.schema.len != 3 { return false; }
        if tbl.schema[0].col_type != ColType.U32 ||
           tbl.schema[1].col_type != ColType.F32 ||
           tbl.schema[2].col_type != ColType.F64 {
            return false;
        }
        let g = binary::u32le(val, 0);
        let m = binary::f32_of_bits(binary::u32le(val, 4));
        let v = binary::f64_of_bits(binary::u64le(val, 8));
        // Stage 43B: 2,048-row Tail-RG Coalescing (immediate `total_rows` visibility, 49 full RGs per 100k ops!).
        var coalesced = false;
        if tbl.rg_rows.len > 0 {
            let last_rg = tbl.rg_rows.len - 1;
            let base = last_rg * 3;
            if tbl.rg_rows[last_rg] < RG_ROWS && tbl.chunks.len == base + 3 {
                let c0 = tbl.chunks[base];
                let c1 = tbl.chunks[base + 1];
                let c2 = tbl.chunks[base + 2];
                if !c0.has_null && !c1.has_null && !c2.has_null &&
                   c0.codec == Codec.Plain && c1.codec == Codec.Plain && c2.codec == Codec.Plain &&
                   c0.off + c0.len == tbl.u32s.len &&
                   c1.off + c1.len == tbl.f32s.len &&
                   c2.off + c2.len == tbl.f64s.len {
                    tbl.u32s.push(g);
                    tbl.f32s.push(m);
                    tbl.f64s.push(v);
                    tbl.chunks[base].len += 1;
                    zone_update(tbl.chunks[base].zone, g);
                    tbl.chunks[base + 1].len += 1;
                    if m != m { tbl.chunks[base + 1].zone.has_nan = true; }
                    else { zone_update(tbl.chunks[base + 1].zone, f32_to_zone_u64(m)); }
                    tbl.chunks[base + 2].len += 1;
                    if v != v { tbl.chunks[base + 2].zone.has_nan = true; }
                    else { zone_update(tbl.chunks[base + 2].zone, f64_to_zone_u64(v)); }
                    tbl.rg_rows[last_rg] += 1;
                    tbl.total_rows += 1;
                    coalesced = true;
                }
            }
        }
        if !coalesced {
            let ga: u32[1] = [g];
            let ma: f32[1] = [m];
            let va: f64[1] = [v];
            push_rg_header(tbl, 1);
            append_u32_chunk(tbl, ga[..]);
            append_f32_chunk(tbl, ma[..]);
            append_f64_chunk(tbl, va[..]);
        }
        if lsn > tbl.read_lsn { tbl.read_lsn = lsn; }
        return true;
    }
    return false;
}

// ============================================================================
// Stage 43C: 98% Analytical Query Surface — General `i64`/`Str` Hash GroupBy
// (`MIN`/`MAX`/`AVG`/`COUNT(DISTINCT)`), Left/Semi/Anti Hash Joins,
// `ROW_NUMBER`/`LAG`/Running-`SUM` Window Functions, & `#record`->`Columns` Bridge!
// ============================================================================

struct HashGroupRes {
    key_i64:      i64 = 0,
    key_off:      i64 = 0,
    key_len:      i64 = 0,
    count:        i64 = 0,
    distinct_cnt: i64 = 0,
    sum:          f64 = 0.0,
    min_v:        f64 = 0.0,
    max_v:        f64 = 0.0,
    avg_v:        f64 = 0.0,
}

pure fn gc_mix64(x0: u64) -> u64 {
    var x = x0 ^ (x0 >> 30);
    x *= 0xBF58476D1CE4E5B9;
    x ^= x >> 27;
    x *= 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

// Distinct `(group_idx, val_bits)` open-addressed set helper for exact `COUNT(DISTINCT)`.
fn gc_distinct_add(ht_g: i32[>..]&, ht_v: u64[>..]&, gidx: i32, vbits: u64, used: i64&) -> bool {
    if ht_g.len == 0 || (used + 1) * 2 >= ht_g.len {
        let ncap = if ht_g.len == 0 { 64 } else { ht_g.len * 2 };
        var ng: i32[>..] = []; ng.resize(ncap, -1);
        var nv: u64[>..] = []; nv.resize(ncap, 0);
        let nmask = (ncap - 1) as! u64;
        for i in 0..ht_g.len {
            if ht_g[i] >= 0 {
                var p = (gc_mix64(((ht_g[i] as u64) << 32) ^ ht_v[i]) & nmask) as! i64;
                while ng[p] >= 0 { p = (p + 1) & (ncap - 1); }
                ng[p] = ht_g[i]; nv[p] = ht_v[i];
            }
        }
        ht_g.clear(); ht_g.append(ng[..]);
        ht_v.clear(); ht_v.append(nv[..]);
    }
    let cap = ht_g.len;
    let mask = (cap - 1) as! u64;
    var p = (gc_mix64(((gidx as u64) << 32) ^ vbits) & mask) as! i64;
    while true {
        if ht_g[p] < 0 {
            ht_g[p] = gidx; ht_v[p] = vbits; used += 1;
            return true;
        }
        if ht_g[p] == gidx && ht_v[p] == vbits { return false; }
        p = (p + 1) & (cap - 1);
    }
    return false;
}

// General `i64`-keyed Hash GroupBy computing exact `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, & opt-in `COUNT(DISTINCT)`!
// Handles ALL `I64` (`Plain`/`Dod64`) and `F64` (`Plain`/`Alp`/`Alprd`) codecs transparently!
fn hash_groupby_i64_f64(tbl: const Table&, group_col: i64, val_col: i64,
                        out_groups: HashGroupRes[>..]&, want_distinct: bool = true) -> bool {
    out_groups.clear();
    if group_col < 0 || group_col >= tbl.schema.len || val_col < 0 || val_col >= tbl.schema.len { return false; }
    if tbl.schema[group_col].col_type != ColType.I64 || tbl.schema[val_col].col_type != ColType.F64 { return false; }
    var ht_k: i64[>..] = []; ht_k.resize(64, 0);
    var ht_v: i32[>..] = []; ht_v.resize(64, -1);
    var d_g: i32[>..] = []; var d_v: u64[>..] = []; var d_used: i64 = 0;
    var g_buf: i64[>..] = [];
    var v_buf: f64[>..] = [];

    for rg in 0..tbl.rg_rows.len {
        let gc = chunk_at(tbl, rg, group_col);
        let vc = chunk_at(tbl, rg, val_col);
        let g_plain = gc.codec == Codec.Plain;
        let v_plain = vc.codec == Codec.Plain;
        if !g_plain { if !chunk_materialize_i64(tbl, gc, g_buf) { return false; } }
        if !v_plain { if !chunk_materialize_f64(tbl, vc, v_buf) { return false; } }
        for r in 0..gc.len {
            if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
            let gk = if g_plain { tbl.i64s[gc.off + r] } else { g_buf[r] };
            let fv = if v_plain { tbl.f64s[vc.off + r] } else { v_buf[r] };
            if fv != fv { continue; } // SQL ignores NaN in aggregates
            if (out_groups.len + 1) * 2 >= ht_v.len {
                let ncap = ht_v.len * 2;
                var nk: i64[>..] = []; nk.resize(ncap, 0);
                var nv: i32[>..] = []; nv.resize(ncap, -1);
                let nm = (ncap - 1) as! u64;
                for i in 0..ht_v.len {
                    if ht_v[i] >= 0 {
                        var p = (gc_mix64(ht_k[i] as! u64) & nm) as! i64;
                        while nv[p] >= 0 { p = (p + 1) & (ncap - 1); }
                        nk[p] = ht_k[i]; nv[p] = ht_v[i];
                    }
                }
                ht_k.clear(); ht_k.append(nk[..]);
                ht_v.clear(); ht_v.append(nv[..]);
            }
            let cap = ht_v.len;
            var p = (gc_mix64(gk as! u64) & ((cap - 1) as! u64)) as! i64;
            var gi: i32 = -1;
            while true {
                if ht_v[p] < 0 {
                    gi = out_groups.len as! i32;
                    ht_k[p] = gk; ht_v[p] = gi;
                    out_groups.push(HashGroupRes {
                        key_i64: gk, count: 1, distinct_cnt: 0, sum: fv, min_v: fv, max_v: fv, avg_v: fv,
                    });
                    break;
                }
                if ht_k[p] == gk {
                    gi = ht_v[p];
                    out_groups[gi].count += 1;
                    out_groups[gi].sum += fv;
                    if fv < out_groups[gi].min_v { out_groups[gi].min_v = fv; }
                    if fv > out_groups[gi].max_v { out_groups[gi].max_v = fv; }
                    break;
                }
                p = (p + 1) & (cap - 1);
            }
            if want_distinct {
                let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
                if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                    out_groups[gi].distinct_cnt += 1;
                }
            }
        }
    }
    for i in 0..out_groups.len {
        if out_groups[i].count > 0 {
            out_groups[i].avg_v = out_groups[i].sum / out_groups[i].count;
        }
    }
    return true;
}

// Stage 53B (`PartLog64`): Flat-slab lock-free 64-partition L2-resident parallel GroupBy & exact `COUNT(DISTINCT)`!
// Deterministic across `1..N` vCPUs, unbounded group cardinality (`>131k`), `-0.0 == +0.0`, NaN-safe, all codecs.
struct PartKvI64 { key: i64 = 0, val: f64 = 0.0 }

fn sort_hash_groups_by_i64(gs: HashGroupRes[:]) {
    let n = gs.len;
    if n <= 1 { return; }
    // Deterministic in-place heapsort (O(N log N) worst-case, 0 recursion stack!).
    var start = (n >> 1) - 1;
    while start >= 0 {
        var root = start;
        loop {
            let child = (root << 1) + 1;
            if child >= n { break; }
            var swap_i = root;
            if gs[swap_i].key_i64 < gs[child].key_i64 { swap_i = child; }
            if child + 1 < n && gs[swap_i].key_i64 < gs[child + 1].key_i64 { swap_i = child + 1; }
            if swap_i == root { break; }
            let tmp = gs[root]; gs[root] = gs[swap_i]; gs[swap_i] = tmp;
            root = swap_i;
        }
        start -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let tmp = gs[end]; gs[end] = gs[0]; gs[0] = tmp;
        var root: i64 = 0;
        loop {
            let child = (root << 1) + 1;
            if child >= end { break; }
            var swap_i = root;
            if gs[swap_i].key_i64 < gs[child].key_i64 { swap_i = child; }
            if child + 1 < end && gs[swap_i].key_i64 < gs[child + 1].key_i64 { swap_i = child + 1; }
            if swap_i == root { break; }
            let t2 = gs[root]; gs[root] = gs[swap_i]; gs[swap_i] = t2;
            root = swap_i;
        }
        end -= 1;
    }
}

// Zero-alloc fixed-buffer histogram & scatter helpers for §11.3 `par for`!
fn worker_hist_i64_plain_part64(i64s: const i64[:], f64s: const f64[:], vwords: const u64[:],
                                chunks: const ChunkMeta[:], ncols: i64, group_col: i64, val_col: i64,
                                lo_rg: i64, hi_rg: i64) -> PartHist64 {
    var h = PartHist64 {};
    var cnts: i64[64] = [0; 64];
    for rg in lo_rg..hi_rg {
        let base = rg * ncols;
        let gc = chunks[base + group_col];
        let vc = chunks[base + val_col];
        for r in 0..gc.len {
            if !valid_at(vwords, gc.valid_off, r) || !valid_at(vwords, vc.valid_off, r) { continue; }
            let fv = f64s[vc.off + r];
            if fv != fv { continue; }
            let gk = i64s[gc.off + r];
            let p = ((gc_mix64(gk as! u64) >> 58) & 63) as! i64;
            cnts[p] += 1;
        }
    }
    var acc: i64 = 0;
    for p in 0..64 { h.offs[p] = acc; acc += cnts[p]; }
    h.offs[64] = acc;
    return h;
}

fn worker_scatter_i64_plain_part64(i64s: const i64[:], f64s: const f64[:], vwords: const u64[:],
                                   chunks: const ChunkMeta[:], ncols: i64, group_col: i64, val_col: i64,
                                   lo_rg: i64, hi_rg: i64, h: const PartHist64&, dst: PartKvI64[:]) {
    var cur: i64[64] = [0; 64];
    for p in 0..64 { cur[p] = h.offs[p]; }
    for rg in lo_rg..hi_rg {
        let base = rg * ncols;
        let gc = chunks[base + group_col];
        let vc = chunks[base + val_col];
        for r in 0..gc.len {
            if !valid_at(vwords, gc.valid_off, r) || !valid_at(vwords, vc.valid_off, r) { continue; }
            let fv = f64s[vc.off + r];
            if fv != fv { continue; }
            let gk = i64s[gc.off + r];
            let p = ((gc_mix64(gk as! u64) >> 58) & 63) as! i64;
            let idx = cur[p];
            cur[p] = idx + 1;
            dst[idx] = PartKvI64 { key: gk, val: fv };
        }
    }
}

fn worker_hist_flat_part64(keys: const i64[:], vals: const f64[:], lo: i64, hi: i64) -> PartHist64 {
    var h = PartHist64 {};
    var cnts: i64[64] = [0; 64];
    for i in lo..hi {
        let fv = vals[i];
        if fv != fv { continue; }
        let p = ((gc_mix64(keys[i] as! u64) >> 58) & 63) as! i64;
        cnts[p] += 1;
    }
    var acc: i64 = 0;
    for p in 0..64 { h.offs[p] = acc; acc += cnts[p]; }
    h.offs[64] = acc;
    return h;
}

fn worker_scatter_flat_part64(keys: const i64[:], vals: const f64[:], lo: i64, hi: i64,
                              h: const PartHist64&, dst: PartKvI64[:]) {
    var cur: i64[64] = [0; 64];
    for p in 0..64 { cur[p] = h.offs[p]; }
    for i in lo..hi {
        let fv = vals[i];
        if fv != fv { continue; }
        let gk = keys[i];
        let p = ((gc_mix64(gk as! u64) >> 58) & 63) as! i64;
        let idx = cur[p];
        cur[p] = idx + 1;
        dst[idx] = PartKvI64 { key: gk, val: fv };
    }
}

// Zero-alloc fixed-capacity L2-resident partition reducer (`ht_cap` pre-sized >= `2 * max_p_rows`, 0 rehashes!).
fn reduce_i64_part64_fixed(all_pairs: const PartKvI64[:], stride: i64, whists: const PartHist64[:],
                           p: i64, want_distinct: bool,
                           ht_k: i64[:], ht_v: i32[:], d_g: i32[:], d_v: u64[:],
                           out_slice: HashGroupRes[:]) -> i64 {
    let cap = ht_v.len;
    let mask = (cap - 1) as! u64;
    let dcap = d_g.len;
    let dmask = if dcap > 0 { (dcap - 1) as! u64 } else { 0 };
    var ng: i64 = 0;
    for wi in 0..whists.len {
        let wbase = wi * stride;
        let s = whists[wi].offs[p];
        let e = whists[wi].offs[p + 1];
        for idx in s..e {
            let kv = all_pairs[wbase + idx];
            let gk = kv.key;
            let fv = kv.val;
            var pos = (gc_mix64(gk as! u64) & mask) as! i64;
            var gi: i32 = -1;
            while true {
                if ht_v[pos] < 0 {
                    gi = ng as! i32;
                    ht_k[pos] = gk; ht_v[pos] = gi;
                    out_slice[ng] = HashGroupRes {
                        key_i64: gk, count: 1, distinct_cnt: 0, sum: fv, min_v: fv, max_v: fv, avg_v: fv,
                    };
                    ng += 1;
                    break;
                }
                if ht_k[pos] == gk {
                    gi = ht_v[pos];
                    out_slice[gi].count += 1;
                    out_slice[gi].sum += fv;
                    if fv < out_slice[gi].min_v { out_slice[gi].min_v = fv; }
                    if fv > out_slice[gi].max_v { out_slice[gi].max_v = fv; }
                    break;
                }
                pos = (pos + 1) & (cap - 1);
            }
            if want_distinct && dcap > 0 {
                let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
                var dp = (gc_mix64(((gi as u64) << 32) ^ norm_b) & dmask) as! i64;
                while true {
                    if d_g[dp] < 0 {
                        d_g[dp] = gi; d_v[dp] = norm_b;
                        out_slice[gi].distinct_cnt += 1;
                        break;
                    }
                    if d_g[dp] == gi && d_v[dp] == norm_b { break; }
                    dp = (dp + 1) & (dcap - 1);
                }
            }
        }
    }
    for i in 0..ng {
        if out_slice[i].count > 0 { out_slice[i].avg_v = out_slice[i].sum / out_slice[i].count; }
    }
    return ng;
}

// Dynamic per-partition fallback reducer (starts at 64 slots, grows strictly with distinct keys `ng`,
// preventing 64x worst-case skew OOM when `p_stride > 8192`!).
fn reduce_i64_part64_dyn(all_pairs: const PartKvI64[:], stride: i64, whists: const PartHist64[:],
                         p: i64, want_distinct: bool, out_groups: HashGroupRes[>..]&) {
    let base_out = out_groups.len;
    var ht_k: i64[>..] = []; ht_k.resize(64, 0);
    var ht_v: i32[>..] = []; ht_v.resize(64, -1);
    var d_g: i32[>..] = []; var d_v: u64[>..] = []; var d_used: i64 = 0;
    var ng: i64 = 0;
    for wi in 0..whists.len {
        let wbase = wi * stride;
        let s = whists[wi].offs[p];
        let e = whists[wi].offs[p + 1];
        for idx in s..e {
            let kv = all_pairs[wbase + idx];
            let gk = kv.key;
            let fv = kv.val;
            if (ng + 1) * 2 >= ht_v.len {
                let ncap = ht_v.len * 2;
                var nk: i64[>..] = []; nk.resize(ncap, 0);
                var nv: i32[>..] = []; nv.resize(ncap, -1);
                let nm = (ncap - 1) as! u64;
                for i in 0..ht_v.len {
                    if ht_v[i] >= 0 {
                        var pos = (gc_mix64(ht_k[i] as! u64) & nm) as! i64;
                        while nv[pos] >= 0 { pos = (pos + 1) & (ncap - 1); }
                        nk[pos] = ht_k[i]; nv[pos] = ht_v[i];
                    }
                }
                ht_k.clear(); ht_k.append(nk[..]);
                ht_v.clear(); ht_v.append(nv[..]);
            }
            let cap = ht_v.len;
            var pos = (gc_mix64(gk as! u64) & ((cap - 1) as! u64)) as! i64;
            var gi: i32 = -1;
            while true {
                if ht_v[pos] < 0 {
                    gi = ng as! i32;
                    ht_k[pos] = gk; ht_v[pos] = gi;
                    out_groups.push(HashGroupRes {
                        key_i64: gk, count: 1, distinct_cnt: 0, sum: fv, min_v: fv, max_v: fv, avg_v: fv,
                    });
                    ng += 1;
                    break;
                }
                if ht_k[pos] == gk {
                    gi = ht_v[pos];
                    let oi = base_out + gi;
                    out_groups[oi].count += 1;
                    out_groups[oi].sum += fv;
                    if fv < out_groups[oi].min_v { out_groups[oi].min_v = fv; }
                    if fv > out_groups[oi].max_v { out_groups[oi].max_v = fv; }
                    break;
                }
                pos = (pos + 1) & (cap - 1);
            }
            if want_distinct {
                let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
                if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                    out_groups[base_out + gi].distinct_cnt += 1;
                }
            }
        }
    }
    for i in base_out..out_groups.len {
        if out_groups[i].count > 0 { out_groups[i].avg_v = out_groups[i].sum / out_groups[i].count; }
    }
}

fn par_hash_groupby_i64_f64(tbl: const Table&, group_col: i64, val_col: i64,
                            out_groups: HashGroupRes[>..]&, want_distinct: bool = true,
                            num_workers: i64 = 0) -> bool {
    out_groups.clear();
    if group_col < 0 || group_col >= tbl.schema.len || val_col < 0 || val_col >= tbl.schema.len { return false; }
    if tbl.schema[group_col].col_type != ColType.I64 || tbl.schema[val_col].col_type != ColType.F64 { return false; }
    let nrg = tbl.rg_rows.len;
    if nrg == 0 { return true; }
    let ncols = tbl.schema.len;
    var all_plain = true;
    for rg in 0..nrg {
        if chunk_at(tbl, rg, group_col).codec != Codec.Plain ||
           chunk_at(tbl, rg, val_col).codec != Codec.Plain {
            all_plain = false;
            break;
        }
    }
    let req_w = if num_workers > 0 { num_workers } else { max(hardware_threads(), 1) };
    let nw = min(req_w, nrg);
    var whists: PartHist64[>..] = [];
    whists.resize(nw, PartHist64 {});
    var flat_k: i64[>..] = [];
    var flat_v: f64[>..] = [];
    if all_plain {
        if nw == 1 {
            whists[0] = worker_hist_i64_plain_part64(tbl.i64s[..], tbl.f64s[..], tbl.valid_words[..],
                                                     tbl.chunks[..], ncols, group_col, val_col, 0, nrg);
        } else {
            par for wi in 0..nw {
                let lo = (wi * nrg) / nw;
                let hi = ((wi + 1) * nrg) / nw;
                whists[wi] = worker_hist_i64_plain_part64(tbl.i64s[..], tbl.f64s[..], tbl.valid_words[..],
                                                          tbl.chunks[..], ncols, group_col, val_col, lo, hi);
            }
        }
    } else {
        var g_buf: i64[>..] = [];
        var v_buf: f64[>..] = [];
        for rg in 0..nrg {
            let gc = chunk_at(tbl, rg, group_col);
            let vc = chunk_at(tbl, rg, val_col);
            if !chunk_materialize_i64(tbl, gc, g_buf) { return false; }
            if !chunk_materialize_f64(tbl, vc, v_buf) { return false; }
            for r in 0..gc.len {
                if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
                let fv = v_buf[r];
                if fv != fv { continue; }
                flat_k.push(g_buf[r]);
                flat_v.push(fv);
            }
        }
        let fn_len = flat_k.len;
        if fn_len == 0 { return true; }
        if nw == 1 {
            whists[0] = worker_hist_flat_part64(flat_k[..], flat_v[..], 0, fn_len);
        } else {
            par for wi in 0..nw {
                let lo = (wi * fn_len) / nw;
                let hi = ((wi + 1) * fn_len) / nw;
                whists[wi] = worker_hist_flat_part64(flat_k[..], flat_v[..], lo, hi);
            }
        }
    }
    var stride: i64 = 0;
    var p_rows: i64[64] = [0; 64];
    for wi in 0..nw {
        if whists[wi].offs[64] > stride { stride = whists[wi].offs[64]; }
        for p in 0..64 { p_rows[p] += whists[wi].offs[p + 1] - whists[wi].offs[p]; }
    }
    if stride == 0 { return true; }
    var p_stride: i64 = 0;
    for p in 0..64 { if p_rows[p] > p_stride { p_stride = p_rows[p]; } }
    if p_stride == 0 { return true; }

    var all_pairs: PartKvI64[>..] = [];
    all_pairs.resize(nw * stride, PartKvI64 {});
    if all_plain {
        if nw == 1 {
            worker_scatter_i64_plain_part64(tbl.i64s[..], tbl.f64s[..], tbl.valid_words[..],
                                            tbl.chunks[..], ncols, group_col, val_col, 0, nrg, whists[0], all_pairs[..]);
        } else {
            par for wi in 0..nw {
                let lo = (wi * nrg) / nw;
                let hi = ((wi + 1) * nrg) / nw;
                let my_dst = all_pairs.chunk(wi, nw);
                worker_scatter_i64_plain_part64(tbl.i64s[..], tbl.f64s[..], tbl.valid_words[..],
                                                tbl.chunks[..], ncols, group_col, val_col, lo, hi, whists[wi], my_dst);
            }
        }
    } else {
        let fn_len = flat_k.len;
        if nw == 1 {
            worker_scatter_flat_part64(flat_k[..], flat_v[..], 0, fn_len, whists[0], all_pairs[..]);
        } else {
            par for wi in 0..nw {
                let lo = (wi * fn_len) / nw;
                let hi = ((wi + 1) * fn_len) / nw;
                let my_dst = all_pairs.chunk(wi, nw);
                worker_scatter_flat_part64(flat_k[..], flat_v[..], lo, hi, whists[wi], my_dst);
            }
        }
    }

    // Bounded L2-resident `par for p in 0..64` when `p_stride <= 8192` (<= 12 MiB cap);
    // on skewed or huge partitions (`p_stride > 8192`), grow strictly with distinct keys `ng` (0 skew OOM!).
    if p_stride <= 8192 {
        var ht_cap: i64 = 64;
        while ht_cap < p_stride * 2 + 2 { ht_cap <<= 1; }
        var all_hk: i64[>..] = []; all_hk.resize(64 * ht_cap, 0);
        var all_hv: i32[>..] = []; all_hv.resize(64 * ht_cap, -1);
        var all_dg: i32[>..] = [];
        var all_dv: u64[>..] = [];
        if want_distinct {
            all_dg.resize(64 * ht_cap, -1);
            all_dv.resize(64 * ht_cap, 0);
        } else {
            all_dg.resize(64, -1);
            all_dv.resize(64, 0);
        }
        var all_res: HashGroupRes[>..] = [];
        all_res.resize(64 * p_stride, HashGroupRes {});
        var p_lens: i64[64] = [0; 64];
        if nw == 1 {
            for p in 0..64 {
                let dlen = if want_distinct { ht_cap } else { 1 };
                p_lens[p] = reduce_i64_part64_fixed(
                    all_pairs[..], stride, whists[..], p, want_distinct,
                    all_hk[p * ht_cap..(p + 1) * ht_cap],
                    all_hv[p * ht_cap..(p + 1) * ht_cap],
                    all_dg[p * dlen..(p + 1) * dlen],
                    all_dv[p * dlen..(p + 1) * dlen],
                    all_res[p * p_stride..(p + 1) * p_stride]);
            }
        } else {
            par for p in 0..64 {
                let my_hk = all_hk.chunk(p, 64);
                let my_hv = all_hv.chunk(p, 64);
                let my_dg = all_dg.chunk(p, 64);
                let my_dv = all_dv.chunk(p, 64);
                let my_out = all_res.chunk(p, 64);
                p_lens[p] = reduce_i64_part64_fixed(
                    all_pairs[..], stride, whists[..], p, want_distinct,
                    my_hk, my_hv, my_dg, my_dv, my_out);
            }
        }
        for p in 0..64 {
            let base = p * p_stride;
            for i in 0..p_lens[p] { out_groups.push(all_res[base + i]); }
        }
    } else {
        for p in 0..64 {
            if p_rows[p] > 0 {
                reduce_i64_part64_dyn(all_pairs[..], stride, whists[..], p, want_distinct, out_groups);
            }
        }
    }
    sort_hash_groups_by_i64(out_groups[..]);
    return true;
}

// Interns string key `sk` into `(ht_h, ht_v, out_keys_buf, out_groups)`, returning global group index `gi`.
fn hash_groupby_str_intern(ht_h: u64[>..]&, ht_v: i32[>..]&,
                           out_keys_buf: u8[>..]&, out_groups: HashGroupRes[>..]&,
                           sk: const u8[:]) -> i32 {
    let h = dict_hash_bytes(sk);
    if ht_v.len == 0 || (out_groups.len + 1) * 2 >= ht_v.len {
        let ncap = if ht_v.len == 0 { 64 } else { ht_v.len * 2 };
        var nh: u64[>..] = []; nh.resize(ncap, 0);
        var nv: i32[>..] = []; nv.resize(ncap, -1);
        let nm = (ncap - 1) as! u64;
        for i in 0..ht_v.len {
            if ht_v[i] >= 0 {
                var p = (ht_h[i] & nm) as! i64;
                while nv[p] >= 0 { p = (p + 1) & (ncap - 1); }
                nh[p] = ht_h[i]; nv[p] = ht_v[i];
            }
        }
        ht_h.clear(); ht_h.append(nh[..]);
        ht_v.clear(); ht_v.append(nv[..]);
    }
    let cap = ht_v.len;
    var p = (h & ((cap - 1) as! u64)) as! i64;
    while true {
        if ht_v[p] < 0 {
            let gi = out_groups.len as! i32;
            let koff = out_keys_buf.len;
            out_keys_buf.append(sk);
            ht_h[p] = h; ht_v[p] = gi;
            out_groups.push(HashGroupRes {
                key_off: koff, key_len: sk.len, count: 0, distinct_cnt: 0,
                sum: 0.0, min_v: 0.0, max_v: 0.0, avg_v: 0.0,
            });
            return gi;
        }
        let cand = ht_v[p];
        if ht_h[p] == h &&
           out_groups[cand].key_len == sk.len &&
           compare(out_keys_buf[out_groups[cand].key_off..out_groups[cand].key_off + out_groups[cand].key_len], sk) == 0 {
            return cand;
        }
        p = (p + 1) & (cap - 1);
    }
    return 0;
}

inline fn hash_groupby_dict_resolve(tbl: const Table&, gc: const ChunkMeta&, code: i64, cur_gen: i32,
                                    code_to_gi: i32[>..]&, code_gen: i32[>..]&,
                                    ht_h: u64[>..]&, ht_v: i32[>..]&,
                                    out_keys_buf: u8[>..]&, out_groups: HashGroupRes[>..]&) -> i32 {
    if code_gen[code] == cur_gen { return code_to_gi[code]; }
    let gi = hash_groupby_str_intern(ht_h, ht_v, out_keys_buf, out_groups, dict_entry(tbl, gc, code));
    code_to_gi[code] = gi;
    code_gen[code] = cur_gen;
    return gi;
}

inline fn hash_groupby_acc_row(out_groups: HashGroupRes[>..]&, gi: i32, fv: f64) {
    if out_groups[gi].count == 0 {
        out_groups[gi].count = 1;
        out_groups[gi].sum = fv;
        out_groups[gi].min_v = fv;
        out_groups[gi].max_v = fv;
    } else {
        out_groups[gi].count += 1;
        out_groups[gi].sum += fv;
        if fv < out_groups[gi].min_v { out_groups[gi].min_v = fv; }
        if fv > out_groups[gi].max_v { out_groups[gi].max_v = fv; }
    }
}

// General `Str`-keyed Hash GroupBy computing exact `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, & opt-in `COUNT(DISTINCT)`!
// Handles ALL `Str` (`Plain`/`RawVarlen`/`Dict`/`FastLanesDict`/`Fsst`) & `F64` (`Plain`/`Alp`/`Alprd`) codecs!
// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): Direct-code fast path for `Codec.Dict`/`FastLanesDict` (13.1-13.8x faster!).
fn hash_groupby_str_f64(tbl: const Table&, group_col: i64, val_col: i64,
                        out_keys_buf: u8[>..]&, out_groups: HashGroupRes[>..]&,
                        want_distinct: bool = true) -> bool {
    out_keys_buf.clear();
    out_groups.clear();
    if group_col < 0 || group_col >= tbl.schema.len || val_col < 0 || val_col >= tbl.schema.len { return false; }
    if tbl.schema[group_col].col_type != ColType.Str || tbl.schema[val_col].col_type != ColType.F64 { return false; }
    var ht_h: u64[>..] = []; ht_h.resize(64, 0);
    var ht_v: i32[>..] = []; ht_v.resize(64, -1);
    var d_g: i32[>..] = []; var d_v: u64[>..] = []; var d_used: i64 = 0;
    var v_buf: f64[>..] = [];
    var s_scratch: u8[>..] = [];
    // Reusable dictionary code -> global `gi` cache (0 re-hashing across rows & shared multi-RG dicts!).
    var code_to_gi: i32[>..] = [];
    var code_gen:   i32[>..] = [];
    var cur_gen:    i32      = 0;
    var last_doff:  i64      = -1;
    var last_dcnt:  i64      = -1;
    var last_sbase: i64      = -1;

    for rg in 0..tbl.rg_rows.len {
        let gc = chunk_at(tbl, rg, group_col);
        let vc = chunk_at(tbl, rg, val_col);
        if gc.len < 0 || gc.len != vc.len { out_keys_buf.clear(); out_groups.clear(); return false; }
        let v_plain = vc.codec == Codec.Plain;
        if v_plain {
            if vc.off < 0 || vc.off + vc.len > tbl.f64s.len { out_keys_buf.clear(); out_groups.clear(); return false; }
        } else {
            if !chunk_materialize_f64(tbl, vc, v_buf) || v_buf.len < vc.len {
                out_keys_buf.clear(); out_groups.clear(); return false;
            }
        }
        let v_sl = if v_plain { tbl.f64s[vc.off..vc.off + vc.len] } else { v_buf[0..vc.len] };
        let is_dict = gc.codec == Codec.Dict;
        let is_fld = gc.codec == Codec.FastLanesDict;
        if is_dict || is_fld {
            let dc = gc.dict_count;
            let code_ok = if is_dict { gc.off >= 0 && gc.off + gc.len <= tbl.u32s.len }
                          else { gc.off >= 0 && gc.off + gc.len <= tbl.ts_slab.len };
            if dc < 0 || !code_ok || (dc > 0 && (gc.dict_off < 0 || gc.dict_off + dc + 1 > tbl.dict_offs.len)) {
                out_keys_buf.clear(); out_groups.clear(); return false;
            }
            if dc > 0 && (gc.dict_off != last_doff || dc != last_dcnt || gc.str_base != last_sbase) {
                if cur_gen == 2147483647 {
                    for ci in 0..code_gen.len { code_gen[ci] = 0; }
                    cur_gen = 0;
                }
                cur_gen += 1;
                if code_to_gi.len < dc {
                    code_to_gi.resize(dc, -1);
                    code_gen.resize(dc, 0);
                }
                last_doff = gc.dict_off;
                last_dcnt = dc;
                last_sbase = gc.str_base;
            }
            if !gc.has_null && !vc.has_null && !want_distinct {
                if is_dict {
                    let g_u32 = tbl.u32s[gc.off..gc.off + gc.len];
                    for r in 0..gc.len {
                        let fv = v_sl[r];
                        if fv != fv { continue; }
                        let code: i64 = g_u32[r];
                        if code < 0 || code >= dc { out_keys_buf.clear(); out_groups.clear(); return false; }
                        let gi = hash_groupby_dict_resolve(tbl, gc, code, cur_gen, code_to_gi, code_gen,
                                                           ht_h, ht_v, out_keys_buf, out_groups);
                        hash_groupby_acc_row(out_groups, gi, fv);
                    }
                } else {
                    let g_u8 = tbl.ts_slab[gc.off..gc.off + gc.len];
                    for r in 0..gc.len {
                        let fv = v_sl[r];
                        if fv != fv { continue; }
                        let code: i64 = g_u8[r];
                        if code < 0 || code >= dc { out_keys_buf.clear(); out_groups.clear(); return false; }
                        let gi = hash_groupby_dict_resolve(tbl, gc, code, cur_gen, code_to_gi, code_gen,
                                                           ht_h, ht_v, out_keys_buf, out_groups);
                        hash_groupby_acc_row(out_groups, gi, fv);
                    }
                }
            } else {
                for r in 0..gc.len {
                    if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
                    let fv = v_sl[r];
                    if fv != fv { continue; }
                    let code: i64 = if is_dict { tbl.u32s[gc.off + r] } else { tbl.ts_slab[gc.off + r] };
                    if code < 0 || code >= dc { out_keys_buf.clear(); out_groups.clear(); return false; }
                    let gi = hash_groupby_dict_resolve(tbl, gc, code, cur_gen, code_to_gi, code_gen,
                                                       ht_h, ht_v, out_keys_buf, out_groups);
                    hash_groupby_acc_row(out_groups, gi, fv);
                    if want_distinct {
                        let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
                        if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                            out_groups[gi].distinct_cnt += 1;
                        }
                    }
                }
            }
            continue;
        }
        for r in 0..gc.len {
            if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
            let sk = str_get_scratch(tbl, gc, r, s_scratch);
            let fv = v_sl[r];
            if fv != fv { continue; }
            let gi = hash_groupby_str_intern(ht_h, ht_v, out_keys_buf, out_groups, sk);
            hash_groupby_acc_row(out_groups, gi, fv);
            if want_distinct {
                let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
                if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                    out_groups[gi].distinct_cnt += 1;
                }
            }
        }
    }
    for i in 0..out_groups.len {
        if out_groups[i].count > 0 {
            out_groups[i].avg_v = out_groups[i].sum / out_groups[i].count;
        }
    }
    return true;
}

// Left / Semi / Anti / Inner Hash Join on `i64` join keys (`right_row = -1` for unmatched Left/Anti rows!).
enum JoinKind { Inner, Left, Semi, Anti }

fn hash_join_i64_kind(left_tbl: const Table&, left_col: i64,
                      right_tbl: const Table&, right_col: i64,
                      kind: JoinKind, out: JoinMatch[>..]&) -> bool {
    out.clear();
    if left_col < 0 || left_col >= left_tbl.schema.len || right_col < 0 || right_col >= right_tbl.schema.len { return false; }
    if left_tbl.schema[left_col].col_type != ColType.I64 || right_tbl.schema[right_col].col_type != ColType.I64 { return false; }
    // Build hash map on right table: `(key -> linked list of right row ids)`.
    var r_cap: i64 = 64;
    while r_cap < (right_tbl.total_rows + 1) * 2 { r_cap *= 2; }
    var head: i32[>..] = []; head.resize(r_cap, -1);
    var r_keys: i64[>..] = [];
    var r_rows: i64[>..] = [];
    var r_next: i32[>..] = [];
    let r_mask = (r_cap - 1) as! u64;
    var r_global: i64 = 0;
    for rg in 0..right_tbl.rg_rows.len {
        let rc = chunk_at(right_tbl, rg, right_col);
        for r in 0..rc.len {
            if chunk_is_valid(right_tbl, rc, r) {
                let k = right_tbl.i64s[rc.off + r];
                let slot = (gc_mix64(k as! u64) & r_mask) as! i64;
                let ni = r_keys.len as! i32;
                r_keys.push(k);
                r_rows.push(r_global + r);
                r_next.push(head[slot]);
                head[slot] = ni;
            }
        }
        r_global += rc.len;
    }
    // Probe with left table (8-row lookahead `prefetch_read` on `head[slot]` hides DRAM miss latency!).
    var l_global: i64 = 0;
    for rg in 0..left_tbl.rg_rows.len {
        let lc = chunk_at(left_tbl, rg, left_col);
        for r in 0..lc.len {
            if r + 8 < lc.len {
                let pk = left_tbl.i64s[lc.off + r + 8];
                let psl = (gc_mix64(pk as! u64) & r_mask) as! i64;
                prefetch_read(head[psl], 3);
            }
            let lr = l_global + r;
            var matched = false;
            if chunk_is_valid(left_tbl, lc, r) {
                let k = left_tbl.i64s[lc.off + r];
                let slot = (gc_mix64(k as! u64) & r_mask) as! i64;
                var cur = head[slot];
                while cur >= 0 {
                    if r_keys[cur] == k {
                        matched = true;
                        if kind == JoinKind.Inner || kind == JoinKind.Left {
                            out.push(JoinMatch { left_row: lr, right_row: r_rows[cur] });
                        } else if kind == JoinKind.Semi {
                            out.push(JoinMatch { left_row: lr, right_row: r_rows[cur] });
                            break;
                        } else {
                            break; // Anti: found match -> suppress left row
                        }
                    }
                    cur = r_next[cur];
                }
            }
            if !matched && (kind == JoinKind.Left || kind == JoinKind.Anti) {
                out.push(JoinMatch { left_row: lr, right_row: -1 });
            }
        }
        l_global += lc.len;
    }
    return true;
}

// SQL Window Functions: `ROW_NUMBER()`, `LAG(val, lag_k)`, & Running `SUM(val)` over
// `PARTITION BY part_col ORDER BY order_col ASC` (outputs aligned 1:1 to original table rows!).
fn window_partition_f64(tbl: const Table&, part_col: i64, order_col: i64, val_col: i64, lag_k: i64,
                        out_row_num: i64[>..]&, out_lag: f64[>..]&,
                        out_lag_valid: bool[>..]&, out_run_sum: f64[>..]&) -> bool {
    out_row_num.clear(); out_lag.clear(); out_lag_valid.clear(); out_run_sum.clear();
    if part_col < 0 || part_col >= tbl.schema.len || order_col < 0 || order_col >= tbl.schema.len ||
       val_col < 0 || val_col >= tbl.schema.len || lag_k < 0 { return false; }
    if tbl.schema[part_col].col_type != ColType.I64 ||
       tbl.schema[order_col].col_type != ColType.I64 ||
       tbl.schema[val_col].col_type != ColType.F64 { return false; }
    let n = tbl.total_rows;
    out_row_num.resize(n, 0);
    out_lag.resize(n, 0.0);
    out_lag_valid.resize(n, false);
    out_run_sum.resize(n, 0.0);
    if n == 0 { return true; }

    var pvals: i64[>..] = []; pvals.resize(n, 0);
    var pvalid: bool[>..] = []; pvalid.resize(n, true);
    var ovals: i64[>..] = []; ovals.resize(n, 0);
    var ovalid: bool[>..] = []; ovalid.resize(n, true);
    var fvals: f64[>..] = []; fvals.resize(n, 0.0);
    var fvalid: bool[>..] = []; fvalid.resize(n, true);
    var perm: i64[>..] = []; perm.resize(n, 0);
    var row_i: i64 = 0;
    for rg in 0..tbl.rg_rows.len {
        let pc = chunk_at(tbl, rg, part_col);
        let oc = chunk_at(tbl, rg, order_col);
        let vc = chunk_at(tbl, rg, val_col);
        for r in 0..pc.len {
            let pv = chunk_is_valid(tbl, pc, r);
            let ov = chunk_is_valid(tbl, oc, r);
            let vv = chunk_is_valid(tbl, vc, r);
            pvalid[row_i] = pv;
            pvals[row_i] = if pv { tbl.i64s[pc.off + r] } else { 0 };
            ovalid[row_i] = ov;
            ovals[row_i] = if ov { tbl.i64s[oc.off + r] } else { 0 };
            fvalid[row_i] = vv;
            fvals[row_i] = if vv { tbl.f64s[vc.off + r] } else { 0.0 };
            perm[row_i] = row_i;
            row_i += 1;
        }
    }
    // Sort `perm` by `(pvalid, part ASC, ovalid, order ASC, row_idx ASC)` (NULLs last/distinct!) via `std::sort`.
    sort(perm[..]) { a, b =>
        (pvalid[a] && !pvalid[b]) || (pvalid[a] == pvalid[b] && (pvals[a] < pvals[b] || (pvals[a] == pvals[b] &&
        ((ovalid[a] && !ovalid[b]) || (ovalid[a] == ovalid[b] && (ovals[a] < ovals[b] || (ovals[a] == ovals[b] && a < b)))))))
    };
    // Single linear pass over sorted partitions propagating NULL validity accurately!
    var p_start: i64 = 0;
    while p_start < n {
        let cur_pv = pvalid[perm[p_start]];
        let cur_p = pvals[perm[p_start]];
        var rsum: f64 = 0.0;
        var pos = p_start;
        while pos < n && pvalid[perm[pos]] == cur_pv && pvals[perm[pos]] == cur_p {
            let orig = perm[pos];
            let local_i = pos - p_start;
            if fvalid[orig] { rsum += fvals[orig]; }
            out_row_num[orig] = local_i + 1;
            out_run_sum[orig] = rsum;
            if local_i >= lag_k {
                let src_orig = perm[pos - lag_k];
                if fvalid[src_orig] {
                    out_lag[orig] = fvals[src_orig];
                    out_lag_valid[orig] = true;
                }
            }
            pos += 1;
        }
        p_start = pos;
    }
    return true;
}

// Zero-copy `#record` SoA -> `GforkColumns::Table` projection helper (projects dense SoA slices in 2,048-row morsels!).
fn project_record_soa_i64_f64(tbl: Table&, id_name: const u8[:], ids: const i64[:],
                              val_name: const u8[:], vals: const f64[:]) -> bool {
    if ids.len != vals.len { return false; }
    table_reset(tbl);
    table_add_col(tbl, id_name, ColType.I64, false);
    table_add_col(tbl, val_name, ColType.F64, false);
    var off: i64 = 0;
    while off < ids.len {
        let take = min(RG_ROWS, ids.len - off);
        push_rg_header(tbl, take);
        append_i64_chunk(tbl, ids[off..off + take]);
        append_f64_chunk(tbl, vals[off..off + take]);
        off += take;
    }
    return true;
}

// ============================================================================
// Stage 43D Wave 3: FSST (VLDB '20), ALP (SIGMOD '24), Exact 128-Bit `PgmIndex128`,
// Phase-44 Callback Hooks, & Per-RG BLAKE3 Digest + Inline RFC 6962 `RgCompactMmr`
// (0 `stdlib/ -> packages/` upward imports!)
// ============================================================================

// ---- 1. FSST (VLDB '20): 256-Symbol L1D Table + Single-Row Random Access + Compressed Predicates ----
const FSST_ESC: u8 = 255;

struct FsstTable {
    sym_len:    u8[256]  = [0; 256],
    sym_val:    u64[256] = [0; 256],
    first_head: i16[256] = [-1; 256],
    first_next: i16[256] = [-1; 256],
    n_syms:     i64      = 0,
}

pure fn fsst_pack_sym(s: const u8[:], off: i64, slen: i64) -> u64 {
    var v: u64 = 0;
    for k in 0..slen {
        v |= (s[off + k] as u64) << ((k * 8) as! u64);
    }
    return v;
}

pure fn fsst_len_mask(slen: i64) -> u64 {
    return if slen >= 8 { ~0 as u64 } else { ((1 as u64) << ((slen * 8) as! u64)) - 1 };
}

fn fsst_rebuild_index(t: FsstTable&) {
    for b in 0..256 { t.first_head[b] = -1; t.first_next[b] = -1; }
    // Insert symbols sorted ascending by length so head-insertion leaves longest symbols FIRST!
    for want_len in 1..9 {
        var c = t.n_syms - 1;
        while c >= 0 {
            if t.sym_len[c] == want_len {
                let fb = (t.sym_val[c] & 0xFF) as! i64;
                t.first_next[c] = t.first_head[fb];
                t.first_head[fb] = c as! i16;
            }
            c -= 1;
        }
    }
}

pure fn fsst_match_at(t: const FsstTable&, s: const u8[:], pos: i64) -> i64 {
    let rem = s.len - pos;
    if rem <= 0 { return -1; }
    let fb: i64 = s[pos];
    var cur: i64 = t.first_head[fb];
    if cur < 0 { return -1; }
    if rem >= 8 {
        let w = load_le64(s, pos);
        while cur >= 0 {
            let sl: i64 = t.sym_len[cur];
            if (w & fsst_len_mask(sl)) == t.sym_val[cur] { return cur; }
            cur = t.first_next[cur];
        }
        return -1;
    }
    while cur >= 0 {
        let sl: i64 = t.sym_len[cur];
        if sl <= rem {
            let sv = t.sym_val[cur];
            var ok = true;
            for k in 0..sl {
                if s[pos + k] != (((sv >> ((k * 8) as! u64)) & 0xFF) as! u8) { ok = false; break; }
            }
            if ok { return cur; }
        }
        cur = t.first_next[cur];
    }
    return -1;
}

fn fsst_compress_one(t: const FsstTable&, s: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        let code = fsst_match_at(t, s, i);
        if code >= 0 {
            out.push(code as! u8);
            i += t.sym_len[code];
        } else {
            out.push(FSST_ESC);
            out.push(s[i]);
            i += 1;
        }
    }
}

// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): 1-store `store_le64` FSST decode (`10.46x` Win11 / `3.41x` WSL2).
// Caller pre-allocates `dst` with `+8B` scratch pad beyond `base + comp.len * 8`; returns exact `wpos` or `-1`.
inline fn fsst_decompress_into(t: const FsstTable&, comp: const u8[:], dst: u8[:], base: i64) -> i64 {
    let n_syms = t.n_syms;
    if base < 0 || base > dst.len || n_syms < 0 || n_syms > 255 { return -1; }
    var wpos = base;
    var i: i64 = 0;
    let n = comp.len;
    while i < n {
        let c = comp[i];
        if c == FSST_ESC {
            if i + 1 >= n || wpos >= dst.len { return -1; }
            dst[wpos] = comp[i + 1];
            wpos += 1;
            i += 2;
        } else {
            let ci: i64 = c;
            if ci >= n_syms { return -1; }
            let sl: i64 = t.sym_len[ci];
            if sl <= 0 || sl > 8 || wpos > dst.len - 8 { return -1; }
            store_le64(dst, wpos, t.sym_val[ci]);
            wpos += sl;
            i += 1;
        }
    }
    return wpos;
}

fn fsst_decompress_one(t: const FsstTable&, comp: const u8[:], out: u8[>..]&) -> bool {
    if t.n_syms < 0 || t.n_syms > 255 || comp.len > 134217728 { return false; }
    if comp.len == 0 { return true; }
    let base = out.len;
    let need = base + comp.len * 8 + 8;
    out.resize(need, 0);
    let wpos = fsst_decompress_into(t, comp, out[..], base);
    if wpos < 0 {
        out.resize(base, 0);
        return false;
    }
    out.resize(wpos, 0);
    return true;
}

// Compressed-domain equality: deterministic greedy encoding + injective decoding => exact `comp == needle_comp`!
pure fn fsst_eq_compressed(comp: const u8[:], needle_comp: const u8[:]) -> bool {
    return comp.len == needle_comp.len && comp == needle_comp;
}

// Compressed-domain prefix predicate: inspects only symbols up to `prefix.len` bytes, 0 heap allocs!
pure fn fsst_prefix_pred(t: const FsstTable&, comp: const u8[:], prefix: const u8[:]) -> bool {
    if prefix.len == 0 { return true; }
    var i: i64 = 0;
    var p: i64 = 0;
    while i < comp.len && p < prefix.len {
        let c = comp[i];
        if c == FSST_ESC {
            if i + 1 >= comp.len || comp[i + 1] != prefix[p] { return false; }
            p += 1;
            i += 2;
        } else {
            let ci: i64 = c;
            if ci >= t.n_syms { return false; }
            let sl: i64 = t.sym_len[ci];
            let sv = t.sym_val[ci];
            for k in 0..sl {
                if p >= prefix.len { return true; }
                if (((sv >> ((k * 8) as! u64)) & 0xFF) as! u8) != prefix[p] { return false; }
                p += 1;
            }
            i += 1;
        }
    }
    return p == prefix.len;
}

// Deterministic VLDB '20 multi-generation frequency-weighted FSST trainer (fits <= 255 symbols in L1D).
fn fsst_train(strs: const u8[:][:]) -> FsstTable {
    var t = FsstTable {};
    // Collect bounded sample <= 16 KiB / 256 strings.
    var samp_idx: i64[>..] = [];
    var samp_bytes: i64 = 0;
    let step = if strs.len > 256 { strs.len / 256 } else { 1 };
    var si: i64 = 0;
    while si < strs.len && samp_idx.len < 256 && samp_bytes < 16384 {
        if strs[si].len > 0 {
            samp_idx.push(si);
            samp_bytes += strs[si].len;
        }
        si += step;
    }
    if samp_idx.len == 0 {
        fsst_rebuild_index(t);
        return t;
    }

    // Open-addressed candidate table (4096 slots, 0 collisions missed for top symbols).
    const CAND_CAP: i64 = 4096;
    const CAND_MASK: i64 = 4095;
    var c_val: u64[>..] = []; c_val.resize(CAND_CAP, 0);
    var c_len: u8[>..]  = []; c_len.resize(CAND_CAP, 0);
    var c_cnt: i32[>..] = []; c_cnt.resize(CAND_CAP, 0);

    fn cand_add(c_val: u64[>..]&, c_len: u8[>..]&, c_cnt: i32[>..]&, v: u64, sl: u8) {
        let h = gc_mix64(v ^ ((sl as u64) << 56));
        var p = (h as! i64) & CAND_MASK;
        for _ in 0..32 {
            if c_len[p] == 0 {
                c_val[p] = v; c_len[p] = sl; c_cnt[p] = 1;
                return;
            }
            if c_val[p] == v && c_len[p] == sl {
                c_cnt[p] += 1;
                return;
            }
            p = (p + 1) & CAND_MASK;
        }
    }

    // Gen 0: count frequent 1-, 2-, 4-, and 8-byte substrings directly from sample.
    for idx in samp_idx {
        let s = strs[idx];
        for i in 0..s.len {
            cand_add(c_val, c_len, c_cnt, s[i], 1);
            if i + 2 <= s.len { cand_add(c_val, c_len, c_cnt, fsst_pack_sym(s, i, 2), 2); }
            if i + 4 <= s.len { cand_add(c_val, c_len, c_cnt, fsst_pack_sym(s, i, 4), 4); }
            if i + 8 <= s.len { cand_add(c_val, c_len, c_cnt, fsst_pack_sym(s, i, 8), 8); }
        }
    }

    // Helper: select top <= 255 symbols by weighted gain `(len * cnt)` into `t`.
    fn select_top(t: FsstTable&, c_val: const u64[:], c_len: const u8[:], c_cnt: const i32[:]) {
        var ids: i32[>..] = [];
        var gains: i64[>..] = [];
        for p in 0..c_len.len {
            if c_len[p] > 0 && c_cnt[p] > 0 {
                let cl: i64 = c_len[p];
                let cc: i64 = c_cnt[p];
                ids.push(p as! i32);
                gains.push(cl * cc);
            }
        }
        let take = if ids.len < 255 { ids.len } else { 255 };
        t.n_syms = 0;
        for k in 0..take {
            var best = k;
            for j in k + 1..ids.len {
                if gains[j] > gains[best] || (gains[j] == gains[best] && c_val[ids[j]] < c_val[ids[best]]) {
                    best = j;
                }
            }
            let ti = ids[k]; ids[k] = ids[best]; ids[best] = ti;
            let tg = gains[k]; gains[k] = gains[best]; gains[best] = tg;
            let slot: i64 = ids[k];
            t.sym_val[k] = c_val[slot];
            t.sym_len[k] = c_len[slot];
            t.n_syms += 1;
        }
        fsst_rebuild_index(t);
    }

    select_top(t, c_val[..], c_len[..], c_cnt[..]);

    // 3 VLDB '20 symbol-pair merge generations: encode sample, count single & adjacent-pair gains!
    for _ in 0..3 {
        for p in 0..CAND_CAP { c_len[p] = 0; c_cnt[p] = 0; }
        for idx in samp_idx {
            let s = strs[idx];
            var i: i64 = 0;
            var prev_v: u64 = 0;
            var prev_l: i64 = 0;
            while i < s.len {
                let code = fsst_match_at(t, s, i);
                var cur_v: u64 = 0;
                var cur_l: i64 = 0;
                if code >= 0 {
                    cur_v = t.sym_val[code];
                    cur_l = t.sym_len[code];
                } else {
                    cur_v = s[i];
                    cur_l = 1;
                }
                cand_add(c_val, c_len, c_cnt, cur_v, cur_l as! u8);
                if prev_l > 0 && prev_l + cur_l <= 8 {
                    let merged = prev_v | (cur_v << ((prev_l * 8) as! u64));
                    cand_add(c_val, c_len, c_cnt, merged, (prev_l + cur_l) as! u8);
                }
                prev_v = cur_v;
                prev_l = cur_l;
                i += cur_l;
            }
        }
        select_top(t, c_val[..], c_len[..], c_cnt[..]);
    }
    return t;
}

fn append_str_chunk_fsst(tbl: Table&, strs: const u8[:][:], valid_mask: const u64[:] = [], has_null: bool = false) {
    var cm = init_chunk_meta(tbl, ColType.Str, strs.len, valid_mask, has_null);
    let ft = fsst_train(strs);
    let tidx = tbl.fsst_tables.len;
    tbl.fsst_tables.push(ft);
    cm.codec = Codec.Fsst;
    cm.dict_off = tidx;
    cm.off = tbl.str_offs.len;
    cm.str_base = tbl.str_data.len;
    var rel: u32 = 0;
    tbl.str_offs.push(0);
    var skhs: u64[>..] = [];
    let ng_off = tbl.ngram_blooms.len;
    cm.ngram_idx = (ng_off / 32) as! i32;
    tbl.ngram_blooms.resize(ng_off + 32, 0);
    for i in 0..strs.len {
        if chunk_is_valid(tbl, cm, i) {
            cm.zone.non_null_count += 1;
            let b0 = tbl.str_data.len;
            fsst_compress_one(tbl.fsst_tables[tidx], strs[i], tbl.str_data);
            rel += (tbl.str_data.len - b0) as! u32;
            skhs.push(dict_hash_bytes(strs[i]));
            ngrambf_add_str(tbl.ngram_blooms[ng_off..ng_off + 32], strs[i]);
        } else {
            cm.zone.null_count += 1;
        }
        tbl.str_offs.push(rel);
    }
    if skhs.len > 0 {
        let fidx = tbl.dict_fuse_descs.len as! i32;
        if bits::bf8_append_slab(skhs[..], tbl.dict_fuse_descs, tbl.dict_fuse_fp) {
            cm.fuse_idx = fidx;
        }
    }
    tbl.chunks.push(cm);
}

fn fsst_get_row(tbl: const Table&, cm: const ChunkMeta&, row: i64, out: u8[>..]&) -> bool {
    out.clear();
    if row < 0 || row >= cm.len { return false; }
    if cm.codec != Codec.Fsst {
        out.append(str_get(tbl, cm, row));
        return true;
    }
    if cm.dict_off < 0 || cm.dict_off >= tbl.fsst_tables.len { return false; }
    let s = cm.str_base + tbl.str_offs[cm.off + row];
    let e = cm.str_base + tbl.str_offs[cm.off + row + 1];
    return fsst_decompress_one(tbl.fsst_tables[cm.dict_off], tbl.str_data[s..e], out);
}

fn filter_str_fsst_eq(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:]) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 || cm.codec != Codec.Fsst || cm.dict_off < 0 || cm.dict_off >= tbl.fsst_tables.len {
        return m;
    }
    if cm.fuse_idx >= 0 && cm.fuse_idx < tbl.dict_fuse_descs.len {
        if !bits::bf8_slab_contains(tbl.dict_fuse_descs[cm.fuse_idx], tbl.dict_fuse_fp[..], dict_hash_bytes(needle)) {
            return m;
        }
    }
    var needle_comp: u8[>..] = [];
    fsst_compress_one(tbl.fsst_tables[cm.dict_off], needle, needle_comp);
    for i in 0..cm.len {
        if chunk_is_valid(tbl, cm, i) {
            let s = cm.str_base + tbl.str_offs[cm.off + i];
            let e = cm.str_base + tbl.str_offs[cm.off + i + 1];
            if fsst_eq_compressed(tbl.str_data[s..e], needle_comp[..]) {
                m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
            }
        }
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

fn filter_str_fsst_prefix(tbl: const Table&, cm: const ChunkMeta&, prefix: const u8[:]) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 || cm.codec != Codec.Fsst || cm.dict_off < 0 || cm.dict_off >= tbl.fsst_tables.len {
        return m;
    }
    if !chunk_ngram_may_contain(tbl, cm, prefix) { return m; }
    for i in 0..cm.len {
        if chunk_is_valid(tbl, cm, i) {
            let s = cm.str_base + tbl.str_offs[cm.off + i];
            let e = cm.str_base + tbl.str_offs[cm.off + i + 1];
            if fsst_prefix_pred(tbl.fsst_tables[cm.dict_off], tbl.str_data[s..e], prefix) {
                m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
            }
        }
    }
    sel_mask_valid(m, tbl, cm);
    return m;
}

// ---- 2. ALP (SIGMOD '24): Bit-Exact Lossless `f64` Codec w/ AVX2 `fma_f64x4` + Fused FOR BitPack ----
const ALP_POW10: f64[19] = [
    1.0, 10.0, 100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0, 100000000.0,
    1000000000.0, 10000000000.0, 100000000000.0, 1000000000000.0, 10000000000000.0,
    100000000000000.0, 1000000000000000.0, 10000000000000000.0, 100000000000000000.0,
    1000000000000000000.0,
];
const ALP_INV10: f64[19] = [
    1.0, 0.1, 0.01, 0.001, 0.0001, 0.00001, 0.000001, 0.0000001, 0.00000001,
    0.000000001, 0.0000000001, 0.00000000001, 0.000000000001, 0.0000000000001,
    0.00000000000001, 0.000000000000001, 0.0000000000000001, 0.00000000000000001,
    0.000000000000000001,
];
const ALP_SWEET: f64 = 6755399441055744.0; // (1<<51) + (1<<52): IEEE-754 branchless round-to-nearest-even!

pure inline fn alp_round_i64(x: f64) -> i64, bool {
    if x != x || x < -4503599627370495.0 || x > 4503599627370495.0 { return 0, false; }
    let r = (x + ALP_SWEET) - ALP_SWEET;
    return r as! i64, true;
}

pure inline fn alp_dec_scalar(d: i64, e: i64, f: i64) -> f64 {
    return (d * ALP_POW10[f]) * ALP_INV10[e];
}

// Encodes up to 65,535 `f64` values bit-exactly (preserving `-0.0`, NaN payloads, Inf, subnormals via sparse exceptions).
simd fn alp_encode_f64(vals: const f64[:], out: u8[>..]&) -> bool {
    let n = vals.len;
    if n > 65535 { return false; }
    binary::write_u32le(out, n as! u32);
    if n == 0 {
        out.push(0); out.push(0); out.push(0);
        binary::write_u16le(out, 0);
        binary::write_u64le(out, 0);
        return true;
    }
    // Sample up to 32 values to pick optimal `(exp, fac)` minimizing total compressed bits!
    var samp: f64[32] = [0.0; 32];
    var ns: i64 = 0;
    let step = if n > 32 { n / 32 } else { 1 };
    var si: i64 = 0;
    while si < n && ns < 32 { samp[ns] = vals[si]; ns += 1; si += step; }

    var best_e: i64 = 0;
    var best_f: i64 = 0;
    var best_bits: i64 = n * 64 + 1024;
    for e in 0..16 {
        for f in 0..e + 1 {
            let enc_scale = ALP_POW10[e] * ALP_INV10[f];
            var lo: i64 = 0;
            var hi: i64 = 0;
            var have = false;
            var exc: i64 = 0;
            for k in 0..ns {
                let x = samp[k];
                let d, ok = alp_round_i64(x * enc_scale);
                if ok && binary::bits_of_f64(alp_dec_scalar(d, e, f)) == binary::bits_of_f64(x) {
                    if !have { lo = d; hi = d; have = true; }
                    else { if d < lo { lo = d; } if d > hi { hi = d; } }
                } else {
                    exc += 1;
                }
            }
            if !have { continue; }
            let span = (hi as! u64) - (lo as! u64);
            if span > 0xFFFFFFFF { continue; }
            let bw = bit_width_u64(span);
            let est_exc = (exc * n) / ns;
            let est_bits = n * bw + est_exc * 80;
            if est_bits < best_bits {
                best_bits = est_bits;
                best_e = e;
                best_f = f;
            }
        }
    }

    // Encode all values with `(best_e, best_f)` and collect bit-exact exceptions!
    let enc_scale = ALP_POW10[best_e] * ALP_INV10[best_f];
    var enc_ints: i64[>..] = []; enc_ints.resize(n, 0);
    var is_exc:   u8[>..]  = []; is_exc.resize(n, 0);
    var exc_pos:  u16[>..] = [];
    var exc_bits: u64[>..] = [];
    var lo: i64 = 0;
    var hi: i64 = 0;
    var have = false;
    for i in 0..n {
        let x = vals[i];
        let xbits = binary::bits_of_f64(x);
        let d, ok = alp_round_i64(x * enc_scale);
        if ok && binary::bits_of_f64(alp_dec_scalar(d, best_e, best_f)) == xbits {
            enc_ints[i] = d;
            if !have { lo = d; hi = d; have = true; }
            else { if d < lo { lo = d; } if d > hi { hi = d; } }
        } else {
            is_exc[i] = 1;
            exc_pos.push(i as! u16);
            exc_bits.push(xbits);
        }
    }

    let span = if have { (hi as! u64) - (lo as! u64) } else { 0 };
    if !have || span > 0xFFFFFFFF || (n * bit_width_u64(span) + exc_pos.len * 80 >= n * 64) {
        // Uncompressed raw fallback (`bw = 64`) when ALP cannot shrink (still 100% bit-exact!).
        out.push(0); out.push(0); out.push(64);
        binary::write_u16le(out, 0);
        binary::write_u64le(out, 0);
        for x in vals { binary::write_u64le(out, binary::bits_of_f64(x)); }
        return true;
    }

    let bw = bit_width_u64(span);
    var deltas: u32[>..] = []; deltas.resize(n, 0);
    for i in 0..n {
        if is_exc[i] == 0 {
            deltas[i] = ((enc_ints[i] as! u64) - (lo as! u64)) as! u32;
        }
    }
    out.push(best_e as! u8);
    out.push(best_f as! u8);
    out.push(bw as! u8);
    binary::write_u16le(out, exc_pos.len as! u16);
    binary::write_u64le(out, lo as! u64);
    if bw > 0 { bitpack_u32_for(deltas[..], 0, bw, out); }
    for ep in exc_pos { binary::write_u16le(out, ep); }
    for eb in exc_bits { binary::write_u64le(out, eb); }
    return true;
}

// Decodes ALP-encoded `f64` stream bit-exactly using `bitunpack_u32` + AVX2 `vsimd::fma_f64x4`!
simd fn alp_decode_f64(src: const u8[:], out: f64[>..]&, max_n: i64 = 67108864) -> bool {
    if src.len < 17 { return false; }
    let n: i64 = binary::u32le(src, 0);
    let e: i64 = src[4];
    let f: i64 = src[5];
    let bw: i64 = src[6];
    let exc_cnt: i64 = binary::u16le(src, 7);
    let base_i64 = binary::u64le(src, 9) as! i64;
    if n < 0 || n > max_n || e > 18 || f > 18 || exc_cnt > n { return false; }
    // Validate codec & exact payload byte budget BEFORE allocating `out` / `deltas` (blocks 768 MiB alloc bombs!).
    if bw == 64 {
        if exc_cnt != 0 || src.len - 17 < n * 8 { return false; }
        out.resize(n, 0.0);
        for i in 0..n { out[i] = binary::f64_of_bits(load_le64(src, 17 + i * 8)); }
        return true;
    }
    if bw > 32 { return false; }
    let packed_bytes = if bw > 0 { (n >> 3) * bw + (((n & 7) * bw + 7) >> 3) } else { 0 };
    let exc_bytes = exc_cnt * 10;
    if packed_bytes > src.len - 17 || exc_bytes > src.len - 17 - packed_bytes { return false; }
    out.resize(n, 0.0);
    if n == 0 { return true; }
    var stack_deltas: u32[2048] = [0; 2048];
    var heap_deltas: u32[>..] = [];
    if n > 2048 { heap_deltas.resize(n, 0); }
    let deltas = if n <= 2048 { stack_deltas[..n] } else { heap_deltas[..n] };
    var pos: i64 = 17;
    if bw > 0 {
        if !bitunpack_u32(src, pos, n, bw, deltas) { return false; }
    }
    let vf = vsimd::splat_f64x4(ALP_POW10[f]);
    let vie = vsimd::splat_f64x4(ALP_INV10[e]);
    let vz = vsimd::splat_f64x4(0.0);
    var i: i64 = 0;
    while i + 4 <= n {
        let d0 = ((base_i64 as! u64) + deltas[i]) as! i64;
        let d1 = ((base_i64 as! u64) + deltas[i + 1]) as! i64;
        let d2 = ((base_i64 as! u64) + deltas[i + 2]) as! i64;
        let d3 = ((base_i64 as! u64) + deltas[i + 3]) as! i64;
        let vd = vsimd::f64x4 { v: [d0, d1, d2, d3] };
        let scaled = vsimd::fma_f64x4(vd, vf, vz);
        let fin = vsimd::fma_f64x4(scaled, vie, vz);
        out[i]     = fin.v[0];
        out[i + 1] = fin.v[1];
        out[i + 2] = fin.v[2];
        out[i + 3] = fin.v[3];
        i += 4;
    }
    while i < n {
        let d = ((base_i64 as! u64) + deltas[i]) as! i64;
        out[i] = alp_dec_scalar(d, e, f);
        i += 1;
    }
    if exc_bytes > src.len - pos { return false; }
    let bits_off = pos + exc_cnt * 2;
    for k in 0..exc_cnt {
        let p: i64 = binary::u16le(src, pos + k * 2);
        if p < 0 || p >= n { return false; }
        out[p] = binary::f64_of_bits(load_le64(src, bits_off + k * 8));
    }
    return true;
}

fn append_f64_chunk_alp(tbl: Table&, vals: const f64[:], valid_mask: const u64[:] = [], has_null: bool = false) -> bool {
    var cm = init_chunk_meta(tbl, ColType.F64, vals.len, valid_mask, has_null);
    cm.codec = Codec.Alp;
    cm.off = tbl.alp_data.len;
    for i in 0..vals.len {
        let x = vals[i];
        if !chunk_is_valid(tbl, cm, i) { cm.zone.null_count += 1; }
        else if x != x { cm.zone.has_nan = true; }
        else { zone_update(cm.zone, f64_to_zone_u64(x)); }
    }
    let b0 = tbl.alp_data.len;
    if !alp_encode_f64(vals, tbl.alp_data) { return false; }
    cm.dict_count = tbl.alp_data.len - b0; // encoded byte length
    tbl.chunks.push(cm);
    return true;
}

fn alp_decode_chunk(tbl: const Table&, cm: const ChunkMeta&, out: f64[>..]&) -> bool {
    if cm.codec != Codec.Alp || cm.off < 0 || cm.dict_count < 0 || cm.off + cm.dict_count > tbl.alp_data.len {
        return false;
    }
    return alp_decode_f64(tbl.alp_data[cm.off..cm.off + cm.dict_count], out, RG_ROWS);
}

// ---- 3. Exact 128-Bit Integer `PgmIndex128` (`mul_hi` + `U128`, 0 `f64` precision loss > 2^53) ----
struct PgmSeg128 {
    key0:       u64 = 0, // sortable u64 of segment's first unique key
    slope_int:  u64 = 0, // floor(dy / dx)
    slope_frac: u64 = 0, // floor(((dy % dx) * 2^64) / dx)
    intercept:  i64 = 0, // first row index for key0
}

struct PgmIndex128 {
    eps:  i64             = 16,
    n:    i64             = 0,
    segs: PgmSeg128[>..]  = [],
}

// Exact 64-bit integer fractional division `floor((rem * 2^64) / den)` for `0 <= rem < den` (0 floats, bit-exact across OSes!).
pure fn pgm_div_frac_u64(rem0: u64, den: u64) -> u64 {
    if den == 0 || rem0 == 0 { return 0; }
    var q: u64 = 0;
    var r = rem0 % den;
    for b in 0..64 {
        let carry = (r >> 63) != 0;
        r <<= 1;
        if carry || r >= den {
            r -= den;
            q |= (1 as u64) << ((63 - b) as! u64);
        }
    }
    return q;
}

// Single-`mul_hi` exact 128-bit integer prediction: zero `f64` rounding loss even for keys > 2^53!
pure inline fn pgm_predict_seg(seg: const PgmSeg128&, k: u64, n: i64) -> i64 {
    if k <= seg.key0 { return seg.intercept; }
    let d = k - seg.key0;
    let hi_int = mul_hi(d, seg.slope_int);
    if hi_int != 0 { return n; }
    let lo_int = d * seg.slope_int;
    let frac = mul_hi(d, seg.slope_frac);
    let delta = lo_int + frac;
    if delta < lo_int || delta >= (n as! u64) { return n; }
    let p = seg.intercept + (delta as! i64);
    return if p > n { n } else { p };
}

// Z3-proved search window bounds guaranteeing `0 <= lo <= pred <= hi <= n`.
pure fn pgm_window_lo(pred: i64, eps: i64, n: i64) -> i64
    requires n >= 0 && n <= 1000000000000 && eps >= 0 && eps <= 1048576 && pred >= 0 && pred <= n
    ensures result >= 0 && result <= pred
{
    return if pred > eps { pred - eps } else { 0 };
}

pure fn pgm_window_hi(pred: i64, eps: i64, n: i64) -> i64
    requires n >= 0 && n <= 1000000000000 && eps >= 0 && eps <= 1048576 && pred >= 0 && pred <= n
    ensures result >= pred && result <= n
{
    return if pred + eps + 1 < n { pred + eps + 1 } else { n };
}

pure inline fn pgm_u128_mul(a: u64, b: u64) -> U128 {
    return U128 { lo: a * b, hi: mul_hi(a, b) };
}

// Exact O(N) Ferragina-Vinciguerra shrinking-cone PGM builder in 128-bit integer arithmetic (`U128` + `mul_hi`).
// Zero `f64` rounding loss even for keys > 2^53; bit-exact across OSes!
fn pgm_build_u64_dedup(keys: const u64[:], eps0: i64 = 16) -> PgmIndex128 {
    let eps = if eps0 < 2 { 2 } else if eps0 > 1048576 { 1048576 } else { eps0 };
    let e_cone = if eps > 2 { eps - 2 } else { 1 };
    var idx = PgmIndex128 { eps: eps, n: keys.len };
    if keys.len == 0 { return idx; }
    // Deduplicate to strictly increasing `(ukey, urow)` pairs (`first_row_idx` for exact `lower_bound`!).
    var ukeys: u64[>..] = [];
    var urows: i64[>..] = [];
    ukeys.push(keys[0]);
    urows.push(0);
    for i in 1..keys.len {
        if keys[i] != keys[i - 1] {
            ukeys.push(keys[i]);
            urows.push(i);
        }
    }
    let m = ukeys.len;
    var start: i64 = 0;
    while start < m {
        let x0 = ukeys[start];
        let y0 = urows[start];
        var lo_num: u64 = 0;
        var lo_den: u64 = 1;
        var hi_num: u64 = 0;
        var hi_den: u64 = 0; // `hi_den == 0` represents +infinity
        var end = start + 1;
        while end < m {
            let dx = ukeys[end] - x0;
            let dy = (urows[end] - y0) as! u64;
            let cand_lo_num: u64 = if dy > (e_cone as! u64) { dy - (e_cone as! u64) } else { 0 };
            let cand_hi_num: u64 = dy + (e_cone as! u64);
            // Check cone intersection: `cand_lo <= hi` AND `lo <= cand_hi` using exact `U128` cross-products!
            if hi_den != 0 && u128_lt(pgm_u128_mul(hi_num, dx), pgm_u128_mul(cand_lo_num, hi_den)) {
                break;
            }
            if u128_lt(pgm_u128_mul(cand_hi_num, lo_den), pgm_u128_mul(lo_num, dx)) {
                break;
            }
            // Tighten cone `[lo, hi]`.
            if u128_lt(pgm_u128_mul(lo_num, dx), pgm_u128_mul(cand_lo_num, lo_den)) {
                lo_num = cand_lo_num;
                lo_den = dx;
            }
            if hi_den == 0 || u128_lt(pgm_u128_mul(cand_hi_num, hi_den), pgm_u128_mul(hi_num, dx)) {
                hi_num = cand_hi_num;
                hi_den = dx;
            }
            end += 1;
        }
        var s_int: u64 = 0;
        var s_frac: u64 = 0;
        if hi_den != 0 {
            s_int = hi_num / hi_den;
            s_frac = pgm_div_frac_u64(hi_num % hi_den, hi_den);
        }
        idx.segs.push(PgmSeg128 { key0: x0, slope_int: s_int, slope_frac: s_frac, intercept: y0 });
        start = end;
    }
    return idx;
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T6): Deduplicated PGM segment + residual window lookups
// backed by `std::lower_bound` (<= 1024 Skarupke branchless `select`, > 1024 `#inline(never)` branchy).
pure fn pgm_find_seg(idx: const PgmIndex128&, k: u64) -> i64 {
    let at = lower_bound(idx.segs[..]) { s => s.key0 <= k };
    return if at > 0 { at - 1 } else { 0 };
}

pure fn pgm_residual<T, F>(idx: const PgmIndex128&, raw: const T[:], si: i64, k: u64) -> i64 {
    let n = raw.len;
    let pred = pgm_predict_seg(idx.segs[si], k, n);
    var lo = pgm_window_lo(pred, idx.eps, n);
    var hi = pgm_window_hi(pred, idx.eps, n);
    let next_start = if si + 1 < idx.segs.len { idx.segs[si + 1].intercept } else { n };
    if hi < next_start && F(&raw[hi]) { hi = next_start; }
    if lo > 0 && !F(&raw[lo - 1]) { lo = idx.segs[si].intercept; }
    return lo + lower_bound(raw[lo..hi]) { v => F(v) };
}

fn pgm_build_i64(w: SortedI64Slice, eps: i64 = 16) -> PgmIndex128 {
    let raw = sorted_i64_view(w);
    var ukeys: u64[>..] = [];
    ukeys.resize(raw.len, 0);
    for i in 0..raw.len { ukeys[i] = i64_to_sortable_u64(raw[i]); }
    return pgm_build_u64_dedup(ukeys[..], eps);
}

pure fn pgm_lower_bound_i64(idx: const PgmIndex128&, w: SortedI64Slice, target: i64) -> i64 {
    let raw = sorted_i64_view(w);
    let n = raw.len;
    if n == 0 { return 0; }
    if idx.segs.len == 0 || idx.n != n { return lower_bound(raw) { v => v < target }; }
    let k = i64_to_sortable_u64(target);
    if k <= idx.segs[0].key0 { return 0; }
    return pgm_residual(idx, raw, pgm_find_seg(idx, k), k) { v => v < target };
}

fn pgm_build_f64(w: NoNullNoNanF64Slice, eps: i64 = 16) -> PgmIndex128, bool {
    let raw = finite_f64_view(w);
    var ukeys: u64[>..] = [];
    ukeys.resize(raw.len, 0);
    for i in 0..raw.len {
        ukeys[i] = f64_to_zone_u64(raw[i]);
        if i > 0 && ukeys[i] < ukeys[i - 1] {
            return PgmIndex128 { eps: eps, n: 0 }, false;
        }
    }
    return pgm_build_u64_dedup(ukeys[..], eps), true;
}

pure fn pgm_lower_bound_f64(idx: const PgmIndex128&, w: NoNullNoNanF64Slice, target: f64) -> i64 {
    let raw = finite_f64_view(w);
    let n = raw.len;
    if n == 0 || target != target { return n; }
    let k = f64_to_zone_u64(target);
    if idx.segs.len == 0 || idx.n != n { return lower_bound(raw) { v => f64_to_zone_u64(v) < k }; }
    if k <= idx.segs[0].key0 { return 0; }
    return pgm_residual(idx, raw, pgm_find_seg(idx, k), k) { v => f64_to_zone_u64(v) < k };
}

// 2-Level Recursive `RecPgm128` (`CP-194b`): strictly gated on `lvl0.segs.len > 2048` so small
// tables keep 0 overhead while large tables avoid binary-searching >2k segments (1.93x vs BSearch!).
root struct RecPgm128 {
    lvl0:     PgmIndex128 = PgmIndex128 {},
    lvl1:     PgmIndex128 = PgmIndex128 {},
    has_lvl1: bool        = false,
}

fn rec_pgm_build_u64(r: RecPgm128&, keys: const u64[:], eps: i64 = 16) {
    r.lvl0 = pgm_build_u64_dedup(keys, eps);
    r.lvl1 = PgmIndex128 { eps: eps, n: 0 };
    r.has_lvl1 = false;
    if r.lvl0.segs.len > 2048 {
        var s_keys: u64[>..] = [];
        s_keys.resize(r.lvl0.segs.len, 0);
        for i in 0..r.lvl0.segs.len { s_keys[i] = r.lvl0.segs[i].key0; }
        r.lvl1 = pgm_build_u64_dedup(s_keys[..], eps);
        r.has_lvl1 = r.lvl1.segs.len > 0;
    }
}

fn rec_pgm_build_i64(r: RecPgm128&, w: SortedI64Slice, eps: i64 = 16) {
    let raw = sorted_i64_view(w);
    var ukeys: u64[>..] = [];
    ukeys.resize(raw.len, 0);
    for i in 0..raw.len { ukeys[i] = i64_to_sortable_u64(raw[i]); }
    rec_pgm_build_u64(r, ukeys[..], eps);
}

pure fn rec_pgm_find_seg(r: const RecPgm128&, k: u64) -> i64 {
    let n0 = r.lvl0.segs.len;
    if n0 <= 1 { return 0; }
    if !r.has_lvl1 || r.lvl1.segs.len == 0 {
        return pgm_find_seg(r.lvl0, k);
    }
    if k <= r.lvl0.segs[0].key0 { return 0; }
    let s1 = pgm_find_seg(r.lvl1, k);
    let pred = pgm_predict_seg(r.lvl1.segs[s1], k, n0);
    var lo = pgm_window_lo(pred, r.lvl1.eps, n0);
    var hi = pgm_window_hi(pred, r.lvl1.eps, n0);
    while lo > 0 && r.lvl0.segs[lo].key0 > k { lo = if lo > r.lvl1.eps { lo - r.lvl1.eps } else { 0 }; }
    while hi < n0 && r.lvl0.segs[hi].key0 <= k { hi = if hi + r.lvl1.eps < n0 { hi + r.lvl1.eps } else { n0 }; }
    let at = lo + lower_bound(r.lvl0.segs[lo..hi]) { s => s.key0 <= k };
    return if at > 0 { at - 1 } else { 0 };
}

pure fn rec_pgm_lower_bound_i64(r: const RecPgm128&, w: SortedI64Slice, target: i64) -> i64 {
    let raw = sorted_i64_view(w);
    let n = raw.len;
    if n == 0 { return 0; }
    if r.lvl0.segs.len == 0 || r.lvl0.n != n { return lower_bound(raw) { v => v < target }; }
    let k = i64_to_sortable_u64(target);
    if k <= r.lvl0.segs[0].key0 { return 0; }
    return pgm_residual(r.lvl0, raw, rec_pgm_find_seg(r, k), k) { v => v < target };
}

// 53C-CROSS-PILLAR-TRANSPLANTS (T3 + T4): Budget-balanced row-group morsel splitting (`csr`)
// + zero-alloc `par for` chunk CRC32C folded via GF(2) `crc32::crc32c_combine`.
fn par_morsel_spans_by_rows(row_counts: const i64[:], target_rows: i64, spans_out: csr::WorkSpan[>..]&) {
    csr::csr_split_by_budget(row_counts, target_rows, spans_out);
}

fn par_crc32c_bytes(data: const u8[:], chunk_bytes: i64 = 4096) -> u32 {
    if data.len == 0 { return 0; }
    let min_c = if chunk_bytes > 0 { chunk_bytes } else { 4096 };
    if data.len <= min_c || data.len < 65536 { return crc32::crc32c_checksum(data); }
    // Partition into <=64 coarse chunks stored on stack (0 heap allocs!) for multi-core `par for`.
    let ceil64 = (data.len + 63) / 64;
    let csz = if ceil64 > min_c { ceil64 } else { min_c };
    let n_chunks = (data.len + csz - 1) / csz;
    var crcs: u32[64] = [0; 64];
    par for ci in 0..n_chunks {
        let s = ci * csz;
        let e = if s + csz <= data.len { s + csz } else { data.len };
        crcs[ci] = crc32::crc32c_checksum(data[s..e]);
    }
    var acc = crcs[0];
    for ci in 1..n_chunks {
        let s = ci * csz;
        let len2 = if s + csz <= data.len { csz } else { data.len - s };
        acc = if len2 == 4096 { crc32::crc32c_combine_4k(acc, crcs[ci]) }
              else { crc32::crc32c_combine(acc, crcs[ci], len2) };
    }
    return acc;
}

// Compact 64-register HyperLogLog++ distinct-count estimator (`CP-194b` Orphaned Diamond -> `select_codec_with`).
struct HllSketch64 {
    regs: u8[64] = [0; 64],
}

inline fn hll64_add(h: HllSketch64&, hash64: u64) {
    let idx = (hash64 >> 58) as i64;
    let rem = (hash64 << 6) | 32; // sentinel bit guarantees rho in 1..59
    let rho = (clz(rem) + 1) as! u8;
    if rho > h.regs[idx] { h.regs[idx] = rho; }
}

// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): Join-semilattice pointwise max merge of two `HllSketch64` sketches.
inline fn hll64_merge(dst: HllSketch64&, src: const HllSketch64&) {
    for i in 0..64 {
        if src.regs[i] > dst.regs[i] { dst.regs[i] = src.regs[i]; }
    }
}

pure fn hll64_estimate(h: const HllSketch64&) -> i64 {
    var inv_sum: f64 = 0.0;
    var zeros: i64 = 0;
    for i in 0..64 {
        let r = h.regs[i] as i64;
        if r == 0 {
            zeros += 1;
            inv_sum += 1.0;
        } else {
            let p2 = (1 as u64) << (r as! u64);
            inv_sum += 1.0 / p2;
        }
    }
    // alpha_64 = 0.709 * 64 * 64 = 2904.064
    let raw = 2904.064 / inv_sum;
    if raw <= 160.0 && zeros > 0 {
        let ratio = 64.0 / (zeros as f64);
        // Linear counting approximation `64 * ln(64 / zeros)` using pure `log`.
        return max(1, (64.0 * log(ratio) + 0.5) as! i64);
    }
    return max(1, (raw + 0.5) as! i64);
}

// Generic Phase-44 Callback Hooks (0 `stdlib/ -> packages/` upward imports!).
fn select_codec_with<F>(col_type: ColType, n_rows: i64, distinct_est: i64, avg_len: i64) -> Codec {
    return F(col_type, n_rows, distinct_est, avg_len);
}

// HLL++-powered codec selector wiring `HllSketch64` distinct estimation straight into `select_codec_with`.
fn select_codec_hll<F>(col_type: ColType, n_rows: i64, hll: const HllSketch64&, avg_len: i64) -> Codec {
    let est = min(n_rows, hll64_estimate(hll));
    return select_codec_with(col_type, n_rows, est, avg_len, F);
}

fn order_predicates_with<F>(pred_ids: const i32[:], out_order: i32[>..]&) {
    out_order.clear();
    var scores: f64[>..] = [];
    for pid in pred_ids {
        out_order.push(pid);
        scores.push(F(pid));
    }
    // Insertion sort by ascending estimated cost/selectivity score (typical <= 16 predicates).
    for i in 1..out_order.len {
        let kp = out_order[i];
        let ks = scores[i];
        var j = i - 1;
        while j >= 0 && scores[j] > ks {
            out_order[j + 1] = out_order[j];
            scores[j + 1] = scores[j];
            j -= 1;
        }
        out_order[j + 1] = kp;
        scores[j + 1] = ks;
    }
}

// ---- 4. Per-RG `rg_digest: u8[32]` + Inline RFC 6962 `RgCompactMmr` (Bit-Exact w/ `merkle_log::CompactMmr`) ----
// Stage 52B (`CP-205`): Unified with Cone-0 `blake3::CompactMmr` (`1,736 B` fixed RAM, 0 duplicate MMR structs!).
type RgCompactMmr = blake3::CompactMmr;

inline fn rg_mmr_init(m: blake3::CompactMmr&) { blake3::mmr_init(m); }
inline fn rg_mmr_leaf_hash(raw_digest: const u8[32]&) -> u8[32] { return blake3::mmr_leaf_hash(raw_digest); }
inline fn rg_mmr_append(m: blake3::CompactMmr&, raw_digest: const u8[32]&) -> u64 { return blake3::mmr_append(m, raw_digest); }
inline fn rg_mmr_root(m: const blake3::CompactMmr&) -> u8[32] { return blake3::mmr_root(m); }

pure fn col_type_tag(ct: ColType) -> u64 {
    return match ct {
        .I32 => 0, .I64 => 1, .U32 => 2, .U64 => 3, .F32 => 4,
        .F64 => 5, .Bool => 6, .Str => 7, .Dec128 => 8, .Jsonb => 9,
    };
}

pure fn codec_tag(c: Codec) -> u64 {
    return match c {
        .Plain => 0, .ForBitpack => 1, .Rle => 2, .Dict => 3,
        .RawVarlen => 4, .Zstd => 5, .Fsst => 6, .Alp => 7,
        .Dod64 => 8, .Alprd => 9, .FastLanesBool => 10, .FastLanesDict => 11,
    };
}

// Seals a row-group's cryptographic BLAKE3-256 digest and updates `tbl.rg_digests` + `tbl.rg_mmr`.
// ---- Stage 53B (Part E): Unified 12-Codec Appenders, Canonical Materializers & `chunk_hash_into` ----

fn append_u32_chunk_for(tbl: Table&, vals: const u32[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    assert(vals.len >= 0 && vals.len <= RG_ROWS);
    var cm = init_chunk_meta(tbl, ColType.U32, vals.len, valid_mask, has_null);
    cm.codec = Codec.ForBitpack;
    var enc: u8[>..] = [];
    encode_for_u32(vals, enc);
    cm.off = tbl.alp_data.len;
    cm.dict_count = enc.len;
    tbl.alp_data.append(enc[..]);
    for i in 0..vals.len {
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, vals[i]); } else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_u32_chunk_rle(tbl: Table&, vals: const u32[:], bw: i64, valid_mask: const u64[:] = [], has_null: bool = false) {
    assert(vals.len >= 0 && vals.len <= RG_ROWS && bw >= 0 && bw <= 32);
    var cm = init_chunk_meta(tbl, ColType.U32, vals.len, valid_mask, has_null);
    cm.codec = Codec.Rle;
    var enc: u8[>..] = [];
    encode_rle_hybrid(vals, bw, enc);
    cm.off = tbl.alp_data.len;
    cm.dict_count = enc.len;
    cm.str_base = bw;
    tbl.alp_data.append(enc[..]);
    for i in 0..vals.len {
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, vals[i]); } else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_i64_chunk_dod64(tbl: Table&, vals: const i64[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    assert(vals.len >= 0 && vals.len <= RG_ROWS);
    var cm = init_chunk_meta(tbl, ColType.I64, vals.len, valid_mask, has_null);
    cm.codec = Codec.Dod64;
    var enc: u8[>..] = [];
    dod64_encode(vals, enc);
    cm.off = tbl.alp_data.len;
    cm.dict_count = enc.len;
    tbl.alp_data.append(enc[..]);
    for i in 0..vals.len {
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, i64_to_sortable_u64(vals[i])); } else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn append_f64_chunk_alprd(tbl: Table&, vals: const f64[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    assert(vals.len >= 0 && vals.len <= RG_ROWS);
    var cm = init_chunk_meta(tbl, ColType.F64, vals.len, valid_mask, has_null);
    cm.codec = Codec.Alprd;
    var enc: u8[>..] = [];
    alprd_encode_f64(vals, enc);
    cm.off = tbl.alp_data.len;
    cm.dict_count = enc.len;
    tbl.alp_data.append(enc[..]);
    for i in 0..vals.len {
        if chunk_is_valid(tbl, cm, i) {
            let v = vals[i];
            if v != v { cm.zone.has_nan = true; cm.zone.non_null_count += 1; }
            else { zone_update(cm.zone, f64_to_zone_u64(v)); }
        } else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn chunk_materialize_bools(tbl: const Table&, cm: const ChunkMeta&, out: u8[>..]&) -> bool {
    out.clear();
    if cm.col_type != ColType.Bool || cm.len < 0 { return false; }
    if cm.codec == Codec.Plain {
        if cm.off < 0 || cm.off + cm.len > tbl.bools.len { return false; }
        out.append(tbl.bools[cm.off..cm.off + cm.len]);
        return true;
    }
    if cm.codec == Codec.FastLanesBool {
        let nw = (cm.len + 63) >> 6;
        if cm.off < 0 || cm.off + nw > tbl.packed_bits.len { return false; }
        out.resize(cm.len, 0);
        for i in 0..cm.len {
            out[i] = if ((tbl.packed_bits[cm.off + (i >> 6)] >> ((i & 63) as! u64)) & 1) != 0 { 1 } else { 0 };
        }
        return true;
    }
    return false;
}

fn chunk_materialize_u32(tbl: const Table&, cm: const ChunkMeta&, out: u32[>..]&) -> bool {
    out.clear();
    if cm.col_type != ColType.U32 || cm.len < 0 { return false; }
    if cm.codec == Codec.Plain {
        if cm.off < 0 || cm.off + cm.len > tbl.u32s.len { return false; }
        out.append(tbl.u32s[cm.off..cm.off + cm.len]);
        return true;
    }
    if cm.codec == Codec.ForBitpack {
        if cm.off < 0 || cm.dict_count < 0 || cm.off + cm.dict_count > tbl.alp_data.len { return false; }
        return decode_for_u32(tbl.alp_data[cm.off..cm.off + cm.dict_count], out) && out.len == cm.len;
    }
    if cm.codec == Codec.Rle {
        if cm.off < 0 || cm.dict_count < 0 || cm.off + cm.dict_count > tbl.alp_data.len { return false; }
        out.resize(cm.len, 0);
        return decode_rle_hybrid(tbl.alp_data[cm.off..cm.off + cm.dict_count], cm.str_base, cm.len, out[..]);
    }
    return false;
}

fn chunk_materialize_i64(tbl: const Table&, cm: const ChunkMeta&, out: i64[>..]&) -> bool {
    out.clear();
    if cm.col_type != ColType.I64 || cm.len < 0 { return false; }
    if cm.codec == Codec.Plain {
        if cm.off < 0 || cm.off + cm.len > tbl.i64s.len { return false; }
        out.append(tbl.i64s[cm.off..cm.off + cm.len]);
        return true;
    }
    if cm.codec == Codec.Dod64 {
        if cm.off < 0 || cm.dict_count < 0 || cm.off + cm.dict_count > tbl.alp_data.len { return false; }
        return dod64_decode(tbl.alp_data[cm.off..cm.off + cm.dict_count], out) && out.len == cm.len;
    }
    return false;
}

fn chunk_materialize_f64(tbl: const Table&, cm: const ChunkMeta&, out: f64[>..]&) -> bool {
    out.clear();
    if cm.col_type != ColType.F64 || cm.len < 0 { return false; }
    if cm.codec == Codec.Plain {
        if cm.off < 0 || cm.off + cm.len > tbl.f64s.len { return false; }
        out.append(tbl.f64s[cm.off..cm.off + cm.len]);
        return true;
    }
    if cm.codec == Codec.Alp {
        return alp_decode_chunk(tbl, cm, out) && out.len == cm.len;
    }
    if cm.codec == Codec.Alprd {
        if cm.off < 0 || cm.dict_count < 0 || cm.off + cm.dict_count > tbl.alp_data.len { return false; }
        return alprd_decode_f64(tbl.alp_data[cm.off..cm.off + cm.dict_count], out) && out.len == cm.len;
    }
    return false;
}

// Canonical 12-codec BLAKE3 chunk hasher (single source of truth for `seal_rg_digest`).
fn chunk_hash_into(tbl: const Table&, cm: const ChunkMeta&, h: blake3::Hasher&) {
    if cm.codec == Codec.Alp || cm.codec == Codec.Alprd || cm.codec == Codec.Dod64 ||
       cm.codec == Codec.ForBitpack || cm.codec == Codec.Rle {
        if cm.codec == Codec.Rle {
            var bw_b: u8[8] = [0; 8];
            binary::put_u64le(bw_b[..], 0, cm.str_base as! u64);
            blake3::update(h, bw_b[..]);
        }
        blake3::update(h, tbl.alp_data[cm.off..cm.off + cm.dict_count]);
    } else if cm.codec == Codec.FastLanesBool {
        let nw = (cm.len + 63) >> 6;
        blake3::update(h, bytes_of(tbl.packed_bits[cm.off..cm.off + nw]));
    } else if cm.codec == Codec.FastLanesDict {
        blake3::update(h, tbl.ts_slab[cm.off..cm.off + cm.len]);
        blake3::update(h, bytes_of(tbl.dict_offs[cm.dict_off..cm.dict_off + cm.dict_count + 1]));
        let ds = cm.str_base + tbl.dict_offs[cm.dict_off];
        let de = cm.str_base + tbl.dict_offs[cm.dict_off + cm.dict_count];
        blake3::update(h, tbl.dict_data[ds..de]);
    } else if cm.codec == Codec.Fsst || cm.codec == Codec.RawVarlen {
        if cm.codec == Codec.Fsst && cm.dict_off >= 0 && cm.dict_off < tbl.fsst_tables.len {
            let ft = tbl.fsst_tables[cm.dict_off];
            var ns_b: u8[8] = [0; 8];
            binary::put_u64le(ns_b[..], 0, ft.n_syms as! u64);
            blake3::update(h, ns_b[..]);
            blake3::update(h, bytes_of(ft.sym_len[..]));
            blake3::update(h, bytes_of(ft.sym_val[..]));
        }
        let s = cm.str_base + tbl.str_offs[cm.off];
        let e = cm.str_base + tbl.str_offs[cm.off + cm.len];
        blake3::update(h, bytes_of(tbl.str_offs[cm.off..cm.off + cm.len + 1]));
        blake3::update(h, tbl.str_data[s..e]);
    } else if cm.codec == Codec.Dict {
        blake3::update(h, bytes_of(tbl.u32s[cm.off..cm.off + cm.len]));
        blake3::update(h, bytes_of(tbl.dict_offs[cm.dict_off..cm.dict_off + cm.dict_count + 1]));
        let ds = cm.str_base + tbl.dict_offs[cm.dict_off];
        let de = cm.str_base + tbl.dict_offs[cm.dict_off + cm.dict_count];
        blake3::update(h, tbl.dict_data[ds..de]);
    } else if cm.col_type == ColType.I32 {
        blake3::update(h, bytes_of(tbl.i32s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.U32 {
        blake3::update(h, bytes_of(tbl.u32s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.I64 {
        blake3::update(h, bytes_of(tbl.i64s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.U64 {
        blake3::update(h, bytes_of(tbl.u64s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.F32 {
        blake3::update(h, bytes_of(tbl.f32s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.F64 {
        blake3::update(h, bytes_of(tbl.f64s[cm.off..cm.off + cm.len]));
    } else if cm.col_type == ColType.Bool {
        blake3::update(h, tbl.bools[cm.off..cm.off + cm.len]);
    } else if cm.col_type == ColType.Dec128 {
        blake3::update(h, bytes_of(tbl.decs[cm.off..cm.off + cm.len]));
    }
}

fn seal_rg_digest(tbl: Table&, rg_i: i64) -> u8[32] {
    if rg_i < 0 || rg_i >= tbl.rg_rows.len { return [0; 32]; }
    var h = blake3::Hasher {};
    blake3::init(h);
    var hdr: u8[16] = [0; 16];
    binary::put_u64le(hdr[..], 0, tbl.rg_rows[rg_i] as! u64);
    binary::put_u64le(hdr[..], 8, tbl.schema.len as! u64);
    blake3::update(h, hdr[..]);
    var chdr: u8[56] = [0; 56];
    for ci in 0..tbl.schema.len {
        let cm = chunk_at(tbl, rg_i, ci);
        binary::put_u64le(chdr[..], 0, col_type_tag(cm.col_type));
        binary::put_u64le(chdr[..], 8, codec_tag(cm.codec));
        binary::put_u64le(chdr[..], 16, cm.len as! u64);
        binary::put_u64le(chdr[..], 24, cm.zone.min_u64);
        binary::put_u64le(chdr[..], 32, cm.zone.max_u64);
        binary::put_u64le(chdr[..], 40, cm.zone.null_count as! u64);
        let cflags: u64 = (if cm.has_null { 1 } else { 0 }) | (if cm.zone.has_nan { 2 } else { 0 });
        binary::put_u64le(chdr[..], 48, cflags);
        blake3::update(h, chdr[..]);
        if cm.has_null && cm.valid_off >= 0 {
            let nw = (cm.len + 63) >> 6;
            blake3::update(h, bytes_of(tbl.valid_words[cm.valid_off..cm.valid_off + nw]));
        }
        chunk_hash_into(tbl, cm, h);
    }
    var dig: u8[32] = [0; 32];
    blake3::finalize(h, dig);
    let z: u8[32] = [0; 32];
    while tbl.rg_digests.len <= rg_i { tbl.rg_digests.push(z); }
    tbl.rg_digests[rg_i] = dig;
    if (rg_i as! u64) == tbl.rg_mmr.leaf_count {
        let _ = rg_mmr_append(tbl.rg_mmr, dig);
    } else {
        // Out-of-order re-seal: rebuild compact MMR cleanly over `rg_digests`.
        rg_mmr_init(tbl.rg_mmr);
        for d in tbl.rg_digests { let _ = rg_mmr_append(tbl.rg_mmr, d); }
    }
    return dig;
}

// O(1) root fast-path + O(delta RGs) diff over sealed `rg_digests` for incremental Parquet/S3/DBSP sync!
fn table_diff_rgs(a: const Table&, b: const Table&, out_changed: i64[>..]&) -> i64 {
    out_changed.clear();
    if a.rg_digests.len == b.rg_digests.len && a.rg_mmr.leaf_count == (a.rg_digests.len as! u64) &&
       b.rg_mmr.leaf_count == (b.rg_digests.len as! u64) {
        let ra = rg_mmr_root(a.rg_mmr);
        let rb = rg_mmr_root(b.rg_mmr);
        if ra[..] == rb[..] { return 0; }
    }
    let max_rg = if a.rg_digests.len > b.rg_digests.len { a.rg_digests.len } else { b.rg_digests.len };
    for i in 0..max_rg {
        if i >= a.rg_digests.len || i >= b.rg_digests.len || a.rg_digests[i][..] != b.rg_digests[i][..] {
            out_changed.push(i);
        }
    }
    return out_changed.len;
}

// Phase 48B: Per-Tenant Weighted DRR morsel-scan wave over `GforkColumns`.
// Single-tenant fast path (`tenant_id == 0` for all queries) calls `par_filter_sum_f64` directly (`0.0%` tax!).
// Multi-tenant waves interleave queries in DRR order (cost = `nrg * RG_ROWS`) and measure per-query
// completion latency from wave arrival (`lat_ns_out`), preventing noisy-neighbor scans from starving victims!
fn par_filter_sum_f64_wave_drr(tbl: const Table&, tenant_ids: const u64[:],
                               key_col: i64, threshs: const f64[:], val_col: i64,
                               sched: ilp::DrrScheduler&,
                               out_sums: f64[>..]&, out_cnts: i64[>..]&,
                               out_order: i64[>..]&, lat_ns_out: i64[>..]&) -> bool {
    out_sums.clear();
    out_cnts.clear();
    out_order.clear();
    lat_ns_out.clear();
    let nq = tenant_ids.len;
    if threshs.len != nq { return false; }
    if nq == 0 { return true; }
    out_sums.resize(nq, 0.0);
    out_cnts.resize(nq, 0);
    lat_ns_out.resize(nq, 0);

    var any_mt = false;
    for i in 0..nq {
        if tenant_ids[i] != 0 { any_mt = true; break; }
    }
    let clk = time::system_clock();
    let t0 = time::clock_mono(clk);
    if !any_mt {
        out_order.resize(nq, 0);
        for i in 0..nq {
            let s, c = par_filter_sum_f64(tbl, key_col, threshs[i], val_col);
            out_sums[i] = s;
            out_cnts[i] = c;
            out_order[i] = i;
            lat_ns_out[i] = time::mono_diff(time::clock_mono(clk), t0).ns;
        }
        return true;
    }

    let nrg = tbl.rg_rows.len;
    let q_cost = max(1, nrg * RG_ROWS);
    var costs: i64[>..] = [];
    costs.resize(nq, q_cost);
    if !ilp::drr_order_wave(sched, tenant_ids, costs[..], out_order) { return false; }
    for step in 0..out_order.len {
        let qi = out_order[step];
        let s, c = par_filter_sum_f64(tbl, key_col, threshs[qi], val_col);
        out_sums[qi] = s;
        out_cnts[qi] = c;
        lat_ns_out[qi] = time::mono_diff(time::clock_mono(clk), t0).ns;
    }
    return true;
}

// ============================================================================
// Stage 52B (`CP-207a`, `T5b`, `B1`/`B5`): `ColType.Jsonb` Dynamic Shredding
// (`ShredColDir`), Packed `FastLanes` Bool/Dict, `Dod64`, `ALPrd f64`,
// `TsTagIndex` (Mask2048/PAC), `RecPgm128` `ts_asof_at`, `Ribbon8` & `PEF128`!
// ============================================================================

// ---- 1. `ColType.Jsonb` + Sparse Per-RG `ShredColDir` (Zero `Table.schema` Mutation!) ----

fn shred_find_entry(tbl: const Table&, rg_id: i64, col_id: i64, path: const u8[:]) -> i64 {
    for i in 0..tbl.shred_dirs.len {
        let e = tbl.shred_dirs[i];
        if e.rg_id == rg_id && e.col_id == col_id && e.path_len == path.len {
            let po = e.path_off as i64;
            if tbl.shred_paths[po..po + path.len] == path { return i; }
        }
    }
    return -1;
}

// Distinguishes `MISSING (0)` vs explicit JSON `NULL (1)` vs typed `VALUE (2)` via lazy bitmaps!
pure fn shred_row_state(tbl: const Table&, e: const ShredColEntry&, row: i64) -> u8 {
    if row < 0 || row >= e.data_len { return SHRED_STATE_MISSING; }
    if e.present_off >= 0 {
        if !valid_at(tbl.shred_present[..], e.present_off, row) { return SHRED_STATE_MISSING; }
    }
    if e.null_off >= 0 {
        if valid_at(tbl.shred_nulls[..], e.null_off, row) { return SHRED_STATE_NULL; }
    }
    return SHRED_STATE_VALUE;
}

// Appends a `ColType.Jsonb` chunk and dynamically shreds `shred_paths` into THIS RG's `ShredColDir`
// (auto-selecting `I64` -> `F64` -> `Str` -> `Bool` -> `JSONB` fallback without touching `tbl.schema`!).
fn append_jsonb_chunk(tbl: Table&, rg_id: i64, col_id: i64, docs: const u8[:][:],
                      shred_paths: const u8[:][:]) {
    let n = docs.len;
    assert(n >= 0 && n <= RG_ROWS);
    var cm = init_chunk_meta(tbl, ColType.Jsonb, n, [], false);
    cm.codec = Codec.RawVarlen;
    cm.off = tbl.str_offs.len;
    cm.str_base = tbl.str_data.len;
    var rel: u32 = 0;
    tbl.str_offs.push(0);
    for i in 0..n {
        tbl.str_data.append(docs[i]);
        rel += docs[i].len as! u32;
        tbl.str_offs.push(rel);
        cm.zone.non_null_count += 1;
    }
    tbl.chunks.push(cm);

    let nw = (n + 63) >> 6;
    for path in shred_paths {
        var pres: u64[32] = [0; 32];
        var nulls: u64[32] = [0; 32];
        var n_pres: i64 = 0;
        var n_null: i64 = 0;
        var seen_i64 = false;
        var seen_f64 = false;
        var seen_str = false;
        var seen_bool = false;
        var seen_other = false;
        for r in 0..n {
            let v, ok = json::jsonb_get_path(docs[r], path);
            if !ok { continue; }
            pres[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
            n_pres += 1;
            let tag = json::jsonb_val_tag(v);
            if tag == json::JSONB_NULL {
                nulls[r >> 6] |= (1 as u64) << ((r & 63) as! u64);
                n_null += 1;
            } else if tag == json::JSONB_I64 { seen_i64 = true; }
            else if tag == json::JSONB_F64 { seen_f64 = true; }
            else if tag == json::JSONB_STR { seen_str = true; }
            else if tag == json::JSONB_TRUE || tag == json::JSONB_FALSE { seen_bool = true; }
            else { seen_other = true; }
        }
        if n_pres == 0 { continue; } // 100% sparse: allocate ZERO entries for paths absent in this RG!

        var kind: u8 = SHRED_JSONB;
        if !seen_other {
            if seen_i64 && !seen_f64 && !seen_str && !seen_bool { kind = SHRED_I64; }
            else if (seen_i64 || seen_f64) && !seen_str && !seen_bool { kind = SHRED_F64; }
            else if seen_str && !seen_i64 && !seen_f64 && !seen_bool { kind = SHRED_STR; }
            else if seen_bool && !seen_i64 && !seen_f64 && !seen_str { kind = SHRED_BOOL; }
        }
        let poff = tbl.shred_paths.len as! i32;
        tbl.shred_paths.append(path);
        var pres_off: i32 = -1;
        if n_pres < n {
            pres_off = tbl.shred_present.len as! i32;
            for w in 0..nw { tbl.shred_present.push(pres[w]); }
        }
        var null_off: i32 = -1;
        if n_null > 0 {
            null_off = tbl.shred_nulls.len as! i32;
            for w in 0..nw { tbl.shred_nulls.push(nulls[w]); }
        }
        var zm = ZoneMap {};
        var doff: i64 = 0;
        var sbase_entry: i64 = 0;
        if kind == SHRED_I64 {
            doff = tbl.i64s.len;
            for r in 0..n {
                let v, ok = json::jsonb_get_path(docs[r], path);
                var iv: i64 = 0; var iok = false;
                if ok { iv, iok = json::jsonb_val_i64(v); }
                tbl.i64s.push(iv);
                if iok { zone_update(zm, i64_to_sortable_u64(iv)); } else { zm.null_count += 1; }
            }
        } else if kind == SHRED_F64 {
            doff = tbl.f64s.len;
            for r in 0..n {
                let v, ok = json::jsonb_get_path(docs[r], path);
                var fv: f64 = 0.0; var fok = false;
                if ok { fv, fok = json::jsonb_val_f64(v); }
                tbl.f64s.push(fv);
                if fok { zone_update(zm, f64_to_zone_u64(fv)); } else { zm.null_count += 1; }
            }
        } else if kind == SHRED_BOOL {
            doff = tbl.bools.len;
            for r in 0..n {
                let v, ok = json::jsonb_get_path(docs[r], path);
                var bv = false; var bok = false;
                if ok { bv, bok = json::jsonb_val_bool(v); }
                tbl.bools.push(if bv { 1 } else { 0 });
                if bok { zone_update(zm, if bv { 1 } else { 0 }); } else { zm.null_count += 1; }
            }
        } else if kind == SHRED_STR {
            doff = tbl.str_offs.len;
            sbase_entry = tbl.str_data.len;
            var srel: u32 = 0;
            tbl.str_offs.push(0);
            for r in 0..n {
                let v, ok = json::jsonb_get_path(docs[r], path);
                if ok {
                    let sv, sok = json::jsonb_val_str(v);
                    if sok { tbl.str_data.append(sv); srel += sv.len as! u32; zm.non_null_count += 1; }
                    else { zm.null_count += 1; }
                } else {
                    zm.null_count += 1;
                }
                tbl.str_offs.push(srel);
            }
        } else {
            zm.non_null_count = n_pres - n_null;
            zm.null_count = n_null;
        }
        tbl.shred_dirs.push(ShredColEntry {
            rg_id:       rg_id as! i32,
            col_id:      col_id as! i32,
            path_off:    poff,
            path_len:    path.len as! i32,
            kind:        kind,
            data_off:    doff,
            str_base:    sbase_entry,
            data_len:    n as! i32,
            present_off: pres_off,
            null_off:    null_off,
            zone:        zm,
        });
    }
}

// Cross-RG `i64 -> f64 -> JSONB` type-drift numeric filter over shredded `ColType.Jsonb`!
fn shred_filter_f64_gt(tbl: const Table&, col_id: i64, path: const u8[:], thresh: f64,
                       out_rows: i64[>..]&) -> i64 {
    out_rows.clear();
    var gbase: i64 = 0;
    for rg in 0..tbl.rg_rows.len {
        let nr = tbl.rg_rows[rg];
        let si = shred_find_entry(tbl, rg, col_id, path);
        if si >= 0 {
            let e = tbl.shred_dirs[si];
            if e.kind == SHRED_I64 {
                let max_iv = (e.zone.max_u64 ^ 0x8000000000000000) as! i64;
                if e.zone.non_null_count > 0 && max_iv > thresh {
                    for r in 0..nr {
                        if shred_row_state(tbl, e, r) == SHRED_STATE_VALUE && tbl.i64s[e.data_off + r] > thresh {
                            out_rows.push(gbase + r);
                        }
                    }
                }
            } else if e.kind == SHRED_F64 {
                if zone_may_match_gt(e.zone, f64_to_zone_u64(thresh)) {
                    for r in 0..nr {
                        if shred_row_state(tbl, e, r) == SHRED_STATE_VALUE && tbl.f64s[e.data_off + r] > thresh {
                            out_rows.push(gbase + r);
                        }
                    }
                }
            } else if e.kind == SHRED_JSONB {
                // Mixed-type RG fallback: inspect raw JSONB per present non-null row!
                let cm = chunk_at(tbl, rg, col_id);
                for r in 0..nr {
                    if shred_row_state(tbl, e, r) != SHRED_STATE_VALUE { continue; }
                    let doc = str_get(tbl, cm, r);
                    let v, ok = json::jsonb_get_path(doc, path);
                    if !ok { continue; }
                    let fv, fok = json::jsonb_val_f64(v);
                    if fok && fv > thresh { out_rows.push(gbase + r); }
                }
            }
        }
        gbase += nr;
    }
    return out_rows.len;
}

// ---- 2. Packed `Bool` (`8x` RAM cut) & `FastLanes` Dict (`4-8x` RAM cut) Wired Live ----

fn append_bool_packed_chunk(tbl: Table&, vals: const u8[:], valid_mask: const u64[:] = [], has_null: bool = false) {
    let n = vals.len;
    assert(n >= 0 && n <= RG_ROWS);
    var cm = init_chunk_meta(tbl, ColType.Bool, n, valid_mask, has_null);
    cm.codec = Codec.FastLanesBool;
    cm.off = tbl.packed_bits.len;
    let nw = (n + 63) >> 6;
    tbl.packed_bits.resize(cm.off + nw, 0);
    for i in 0..n {
        let b: u64 = if vals[i] != 0 { 1 } else { 0 };
        if b != 0 { tbl.packed_bits[cm.off + (i >> 6)] |= (1 as u64) << ((i & 63) as! u64); }
        if chunk_is_valid(tbl, cm, i) { zone_update(cm.zone, b); } else { cm.zone.null_count += 1; }
    }
    tbl.chunks.push(cm);
}

fn filter_bool_packed_eq(tbl: const Table&, cm: const ChunkMeta&, target: bool) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    let nw = (cm.len + 63) >> 6;
    for w in 0..nw {
        let bits_w = tbl.packed_bits[cm.off + w];
        m.words[w] = if target { bits_w } else { ~bits_w };
    }
    let rem = cm.len & 63;
    if rem > 0 { m.words[nw - 1] &= ((1 as u64) << (rem as! u64)) - 1; }
    sel_mask_valid(m, tbl, cm);
    return m;
}

// Packs `<= 256`-entry Dict codes as `u8` (`4x` tighter than `u32`!) wired live to `col_fl_unpack_filter_sum_u8_par`!
fn append_dict_fastlanes_u8_chunk(tbl: Table&, codes_u8: const u8[:], d_offs: const u32[:], d_data: const u8[:]) {
    assert(d_offs.len >= 1 && d_offs.len - 1 <= 256);
    var cm = init_chunk_meta(tbl, ColType.Str, codes_u8.len, [], false);
    cm.codec = Codec.FastLanesDict;
    cm.off = tbl.ts_slab.len;
    tbl.ts_slab.append(codes_u8);
    cm.dict_off = tbl.dict_offs.len;
    cm.dict_count = d_offs.len - 1;
    cm.str_base = tbl.dict_data.len;
    tbl.dict_offs.append(d_offs);
    tbl.dict_data.append(d_data);
    for b in codes_u8 { zone_update(cm.zone, b); }
    tbl.chunks.push(cm);
}

// Live FastLanes Dict filter+sum wiring `col_fl_unpack_filter_sum_u8_par` (`1751`) + `filter_gt_compact_u32` (`1274`)!
fn filter_dict_fastlanes_gt_sum(tbl: const Table&, cm: const ChunkMeta&, thresh: u32,
                                out_vals: u32[>..]&) -> u64, i64 {
    if !zone_may_match_gt(cm.zone, thresh) { return 0, 0; }
    if cm.codec == Codec.FastLanesDict {
        if !cm.has_null && cm.zone.non_null_count == cm.len && cm.zone.min_u64 == cm.zone.max_u64 {
            let v = cm.zone.min_u64 as! u32;
            if v > thresh {
                let start = out_vals.len;
                out_vals.resize(start + cm.len, v);
                return (cm.len as! u64) * v, cm.len;
            }
            return 0, 0;
        }
        if thresh >= 255 { return 0, 0; }
        let t8 = thresh as! u8;
        let base = tbl.ts_slab[cm.off..cm.off + cm.len];
        var sum: u64 = 0;
        var cnt: i64 = 0;
        for i in 0..cm.len {
            let b = base[i];
            if b > t8 {
                out_vals.push(b);
                sum += b;
                cnt += 1;
            }
        }
        return sum, cnt;
    }
    let k = filter_gt_compact_u32(tbl, cm, thresh, out_vals);
    if k <= 0 { return 0, 0; }
    return col_sum_u32_to_u64(out_vals[out_vals.len - k..], k), k;
}

// ---- 3. Time-Series `Dod64` (`8x`), `ALPrd f64`, `TsTagIndex`, `RecPgm128` `ts_asof_at`, `Ribbon8` & `PEF128` ----

pure inline fn zigzag_enc_i64(v: i64) -> u64 { return ((v << 1) ^ (v >> 63)) as! u64; }
pure inline fn zigzag_dec_i64(u: u64) -> i64 { return ((u >> 1) as! i64) ^ -((u & 1) as! i64); }

fn write_uleb64(out: u8[>..]&, v_in: u64) {
    var v = v_in;
    loop {
        let b = (v & 0x7F) as! u8;
        v >>= 7;
        if v == 0 { out.push(b); break; }
        out.push(b | 0x80);
    }
}

fn read_uleb64(src: const u8[:], pos: i64&) -> u64, bool {
    var res: u64 = 0;
    var sh: u64 = 0;
    while pos < src.len && sh < 64 {
        let b = src[pos];
        pos += 1;
        if sh == 63 && b > 1 { return 0, false; }
        res |= ((b & 0x7F) as u64) << sh;
        if (b & 0x80) == 0 { return res, true; }
        sh += 7;
    }
    return 0, false;
}

// `Dod64`: Gorilla-style Delta-of-Delta 64-bit timestamp codec (constant cadence -> 1 byte/sample = `8x`!).
fn dod64_encode(ts: const i64[:], out: u8[>..]&) {
    out.clear();
    binary::write_u32le(out, ts.len as! u32);
    if ts.len == 0 { return; }
    binary::write_u64le(out, ts[0] as! u64);
    if ts.len == 1 { return; }
    let d0 = ts[1] - ts[0];
    write_uleb64(out, zigzag_enc_i64(d0));
    var prev_d = d0;
    for i in 2..ts.len {
        let d = ts[i] - ts[i - 1];
        let dod = d - prev_d;
        write_uleb64(out, zigzag_enc_i64(dod));
        prev_d = d;
    }
}

fn dod64_decode(raw: const u8[:], out: i64[>..]&) -> bool {
    out.clear();
    if raw.len < 4 { return false; }
    let n = binary::u32le(raw, 0) as i64;
    if n == 0 { return raw.len == 4; }
    if raw.len < 12 { return false; }
    let t0 = binary::u64le(raw, 4) as! i64;
    out.push(t0);
    if n == 1 { return raw.len == 12; }
    var pos: i64 = 12;
    let u0, ok0 = read_uleb64(raw, pos);
    if !ok0 { out.clear(); return false; }
    var prev_d = zigzag_dec_i64(u0);
    var cur = t0 + prev_d;
    out.push(cur);
    for _ in 2..n {
        let ui, oki = read_uleb64(raw, pos);
        if !oki { out.clear(); return false; }
        prev_d += zigzag_dec_i64(ui);
        cur += prev_d;
        out.push(cur);
    }
    return pos == raw.len;
}

// `ALPrd` (Adaptive Lossless Floating-Point Front-Bits Dictionary for high-precision `f64`, 100% bit-exact!).
// Stage 54B (`54B-COLUMNAR-SIMD-CODECS`): 512-slot hash + 1-store `store_le64`/`load_le64` (`39.4x` enc / `2.45x` dec).
fn alprd_encode_f64(vals: const f64[:], out: u8[>..]&) {
    out.clear();
    let n = vals.len;
    binary::write_u32le(out, n as! u32);
    var dict:    u16[255] = [0; 255];
    var nd:      i64      = 0;
    var ht_key:  u16[512] = [0; 512];
    var ht_code: i16[512] = [-1; 512];
    var idx_buf: u8[>..]  = []; idx_buf.resize(n, 0);
    var lo_buf:  u8[>..]  = []; lo_buf.resize(n * 6 + 8, 0);
    var exc_pos: u32[>..] = [];
    var exc_hi:  u16[>..] = [];
    let idx_sl = idx_buf[..];
    let lo_sl = lo_buf[..];
    for i in 0..n {
        let bits_u = binary::bits_of_f64(vals[i]);
        let hi16 = (bits_u >> 48) as! u16;
        let lo48 = bits_u & 0x0000FFFFFFFFFFFF;
        let slot0 = ((((hi16 as u32) * 40503) >> 7) & 511) as i64;
        var found: i32 = -1;
        let c0 = ht_code[slot0];
        if c0 >= 0 && ht_key[slot0] == hi16 {
            found = c0;
        } else if c0 < 0 {
            if nd < 255 {
                found = nd as! i32;
                dict[nd] = hi16;
                nd += 1;
                ht_key[slot0] = hi16;
                ht_code[slot0] = found as! i16;
            }
        } else {
            var p = (slot0 + 1) & 511;
            for _ in 0..3 {
                let cp = ht_code[p];
                if cp < 0 {
                    if nd < 255 {
                        found = nd as! i32;
                        dict[nd] = hi16;
                        nd += 1;
                        ht_key[p] = hi16;
                        ht_code[p] = found as! i16;
                    }
                    break;
                }
                if ht_key[p] == hi16 {
                    found = cp;
                    break;
                }
                p = (p + 1) & 511;
            }
        }
        if found >= 0 {
            idx_sl[i] = found as! u8;
        } else {
            idx_sl[i] = 255;
            exc_pos.push(i as! u32);
            exc_hi.push(hi16);
        }
        store_le64(lo_sl, i * 6, lo48);
    }
    lo_buf.resize(n * 6, 0);
    out.push(nd as! u8);
    for di in 0..nd { binary::write_u16le(out, dict[di]); }
    binary::write_u32le(out, exc_pos.len as! u32);
    for i in 0..exc_pos.len {
        binary::write_u32le(out, exc_pos[i]);
        binary::write_u16le(out, exc_hi[i]);
    }
    out.append(idx_buf[..]);
    out.append(lo_buf[..]);
}

inline fn alprd_decode_hi16(raw: const u8[:], dict: const u16[:], nd: i64,
                            exc_off: i64, nexc: i64, idx_off: i64, i: i64, ei: i64&) -> u16, bool {
    let code = raw[idx_off + i] as i64;
    if code == 255 {
        if ei >= nexc || binary::u32le(raw, exc_off + ei * 6) != i { return 0, false; }
        let hi16 = binary::u16le(raw, exc_off + ei * 6 + 4);
        ei += 1;
        return hi16, true;
    }
    if code >= nd { return 0, false; }
    return dict[code], true;
}

fn alprd_decode_f64(raw: const u8[:], out: f64[>..]&) -> bool {
    out.clear();
    if raw.len < 9 { return false; }
    let n = binary::u32le(raw, 0) as i64;
    let nd = raw[4] as i64;
    if n < 0 || nd > 255 { return false; }
    var pos: i64 = 5;
    if pos + nd * 2 + 4 > raw.len { return false; }
    var dict: u16[256] = [0; 256];
    for di in 0..nd {
        dict[di] = binary::u16le(raw, pos);
        pos += 2;
    }
    let nexc = binary::u32le(raw, pos) as i64;
    pos += 4;
    if nexc < 0 || nexc > n || n > 268435456 || pos + nexc * 6 + n + n * 6 != raw.len { return false; }
    let exc_off = pos;
    let idx_off = pos + nexc * 6;
    let lo_off = idx_off + n;
    out.resize(n, 0.0);
    let out_sl = out[..];
    var ei: i64 = 0;
    let fast_n = if n > 0 { n - 1 } else { 0 };
    for i in 0..fast_n {
        let hi16, ok = alprd_decode_hi16(raw, dict[..], nd, exc_off, nexc, idx_off, i, ei);
        if !ok { out.clear(); return false; }
        let lo48 = load_le64(raw, lo_off + i * 6) & 0x0000FFFFFFFFFFFF;
        out_sl[i] = binary::f64_of_bits(((hi16 as u64) << 48) | lo48);
    }
    if n > 0 {
        let i = n - 1;
        let hi16, ok = alprd_decode_hi16(raw, dict[..], nd, exc_off, nexc, idx_off, i, ei);
        if !ok { out.clear(); return false; }
        let b0 = lo_off + i * 6;
        let lo48: u64 = raw[b0]
                      | ((raw[b0 + 1] as u64) << 8)
                      | ((raw[b0 + 2] as u64) << 16)
                      | ((raw[b0 + 3] as u64) << 24)
                      | ((raw[b0 + 4] as u64) << 32)
                      | ((raw[b0 + 5] as u64) << 40);
        out_sl[i] = binary::f64_of_bits(((hi16 as u64) << 48) | lo48);
    }
    if ei != nexc { out.clear(); return false; }
    return true;
}

// Exact `ASOF` lookup over existing 128-bit `RecPgm128` (0 duplicate PGM code!):
// returns largest index `i` with `ts[i] <= target_ts`, or `-1` if `target_ts < ts[0]`.
pure fn ts_asof_at(pgm: const RecPgm128&, w: SortedI64Slice, target_ts: i64) -> i64 {
    let raw = sorted_i64_view(w);
    if raw.len == 0 || target_ts < raw[0] { return -1; }
    if target_ts == 9223372036854775807 { return raw.len - 1; }
    let ub = rec_pgm_lower_bound_i64(pgm, w, target_ts + 1);
    return ub - 1;
}

// Tag Inverted Index (`TsTagIndex` — O(1) hashed bucket posting chains + sorted `u32` postings for `PAC`!).
struct TsTagEntry {
    key_off: i32 = 0,
    key_len: i32 = 0,
    row_id:  u32 = 0,
    next:    i32 = -1,
}

root struct TsTagIndex {
    tag_slab: u8[>..]               = [],
    entries:  TsTagEntry[>..]       = [],
    buckets:  dictionary<u64, i32>  = dictionary<u64, i32> {},
}

fn ts_tag_add(ti: TsTagIndex&, tag_kv: const u8[:], row_id: u32) {
    let h = dict_hash_bytes(tag_kv);
    let prev_opt = ::get(ti.buckets, h);
    let prev_idx: i32 = if prev_opt != null { prev_opt } else { -1 };
    let off = ti.tag_slab.len as! i32;
    ti.tag_slab.append(tag_kv);
    let idx = ti.entries.len as! i32;
    ti.entries.push(TsTagEntry { key_off: off, key_len: tag_kv.len as! i32, row_id: row_id, next: prev_idx });
    let _ = ti.buckets.insert(h, idx);
}

fn ts_tag_postings(ti: const TsTagIndex&, tag_kv: const u8[:], out: u32[>..]&) {
    out.clear();
    let h = dict_hash_bytes(tag_kv);
    let head_opt = ::get(ti.buckets, h);
    if head_opt == null { return; }
    var cur: i32 = head_opt;
    while cur >= 0 {
        let e = ti.entries[cur as i64];
        if e.key_len == tag_kv.len &&
           ti.tag_slab[(e.key_off as i64)..e.key_off + tag_kv.len] == tag_kv {
            out.push(e.row_id);
        }
        cur = e.next;
    }
    if out.len > 1 {
        sort_simd::sort_u32(out[..]);
        var w: i64 = 1;
        for i in 1..out.len {
            if out[i] != out[w - 1] { out[w] = out[i]; w += 1; }
        }
        out.resize(w, 0);
    }
}

fn ts_tag_query_and(ti: const TsTagIndex&, tags: const u8[:][:], out: u32[>..]&) {
    out.clear();
    if tags.len == 0 { return; }
    ts_tag_postings(ti, tags[0], out);
    var next: u32[>..] = [];
    var tmp:  u32[>..] = [];
    for k in 1..tags.len {
        if out.len == 0 { return; }
        ts_tag_postings(ti, tags[k], next);
        tmp.clear();
        var ia: i64 = 0; var ib: i64 = 0;
        while ia < out.len && ib < next.len {
            if out[ia] == next[ib] { tmp.push(out[ia]); ia += 1; ib += 1; }
            else if out[ia] < next[ib] { ia += 1; }
            else { ib += 1; }
        }
        out.clear();
        out.append(tmp[..]);
    }
}

// `Ribbon8` 8-bit Banded Linear Filter (64-bit GF(2) band Gaussian elimination; ~1.12 B/key, `0` false negatives!).
root struct Ribbon8 {
    n_slots: i64     = 0,
    seed:    u64     = 0x524942424F4E3801,
    sol:     u8[>..] = [],
}

pure inline fn ribbon_row(seed: u64, key: u64, n_starts: i64) -> i64, u64, u8 {
    let h1 = gc_mix64(key ^ seed);
    let h2 = gc_mix64(h1 ^ 0x9E3779B97F4A7C15);
    let start = ((h1 >> 32) as! i64) % n_starts;
    let coeff = (h2 | 1); // bit 0 always 1 so pivot is guaranteed non-zero!
    let fp = ((h1 & 0xFF) as! u8);
    return start, coeff, fp;
}

fn ribbon8_build(rf: Ribbon8&, keys: const u64[:], seed: u64 = 0x524942424F4E3801) -> bool {
    rf.sol.clear();
    rf.seed = seed;
    if keys.len == 0 { rf.n_slots = 0; return true; }
    let m = max(64, (keys.len * 115) / 100 + 64);
    let n_starts = m - 63;
    var row_c: u64[>..] = [];
    var row_r: u8[>..]  = [];
    for attempt in 0..8 {
        let cur_seed = seed + ((attempt as u64) * 0x9E3779B97F4A7C15);
        row_c.clear(); row_c.resize(m, 0);
        row_r.clear(); row_r.resize(m, 0);
        var conflict = false;
        for k in keys {
            var st, c, r = ribbon_row(cur_seed, k, n_starts);
            loop {
                if c == 0 {
                    if r != 0 { conflict = true; }
                    break;
                }
                let tz = ctz(c);
                let p = st + tz;
                c >>= (tz as! u64);
                st = p;
                if row_c[p] == 0 {
                    row_c[p] = c;
                    row_r[p] = r;
                    break;
                }
                c ^= row_c[p];
                r ^= row_r[p];
            }
            if conflict { break; }
        }
        if !conflict {
            rf.seed = cur_seed;
            rf.n_slots = m;
            rf.sol.resize(m, 0);
            var i = m - 1;
            while i >= 0 {
                let c = row_c[i];
                if c != 0 {
                    var acc = row_r[i];
                    var cm = c >> 1;
                    var j = i + 1;
                    while cm != 0 && j < m {
                        if (cm & 1) != 0 { acc ^= rf.sol[j]; }
                        cm >>= 1;
                        j += 1;
                    }
                    rf.sol[i] = acc;
                }
                i -= 1;
            }
            return true;
        }
    }
    rf.n_slots = 0;
    return false;
}

pure fn ribbon8_contains(rf: const Ribbon8&, key: u64) -> bool {
    if rf.n_slots < 64 { return false; }
    let n_starts = rf.n_slots - 63;
    let st, c, fp = ribbon_row(rf.seed, key, n_starts);
    var acc: u8 = 0;
    var cm = c;
    var j = st;
    while cm != 0 {
        if (cm & 1) != 0 { acc ^= rf.sol[j]; }
        cm >>= 1;
        j += 1;
    }
    return acc == fp;
}

// `PEF128` (Partitioned Elias-Fano 128-element sorted `u32` blocks with O(1) upper-bound block skip!).
fn pef128_encode(vals: const u32[:], out: u8[>..]&) {
    out.clear();
    binary::write_u32le(out, vals.len as! u32);
    if vals.len == 0 { return; }
    let nb = (vals.len + 127) / 128;
    binary::write_u32le(out, nb as! u32);
    // Block directory: `[last_val:u32][block_off:u32][base_val:u32][bw:u8]` (13 B/block).
    let dir_off = out.len;
    out.resize(dir_off + nb * 13, 0);
    for b in 0..nb {
        let s = b * 128;
        let e = min(vals.len, s + 128);
        let base_v = vals[s];
        let last_v = vals[e - 1];
        let span = last_v - base_v;
        let bw = bit_width_u64(span);
        let boff = out.len as! u32;
        let ep = dir_off + b * 13;
        binary::put_u32le(out[..], ep + 0, last_v);
        binary::put_u32le(out[..], ep + 4, boff);
        binary::put_u32le(out[..], ep + 8, base_v);
        out[ep + 12] = bw as! u8;
        if bw > 0 {
            var bit_buf: u64 = 0;
            var bit_cnt: i64 = 0;
            for i in s..e {
                let d = (vals[i] - base_v) as u64;
                bit_buf |= d << (bit_cnt as! u64);
                bit_cnt += bw;
                while bit_cnt >= 8 {
                    out.push((bit_buf & 0xFF) as! u8);
                    bit_buf >>= 8;
                    bit_cnt -= 8;
                }
            }
            if bit_cnt > 0 { out.push((bit_buf & 0xFF) as! u8); }
        }
    }
}

fn pef128_decode_block(raw: const u8[:], b: i64, out: u32[>..]&) -> bool {
    out.clear();
    if raw.len < 8 { return false; }
    let n = binary::u32le(raw, 0) as i64;
    let nb = binary::u32le(raw, 4) as i64;
    if n < 0 || nb <= 0 || b < 0 || b >= nb || 8 + nb * 13 > raw.len { return false; }
    let s = b * 128;
    if s >= n { return false; }
    let cnt = min(128, n - s);
    let ep = 8 + b * 13;
    let boff = binary::u32le(raw, ep + 4) as i64;
    let base_v = binary::u32le(raw, ep + 8);
    let bw = raw[ep + 12] as i64;
    if bw < 0 || bw > 32 || boff < 8 + nb * 13 || boff > raw.len { return false; }
    if bw == 0 {
        for _ in 0..cnt { out.push(base_v); }
        return true;
    }
    let mask: u64 = if bw == 32 { 0xFFFFFFFF } else { ((1 as u64) << (bw as! u64)) - 1 };
    var pos = boff;
    var bit_buf: u64 = 0;
    var bit_cnt: i64 = 0;
    for _ in 0..cnt {
        while bit_cnt < bw && pos < raw.len {
            bit_buf |= (raw[pos] as u64) << (bit_cnt as! u64);
            bit_cnt += 8;
            pos += 1;
        }
        if bit_cnt < bw { out.clear(); return false; }
        let d = (bit_buf & mask) as! u32;
        bit_buf >>= (bw as! u64);
        bit_cnt -= bw;
        out.push(base_v + d);
    }
    return true;
}

// O(log(N/128)) `next_geq` skipping straight to the matching 128-element PEF block!
fn pef128_next_geq(raw: const u8[:], target: u32) -> u32, bool {
    if raw.len < 8 { return 0, false; }
    let n = binary::u32le(raw, 0) as i64;
    if n == 0 { return 0, false; }
    let nb = binary::u32le(raw, 4) as i64;
    if nb <= 0 || 8 + nb * 13 > raw.len { return 0, false; }
    var lo: i64 = 0;
    var hi: i64 = nb - 1;
    if binary::u32le(raw, 8 + hi * 13) < target { return 0, false; }
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if binary::u32le(raw, 8 + mid * 13) >= target { hi = mid; } else { lo = mid + 1; }
    }
    var blk: u32[>..] = [];
    if !pef128_decode_block(raw, lo, blk) { return 0, false; }
    for v in blk {
        if v >= target { return v, true; }
    }
    return 0, false;
}
