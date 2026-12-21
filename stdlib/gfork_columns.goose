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

namespace gfork_columns;

const RG_ROWS: i64 = 2048;
const RG_WORDS: i64 = 32; // 2048 / 64

// Adaptive Bounded Streaming Dict caps (SepStringHashPool-inspired DoS/OOM bounds).
const DICT_MAX_STR_LEN: i64 = 32;
const DICT_MAX_CAP: i64 = 4096;
const DICT_MAX_PROBE: i64 = 16;
const DICT_SLOTS: i64 = 8192; // 2x DICT_MAX_CAP => <=50% load factor

enum ColType { I32, I64, U32, U64, F32, F64, Bool, Str, Dec128 }
enum Codec { Plain, ForBitpack, Rle, Dict, RawVarlen, Zstd }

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
    var h: u64 = 0xCBF29CE484222325 ^ (s.len as! u64);
    for b in s {
        h ^= b;
        h *= 0x100000001B3;
    }
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCD;
    h ^= h >> 33;
    return h | 1;
}

inline fn dict_eq(data: const u8[:], off: u32, slen: u32, s: const u8[:]) -> bool {
    if slen != s.len { return false; }
    let o: i64 = off;
    for i in 0..s.len {
        if data[o + i] != s[i] { return false; }
    }
    return true;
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
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..64 { dst[i + k] = ((w >> (k as! u64)) & 1) as! u32; }
            i += 64;
        }
    } else if bw == 2 {
        while i + 32 <= count {
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..32 { dst[i + k] = ((w >> ((k * 2) as! u64)) & 3) as! u32; }
            i += 32;
        }
    } else if bw == 4 {
        // Zero-`pext` nibble unpack (avoids 18-cycle AMD Zen PEXT microcode stall).
        while i + 16 <= count {
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..16 { dst[i + k] = ((w >> ((k * 4) as! u64)) & 0xF) as! u32; }
            i += 16;
        }
    } else if bw == 8 {
        while i + 8 <= count {
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..8 { dst[i + k] = ((w >> ((k * 8) as! u64)) & 0xFF) as! u32; }
            i += 8;
        }
    } else if bw == 16 {
        while i + 4 <= count {
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            for k in 0..4 { dst[i + k] = ((w >> ((k * 16) as! u64)) & 0xFFFF) as! u32; }
            i += 4;
        }
    } else if bw == 32 {
        while i + 2 <= count {
            if pos + 64 < end_pos { prefetch_read(src[pos + 64], 0); }
            let w = load_le64(src, pos);
            pos += 8;
            dst[i]     = (w & 0xFFFFFFFF) as! u32;
            dst[i + 1] = (w >> 32) as! u32;
            i += 2;
        }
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
    var deltas: u32[>..] = [];
    deltas.resize(n, 0);
    let vbase = vsimd::splat_u32x8(lo);
    var i: i64 = 0;
    while i + 8 <= n {
        let v = vsimd::load_u32x8(vals, i) - vbase;
        vsimd::store_u32x8(deltas[..], i, v);
        i += 8;
    }
    while i < n { deltas[i] = vals[i] - lo; i += 1; }
    bitpack_u32(deltas[..], bw, out);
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

// ---- Flat-Slab Columnar Storage (`root struct Table`, 0 per-chunk heap allocs) ----
struct ColSpec {
    col_type: ColType = ColType.I64,
    nullable: bool    = false,
    name_off: i64     = 0,
    name_len: i64     = 0,
}

struct ChunkMeta {
    col_type:   ColType = ColType.I64,
    codec:      Codec   = Codec.Plain,
    len:        i64     = 0,
    off:        i64     = 0, // start index into typed slab (or u32s for Dict codes, str_offs for RawVarlen)
    dict_off:   i64     = 0, // start index into dict_offs (has dict_count + 1 entries)
    dict_count: i64     = 0,
    str_base:   i64     = 0, // base offset into str_data or dict_data
    valid_off:  i64     = -1, // -1 if non-null; else start index in tbl.valid_words
    has_null:   bool    = false,
    fuse_idx:   i32     = -1, // Stage 43C: optional `bits::BinaryFuse8` dictionary-pruning filter index
    zone:       ZoneMap = ZoneMap {},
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
    let s = cm.str_base + tbl.str_offs[cm.off + row];
    let e = cm.str_base + tbl.str_offs[cm.off + row + 1];
    return tbl.str_data[s..e];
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
        for i in 0..strs.len {
            if chunk_is_valid(tbl, cm, i) {
                tbl.str_data.append(strs[i]);
                rel += strs[i].len as! u32;
                skhs.push(dict_hash_bytes(strs[i]));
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

// Direct Dict append (zero re-hashing when loading Parquet RLE_DICTIONARY pages!).
fn append_dict_str_chunk(tbl: Table&, codes: const u32[:], d_offs: const u32[:], d_data: const u8[:],
                         valid_mask: const u64[:], has_null: bool) {
    assert(d_offs.len >= 1);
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
    cm.dict_off = tbl.dict_offs.len;
    cm.dict_count = d_offs.len - 1;
    cm.str_base = tbl.dict_data.len;
    tbl.dict_offs.append(d_offs);
    tbl.dict_data.append(d_data);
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
    tbl.chunks.push(cm);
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

fn filter_str_contains(tbl: const Table&, cm: const ChunkMeta&, needle: const u8[:]) -> SelMask {
    var m = SelMask { len: cm.len, words: [0; 32] };
    if cm.zone.non_null_count == 0 { return m; }
    if needle.len == 0 {
        m = sel_all(cm.len);
        sel_mask_valid(m, tbl, cm);
        return m;
    }
    if cm.codec == Codec.Dict && cm.dict_count <= DICT_MAX_CAP {
        var bmask: u64[64] = [0; 64];
        var hit_cnt: i64 = 0;
        var single_code: u32 = 0;
        for d in 0..cm.dict_count {
            if find_bytes(dict_entry(tbl, cm, d), needle) >= 0 {
                bmask[d >> 6] |= (1 as u64) << ((d & 63) as! u64);
                hit_cnt += 1;
                single_code = d as! u32;
            }
        }
        if hit_cnt == 0 { return m; }
        scan_dict_bitmask(tbl.u32s[cm.off..cm.off + cm.len], cm.dict_count, bmask[..], hit_cnt, single_code, m);
    } else if cm.codec == Codec.Dict {
        var hit: u8[>..] = [];
        hit.resize(cm.dict_count, 0);
        var any_hit = false;
        for d in 0..cm.dict_count {
            if find_bytes(dict_entry(tbl, cm, d), needle) >= 0 { hit[d] = 1; any_hit = true; }
        }
        if !any_hit { return m; }
        for i in 0..cm.len {
            let code: i64 = tbl.u32s[cm.off + i];
            if code < cm.dict_count && hit[code] != 0 { m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64); }
        }
    } else {
        let lut = search::build_nibble_lut([needle[0]]);
        for i in 0..cm.len {
            if chunk_is_valid(tbl, cm, i) {
                let sv = str_get(tbl, cm, i);
                let first = search::scan_fast(lut, sv);
                if first >= 0 && find_bytes(sv[first..], needle) >= 0 {
                    m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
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
    } else {
        for i in 0..cm.len {
            if chunk_is_valid(tbl, cm, i) && regex::matches(re, str_get(tbl, cm, i)) {
                m.words[i >> 6] |= (1 as u64) << ((i & 63) as! u64);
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

pure fn morsel_filter_sum_f64(f64s: const f64[:], vwords: const u64[:],
                              kc: const ChunkMeta&, vc: const ChunkMeta&,
                              thresh: f64, t_zone: u64) -> f64, i64 {
    if !zone_may_match_gt(kc.zone, t_zone) { return 0.0, 0; }
    var s: f64 = 0.0;
    var cnt: i64 = 0;
    let k_off = kc.off;
    let v_off = vc.off;
    if !kc.has_null && !vc.has_null {
        for r in 0..kc.len {
            if f64s[k_off + r] > thresh {
                s += f64s[v_off + r];
                cnt += 1;
            }
        }
    } else {
        for r in 0..kc.len {
            if valid_at(vwords, kc.valid_off, r) && valid_at(vwords, vc.valid_off, r) &&
               f64s[k_off + r] > thresh {
                s += f64s[v_off + r];
                cnt += 1;
            }
        }
    }
    return s, cnt;
}

fn par_filter_sum_f64_inner(f64s: const f64[:], vwords: const u64[:], chunks: const ChunkMeta[:],
                            nrg: i64, ncols: i64, key_col: i64, thresh: f64, val_col: i64) -> f64, i64 {
    var sums: f64[>..] = [];
    var cnts: i64[>..] = [];
    sums.resize(nrg, 0.0);
    cnts.resize(nrg, 0);
    let t_zone = f64_to_zone_u64(thresh);
    par for rg_i in 0..nrg {
        let s, c = morsel_filter_sum_f64(f64s, vwords,
                                         chunks[rg_i * ncols + key_col],
                                         chunks[rg_i * ncols + val_col], thresh, t_zone);
        sums[rg_i] = s;
        cnts[rg_i] = c;
    }
    var total_sum: f64 = 0.0;
    var total_cnt: i64 = 0;
    for i in 0..nrg {
        total_sum += sums[i];
        total_cnt += cnts[i];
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

// Pure branchless 8-wide mask for `par for` workers (Clang auto-vectorizes under `simd fn`!).
pure inline fn gt_f32_mask8_par(p: const f32[:], r: i64, thresh: f32) -> u64 {
    let b0: u64 = if p[r] > thresh { 1 } else { 0 };
    let b1: u64 = if p[r + 1] > thresh { 2 } else { 0 };
    let b2: u64 = if p[r + 2] > thresh { 4 } else { 0 };
    let b3: u64 = if p[r + 3] > thresh { 8 } else { 0 };
    let b4: u64 = if p[r + 4] > thresh { 16 } else { 0 };
    let b5: u64 = if p[r + 5] > thresh { 32 } else { 0 };
    let b6: u64 = if p[r + 6] > thresh { 64 } else { 0 };
    let b7: u64 = if p[r + 7] > thresh { 128 } else { 0 };
    return b0 | b1 | b2 | b3 | b4 | b5 | b6 | b7;
}

simd fn worker_groupby_tile64(f32s: const f32[:], u32s: const u32[:], f64s: const f64[:],
                              vwords: const u64[:], chunks: const ChunkMeta[:],
                              rg_lo: i64, rg_hi: i64, ncols: i64,
                              pred_col: i64, thresh: f32, t_zone: u64,
                              group_col: i64, val_col: i64, g_base: i64) -> GroupTile64 {
    var sums: f64[64] = [0.0; 64];
    var counts: i64[64] = [0; 64];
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
                    if g >= 0 && g < 64 {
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
                    if g >= 0 && g < 64 {
                        sums[g] += f64s[v_off + r];
                        counts[g] += 1;
                    }
                }
            }
        }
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
    #if TARGET_OS != "wasi" {
        var partials: GroupTile256[>..] = [];
        partials.resize(nw, GroupTile256 {});
        var g_base: i64 = 0;
        while g_base < num_groups {
            par for wi in 0..nw {
                let lo = (wi * nrg) / nw;
                let hi = ((wi + 1) * nrg) / nw;
                partials[wi] = worker_groupby_tile256(
                    f32s, u32s, f64s, vwords, chunks,
                    lo, hi, ncols, pred_col, thresh, t_zone,
                    group_col, val_col, g_base);
            }
            for wi in 0..nw {
                tile256_merge(partials[wi], g_base, num_groups, out_sums, out_counts);
            }
            g_base += 256;
        }
        return;
    }
    var partials64: GroupTile64[>..] = [];
    partials64.resize(nw, GroupTile64 {});
    var g_base64: i64 = 0;
    while g_base64 < num_groups {
        par for wi in 0..nw {
            let lo = (wi * nrg) / nw;
            let hi = ((wi + 1) * nrg) / nw;
            partials64[wi] = worker_groupby_tile64(
                f32s, u32s, f64s, vwords, chunks,
                lo, hi, ncols, pred_col, thresh, t_zone,
                group_col, val_col, g_base64);
        }
        for wi in 0..nw {
            tile64_merge(partials64[wi], g_base64, num_groups, out_sums, out_counts);
        }
        g_base64 += 64;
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
                       l_ncols: i64, l_col: i64, heads: const i64[:], r_keys: const i64[:],
                       r_next: const i64[:], mask: u64, nwords: i64, hit_words: u64[:]) {
    par for wid in 0..nwords {
        let rg_i = wid >> 5;
        hit_words[wid] = probe_word64_i64(l_i64s, vwords, l_chunks[rg_i * l_ncols + l_col],
                                          wid & 31, heads, r_keys, r_next, mask);
    }
}
pure fn probe_word64_i64(l_i64s: const i64[:], vwords: const u64[:], c: const ChunkMeta&, w: i64,
                         heads: const i64[:], r_keys: const i64[:], r_next: const i64[:],
                         mask: u64) -> u64 {
    let r0 = w << 6;
    if r0 >= c.len { return 0; }
    let r1 = if r0 + 64 < c.len { r0 + 64 } else { c.len };
    var hits: u64 = 0;
    for i in r0..r1 {
        if i + 8 < r1 {
            let pslot = (hash_i64(l_i64s[c.off + i + 8]) & mask) as! i64;
            prefetch_read(heads[pslot], 0);
        }
        if !valid_at(vwords, c.valid_off, i) { continue; }
        let k = l_i64s[c.off + i];
        var cur = heads[(hash_i64(k) & mask) as! i64];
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

// Single-pass parallel probe: stores the first matching right-side row directly in `first_hit[row]`
// (zero second-pass re-hashing or random `heads[]` lookups during materialization!).
fn par_probe_rows_i64(l_i64s: const i64[:], vwords: const u64[:], l_chunks: const ChunkMeta[:],
                      l_ncols: i64, l_col: i64, heads: const i64[:], r_keys: const i64[:],
                      r_next: const i64[:], mask: u64, total_rows: i64, first_hit: i64[:]) {
    par for row in 0..total_rows {
        let c = l_chunks[(row >> 11) * l_ncols + l_col];
        let loc = row & 2047;
        if c.has_null && !valid_at(vwords, c.valid_off, loc) {
            first_hit[row] = -1;
        } else {
            let k = l_i64s[c.off + loc];
            var cur = heads[(hash_i64(k) & mask) as! i64];
            var found: i64 = -1;
            while cur >= 0 {
                if r_keys[cur] == k { found = cur; break; }
                cur = r_next[cur];
            }
            first_hit[row] = found;
        }
    }
}

fn par_hash_join_i64(left: const Table&, l_col: i64, right: const Table&, r_col: i64) -> JoinMatch[>..] {
    var result: JoinMatch[>..] = [];
    if left.total_rows == 0 || right.total_rows == 0 { return result; }
    var cap: i64 = 16;
    while cap < right.total_rows * 2 { cap <<= 1; }
    let mask = (cap - 1) as! u64;
    var heads: i64[>..] = [];
    heads.resize(cap, -1);
    var r_keys: i64[>..] = [];
    var r_next: i64[>..] = [];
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
                    var scan = heads[slot];
                    while scan >= 0 {
                        if r_keys[scan] == k { has_dups = true; break; }
                        scan = r_next[scan];
                    }
                }
                r_keys[r_row] = k;
                r_next[r_row] = heads[slot];
                heads[slot] = r_row;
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
        var first_hit: i64[>..] = [];
        first_hit.resize(left.total_rows, -1);
        par_probe_rows_i64(left.i64s[..], left.valid_words[..], left.chunks[..], l_ncols, l_col,
                           heads[..], r_keys[..], r_next[..], mask, left.total_rows, first_hit[..]);
        for row in 0..left.total_rows {
            var cur = first_hit[row];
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
                var cur = heads[(hash_i64(k) & mask) as! i64];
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

// Stage 43B: Streaming `O(k)` min-heap + ZoneMap skip (0 `O(N)` temp arrays!).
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
            for i in 0..c.len {
                let x = tbl.f64s[off + i];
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

fn par_soa_groupby_inner(grps: const u32[:], metrics: const f32[:], vals: const f64[:],
                         zones: const ZoneMap[:], starts: const i64[:], lens: const i64[:],
                         thresh: f32, num_groups: i64, out_sums: f64[>..]&, out_counts: i64[>..]&) {
    let nm = zones.len;
    if nm <= 0 || num_groups <= 0 { return; }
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
        var partials: GroupTile256[>..] = [];
        partials.resize(nw, GroupTile256 {});
        var g_base: i64 = 0;
        while g_base < num_groups {
            par for wi in 0..nw {
                let lo = (wi * nm) / nw;
                let hi = ((wi + 1) * nm) / nw;
                partials[wi] = worker_soa_groupby_tile256(grps, metrics, vals, zones, starts, lens,
                                                          lo, hi, thresh, t_zone, g_base);
            }
            for wi in 0..nw {
                tile256_merge(partials[wi], g_base, num_groups, out_sums, out_counts);
            }
            g_base += 256;
        }
        return;
    }
    var partials64: GroupTile64[>..] = [];
    partials64.resize(nw, GroupTile64 {});
    var g_base64: i64 = 0;
    while g_base64 < num_groups {
        par for wi in 0..nw {
            let lo = (wi * nm) / nw;
            let hi = ((wi + 1) * nm) / nw;
            partials64[wi] = worker_soa_groupby_tile64(grps, metrics, vals, zones, starts, lens,
                                                       lo, hi, thresh, t_zone, g_base64);
        }
        for wi in 0..nw {
            tile64_merge(partials64[wi], g_base64, num_groups, out_sums, out_counts);
        }
        g_base64 += 64;
    }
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

// General `i64`-keyed Hash GroupBy computing exact `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, & `COUNT(DISTINCT)`!
fn hash_groupby_i64_f64(tbl: const Table&, group_col: i64, val_col: i64,
                        out_groups: HashGroupRes[>..]&) -> bool {
    out_groups.clear();
    if group_col < 0 || group_col >= tbl.schema.len || val_col < 0 || val_col >= tbl.schema.len { return false; }
    if tbl.schema[group_col].col_type != ColType.I64 || tbl.schema[val_col].col_type != ColType.F64 { return false; }
    var ht_k: i64[>..] = []; ht_k.resize(64, 0);
    var ht_v: i32[>..] = []; ht_v.resize(64, -1);
    var d_g: i32[>..] = []; var d_v: u64[>..] = []; var d_used: i64 = 0;

    for rg in 0..tbl.rg_rows.len {
        let gc = chunk_at(tbl, rg, group_col);
        let vc = chunk_at(tbl, rg, val_col);
        for r in 0..gc.len {
            if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
            let gk = tbl.i64s[gc.off + r];
            let fv = tbl.f64s[vc.off + r];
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
            let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
            if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                out_groups[gi].distinct_cnt += 1;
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

// General `Str`-keyed Hash GroupBy computing exact `COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, & `COUNT(DISTINCT)`!
fn hash_groupby_str_f64(tbl: const Table&, group_col: i64, val_col: i64,
                        out_keys_buf: u8[>..]&, out_groups: HashGroupRes[>..]&) -> bool {
    out_keys_buf.clear();
    out_groups.clear();
    if group_col < 0 || group_col >= tbl.schema.len || val_col < 0 || val_col >= tbl.schema.len { return false; }
    if tbl.schema[group_col].col_type != ColType.Str || tbl.schema[val_col].col_type != ColType.F64 { return false; }
    var ht_h: u64[>..] = []; ht_h.resize(64, 0);
    var ht_v: i32[>..] = []; ht_v.resize(64, -1);
    var d_g: i32[>..] = []; var d_v: u64[>..] = []; var d_used: i64 = 0;

    for rg in 0..tbl.rg_rows.len {
        let gc = chunk_at(tbl, rg, group_col);
        let vc = chunk_at(tbl, rg, val_col);
        for r in 0..gc.len {
            if !chunk_is_valid(tbl, gc, r) || !chunk_is_valid(tbl, vc, r) { continue; }
            let sk = str_get(tbl, gc, r);
            let fv = tbl.f64s[vc.off + r];
            if fv != fv { continue; }
            let h = dict_hash_bytes(sk);
            if (out_groups.len + 1) * 2 >= ht_v.len {
                let ncap = ht_v.len * 2;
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
            var gi: i32 = -1;
            while true {
                if ht_v[p] < 0 {
                    gi = out_groups.len as! i32;
                    let koff = out_keys_buf.len;
                    out_keys_buf.append(sk);
                    ht_h[p] = h; ht_v[p] = gi;
                    out_groups.push(HashGroupRes {
                        key_off: koff, key_len: sk.len, count: 1, distinct_cnt: 0,
                        sum: fv, min_v: fv, max_v: fv, avg_v: fv,
                    });
                    break;
                }
                let cand = ht_v[p];
                if ht_h[p] == h &&
                   out_groups[cand].key_len == sk.len &&
                   compare(out_keys_buf[out_groups[cand].key_off..out_groups[cand].key_off + out_groups[cand].key_len], sk) == 0 {
                    gi = cand;
                    out_groups[gi].count += 1;
                    out_groups[gi].sum += fv;
                    if fv < out_groups[gi].min_v { out_groups[gi].min_v = fv; }
                    if fv > out_groups[gi].max_v { out_groups[gi].max_v = fv; }
                    break;
                }
                p = (p + 1) & (cap - 1);
            }
            let norm_b = if fv == 0.0 { 0 as u64 } else { binary::bits_of_f64(fv) };
            if gc_distinct_add(d_g, d_v, gi, norm_b, d_used) {
                out_groups[gi].distinct_cnt += 1;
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
    // Probe with left table!
    var l_global: i64 = 0;
    for rg in 0..left_tbl.rg_rows.len {
        let lc = chunk_at(left_tbl, rg, left_col);
        for r in 0..lc.len {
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
    // Iterative heapsort of `perm` by `(pvalid, part ASC, ovalid, order ASC, row_idx ASC)` (NULLs last/distinct!).
    var start = n / 2;
    while start > 0 {
        start -= 1;
        var root = start;
        loop {
            let ch = root * 2 + 1;
            if ch >= n { break; }
            var sw = root;
            let a = perm[sw]; let b = perm[ch];
            let a_lt_b = (pvalid[a] && !pvalid[b]) || (pvalid[a] == pvalid[b] && (pvals[a] < pvals[b] || (pvals[a] == pvals[b] &&
                         ((ovalid[a] && !ovalid[b]) || (ovalid[a] == ovalid[b] && (ovals[a] < ovals[b] || (ovals[a] == ovals[b] && a < b)))))));
            if a_lt_b { sw = ch; }
            if ch + 1 < n {
                let c = perm[sw]; let d = perm[ch + 1];
                let c_lt_d = (pvalid[c] && !pvalid[d]) || (pvalid[c] == pvalid[d] && (pvals[c] < pvals[d] || (pvals[c] == pvals[d] &&
                             ((ovalid[c] && !ovalid[d]) || (ovalid[c] == ovalid[d] && (ovals[c] < ovals[d] || (ovals[c] == ovals[d] && c < d)))))));
                if c_lt_d { sw = ch + 1; }
            }
            if sw == root { break; }
            let tmp = perm[root]; perm[root] = perm[sw]; perm[sw] = tmp;
            root = sw;
        }
    }
    var end = n - 1;
    while end > 0 {
        let tmp = perm[end]; perm[end] = perm[0]; perm[0] = tmp;
        var root: i64 = 0;
        loop {
            let ch = root * 2 + 1;
            if ch >= end { break; }
            var sw = root;
            let a = perm[sw]; let b = perm[ch];
            let a_lt_b = (pvalid[a] && !pvalid[b]) || (pvalid[a] == pvalid[b] && (pvals[a] < pvals[b] || (pvals[a] == pvals[b] &&
                         ((ovalid[a] && !ovalid[b]) || (ovalid[a] == ovalid[b] && (ovals[a] < ovals[b] || (ovals[a] == ovals[b] && a < b)))))));
            if a_lt_b { sw = ch; }
            if ch + 1 < end {
                let c = perm[sw]; let d = perm[ch + 1];
                let c_lt_d = (pvalid[c] && !pvalid[d]) || (pvalid[c] == pvalid[d] && (pvals[c] < pvals[d] || (pvals[c] == pvals[d] &&
                             ((ovalid[c] && !ovalid[d]) || (ovalid[c] == ovalid[d] && (ovals[c] < ovals[d] || (ovals[c] == ovals[d] && c < d)))))));
                if c_lt_d { sw = ch + 1; }
            }
            if sw == root { break; }
            let t2 = perm[root]; perm[root] = perm[sw]; perm[sw] = t2;
            root = sw;
        }
        end -= 1;
    }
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
