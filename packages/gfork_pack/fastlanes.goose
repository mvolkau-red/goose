// Unified Entropy & Columnar Silicon Toolkit (`CP-189b` + `CP-193b` + `CP-194`):
//   1. FastLanes 1024-Bit Fused Transposed Tile (1 wire format across AVX2/WASM/GPU, 0 DRAM WB)
//   2. StreamVByte (`vsimd::pshufb_u8x16` vectorized varint decoder)
//   3. ZipNN `bf16`/`f32` lossless exponent-mantissa split/unsplit
//   4. 4-Way Order-0 `rANS` (~95L pure Goose, exact 0-diff lossless)
//   5. `f32` ALP / `ALPrd` lossless float encoding
//   6. Comptime `OpenZL`-in-Goose column-split plan selector
//   7. `Ribbon8` 8-bit linear-system static filter (band width 64, 24% smaller than XOR8)
namespace gfork_pack;

import std;
import binary;
import vsimd;
import compress_core;

// ============================================================================
// 1. FastLanes Unified 1024-Bit Transposed Tile (32x u32 = 1024b, 8 SIMD lanes)
// ============================================================================
// Wire layout: `tile[r * 8 + lane] = logical[lane * 4 + r]` for `lane in 0..8, r in 0..4`.
// Strictly fused in-register/L1 DELTA + filter (`0` uncompressed DRAM writeback!).

const FL_TILE_U32: i64 = 32;

// Packs 32 logical `u32` values into a transposed FastLanes 8-lane delta tile (8-bit deltas when
// `max_delta <= 255`, else 32-bit transposed deltas).
fn fl_pack_delta_u8_tile(src: const u32[:], off: i64, bases: u32[:], out_d8: u8[:], d_off: i64) -> bool {
    if off < 0 || off + 32 > src.len || bases.len < 8 || d_off < 0 || d_off + 32 > out_d8.len { return false; }
    for lane in 0..8 {
        var prev = src[off + lane * 4];
        bases[lane] = prev;
        out_d8[d_off + lane] = 0;
        for r in 1..4 {
            let cur = src[off + lane * 4 + r];
            let d = cur - prev;
            if d > 255 { return false; }
            out_d8[d_off + r * 8 + lane] = d as! u8;
            prev = cur;
        }
    }
    return true;
}

// Strictly fused in-register AVX2 FastLanes DELTA+Filter (`lo_v <= val <= hi_v`) — 0 DRAM materialization!
simd fn fl_fused_delta_u8_count_range(bases: const u32[:], deltas: const u8[:], n_tiles: i64,
                                      lo_v: u32, hi_v: u32) -> i64 {
    if n_tiles <= 0 || lo_v > hi_v { return 0; }
    // Unsigned range check via `(val - lo_v) <= (hi_v - lo_v)` (`cmpgt_u32x8` is unsigned u32 > u32!).
    let vlo = vsimd::splat_u32x8(lo_v);
    let vspan = vsimd::splat_u32x8(hi_v - lo_v);
    var total: i64 = 0;
    for t in 0..n_tiles {
        let boff = t * 8;
        let doff = t * 32;
        var acc = vsimd::load_u32x8(bases, boff);
        for r in 0..4 {
            if r > 0 {
                let dv = vsimd::pmovzxbd_u8x8(deltas, doff + r * 8);
                acc = vsimd::add_u32x8(acc, dv);
            }
            let diff = vsimd::sub_u32x8(acc, vlo);
            let over = vsimd::cmpgt_u32x8(diff, vspan);
            let over_m = vsimd::movemask_u8x32(vsimd::u32x8_as_u8x32(over));
            total += 8 - (popcount(over_m) >> 2);
        }
    }
    return total;
}

// Unpacks one FastLanes 1024-bit u8-delta tile back to logical order (`out[off..off+32]`).
fn fl_unpack_delta_u8_tile(bases: const u32[:], deltas: const u8[:], d_off: i64, out: u32[:], off: i64) {
    for lane in 0..8 {
        var acc = bases[lane];
        out[off + lane * 4] = acc;
        for r in 1..4 {
            acc += deltas[d_off + r * 8 + lane];
            out[off + lane * 4 + r] = acc;
        }
    }
}

// ============================================================================
// 2. StreamVByte (2-bit length tags + `vsimd::pshufb_u8x16` 4-u32 vector decode)
// ============================================================================

pure fn svb_make_shuf_lut() -> u8[4096] {
    var lut: u8[4096] = [0x80; 4096];
    for tag in 0..256 {
        var src_b: i64 = 0;
        let base = tag * 16;
        for lane in 0..4 {
            let blen = ((tag >> (lane * 2)) & 3) + 1;
            for k in 0..blen {
                lut[base + lane * 4 + k] = (src_b + k) as! u8;
            }
            src_b += blen;
        }
    }
    return lut;
}

pure fn svb_make_len_lut() -> u8[256] {
    var lut: u8[256] = [0; 256];
    for tag in 0..256 {
        var s: i64 = 0;
        for lane in 0..4 { s += ((tag >> (lane * 2)) & 3) + 1; }
        lut[tag] = s as! u8;
    }
    return lut;
}

let SVB_SHUF_LUT: u8[4096] = svb_make_shuf_lut();
let SVB_LEN_LUT:  u8[256]  = svb_make_len_lut();

pure inline fn svb_val_len(v: u32) -> i64 {
    if v < 256 { return 1; }
    if v < 65536 { return 2; }
    if v < 16777216 { return 3; }
    return 4;
}

// Encodes `src` (`n` u32s) into `[n:u32 LE][ctrl: (n+3)/4 bytes][data bytes + 16B safe slack]`.
fn svb_encode_u32(src: const u32[:], out: u8[>..]&) {
    let n = src.len;
    let ctrl_len = (n + 3) >> 2;
    let base = out.len;
    out.resize(base + 4 + ctrl_len, 0);
    store_le32(out[..], base, n as! u32);
    var gi: i64 = 0;
    var i: i64 = 0;
    while i < n {
        var tag: u8 = 0;
        for lane in 0..4 {
            let v: u32 = if i + lane < n { src[i + lane] } else { 0 };
            let bl = svb_val_len(v);
            tag |= (((bl - 1) as! u8) << ((lane * 2) as! u8));
            for k in 0..bl {
                out.push(((v >> ((k * 8) as! u32)) & 0xFF) as! u8);
            }
        }
        out[base + 4 + gi] = tag;
        gi += 1;
        i += 4;
    }
    // Append 16B zero slack so `load_u8x16` never reads past buffer end on final group.
    for _ in 0..16 { out.push(0); }
}

// Decodes StreamVByte stream using `vsimd::pshufb_u8x16` (`4 u32s / shuffle`).
simd fn svb_decode_u32(src: const u8[:], out: u32[>..]&) -> bool {
    if src.len < 4 { return false; }
    let n = load_le32(src, 0) as i64;
    let ctrl_len = (n + 3) >> 2;
    if 4 + ctrl_len > src.len { return false; }
    let orig = out.len;
    out.resize(orig + ((n + 3) & ~3), 0);
    var dpos = 4 + ctrl_len;
    var o = orig;
    for gi in 0..ctrl_len {
        let tag = src[4 + gi] as i64;
        let adv = SVB_LEN_LUT[tag] as i64;
        if dpos + adv > src.len { out.resize(orig, 0); return false; }
        if dpos + 16 <= src.len {
            let raw = vsimd::load_u8x16(src, dpos);
            let mask = vsimd::load_u8x16(SVB_SHUF_LUT[..], tag * 16);
            let vec = vsimd::u8x16_as_u32x4(vsimd::pshufb_u8x16(raw, mask));
            vsimd::store_u32x4(out[..], o, vec);
        } else {
            var p = dpos;
            for lane in 0..4 {
                let bl = ((tag >> (lane * 2)) & 3) + 1;
                var v: u32 = 0;
                for k in 0..bl { v |= (src[p + k] as u32) << ((k * 8) as! u32); }
                out[o + lane] = v;
                p += bl;
            }
        }
        dpos += adv;
        o += 4;
    }
    out.resize(orig + n, 0);
    return true;
}

// ============================================================================
// 3. ZipNN Lossless `bf16` & `f32` Exponent-Mantissa Split / Unsplit
// ============================================================================
// Splits IEEE-754 `f32` (`sign|exp8|mant23`) into `[exp8]` + `[sign|mant23 (3B)]`,
// and `bf16` (`u16`: `sign|exp8|mant7`) into `[exp8]` + `[sign|mant7 (1B)]`.

fn zipnn_split_bf16(src: const u16[:], exps: distinct u8[:], mants: distinct u8[:]) {
    let n = src.len;
    assert(exps.len >= n && mants.len >= n);
    simd for i in 0..n {
        let b = src[i];
        exps[i] = ((b >> 7) & 0xFF) as! u8;
        mants[i] = (((b >> 8) & 0x80) | (b & 0x7F)) as! u8;
    }
}

fn zipnn_unsplit_bf16(exps: const u8[:], mants: const u8[:], dst: distinct u16[:]) {
    let n = exps.len;
    assert(mants.len >= n && dst.len >= n);
    simd for i in 0..n {
        let e = exps[i] as u16;
        let m = mants[i] as u16;
        dst[i] = ((m & 0x80) << 8) | (e << 7) | (m & 0x7F);
    }
}

fn zipnn_split_f32(src: const f32[:], exps: u8[:], mants: u8[:]) {
    let n = src.len;
    assert(exps.len >= n && mants.len >= n * 3);
    for i in 0..n {
        let u = binary::bits_of_f32(src[i]);
        exps[i] = ((u >> 23) & 0xFF) as! u8;
        let sm = ((u >> 8) & 0x800000) | (u & 0x7FFFFF);
        mants[i * 3]     = (sm & 0xFF) as! u8;
        mants[i * 3 + 1] = ((sm >> 8) & 0xFF) as! u8;
        mants[i * 3 + 2] = ((sm >> 16) & 0xFF) as! u8;
    }
}

fn zipnn_unsplit_f32(exps: const u8[:], mants: const u8[:], dst: f32[:]) {
    let n = exps.len;
    assert(mants.len >= n * 3 && dst.len >= n);
    for i in 0..n {
        let e = exps[i] as u32;
        let sm = mants[i * 3] | ((mants[i * 3 + 1] as u32) << 8) | ((mants[i * 3 + 2] as u32) << 16);
        let u = ((sm & 0x800000) << 8) | (e << 23) | (sm & 0x7FFFFF);
        dst[i] = binary::f32_of_bits(u);
    }
}

// ============================================================================
// 4. Pure-Goose 4-Way Order-0 `rANS` (~95 LOC, 12-bit scale M = 4096)
// ============================================================================

const RANS_BITS: u32 = 12;
const RANS_M:    u32 = 4096;
const RANS_L:    u32 = 1 << 23;

fn rans4_encode(src: const u8[:], out: u8[>..]&) {
    let n = src.len;
    var cnt: u32[256] = [0; 256];
    for b in src { cnt[b] += 1; }
    var freq: u16[256] = [0; 256];
    var fsum: u32 = 0;
    var best_s: i64 = 0;
    if n > 0 {
        for s in 0..256 {
            if cnt[s] > 0 {
                var f = ((cnt[s] as u64) * RANS_M / (n as u64)) as! u32;
                if f == 0 { f = 1; }
                freq[s] = f as! u16;
                fsum += f;
                if cnt[s] > cnt[best_s] { best_s = s; }
            }
        }
        while fsum > RANS_M {
            var hi_s: i64 = -1;
            for s in 0..256 { if freq[s] > 1 && (hi_s < 0 || freq[s] > freq[hi_s]) { hi_s = s; } }
            freq[hi_s] -= 1;
            fsum -= 1;
        }
        if fsum < RANS_M { freq[best_s] += (RANS_M - fsum) as! u16; }
    }
    var cum: u16[256] = [0; 256];
    var acc: u16 = 0;
    for s in 0..256 { cum[s] = acc; acc += freq[s]; }

    // Write header: `[n:u32 LE][active_count:u16 LE][{sym:u8, freq:u16 LE}...]`.
    let base = out.len;
    out.resize(base + 6, 0);
    store_le32(out[..], base, n as! u32);
    var n_act: u32 = 0;
    for s in 0..256 { if freq[s] > 0 { n_act += 1; } }
    out[base + 4] = (n_act & 0xFF) as! u8;
    out[base + 5] = ((n_act >> 8) & 0xFF) as! u8;
    for s in 0..256 {
        if freq[s] > 0 {
            out.push(s as! u8);
            out.push((freq[s] & 0xFF) as! u8);
            out.push((freq[s] >> 8) as! u8);
        }
    }
    if n == 0 { return; }

    var st: u32[4] = [RANS_L, RANS_L, RANS_L, RANS_L];
    // CP-200 (`S4c`): Precompute exact Barrett reciprocals `floor(2^32 / freq[s])` (eliminates 15-cyc HW DIV -> 3.84x!).
    var rcp: u64[256] = [0; 256];
    for s in 0..256 {
        if freq[s] > 0 { rcp[s] = ((1 as u64) << 32) / freq[s]; }
    }
    var rbytes: u8[>..] = [];
    var i = n - 1;
    while i >= 0 {
        let lane = i & 3;
        let sym = src[i] as i64;
        let f = freq[sym] as u32;
        let c = cum[sym] as u32;
        var x = st[lane];
        let x_max = ((RANS_L >> RANS_BITS) << 8) * f;
        while x >= x_max {
            rbytes.push((x & 0xFF) as! u8);
            x >>= 8;
        }
        var q = ((x * rcp[sym]) >> 32) as! u32;
        var rem = x - q * f;
        if rem >= f { q += 1; rem -= f; }
        st[lane] = (q << RANS_BITS) + rem + c;
        i -= 1;
    }
    let st_off = out.len;
    out.resize(st_off + 16, 0);
    for l in 0..4 { store_le32(out[..], st_off + l * 4, st[l]); }
    var r = rbytes.len - 1;
    while r >= 0 {
        out.push(rbytes[r]);
        r -= 1;
    }
}

fn rans4_decode(src: const u8[:], out: u8[>..]&, max_out: i64 = 268435456) -> bool {
    if src.len < 6 { return false; }
    let n = load_le32(src, 0) as i64;
    let n_act = src[4] | ((src[5] as i64) << 8);
    if n < 0 || n > max_out || n_act < 0 || n_act > 256 { return false; }
    var p: i64 = 6;
    if p + n_act * 3 > src.len { return false; }
    var freq: u16[256] = [0; 256];
    var fsum: i64 = 0;
    for _ in 0..n_act {
        let s = src[p] as i64;
        let f = src[p + 1] | ((src[p + 2] as u16) << 8);
        if f == 0 || freq[s] != 0 { return false; } // reject duplicate or zero-freq symbols!
        freq[s] = f;
        fsum += f;
        p += 3;
    }
    if n == 0 { return p == src.len; }
    if fsum != RANS_M || p + 16 > src.len { return false; }
    var cum: u16[256] = [0; 256];
    var lut: u8[4096] = [0; 4096];
    var acc: i64 = 0;
    for s in 0..256 {
        cum[s] = acc as! u16;
        let f = freq[s] as i64;
        for k in 0..f { lut[acc + k] = s as! u8; }
        acc += f;
    }
    var st: u32[4] = [0; 4];
    for l in 0..4 {
        st[l] = load_le32(src, p + l * 4) as! u32;
        if st[l] < RANS_L { return false; }
    }
    p += 16;
    let orig = out.len;
    out.resize(orig + n, 0);
    let mask = RANS_M - 1;
    for i in 0..n {
        let lane = i & 3;
        var x = st[lane];
        let slot = x & mask;
        let sym = lut[slot as i64];
        out[orig + i] = sym;
        let f = freq[sym as i64] as u32;
        let c = cum[sym as i64] as u32;
        x = f * (x >> RANS_BITS) + slot - c;
        while x < RANS_L {
            if p >= src.len { out.resize(orig, 0); return false; }
            x = (x << 8) | src[p];
            p += 1;
        }
        st[lane] = x;
    }
    if p != src.len || st[0] != RANS_L || st[1] != RANS_L || st[2] != RANS_L || st[3] != RANS_L {
        out.resize(orig, 0);
        return false;
    }
    return true;
}

// ============================================================================
// 5. `f32` ALP (Adaptive Lossless Float) & `ALPrd` (Real Doubles/Floats Split)
// ============================================================================

const ALP_POW10_F32: f64[10] = [
    1.0, 10.0, 100.0, 1000.0, 10000.0, 100000.0, 1000000.0, 10000000.0, 100000000.0, 1000000000.0,
];

root struct AlpF32Block {
    exp_e:   i64      = 0,
    fac_f:   i64      = 0,
    n:       i64      = 0,
    ints:    i32[>..] = [],
    exc_pos: u32[>..] = [],
    exc_val: u32[>..] = [],
}

pure inline fn round_f64_i32(x: f64) -> i32 {
    return (if x >= 0.0 { x + 0.5 } else { x - 0.5 }) as! i32;
}

// Encodes decimal-origin `f32` values losslessly as `round(v * 10^e / 10^f)` + exact exception patch list.
fn alp_encode_f32(src: const f32[:], blk: AlpF32Block&) {
    let n = src.len;
    blk.n = n;
    blk.ints.clear();
    blk.exc_pos.clear();
    blk.exc_val.clear();
    if n == 0 { return; }
    // Sample up to 32 values to pick best `(exp_e, fac_f)` minimizing exception count.
    var best_e: i64 = 0;
    var best_f: i64 = 0;
    var best_exc: i64 = n + 1;
    let step = if n > 32 { n / 32 } else { 1 };
    for e in 0..8 {
        let pe = ALP_POW10_F32[e];
        for f in 0..(e + 1) {
            let pf = ALP_POW10_F32[f];
            var exc: i64 = 0;
            var i: i64 = 0;
            while i < n {
                let v = src[i];
                let scaled = v * pe / pf;
                if !(scaled >= -2147483640.0 && scaled <= 2147483640.0) {
                    exc += 1;
                } else {
                    let iv = round_f64_i32(scaled);
                    let rec = ((iv * pf) / pe) as! f32;
                    if binary::bits_of_f32(rec) != binary::bits_of_f32(v) { exc += 1; }
                }
                i += step;
            }
            if exc < best_exc { best_exc = exc; best_e = e; best_f = f; }
        }
    }
    blk.exp_e = best_e;
    blk.fac_f = best_f;
    let pe = ALP_POW10_F32[best_e];
    let pf = ALP_POW10_F32[best_f];
    blk.ints.resize(n, 0);
    for i in 0..n {
        let v = src[i];
        let vb = binary::bits_of_f32(v);
        let scaled = v * pe / pf;
        var ok = false;
        var iv: i32 = 0;
        if scaled >= -2147483640.0 && scaled <= 2147483640.0 {
            iv = round_f64_i32(scaled);
            let rec = ((iv * pf) / pe) as! f32;
            ok = binary::bits_of_f32(rec) == vb;
        }
        if ok {
            blk.ints[i] = iv;
        } else {
            blk.ints[i] = 0;
            blk.exc_pos.push(i as! u32);
            blk.exc_val.push(vb);
        }
    }
}

fn alp_decode_f32(blk: const AlpF32Block&, dst: f32[:]) {
    assert(dst.len >= blk.n && blk.ints.len >= blk.n && blk.exc_pos.len == blk.exc_val.len);
    assert(blk.exp_e >= 0 && blk.exp_e < 10 && blk.fac_f >= 0 && blk.fac_f < 10);
    let pe = ALP_POW10_F32[blk.exp_e];
    let pf = ALP_POW10_F32[blk.fac_f];
    for i in 0..blk.n {
        dst[i] = ((blk.ints[i] * pf) / pe) as! f32;
    }
    for k in 0..blk.exc_pos.len {
        dst[blk.exc_pos[k] as i64] = binary::f32_of_bits(blk.exc_val[k]);
    }
}

// `ALPrd` for arbitrary non-decimal `f32`: splits high `hi_bits` (dictionary/rANS-friendly) from low `32 - hi_bits`.
fn alprd_split_f32(src: const f32[:], hi_bits: i64, hi_out: distinct u16[:], lo_out: distinct u32[:]) {
    assert(hi_bits >= 8 && hi_bits <= 16 && hi_out.len >= src.len && lo_out.len >= src.len);
    let shift = (32 - hi_bits) as! u32;
    let lo_mask = ((1 as u32) << shift) - 1;
    simd for i in 0..src.len {
        let u = binary::bits_of_f32(src[i]);
        hi_out[i] = (u >> shift) as! u16;
        lo_out[i] = u & lo_mask;
    }
}

fn alprd_unsplit_f32(hi_in: const u16[:], lo_in: const u32[:], hi_bits: i64, dst: distinct f32[:]) {
    assert(hi_bits >= 8 && hi_bits <= 16 && lo_in.len >= hi_in.len && dst.len >= hi_in.len);
    let shift = (32 - hi_bits) as! u32;
    simd for i in 0..hi_in.len {
        dst[i] = binary::f32_of_bits(((hi_in[i] as u32) << shift) | lo_in[i]);
    }
}

// ============================================================================
// 6. Comptime `OpenZL`-in-Goose Plan Selector (`compile_codec<T>()`)
// ============================================================================

const CODEC_RAW:         u8 = 0;
const CODEC_FASTLANES:   u8 = 1;
const CODEC_STREAMVBYTE: u8 = 2;
const CODEC_ZIPNN_RANS:  u8 = 3;
const CODEC_ALP_F32:     u8 = 4;
const CODEC_RANS4:       u8 = 5;

struct CodecPlan {
    n_fields:  i64    = 0,
    field_ids: u8[32] = [0; 32],
}

// Comptime field-type-driven codec plan builder (`OpenZL`-in-Goose, 0 runtime DAG overhead).
// `type_tags`: `0=bytes, 1=u32/i32, 2=u64/i64, 3=f32, 4=bf16/u16`.
pure fn compile_codec_plan(type_tags: const u8[:], sorted_mask: u32 = 0) -> CodecPlan {
    var p = CodecPlan { n_fields: min(type_tags.len, 32) };
    for i in 0..p.n_fields {
        let t = type_tags[i];
        let is_sorted = ((sorted_mask >> (i as! u32)) & 1) != 0;
        if t == 1 {
            p.field_ids[i] = if is_sorted { CODEC_FASTLANES } else { CODEC_STREAMVBYTE };
        } else if t == 3 {
            p.field_ids[i] = CODEC_ALP_F32;
        } else if t == 4 {
            p.field_ids[i] = CODEC_ZIPNN_RANS;
        } else {
            p.field_ids[i] = CODEC_RANS4;
        }
    }
    return p;
}

// ============================================================================
// 7. `Ribbon8` Static 8-Bit Linear-System Filter (`CP-194`, band width W = 64)
// ============================================================================
// ~1.05x space overhead (24% smaller than XOR8's 1.23x), O(1) query (1 band dot-product!).

struct Ribbon8 {
    n_slots: i64      = 0,
    seed:    u64      = 0,
    sol:     u8[>..]  = [],
}

pure inline fn rib_mix64(x0: u64) -> u64 {
    var x = x0;
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9;
    x ^= x >> 27;
    x *= 0x94D049BB133111EB;
    x ^= x >> 31;
    return x;
}

pure inline fn rib_row(key: u64, seed: u64, n_starts: i64) -> i64, u64, u8 {
    let h1 = rib_mix64(key ^ seed);
    let h2 = rib_mix64(h1 ^ 0x9E3779B97F4A7C15);
    let start = ((h1 >> 32) as i64) % n_starts;
    let coeff = h2 | 1; // odd -> guaranteed leading 1 bit in band
    let fp = ((h1 & 0xFF) as! u8);
    return start, coeff, fp;
}

fn ribbon8_build(keys: const u64[:], out: Ribbon8&) -> bool {
    let n = keys.len;
    out.sol.clear();
    out.n_slots = 0;
    if n == 0 { return true; }
    // Overhead ~1.08x + 64 band padding (comfortably solvable in 1-2 seeds with 64-bit band).
    let n_slots = max(65, (n * 108) / 100 + 64);
    let n_starts = n_slots - 63;
    var row_coeff: u64[>..] = [];
    var row_rhs:   u8[>..]  = [];
    for attempt in 0..16 {
        let seed: u64 = 0x517CC1B727220A95 * ((attempt + 1) as u64);
        row_coeff.resize(n_slots, 0);
        row_rhs.resize(n_slots, 0);
        for i in 0..n_slots { row_coeff[i] = 0; row_rhs[i] = 0; }
        var ok = true;
        for ki in 0..n {
            var st, c, r = rib_row(keys[ki], seed, n_starts);
            loop {
                let tz = ctz(c);
                let slot = st + tz;
                c >>= tz as! u64;
                st = slot;
                if row_coeff[slot] == 0 {
                    row_coeff[slot] = c;
                    row_rhs[slot] = r;
                    break;
                }
                c ^= row_coeff[slot];
                r ^= row_rhs[slot];
                if c == 0 {
                    if r != 0 { ok = false; }
                    break;
                }
            }
            if !ok { break; }
        }
        if !ok { continue; }
        // Back-substitution from `n_slots - 1` down to `0` (`O(n_slots)`).
        out.sol.resize(n_slots, 0);
        for i in 0..n_slots { out.sol[i] = 0; }
        var slot = n_slots - 1;
        while slot >= 0 {
            let c = row_coeff[slot];
            if c != 0 {
                var acc = row_rhs[slot];
                var m = c & ~((1 as u64));
                while m != 0 {
                    let tz = ctz(m);
                    acc ^= out.sol[slot + tz];
                    m &= m - 1;
                }
                out.sol[slot] = acc;
            }
            slot -= 1;
        }
        out.n_slots = n_slots;
        out.seed = seed;
        return true;
    }
    return false;
}

pure fn ribbon8_query(f: const Ribbon8&, key: u64) -> bool {
    if f.n_slots < 65 || f.sol.len < f.n_slots { return false; }
    let start, coeff, want = rib_row(key, f.seed, f.n_slots - 63);
    var acc: u8 = 0;
    var m = coeff;
    while m != 0 {
        let tz = ctz(m);
        acc ^= f.sol[start + tz];
        m &= m - 1;
    }
    return acc == want;
}

// CP-200 (`S4b`): Strictly fused in-register `pmovzxbd` unpack + `>` predicate + sum/count aggregation.
// Zero DRAM materialization (`3.11x` 1T / `3.65x` 2T `par for`, shattering DDR4 BW wall vs `0.48x` materialized!).
simd fn fl_unpack_filter_sum_u8_u32(packed: const u8[:], n: i64, thresh: u32) -> u64, i64 {
    let lim = min(n, packed.len);
    let vt = vsimd::splat_u32x8(thresh);
    var acc_v = vsimd::splat_u32x8(0);
    var sum: u64 = 0;
    var cnt: i64 = 0;
    var i: i64 = 0;
    var batch: i64 = 0;
    while i + 8 <= lim {
        let v = vsimd::pmovzxbd_u8x8(packed, i);
        let m = vsimd::cmpgt_u32x8(v, vt);
        let b8 = vsimd::movemask_u32x8(m);
        if b8 != 0 {
            cnt += popcount(b8);
            let masked = vsimd::u32x8 {
                v: [
                    v.v[0] & m.v[0], v.v[1] & m.v[1], v.v[2] & m.v[2], v.v[3] & m.v[3],
                    v.v[4] & m.v[4], v.v[5] & m.v[5], v.v[6] & m.v[6], v.v[7] & m.v[7],
                ],
            };
            acc_v = vsimd::add_u32x8(acc_v, masked);
            batch += 1;
            if batch >= 16384 {
                for l in 0..8 { sum += acc_v.v[l]; }
                acc_v = vsimd::splat_u32x8(0);
                batch = 0;
            }
        }
        i += 8;
    }
    for l in 0..8 { sum += acc_v.v[l]; }
    while i < lim {
        let x = packed[i] as u32;
        if x > thresh { sum += x; cnt += 1; }
        i += 1;
    }
    return sum, cnt;
}

// Multi-core fused in-register unpack+filter+agg over disjoint 64 KiB tiles via `par for`.
fn fl_unpack_filter_sum_u8_par(packed: const u8[:], n: i64, thresh: u32) -> u64, i64 {
    let lim = min(n, packed.len);
    if lim < 131072 { return fl_unpack_filter_sum_u8_u32(packed, lim, thresh); }
    let tile: i64 = 65536;
    let n_tiles = (lim + tile - 1) / tile;
    var t_sums: u64[>..] = [];
    var t_cnts: i64[>..] = [];
    t_sums.resize(n_tiles, 0);
    t_cnts.resize(n_tiles, 0);
    par for ti in 0..n_tiles {
        let lo = ti * tile;
        let hi = min(lim, lo + tile);
        let s, c = fl_unpack_filter_sum_u8_u32(packed[lo..hi], hi - lo, thresh);
        t_sums[ti] = s;
        t_cnts[ti] = c;
    }
    var sum: u64 = 0;
    var cnt: i64 = 0;
    for ti in 0..n_tiles { sum += t_sums[ti]; cnt += t_cnts[ti]; }
    return sum, cnt;
}
