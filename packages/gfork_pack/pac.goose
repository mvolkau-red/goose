// Stage 52A-0 (`CP-206`, `T5a`, `B1–B5`): Canonical `PAC` (Persistent Adaptive Container)
// 1 Mathematical Set <-> 1 Exact Canonical Byte Stream <-> 1 Exact BLAKE3-256 Digest!
//   - Fast `Inline64` path (8 B inline, 0 chunk allocs whenever `max(S) < 64` or empty!)
//   - Sorted 64K chunks (`hi = id >> 16`) with 4 canonical tags:
//       1 = TAG_ARRAY     (`<= 4096` sorted `u16` LE elements)
//       2 = TAG_BITMAP    (`1024 * u64` LE = `8,192 B` = 1/4 L1D)
//       3 = TAG_RUN       (sorted maximal disjoint `[start: u16, len_m1: u16]` LE runs)
//       4 = TAG_INV_ARRAY (`>= 61440` -> sorted `u16` LE absent exceptions; full 65536 = 0 B!)
//   - Unique canonical tag selection by strictly minimal encoded bytes (tie-break: INV < RUN < ARR < BMP).
// Zero C/C++, 0 storage coupling (strict `gfork_pack` Cone Foundation for `52A` `\EE` + `52B` storage!).
namespace pac;

import std, binary, blake3, bits, vsimd, sort_simd, csr;

const PAC_MAGIC:         u32 = 0x31434150; // "PAC1"
const PAC_TAG_ARRAY:     u8  = 1;
const PAC_TAG_BITMAP:    u8  = 2;
const PAC_TAG_RUN:       u8  = 3;
const PAC_TAG_INV_ARRAY: u8  = 4;

const PAC_DELTA_ADD:     u8  = 1;
const PAC_DELTA_DEL:     u8  = 2;
const PAC_DELTA_XOR:     u8  = 3;

const PAC_BMP_WORDS:     i64 = 1024;
const PAC_BMP_BYTES:     i64 = 8192;
const PAC_MAX_ARRAY:     i64 = 4096;
const PAC_MIN_INV:       i64 = 61440;

// 16-byte POD chunk header indexing into flat `Pac.data` byte slab (zero nested allocations!).
struct PacChunk {
    hi:   u16 = 0,
    tag:  u8  = 0,
    pad0: u8  = 0,
    card: u32 = 0, // strictly 1..65536
    off:  i32 = 0,
    len:  i32 = 0,
}

root struct Pac {
    inline_bits: u64           = 0,  // canonical iff `chunks.len == 0` (all elements < 64)
    chunks:      PacChunk[>..] = [], // strictly sorted by `hi`, non-empty (`card >= 1`)
    data:        u8[>..]       = [],
}

fn pac_clear(p: Pac&) {
    p.inline_bits = 0;
    p.chunks.clear();
    p.data.clear();
}

pure inline fn pac_is_empty(p: const Pac&) -> bool {
    return p.chunks.len == 0 && p.inline_bits == 0;
}

pure fn pac_card(p: const Pac&) -> i64 {
    if p.chunks.len == 0 { return popcount(p.inline_bits); }
    var tot: i64 = 0;
    for c in p.chunks { tot += c.card; }
    return tot;
}

// ---- Exact 64K Bitmap <-> Canonical 4-Tag Chunk Selection (Bijective!) ----

// Counts exact cardinality and maximal contiguous runs in a 1024-word (65536-bit) chunk bitmap
// via AVX2 Harley-Seal `vpshufb` popcount (`S1`, 0 AVX-512!).
pure simd fn bmp_stats(w: const u64[:]) -> i64, i64 {
    assert(w.len == PAC_BMP_WORDS);
    let card = vsimd::popcnt_u64_avx2_in(w);
    var starts_w: u64[1024] = [0; 1024];
    var prev_msb: u64 = 0;
    for i in 0..PAC_BMP_WORDS {
        let cur = w[i];
        // A new run starts at bit k iff bit k == 1 AND bit (k-1) == 0!
        starts_w[i] = cur & ~((cur << 1) | prev_msb);
        prev_msb = cur >> 63;
    }
    let runs = vsimd::popcnt_u64_avx2_in(starts_w[..]);
    return card, runs;
}

// Unique canonical tag rule: strictly minimal encoded byte size, tie-break INV < RUN < ARRAY < BITMAP.
pure fn choose_canonical_tag(card: i64, n_runs: i64) -> u8 {
    assert(card >= 1 && card <= 65536);
    let sz_inv = if card >= PAC_MIN_INV { (65536 - card) * 2 } else { 1000000 };
    let sz_run = n_runs * 4;
    let sz_arr = if card <= PAC_MAX_ARRAY { card * 2 } else { 1000000 };
    let sz_bmp = PAC_BMP_BYTES;
    var best_sz = sz_inv;
    var best_tag = PAC_TAG_INV_ARRAY;
    if sz_run < best_sz { best_sz = sz_run; best_tag = PAC_TAG_RUN; }
    if sz_arr < best_sz { best_sz = sz_arr; best_tag = PAC_TAG_ARRAY; }
    if sz_bmp < best_sz { best_tag = PAC_TAG_BITMAP; }
    return best_tag;
}

// Unpacks one canonical chunk into a 1024-word dense bitmap `w[0..1024]`.
fn chunk_unpack_bmp(data: const u8[:], c: PacChunk, w: u64[:]) {
    assert(w.len == PAC_BMP_WORDS);
    let off: i64 = c.off;
    let clen: i64 = c.len;
    if c.tag == PAC_TAG_BITMAP {
        for i in 0..PAC_BMP_WORDS { w[i] = load_le64(data, off + i * 8); }
        return;
    }
    if c.tag == PAC_TAG_INV_ARRAY {
        for i in 0..PAC_BMP_WORDS { w[i] = ~0 as u64; }
        let n_abs = clen >> 1;
        for i in 0..n_abs {
            let v = binary::u16le(data, off + i * 2) as i64;
            w[v >> 6] &= ~((1 as u64) << ((v & 63) as! u64));
        }
        return;
    }
    for i in 0..PAC_BMP_WORDS { w[i] = 0; }
    if c.tag == PAC_TAG_ARRAY {
        let n = clen >> 1;
        for i in 0..n {
            let v = binary::u16le(data, off + i * 2) as i64;
            w[v >> 6] |= (1 as u64) << ((v & 63) as! u64);
        }
    } else if c.tag == PAC_TAG_RUN {
        let nr = clen >> 2;
        for i in 0..nr {
            let st = binary::u16le(data, off + i * 4) as i64;
            let lm1 = binary::u16le(data, off + i * 4 + 2) as i64;
            let en = st + lm1;
            var cur = st;
            while cur <= en {
                let wi = cur >> 6;
                let lo = cur & 63;
                let end_in_w = min(en, (wi << 6) + 63) - (wi << 6);
                let cnt = end_in_w - lo + 1;
                let mask: u64 = if cnt == 64 { ~0 as u64 } else { (((1 as u64) << (cnt as! u64)) - 1) << (lo as! u64) };
                w[wi] |= mask;
                cur = (wi + 1) << 6;
            }
        }
    }
}

// Appends a non-empty 1024-word chunk bitmap into `(chunks, data)` in its UNIQUE canonical tag form.
simd fn pac_push_canonical_bmp(p: Pac&, hi: u16, w: const u64[:]) {
    let card, n_runs = bmp_stats(w);
    if card == 0 { return; }
    let tag = choose_canonical_tag(card, n_runs);
    let off = p.data.len as! i32;
    if tag == PAC_TAG_ARRAY || tag == PAC_TAG_INV_ARRAY {
        let inv: u64 = if tag == PAC_TAG_INV_ARRAY { ~0 as u64 } else { 0 };
        var tmp: u32[64] = [0; 64];
        for wi in 0..PAC_BMP_WORDS {
            let bits_w = w[wi] ^ inv;
            if bits_w != 0 {
                let cnt = vsimd::mask_to_indices_u32_in(bits_w, (wi << 6) as! u32, tmp[..]);
                for k in 0..cnt { binary::write_u16le(p.data, tmp[k] as! u16); }
            }
        }
    } else if tag == PAC_TAG_RUN {
        var in_run = false;
        var r_start: i64 = 0;
        for wi in 0..PAC_BMP_WORDS {
            let cur = w[wi];
            let base = wi << 6;
            if cur == 0 {
                if in_run {
                    binary::write_u16le(p.data, r_start as! u16);
                    binary::write_u16le(p.data, (base - 1 - r_start) as! u16);
                    in_run = false;
                }
                continue;
            }
            if cur == (~0 as u64) {
                if !in_run { r_start = base; in_run = true; }
                continue;
            }
            for b in 0..64 {
                let on = ((cur >> (b as! u64)) & 1) != 0;
                let pos = base + b;
                if on && !in_run {
                    r_start = pos;
                    in_run = true;
                } else if !on && in_run {
                    binary::write_u16le(p.data, r_start as! u16);
                    binary::write_u16le(p.data, (pos - 1 - r_start) as! u16);
                    in_run = false;
                }
            }
        }
        if in_run {
            binary::write_u16le(p.data, r_start as! u16);
            binary::write_u16le(p.data, (65535 - r_start) as! u16);
        }
    } else {
        let base_o = p.data.len;
        p.data.resize(base_o + PAC_BMP_BYTES, 0);
        for wi in 0..PAC_BMP_WORDS { store_le64(p.data[..], base_o + wi * 8, w[wi]); }
    }
    let clen = (p.data.len as! i32) - off;
    p.chunks.push(PacChunk { hi: hi, tag: tag, pad0: 0, card: card as! u32, off: off, len: clen });
}

// Enforces canonical `Inline64` normalization: iff `chunks.len == 1 && hi == 0 && max_elem < 64`, collapse to `inline_bits`!
fn pac_normalize_inline(p: Pac&) {
    if p.chunks.len == 0 { return; }
    if p.chunks.len != 1 || p.chunks[0].hi != 0 || p.chunks[0].card > 64 { return; }
    var w: u64[1024] = [0; 1024];
    chunk_unpack_bmp(p.data[..], p.chunks[0], w[..]);
    for i in 1..PAC_BMP_WORDS {
        if w[i] != 0 { return; }
    }
    p.inline_bits = w[0];
    p.chunks.clear();
    p.data.clear();
}

// ---- Query & Point Membership (O(1) Inline/Bitmap, O(log N) Array/Run/InvArray) ----

pure fn pac_find_chunk(chunks: const PacChunk[:], hi: u16) -> i64 {
    var lo: i64 = 0;
    var hi_i: i64 = chunks.len - 1;
    while lo <= hi_i {
        let mid = lo + ((hi_i - lo) >> 1);
        let mh = chunks[mid].hi;
        if mh == hi { return mid; }
        if mh < hi { lo = mid + 1; } else { hi_i = mid - 1; }
    }
    return -1;
}

pure fn bsearch_u16_le(data: const u8[:], off: i64, n: i64, target: u16) -> bool {
    var lo: i64 = 0;
    var hi: i64 = n - 1;
    while lo <= hi {
        let mid = lo + ((hi - lo) >> 1);
        let v = binary::u16le(data, off + mid * 2);
        if v == target { return true; }
        if v < target { lo = mid + 1; } else { hi = mid - 1; }
    }
    return false;
}

pure fn bsearch_run_le(data: const u8[:], off: i64, nr: i64, target: u16) -> bool {
    var lo: i64 = 0;
    var hi: i64 = nr - 1;
    let tv: i64 = target;
    while lo <= hi {
        let mid = lo + ((hi - lo) >> 1);
        let st = binary::u16le(data, off + mid * 4) as i64;
        let en = st + binary::u16le(data, off + mid * 4 + 2);
        if tv < st { hi = mid - 1; }
        else if tv > en { lo = mid + 1; }
        else { return true; }
    }
    return false;
}

pure fn pac_contains(p: const Pac&, x: u32) -> bool {
    if p.chunks.len == 0 {
        if x >= 64 { return false; }
        return ((p.inline_bits >> x) & 1) != 0;
    }
    let hi = (x >> 16) as! u16;
    let lo = (x & 0xFFFF) as! u16;
    let ci = pac_find_chunk(p.chunks[..], hi);
    if ci < 0 { return false; }
    let c = p.chunks[ci];
    let off: i64 = c.off;
    let clen: i64 = c.len;
    if c.tag == PAC_TAG_ARRAY { return bsearch_u16_le(p.data[..], off, clen >> 1, lo); }
    if c.tag == PAC_TAG_INV_ARRAY { return !bsearch_u16_le(p.data[..], off, clen >> 1, lo); }
    if c.tag == PAC_TAG_RUN { return bsearch_run_le(p.data[..], off, clen >> 2, lo); }
    let l_i: i64 = lo;
    let word = load_le64(p.data[..], off + (l_i >> 6) * 8);
    return ((word >> ((l_i & 63) as! u64)) & 1) != 0;
}

// ---- Construction & Conversion (`from_u32s`, `from_mask2048`, `to_u32s`, `to_mask2048`) ----

fn pac_from_sorted(vals: const u32[:], out: Pac&) {
    pac_clear(out);
    if vals.len == 0 { return; }
    for i in 1..vals.len { assert(vals[i] >= vals[i - 1]); }
    if vals[vals.len - 1] < 64 {
        var b: u64 = 0;
        for v in vals { b |= (1 as u64) << v; }
        out.inline_bits = b;
        return;
    }
    var w: u64[1024] = [0; 1024];
    var i: i64 = 0;
    while i < vals.len {
        let hi = (vals[i] >> 16) as! u16;
        for k in 0..PAC_BMP_WORDS { w[k] = 0; }
        while i < vals.len && ((vals[i] >> 16) as! u16) == hi {
            let lo = (vals[i] & 0xFFFF) as i64;
            w[lo >> 6] |= (1 as u64) << ((lo & 63) as! u64);
            i += 1;
        }
        pac_push_canonical_bmp(out, hi, w[..]);
    }
    pac_normalize_inline(out);
}

fn pac_from_u32s(vals: const u32[:], out: Pac&) {
    pac_clear(out);
    if vals.len == 0 { return; }
    var tmp: u32[>..] = [];
    tmp.append(vals);
    sort_simd::sort_u32(tmp[..]);
    pac_from_sorted(tmp[..], out);
}

// Zero-temp-heap-alloc direct 64K-chunk population from a `Mask2048` (`base + m.len <= 2^32`).
fn pac_from_mask2048(m: const bits::Mask2048&, base: u32, out: Pac&) {
    assert(m.len >= 0 && m.len <= bits::MASK2048_BITS);
    let b64: i64 = base;
    assert(b64 + m.len <= 0x100000000);
    pac_clear(out);
    if m.len == 0 { return; }
    if b64 + m.len <= 64 {
        out.inline_bits = bits::mask2048_word(m, 0) << (b64 as! u64);
        return;
    }
    let hi0 = (b64 >> 16) as! u16;
    let hi1 = ((b64 + m.len - 1) >> 16) as! u16;
    var w: u64[1024] = [0; 1024];
    let nw = (m.len + 63) >> 6;
    let n_chunks: i64 = if hi0 == hi1 { 1 } else { 2 };
    for ci in 0..n_chunks {
        let cur_hi: i64 = if ci == 0 { hi0 } else { hi1 };
        let c_lo = cur_hi << 16;
        let c_hi = c_lo + 65536;
        for k in 0..PAC_BMP_WORDS { w[k] = 0; }
        var any = false;
        for wi in 0..nw {
            var bw = bits::mask2048_word(m, wi);
            let wbase = b64 + (wi << 6);
            if bw == 0 || wbase + 64 <= c_lo || wbase >= c_hi { continue; }
            while bw != 0 {
                let tz = ctz(bw);
                let g = wbase + tz;
                if g >= c_lo && g < c_hi {
                    let lo = g & 0xFFFF;
                    w[lo >> 6] |= (1 as u64) << ((lo & 63) as! u64);
                    any = true;
                }
                bw &= bw - 1;
            }
        }
        if any { pac_push_canonical_bmp(out, cur_hi as! u16, w[..]); }
    }
    pac_normalize_inline(out);
}

// Helper: extracts `count` bits starting at `src_bit` in 64K bitmap `w` into `m` starting at `dst_bit`.
fn bmp_extract_to_mask(w: const u64[:], src_bit: i64, dst_bit: i64, count: i64, m: bits::Mask2048&) {
    var rem = count;
    var sb = src_bit;
    var db = dst_bit;
    while rem > 0 {
        let dw = db >> 6;
        let doff = db & 63;
        let take = min(rem, 64 - doff);
        let sw = sb >> 6;
        let soff = sb & 63;
        var bits_val = w[sw] >> (soff as! u64);
        if soff > 0 && soff + take > 64 && sw + 1 < PAC_BMP_WORDS {
            bits_val |= w[sw + 1] << ((64 - soff) as! u64);
        }
        if take < 64 { bits_val &= ((1 as u64) << (take as! u64)) - 1; }
        m.words[dw] |= bits_val << (doff as! u64);
        sb += take;
        db += take;
        rem -= take;
    }
}

// O(words) chunk-level extraction into `Mask2048` (touches at most 2 spanning 64K chunks; zero per-bit search!).
fn pac_to_mask2048(p: const Pac&, base: u32, len: i64) -> bits::Mask2048 {
    assert(len >= 0 && len <= bits::MASK2048_BITS);
    let b64: i64 = base;
    assert(b64 + len <= 0x100000000);
    var m = bits::mask2048_empty(len);
    if len == 0 || pac_is_empty(p) { return m; }
    if p.chunks.len == 0 {
        if b64 < 64 {
            let take = min(len, 64 - b64);
            var v = p.inline_bits >> (b64 as! u64);
            if take < 64 { v &= ((1 as u64) << (take as! u64)) - 1; }
            m.words[0] = v;
        }
        return m;
    }
    let hi0 = (b64 >> 16) as! u16;
    let hi1 = ((b64 + len - 1) >> 16) as! u16;
    var w: u64[1024] = [0; 1024];
    let c0 = pac_find_chunk(p.chunks[..], hi0);
    if c0 >= 0 {
        chunk_unpack_bmp(p.data[..], p.chunks[c0], w[..]);
        let s0 = b64 & 0xFFFF;
        let n0 = min(len, 65536 - s0);
        bmp_extract_to_mask(w[..], s0, 0, n0, m);
    }
    if hi1 != hi0 {
        let c1 = pac_find_chunk(p.chunks[..], hi1);
        if c1 >= 0 {
            chunk_unpack_bmp(p.data[..], p.chunks[c1], w[..]);
            let s0 = b64 & 0xFFFF;
            let n0 = 65536 - s0;
            bmp_extract_to_mask(w[..], 0, n0, len - n0, m);
        }
    }
    bits::mask2048_tail_clamp(m);
    return m;
}

simd fn pac_to_u32s(p: const Pac&, out: u32[>..]&) {
    out.clear();
    var tmp: u32[64] = [0; 64];
    if p.chunks.len == 0 {
        if p.inline_bits != 0 {
            let cnt = vsimd::mask_to_indices_u32_in(p.inline_bits, 0, tmp[..]);
            out.append(tmp[..cnt]);
        }
        return;
    }
    var w: u64[1024] = [0; 1024];
    for c in p.chunks {
        let hi_base = (c.hi as u32) << 16;
        chunk_unpack_bmp(p.data[..], c, w[..]);
        for wi in 0..PAC_BMP_WORDS {
            let bw = w[wi];
            if bw != 0 {
                let wb = hi_base | ((wi << 6) as! u32);
                let cnt = vsimd::mask_to_indices_u32_in(bw, wb, tmp[..]);
                out.append(tmp[..cnt]);
            }
        }
    }
}

// ---- Point & Delta Mutations (Always Re-Canonicalized!) ----

fn pac_copy_chunk(dst: Pac&, src_data: const u8[:], c: PacChunk) {
    let off = dst.data.len as! i32;
    let so: i64 = c.off;
    let sl: i64 = c.len;
    if sl > 0 { dst.data.append(src_data[so..so + sl]); }
    dst.chunks.push(PacChunk { hi: c.hi, tag: c.tag, pad0: 0, card: c.card, off: off, len: sl as! i32 });
}

// Aliasing-safe copy (`pac_copy(p, p)` is a safe no-op!).
fn pac_copy(dst: Pac&, src: const Pac&) {
    let ib = src.inline_bits;
    var tc: PacChunk[>..] = [];
    var td: u8[>..] = [];
    tc.append(src.chunks[..]);
    td.append(src.data[..]);
    pac_clear(dst);
    dst.inline_bits = ib;
    dst.chunks.append(tc[..]);
    dst.data.append(td[..]);
}

// Applies ONE physiological delta op (`PAC_DELTA_ADD|DEL|XOR`), returning true iff the set changed.
fn pac_apply_delta_u32(p: Pac&, op: u8, x: u32) -> bool {
    if op != PAC_DELTA_ADD && op != PAC_DELTA_DEL && op != PAC_DELTA_XOR { return false; }
    if p.chunks.len == 0 && x < 64 {
        let bit = (1 as u64) << x;
        let old = p.inline_bits;
        if op == PAC_DELTA_ADD { p.inline_bits |= bit; }
        else if op == PAC_DELTA_DEL { p.inline_bits &= ~bit; }
        else if op == PAC_DELTA_XOR { p.inline_bits ^= bit; }
        return p.inline_bits != old;
    }
    let hi = (x >> 16) as! u16;
    let lo = (x & 0xFFFF) as i64;
    let wi = lo >> 6;
    let bit = (1 as u64) << ((lo & 63) as! u64);

    // Promote inline_bits into chunk 0 if currently inline and adding/xoring `x >= 64`.
    if p.chunks.len == 0 {
        if op == PAC_DELTA_DEL { return false; }
        let old_ib = p.inline_bits;
        p.inline_bits = 0;
        var w: u64[1024] = [0; 1024];
        if hi == 0 {
            w[0] = old_ib;
            w[wi] |= bit;
            pac_push_canonical_bmp(p, 0, w[..]);
        } else {
            if old_ib != 0 {
                w[0] = old_ib;
                pac_push_canonical_bmp(p, 0, w[..]);
                w[0] = 0;
            }
            w[wi] = bit;
            pac_push_canonical_bmp(p, hi, w[..]);
        }
        return true;
    }

    let ci = pac_find_chunk(p.chunks[..], hi);
    var w: u64[1024] = [0; 1024];
    if ci >= 0 { chunk_unpack_bmp(p.data[..], p.chunks[ci], w[..]); }
    let old_w = w[wi];
    if op == PAC_DELTA_ADD { w[wi] |= bit; }
    else if op == PAC_DELTA_DEL { w[wi] &= ~bit; }
    else if op == PAC_DELTA_XOR { w[wi] ^= bit; }
    if w[wi] == old_w { return false; }

    var next = Pac {};
    var inserted = false;
    for i in 0..p.chunks.len {
        if i == ci {
            pac_push_canonical_bmp(next, hi, w[..]);
            inserted = true;
        } else {
            if !inserted && p.chunks[i].hi > hi {
                pac_push_canonical_bmp(next, hi, w[..]);
                inserted = true;
            }
            pac_copy_chunk(next, p.data[..], p.chunks[i]);
        }
    }
    if !inserted { pac_push_canonical_bmp(next, hi, w[..]); }
    pac_normalize_inline(next);
    pac_copy(p, next);
    return true;
}

fn pac_insert(p: Pac&, x: u32) -> bool { return pac_apply_delta_u32(p, PAC_DELTA_ADD, x); }
fn pac_remove(p: Pac&, x: u32) -> bool { return pac_apply_delta_u32(p, PAC_DELTA_DEL, x); }

// ---- Canonical Set Algebra (`or`, `and`, `xor`, `andnot`, `subset`, `eq`, `intersects`) ----

// Helper to materialize a single-chunk view of an inline PAC (`hi == 0`) into `w`.
fn load_pac_chunk_or_inline(p: const Pac&, idx: i64, w: u64[:]) {
    if p.chunks.len == 0 {
        for k in 0..PAC_BMP_WORDS { w[k] = 0; }
        w[0] = p.inline_bits;
    } else {
        chunk_unpack_bmp(p.data[..], p.chunks[idx], w);
    }
}

simd fn bmp_binop_u64x4(wa: u64[:], wb: const u64[:], op: i64) {
    assert(wa.len == PAC_BMP_WORDS && wb.len == PAC_BMP_WORDS);
    var k: i64 = 0;
    if op == 0 {
        while k < PAC_BMP_WORDS {
            vsimd::store_u64x4(wa, k, vsimd::load_u64x4(wa, k) | vsimd::load_u64x4(wb, k));
            k += 4;
        }
    } else if op == 1 {
        while k < PAC_BMP_WORDS {
            vsimd::store_u64x4(wa, k, vsimd::load_u64x4(wa, k) & vsimd::load_u64x4(wb, k));
            k += 4;
        }
    } else if op == 2 {
        while k < PAC_BMP_WORDS {
            vsimd::store_u64x4(wa, k, vsimd::load_u64x4(wa, k) ^ vsimd::load_u64x4(wb, k));
            k += 4;
        }
    } else {
        while k < PAC_BMP_WORDS {
            vsimd::store_u64x4(wa, k, vsimd::load_u64x4(wa, k) & ~vsimd::load_u64x4(wb, k));
            k += 4;
        }
    }
}

// `53C-GRAPH-JTMS-V3`: Canonical direct emitter for `1 <= card <= PAC_MAX_ARRAY` sorted `u16` hits (`ARRAY` or `RUN`, 0 bitmap unpack!).
fn pac_push_sorted_u16_hits(p: Pac&, hi: u16, hits: const u16[:], n_runs: i64) {
    let card = hits.len;
    if card <= 0 { return; }
    assert(card <= PAC_MAX_ARRAY);
    let tag = choose_canonical_tag(card, n_runs);
    let off = p.data.len as! i32;
    if tag == PAC_TAG_RUN {
        var i: i64 = 0;
        while i < card {
            let st = hits[i];
            var j = i + 1;
            while j < card {
                let prev_v: i64 = hits[j - 1];
                let cur_v: i64 = hits[j];
                if cur_v != prev_v + 1 { break; }
                j += 1;
            }
            binary::write_u16le(p.data, st);
            binary::write_u16le(p.data, hits[j - 1] - st);
            i = j;
        }
    } else {
        for i in 0..card { binary::write_u16le(p.data, hits[i]); }
    }
    let clen = (p.data.len as! i32) - off;
    p.chunks.push(PacChunk { hi: hi, tag: tag, pad0: 0, card: card as! u32, off: off, len: clen });
}

fn pac_and_array_array(a_data: const u8[:], ca: PacChunk, b_data: const u8[:], cb: PacChunk,
                       hits: u16[:]) -> i64, i64 {
    let ao: i64 = ca.off;
    let na: i64 = (ca.len as i64) >> 1;
    let bo: i64 = cb.off;
    let nb: i64 = (cb.len as i64) >> 1;
    var ia: i64 = 0;
    var ib: i64 = 0;
    var cnt: i64 = 0;
    var runs: i64 = 0;
    while ia < na && ib < nb && cnt < hits.len {
        let va = binary::u16le(a_data, ao + ia * 2);
        let vb = binary::u16le(b_data, bo + ib * 2);
        if va == vb {
            let va_i: i64 = va;
            if cnt == 0 {
                runs += 1;
            } else {
                let pv_i: i64 = hits[cnt - 1];
                if va_i != pv_i + 1 { runs += 1; }
            }
            hits[cnt] = va;
            cnt += 1;
            ia += 1;
            ib += 1;
        } else if va < vb {
            ia += 1;
        } else {
            ib += 1;
        }
    }
    return cnt, runs;
}

fn pac_and_array_bitmap(arr_data: const u8[:], ca: PacChunk, bmp_data: const u8[:], cb: PacChunk,
                        hits: u16[:]) -> i64, i64 {
    let ao: i64 = ca.off;
    let na: i64 = (ca.len as i64) >> 1;
    let bo: i64 = cb.off;
    if cb.len != PAC_BMP_BYTES || bo < 0 || bo > bmp_data.len - PAC_BMP_BYTES { return 0, 0; }
    var cnt: i64 = 0;
    var runs: i64 = 0;
    for ia in 0..na {
        if cnt >= hits.len { break; }
        let v = binary::u16le(arr_data, ao + ia * 2);
        let vi: i64 = v;
        let word = load_le64(bmp_data, bo + (vi >> 6) * 8);
        if ((word >> ((vi & 63) as! u64)) & 1) != 0 {
            if cnt == 0 {
                runs += 1;
            } else {
                let pv_i: i64 = hits[cnt - 1];
                if vi != pv_i + 1 { runs += 1; }
            }
            hits[cnt] = v;
            cnt += 1;
        }
    }
    return cnt, runs;
}

// Isolated 8 KiB stack-hits helper so `pac_binop` OR/XOR/ANDNOT never zero `hits[4096]`!
fn pac_and_fast_chunk(a: const Pac&, b: const Pac&, ia: i64, ib: i64, ha: u16, res: Pac&) -> bool {
    let ca = a.chunks[ia];
    let cb = b.chunks[ib];
    if ca.tag == PAC_TAG_ARRAY && cb.tag == PAC_TAG_ARRAY &&
       ((ca.len as i64) >> 1) <= PAC_MAX_ARRAY && ((cb.len as i64) >> 1) <= PAC_MAX_ARRAY {
        var hits: u16[4096] = [0; 4096];
        let cnt, runs = pac_and_array_array(a.data[..], ca, b.data[..], cb, hits[..]);
        if cnt > 0 { pac_push_sorted_u16_hits(res, ha, hits[0..cnt], runs); }
        return true;
    }
    if ca.tag == PAC_TAG_ARRAY && cb.tag == PAC_TAG_BITMAP &&
       ((ca.len as i64) >> 1) <= PAC_MAX_ARRAY && cb.len == PAC_BMP_BYTES {
        var hits: u16[4096] = [0; 4096];
        let cnt, runs = pac_and_array_bitmap(a.data[..], ca, b.data[..], cb, hits[..]);
        if cnt > 0 { pac_push_sorted_u16_hits(res, ha, hits[0..cnt], runs); }
        return true;
    }
    if ca.tag == PAC_TAG_BITMAP && cb.tag == PAC_TAG_ARRAY &&
       ((cb.len as i64) >> 1) <= PAC_MAX_ARRAY && ca.len == PAC_BMP_BYTES {
        var hits: u16[4096] = [0; 4096];
        let cnt, runs = pac_and_array_bitmap(b.data[..], cb, a.data[..], ca, hits[..]);
        if cnt > 0 { pac_push_sorted_u16_hits(res, ha, hits[0..cnt], runs); }
        return true;
    }
    return false;
}

// Isolated 16 KiB bitmap fallback helper so fast-path `ARRAY ∩ ARRAY` / `ARRAY ∩ BITMAP` never touch `wa`/`wb`!
fn pac_binop_bmp_chunk(a: const Pac&, b: const Pac&, ia: i64, ib: i64, ha: u16, op: i64, res: Pac&) {
    var wa: u64[1024] = [0; 1024];
    var wb: u64[1024] = [0; 1024];
    load_pac_chunk_or_inline(a, ia, wa[..]);
    load_pac_chunk_or_inline(b, ib, wb[..]);
    bmp_binop_u64x4(wa[..], wb[..], op);
    pac_push_canonical_bmp(res, ha, wa[..]);
}

fn pac_push_inline_chunk(src: const Pac&, res: Pac&) {
    var w: u64[1024] = [0; 1024];
    load_pac_chunk_or_inline(src, 0, w[..]);
    pac_push_canonical_bmp(res, 0, w[..]);
}

// Binary op codes: 0=OR, 1=AND, 2=XOR, 3=ANDNOT (100% aliasing-safe for `pac_or(a, b, a)`!).
fn pac_binop(a: const Pac&, b: const Pac&, op: i64, out: Pac&) {
    assert(op >= 0 && op <= 3);
    if a.chunks.len == 0 && b.chunks.len == 0 {
        let rb = if op == 0 { a.inline_bits | b.inline_bits }
                 else if op == 1 { a.inline_bits & b.inline_bits }
                 else if op == 2 { a.inline_bits ^ b.inline_bits }
                 else { a.inline_bits & ~b.inline_bits };
        pac_clear(out);
        out.inline_bits = rb;
        return;
    }
    var res = Pac {};
    let an = if a.chunks.len > 0 { a.chunks.len } else if a.inline_bits != 0 { 1 } else { 0 };
    let bn = if b.chunks.len > 0 { b.chunks.len } else if b.inline_bits != 0 { 1 } else { 0 };
    var ia: i64 = 0;
    var ib: i64 = 0;
    while ia < an || ib < bn {
        let ha: i64 = if ia < an { if a.chunks.len > 0 { a.chunks[ia].hi } else { 0 } } else { 100000 };
        let hb: i64 = if ib < bn { if b.chunks.len > 0 { b.chunks[ib].hi } else { 0 } } else { 100000 };
        if ha == hb {
            if !(op == 1 && a.chunks.len > 0 && b.chunks.len > 0 &&
                 pac_and_fast_chunk(a, b, ia, ib, ha as! u16, res)) {
                pac_binop_bmp_chunk(a, b, ia, ib, ha as! u16, op, res);
            }
            ia += 1;
            ib += 1;
        } else if ha < hb {
            if op == 0 || op == 2 || op == 3 {
                if a.chunks.len > 0 {
                    pac_copy_chunk(res, a.data[..], a.chunks[ia]);
                } else {
                    pac_push_inline_chunk(a, res);
                }
            }
            ia += 1;
        } else {
            if op == 0 || op == 2 {
                if b.chunks.len > 0 {
                    pac_copy_chunk(res, b.data[..], b.chunks[ib]);
                } else {
                    pac_push_inline_chunk(b, res);
                }
            }
            ib += 1;
        }
    }
    pac_normalize_inline(res);
    pac_clear(out);
    out.inline_bits = res.inline_bits;
    out.chunks.append(res.chunks[..]);
    out.data.append(res.data[..]);
}

fn pac_or(a: const Pac&, b: const Pac&, out: Pac&)     { pac_binop(a, b, 0, out); }
fn pac_and(a: const Pac&, b: const Pac&, out: Pac&)    { pac_binop(a, b, 1, out); }
fn pac_xor(a: const Pac&, b: const Pac&, out: Pac&)    { pac_binop(a, b, 2, out); }
fn pac_andnot(a: const Pac&, b: const Pac&, out: Pac&) { pac_binop(a, b, 3, out); }

// Fast exact subset test `A <= B` (powers `52A-2` `\EE` antichain subsumption `T5a`!).
fn pac_subset(a: const Pac&, b: const Pac&) -> bool {
    if pac_is_empty(a) { return true; }
    if pac_is_empty(b) { return false; }
    if a.chunks.len == 0 && b.chunks.len == 0 {
        return (a.inline_bits & ~b.inline_bits) == 0;
    }
    if a.chunks.len > 0 && b.chunks.len == 0 { return false; }
    if a.chunks.len == 0 {
        // `a` has elements strictly `< 64`; check chunk `hi == 0` in `b`.
        if b.chunks[0].hi != 0 { return false; }
        var wb: u64[1024] = [0; 1024];
        chunk_unpack_bmp(b.data[..], b.chunks[0], wb[..]);
        return (a.inline_bits & ~wb[0]) == 0;
    }
    if a.chunks.len > b.chunks.len { return false; }
    var wa: u64[1024] = [0; 1024];
    var wb: u64[1024] = [0; 1024];
    var ib: i64 = 0;
    for ia in 0..a.chunks.len {
        let ca = a.chunks[ia];
        while ib < b.chunks.len && b.chunks[ib].hi < ca.hi { ib += 1; }
        if ib >= b.chunks.len || b.chunks[ib].hi != ca.hi { return false; }
        let cb = b.chunks[ib];
        if ca.card > cb.card { return false; }
        // Fast byte-exact shortcut when identical canonical chunks!
        let al: i64 = ca.len;
        let bl: i64 = cb.len;
        if ca.tag == cb.tag && ca.card == cb.card && al == bl {
            let ao: i64 = ca.off;
            let bo: i64 = cb.off;
            if a.data[ao..ao + al] == b.data[bo..bo + bl] { ib += 1; continue; }
        }
        chunk_unpack_bmp(a.data[..], ca, wa[..]);
        chunk_unpack_bmp(b.data[..], cb, wb[..]);
        for k in 0..PAC_BMP_WORDS {
            if (wa[k] & ~wb[k]) != 0 { return false; }
        }
        ib += 1;
    }
    return true;
}

fn pac_intersects_array_bitmap(arr_data: const u8[:], ca: PacChunk, bmp_data: const u8[:], cb: PacChunk) -> bool {
    let ao: i64 = ca.off;
    let na: i64 = (ca.len as i64) >> 1;
    let bo: i64 = cb.off;
    if cb.len != PAC_BMP_BYTES || bo < 0 || bo > bmp_data.len - PAC_BMP_BYTES { return false; }
    for p1 in 0..na {
        let vi: i64 = binary::u16le(arr_data, ao + p1 * 2);
        if ((load_le64(bmp_data, bo + (vi >> 6) * 8) >> ((vi & 63) as! u64)) & 1) != 0 { return true; }
    }
    return false;
}

fn pac_intersects_inline_chunk(inline_bits: u64, data: const u8[:], c: PacChunk) -> bool {
    var w: u64[1024] = [0; 1024];
    chunk_unpack_bmp(data, c, w[..]);
    return (inline_bits & w[0]) != 0;
}

fn pac_intersects_bmp_fallback(a_data: const u8[:], ca: PacChunk, b_data: const u8[:], cb: PacChunk) -> bool {
    var wa: u64[1024] = [0; 1024];
    var wb: u64[1024] = [0; 1024];
    chunk_unpack_bmp(a_data, ca, wa[..]);
    chunk_unpack_bmp(b_data, cb, wb[..]);
    for k in 0..PAC_BMP_WORDS {
        if (wa[k] & wb[k]) != 0 { return true; }
    }
    return false;
}

// Zero-heap-alloc short-circuiting intersection test (0 KiB stack bitmap unpack on `ARRAY∩ARRAY` / `ARRAY∩BITMAP`!).
fn pac_intersects(a: const Pac&, b: const Pac&) -> bool {
    if pac_is_empty(a) || pac_is_empty(b) { return false; }
    if a.chunks.len == 0 && b.chunks.len == 0 { return (a.inline_bits & b.inline_bits) != 0; }
    if a.chunks.len == 0 {
        if b.chunks[0].hi != 0 { return false; }
        return pac_intersects_inline_chunk(a.inline_bits, b.data[..], b.chunks[0]);
    }
    if b.chunks.len == 0 {
        if a.chunks[0].hi != 0 { return false; }
        return pac_intersects_inline_chunk(b.inline_bits, a.data[..], a.chunks[0]);
    }
    var ia: i64 = 0;
    var ib: i64 = 0;
    while ia < a.chunks.len && ib < b.chunks.len {
        let ha = a.chunks[ia].hi;
        let hb = b.chunks[ib].hi;
        if ha < hb { ia += 1; continue; }
        if hb < ha { ib += 1; continue; }
        let ca = a.chunks[ia];
        let cb = b.chunks[ib];
        if ca.tag == PAC_TAG_ARRAY && cb.tag == PAC_TAG_ARRAY {
            let ao: i64 = ca.off; let na: i64 = (ca.len as i64) >> 1;
            let bo: i64 = cb.off; let nb: i64 = (cb.len as i64) >> 1;
            var p1: i64 = 0; var p2: i64 = 0;
            while p1 < na && p2 < nb {
                let v1 = binary::u16le(a.data[..], ao + p1 * 2);
                let v2 = binary::u16le(b.data[..], bo + p2 * 2);
                if v1 == v2 { return true; }
                if v1 < v2 { p1 += 1; } else { p2 += 1; }
            }
            ia += 1; ib += 1;
            continue;
        }
        if ca.tag == PAC_TAG_ARRAY && cb.tag == PAC_TAG_BITMAP && cb.len == PAC_BMP_BYTES {
            if pac_intersects_array_bitmap(a.data[..], ca, b.data[..], cb) { return true; }
            ia += 1; ib += 1;
            continue;
        }
        if ca.tag == PAC_TAG_BITMAP && cb.tag == PAC_TAG_ARRAY && ca.len == PAC_BMP_BYTES {
            if pac_intersects_array_bitmap(b.data[..], cb, a.data[..], ca) { return true; }
            ia += 1; ib += 1;
            continue;
        }
        if pac_intersects_bmp_fallback(a.data[..], ca, b.data[..], cb) { return true; }
        ia += 1;
        ib += 1;
    }
    return false;
}

// Because PAC is strictly canonical, exact set equality is byte-identical!
pure fn pac_eq(a: const Pac&, b: const Pac&) -> bool {
    if a.chunks.len != b.chunks.len { return false; }
    if a.chunks.len == 0 { return a.inline_bits == b.inline_bits; }
    if a.data.len != b.data.len { return false; }
    for i in 0..a.chunks.len {
        let ca = a.chunks[i];
        let cb = b.chunks[i];
        if ca.hi != cb.hi || ca.tag != cb.tag || ca.card != cb.card || ca.len != cb.len { return false; }
        let ao: i64 = ca.off;
        let bo: i64 = cb.off;
        let cl: i64 = ca.len;
        if a.data[ao..ao + cl] != b.data[bo..bo + cl] { return false; }
    }
    return true;
}

// ---- Canonical Wire Serialization & Bijective BLAKE3-256 Digest ----
// Wire Format:
//   [4B "PAC1"][1B mode: 0=inline64, 1=chunked]
//   mode 0: [8B inline_bits LE]
//   mode 1: [4B n_chunks LE] then per chunk: [2B hi LE][1B tag][4B card LE][4B len LE][len B payload]
fn pac_encode(p: const Pac&, out: u8[>..]&) {
    out.clear();
    binary::write_u32le(out, PAC_MAGIC);
    if p.chunks.len == 0 {
        out.push(0);
        binary::write_u64le(out, p.inline_bits);
        return;
    }
    out.push(1);
    binary::write_u32le(out, p.chunks.len as! u32);
    for c in p.chunks {
        binary::write_u16le(out, c.hi);
        out.push(c.tag);
        binary::write_u32le(out, c.card);
        binary::write_u32le(out, c.len as! u32);
        let o: i64 = c.off;
        let l: i64 = c.len;
        if l > 0 { out.append(p.data[o..o + l]); }
    }
}

// Fail-closed canonical decoder: verifies magic, strict chunk order, exact canonical tag & card, and EOF!
fn pac_decode(raw: const u8[:], out: Pac&) -> bool {
    pac_clear(out);
    if raw.len < 5 || binary::u32le(raw, 0) != PAC_MAGIC { return false; }
    let mode = raw[4];
    if mode == 0 {
        if raw.len != 13 { return false; }
        out.inline_bits = binary::u64le(raw, 5);
        return true;
    }
    if mode != 1 || raw.len < 9 { return false; }
    let nc = binary::u32le(raw, 5) as i64;
    if nc <= 0 || nc > 65536 { return false; }
    var pos: i64 = 9;
    var prev_hi: i64 = -1;
    var w: u64[1024] = [0; 1024];
    for _ in 0..nc {
        if pos + 11 > raw.len { pac_clear(out); return false; }
        let hi = binary::u16le(raw, pos);
        let tag = raw[pos + 2];
        let card = binary::u32le(raw, pos + 3) as i64;
        let clen = binary::u32le(raw, pos + 7) as i64;
        pos += 11;
        if hi <= prev_hi || card < 1 || card > 65536 || clen < 0 || clen > raw.len - pos {
            pac_clear(out);
            return false;
        }
        prev_hi = hi;
        let pay = raw[pos..pos + clen];
        pos += clen;

        // Validate payload structural invariants per tag BEFORE unpacking!
        if tag == PAC_TAG_ARRAY {
            if clen != card * 2 || card > PAC_MAX_ARRAY { pac_clear(out); return false; }
            var prev_v: i64 = -1;
            for k in 0..card {
                let v = binary::u16le(pay, k * 2) as i64;
                if v <= prev_v { pac_clear(out); return false; }
                prev_v = v;
            }
        } else if tag == PAC_TAG_INV_ARRAY {
            let n_abs = 65536 - card;
            if card < PAC_MIN_INV || clen != n_abs * 2 { pac_clear(out); return false; }
            var prev_v: i64 = -1;
            for k in 0..n_abs {
                let v = binary::u16le(pay, k * 2) as i64;
                if v <= prev_v { pac_clear(out); return false; }
                prev_v = v;
            }
        } else if tag == PAC_TAG_RUN {
            if clen == 0 || (clen & 3) != 0 || clen > PAC_BMP_BYTES { pac_clear(out); return false; }
            let nr = clen >> 2;
            var prev_end: i64 = -2;
            var run_card: i64 = 0;
            for k in 0..nr {
                let st = binary::u16le(pay, k * 4) as i64;
                let lm1 = binary::u16le(pay, k * 4 + 2) as i64;
                let en = st + lm1;
                if en > 65535 || st <= prev_end + 1 { pac_clear(out); return false; }
                prev_end = en;
                run_card += lm1 + 1;
            }
            if run_card != card { pac_clear(out); return false; }
        } else if tag == PAC_TAG_BITMAP {
            if clen != PAC_BMP_BYTES { pac_clear(out); return false; }
        } else {
            pac_clear(out);
            return false;
        }

        let off = out.data.len as! i32;
        if clen > 0 { out.data.append(pay); }
        let ch = PacChunk { hi: hi, tag: tag, pad0: 0, card: card as! u32, off: off, len: clen as! i32 };
        // Enforce strict canonical bijection: unpacked `(card, runs)` MUST select this exact `tag`!
        chunk_unpack_bmp(out.data[..], ch, w[..]);
        let rcard, rruns = bmp_stats(w[..]);
        if rcard != card || choose_canonical_tag(rcard, rruns) != tag {
            pac_clear(out);
            return false;
        }
        out.chunks.push(ch);
    }
    if pos != raw.len { pac_clear(out); return false; }
    // Reject non-canonical chunked encoding when set fits strictly in `Inline64`!
    if out.chunks.len == 1 && out.chunks[0].hi == 0 && out.chunks[0].card <= 64 {
        chunk_unpack_bmp(out.data[..], out.chunks[0], w[..]);
        var all_lo64 = true;
        for i in 1..PAC_BMP_WORDS { if w[i] != 0 { all_lo64 = false; break; } }
        if all_lo64 { pac_clear(out); return false; }
    }
    return true;
}

// 1 mathematical set <-> 1 exact BLAKE3-256 digest!
fn pac_blake3(p: const Pac&) -> u8[32] {
    var wire: u8[>..] = [];
    pac_encode(p, wire);
    return blake3::hash(wire[..]);
}

// ---- Wire-Embedded PAC Helpers (Embed Canonical `PAC1` Byte Vectors in Any `root struct`!) ----

fn pac_wire_load(wire: const u8[:], out: Pac&) -> bool {
    if wire.len == 0 { pac_clear(out); return true; }
    return pac_decode(wire, out);
}

fn pac_wire_apply(wire: u8[>..]&, op: u8, x: u32) -> bool {
    var p = Pac {};
    if !pac_wire_load(wire[..], p) { return false; }
    let changed = pac_apply_delta_u32(p, op, x);
    if changed || wire.len == 0 { pac_encode(p, wire); }
    return changed;
}

fn pac_wire_contains(wire: const u8[:], x: u32) -> bool {
    if wire.len == 0 { return false; }
    if wire.len == 13 && wire[4] == 0 && binary::u32le(wire, 0) == PAC_MAGIC {
        if x >= 64 { return false; }
        return ((binary::u64le(wire, 5) >> x) & 1) != 0;
    }
    var p = Pac {};
    if !pac_decode(wire, p) { return false; }
    return pac_contains(p, x);
}

fn pac_wire_card(wire: const u8[:]) -> i64 {
    if wire.len == 0 { return 0; }
    if wire.len == 13 && wire[4] == 0 && binary::u32le(wire, 0) == PAC_MAGIC {
        return popcount(binary::u64le(wire, 5));
    }
    var p = Pac {};
    if !pac_decode(wire, p) { return 0; }
    return pac_card(p);
}

fn pac_wire_binop(a: const u8[:], b: const u8[:], op: i64, out: u8[>..]&) -> bool {
    var pa = Pac {};
    var pb = Pac {};
    if !pac_wire_load(a, pa) || !pac_wire_load(b, pb) { return false; }
    var pr = Pac {};
    pac_binop(pa, pb, op, pr);
    pac_encode(pr, out);
    return true;
}

fn pac_wire_to_u32s(wire: const u8[:], out: u32[>..]&) -> bool {
    out.clear();
    if wire.len == 0 { return true; }
    var p = Pac {};
    if !pac_decode(wire, p) { return false; }
    pac_to_u32s(p, out);
    return true;
}

// ============================================================================
// Stage 54B (`54B-DATALOG-EGGLOG-V3`): Stratified Semi-Naive `PAC` + DRed ReBAC,
// Standalone Flat-`u32` `eqrel` Union-Find & Monotonic Lattice Semiring Fixpoints
// ============================================================================

const DATALOG_OK:                  i64 = 0;
const DATALOG_ERR_INVALID:         i64 = 1;
const DATALOG_ERR_CYCLIC_NEGATION: i64 = 2;

root struct DatalogStrata {
    ok:       bool     = false,
    err_code: i64      = 0,
    n_preds:  i64      = 0,
    n_strata: i64      = 0,
    stratum:  i32[>..] = [],
    is_rec:   u8[>..]  = [],
    bad_head: i32      = -1,
    bad_body: i32      = -1,
}

// Fail-closed Datalog stratification via stack-safe `csr::csr_tarjan_scc`.
// Rejects ANY direct (`p :- !p`) or mutual (`p :- q, q :- !p`) cyclic negation and detects
// both multi-node SCCs and explicit 1-node `v -> v` self-loops in `out.is_rec`.
fn datalog_stratify(
    n_preds: i64, heads: const u32[:], bodies: const u32[:], is_neg: const u8[:],
    out: DatalogStrata&
) -> bool {
    out.ok = false;
    out.err_code = DATALOG_ERR_INVALID;
    out.n_preds = 0;
    out.n_strata = 0;
    out.stratum.clear();
    out.is_rec.clear();
    out.bad_head = -1;
    out.bad_body = -1;
    if n_preds < 0 || n_preds > 0x7FFFFFFF || heads.len != bodies.len || heads.len != is_neg.len {
        return false;
    }
    if n_preds == 0 {
        if heads.len != 0 { return false; }
        out.ok = true;
        out.err_code = DATALOG_OK;
        return true;
    }
    var dep_g = csr::CsrSlice<u32> {};
    var scratch = csr::GraphScratch {};
    if !csr::csr_build_directed(dep_g, scratch, n_preds, heads, bodies) {
        return false;
    }
    var comp_id: u32[>..] = [];
    var comp_sizes: u32[>..] = [];
    let n_scc = csr::csr_tarjan_scc(dep_g, scratch, comp_id, comp_sizes);
    if n_scc <= 0 { return false; }

    out.is_rec.resize(n_preds, 0);
    for p in 0..n_preds {
        if comp_sizes[comp_id[p]] > 1 { out.is_rec[p] = 1; }
    }
    for e in 0..heads.len {
        let h = heads[e] as i64;
        let b = bodies[e] as i64;
        if is_neg[e] != 0 && comp_id[h] == comp_id[b] {
            out.err_code = DATALOG_ERR_CYCLIC_NEGATION;
            out.bad_head = h as! i32;
            out.bad_body = b as! i32;
            return false;
        }
        // Explicit `v -> v` self-loop scan (`csr_tarjan_scc` gives `comp_sizes == 1` on 1-node loops).
        if h == b { out.is_rec[h] = 1; }
    }

    // Group edges by head's SCC so we compute exact strata in 1 reverse-topo pass (`cid = 0..n_scc-1`):
    // for every cross-SCC edge `h -> b`, Tarjan guarantees `comp_id[b] < comp_id[h]`.
    var scc_ecnt: u32[>..] = [];
    scc_ecnt.resize(n_scc, 0);
    for e in 0..heads.len {
        let ch = comp_id[heads[e]] as i64;
        let cb = comp_id[bodies[e]] as i64;
        if ch != cb { scc_ecnt[ch] += 1; }
    }
    var scc_eoff: i64[>..] = [];
    scc_eoff.resize(n_scc + 1, 0);
    var cur: i64 = 0;
    for c in 0..n_scc {
        scc_eoff[c] = cur;
        cur += scc_ecnt[c];
    }
    scc_eoff[n_scc] = cur;
    var scc_ebody: u32[>..] = [];
    var scc_eneg:  u8[>..]  = [];
    scc_ebody.resize(cur, 0);
    scc_eneg.resize(cur, 0);
    var wr: i64[>..] = [];
    for c in 0..n_scc { wr.push(scc_eoff[c]); }
    for e in 0..heads.len {
        let ch = comp_id[heads[e]] as i64;
        let cb = comp_id[bodies[e]] as i64;
        if ch != cb {
            let p = wr[ch];
            scc_ebody[p] = cb as! u32;
            scc_eneg[p] = is_neg[e];
            wr[ch] = p + 1;
        }
    }

    var scc_st: i32[>..] = [];
    scc_st.resize(n_scc, 0);
    var max_st: i32 = 0;
    for cid in 0..n_scc {
        var st: i32 = 0;
        for ei in scc_eoff[cid]..scc_eoff[cid + 1] {
            let cb = scc_ebody[ei] as i64;
            let cand = scc_st[cb] + (if scc_eneg[ei] != 0 { 1 } else { 0 });
            if cand > st { st = cand; }
        }
        scc_st[cid] = st;
        if st > max_st { max_st = st; }
    }

    out.stratum.resize(n_preds, 0);
    for p in 0..n_preds { out.stratum[p] = scc_st[comp_id[p]]; }
    out.n_preds = n_preds;
    out.n_strata = (max_st as i64) + 1;
    out.ok = true;
    out.err_code = DATALOG_OK;
    return true;
}

// Flat cache-local arena bank of `n` canonical `Pac` sets (0 nested allocations, <2 ns Inline64 lookup!):
//   - `len[i] == 0`: canonical `Inline64` stored directly in `inl[i]`.
//   - `len[i] > 0`:  canonical `PAC1` wire bytes in `slab[off[i]..off[i]+len[i]]`.
root struct PacBank {
    inl:      u64[>..] = [],
    off:      i64[>..] = [],
    len:      i32[>..] = [],
    slab:     u8[>..]  = [],
    dead_len: i64      = 0,
}

fn pac_bank_init(b: PacBank&, n: i64) -> bool {
    b.inl.clear(); b.off.clear(); b.len.clear(); b.slab.clear();
    b.dead_len = 0;
    if n < 0 || n > 4000000 { return false; }
    b.inl.resize(n, 0);
    b.off.resize(n, 0);
    b.len.resize(n, 0);
    return true;
}

fn pac_slab_compact(off: i64[:], lens: i32[:], slab: u8[>..]&, dead_len: i64&) {
    var next_slab: u8[>..] = [];
    for i in 0..lens.len {
        let l: i64 = lens[i];
        if l > 0 {
            let o = off[i];
            off[i] = next_slab.len;
            next_slab.append(slab[o..o + l]);
        } else {
            off[i] = 0;
        }
    }
    slab.clear();
    slab.append(next_slab[..]);
    dead_len = 0;
}

fn pac_slab_load(inl: const u64[:], off: const i64[:], lens: const i32[:], slab: const u8[:], idx: i64, out: Pac&) {
    pac_clear(out);
    if idx < 0 || idx >= lens.len { return; }
    let l: i64 = lens[idx];
    if l == 0 {
        out.inline_bits = inl[idx];
    } else {
        let o = off[idx];
        let _ = pac_decode(slab[o..o + l], out);
    }
}

fn pac_slab_store(inl: u64[:], off: i64[:], lens: i32[:], slab: u8[>..]&, dead_len: i64&, idx: i64, p: const Pac&) {
    if idx < 0 || idx >= lens.len { return; }
    let old_l: i64 = lens[idx];
    if old_l > 0 { dead_len += old_l; }
    if p.chunks.len == 0 {
        inl[idx] = p.inline_bits;
        off[idx] = 0;
        lens[idx] = 0;
    } else {
        var wire: u8[>..] = [];
        pac_encode(p, wire);
        inl[idx] = 0;
        off[idx] = slab.len;
        lens[idx] = wire.len as! i32;
        slab.append(wire[..]);
    }
    if dead_len > 65536 && dead_len * 2 > slab.len {
        pac_slab_compact(off, lens, slab, dead_len);
    }
}

fn pac_slab_clear_slot(inl: u64[:], off: i64[:], lens: i32[:], dead_len: i64&, idx: i64) {
    if idx < 0 || idx >= lens.len { return; }
    let old_l: i64 = lens[idx];
    if old_l > 0 { dead_len += old_l; }
    inl[idx] = 0;
    off[idx] = 0;
    lens[idx] = 0;
}

pure inline fn pac_slab_is_empty(inl: const u64[:], lens: const i32[:], idx: i64) -> bool {
    if idx < 0 || idx >= lens.len { return true; }
    return lens[idx] == 0 && inl[idx] == 0;
}

fn pac_slab_contains(inl: const u64[:], off: const i64[:], lens: const i32[:], slab: const u8[:], idx: i64, x: u32) -> bool {
    if idx < 0 || idx >= lens.len { return false; }
    let l: i64 = lens[idx];
    if l == 0 {
        if x >= 64 { return false; }
        return ((inl[idx] >> x) & 1) != 0;
    }
    let o = off[idx];
    return pac_wire_contains(slab[o..o + l], x);
}

fn pac_bank_load(b: const PacBank&, idx: i64, out: Pac&) {
    pac_slab_load(b.inl[..], b.off[..], b.len[..], b.slab[..], idx, out);
}

fn pac_bank_store(b: PacBank&, idx: i64, p: const Pac&) {
    pac_slab_store(b.inl[..], b.off[..], b.len[..], b.slab, b.dead_len, idx, p);
}

fn pac_bank_contains(b: const PacBank&, idx: i64, x: u32) -> bool {
    return pac_slab_contains(b.inl[..], b.off[..], b.len[..], b.slab[..], idx, x);
}

fn pac_bank_card(b: const PacBank&, idx: i64) -> i64 {
    if idx < 0 || idx >= b.len.len { return 0; }
    let l: i64 = b.len[idx];
    if l == 0 { return popcount(b.inl[idx]); }
    let o = b.off[idx];
    return pac_wire_card(b.slab[o..o + l]);
}

// ---- Incremental `PAC` + DRed (Delete & Rederive) Arbitrary-Depth Cyclic ReBAC / Reachability ----
// Flat 4*N slot arena (`[0..N)` = fwd, `[N..2N)` = rev, `[2N..3N)` = reach, `[3N..4N)` = scratch deltas)
// plus reusable generation-stamped `seen_a`/`in_q`/`q` for O(|affected|) mutations (0 O(N) per-mut allocs!).
// Sound on arbitrary cycles, self-loops, and diamonds (NEVER uses diverging `(Z,+)` multiplicity counts!).
root struct PacDredGraph {
    n_nodes:   i64      = 0,
    mut_count: i64      = 0,
    inl:       u64[>..] = [],
    off:       i64[>..] = [],
    len:       i32[>..] = [],
    slab:      u8[>..]  = [],
    dead_len:  i64      = 0,
    seen_gen:  u32      = 0,
    seen_a:    u32[>..] = [],
    in_q:      u8[>..]  = [],
    q:         i64[>..] = [],
}

fn dred_init(g: PacDredGraph&, n_nodes: i64) -> bool {
    g.n_nodes = 0;
    g.mut_count = 0;
    g.inl.clear(); g.off.clear(); g.len.clear(); g.slab.clear();
    g.dead_len = 0;
    g.seen_gen = 0;
    g.seen_a.clear(); g.in_q.clear(); g.q.clear();
    if n_nodes < 0 || n_nodes > 1000000 { return false; }
    let slots = n_nodes * 4;
    g.inl.resize(slots, 0);
    g.off.resize(slots, 0);
    g.len.resize(slots, 0);
    g.seen_a.resize(n_nodes, 0);
    g.in_q.resize(n_nodes, 0);
    g.n_nodes = n_nodes;
    return true;
}

fn dred_load_fwd(g: const PacDredGraph&, u: i64, out: Pac&) {
    if u < 0 || u >= g.n_nodes { pac_clear(out); return; }
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], u, out);
}

fn dred_load_reach(g: const PacDredGraph&, u: i64, out: Pac&) {
    if u < 0 || u >= g.n_nodes { pac_clear(out); return; }
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], g.n_nodes * 2 + u, out);
}

fn dred_check_reach(g: const PacDredGraph&, u: i64, v: i64) -> bool {
    if u < 0 || v < 0 || u >= g.n_nodes || v >= g.n_nodes { return false; }
    return pac_slab_contains(g.inl[..], g.off[..], g.len[..], g.slab[..], g.n_nodes * 2 + u, v as! u32);
}

// Zanzibar ReBAC point check (`<10 ns` on `Inline64`): `user == resource` or `resource` reachable from `user`.
fn dred_rebac_allow(g: const PacDredGraph&, user: i64, resource: i64) -> bool {
    if user < 0 || resource < 0 || user >= g.n_nodes || resource >= g.n_nodes { return false; }
    return user == resource ||
           pac_slab_contains(g.inl[..], g.off[..], g.len[..], g.slab[..], g.n_nodes * 2 + user, resource as! u32);
}

// Shared Semi-Naive backward delta propagator over `rev` (`[N..2N)`) using in-place `[3N..4N)` delta slots.
// Drains `g.q`, clearing `g.in_q[x] = 0` and delta slot `3N + x` on every pop (O(1) reset!).
fn dred_propagate_deltas(g: PacDredGraph&) {
    let n = g.n_nodes;
    let dbase = n * 3;
    var preds_u32: u32[>..] = [];
    var dx = Pac {};
    var rev_p = Pac {};
    var reach_p = Pac {};
    var add_p = Pac {};
    var dp = Pac {};
    var qh: i64 = 0;
    while qh < g.q.len {
        let x = g.q[qh];
        qh += 1;
        g.in_q[x] = 0;
        if pac_slab_is_empty(g.inl[..], g.len[..], dbase + x) { continue; }
        pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], dbase + x, dx);
        pac_slab_clear_slot(g.inl[..], g.off[..], g.len[..], g.dead_len, dbase + x);
        pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n + x, rev_p);
        pac_to_u32s(rev_p, preds_u32);
        for pu in preds_u32 {
            let p: i64 = pu;
            pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + p, reach_p);
            pac_andnot(dx, reach_p, add_p);
            if !pac_is_empty(add_p) {
                pac_or(reach_p, add_p, reach_p);
                pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n * 2 + p, reach_p);
                pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], dbase + p, dp);
                pac_or(dp, add_p, dp);
                pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, dbase + p, dp);
                if g.in_q[p] == 0 {
                    g.in_q[p] = 1;
                    g.q.push(p);
                }
            }
        }
    }
    g.q.clear();
}

// Incremental Semi-Naive edge insertion (`u -> v`). Returns true iff the edge was newly added.
fn dred_insert_edge(g: PacDredGraph&, u: i64, v: i64) -> bool {
    let n = g.n_nodes;
    if u < 0 || v < 0 || u >= n || v >= n { return false; }
    let vu = v as! u32;
    let uu = u as! u32;
    var fwd_u = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], u, fwd_u);
    if !pac_insert(fwd_u, vu) { return false; }
    pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, u, fwd_u);

    var rev_v = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n + v, rev_v);
    let _ = pac_insert(rev_v, uu);
    pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n + v, rev_v);

    var cand = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + v, cand);
    let _ = pac_insert(cand, vu);
    var reach_u = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + u, reach_u);
    var add_u = Pac {};
    pac_andnot(cand, reach_u, add_u);
    if !pac_is_empty(add_u) {
        pac_or(reach_u, add_u, reach_u);
        pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n * 2 + u, reach_u);
        // Fast skip when `u` has zero incoming predecessors (0 propagation work!).
        if !pac_slab_is_empty(g.inl[..], g.len[..], n + u) {
            pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n * 3 + u, add_u);
            g.q.clear();
            g.in_q[u] = 1;
            g.q.push(u);
            dred_propagate_deltas(g);
        }
    }
    g.mut_count += 1;
    return true;
}

// Incremental DRed (Over-Delete -> 1-Step Alternative Re-Derive -> Semi-Naive Fixpoint) edge deletion.
// Preserves ALL alternative derivations across diamonds and cycles while stripping unsupported self-cycles!
fn dred_delete_edge(g: PacDredGraph&, u: i64, v: i64) -> bool {
    let n = g.n_nodes;
    if u < 0 || v < 0 || u >= n || v >= n { return false; }
    let vu = v as! u32;
    let uu = u as! u32;
    var fwd_u = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], u, fwd_u);
    if !pac_remove(fwd_u, vu) { return false; }
    pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, u, fwd_u);

    var rev_v = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n + v, rev_v);
    let _ = pac_remove(rev_v, uu);
    pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n + v, rev_v);

    // Phase 1: Over-delete `d_cand = {v} U reach[v]` from every ancestor `a` that could reach `u`.
    var d_cand = Pac {};
    pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + v, d_cand);
    let _ = pac_insert(d_cand, vu);

    if g.seen_gen == 0xFFFFFFFF {
        for i in 0..n { g.seen_a[i] = 0; }
        g.seen_gen = 1;
    } else {
        g.seen_gen += 1;
    }
    let sgen = g.seen_gen;
    var aff: i64[>..] = [];
    g.seen_a[u] = sgen;
    aff.push(u);
    var rev_cur = Pac {};
    var rev_u32: u32[>..] = [];
    var ah: i64 = 0;
    while ah < aff.len {
        let cur = aff[ah];
        ah += 1;
        pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n + cur, rev_cur);
        pac_to_u32s(rev_cur, rev_u32);
        for pu in rev_u32 {
            let p: i64 = pu;
            if g.seen_a[p] != sgen {
                g.seen_a[p] = sgen;
                aff.push(p);
            }
        }
    }

    var over_del = PacBank {};
    let _ = pac_bank_init(over_del, aff.len);
    var touched: u8[>..] = [];
    touched.resize(aff.len, 0);
    var reach_a = Pac {};
    var del_a = Pac {};
    var any_del = false;
    for i in 0..aff.len {
        let a = aff[i];
        pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + a, reach_a);
        pac_and(reach_a, d_cand, del_a);
        if !pac_is_empty(del_a) {
            pac_andnot(reach_a, del_a, reach_a);
            pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n * 2 + a, reach_a);
            pac_bank_store(over_del, i, del_a);
            touched[i] = 1;
            any_del = true;
        }
    }
    if !any_del {
        g.mut_count += 1;
        return true;
    }

    // Phase 2: Re-derive 1-step & surviving-fact alternative derivations for every over-deleted node.
    let dbase = n * 3;
    g.q.clear();
    var fwd_a = Pac {};
    var fwd_u32: u32[>..] = [];
    var rw = Pac {};
    var sup = Pac {};
    var od = Pac {};
    var re = Pac {};
    var da = Pac {};
    for i in 0..aff.len {
        if touched[i] == 0 { continue; }
        let a = aff[i];
        pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], a, fwd_a);
        pac_copy(sup, fwd_a);
        pac_to_u32s(fwd_a, fwd_u32);
        for wu in fwd_u32 {
            let w: i64 = wu;
            pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + w, rw);
            pac_or(sup, rw, sup);
        }
        pac_bank_load(over_del, i, od);
        pac_and(sup, od, re);
        if !pac_is_empty(re) {
            pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], n * 2 + a, reach_a);
            pac_or(reach_a, re, reach_a);
            pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, n * 2 + a, reach_a);
            pac_slab_load(g.inl[..], g.off[..], g.len[..], g.slab[..], dbase + a, da);
            pac_or(da, re, da);
            pac_slab_store(g.inl[..], g.off[..], g.len[..], g.slab, g.dead_len, dbase + a, da);
            if g.in_q[a] == 0 {
                g.in_q[a] = 1;
                g.q.push(a);
            }
        }
    }

    // Phase 3: Semi-Naive propagation of re-derived facts across `rev` to exact fixpoint.
    if g.q.len > 0 { dred_propagate_deltas(g); }
    g.mut_count += 1;
    return true;
}

// ---- Standalone Flat-`u32` `eqrel` Union-Find (`O(E * alpha(N))`, `4+1+4 B/node`) ----
root struct EqRel {
    n:        i64      = 0,
    clusters: i64      = 0,
    parent:   u32[>..] = [],
    rank:     u8[>..]  = [],
    min_id:   u32[>..] = [],
}

fn eqrel_init(uf: EqRel&, n: i64) -> bool {
    uf.n = 0;
    uf.clusters = 0;
    uf.parent.clear();
    uf.rank.clear();
    uf.min_id.clear();
    if n < 0 || n > 0x7FFFFFFF { return false; }
    uf.parent.resize(n, 0);
    uf.rank.resize(n, 0);
    uf.min_id.resize(n, 0);
    for i in 0..n {
        let u = i as! u32;
        uf.parent[i] = u;
        uf.min_id[i] = u;
    }
    uf.n = n;
    uf.clusters = n;
    return true;
}

fn eqrel_find(uf: EqRel&, x: u32) -> u32 {
    if x >= uf.n { return 0xFFFFFFFF; }
    var cur = x;
    while uf.parent[cur] != cur {
        let p = uf.parent[cur];
        uf.parent[cur] = uf.parent[p];
        cur = p;
    }
    return cur;
}

fn eqrel_union(uf: EqRel&, a: u32, b: u32) -> bool {
    let ra = eqrel_find(uf, a);
    let rb = eqrel_find(uf, b);
    if ra == 0xFFFFFFFF || rb == 0xFFFFFFFF || ra == rb { return false; }
    let mn = if uf.min_id[ra] < uf.min_id[rb] { uf.min_id[ra] } else { uf.min_id[rb] };
    if uf.rank[ra] < uf.rank[rb] {
        uf.parent[ra] = rb;
        uf.min_id[rb] = mn;
    } else if uf.rank[ra] > uf.rank[rb] {
        uf.parent[rb] = ra;
        uf.min_id[ra] = mn;
    } else {
        uf.parent[rb] = ra;
        uf.rank[ra] += 1;
        uf.min_id[ra] = mn;
    }
    uf.clusters -= 1;
    return true;
}

fn eqrel_same(uf: EqRel&, a: u32, b: u32) -> bool {
    let ra = eqrel_find(uf, a);
    let rb = eqrel_find(uf, b);
    return ra != 0xFFFFFFFF && ra == rb;
}

fn eqrel_min_root(uf: EqRel&, x: u32) -> u32 {
    let r = eqrel_find(uf, x);
    if r == 0xFFFFFFFF { return 0xFFFFFFFF; }
    return uf.min_id[r];
}

// ---- Monotonic Lattice / Semiring Semi-Naive Fixpoint (Fail-Closed Non-Monotone Rejection) ----
const LATTICE_MIN_ADD:            i64 = 1; // Tropical shortest-path: join=min, ext=+, requires finite w >= 0
const LATTICE_MAX_MIN:            i64 = 2; // Widest-path bottleneck: join=max, ext=min, requires finite w >= 0
const LATTICE_MAX_MUL:            i64 = 3; // Reliability product: join=max, ext=*, requires finite 0 <= w <= 1

const LATTICE_OK:                 i64 = 0;
const LATTICE_ERR_INVALID:        i64 = 1;
const LATTICE_ERR_NON_MONOTONE:   i64 = 2;
const LATTICE_ERR_NON_CONVERGENT: i64 = 3;

root struct LatticeResult {
    ok:       bool     = false,
    err_code: i64      = 0,
    iters:    i64      = 0,
    relaxed:  i64      = 0,
    reached:  u8[>..]  = [],
    vals:     f64[>..] = [],
}

pure inline fn lattice_is_finite(x: f64) -> bool {
    return x == x && (x - x) == 0.0;
}

// Semi-Naive monotonic lattice fixpoint over CSR graph `g` with edge weights `weights`.
// Strictly rejects non-monotone weights (NaN/Inf, negative `MIN_ADD`/`MAX_MIN`, `w > 1` on `MAX_MUL`).
fn lattice_semiring_fixpoint(
    kind: i64, g: const csr::CsrSlice<u32>&, weights: const f64[:],
    src: i64, max_iters: i64, out: LatticeResult&
) -> bool {
    out.ok = false;
    out.err_code = LATTICE_ERR_INVALID;
    out.iters = 0;
    out.relaxed = 0;
    out.reached.clear();
    out.vals.clear();
    let n = csr::slice_len(g);
    if (kind != LATTICE_MIN_ADD && kind != LATTICE_MAX_MIN && kind != LATTICE_MAX_MUL) ||
       n <= 0 || src < 0 || src >= n || max_iters <= 0 || weights.len != g.data.len {
        return false;
    }

    var max_w: f64 = 0.0;
    for w in weights {
        if !lattice_is_finite(w) {
            out.err_code = LATTICE_ERR_NON_MONOTONE;
            return false;
        }
        if kind == LATTICE_MIN_ADD || kind == LATTICE_MAX_MIN {
            if w < 0.0 {
                out.err_code = LATTICE_ERR_NON_MONOTONE;
                return false;
            }
            if w > max_w { max_w = w; }
        } else {
            if w < 0.0 || w > 1.0 {
                out.err_code = LATTICE_ERR_NON_MONOTONE;
                return false;
            }
        }
    }

    out.reached.resize(n, 0);
    out.vals.resize(n, 0.0);
    out.reached[src] = 1;
    if kind == LATTICE_MIN_ADD {
        out.vals[src] = 0.0;
    } else if kind == LATTICE_MAX_MIN {
        out.vals[src] = max_w;
    } else {
        out.vals[src] = 1.0;
    }

    var cur_q: i64[>..] = [];
    var nxt_q: i64[>..] = [];
    var in_nxt: u8[>..] = [];
    in_nxt.resize(n, 0);
    cur_q.push(src);

    let nu = n as! u32;
    var iter: i64 = 0;
    while cur_q.len > 0 {
        if iter >= max_iters {
            out.iters = iter;
            out.err_code = LATTICE_ERR_NON_CONVERGENT;
            return false;
        }
        iter += 1;
        nxt_q.clear();
        for u in cur_q {
            let vu = out.vals[u];
            let lo = g.offs[u] as i64;
            let hi = g.offs[u + 1] as i64;
            for ei in lo..hi {
                let dv = g.data[ei];
                if dv >= nu { continue; }
                let v = dv as i64;
                let w = weights[ei];
                let cand = if kind == LATTICE_MIN_ADD {
                    vu + w
                } else if kind == LATTICE_MAX_MIN {
                    if vu < w { vu } else { w }
                } else {
                    vu * w
                };
                if !lattice_is_finite(cand) {
                    out.iters = iter;
                    out.err_code = LATTICE_ERR_NON_MONOTONE;
                    return false;
                }
                let better = if out.reached[v] == 0 {
                    true
                } else if kind == LATTICE_MIN_ADD {
                    cand < out.vals[v]
                } else {
                    cand > out.vals[v]
                };
                if better {
                    out.reached[v] = 1;
                    out.vals[v] = cand;
                    out.relaxed += 1;
                    if in_nxt[v] == 0 {
                        in_nxt[v] = 1;
                        nxt_q.push(v);
                    }
                }
            }
        }
        cur_q.clear();
        for v in nxt_q {
            in_nxt[v] = 0;
            cur_q.push(v);
        }
    }

    out.iters = iter;
    out.ok = true;
    out.err_code = LATTICE_OK;
    return true;
}
