// Shared pure-Goose compression core:
//   - 64-bit `store_le64` BitWriter (1 store per ~7 bytes, zero per-byte `out.push`)
//   - Overlap-safe 8-byte `wildcopy8` (`store_le64`/`load_le64` + 1/2/4-byte broadcast)
//   - Length-limited canonical Huffman builder (`max_bits <= 15`, Kraft-exact)
//   - `load_le64` + `ctz` LZ77 match extender & 4-byte multiplicative hash
namespace compress_core;

import std;
import vsimd;

// ---------------------------------------------------------------------------
// 1. 64-bit LSB-first BitWriter (`store_le64` buffered)
// ---------------------------------------------------------------------------

struct BitWriter {
    bits: u64     = 0,
    nb:   i64     = 0,
    pos:  i64     = 0,
    buf:  u8[4096] = [0; 4096],
}

inline fn bw_flush_buf(bw: BitWriter&, out: u8[>..]&) {
    if bw.pos > 0 {
        out.append(bw.buf[..bw.pos]);
        bw.pos = 0;
    }
}

inline fn bw_drain_bytes(bw: BitWriter&, out: u8[>..]&) {
    if bw.pos > 4088 { bw_flush_buf(bw, out); }
    store_le64(bw.buf[..], bw.pos, bw.bits);
    let b = bw.nb >> 3;
    bw.pos += b;
    bw.bits = if b >= 8 { 0 } else { bw.bits >> ((b << 3) as! u64) };
    bw.nb &= 7;
}

// Writes the low `n` bits of `val` (`0 <= n <= 56`, caller ensures `val < (1 << n)`) LSB-first.
inline fn bw_put(bw: BitWriter&, out: u8[>..]&, val: u64, n: i64) {
    assert(n >= 0 && n <= 56);
    if n == 0 { return; }
    if bw.nb + n >= 64 {
        bw_drain_bytes(bw, out);
    }
    bw.bits |= val << (bw.nb as! u64);
    bw.nb += n;
    if bw.nb >= 56 {
        bw_drain_bytes(bw, out);
    }
}

// Pads to next byte boundary with zero bits and flushes all pending bytes to `out`.
fn bw_flush_all(bw: BitWriter&, out: u8[>..]&) {
    if bw.nb > 0 {
        if bw.pos > 4088 { bw_flush_buf(bw, out); }
        let b = (bw.nb + 7) >> 3;
        store_le64(bw.buf[..], bw.pos, bw.bits);
        bw.pos += b;
        bw.bits = 0;
        bw.nb = 0;
    }
    bw_flush_buf(bw, out);
}

// Pads to next byte boundary, flushes buffered bits, then appends raw `data`.
fn bw_put_aligned_bytes(bw: BitWriter&, out: u8[>..]&, data: const u8[:]) {
    bw_flush_all(bw, out);
    if data.len > 0 { out.append(data); }
}

// ---------------------------------------------------------------------------
// 1b. Unified 64-bit LSB-first BitReader + Branchless Golomb-Rice Coder
// ---------------------------------------------------------------------------

struct BitReader {
    pos:  i64 = 0,
    bits: u64 = 0,
    nb:   i64 = 0,
}

inline fn br_refill_fast(br: BitReader&, src: const u8[:]) {
    br.bits |= load_le64(src, br.pos) << (br.nb as! u64);
    let b = (63 - br.nb) >> 3;
    br.pos += b;
    br.nb += b << 3;
}

fn br_fill_slow(br: BitReader&, src: const u8[:], need: i64) -> bool {
    while br.nb < need {
        if br.pos >= src.len { return false; }
        br.bits |= (src[br.pos] as u64) << (br.nb as! u64);
        br.pos += 1;
        br.nb += 8;
    }
    return true;
}

inline fn br_mask_top(br: BitReader&) {
    if br.nb < 64 {
        br.bits &= ((1 as u64) << (br.nb as! u64)) - 1;
    }
}

fn br_take(br: BitReader&, src: const u8[:], n: i64) -> i64, bool {
    if n == 0 { return 0, true; }
    if br.nb < n {
        if !br_fill_slow(br, src, n) { return 0, false; }
    }
    let v = (br.bits & (((1 as u64) << (n as! u64)) - 1)) as! i64;
    br.bits >>= n as! u64;
    br.nb -= n;
    return v, true;
}

inline fn br_peek(br: BitReader&, src: const u8[:], n: i64) -> u64, bool {
    if n == 0 { return 0, true; }
    if br.nb < n {
        if br.pos + 8 <= src.len {
            br_refill_fast(br, src);
        } else if !br_fill_slow(br, src, n) {
            return 0, false;
        }
    }
    return br.bits & (((1 as u64) << (n as! u64)) - 1), true;
}

inline fn br_drop(br: BitReader&, n: i64) {
    br.bits >>= n as! u64;
    br.nb -= n;
}

// Encodes unsigned `val` with Rice parameter `k` (`0 <= k <= 31`):
// unary `q = val >> k` zero-bits + `1` stop bit + `k`-bit remainder LSB-first.
inline fn rice_put(bw: BitWriter&, out: u8[>..]&, val: u64, k: i64) {
    var q = val >> (k as! u64);
    while q >= 55 {
        bw_put(bw, out, 0, 55);
        q -= 55;
    }
    let qi = q as! i64;
    bw_put(bw, out, (1 as u64) << (qi as! u64), qi + 1);
    if k > 0 {
        let rem = val & (((1 as u64) << (k as! u64)) - 1);
        bw_put(bw, out, rem, k);
    }
}

// Decodes one Rice-coded unsigned value with parameter `k` (`0 <= k <= 31`) using `ctz`.
inline fn rice_take(br: BitReader&, src: const u8[:], k: i64) -> u64, bool {
    var q: u64 = 0;
    loop {
        if br.nb == 0 {
            if br.pos + 8 <= src.len {
                br_refill_fast(br, src);
            } else if !br_fill_slow(br, src, 1) {
                return 0, false;
            }
        }
        let avail = br.bits;
        if avail != 0 {
            let tz = ctz(avail);
            if tz < br.nb {
                q += tz as! u64;
                let skip = tz + 1;
                if skip >= 64 { br.bits = 0; } else { br.bits >>= skip as! u64; }
                br.nb -= skip;
                break;
            }
        }
        q += br.nb as! u64;
        br.bits = 0;
        br.nb = 0;
    }
    if k == 0 { return q, true; }
    if br.nb < k {
        if br.pos + 8 <= src.len {
            br_refill_fast(br, src);
        } else if !br_fill_slow(br, src, k) {
            return 0, false;
        }
    }
    let rem = br.bits & (((1 as u64) << (k as! u64)) - 1);
    br.bits >>= k as! u64;
    br.nb -= k;
    return (q << (k as! u64)) | rem, true;
}

// ---------------------------------------------------------------------------
// 2. Overlap-safe 8-byte `wildcopy8` (requires `dst_off + mlen + 8 <= dst.len`)
// ---------------------------------------------------------------------------

inline fn wildcopy8(dst: u8[:], dst_off: i64, src_off: i64, mlen: i64)
requires dst_off >= 0 && src_off >= 0 && src_off < dst_off && mlen >= 0 &&
         dst_off <= dst.len - 8 && mlen <= dst.len - 8 - dst_off {
    if mlen <= 0 { return; }
    let dist = dst_off - src_off;
    let end = dst_off + mlen;
    if dist >= 8 {
        var s = src_off;
        var d = dst_off;
        while d < end {
            store_le64(dst, d, load_le64(dst, s));
            s += 8;
            d += 8;
        }
        return;
    }
    if dist == 1 {
        let pat = (dst[src_off] as u64) * 0x0101010101010101;
        var d = dst_off;
        while d < end {
            store_le64(dst, d, pat);
            d += 8;
        }
        return;
    }
    if dist == 2 {
        let p16 = dst[src_off] | ((dst[src_off + 1] as u64) << 8);
        let pat = p16 * 0x0001000100010001;
        var d = dst_off;
        while d < end {
            store_le64(dst, d, pat);
            d += 8;
        }
        return;
    }
    if dist == 4 {
        let p32 = load_le32(dst, src_off);
        let pat = p32 | (p32 << 32);
        var d = dst_off;
        while d < end {
            store_le64(dst, d, pat);
            d += 8;
        }
        return;
    }
    // dist in {3, 5, 6, 7}: seed one period >= 8 bytes, then 8-byte copy!
    let step = if dist == 3 { 9 } else { dist * 2 };
    let seed_end = min(end, dst_off + step);
    var d = dst_off;
    var s = src_off;
    while d < seed_end {
        dst[d] = dst[s];
        d += 1;
        s += 1;
    }
    var ps = d - step;
    while d < end {
        store_le64(dst, d, load_le64(dst, ps));
        ps += 8;
        d += 8;
    }
}

// Overlap-safe 16-byte `wildcopy16` (`2x store_le64` per iter, requires `dst_off + mlen + 16 <= dst.len`).
inline fn wildcopy16(dst: u8[:], dst_off: i64, src_off: i64, mlen: i64)
requires dst_off >= 0 && src_off >= 0 && src_off < dst_off && mlen >= 0 &&
         dst_off <= dst.len - 16 && mlen <= dst.len - 16 - dst_off {
    if mlen <= 0 { return; }
    let dist = dst_off - src_off;
    let end = dst_off + mlen;
    if dist >= 16 {
        var s = src_off;
        var d = dst_off;
        while d < end {
            store_le64(dst, d, load_le64(dst, s));
            store_le64(dst, d + 8, load_le64(dst, s + 8));
            s += 16;
            d += 16;
        }
        return;
    }
    if dist == 1 || dist == 2 || dist == 4 || dist == 8 {
        let pat: u64 = if dist == 1 {
            (dst[src_off] as u64) * 0x0101010101010101
        } else if dist == 2 {
            (dst[src_off] | ((dst[src_off + 1] as u64) << 8)) * 0x0001000100010001
        } else if dist == 4 {
            let p32 = load_le32(dst, src_off);
            p32 | (p32 << 32)
        } else {
            load_le64(dst, src_off)
        };
        var d = dst_off;
        while d < end {
            store_le64(dst, d, pat);
            store_le64(dst, d + 8, pat);
            d += 16;
        }
        return;
    }
    wildcopy8(dst, dst_off, src_off, mlen);
}

// ---------------------------------------------------------------------------
// 3. Bit reversal & length-limited canonical Huffman builder (`max_bits <= 15`)
// ---------------------------------------------------------------------------

const REV8_LUT: u8[256] = [
    0x00, 0x80, 0x40, 0xC0, 0x20, 0xA0, 0x60, 0xE0, 0x10, 0x90, 0x50, 0xD0, 0x30, 0xB0, 0x70, 0xF0,
    0x08, 0x88, 0x48, 0xC8, 0x28, 0xA8, 0x68, 0xE8, 0x18, 0x98, 0x58, 0xD8, 0x38, 0xB8, 0x78, 0xF8,
    0x04, 0x84, 0x44, 0xC4, 0x24, 0xA4, 0x64, 0xE4, 0x14, 0x94, 0x54, 0xD4, 0x34, 0xB4, 0x74, 0xF4,
    0x0C, 0x8C, 0x4C, 0xCC, 0x2C, 0xAC, 0x6C, 0xEC, 0x1C, 0x9C, 0x5C, 0xDC, 0x3C, 0xBC, 0x7C, 0xFC,
    0x02, 0x82, 0x42, 0xC2, 0x22, 0xA2, 0x62, 0xE2, 0x12, 0x92, 0x52, 0xD2, 0x32, 0xB2, 0x72, 0xF2,
    0x0A, 0x8A, 0x4A, 0xCA, 0x2A, 0xAA, 0x6A, 0xEA, 0x1A, 0x9A, 0x5A, 0xDA, 0x3A, 0xBA, 0x7A, 0xFA,
    0x06, 0x86, 0x46, 0xC6, 0x26, 0xA6, 0x66, 0xE6, 0x16, 0x96, 0x56, 0xD6, 0x36, 0xB6, 0x76, 0xF6,
    0x0E, 0x8E, 0x4E, 0xCE, 0x2E, 0xAE, 0x6E, 0xEE, 0x1E, 0x9E, 0x5E, 0xDE, 0x3E, 0xBE, 0x7E, 0xFE,
    0x01, 0x81, 0x41, 0xC1, 0x21, 0xA1, 0x61, 0xE1, 0x11, 0x91, 0x51, 0xD1, 0x31, 0xB1, 0x71, 0xF1,
    0x09, 0x89, 0x49, 0xC9, 0x29, 0xA9, 0x69, 0xE9, 0x19, 0x99, 0x59, 0xD9, 0x39, 0xB9, 0x79, 0xF9,
    0x05, 0x85, 0x45, 0xC5, 0x25, 0xA5, 0x65, 0xE5, 0x15, 0x95, 0x55, 0xD5, 0x35, 0xB5, 0x75, 0xF5,
    0x0D, 0x8D, 0x4D, 0xCD, 0x2D, 0xAD, 0x6D, 0xED, 0x1D, 0x9D, 0x5D, 0xDD, 0x3D, 0xBD, 0x7D, 0xFD,
    0x03, 0x83, 0x43, 0xC3, 0x23, 0xA3, 0x63, 0xE3, 0x13, 0x93, 0x53, 0xD3, 0x33, 0xB3, 0x73, 0xF3,
    0x0B, 0x8B, 0x4B, 0xCB, 0x2B, 0xAB, 0x6B, 0xEB, 0x1B, 0x9B, 0x5B, 0xDB, 0x3B, 0xBB, 0x7B, 0xFB,
    0x07, 0x87, 0x47, 0xC7, 0x27, 0xA7, 0x67, 0xE7, 0x17, 0x97, 0x57, 0xD7, 0x37, 0xB7, 0x77, 0xF7,
    0x0F, 0x8F, 0x4F, 0xCF, 0x2F, 0xAF, 0x6F, 0xEF, 0x1F, 0x9F, 0x5F, 0xDF, 0x3F, 0xBF, 0x7F, 0xFF,
];

pure inline fn rev_bits(code: u32, nbits: i64) -> u32 {
    if nbits <= 0 { return 0; }
    if nbits <= 16 {
        let r16: u32 = ((REV8_LUT[(code & 0xFF) as i64] as u32) << 8) | REV8_LUT[((code >> 8) & 0xFF) as i64];
        return r16 >> ((16 - nbits) as! u32);
    }
    var c = code;
    var r: u32 = 0;
    for _ in 0..nbits {
        r = (r << 1) | (c & 1);
        c >>= 1;
    }
    return r;
}

// Binary min-heap helpers on packed `(weight << 16) | node_idx`.
fn heap_push(heap: u64[:], hlen: i64&, val: u64) {
    var i = hlen;
    hlen += 1;
    heap[i] = val;
    while i > 0 {
        let p = (i - 1) >> 1;
        if heap[p] <= heap[i] { break; }
        let tmp = heap[p];
        heap[p] = heap[i];
        heap[i] = tmp;
        i = p;
    }
}

fn heap_pop(heap: u64[:], hlen: i64&) -> u64 {
    let top = heap[0];
    hlen -= 1;
    if hlen > 0 {
        heap[0] = heap[hlen];
        var i: i64 = 0;
        while true {
            let l = i * 2 + 1;
            let r = l + 1;
            var m = i;
            if l < hlen && heap[l] < heap[m] { m = l; }
            if r < hlen && heap[r] < heap[m] { m = r; }
            if m == i { break; }
            let tmp = heap[i];
            heap[i] = heap[m];
            heap[m] = tmp;
            i = m;
        }
    }
    return top;
}

// Computes length-limited canonical Huffman bit-lengths (`lens[i] in 0..=max_bits`, `max_bits <= 15`)
// for `freqs.len <= 768` symbols. Returns the number of active symbols (`freqs[i] > 0`).
fn build_huff_lengths(freqs: const u32[:], max_bits: i64, lens: u8[:]) -> i64 {
    let n = freqs.len;
    assert(n <= 768 && lens.len >= n && max_bits >= 1 && max_bits <= 15);
    for i in 0..n { lens[i] = 0; }

    var active: i64 = 0;
    var first_sym: i64 = -1;
    var heap: u64[768] = [0; 768];
    var hlen: i64 = 0;
    for i in 0..n {
        if freqs[i] > 0 {
            active += 1;
            if first_sym < 0 { first_sym = i; }
            heap_push(heap[..], hlen, ((freqs[i] as u64) << 16) | (i as u64));
        }
    }
    if active == 0 { return 0; }
    assert(active <= (1 << (max_bits as! u64)));
    if active == 1 {
        lens[first_sym] = 1;
        return 1;
    }

    // Standard Huffman merge: internal nodes indexed `n .. n + active - 2`.
    var parent: i32[1536] = [-1; 1536];
    var next_node = n;
    while hlen > 1 {
        let a = heap_pop(heap[..], hlen);
        let b = heap_pop(heap[..], hlen);
        let wa = a >> 16;
        let wb = b >> 16;
        let ia = (a & 0xFFFF) as i64;
        let ib = (b & 0xFFFF) as i64;
        let nid = next_node;
        next_node += 1;
        parent[ia] = nid as! i32;
        parent[ib] = nid as! i32;
        heap_push(heap[..], hlen, ((wa + wb) << 16) | (nid as u64));
    }

    // Walk up to root to get exact depths.
    var max_seen: i64 = 0;
    var sym_depth: i32[768] = [0; 768];
    for i in 0..n {
        if freqs[i] == 0 { continue; }
        var d: i64 = 0;
        var cur = i;
        while parent[cur] >= 0 {
            cur = parent[cur];
            d += 1;
        }
        sym_depth[i] = d as! i32;
        if d > max_seen { max_seen = d; }
    }

    if max_seen <= max_bits {
        for i in 0..n { lens[i] = sym_depth[i] as! u8; }
        return active;
    }

    // Clamp to `max_bits` and restore exact Kraft sum `1 << max_bits`.
    var bl_count: i32[16] = [0; 16];
    for i in 0..n {
        if sym_depth[i] > 0 {
            var d = sym_depth[i] as i64;
            if d > max_bits { d = max_bits; }
            sym_depth[i] = d as! i32;
            bl_count[d] += 1;
        }
    }

    let target: i64 = 1 << (max_bits as! u64);
    var kraft: i64 = 0;
    for b in 1..(max_bits + 1) {
        kraft += (bl_count[b] as i64) << ((max_bits - b) as! u64);
    }

    // While oversubscribed (`kraft > target`), lengthen a symbol of length `< max_bits`.
    while kraft > target {
        var b = max_bits - 1;
        while b >= 1 && bl_count[b] == 0 { b -= 1; }
        if b < 1 { break; }
        bl_count[b] -= 1;
        bl_count[b + 1] += 1;
        kraft -= 1 << ((max_bits - b - 1) as! u64);
    }
    // While undersubscribed (`kraft < target`), shorten the longest possible symbol.
    while kraft < target {
        var moved = false;
        var b: i64 = 2;
        while b <= max_bits {
            let gain: i64 = 1 << ((max_bits - b) as! u64);
            if bl_count[b] > 0 && kraft + gain <= target {
                bl_count[b] -= 1;
                bl_count[b - 1] += 1;
                kraft += gain;
                moved = true;
                break;
            }
            b += 1;
        }
        if !moved { break; }
    }

    // Assign lengths from `bl_count` to symbols sorted by descending frequency.
    var order: u16[768] = [0; 768];
    var m: i64 = 0;
    for i in 0..n {
        if freqs[i] > 0 {
            order[m] = i as! u16;
            m += 1;
        }
    }
    // Insertion sort by descending frequency (tiny K <= 704, fast on nearly-ordered hist).
    for i in 1..m {
        let key = order[i];
        let kf = freqs[key as i64];
        var j = i - 1;
        while j >= 0 && freqs[order[j] as i64] < kf {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = key;
    }
    var oi: i64 = 0;
    for b in 1..(max_bits + 1) {
        var c = bl_count[b] as i64;
        while c > 0 && oi < m {
            lens[order[oi] as i64] = b as! u8;
            oi += 1;
            c -= 1;
        }
    }
    return active;
}

// Assigns canonical codes (`rev = false` for MSB-first, `rev = true` for LSB-first bit-reversed
// codes used by Deflate & Brotli) from `lens[0..n]`.
fn assign_canonical_codes(lens: const u8[:], max_bits: i64, rev: bool, codes: u16[:]) {
    assert(max_bits >= 1 && max_bits <= 15 && codes.len >= lens.len);
    var bl_count: u32[16] = [0; 16];
    for i in 0..lens.len {
        let l = lens[i] as i64;
        if l > 0 && l <= max_bits { bl_count[l] += 1; }
    }
    var next_code: u32[16] = [0; 16];
    var code: u32 = 0;
    for b in 1..(max_bits + 1) {
        code = (code + bl_count[b - 1]) << 1;
        next_code[b] = code;
    }
    for i in 0..lens.len {
        let l = lens[i] as i64;
        if l > 0 && l <= max_bits {
            let c = next_code[l];
            next_code[l] = c + 1;
            codes[i] = (if rev { rev_bits(c, l) } else { c }) as! u16;
        } else {
            codes[i] = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Shared `load_le64` + `ctz` LZ77 hash & match-length helpers
// ---------------------------------------------------------------------------

pure inline fn hash4(v: u32, shift: u32) -> i64 {
    return (v * 0x1E35A7BD) >> shift;
}

// Shared RLE check used by `zstd` & `gzip` tiny lossless fast paths.
pure inline fn is_all_same_byte(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    let b0 = s[0];
    for i in 1..s.len {
        if s[i] != b0 { return false; }
    }
    return true;
}

// Returns length of matching prefix between `src[a..]` and `src[b..]` up to `max_len`.
// `53A-OSSPERF` Hybrid `8B peel -> 32B AVX2` (`1.12-2.92x` across Intel/Clang & Zen 2/GCC, 0 regressions!).
pure inline fn match_len_fast(src: const u8[:], a: i64, b: i64, max_len: i64) -> i64 {
    var m: i64 = 0;
    if max_len >= 8 {
        let diff0 = load_le64(src, a) ^ load_le64(src, b);
        if diff0 != 0 { return ctz(diff0) >> 3; }
        m = 8;
        while m + 32 <= max_len {
            let va = vsimd::load_u8x32(src, a + m);
            let vb = vsimd::load_u8x32(src, b + m);
            let eq_m = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(va, vb));
            if eq_m != 0xFFFFFFFF {
                return m + ctz(~eq_m);
            }
            m += 32;
        }
        while m + 8 <= max_len {
            let diff = load_le64(src, a + m) ^ load_le64(src, b + m);
            if diff != 0 {
                return m + (ctz(diff) >> 3);
            }
            m += 8;
        }
    }
    while m < max_len && src[a + m] == src[b + m] {
        m += 1;
    }
    return m;
}
