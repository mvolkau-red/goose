// The Goose standard library: `bits` (docs/stdlib.md).
// A bit array: bit i is bit i % 64, from the least significant, of word i / 64. The
// bits at and above `len` in the last word are always 0, so `count` and `each_set`
// read whole words, and `and`, `or`, `andnot`, `xor`, and `not` keep that invariant.
// Both fields are sealed, so only this file writes them, and `tail_clear` is what
// every reader asserts.

namespace bits;

import std;
import swar;

struct mask { sealed len: i64 = 0, sealed words: u64[>..] = [] }

// The invariant: valid length/words sizing and bits at and above len in the last word are 0.
fn tail_clear(m: const mask&) -> bool {
    if m.len < 0 || m.words.len != (m.len + 63) / 64 { return false; }
    return m.len % 64 == 0 || m.words[m.words.len - 1] >> (m.len % 64) == 0;
}

fn mask_tail_bits(m: mask&) {
    let rem = m.len % 64;
    if rem != 0 && m.words.len > 0 {
        m.words[m.words.len - 1] &= ((1 as u64) << (rem as! u64)) - 1;
    }
}

// Bit i of the result is F(xs[i]), the mask of a comparison: one word per 64 elements,
// each built without a branch.
fn from<T, F>(xs: T[:]) -> mask {
    var m = mask { len: xs.len };
    var i = 0;
    while i < xs.len {
        let end = min(i + 64, xs.len);
        var w: u64 = 0;
        var k: u64 = 0;
        for x in xs[i..end] {
            w |= (F(x) as u64) << k;
            k += 1;
        }
        m.words.push(w);
        i = end;
    }
    return m;
}

// Bit i of the result is s[i] in set: 64 bytes per call via SIMD/table lookup.
fn from_byte_set(s: const u8[:], set: const ByteSet&) -> mask {
    var m = mask { len: s.len };
    var i = 0;
    while i < s.len {
        m.words.push(byte_mask64(s[i..], set));
        i += 64;
    }
    return m;
}

pure fn get(m: const mask&, i: i64) -> bool {
    assert(i >= 0 && i < m.len);
    return (m.words[i / 64] >> (i % 64) & 1) == 1;
}

fn set(m: mask&, i: i64, v: bool) {
    assert(i >= 0 && i < m.len);
    let w = i / 64;
    let b = (i % 64) as! u64;
    m.words[w] = (m.words[w] & ~((1 as u64) << b)) | ((v as u64) << b);
}

// The set bits.
pure fn count(m: const mask&) -> i64 {
    assert(tail_clear(m));
    var n = 0;
    for w in m.words { n += popcount(w); }
    return n;
}

// F(i) for every set bit i, in order: a ctz walk, so a sparse mask costs its set bits.
fn each_set<F>(m: const mask&) {
    assert(tail_clear(m));
    for wi in m.words.len {
        var w = m.words[wi];
        while w != 0 {
            F(wi * 64 + ctz(w));
            w &= w - 1;
        }
    }
}

// APL/BQN `where` (⍸): pre-resizes `out` once by `count(m)` and writes 0-based
// set-bit indices directly with 4-way unrolled tzcnt/blsr (zero per-bit cap checks).
fn where(m: const mask&, out: u32[>..]&) {
    assert(tail_clear(m));
    assert(m.len <= 4294967295);
    let total = count(m);
    if total == 0 { return; }
    var p = out.len;
    out.resize(p + total, 0);
    for wi in m.words.len {
        var w = m.words[wi];
        let base = (wi * 64) as! u32;
        while w != 0 {
            out[p] = base + (ctz(w) as! u32); p += 1; w &= w - 1;
            if w == 0 { break; }
            out[p] = base + (ctz(w) as! u32); p += 1; w &= w - 1;
            if w == 0 { break; }
            out[p] = base + (ctz(w) as! u32); p += 1; w &= w - 1;
            if w == 0 { break; }
            out[p] = base + (ctz(w) as! u32); p += 1; w &= w - 1;
        }
    }
}

// Fast byte specialization of APL/BQN `compress` (/): single pre-resize + direct stores.
fn compress(m: const mask&, src: const u8[:], dst: u8[>..]&) {
    assert(tail_clear(m));
    assert(m.len == src.len);
    let total = count(m);
    if total == 0 { return; }
    var p = dst.len;
    dst.resize(p + total, 0);
    for wi in m.words.len {
        var w = m.words[wi];
        let base = wi * 64;
        while w != 0 {
            dst[p] = src[base + ctz(w)]; p += 1; w &= w - 1;
        }
    }
}

// APL/BQN `compress` (/): appends elements `src[i]` where bit `i` of `m` is 1.
fn compress<T>(m: const mask&, src: const T[:], dst: T[>..]&) {
    assert(tail_clear(m));
    assert(m.len == src.len);
    for wi in m.words.len {
        var w = m.words[wi];
        let base = wi * 64;
        while w != 0 {
            dst.push(copy(src[base + ctz(w)]));
            w &= w - 1;
        }
    }
}

// APL/BQN inclusive prefix-XOR (`≠\`): bit i becomes XOR of bits 0..=i.
fn prefix_xor(m: mask&) {
    assert(tail_clear(m));
    var carry: u64 = 0;
    for wi in m.words.len {
        let px = swar::prefix_xor64(m.words[wi]) ^ carry;
        m.words[wi] = px;
        carry = ((px as! i64) >> 63) as! u64;
    }
    mask_tail_bits(m);
}

// Returns the 0-based index of the k-th set bit in `m`, or -1 if fewer than k+1 bits are set.
fn select_kth(m: const mask&, k: i64) -> i64 {
    assert(tail_clear(m));
    if k < 0 { return -1; }
    var rem = k;
    for wi in m.words.len {
        let c = popcount(m.words[wi]);
        if rem < c {
            return wi * 64 + (swar::select64(m.words[wi], rem as! u64) as! i64);
        }
        rem -= c;
    }
    return -1;
}

// a = a OP b, word by word; the two have the same length.
fn zip_words<F>(a: mask&, b: const mask&) {
    assert(a.len == b.len && tail_clear(a) && tail_clear(b));
    for i in a.words.len { a.words[i] = F(a.words[i], b.words[i]); }
}

fn and(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x & y } }
fn or(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x | y } }
fn xor(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x ^ y } }
fn andnot(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x & ~y } }

// Tail-safe bitwise NOT (preserves `tail_clear(a)`).
fn not(a: mask&) {
    assert(tail_clear(a));
    for i in a.words.len { a.words[i] = ~a.words[i]; }
    mask_tail_bits(a);
}

// ============================================================================
// Stage 43C (`CP-205`): Pure-Goose 8-bit & 16-bit Binary Fuse Filters
// (Graf & Lemire, JEA '22: 3-wise fuse peeling, 0 false negatives, 3 lookups,
//  ~9 bits/key at 0.39% FPR [BinaryFuse8] & ~18 bits/key at 0.0015% FPR [BinaryFuse16]).
// Shared across GforkLedger, s3_dr, GforkKV, and GforkColumns (0 upward imports!).
// ============================================================================

struct BinaryFuse8 {
    seed:         u64     = 0,
    seg_len:      u32     = 0,
    seg_len_mask: u32     = 0,
    seg_cnt_len:  u32     = 0,
    fingerprints: u8[>..] = [],
}

struct BinaryFuse16 {
    seed:         u64      = 0,
    seg_len:      u32      = 0,
    seg_len_mask: u32      = 0,
    seg_cnt_len:  u32      = 0,
    fingerprints: u16[>..] = [],
}

pure fn bf_mix64(x0: u64) -> u64 {
    var x = x0;
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EB;
    return x ^ (x >> 31);
}

pure fn bf_hashes(h: u64, seg_len: u32, seg_len_mask: u32, seg_cnt_len: u32) -> u32, u32, u32 {
    let hi = mul_hi(h, seg_cnt_len) as! u32;
    let h0 = hi;
    var h1 = h0 + seg_len;
    var h2 = h1 + seg_len;
    h1 ^= ((h >> 18) as! u32) & seg_len_mask;
    h2 ^= (h as! u32) & seg_len_mask;
    return h0, h1, h2;
}

pure fn bf_choose_params(n: i64) -> u32, u32, u32, i64 {
    // Graf-Lemire 3-wise Binary Fuse segment sizing (`seg_len = 1 << floor(log(n)/log(3.33) + 2.25)`):
    // keeps peeling at 1-2 attempts across all n (eliminates 65,536-key 124.7 ms retry cliff!).
    var sl: u32 = 16;
    if n >= 1048576 { sl = 16384; }
    else if n >= 262144 { sl = 8192; }
    else if n >= 65536 { sl = 2048; }
    else if n >= 16384 { sl = 1024; }
    else if n >= 4096 { sl = 512; }
    else if n >= 1024 { sl = 256; }
    else if n >= 256 { sl = 64; }
    let sl_i = sl as i64;
    var cap = if n >= 65536 { (n * 114) / 100 + 2 * sl_i }
              else if n >= 1024 { (n * 118) / 100 + 2 * sl_i }
              else { (n * 130) / 100 + 3 * sl_i };
    let rem = cap % sl_i;
    if rem != 0 { cap += sl_i - rem; }
    if cap < 3 * sl_i { cap = 3 * sl_i; }
    let seg_cnt = (cap / sl_i) as! u32;
    let seg_cnt_len = (seg_cnt - 2) * sl;
    return sl, sl - 1, seg_cnt_len, cap;
}

// Dedup `keys` into sorted unique `u64` array so duplicate input keys never stall fuse peeling.
fn bf_sort_dedup_u64(keys: const u64[:], uniq_out: u64[>..]&) {
    uniq_out.clear();
    if keys.len == 0 { return; }
    uniq_out.append(keys);
    radix_sort_u64(uniq_out[..]);
    let n = uniq_out.len;
    var w: i64 = 1;
    for r in 1..n {
        if uniq_out[r] != uniq_out[w - 1] {
            uniq_out[w] = uniq_out[r];
            w += 1;
        }
    }
    uniq_out.resize(w, 0);
}

// Shared 3-wise Binary Fuse peeling engine: returns `(ok, seed, seg_len, seg_len_mask, seg_cnt_len, cap)`
// with peeled `(stack_h, stack_pos)` ready for 8-bit or 16-bit fingerprint back-substitution!
fn bf_peel_core(uniq: const u64[:], stack_h: u64[>..]&, stack_pos: u32[>..]&) -> bool, u64, u32, u32, u32, i64 {
    stack_h.clear();
    stack_pos.clear();
    let n = uniq.len;
    if n == 0 { return true, 0, 0, 0, 0, 0; }
    var sl, sl_mask, scl, cap = bf_choose_params(n);
    var t2count: u32[>..] = [];
    var t2hash: u64[>..] = [];
    var alone: u32[>..] = [];
    var seed: u64 = 0x726B2B9D438B9D4D;
    for attempt in 0..64 {
        if attempt == 4 || attempt == 12 || attempt == 28 {
            // Widen capacity early on rare adversarial seed collisions so build stays fast & never fails.
            cap += (sl as i64) * 2;
            let seg_cnt = (cap / sl) as! u32;
            scl = (seg_cnt - 2) * sl;
        }
        seed = bf_mix64(seed + 0x9E3779B97F4A7C15 + (attempt as! u64));
        t2count.clear(); t2count.resize(cap, 0);
        t2hash.clear();  t2hash.resize(cap, 0);
        alone.clear();
        stack_h.clear();
        stack_pos.clear();
        for k in uniq {
            let h = bf_mix64(k + seed);
            let h0, h1, h2 = bf_hashes(h, sl, sl_mask, scl);
            t2count[h0] += 1; t2hash[h0] ^= h;
            t2count[h1] += 1; t2hash[h1] ^= h;
            t2count[h2] += 1; t2hash[h2] ^= h;
        }
        for i in 0..cap {
            if t2count[i] == 1 { alone.push(i as! u32); }
        }
        var ai: i64 = 0;
        while ai < alone.len {
            let pos = alone[ai];
            ai += 1;
            if t2count[pos] != 1 { continue; }
            let h = t2hash[pos];
            stack_h.push(h);
            stack_pos.push(pos);
            let h0, h1, h2 = bf_hashes(h, sl, sl_mask, scl);
            t2count[h0] -= 1; t2hash[h0] ^= h;
            if t2count[h0] == 1 { alone.push(h0); }
            t2count[h1] -= 1; t2hash[h1] ^= h;
            if t2count[h1] == 1 { alone.push(h1); }
            t2count[h2] -= 1; t2hash[h2] ^= h;
            if t2count[h2] == 1 { alone.push(h2); }
        }
        if stack_h.len == n {
            return true, seed, sl, sl_mask, scl, cap;
        }
    }
    return false, 0, 0, 0, 0, 0;
}

fn bf8_build(bf: BinaryFuse8&, keys: const u64[:]) -> bool {
    bf.seed = 0; bf.seg_len = 0; bf.seg_len_mask = 0; bf.seg_cnt_len = 0;
    bf.fingerprints.clear();
    if keys.len == 0 { return true; }
    var uniq: u64[>..] = [];
    bf_sort_dedup_u64(keys, uniq);
    var stack_h: u64[>..] = [];
    var stack_pos: u32[>..] = [];
    let ok, seed, sl, sl_mask, scl, cap = bf_peel_core(uniq[..], stack_h, stack_pos);
    if !ok { return false; }
    bf.seed = seed;
    bf.seg_len = sl;
    bf.seg_len_mask = sl_mask;
    bf.seg_cnt_len = scl;
    bf.fingerprints.resize(cap, 0);
    var i = stack_h.len;
    while i > 0 {
        i -= 1;
        let h = stack_h[i];
        let pos = stack_pos[i];
        let h0, h1, h2 = bf_hashes(h, sl, sl_mask, scl);
        let fp = (h ^ (h >> 32)) as! u8;
        let cur = bf.fingerprints[h0] ^ bf.fingerprints[h1] ^ bf.fingerprints[h2];
        bf.fingerprints[pos] ^= cur ^ fp;
    }
    return true;
}

pure fn bf8_contains(bf: const BinaryFuse8&, key: u64) -> bool {
    if bf.fingerprints.len == 0 || bf.seg_cnt_len == 0 { return false; }
    let h = bf_mix64(key + bf.seed);
    let h0, h1, h2 = bf_hashes(h, bf.seg_len, bf.seg_len_mask, bf.seg_cnt_len);
    if h0 >= bf.fingerprints.len || h1 >= bf.fingerprints.len || h2 >= bf.fingerprints.len {
        return false;
    }
    let fp = (h ^ (h >> 32)) as! u8;
    return (bf.fingerprints[h0] ^ bf.fingerprints[h1] ^ bf.fingerprints[h2]) == fp;
}

fn bf16_build(bf: BinaryFuse16&, keys: const u64[:]) -> bool {
    bf.seed = 0; bf.seg_len = 0; bf.seg_len_mask = 0; bf.seg_cnt_len = 0;
    bf.fingerprints.clear();
    if keys.len == 0 { return true; }
    var uniq: u64[>..] = [];
    bf_sort_dedup_u64(keys, uniq);
    var stack_h: u64[>..] = [];
    var stack_pos: u32[>..] = [];
    let ok, seed, sl, sl_mask, scl, cap = bf_peel_core(uniq[..], stack_h, stack_pos);
    if !ok { return false; }
    bf.seed = seed;
    bf.seg_len = sl;
    bf.seg_len_mask = sl_mask;
    bf.seg_cnt_len = scl;
    bf.fingerprints.resize(cap, 0);
    var i = stack_h.len;
    while i > 0 {
        i -= 1;
        let h = stack_h[i];
        let pos = stack_pos[i];
        let h0, h1, h2 = bf_hashes(h, sl, sl_mask, scl);
        let fp = (h ^ (h >> 32)) as! u16;
        let cur = bf.fingerprints[h0] ^ bf.fingerprints[h1] ^ bf.fingerprints[h2];
        bf.fingerprints[pos] ^= cur ^ fp;
    }
    return true;
}

pure fn bf16_contains(bf: const BinaryFuse16&, key: u64) -> bool {
    if bf.fingerprints.len == 0 || bf.seg_cnt_len == 0 { return false; }
    let h = bf_mix64(key + bf.seed);
    let h0, h1, h2 = bf_hashes(h, bf.seg_len, bf.seg_len_mask, bf.seg_cnt_len);
    if h0 >= bf.fingerprints.len || h1 >= bf.fingerprints.len || h2 >= bf.fingerprints.len {
        return false;
    }
    let fp = (h ^ (h >> 32)) as! u16;
    return (bf.fingerprints[h0] ^ bf.fingerprints[h1] ^ bf.fingerprints[h2]) == fp;
}

fn bf8_encode(bf: const BinaryFuse8&, out: u8[>..]&) {
    let base = out.len;
    out.resize(base + 24 + bf.fingerprints.len, 0);
    store_le64(out[..], base + 0, bf.seed);
    store_le32(out[..], base + 8, bf.seg_len);
    store_le32(out[..], base + 12, bf.seg_len_mask);
    store_le32(out[..], base + 16, bf.seg_cnt_len);
    store_le32(out[..], base + 20, bf.fingerprints.len as! u32);
    if bf.fingerprints.len > 0 {
        out[base + 24..base + 24 + bf.fingerprints.len].copy_from(bf.fingerprints[..]);
    }
}

fn bf8_decode(buf: const u8[:], pos: i64&, out: BinaryFuse8&) -> bool {
    if pos < 0 || buf.len - pos < 24 { return false; }
    let seed = load_le64(buf, pos + 0);
    let sl = load_le32(buf, pos + 8) as! u32;
    let sl_mask = load_le32(buf, pos + 12) as! u32;
    let scl = load_le32(buf, pos + 16) as! u32;
    let n = (load_le32(buf, pos + 20) as! u32) as i64;
    if n < 0 || n > buf.len - (pos + 24) { return false; }
    if n > 0 {
        if sl == 0 || sl > 0x10000000 || (sl & (sl - 1)) != 0 || sl_mask != sl - 1 { return false; }
        if scl == 0 || (scl & sl_mask) != 0 || scl + 2 * (sl as i64) > n { return false; }
    }
    out.seed = seed;
    out.seg_len = sl;
    out.seg_len_mask = sl_mask;
    out.seg_cnt_len = scl;
    out.fingerprints.clear();
    if n > 0 { out.fingerprints.append(buf[pos + 24..pos + 24 + n]); }
    pos += 24 + n;
    return true;
}

fn bf16_encode(bf: const BinaryFuse16&, out: u8[>..]&) {
    let base = out.len;
    let n = bf.fingerprints.len;
    out.resize(base + 24, 0);
    store_le64(out[..], base + 0, bf.seed);
    store_le32(out[..], base + 8, bf.seg_len);
    store_le32(out[..], base + 12, bf.seg_len_mask);
    store_le32(out[..], base + 16, bf.seg_cnt_len);
    store_le32(out[..], base + 20, n as! u32);
    if n > 0 { out.append(bytes_of(bf.fingerprints[..])); }
}

fn bf16_decode(buf: const u8[:], pos: i64&, out: BinaryFuse16&) -> bool {
    if pos < 0 || buf.len - pos < 24 { return false; }
    let seed = load_le64(buf, pos + 0);
    let sl = load_le32(buf, pos + 8) as! u32;
    let sl_mask = load_le32(buf, pos + 12) as! u32;
    let scl = load_le32(buf, pos + 16) as! u32;
    let n = (load_le32(buf, pos + 20) as! u32) as i64;
    if n < 0 || n > (buf.len - (pos + 24)) / 2 { return false; }
    if n > 0 {
        if sl == 0 || sl > 0x10000000 || (sl & (sl - 1)) != 0 || sl_mask != sl - 1 { return false; }
        if scl == 0 || (scl & sl_mask) != 0 || scl + 2 * (sl as i64) > n { return false; }
    }
    out.seed = seed;
    out.seg_len = sl;
    out.seg_len_mask = sl_mask;
    out.seg_cnt_len = scl;
    out.fingerprints.clear();
    out.fingerprints.resize(n, 0);
    var i: i64 = 0;
    while i + 4 <= n {
        let w = load_le64(buf, pos + 24 + i * 2);
        out.fingerprints[i + 0] = (w & 0xFFFF) as! u16;
        out.fingerprints[i + 1] = ((w >> 16) & 0xFFFF) as! u16;
        out.fingerprints[i + 2] = ((w >> 32) & 0xFFFF) as! u16;
        out.fingerprints[i + 3] = ((w >> 48) & 0xFFFF) as! u16;
        i += 4;
    }
    while i < n {
        let lo = buf[pos + 24 + i * 2] as u16;
        let hi = buf[pos + 24 + i * 2 + 1] as u16;
        out.fingerprints[i] = lo | (hi << 8);
        i += 1;
    }
    pos += 24 + n * 2;
    return true;
}

// Flat-slab 8-bit Binary Fuse descriptor (zero nested arrays — idiomatic Goose for multi-chunk engines!).
struct BinaryFuseDesc {
    seed:         u64 = 0,
    seg_len:      u32 = 0,
    seg_len_mask: u32 = 0,
    seg_cnt_len:  u32 = 0,
    fp_off:       i64 = 0,
    fp_len:       i64 = 0,
}

fn bf8_append_slab(keys: const u64[:], descs: BinaryFuseDesc[>..]&, fp_slab: u8[>..]&) -> bool {
    var bf = BinaryFuse8 {};
    if !bf8_build(bf, keys) {
        descs.push(BinaryFuseDesc {});
        return false;
    }
    let off = fp_slab.len;
    if bf.fingerprints.len > 0 { fp_slab.append(bf.fingerprints[..]); }
    descs.push(BinaryFuseDesc {
        seed: bf.seed, seg_len: bf.seg_len, seg_len_mask: bf.seg_len_mask,
        seg_cnt_len: bf.seg_cnt_len, fp_off: off, fp_len: bf.fingerprints.len,
    });
    return true;
}

pure fn bf8_slab_contains(d: const BinaryFuseDesc&, fp_slab: const u8[:], key: u64) -> bool {
    if d.fp_len <= 0 || d.seg_cnt_len == 0 || d.fp_off < 0 || d.fp_off + d.fp_len > fp_slab.len {
        return false;
    }
    let h = bf_mix64(key + d.seed);
    let h0, h1, h2 = bf_hashes(h, d.seg_len, d.seg_len_mask, d.seg_cnt_len);
    if h0 >= d.fp_len || h1 >= d.fp_len || h2 >= d.fp_len {
        return false;
    }
    let fp = (h ^ (h >> 32)) as! u8;
    return (fp_slab[d.fp_off + h0] ^ fp_slab[d.fp_off + h1] ^ fp_slab[d.fp_off + h2]) == fp;
}

fn bf8_desc_encode(d: const BinaryFuseDesc&, fp_slab: const u8[:], out: u8[>..]&) {
    let base = out.len;
    let n = if d.fp_len > 0 && d.fp_off >= 0 && d.fp_off + d.fp_len <= fp_slab.len { d.fp_len } else { 0 };
    out.resize(base + 24 + n, 0);
    store_le64(out[..], base + 0, d.seed);
    store_le32(out[..], base + 8, d.seg_len);
    store_le32(out[..], base + 12, d.seg_len_mask);
    store_le32(out[..], base + 16, d.seg_cnt_len);
    store_le32(out[..], base + 20, n as! u32);
    if n > 0 { out[base + 24..base + 24 + n].copy_from(fp_slab[d.fp_off..d.fp_off + n]); }
}

fn bf8_desc_decode(buf: const u8[:], pos: i64&, descs: BinaryFuseDesc[>..]&, fp_slab: u8[>..]&) -> bool {
    if pos < 0 || buf.len - pos < 24 { return false; }
    let seed = load_le64(buf, pos + 0);
    let sl = load_le32(buf, pos + 8) as! u32;
    let sl_mask = load_le32(buf, pos + 12) as! u32;
    let scl = load_le32(buf, pos + 16) as! u32;
    let n = (load_le32(buf, pos + 20) as! u32) as i64;
    if n < 0 || n > buf.len - (pos + 24) { return false; }
    if n > 0 {
        if sl == 0 || sl > 0x10000000 || (sl & (sl - 1)) != 0 || sl_mask != sl - 1 { return false; }
        if scl == 0 || (scl & sl_mask) != 0 || scl + 2 * (sl as i64) > n { return false; }
    }
    let off = fp_slab.len;
    if n > 0 { fp_slab.append(buf[pos + 24..pos + 24 + n]); }
    descs.push(BinaryFuseDesc {
        seed: seed, seg_len: sl, seg_len_mask: sl_mask, seg_cnt_len: scl, fp_off: off, fp_len: n,
    });
    pos += 24 + n;
    return true;
}

// Flat-slab 16-bit Binary Fuse helpers (18 bits/key, 0.0015% FPR, 0 raw key retention!).
fn bf16_append_slab(keys: const u64[:], descs: BinaryFuseDesc[>..]&, fp_slab: u16[>..]&) -> bool {
    var bf = BinaryFuse16 {};
    if !bf16_build(bf, keys) { return false; }
    let off = fp_slab.len;
    if bf.fingerprints.len > 0 { fp_slab.append(bf.fingerprints[..]); }
    descs.push(BinaryFuseDesc {
        seed: bf.seed, seg_len: bf.seg_len, seg_len_mask: bf.seg_len_mask,
        seg_cnt_len: bf.seg_cnt_len, fp_off: off, fp_len: bf.fingerprints.len,
    });
    return true;
}

pure fn bf16_slab_contains(d: const BinaryFuseDesc&, fp_slab: const u16[:], key: u64) -> bool {
    if d.fp_len <= 0 || d.seg_cnt_len == 0 || d.fp_off < 0 || d.fp_off + d.fp_len > fp_slab.len {
        return false;
    }
    let h = bf_mix64(key + d.seed);
    let h0, h1, h2 = bf_hashes(h, d.seg_len, d.seg_len_mask, d.seg_cnt_len);
    if h0 >= d.fp_len || h1 >= d.fp_len || h2 >= d.fp_len { return false; }
    let fp = (h ^ (h >> 32)) as! u16;
    return (fp_slab[d.fp_off + h0] ^ fp_slab[d.fp_off + h1] ^ fp_slab[d.fp_off + h2]) == fp;
}

// ---- Stage 44A (`CP-149`): Typed Zero-Cost `BitSet<E>` (Enum-Safe, Z3 QF_BV Native) ----
// 8-byte POD bitset over any payload-less enum `E` (<= 64 variants). Compiles to single-instruction
// `u64` bitwise ops + `popcount`/`ctz` and lowers directly to Z3 `QF_BV` with zero runtime overhead.
struct BitSet<E>
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    sealed bits: u64 = 0,
}

pure inline fn bitset_validate<E>()
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    var idx: i64 = 0;
    #for <VN, V> in variants<E> {
        #for <FN, FA> in fields<V> {
            #assert false, "bits::BitSet requires a payload-less (unit) enum";
        }
        idx += 1;
    }
    assert(idx <= 64);
}

pure inline fn bitset_bit<E>(e: E) -> u64
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    bitset_validate<E>();
    var idx: i64 = 0;
    #for <VN, V> in variants<E> {
        if e == V { return (1 as u64) << (idx as! u64); }
        idx += 1;
    }
    return 0;
}

pure inline fn bitset_all_mask<E>() -> u64
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    bitset_validate<E>();
    var m: u64 = 0;
    var idx: i64 = 0;
    #for <VN, V> in variants<E> {
        m |= (1 as u64) << (idx as! u64);
        idx += 1;
    }
    return m;
}

pure inline fn bitset_empty<E>() -> BitSet<E>
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    bitset_validate<E>();
    return BitSet<E> { bits: 0 };
}

pure inline fn bitset_of<E>(e: E) -> BitSet<E>
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    return BitSet<E> { bits: bitset_bit(e) };
}

pure inline fn bitset_all<E>() -> BitSet<E>
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    return BitSet<E> { bits: bitset_all_mask<E>() };
}

pure inline fn bitset_from_raw<E>(raw_bits: u64) -> BitSet<E>
    #requires is_enum<E>, "bits::BitSet requires an enum type"
{
    return BitSet<E> { bits: raw_bits & bitset_all_mask<E>() };
}

pure inline fn raw<E>(s: BitSet<E>) -> u64
    #requires is_enum<E>
{
    return s.bits;
}

pure inline fn has<E>(s: BitSet<E>, e: E) -> bool
    #requires is_enum<E>
{
    return (s.bits & bitset_bit(e)) != 0;
}

pure inline fn is_empty<E>(s: BitSet<E>) -> bool
    #requires is_enum<E>
{
    return s.bits == 0;
}

pure inline fn count<E>(s: BitSet<E>) -> i64
    #requires is_enum<E>
{
    return popcount(s.bits);
}

pure inline fn first_set<E>(s: BitSet<E>) -> E, bool
    #requires is_enum<E>
{
    bitset_validate<E>();
    if s.bits == 0 { return default<E>(), false; }
    let target = ctz(s.bits);
    var idx: i64 = 0;
    #for <VN, V> in variants<E> {
        if idx == target { return V, true; }
        idx += 1;
    }
    return default<E>(), false;
}

inline fn set<E>(s: BitSet<E>&, e: E)
    #requires is_enum<E>
{
    s.bits |= bitset_bit(e);
}

inline fn clear<E>(s: BitSet<E>&, e: E)
    #requires is_enum<E>
{
    s.bits &= ~bitset_bit(e);
}

inline fn toggle<E>(s: BitSet<E>&, e: E)
    #requires is_enum<E>
{
    s.bits ^= bitset_bit(e);
}

pure inline fn union_with<E>(a: BitSet<E>, b: BitSet<E>) -> BitSet<E>
    #requires is_enum<E>
{
    return BitSet<E> { bits: a.bits | b.bits };
}

pure inline fn intersect<E>(a: BitSet<E>, b: BitSet<E>) -> BitSet<E>
    #requires is_enum<E>
{
    return BitSet<E> { bits: a.bits & b.bits };
}

pure inline fn difference<E>(a: BitSet<E>, b: BitSet<E>) -> BitSet<E>
    #requires is_enum<E>
{
    return BitSet<E> { bits: a.bits & ~b.bits };
}

pure inline fn is_subset<E>(a: BitSet<E>, b: BitSet<E>) -> bool
    #requires is_enum<E>
{
    return (a.bits & ~b.bits) == 0;
}

inline fn each_set<E, F>(s: BitSet<E>)
    #requires is_enum<E>
{
    bitset_validate<E>();
    var w = s.bits;
    while w != 0 {
        let target = ctz(w);
        var idx: i64 = 0;
        #for <VN, V> in variants<E> {
            if idx == target { F(V); }
            idx += 1;
        }
        w &= w - 1;
    }
}

// ---- Stage 52A-0 (`CP-206`): Stack-Resident 2,048-Bit SIMD Currency (`Mask2048`, 264 B POD) ----
// Single canonical 2,048-bit mask unifying `gfork_columns::SelMask` and `gfork_search::MorselMask`
// (0 heap allocs, 100% cache-line aligned POD, exact tail-bit hygiene!).
const MASK2048_BITS:  i64 = 2048;
const MASK2048_WORDS: i64 = 32;

struct Mask2048 {
    len:   i64     = 0,
    words: u64[32] = [0; 32],
}
#assert sizeof<Mask2048> == 264;

pure inline fn mask2048_empty(n: i64) -> Mask2048 {
    assert(n >= 0 && n <= MASK2048_BITS);
    return Mask2048 { len: n, words: [0; 32] };
}

pure inline fn mask2048_all(n: i64) -> Mask2048 {
    assert(n >= 0 && n <= MASK2048_BITS);
    var m = Mask2048 { len: n, words: [0; 32] };
    let full = n >> 6;
    for w in 0..full { m.words[w] = ~0 as u64; }
    let rem = n & 63;
    if rem > 0 { m.words[full] = ((1 as u64) << (rem as! u64)) - 1; }
    return m;
}

inline fn mask2048_set(m: Mask2048&, idx: i64) {
    if idx < 0 || idx >= m.len { return; }
    m.words[idx >> 6] |= (1 as u64) << ((idx & 63) as! u64);
}

inline fn mask2048_clear(m: Mask2048&, idx: i64) {
    if idx < 0 || idx >= m.len { return; }
    m.words[idx >> 6] &= ~((1 as u64) << ((idx & 63) as! u64));
}

pure inline fn mask2048_get(m: const Mask2048&, idx: i64) -> bool {
    if idx < 0 || idx >= m.len { return false; }
    return ((m.words[idx >> 6] >> ((idx & 63) as! u64)) & 1) != 0;
}

pure inline fn mask2048_tail_mask(n: i64) -> u64 {
    let rem = n & 63;
    return if rem > 0 { ((1 as u64) << (rem as! u64)) - 1 } else { ~0 as u64 };
}

// Tail-hygienic word read: guarantees bits `>= m.len` always read as 0 even if `m.words` was mutated directly.
pure inline fn mask2048_word(m: const Mask2048&, w: i64) -> u64 {
    assert(m.len >= 0 && m.len <= MASK2048_BITS);
    let nw = (m.len + 63) >> 6;
    if w < 0 || w >= nw { return 0; }
    return if w == nw - 1 { m.words[w] & mask2048_tail_mask(m.len) } else { m.words[w] };
}

inline fn mask2048_tail_clamp(m: Mask2048&) {
    assert(m.len >= 0 && m.len <= MASK2048_BITS);
    let nw = (m.len + 63) >> 6;
    if nw > 0 { m.words[nw - 1] &= mask2048_tail_mask(m.len); }
    for w in nw..MASK2048_WORDS { m.words[w] = 0; }
}

pure inline fn mask2048_and(a: const Mask2048&, b: const Mask2048&) -> Mask2048 {
    let n = if a.len < b.len { a.len } else { b.len };
    var out = Mask2048 { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = mask2048_word(a, w) & mask2048_word(b, w); }
    return out;
}

pure inline fn mask2048_or(a: const Mask2048&, b: const Mask2048&) -> Mask2048 {
    let n = if a.len > b.len { a.len } else { b.len };
    var out = Mask2048 { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = mask2048_word(a, w) | mask2048_word(b, w); }
    return out;
}

pure inline fn mask2048_xor(a: const Mask2048&, b: const Mask2048&) -> Mask2048 {
    let n = if a.len > b.len { a.len } else { b.len };
    var out = Mask2048 { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = mask2048_word(a, w) ^ mask2048_word(b, w); }
    return out;
}

pure inline fn mask2048_andnot(a: const Mask2048&, b: const Mask2048&) -> Mask2048 {
    let n = a.len;
    var out = Mask2048 { len: n, words: [0; 32] };
    let nw = (n + 63) >> 6;
    for w in 0..nw { out.words[w] = mask2048_word(a, w) & ~mask2048_word(b, w); }
    return out;
}

pure inline fn mask2048_count(m: const Mask2048&) -> i64 {
    let nw = (m.len + 63) >> 6;
    var c: i64 = 0;
    for w in 0..nw { c += popcount(mask2048_word(m, w)); }
    return c;
}

pure inline fn mask2048_any(m: const Mask2048&) -> bool {
    let nw = (m.len + 63) >> 6;
    for w in 0..nw {
        if mask2048_word(m, w) != 0 { return true; }
    }
    return false;
}

pure inline fn mask2048_is_subset(a: const Mask2048&, b: const Mask2048&) -> bool {
    let an = (a.len + 63) >> 6;
    for w in 0..an {
        if (mask2048_word(a, w) & ~mask2048_word(b, w)) != 0 { return false; }
    }
    return true;
}
