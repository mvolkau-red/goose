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
