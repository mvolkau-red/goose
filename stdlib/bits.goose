// The Goose standard library: `bits` (docs/stdlib.md).
// A bit array: bit i is bit i % 64, from the least significant, of word i / 64. The
// bits at and above `len` in the last word are always 0, so `count` and `each_set`
// read whole words, and `and`, `or`, `andnot` and `xor` keep that without looking
// (there is no `not`: it would set the tail). Both fields are sealed, so only this
// file writes them, and `tail_clear` is what every reader asserts.

namespace bits;

import std;

struct mask { sealed len: i64 = 0, sealed words: u64[>..] = [] }

// The invariant: the bits at and above len in the last word are 0.
fn tail_clear(m: const mask&) -> bool {
    return m.len % 64 == 0 || m.words[m.words.len - 1] >> (m.len % 64) == 0;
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

fn get(m: const mask&, i: i64) -> bool {
    assert(i >= 0 && i < m.len);
    return (m.words[i / 64] >> (i % 64) & 1) == 1;
}

fn set(m: mask&, i: i64, v: bool) {
    assert(i >= 0 && i < m.len);
    let w = i / 64;
    m.words[w] = (m.words[w] & ~(1 << (i % 64))) | (v as u64) << (i % 64);
}

// The set bits.
fn count(m: const mask&) -> i64 {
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

// a = a OP b, word by word; the two have the same length.
fn zip_words<F>(a: mask&, b: const mask&) {
    assert(a.len == b.len);
    for i in a.words.len { a.words[i] = F(a.words[i], b.words[i]); }
}

fn and(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x & y } }
fn or(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x | y } }
fn xor(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x ^ y } }
fn andnot(a: mask&, b: const mask&) { zip_words(a, b) { x, y => x & ~y } }
