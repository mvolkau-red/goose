// Pure-Goose RFC 8878 Zstandard (zstd) Decompressor & Compressor:
//   - Branchless 64-bit `load_le64` backward bitstream (`BIT_DStream_reloadFast` style)
//   - 4-stream interleaved Huffman literal decoding (4x ILP, 16 literals per refill)
//   - Zero-`memset` rolling window buffer + 8-byte `wildcopy8` + streaming `xxHash64`
//   - Pull-iterator `ZstdDec` for zero-materialization 128 KiB streaming (`ggrep -z`)
//   - Fast RFC 8878 compressor (`compress`) & persistent 64 KiB `ZstdStream` (SSE fan-out)
namespace zstd;

import std;
import compress_core;

const MAGIC_FRAME:    u32 = 0xFD2FB528;
const MAGIC_DICT:     u32 = 0xEC30A437;
const MAGIC_SKIP_LO:  u32 = 0x184D2A50;
const MAGIC_SKIP_HI:  u32 = 0x184D2A5F;
const MAX_BLOCK_SIZE: i64 = 131072; // 128 KiB RFC 8878 §3.1.1.2.1

// ---- Streaming & One-Shot xxHash64 (RFC 8878 content checksum) ----
const XXP1: u64 = 11400714785074694791;
const XXP2: u64 = 14029467366897019727;
const XXP3: u64 = 1609587929392839161;
const XXP4: u64 = 9650029242287828579;
const XXP5: u64 = 2870177450012600261;

pure inline fn rotl64(x: u64, r: u64) -> u64 { (x << r) | (x >> (64 - r)) }

pure inline fn xxh_round(acc: u64, inp: u64) -> u64 {
    return rotl64(acc + (inp * XXP2), 31) * XXP1;
}

pure inline fn xxh_merge(acc: u64, val: u64) -> u64 {
    return (acc ^ xxh_round(0, val)) * XXP1 + XXP4;
}

struct Xxh64 {
    v1:    u64 = 0,
    v2:    u64 = 0,
    v3:    u64 = 0,
    v4:    u64 = 0,
    total: u64 = 0,
    mem:   u8[32],
    mlen:  i64 = 0,
}

fn xxh64_init(st: Xxh64&, seed: u64 = 0) {
    st.v1 = seed + XXP1 + XXP2;
    st.v2 = seed + XXP2;
    st.v3 = seed;
    st.v4 = seed - XXP1;
    st.total = 0;
    st.mlen = 0;
}

pure fn xxh64_step(st0: Xxh64, data: const u8[:]) -> Xxh64 {
    var st = st0;
    let n = data.len;
    if n == 0 { return st; }
    st.total = st.total + (n as! u64);
    var p: i64 = 0;
    if st.mlen > 0 {
        let need = 32 - st.mlen;
        if n < need {
            for k in 0..n { st.mem[st.mlen + k] = data[k]; }
            st.mlen += n;
            return st;
        }
        for k in 0..need { st.mem[st.mlen + k] = data[k]; }
        st.v1 = xxh_round(st.v1, load_le64(st.mem[..], 0));
        st.v2 = xxh_round(st.v2, load_le64(st.mem[..], 8));
        st.v3 = xxh_round(st.v3, load_le64(st.mem[..], 16));
        st.v4 = xxh_round(st.v4, load_le64(st.mem[..], 24));
        st.mlen = 0;
        p = need;
    }
    var v1 = st.v1;
    var v2 = st.v2;
    var v3 = st.v3;
    var v4 = st.v4;
    while p + 32 <= n {
        v1 = xxh_round(v1, load_le64(data, p));
        v2 = xxh_round(v2, load_le64(data, p + 8));
        v3 = xxh_round(v3, load_le64(data, p + 16));
        v4 = xxh_round(v4, load_le64(data, p + 24));
        p += 32;
    }
    st.v1 = v1;
    st.v2 = v2;
    st.v3 = v3;
    st.v4 = v4;
    if p < n {
        let rem = n - p;
        for k in 0..rem { st.mem[k] = data[p + k]; }
        st.mlen = rem;
    }
    return st;
}

fn xxh64_update(st: Xxh64&, data: const u8[:]) {
    st = xxh64_step(st, data);
}

pure fn xxh64_digest(st: const Xxh64&) -> u64 {
    var h: u64 = 0;
    if st.total >= 32 {
        h = rotl64(st.v1, 1) + rotl64(st.v2, 7) + rotl64(st.v3, 12) + rotl64(st.v4, 18);
        h = xxh_merge(h, st.v1);
        h = xxh_merge(h, st.v2);
        h = xxh_merge(h, st.v3);
        h = xxh_merge(h, st.v4);
    } else {
        h = st.v3 + XXP5;
    }
    h = h + st.total;
    var p: i64 = 0;
    while p + 8 <= st.mlen {
        h ^= xxh_round(0, load_le64(st.mem[..], p));
        h = rotl64(h, 27) * XXP1 + XXP4;
        p += 8;
    }
    if p + 4 <= st.mlen {
        h ^= load_le32(st.mem[..], p) * XXP1;
        h = rotl64(h, 23) * XXP2 + XXP3;
        p += 4;
    }
    while p < st.mlen {
        h ^= st.mem[p] * XXP5;
        h = rotl64(h, 11) * XXP1;
        p += 1;
    }
    h ^= h >> 33;
    h = h * XXP2;
    h ^= h >> 29;
    h = h * XXP3;
    h ^= h >> 32;
    return h;
}

pure fn xxhash64(data: const u8[:], seed: u64 = 0) -> u64 {
    let st0 = Xxh64 {
        v1: seed + XXP1 + XXP2,
        v2: seed + XXP2,
        v3: seed,
        v4: seed - XXP1,
        ..
    };
    let st = xxh64_step(st0, data);
    return xxh64_digest(st);
}

pure inline fn load_le16(s: const u8[:], i: i64) -> u32 {
    return s[i] | ((s[i + 1] as u32) << 8);
}

// Fast check for Zstandard frame or skippable frame magic.
pure fn is_zstd(src: const u8[:]) -> bool {
    if src.len < 4 { return false; }
    let m = load_le32(src, 0);
    return m == MAGIC_FRAME || (m >= MAGIC_SKIP_LO && m <= MAGIC_SKIP_HI);
}

// ---- Branchless 64-bit Backward Bitstream Reader (RFC 8878 §4.1 / §4.2) ----
// Bits are read from highest bit of the last byte down to bit 0 of byte 0.
// Fast reload uses a single unaligned `load_le64(buf, byte_pos - 8)` (already MSB-ordered!).
struct RevBits {
    buf:       const u8[:],
    byte_pos:  i64 = 0, // exclusive top byte of current 8-byte window (fast) or next unread byte (slow)
    bits:      u64 = 0, // MSB-aligned bit container
    consumed:  i64 = 0, // bits consumed from top of 64-bit container (fast: `0..64`)
    bits_left: i64 = 0, // total unread bits remaining in stream (can go negative on over-read)
}

fn rev_init(buf: const u8[:]) -> RevBits, bool {
    if buf.len == 0 { return RevBits { buf: buf, .. }, false; }
    let last = buf[buf.len - 1];
    if last == 0 { return RevBits { buf: buf, .. }, false; }
    let hi_bit = 63 - clz(last);
    let total_bits = (buf.len - 1) * 8 + hi_bit;
    if buf.len >= 8 {
        let skip = 8 - hi_bit; // top unused bits + sentinel bit in `buf[len - 1]`
        let w = load_le64(buf, buf.len - 8);
        return RevBits {
            buf:       buf,
            byte_pos:  buf.len,
            bits:      w << (skip as! u64),
            consumed:  skip,
            bits_left: total_bits,
        }, true;
    }
    // Small stream (`< 8` bytes): pack all bytes MSB-aligned into `bits`.
    var bits: u64 = 0;
    var have: i64 = hi_bit;
    if hi_bit > 0 {
        let mask = ((1 as u64) << (hi_bit as! u64)) - 1;
        bits = (last & mask) << ((64 - hi_bit) as! u64);
    }
    var bp = buf.len - 1;
    while bp > 0 {
        bp -= 1;
        bits |= (buf[bp] as u64) << ((56 - have) as! u64);
        have += 8;
    }
    return RevBits {
        buf:       buf,
        byte_pos:  0,
        bits:      bits,
        consumed:  64 - have,
        bits_left: total_bits,
    }, true;
}

// Branchless 64-bit reload (`1 load + 1 shift`, zero loops).
// Precondition: `rb.byte_pos - (rb.consumed >> 3) >= 8`.
inline fn rev_refill_fast(rb: RevBits&) {
    let bytes = rb.consumed >> 3;
    rb.byte_pos -= bytes;
    rb.consumed &= 7;
    rb.bits = load_le64(rb.buf, rb.byte_pos - 8) << (rb.consumed as! u64);
}

// Universal reload handling both fast `>= 8` bytes and safe `< 8` tail bytes.
inline fn rev_refill(rb: RevBits&) {
    let bytes = rb.consumed >> 3;
    if likely(rb.byte_pos - bytes >= 8) {
        rb.byte_pos -= bytes;
        rb.consumed &= 7;
        rb.bits = load_le64(rb.buf, rb.byte_pos - 8) << (rb.consumed as! u64);
        return;
    }
    // Transition into the final `< 8` bytes of the stream.
    if rb.byte_pos > 8 {
        let drop = rb.byte_pos - 8;
        rb.byte_pos = 8;
        rb.consumed -= drop * 8;
        rb.bits = if rb.consumed >= 64 { 0 } else { load_le64(rb.buf, 0) << (rb.consumed as! u64) };
    }
}

inline fn rev_read(rb: RevBits&, n: i64) -> u64 {
    if n <= 0 { return 0; }
    if 64 - rb.consumed < n { rev_refill(rb); }
    let val = rb.bits >> ((64 - n) as! u64);
    rb.bits <<= (n as! u64);
    rb.consumed += n;
    rb.bits_left -= n;
    return val;
}

inline fn rev_read_norefill(rb: RevBits&, n: i64) -> u64 {
    if n <= 0 { return 0; }
    let val = rb.bits >> ((64 - n) as! u64);
    rb.bits <<= (n as! u64);
    rb.consumed += n;
    rb.bits_left -= n;
    return val;
}

inline fn rev_peek(rb: RevBits&, n: i64) -> u64 {
    if n <= 0 { return 0; }
    if 64 - rb.consumed < n { rev_refill(rb); }
    return rb.bits >> ((64 - n) as! u64);
}

inline fn rev_consume(rb: RevBits&, n: i64) {
    if n <= 0 { return; }
    rb.bits <<= (n as! u64);
    rb.consumed += n;
    rb.bits_left -= n;
}

// ---- Forward Bitstream Reader (FSE Table Header §4.1.1) ----
struct FwdBits {
    buf:     const u8[:],
    bit_pos: i64 = 0,
}

fn fwd_peek(fb: const FwdBits&, n: i64) -> u64 {
    var acc: u64 = 0;
    let byte_i = fb.bit_pos >> 3;
    let bit_off = fb.bit_pos & 7;
    var k: i64 = 0;
    while k < 4 && byte_i + k < fb.buf.len {
        acc |= (fb.buf[byte_i + k] as u64) << ((k * 8) as! u64);
        k += 1;
    }
    return (acc >> (bit_off as! u64)) & (((1 as u64) << (n as! u64)) - 1);
}

// ---- FSE Table Builder (RFC 8878 §4.1.1) ----
struct FseEntry {
    sym:  u8  = 0,
    nb:   u8  = 0,
    base: u16 = 0,
}

// CP-169b: Fused 8-byte sequence FSE entry (eliminates 2 dependent LUT loads + symbol range checks per seq!).
struct SeqFseEntry {
    base_val:   u32 = 0, // LL_BASE[sym], ML_BASE[sym], or `1 << sym` (for OF)
    fse_base:   u16 = 0,
    extra_bits: u8  = 0, // LL_BITS[sym], ML_BITS[sym], or `sym` (for OF)
    nb:         u8  = 0,
}

struct FseTable {
    log:   i64              = 0,
    ready: bool             = false,
    table: FseEntry[512],    // max sequence accuracy_log = 9 (512 entries)
    seq:   SeqFseEntry[512], // fused 8B sequence LUT populated once per block in `load_seq_table`
}

fn fse_build(norm: const i16[:], max_sym: i64, log: i64, out: FseTable&) -> bool {
    if log < 0 || log > 9 { return false; }
    let sz: i64 = 1 << (log as! u64);
    let mask = sz - 1;
    let step = (sz >> 1) + (sz >> 3) + 3;

    var sym_next: i32[256] = [0; 256];
    var table_sym: u8[512] = [0; 512];
    var used: u8[512] = [0; 512];
    var high = sz - 1;

    for s in 0..(max_sym + 1) {
        if norm[s] == -1 {
            if high < 0 { return false; }
            table_sym[high] = s as! u8;
            used[high] = 1;
            high -= 1;
            sym_next[s] = 1;
        } else if norm[s] > 0 {
            sym_next[s] = norm[s];
        }
    }

    var pos: i64 = 0;
    for s in 0..(max_sym + 1) {
        let cnt = norm[s] as i64;
        if cnt <= 0 { continue; }
        for _ in 0..cnt {
            if used[pos] != 0 { return false; }
            table_sym[pos] = s as! u8;
            used[pos] = 1;
            pos = (pos + step) & mask;
            while pos > high { pos = (pos + step) & mask; }
        }
    }
    if pos != 0 { return false; }

    for st in 0..sz {
        let s = table_sym[st] as i64;
        let next_st = sym_next[s] as i64;
        sym_next[s] = (next_st + 1) as! i32;
        let high_bit = 63 - clz(next_st as u64);
        let nb = log - high_bit;
        let base = (next_st << (nb as! u64)) - sz;
        out.table[st] = FseEntry {
            sym:  s as! u8,
            nb:   nb as! u8,
            base: base as! u16,
        };
    }
    out.log = log;
    out.ready = true;
    return true;
}

fn fse_build_rle(sym: u8, out: FseTable&) {
    out.log = 0;
    out.ready = true;
    out.table[0] = FseEntry { sym: sym, nb: 0, base: 0 };
}

fn fse_read_table(src: const u8[:], max_sym_cap: i64, max_log: i64, out: FseTable&) -> i64 {
    if src.len == 0 { return -1; }
    var fb = FwdBits { buf: src, bit_pos: 0 };
    let total_bits = src.len * 8;
    if fb.bit_pos + 4 > total_bits { return -1; }
    let acc_log = (fwd_peek(fb, 4) as i64) + 5;
    fb.bit_pos += 4;
    if acc_log > max_log { return -1; }

    var norms:  i16[256] = [0; 256];
    var rem:    i64      = (1 << (acc_log as! u64)) + 1;
    var thresh: i64      = 1 << (acc_log as! u64);
    var bit_cnt = acc_log + 1;
    var sym: i64 = 0;
    var prev_zero = false;

    while rem > 1 && sym <= max_sym_cap {
        if fb.bit_pos > total_bits { return -1; }
        if prev_zero {
            var n0 = fwd_peek(fb, 2) as i64;
            fb.bit_pos += 2;
            while n0 == 3 {
                sym += 3;
                if sym > max_sym_cap + 1 { return -1; }
                n0 = fwd_peek(fb, 2) as i64;
                fb.bit_pos += 2;
            }
            sym += n0;
            prev_zero = false;
            if sym > max_sym_cap { break; }
        }
        let max_v = 2 * thresh - 1 - rem;
        let small = fwd_peek(fb, bit_cnt - 1) as i64;
        var val: i64 = 0;
        if small < max_v {
            val = small;
            fb.bit_pos += bit_cnt - 1;
        } else {
            val = fwd_peek(fb, bit_cnt) as i64;
            if val >= thresh { val -= max_v; }
            fb.bit_pos += bit_cnt;
        }
        val -= 1; // 0 -> -1 ("< 1"), 1 -> 0, k -> k - 1
        if val == -1 { rem -= 1; }
        else { rem -= val; }
        if rem < 1 { return -1; }
        norms[sym] = val as! i16;
        sym += 1;
        prev_zero = val == 0;
        while rem < thresh {
            bit_cnt -= 1;
            thresh >>= 1;
        }
    }
    if rem != 1 { return -1; }
    let bytes_used = (fb.bit_pos + 7) >> 3;
    if bytes_used > src.len { return -1; }
    let max_s = if sym > 0 { sym - 1 } else { 0 };
    if !fse_build(norms[..], max_s, acc_log, out) { return -1; }
    return bytes_used;
}

// ---- Compact Huffman Table (4 KiB L1D-hot `u16[2048]`, `(sym << 8) | nb`) ----
const MAX_HUFF_BITS: i64 = 11;

struct HuffTable {
    max_bits: i64       = 0,
    ready:    bool      = false,
    table:    u16[2048], // `(sym << 8) | nb`
}

fn huff_build_from_weights(weights: const u8[:], n_syms: i64, out: HuffTable&) -> bool {
    if n_syms <= 0 || n_syms > 255 { return false; }
    var wsum: i64 = 0;
    var rank_cnt: i32[16] = [0; 16];
    for i in 0..n_syms {
        let w = weights[i] as i64;
        if w > MAX_HUFF_BITS { return false; }
        if w > 0 {
            wsum += 1 << ((w - 1) as! u64);
            rank_cnt[w] += 1;
        }
    }
    if wsum == 0 { return false; }
    let max_bits = (63 - clz(wsum as u64)) + 1;
    if max_bits > MAX_HUFF_BITS { return false; }
    let total: i64 = 1 << (max_bits as! u64);
    let left = total - wsum;
    if left <= 0 || (left & (left - 1)) != 0 { return false; }
    let last_w = (63 - clz(left as u64)) + 1;
    if last_w > MAX_HUFF_BITS { return false; }
    rank_cnt[last_w] += 1;

    var w_all: u8[256] = [0; 256];
    for i in 0..n_syms { w_all[i] = weights[i]; }
    w_all[n_syms] = last_w as! u8;
    let total_syms = n_syms + 1;

    var rank_idx: i32[16] = [0; 16];
    var cur: i64 = 0;
    for w in 1..(max_bits + 1) {
        rank_idx[w] = cur as! i32;
        let span: i64 = 1 << ((w - 1) as! u64);
        cur += rank_cnt[w] * span;
    }
    if cur != total { return false; }

    for s in 0..total_syms {
        let w = w_all[s] as i64;
        if w == 0 { continue; }
        let nb = max_bits + 1 - w;
        let span: i64 = 1 << ((w - 1) as! u64);
        let start = rank_idx[w] as i64;
        rank_idx[w] = (start + span) as! i32;
        let entry = (((s as! u16) << 8) | (nb as! u16));
        for k in 0..span {
            out.table[start + k] = entry;
        }
    }
    out.max_bits = max_bits;
    out.ready = true;
    return true;
}

fn huff_read_table(src: const u8[:], out: HuffTable&) -> i64 {
    if src.len == 0 { return -1; }
    let hb = src[0] as i64;
    var weights: u8[256] = [0; 256];
    if hb >= 128 {
        let n_w = hb - 127;
        let need = 1 + ((n_w + 1) >> 1);
        if need > src.len { return -1; }
        for i in 0..n_w {
            let b = src[1 + (i >> 1)];
            weights[i] = if (i & 1) == 0 { b >> 4 } else { b & 15 };
        }
        if !huff_build_from_weights(weights[..], n_w, out) { return -1; }
        return need;
    }
    let comp_sz = hb;
    if 1 + comp_sz > src.len { return -1; }
    let payload = src[1..1 + comp_sz];
    var ft = FseTable { .. };
    let hdr_used = fse_read_table(payload, 12, 6, ft);
    if hdr_used < 0 || hdr_used >= payload.len { return -1; }
    var rb, ok = rev_init(payload[hdr_used..]);
    if !ok { return -1; }
    var st1 = rev_read(rb, ft.log) as i64;
    var st2 = rev_read(rb, ft.log) as i64;
    if rb.bits_left < 0 { return -1; }
    var n_w: i64 = 0;
    loop {
        if n_w >= 255 { return -1; }
        let e1 = ft.table[st1];
        weights[n_w] = e1.sym;
        n_w += 1;
        let prev1 = rb.bits_left;
        let b1 = rev_read(rb, e1.nb) as i64;
        if rb.bits_left < 0 {
            if prev1 != 0 || n_w >= 255 { return -1; }
            weights[n_w] = ft.table[st2].sym;
            n_w += 1;
            break;
        }
        st1 = e1.base + b1;
        if n_w >= 255 { return -1; }
        let e2 = ft.table[st2];
        weights[n_w] = e2.sym;
        n_w += 1;
        let prev2 = rb.bits_left;
        let b2 = rev_read(rb, e2.nb) as i64;
        if rb.bits_left < 0 {
            if prev2 != 0 || n_w >= 255 { return -1; }
            weights[n_w] = ft.table[st1].sym;
            n_w += 1;
            break;
        }
        st2 = e2.base + b2;
    }
    if !huff_build_from_weights(weights[..], n_w, out) { return -1; }
    return 1 + comp_sz;
}

// Fast 1-stream Huffman decode directly into pre-sized `dst[dst_off..dst_off+expect_n]`.
fn huff_decode_1x(ht: const HuffTable&, stream: const u8[:], dst: u8[:], dst_off: i64, expect_n: i64) -> bool {
    let mb = ht.max_bits;
    if !ht.ready || mb < 1 || mb > MAX_HUFF_BITS { return false; }
    if dst_off < 0 || expect_n < 0 || dst_off > dst.len || expect_n > dst.len - dst_off { return false; }
    var rb, ok = rev_init(stream);
    if !ok { return false; }
    let shift = (64 - mb) as! u64;
    var op = dst_off;
    let end = dst_off + expect_n;

    // Fast path: 4 symbols per 64-bit `load_le64` reload (`4 * 11 = 44 <= 57`), `& 2047` BCE-proved.
    while rb.byte_pos >= 16 && op + 4 <= end {
        rev_refill_fast(rb);
        let e0 = ht.table[((rb.bits >> shift) & 2047) as i64];
        let nb0 = (e0 & 0xFF) as i64;
        dst[op] = (e0 >> 8) as! u8;
        rb.bits <<= nb0 as! u64;

        let e1 = ht.table[((rb.bits >> shift) & 2047) as i64];
        let nb1 = (e1 & 0xFF) as i64;
        dst[op + 1] = (e1 >> 8) as! u8;
        rb.bits <<= nb1 as! u64;

        let e2 = ht.table[((rb.bits >> shift) & 2047) as i64];
        let nb2 = (e2 & 0xFF) as i64;
        dst[op + 2] = (e2 >> 8) as! u8;
        rb.bits <<= nb2 as! u64;

        let e3 = ht.table[((rb.bits >> shift) & 2047) as i64];
        let nb3 = (e3 & 0xFF) as i64;
        dst[op + 3] = (e3 >> 8) as! u8;
        rb.bits <<= nb3 as! u64;

        let tot = nb0 + nb1 + nb2 + nb3;
        rb.consumed += tot;
        rb.bits_left -= tot;
        op += 4;
    }

    while rb.bits_left > 0 {
        if op >= end { return false; }
        let idx = (rev_peek(rb, mb) & 2047) as i64;
        let e = ht.table[idx];
        dst[op] = (e >> 8) as! u8;
        rev_consume(rb, e & 0xFF);
        op += 1;
    }
    return rb.bits_left == 0 && op == end;
}

// 4-stream interleaved Huffman literal decoder (4x ILP, 16 literals per reload!).
fn huff_decode_4x(ht: const HuffTable&, s0: const u8[:], s1: const u8[:],
                  s2: const u8[:], s3: const u8[:], dst: u8[:], chunk: i64, last_chunk: i64) -> bool {
    let mb = ht.max_bits;
    if !ht.ready || mb < 1 || mb > MAX_HUFF_BITS { return false; }
    if chunk < 0 || last_chunk < 0 || chunk > dst.len / 3 || last_chunk > dst.len - chunk * 3 {
        return false;
    }
    var r0, ok0 = rev_init(s0);
    var r1, ok1 = rev_init(s1);
    var r2, ok2 = rev_init(s2);
    var r3, ok3 = rev_init(s3);
    if !ok0 || !ok1 || !ok2 || !ok3 { return false; }

    let shift = (64 - mb) as! u64;
    var o0: i64 = 0;
    var o1: i64 = chunk;
    var o2: i64 = chunk * 2;
    var o3: i64 = chunk * 3;
    let e0_lim = chunk;
    let e1_lim = chunk * 2;
    let e2_lim = chunk * 3;
    let e3_lim = chunk * 3 + last_chunk;

    // Interleaved 4-stream fast loop: 4 reloads -> 16 literals decoded with 4 independent dependency chains!
    while r0.byte_pos >= 16 && r1.byte_pos >= 16 && r2.byte_pos >= 16 && r3.byte_pos >= 16 &&
          o0 + 4 <= e0_lim && o3 + 4 <= e3_lim {
        rev_refill_fast(r0);
        rev_refill_fast(r1);
        rev_refill_fast(r2);
        rev_refill_fast(r3);

        var c0: i64 = 0;
        var c1: i64 = 0;
        var c2: i64 = 0;
        var c3: i64 = 0;
        var w0: u32 = 0;
        var w1: u32 = 0;
        var w2: u32 = 0;
        var w3: u32 = 0;
        for k in 0..4 {
            let t0 = ht.table[((r0.bits >> shift) & 2047) as i64];
            let t1 = ht.table[((r1.bits >> shift) & 2047) as i64];
            let t2 = ht.table[((r2.bits >> shift) & 2047) as i64];
            let t3 = ht.table[((r3.bits >> shift) & 2047) as i64];
            let sh = (k * 8) as! u32;
            w0 |= ((t0 >> 8) as u32) << sh;
            w1 |= ((t1 >> 8) as u32) << sh;
            w2 |= ((t2 >> 8) as u32) << sh;
            w3 |= ((t3 >> 8) as u32) << sh;
            let n0 = (t0 & 0xFF) as i64;
            let n1 = (t1 & 0xFF) as i64;
            let n2 = (t2 & 0xFF) as i64;
            let n3 = (t3 & 0xFF) as i64;
            r0.bits <<= n0 as! u64;
            r1.bits <<= n1 as! u64;
            r2.bits <<= n2 as! u64;
            r3.bits <<= n3 as! u64;
            c0 += n0;
            c1 += n1;
            c2 += n2;
            c3 += n3;
        }
        store_le32(dst, o0, w0);
        store_le32(dst, o1, w1);
        store_le32(dst, o2, w2);
        store_le32(dst, o3, w3);
        r0.consumed += c0; r0.bits_left -= c0; o0 += 4;
        r1.consumed += c1; r1.bits_left -= c1; o1 += 4;
        r2.consumed += c2; r2.bits_left -= c2; o2 += 4;
        r3.consumed += c3; r3.bits_left -= c3; o3 += 4;
    }

    // Drain tails of each stream safely.
    while r0.bits_left > 0 {
        if o0 >= e0_lim { return false; }
        let t = ht.table[(rev_peek(r0, mb) & 2047) as i64];
        dst[o0] = (t >> 8) as! u8;
        rev_consume(r0, t & 0xFF);
        o0 += 1;
    }
    while r1.bits_left > 0 {
        if o1 >= e1_lim { return false; }
        let t = ht.table[(rev_peek(r1, mb) & 2047) as i64];
        dst[o1] = (t >> 8) as! u8;
        rev_consume(r1, t & 0xFF);
        o1 += 1;
    }
    while r2.bits_left > 0 {
        if o2 >= e2_lim { return false; }
        let t = ht.table[(rev_peek(r2, mb) & 2047) as i64];
        dst[o2] = (t >> 8) as! u8;
        rev_consume(r2, t & 0xFF);
        o2 += 1;
    }
    while r3.bits_left > 0 {
        if o3 >= e3_lim { return false; }
        let t = ht.table[(rev_peek(r3, mb) & 2047) as i64];
        dst[o3] = (t >> 8) as! u8;
        rev_consume(r3, t & 0xFF);
        o3 += 1;
    }
    return r0.bits_left == 0 && o0 == e0_lim &&
           r1.bits_left == 0 && o1 == e1_lim &&
           r2.bits_left == 0 && o2 == e2_lim &&
           r3.bits_left == 0 && o3 == e3_lim;
}

// ---- Predefined Sequence Tables & Extra-Bit Tables (RFC 8878 §3.1.1.3.2) ----
const LL_DEFAULT: i16[36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2,
    2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1, -1, -1, -1, -1,
];
const OF_DEFAULT: i16[29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];
const ML_DEFAULT: i16[53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const LL_BASE: i64[36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024,
    2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_BITS: u8[36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

const ML_BASE: i64[53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: u8[53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

struct PredefFseEnc {
    ll_enc:  u16[2304], // 36 * 64: `(prev_st << 8) | nb`
    ll_init: u8[36],
    of_enc:  u16[928],  // 29 * 32
    of_init: u8[29],
    ml_enc:  u16[3392], // 53 * 64
    ml_init: u8[53],
}

// Pre-baked `.rodata` predefined FSE decode (640 B) & encode (13.4 KiB) tables (`CP-130`):
// 0 bytes in `gs_globals_t`, 0 worker startup init, 0 comptime tax, and 0 per-block `fse_build`!
const PREDEF_LL_DEC: FseEntry[64] = [
    FseEntry{sym:0,nb:4,base:0}, FseEntry{sym:0,nb:4,base:16}, FseEntry{sym:1,nb:5,base:32}, FseEntry{sym:3,nb:5,base:0},
    FseEntry{sym:4,nb:5,base:0}, FseEntry{sym:6,nb:5,base:0}, FseEntry{sym:7,nb:5,base:0}, FseEntry{sym:9,nb:5,base:0},
    FseEntry{sym:10,nb:5,base:0}, FseEntry{sym:12,nb:5,base:0}, FseEntry{sym:14,nb:6,base:0}, FseEntry{sym:16,nb:5,base:0},
    FseEntry{sym:18,nb:5,base:0}, FseEntry{sym:19,nb:5,base:0}, FseEntry{sym:21,nb:5,base:0}, FseEntry{sym:22,nb:5,base:0},
    FseEntry{sym:24,nb:5,base:0}, FseEntry{sym:25,nb:5,base:32}, FseEntry{sym:26,nb:5,base:0}, FseEntry{sym:27,nb:6,base:0},
    FseEntry{sym:29,nb:6,base:0}, FseEntry{sym:31,nb:6,base:0}, FseEntry{sym:0,nb:4,base:32}, FseEntry{sym:1,nb:4,base:0},
    FseEntry{sym:2,nb:5,base:0}, FseEntry{sym:4,nb:5,base:32}, FseEntry{sym:5,nb:5,base:0}, FseEntry{sym:7,nb:5,base:32},
    FseEntry{sym:8,nb:5,base:0}, FseEntry{sym:10,nb:5,base:32}, FseEntry{sym:11,nb:5,base:0}, FseEntry{sym:13,nb:6,base:0},
    FseEntry{sym:16,nb:5,base:32}, FseEntry{sym:17,nb:5,base:0}, FseEntry{sym:19,nb:5,base:32}, FseEntry{sym:20,nb:5,base:0},
    FseEntry{sym:22,nb:5,base:32}, FseEntry{sym:23,nb:5,base:0}, FseEntry{sym:25,nb:4,base:0}, FseEntry{sym:25,nb:4,base:16},
    FseEntry{sym:26,nb:5,base:32}, FseEntry{sym:28,nb:6,base:0}, FseEntry{sym:30,nb:6,base:0}, FseEntry{sym:0,nb:4,base:48},
    FseEntry{sym:1,nb:4,base:16}, FseEntry{sym:2,nb:5,base:32}, FseEntry{sym:3,nb:5,base:32}, FseEntry{sym:5,nb:5,base:32},
    FseEntry{sym:6,nb:5,base:32}, FseEntry{sym:8,nb:5,base:32}, FseEntry{sym:9,nb:5,base:32}, FseEntry{sym:11,nb:5,base:32},
    FseEntry{sym:12,nb:5,base:32}, FseEntry{sym:15,nb:6,base:0}, FseEntry{sym:17,nb:5,base:32}, FseEntry{sym:18,nb:5,base:32},
    FseEntry{sym:20,nb:5,base:32}, FseEntry{sym:21,nb:5,base:32}, FseEntry{sym:23,nb:5,base:32}, FseEntry{sym:24,nb:5,base:32},
    FseEntry{sym:35,nb:6,base:0}, FseEntry{sym:34,nb:6,base:0}, FseEntry{sym:33,nb:6,base:0}, FseEntry{sym:32,nb:6,base:0},
];
const PREDEF_OF_DEC: FseEntry[32] = [
    FseEntry{sym:0,nb:5,base:0}, FseEntry{sym:6,nb:4,base:0}, FseEntry{sym:9,nb:5,base:0}, FseEntry{sym:15,nb:5,base:0},
    FseEntry{sym:21,nb:5,base:0}, FseEntry{sym:3,nb:5,base:0}, FseEntry{sym:7,nb:4,base:0}, FseEntry{sym:12,nb:5,base:0},
    FseEntry{sym:18,nb:5,base:0}, FseEntry{sym:23,nb:5,base:0}, FseEntry{sym:5,nb:5,base:0}, FseEntry{sym:8,nb:4,base:0},
    FseEntry{sym:14,nb:5,base:0}, FseEntry{sym:20,nb:5,base:0}, FseEntry{sym:2,nb:5,base:0}, FseEntry{sym:7,nb:4,base:16},
    FseEntry{sym:11,nb:5,base:0}, FseEntry{sym:17,nb:5,base:0}, FseEntry{sym:22,nb:5,base:0}, FseEntry{sym:4,nb:5,base:0},
    FseEntry{sym:8,nb:4,base:16}, FseEntry{sym:13,nb:5,base:0}, FseEntry{sym:19,nb:5,base:0}, FseEntry{sym:1,nb:5,base:0},
    FseEntry{sym:6,nb:4,base:16}, FseEntry{sym:10,nb:5,base:0}, FseEntry{sym:16,nb:5,base:0}, FseEntry{sym:28,nb:5,base:0},
    FseEntry{sym:27,nb:5,base:0}, FseEntry{sym:26,nb:5,base:0}, FseEntry{sym:25,nb:5,base:0}, FseEntry{sym:24,nb:5,base:0},
];
const PREDEF_ML_DEC: FseEntry[64] = [
    FseEntry{sym:0,nb:6,base:0}, FseEntry{sym:1,nb:4,base:0}, FseEntry{sym:2,nb:5,base:32}, FseEntry{sym:3,nb:5,base:0},
    FseEntry{sym:5,nb:5,base:0}, FseEntry{sym:6,nb:5,base:0}, FseEntry{sym:8,nb:5,base:0}, FseEntry{sym:10,nb:6,base:0},
    FseEntry{sym:13,nb:6,base:0}, FseEntry{sym:16,nb:6,base:0}, FseEntry{sym:19,nb:6,base:0}, FseEntry{sym:22,nb:6,base:0},
    FseEntry{sym:25,nb:6,base:0}, FseEntry{sym:28,nb:6,base:0}, FseEntry{sym:31,nb:6,base:0}, FseEntry{sym:33,nb:6,base:0},
    FseEntry{sym:35,nb:6,base:0}, FseEntry{sym:37,nb:6,base:0}, FseEntry{sym:39,nb:6,base:0}, FseEntry{sym:41,nb:6,base:0},
    FseEntry{sym:43,nb:6,base:0}, FseEntry{sym:45,nb:6,base:0}, FseEntry{sym:1,nb:4,base:16}, FseEntry{sym:2,nb:4,base:0},
    FseEntry{sym:3,nb:5,base:32}, FseEntry{sym:4,nb:5,base:0}, FseEntry{sym:6,nb:5,base:32}, FseEntry{sym:7,nb:5,base:0},
    FseEntry{sym:9,nb:6,base:0}, FseEntry{sym:12,nb:6,base:0}, FseEntry{sym:15,nb:6,base:0}, FseEntry{sym:18,nb:6,base:0},
    FseEntry{sym:21,nb:6,base:0}, FseEntry{sym:24,nb:6,base:0}, FseEntry{sym:27,nb:6,base:0}, FseEntry{sym:30,nb:6,base:0},
    FseEntry{sym:32,nb:6,base:0}, FseEntry{sym:34,nb:6,base:0}, FseEntry{sym:36,nb:6,base:0}, FseEntry{sym:38,nb:6,base:0},
    FseEntry{sym:40,nb:6,base:0}, FseEntry{sym:42,nb:6,base:0}, FseEntry{sym:44,nb:6,base:0}, FseEntry{sym:1,nb:4,base:32},
    FseEntry{sym:1,nb:4,base:48}, FseEntry{sym:2,nb:4,base:16}, FseEntry{sym:4,nb:5,base:32}, FseEntry{sym:5,nb:5,base:32},
    FseEntry{sym:7,nb:5,base:32}, FseEntry{sym:8,nb:5,base:32}, FseEntry{sym:11,nb:6,base:0}, FseEntry{sym:14,nb:6,base:0},
    FseEntry{sym:17,nb:6,base:0}, FseEntry{sym:20,nb:6,base:0}, FseEntry{sym:23,nb:6,base:0}, FseEntry{sym:26,nb:6,base:0},
    FseEntry{sym:29,nb:6,base:0}, FseEntry{sym:52,nb:6,base:0}, FseEntry{sym:51,nb:6,base:0}, FseEntry{sym:50,nb:6,base:0},
    FseEntry{sym:49,nb:6,base:0}, FseEntry{sym:48,nb:6,base:0}, FseEntry{sym:47,nb:6,base:0}, FseEntry{sym:46,nb:6,base:0},
];
const PREDEF_FSE_ENC: PredefFseEnc = PredefFseEnc {
    ll_enc: [
        4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260,
        5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012,
        5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268,
        517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517,
        6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149,
        11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525, 11525,
        773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773,
        11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781,
        1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029,
        6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405,
        6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661,
        12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037,
        1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285,
        12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293,
        1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541,
        6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917,
        7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173,
        12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549,
        1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797,
        12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805, 12805,
        2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053,
        7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429,
        7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685,
        13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061, 13061,
        2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309,
        13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317, 13317,
        7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942,
        7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942,
        2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566,
        2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566,
        13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574,
        13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574,
        2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821, 2821,
        8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197, 8197,
        8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453, 8453,
        13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829, 13829,
        3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077,
        14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085, 14085,
        3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333,
        8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709, 8709,
        8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965, 8965,
        14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341, 14341,
        3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589,
        14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597, 14597,
        3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845, 3845,
        9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221, 9221,
        9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477, 9477,
        14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853, 14853,
        4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101,
        15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109, 15109,
        9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9732, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988, 9988,
        4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357,
        4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613,
        10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245, 10245,
        4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870,
        4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870,
        10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502,
        10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502,
        5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126,
        5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126,
        10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758,
        10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758,
        5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382,
        5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382,
        16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134,
        16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134,
        15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878,
        15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878,
        15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622,
        15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622,
        15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366,
        15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366,
    ],
    ll_init: [
        43, 44, 45, 46, 25, 47, 48, 27, 49, 50, 29, 51, 52, 31, 10, 53, 32, 54, 55, 34, 56, 57, 36, 58, 59, 39, 40, 19, 41, 20, 42, 21, 63, 62, 61, 60,
    ],
    of_enc: [
        5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5,
        5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893, 5893,
        3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589, 3589,
        1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285,
        4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869, 4869,
        2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565, 2565,
        260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148, 6148,
        1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 1540, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844, 3844,
        2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 2820, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124, 5124,
        517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517,
        6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405,
        4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101, 4101,
        1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797, 1797,
        5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381, 5381,
        3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077, 3077,
        773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773,
        6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661,
        4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357, 4357,
        2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053, 2053,
        5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637, 5637,
        3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333, 3333,
        1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029,
        4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613, 4613,
        2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309, 2309,
        7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941, 7941,
        7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685, 7685,
        7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429, 7429,
        7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173, 7173,
        6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917,
    ],
    of_init: [
        0, 23, 14, 5, 19, 10, 24, 15, 20, 2, 25, 16, 7, 21, 12, 3, 26, 17, 8, 22, 13, 4, 18, 9, 31, 30, 29, 28, 27,
    ],
    ml_enc: [
        6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
        6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
        260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 260, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636, 5636,
        11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11012, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268, 11268,
        5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 5892, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524, 11524,
        517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517, 517,
        773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773, 773,
        6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149, 6149,
        6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405, 6405,
        11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781, 11781,
        1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029, 1029,
        12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037, 12037,
        1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285, 1285,
        6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661, 6661,
        6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917, 6917,
        12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293, 12293,
        1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541, 1541,
        12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549, 12549,
        7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174,
        7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174, 7174,
        1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798,
        1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798, 1798,
        12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806,
        12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806, 12806,
        7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430,
        7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430, 7430,
        2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054,
        2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054, 2054,
        13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062,
        13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062, 13062,
        7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686,
        7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686, 7686,
        2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310,
        2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310, 2310,
        13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318,
        13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318, 13318,
        7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942,
        7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942, 7942,
        2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566,
        2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566, 2566,
        13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574,
        13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574, 13574,
        8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198,
        8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198, 8198,
        2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822,
        2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822, 2822,
        13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830,
        13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830, 13830,
        8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454,
        8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454, 8454,
        3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078,
        3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078, 3078,
        14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086,
        14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086, 14086,
        8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710,
        8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710, 8710,
        3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334,
        3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334, 3334,
        14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342,
        14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342, 14342,
        8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966,
        8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966, 8966,
        3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590,
        3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590, 3590,
        9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222,
        9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222, 9222,
        3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846,
        3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846, 3846,
        9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478,
        9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478, 9478,
        4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102,
        4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102, 4102,
        9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734,
        9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734, 9734,
        4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358,
        4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358, 4358,
        9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990,
        9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990, 9990,
        4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614,
        4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614, 4614,
        10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246,
        10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246, 10246,
        4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870,
        4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870, 4870,
        10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502,
        10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502, 10502,
        5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126,
        5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126, 5126,
        10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758,
        10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758, 10758,
        5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382,
        5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382, 5382,
        16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134,
        16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134, 16134,
        15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878,
        15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878, 15878,
        15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622,
        15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622, 15622,
        15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366,
        15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366, 15366,
        15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110,
        15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110, 15110,
        14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854,
        14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854, 14854,
        14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598,
        14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598, 14598,
    ],
    ml_init: [
        0, 44, 45, 24, 46, 47, 26, 48, 49, 28, 7, 50, 29, 8, 51, 30, 9, 52, 31, 10, 53, 32, 11, 54, 33, 12, 55, 34, 13, 56, 35, 14,
        36, 15, 37, 16, 38, 17, 39, 18, 40, 19, 41, 20, 42, 21, 63, 62, 61, 60, 59, 58, 57,
    ],
};

struct FrameState {
    huff:     HuffTable,
    ll_fse:   FseTable,
    of_fse:   FseTable,
    ml_fse:   FseTable,
    rep:      i64[3],
    lits_buf: u8[131104], // 128 KiB + 32 B wildcopy slack (zero per-block `memset`)
    lits_len: i64 = 0,
}

// Populates fused 8B `tab.seq` entries (`kind`: 0=LL, 1=ML, 2=OF) and validates `sym <= max_sym` once per block!
fn fuse_seq_table(tab: FseTable&, kind: i64, max_sym: i64) -> bool {
    let sz: i64 = 1 << (tab.log as! u64);
    for i in 0..sz {
        let e = tab.table[i];
        let s = e.sym as i64;
        if s > max_sym { return false; }
        let bv: u32 = if kind == 0 {
            LL_BASE[s] as! u32
        } else if kind == 1 {
            ML_BASE[s] as! u32
        } else {
            ((1 as u32) << (s as! u32))
        };
        let eb: u8 = if kind == 0 {
            LL_BITS[s]
        } else if kind == 1 {
            ML_BITS[s]
        } else {
            e.sym
        };
        tab.seq[i] = SeqFseEntry { base_val: bv, fse_base: e.base, extra_bits: eb, nb: e.nb };
    }
    return true;
}

fn load_seq_table(src: const u8[:], p: i64&, mode: u8, predef: const FseEntry[:],
                  def_log: i64, max_sym: i64, max_log: i64, kind: i64, tab: FseTable&) -> bool {
    if mode == 0 {
        for i in 0..predef.len { tab.table[i] = predef[i]; }
        tab.log = def_log;
        tab.ready = fuse_seq_table(tab, kind, max_sym);
        return tab.ready;
    }
    if mode == 1 {
        if p >= src.len { return false; }
        fse_build_rle(src[p], tab);
        p += 1;
        tab.ready = fuse_seq_table(tab, kind, max_sym);
        return tab.ready;
    }
    if mode == 2 {
        let used = fse_read_table(src[p..], max_sym, max_log, tab);
        if used < 0 { return false; }
        p += used;
        tab.ready = fuse_seq_table(tab, kind, max_sym);
        return tab.ready;
    }
    return tab.ready;
}

fn decode_literals(blk: const u8[:], fs: FrameState&, blk_max: i64) -> i64 {
    if blk.len == 0 { return -1; }
    let b0 = blk[0] as i64;
    let ltype = b0 & 3;
    let sfmt = (b0 >> 2) & 3;
    fs.lits_len = 0;

    if ltype == 0 || ltype == 1 {
        var hdr_sz: i64 = 1;
        var regen:  i64 = 0;
        if sfmt == 0 || sfmt == 2 {
            regen = b0 >> 3;
        } else if sfmt == 1 {
            if blk.len < 2 { return -1; }
            hdr_sz = 2;
            regen = (b0 >> 4) | ((blk[1] as i64) << 4);
        } else {
            if blk.len < 3 { return -1; }
            hdr_sz = 3;
            regen = (b0 >> 4) | ((blk[1] as i64) << 4) | ((blk[2] as i64) << 12);
        }
        if regen > blk_max { return -1; }
        if ltype == 0 {
            if hdr_sz + regen > blk.len { return -1; }
            if regen > 0 { fs.lits_buf[0..regen].copy_from(blk[hdr_sz..hdr_sz + regen]); }
            fs.lits_len = regen;
            return hdr_sz + regen;
        }
        if hdr_sz + 1 > blk.len { return -1; }
        let fill_b = blk[hdr_sz];
        if regen > 0 {
            let pat = (fill_b as u64) * 0x0101010101010101;
            var k: i64 = 0;
            while k < regen {
                store_le64(fs.lits_buf[..], k, pat);
                k += 8;
            }
        }
        fs.lits_len = regen;
        return hdr_sz + 1;
    }

    // Compressed (2) or Treeless (3) Huffman literals.
    var hdr_sz: i64 = 0;
    var regen:  i64 = 0;
    var comp:   i64 = 0;
    let four_streams = sfmt != 0;
    if sfmt == 0 || sfmt == 1 {
        if blk.len < 3 { return -1; }
        hdr_sz = 3;
        let v = (b0 as u64) | ((blk[1] as u64) << 8) | ((blk[2] as u64) << 16);
        regen = ((v >> 4) & 1023) as i64;
        comp = ((v >> 14) & 1023) as i64;
    } else if sfmt == 2 {
        if blk.len < 4 { return -1; }
        hdr_sz = 4;
        let v = load_le32(blk, 0);
        regen = ((v >> 4) & 16383) as i64;
        comp = ((v >> 18) & 16383) as i64;
    } else {
        if blk.len < 5 { return -1; }
        hdr_sz = 5;
        let v = load_le32(blk, 0) | ((blk[4] as u64) << 32);
        regen = ((v >> 4) & 262143) as i64;
        comp = ((v >> 22) & 262143) as i64;
    }
    if regen > blk_max || hdr_sz + comp > blk.len { return -1; }
    var p = hdr_sz;
    let end_p = hdr_sz + comp;

    if ltype == 2 {
        let used = huff_read_table(blk[p..end_p], fs.huff);
        if used < 0 { return -1; }
        p += used;
    } else if !fs.huff.ready {
        return -1;
    }

    if !four_streams {
        if !huff_decode_1x(fs.huff, blk[p..end_p], fs.lits_buf[..], 0, regen) { return -1; }
        fs.lits_len = regen;
        return end_p;
    }
    if p + 6 > end_p { return -1; }
    let s1 = load_le16(blk, p) as i64;
    let s2 = load_le16(blk, p + 2) as i64;
    let s3 = load_le16(blk, p + 4) as i64;
    p += 6;
    let s4 = end_p - p - s1 - s2 - s3;
    if s1 <= 0 || s2 <= 0 || s3 <= 0 || s4 <= 0 { return -1; }
    let chunk = (regen + 3) / 4;
    let last_chunk = regen - 3 * chunk;
    if last_chunk < 0 { return -1; }
    let p1 = p + s1;
    let p2 = p1 + s2;
    let p3 = p2 + s3;
    if !huff_decode_4x(fs.huff, blk[p..p1], blk[p1..p2], blk[p2..p3], blk[p3..p3 + s4],
                       fs.lits_buf[..], chunk, last_chunk) {
        return -1;
    }
    fs.lits_len = regen;
    return end_p;
}

// Decodes a compressed block directly into pre-allocated `win[op..]` (zero `memset`!).
// Caller guarantees `op + blk_max + 32 <= win.len`.
fn decode_compressed_block_into(blk: const u8[:], fs: FrameState&, win: u8[:], op_ref: i64&,
                                hist_avail_base: i64, win_size: i64, blk_max: i64, rem_max_out: i64) -> bool {
    let blk_start = op_ref;
    let lit_end = decode_literals(blk, fs, blk_max);
    if lit_end < 0 || lit_end >= blk.len { return false; }

    var p = lit_end;
    let b0 = blk[p] as i64;
    p += 1;
    var n_seq: i64 = 0;
    if b0 == 0 {
        n_seq = 0;
    } else if b0 < 128 {
        n_seq = b0;
    } else if b0 < 255 {
        if p >= blk.len { return false; }
        n_seq = ((b0 - 128) << 8) + blk[p];
        p += 1;
    } else {
        if p + 2 > blk.len { return false; }
        n_seq = (load_le16(blk, p) as i64) + 32512;
        p += 2;
    }

    let lits_len = fs.lits_len;
    if n_seq == 0 {
        if p != blk.len { return false; }
        if lits_len > rem_max_out || lits_len > blk_max { return false; }
        if lits_len > 0 { win[blk_start..blk_start + lits_len].copy_from(fs.lits_buf[..lits_len]); }
        op_ref = blk_start + lits_len;
        return true;
    }

    if p >= blk.len { return false; }
    let modes = blk[p];
    p += 1;
    if (modes & 3) != 0 { return false; }
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    if !load_seq_table(blk, p, ll_mode, PREDEF_LL_DEC[..], 6, 35, 9, 0, fs.ll_fse) { return false; }
    if !load_seq_table(blk, p, of_mode, PREDEF_OF_DEC[..], 5, 31, 8, 2, fs.of_fse) { return false; }
    if !load_seq_table(blk, p, ml_mode, PREDEF_ML_DEC[..], 6, 52, 9, 1, fs.ml_fse) { return false; }

    var rb, ok_rb = rev_init(blk[p..]);
    if !ok_rb { return false; }

    var ll_st = rev_read(rb, fs.ll_fse.log) as i64;
    var of_st = rev_read(rb, fs.of_fse.log) as i64;
    var ml_st = rev_read(rb, fs.ml_fse.log) as i64;
    if rb.bits_left < 0 { return false; }

    var op = blk_start;
    let blk_cap = blk_start + min(blk_max, rem_max_out);
    var lit_pos: i64 = 0;
    var r0 = fs.rep[0];
    var r1 = fs.rep[1];
    var r2 = fs.rep[2];

    for seq_i in 0..n_seq {
        let ll_e = fs.ll_fse.seq[ll_st];
        let of_e = fs.of_fse.seq[of_st];
        let ml_e = fs.ml_fse.seq[ml_st];
        let of_code = of_e.extra_bits as i64;
        let ml_b_cnt = ml_e.extra_bits as i64;
        let ll_b_cnt = ll_e.extra_bits as i64;

        // Single branchless refill covers OF+ML+LL extra bits in the common case (`<= 56` bits).
        rev_refill(rb);
        let of_extra = rev_read_norefill(rb, of_code) as i64;
        var ml_extra: i64 = 0;
        var ll_extra: i64 = 0;
        if likely(of_code + ml_b_cnt + ll_b_cnt <= 56) {
            ml_extra = rev_read_norefill(rb, ml_b_cnt) as i64;
            ll_extra = rev_read_norefill(rb, ll_b_cnt) as i64;
        } else {
            ml_extra = rev_read(rb, ml_b_cnt) as i64;
            ll_extra = rev_read(rb, ll_b_cnt) as i64;
        }
        if unlikely(rb.bits_left < 0) { return false; }

        let of_val: i64 = of_e.base_val + of_extra;
        let ml = ml_e.base_val + ml_extra;
        let ll = ll_e.base_val + ll_extra;

        var offset: i64 = 0;
        if of_code > 1 {
            offset = of_val - 3;
            r2 = r1;
            r1 = r0;
            r0 = offset;
        } else {
            let idx = of_val - 1 + (if ll == 0 { 1 } else { 0 });
            if idx == 0 {
                offset = r0;
            } else if idx == 1 {
                offset = r1;
                r1 = r0;
                r0 = offset;
            } else if idx == 2 {
                offset = r2;
                r2 = r1;
                r1 = r0;
                r0 = offset;
            } else {
                offset = r0 - 1;
                if unlikely(offset <= 0) { return false; }
                r2 = r1;
                r1 = r0;
                r0 = offset;
            }
        }

        if unlikely(ll > lits_len - lit_pos || op + ll + ml > blk_cap) { return false; }
        if ll > 0 {
            if likely(ll <= 16) {
                store_le64(win, op, load_le64(fs.lits_buf[..], lit_pos));
                if ll > 8 {
                    store_le64(win, op + 8, load_le64(fs.lits_buf[..], lit_pos + 8));
                }
            } else {
                win[op..op + ll].copy_from(fs.lits_buf[lit_pos..lit_pos + ll]);
            }
            op += ll;
            lit_pos += ll;
        }

        let avail = op - hist_avail_base;
        if unlikely(offset <= 0 || offset > avail || offset > win_size) { return false; }
        compress_core::wildcopy16(win, op, op - offset, ml);
        op += ml;

        if likely(seq_i + 1 < n_seq) {
            // Single refill covers LL + ML + OF FSE state update (`<= 9 + 9 + 8 = 26 <= 56` bits!).
            rev_refill(rb);
            let ll_b = rev_read_norefill(rb, ll_e.nb) as i64;
            let ml_b = rev_read_norefill(rb, ml_e.nb) as i64;
            let of_b = rev_read_norefill(rb, of_e.nb) as i64;
            if unlikely(rb.bits_left < 0) { return false; }
            ll_st = ll_e.fse_base + ll_b;
            ml_st = ml_e.fse_base + ml_b;
            of_st = of_e.fse_base + of_b;
        }
    }

    fs.rep[0] = r0;
    fs.rep[1] = r1;
    fs.rep[2] = r2;
    if rb.bits_left != 0 { return false; }

    let rem_lits = lits_len - lit_pos;
    if rem_lits > 0 {
        if op + rem_lits > blk_cap { return false; }
        win[op..op + rem_lits].copy_from(fs.lits_buf[lit_pos..lits_len]);
        op += rem_lits;
    }
    op_ref = op;
    return true;
}

// ---- RFC 8878 §5 Dictionary (Raw Content-Only & Formatted `0xEC30A437`) ----

struct ZstdDict {
    id:              u32 = 0,
    has_tables:      bool = false,
    init_htab_ready: bool = false,
    dict_take:       i64 = 0,
    huff:            HuffTable,
    ll_fse:          FseTable,
    of_fse:          FseTable,
    ml_fse:          FseTable,
    rep:             i64[3],
    // Stage 53A (`CP-207b`): Precomputed LZ77 dictionary hash table (`19.1x` faster per-frame dict compression!).
    init_htab:       i32[4096],
    content:         u8[>..] = [],
}

fn zstd_dict_precompute_htab(dict: ZstdDict&) {
    let dt = min(dict.content.len, 65536);
    dict.dict_take = dt;
    for i in 0..4096 { dict.init_htab[i] = -1; }
    if dt > 0 {
        let dstart = dict.content.len - dt;
        let tail = dict.content[dstart..dict.content.len];
        var di: i64 = 0;
        while di + 4 <= dt {
            let h = compress_core::hash4(load_le32(tail, di) as! u32, 20);
            dict.init_htab[h] = di as! i32;
            di += 1;
        }
    }
    dict.init_htab_ready = true;
}

// Loads a raw content-only or RFC 8878 §5 formatted (`0xEC30A437`) Zstd dictionary.
fn zstd_dict_load(raw: const u8[:], dict: ZstdDict&) -> bool {
    if raw.len > 16777216 { return false; }
    dict.id = 0;
    dict.has_tables = false;
    dict.init_htab_ready = false;
    dict.dict_take = 0;
    dict.huff.ready = false;
    dict.ll_fse.ready = false;
    dict.of_fse.ready = false;
    dict.ml_fse.ready = false;
    dict.rep[0] = 1;
    dict.rep[1] = 4;
    dict.rep[2] = 8;
    dict.content.clear();
    if raw.len >= 8 && (load_le32(raw, 0) as! u32) == MAGIC_DICT {
        let did = load_le32(raw, 4) as! u32;
        if did == 0 { return false; }
        var p: i64 = 8;
        let hu = huff_read_table(raw[p..], dict.huff);
        if hu < 0 { return false; }
        p += hu;
        let ou = fse_read_table(raw[p..], 31, 8, dict.of_fse);
        if ou < 0 || !fuse_seq_table(dict.of_fse, 2, 31) { return false; }
        p += ou;
        let mu = fse_read_table(raw[p..], 52, 9, dict.ml_fse);
        if mu < 0 || !fuse_seq_table(dict.ml_fse, 1, 52) { return false; }
        p += mu;
        let lu = fse_read_table(raw[p..], 35, 9, dict.ll_fse);
        if lu < 0 || !fuse_seq_table(dict.ll_fse, 0, 35) { return false; }
        p += lu;
        if p + 12 > raw.len { return false; }
        let r0 = (load_le32(raw, p) as! u32) as i64;
        let r1 = (load_le32(raw, p + 4) as! u32) as i64;
        let r2 = (load_le32(raw, p + 8) as! u32) as i64;
        p += 12;
        let clen = raw.len - p;
        if r0 <= 0 || r1 <= 0 || r2 <= 0 || r0 > clen || r1 > clen || r2 > clen { return false; }
        dict.id = did;
        dict.has_tables = true;
        dict.rep[0] = r0;
        dict.rep[1] = r1;
        dict.rep[2] = r2;
        if clen > 0 { dict.content.append(raw[p..]); }
        zstd_dict_precompute_htab(dict);
        return true;
    }
    if raw.len > 0 { dict.content.append(raw); }
    zstd_dict_precompute_htab(dict);
    return true;
}

// ---- Streaming Pull-Iterator Zstd Decoder (`ZstdDec` — 128 KiB L2-hot blocks, 0 materialization) ----

const DEFAULT_MAX_WIN:   i64 = 8388608; // 8 MiB default window cap (explicit 5% unblock via `max_win`)
const DEFAULT_MAX_RATIO: i64 = 512;     // 512:1 bomb guard after `RATIO_MIN_OUT` (kills 1032:1..66,000:1 bombs; `0` = disabled)
const RATIO_MIN_OUT:     i64 = 65536;   // 64 KiB grace floor so tiny legitimate payloads never trip ratio

struct ZstdDec {
    p:           i64        = 0,
    max_out:     i64        = 268435456,
    max_win:     i64        = DEFAULT_MAX_WIN,
    max_ratio:   i64        = DEFAULT_MAX_RATIO,
    total_out:   i64        = 0,
    in_frame:    bool       = false,
    has_cksum:   bool       = false,
    fcs:         i64        = -1,
    win_size:    i64        = 0,
    hist_win:    i64        = 0, // `max(win_size, loaded_dict_len)` for RFC 8878 §3.1.1.4 dict lookback
    blk_max:     i64        = 0,
    frame_out:   i64        = 0,
    hist_base:   i64        = 0,
    op:          i64        = 0,
    done:        bool       = false,
    err:         bool       = false,
    xxh:         Xxh64,
    fs:          FrameState,
    win:         u8[>..],
}

pure inline fn zstd_ratio_exceeded(total_out: i64, src_len: i64, max_ratio: i64) -> bool {
    if max_ratio <= 0 || total_out <= RATIO_MIN_OUT { return false; }
    let in_sz = if src_len > 0 { src_len } else { 1 };
    if in_sz > 9223372036854775807 / max_ratio { return false; }
    return total_out > max_ratio * in_sz;
}

fn zstd_dec_init(d: ZstdDec&, max_out: i64 = 268435456,
                 max_win: i64 = DEFAULT_MAX_WIN, max_ratio: i64 = DEFAULT_MAX_RATIO) {
    d.p = 0;
    d.max_out = if max_out < 0 { 0 } else { max_out };
    d.max_win = if max_win < 0 { 0 } else { max_win };
    d.max_ratio = if max_ratio < 0 { 0 } else { max_ratio };
    d.total_out = 0;
    d.in_frame = false;
    d.has_cksum = false;
    d.fcs = -1;
    d.win_size = 0;
    d.hist_win = 0;
    d.blk_max = 0;
    d.frame_out = 0;
    d.hist_base = 0;
    d.op = 0;
    d.done = false;
    d.err = max_out < 0 || max_win < 0 || max_ratio < 0;
    d.fs.rep[0] = 1;
    d.fs.rep[1] = 4;
    d.fs.rep[2] = 8;
}

fn zstd_ensure_win_space(d: ZstdDec&, need_block: i64) {
    // Keep at least `d.hist_win` history bytes + `need_block + 64` slack in `d.win`.
    let slack = need_block + 64;
    if d.op + slack <= d.win.len { return; }
    let avail_hist = d.op - d.hist_base;
    let keep = min(avail_hist, d.hist_win);
    // Amortize slides: allow `2x` window headroom (up to `hist_win + 4 MiB`).
    let eff_win = max(min(d.win_size, d.max_out), keep);
    let extra_headroom = min(max(eff_win, MAX_BLOCK_SIZE * 2), 4194304);
    let cap_target = eff_win + extra_headroom + MAX_BLOCK_SIZE + 64;
    if d.win.len >= cap_target && keep + slack <= d.win.len {
        let drop = d.op - keep;
        if keep > 0 && drop > 0 {
            d.win[0..keep].copy_from(d.win[drop..d.op]);
        }
        d.hist_base = 0;
        d.op = keep;
        return;
    }
    var new_sz = d.win.len * 2;
    let init_floor = if d.fcs >= 0 { min(d.fcs, 262144) + 64 } else { 262144 + 64 };
    if new_sz < init_floor { new_sz = init_floor; }
    if new_sz > cap_target { new_sz = cap_target; }
    if new_sz < keep + slack { new_sz = keep + slack; }
    if d.op + slack > new_sz {
        let drop = d.op - keep;
        if keep > 0 && drop > 0 {
            d.win[0..keep].copy_from(d.win[drop..d.op]);
        }
        d.hist_base = 0;
        d.op = keep;
    }
    if d.win.len < new_sz {
        d.win.resize(new_sz, 0);
    }
}

// Parses one Zstd frame header into `d` without requiring a `ZstdDict` parameter (0-byte global footprint).
// Returns `(status, single_seg, win_size)` where status is `1` (frame ready), `0` (EOF), `-1` (error).
fn zstd_dec_start_frame(d: ZstdDec&, src: const u8[:], has_dict: bool, dict_id_expect: u64) -> i64, bool, i64 {
    while d.p < src.len {
        if d.p + 4 > src.len { d.err = true; return -1, false, 0; }
        let magic = load_le32(src, d.p);
        d.p += 4;
        if magic >= MAGIC_SKIP_LO && magic <= MAGIC_SKIP_HI {
            if d.p + 4 > src.len { d.err = true; return -1, false, 0; }
            let skip_sz = load_le32(src, d.p) as i64;
            d.p += 4;
            if d.p + skip_sz > src.len { d.err = true; return -1, false, 0; }
            d.p += skip_sz;
            continue;
        }
        if magic != MAGIC_FRAME { d.err = true; return -1, false, 0; }

        if d.p >= src.len { d.err = true; return -1, false, 0; }
        let fhd = src[d.p];
        d.p += 1;
        if ((fhd >> 3) & 1) != 0 { d.err = true; return -1, false, 0; }
        let fcs_flag = (fhd >> 6) & 3;
        let single_seg = ((fhd >> 5) & 1) != 0;
        d.has_cksum = ((fhd >> 2) & 1) != 0;
        let dict_flag = fhd & 3;

        var win_size: i64 = 0;
        if !single_seg {
            if d.p >= src.len { d.err = true; return -1, false, 0; }
            let wd = src[d.p] as i64;
            d.p += 1;
            let exp = wd >> 3;
            let mant = wd & 7;
            if exp > 21 { d.err = true; return -1, false, 0; }
            let base: i64 = 1 << ((10 + exp) as! u64);
            win_size = base + (base >> 3) * mant;
        }

        var dict_id: u64 = 0;
        if dict_flag == 1 {
            if d.p + 1 > src.len { d.err = true; return -1, false, 0; }
            dict_id = src[d.p];
            d.p += 1;
        } else if dict_flag == 2 {
            if d.p + 2 > src.len { d.err = true; return -1, false, 0; }
            dict_id = load_le16(src, d.p);
            d.p += 2;
        } else if dict_flag == 3 {
            if d.p + 4 > src.len { d.err = true; return -1, false, 0; }
            dict_id = load_le32(src, d.p);
            d.p += 4;
        }
        if dict_id != 0 {
            if !has_dict || dict_id_expect != dict_id {
                d.err = true;
                return -1, false, 0;
            }
        }

        var fcs: i64 = -1;
        if fcs_flag == 0 {
            if single_seg {
                if d.p >= src.len { d.err = true; return -1, false, 0; }
                fcs = src[d.p];
                d.p += 1;
            }
        } else if fcs_flag == 1 {
            if d.p + 2 > src.len { d.err = true; return -1, false, 0; }
            fcs = (load_le16(src, d.p) as i64) + 256;
            d.p += 2;
        } else if fcs_flag == 2 {
            if d.p + 4 > src.len { d.err = true; return -1, false, 0; }
            fcs = load_le32(src, d.p) as i64;
            d.p += 4;
        } else {
            if d.p + 8 > src.len { d.err = true; return -1, false, 0; }
            let raw64 = load_le64(src, d.p);
            if raw64 > (d.max_out as! u64) { d.err = true; return -1, false, 0; }
            fcs = raw64 as! i64;
            d.p += 8;
        }
        if single_seg {
            if fcs > 4026531840 { d.err = true; return -1, false, 0; }
            win_size = if fcs > 0 { fcs } else { MAX_BLOCK_SIZE };
        }
        if d.max_win > 0 && win_size > d.max_win { d.err = true; return -1, false, 0; }
        if fcs >= 0 && fcs > d.max_out - d.total_out { d.err = true; return -1, false, 0; }
        if fcs >= 0 && zstd_ratio_exceeded(d.total_out + fcs, src.len, d.max_ratio) {
            d.err = true;
            return -1, false, 0;
        }

        d.fcs = fcs;
        d.win_size = win_size;
        d.blk_max = if win_size < MAX_BLOCK_SIZE { win_size } else { MAX_BLOCK_SIZE };
        d.fs.huff.ready = false;
        d.fs.ll_fse.ready = false;
        d.fs.of_fse.ready = false;
        d.fs.ml_fse.ready = false;
        d.fs.rep[0] = 1;
        d.fs.rep[1] = 4;
        d.fs.rep[2] = 8;
        d.frame_out = 0;
        d.hist_base = 0;
        d.hist_win = win_size;
        d.op = 0;
        if d.has_cksum { xxh64_init(d.xxh, 0); }
        d.in_frame = true;
        return 1, single_seg, win_size;
    }
    d.done = true;
    return 0, false, 0;
}

fn zstd_dec_decode_one_block(d: ZstdDec&, src: const u8[:]) -> i64, i64, i64 {
    if d.p + 3 > src.len { d.err = true; return 0, 0, -1; }
    let bh = src[d.p] | ((src[d.p + 1] as u32) << 8) | ((src[d.p + 2] as u32) << 16);
    d.p += 3;
    let last_blk = (bh & 1) != 0;
    let btype = (bh >> 1) & 3;
    let bsz = (bh >> 3) as i64;
    if btype == 3 || bsz > d.blk_max { d.err = true; return 0, 0, -1; }

    zstd_ensure_win_space(d, d.blk_max);
    let blk_start = d.op;
    var rem_max = d.max_out - d.total_out;
    if d.fcs >= 0 { rem_max = min(rem_max, d.fcs - d.frame_out); }

    if btype == 0 {
        if bsz > src.len - d.p || bsz > rem_max { d.err = true; return 0, 0, -1; }
        if bsz > 0 { d.win[blk_start..blk_start + bsz].copy_from(src[d.p..d.p + bsz]); }
        d.op = blk_start + bsz;
        d.p += bsz;
    } else if btype == 1 {
        if d.p + 1 > src.len || bsz > rem_max { d.err = true; return 0, 0, -1; }
        let fill_b = src[d.p];
        d.p += 1;
        if bsz > 0 {
            let pat = (fill_b as u64) * 0x0101010101010101;
            var k: i64 = 0;
            while k < bsz {
                store_le64(d.win[..], blk_start + k, pat);
                k += 8;
            }
        }
        d.op = blk_start + bsz;
    } else {
        if bsz > src.len - d.p { d.err = true; return 0, 0, -1; }
        if !decode_compressed_block_into(src[d.p..d.p + bsz], d.fs, d.win[..], d.op,
                                         d.hist_base, d.hist_win, d.blk_max, rem_max) {
            d.err = true;
            return 0, 0, -1;
        }
        d.p += bsz;
    }

    let produced = d.op - blk_start;
    d.frame_out += produced;
    d.total_out += produced;
    if zstd_ratio_exceeded(d.total_out, src.len, d.max_ratio) {
        d.err = true;
        return 0, 0, -1;
    }
    if d.has_cksum && produced > 0 {
        xxh64_update(d.xxh, d.win[blk_start..d.op]);
    }

    if last_blk {
        if d.fcs >= 0 && d.frame_out != d.fcs { d.err = true; return 0, 0, -1; }
        if d.has_cksum {
            if d.p + 4 > src.len { d.err = true; return 0, 0, -1; }
            let expect_ck = load_le32(src, d.p);
            d.p += 4;
            let actual_ck = xxh64_digest(d.xxh) & 4294967295;
            if actual_ck != expect_ck { d.err = true; return 0, 0, -1; }
        }
        d.in_frame = false;
    }

    if produced > 0 {
        return blk_start, d.op, 1;
    }
    return 0, 0, 2;
}

fn zstd_dec_next_dict(d: ZstdDec&, src: const u8[:], dict: const ZstdDict&) -> i64, i64, i64 {
    if d.err { return 0, 0, -1; }
    if d.done { return 0, 0, 0; }
    loop {
        if !d.in_frame {
            let st, single_seg, win_size = zstd_dec_start_frame(d, src, true, dict.id);
            if st <= 0 { return 0, 0, st; }
            if dict.has_tables {
                d.fs.huff = dict.huff;
                d.fs.ll_fse = dict.ll_fse;
                d.fs.of_fse = dict.of_fse;
                d.fs.ml_fse = dict.ml_fse;
                d.fs.rep[0] = dict.rep[0];
                d.fs.rep[1] = dict.rep[1];
                d.fs.rep[2] = dict.rep[2];
            }
            if dict.content.len > 0 {
                let take = if single_seg { dict.content.len } else { min(dict.content.len, win_size) };
                let start_c = dict.content.len - take;
                d.hist_win = max(win_size, take);
                if d.win.len < take + d.blk_max + 64 {
                    d.win.resize(take + d.blk_max + 64, 0);
                }
                d.win[0..take].copy_from(dict.content[start_c..dict.content.len]);
                d.op = take;
            }
        }
        let s, e, rc = zstd_dec_decode_one_block(d, src);
        if rc != 2 { return s, e, rc; }
    }
}

// Decodes the next block (up to 128 KiB) into `d.win[chunk_start..chunk_end]`.
fn zstd_dec_next(d: ZstdDec&, src: const u8[:]) -> i64, i64, i64 {
    if d.err { return 0, 0, -1; }
    if d.done { return 0, 0, 0; }
    loop {
        if !d.in_frame {
            let st, _, _ = zstd_dec_start_frame(d, src, false, 0);
            if st <= 0 { return 0, 0, st; }
        }
        let s, e, rc = zstd_dec_decode_one_block(d, src);
        if rc != 2 { return s, e, rc; }
    }
}

// Decompresses one or more RFC 8878 Zstandard frames in `src` using `dict`, appending to `out`.
fn decompress_with_dict(src: const u8[:], dict: const ZstdDict&, out: u8[>..]&,
                        max_out: i64 = 268435456, max_win: i64 = DEFAULT_MAX_WIN,
                        max_ratio: i64 = DEFAULT_MAX_RATIO) -> bool {
    let orig_len = out.len;
    if max_out < orig_len || src.len < 4 { return false; }
    var d = ZstdDec { .. };
    zstd_dec_init(d, max_out - orig_len, max_win, max_ratio);
    loop {
        let s, e, st = zstd_dec_next_dict(d, src, dict);
        if st < 0 { out.resize(orig_len, 0); return false; }
        if st == 1 { out.append(d.win[s..e]); }
        if st == 0 { return true; }
    }
}

// Decompresses one or more RFC 8878 Zstandard frames in `src`, appending to `out`.
fn decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 268435456,
              max_win: i64 = DEFAULT_MAX_WIN, max_ratio: i64 = DEFAULT_MAX_RATIO) -> bool {
    let orig_len = out.len;
    if max_out < orig_len || src.len < 4 { return false; }
    var d = ZstdDec { .. };
    zstd_dec_init(d, max_out - orig_len, max_win, max_ratio);
    loop {
        let s, e, st = zstd_dec_next(d, src);
        if st < 0 { out.resize(orig_len, 0); return false; }
        if st == 1 { out.append(d.win[s..e]); }
        if st == 0 { return true; }
    }
}

// Returning overload (NRVO): decompresses `src` into a fresh `u8[>..]`.
fn decompress(src: const u8[:], max_out: i64 = 268435456,
              max_win: i64 = DEFAULT_MAX_WIN, max_ratio: i64 = DEFAULT_MAX_RATIO) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = decompress(src, out, max_out, max_win, max_ratio);
    return out, ok;
}

// ---- Fast Pure-Goose RFC 8878 Compressor & Persistent 64 KiB `ZstdStream` ----
// (`PREDEF_FSE_ENC` is pre-baked as true `.rodata` `const` above via `#insert #run`!)

pure inline fn ll_to_code(ll: i64) -> i64 {
    if ll < 16 { return ll; }
    if ll < 24 { return 16 + ((ll - 16) >> 1); }
    if ll < 32 { return 20 + ((ll - 24) >> 2); }
    if ll < 48 { return 22 + ((ll - 32) >> 3); }
    if ll < 64 { return 24; }
    return 19 + (63 - clz(ll as u64));
}

pure inline fn ml_to_code(ml: i64) -> i64 {
    let m = ml - 3;
    if m < 32 { return m; }
    if m < 40 { return 32 + ((m - 32) >> 1); }
    if m < 48 { return 36 + ((m - 40) >> 2); }
    if m < 64 { return 38 + ((m - 48) >> 3); }
    if m < 96 { return 40 + ((m - 64) >> 4); }
    if m < 128 { return 42; }
    if m < 256 { return 43; }
    return 36 + (63 - clz(m as u64));
}

struct ZSeq {
    ll:  u32 = 0,
    ml:  u32 = 0,
    off: u32 = 0, // raw offset + 3 (standard RFC 8878 `Offset_Value` when not using repeat)
}

fn emit_block_header(out: u8[>..]&, is_last: bool, btype: u32, bsz: i64) {
    let bh: u32 = (if is_last { 1 } else { 0 }) | (btype << 1) | ((bsz as! u32) << 3);
    out.push((bh & 255) as! u8);
    out.push(((bh >> 8) & 255) as! u8);
    out.push(((bh >> 16) & 255) as! u8);
}

fn emit_raw_lits(lits: const u8[:], payload: u8[>..]&) {
    let lsz = lits.len;
    if lsz < 32 {
        payload.push((lsz << 3) as! u8);
    } else if lsz < 4096 {
        let v = 4 | (lsz << 4);
        payload.push((v & 255) as! u8);
        payload.push(((v >> 8) & 255) as! u8);
    } else {
        let v = 12 | (lsz << 4);
        payload.push((v & 255) as! u8);
        payload.push(((v >> 8) & 255) as! u8);
        payload.push(((v >> 16) & 255) as! u8);
    }
    if lsz > 0 { payload.append(lits); }
}

fn huff_encode_stream(slice: const u8[:], h_code: const u16[256]&, h_nb: const u8[256]&, out: u8[>..]&) {
    var hbw = compress_core::BitWriter {};
    var k = slice.len - 1;
    while k >= 0 {
        let sym = slice[k] as i64;
        compress_core::bw_put(hbw, out, h_code[sym], h_nb[sym]);
        k -= 1;
    }
    compress_core::bw_put(hbw, out, 1, 1);
    compress_core::bw_flush_all(hbw, out);
}

// Shared RFC 8878 §4.1.1 FSE table header encoder (used by both Huffman weights & dynamic sequences).
fn fse_write_table_header(norm: const i16[:], max_sym: i64, acc_log: i64, out: u8[>..]&) -> bool {
    if acc_log < 5 || acc_log > 9 || max_sym < 0 || max_sym >= norm.len { return false; }
    let out_start = out.len;
    let sz: i64 = 1 << (acc_log as! u64);
    var hbw = compress_core::BitWriter {};
    compress_core::bw_put(hbw, out, (acc_log - 5) as! u64, 4);
    var rem: i64 = sz + 1;
    var thresh: i64 = sz;
    var bit_cnt: i64 = acc_log + 1;
    var s: i64 = 0;
    var prev_zero = false;
    while rem > 1 && s <= max_sym {
        if prev_zero {
            var z: i64 = 0;
            while s + z <= max_sym && norm[s + z] == 0 { z += 1; }
            s += z;
            while z >= 3 {
                compress_core::bw_put(hbw, out, 3, 2);
                z -= 3;
            }
            compress_core::bw_put(hbw, out, z as! u64, 2);
            prev_zero = false;
            if s > max_sym { break; }
        }
        let nval = norm[s] as i64;
        if nval < -1 || (nval > 0 && nval >= rem) {
            out.resize(out_start);
            return false;
        }
        let val = nval + 1;
        let max_v = 2 * thresh - 1 - rem;
        if val < max_v {
            compress_core::bw_put(hbw, out, val as! u64, bit_cnt - 1);
        } else if val >= thresh {
            compress_core::bw_put(hbw, out, (val + max_v) as! u64, bit_cnt);
        } else {
            compress_core::bw_put(hbw, out, val as! u64, bit_cnt);
        }
        rem -= if nval == -1 { 1 } else { nval };
        prev_zero = nval == 0;
        s += 1;
        while rem < thresh {
            bit_cnt -= 1;
            thresh >>= 1;
        }
    }
    if rem != 1 {
        out.resize(out_start);
        return false;
    }
    compress_core::bw_flush_all(hbw, out);
    return true;
}

// Compact `1.4 KiB` POD dynamic/RLE/predefined FSE encoder for RFC 8878 §3.1.1.3.2 sequences & weights.
// `mode`: 0 = Predefined, 1 = RLE (`rle_sym`), 2 = FSE_Compressed (`log in 5..=9`).
struct DynFseEnc {
    mode:       u8       = 0,
    rle_sym:    u8       = 0,
    log:        i64      = 0,
    sz:         i64      = 0,
    state_lut:  u16[512] = [0; 512],
    sym_off:    u16[54]  = [0; 54],
    sym_c:      u16[54]  = [0; 54],
    sym_nb:     u8[54]   = [0; 54],
    sym_thresh: u16[54]  = [0; 54],
    hdr_len:    i64      = 0,
    hdr:        u8[96]   = [0; 96],
}

// Builds exact O(sz) inverse FSE state table matching `fse_build` (shared by dynamic seqs, predefined fallback & Huffman weights!).
fn dyn_fse_init_table(norm: const i16[:], max_s: i64, acc_log: i64, out: DynFseEnc&) -> bool {
    if acc_log < 5 || acc_log > 9 || max_s < 0 || max_s >= 54 || max_s >= norm.len { return false; }
    let sz: i64 = 1 << (acc_log as! u64);
    let mask = sz - 1;
    let step = (sz >> 1) + (sz >> 3) + 3;
    var sym_pos: u16[54] = [0; 54];
    var off_cur: i64 = 0;
    for s in 0..(max_s + 1) {
        let nv = norm[s] as i64;
        if nv == 0 { continue; }
        let c: i64 = if nv == -1 { 1 } else { nv };
        if c <= 0 { return false; }
        let hb_c = 63 - clz(c as u64);
        let nb = acc_log - hb_c;
        out.sym_off[s] = off_cur as! u16;
        out.sym_c[s] = c as! u16;
        out.sym_nb[s] = nb as! u8;
        out.sym_thresh[s] = ((c << (nb as! u64)) - sz) as! u16;
        sym_pos[s] = off_cur as! u16;
        off_cur += c;
    }
    if off_cur != sz { return false; }

    var table_sym: u8[512] = [0; 512];
    var used: u8[512] = [0; 512];
    var high = sz - 1;
    for s in 0..(max_s + 1) {
        if norm[s] == -1 {
            if high < 0 { return false; }
            table_sym[high] = s as! u8;
            used[high] = 1;
            high -= 1;
        }
    }
    var pos: i64 = 0;
    for s in 0..(max_s + 1) {
        let c = norm[s] as i64;
        if c <= 0 { continue; }
        for _ in 0..c {
            if used[pos] != 0 { return false; }
            table_sym[pos] = s as! u8;
            used[pos] = 1;
            pos = (pos + step) & mask;
            while pos > high { pos = (pos + step) & mask; }
        }
    }
    if pos != 0 { return false; }
    for st in 0..sz {
        let s = table_sym[st] as i64;
        let idx = sym_pos[s] as i64;
        out.state_lut[idx] = st as! u16;
        sym_pos[s] = (idx + 1) as! u16;
    }
    out.log = acc_log;
    out.sz = sz;
    return true;
}

// Selects cheapest valid mode (`RLE` / `Dynamic FSE` / `Predefined`) for a sequence symbol histogram.
// Reuses caller's `hdr_scratch` buffer (0 per-block heap allocations!).
fn dyn_fse_build(cnt: const i32[:], n_seq: i64, max_sym_cap: i64, max_log: i64,
                 predef_norm: const i16[:], predef_log: i64,
                 hdr_scratch: u8[>..]&, out: DynFseEnc&) {
    out.mode = 0;
    out.log = predef_log;
    out.sz = 1 << (predef_log as! u64);
    out.hdr_len = 0;
    if n_seq <= 0 { return; }

    var active: i64 = 0;
    var first_s: i64 = 0;
    var max_s: i64 = 0;
    for s in 0..(max_sym_cap + 1) {
        if cnt[s] > 0 {
            if active == 0 { first_s = s; }
            active += 1;
            max_s = s;
        }
    }
    if active == 0 { return; }
    if active == 1 {
        // RLE mode: 1 byte header, 0 bits/seq, 0 initial-state bits!
        if n_seq >= 2 || first_s >= predef_norm.len {
            out.mode = 1;
            out.rle_sym = first_s as! u8;
            out.log = 0;
            out.sz = 1;
            out.hdr[0] = first_s as! u8;
            out.hdr_len = 1;
        }
        return;
    }

    // Need at least 16 sequences before a dynamic FSE header can beat predefined tables.
    // Exception: if any symbol exceeds predefined range (`max_s >= predef_norm.len`), MUST use dynamic FSE.
    let must_dyn = max_s >= predef_norm.len;
    if !must_dyn && n_seq < 16 { return; }

    var min_log: i64 = 5;
    while (1 << (min_log as! u64)) < active { min_log += 1; }
    if min_log > max_log { return; }
    var acc_log = min_log;
    if n_seq >= 2048 && max_log >= 8 { acc_log = max(acc_log, 8); }
    else if n_seq >= 512 && max_log >= 7 { acc_log = max(acc_log, 7); }
    else if n_seq >= 128 && max_log >= 6 { acc_log = max(acc_log, 6); }
    if acc_log > max_log { acc_log = max_log; }

    let sz: i64 = 1 << (acc_log as! u64);
    var norm: i16[54] = [0; 54];
    var used_slots: i64 = 0;
    var dyn_cnt: i64 = 0;
    var best_s: i64 = first_s;
    for s in 0..(max_s + 1) {
        let cs = cnt[s] as i64;
        if cs <= 0 { continue; }
        if cs > cnt[best_s] { best_s = s; }
        if cs * sz * 2 < n_seq {
            norm[s] = -1;
            used_slots += 1;
        } else {
            norm[s] = 1;
            used_slots += 1;
            dyn_cnt += cs;
        }
    }
    if norm[best_s] < 0 {
        norm[best_s] = 1;
        dyn_cnt += cnt[best_s];
    }
    let rem_slots = sz - used_slots;
    if rem_slots > 0 && dyn_cnt > 0 {
        var extra_sum: i64 = 0;
        for s in 0..(max_s + 1) {
            if norm[s] >= 1 {
                let ex = (cnt[s] * rem_slots) / dyn_cnt;
                norm[s] += ex as! i16;
                extra_sum += ex;
            }
        }
        norm[best_s] += (rem_slots - extra_sum) as! i16;
    } else if rem_slots > 0 {
        norm[best_s] += rem_slots as! i16;
    }

    hdr_scratch.clear();
    if !fse_write_table_header(norm[..], max_s, acc_log, hdr_scratch) || hdr_scratch.len > 96 { return; }

    if !must_dyn {
        // Exact 0.5-bit precision cost compare (in half-bits) against Predefined FSE.
        var pre_cost: i64 = predef_log * 2;
        var dyn_cost: i64 = hdr_scratch.len * 16 + acc_log * 2;
        for s in 0..(max_s + 1) {
            let cs = cnt[s] as i64;
            if cs <= 0 { continue; }
            let pn: i64 = if predef_norm[s] <= 0 { 1 } else { predef_norm[s] };
            let dn: i64 = if norm[s] <= 0 { 1 } else { norm[s] };
            pre_cost += cs * (predef_log * 2 - (63 - clz((pn * pn) as u64)));
            dyn_cost += cs * (acc_log * 2 - (63 - clz((dn * dn) as u64)));
        }
        if dyn_cost >= pre_cost { return; }
    }

    if !dyn_fse_init_table(norm[..], max_s, acc_log, out) { return; }
    out.mode = 2;
    out.hdr_len = hdr_scratch.len;
    out.hdr[..hdr_scratch.len].copy_from(hdr_scratch[..]);
}

inline fn dyn_fse_step(enc: const DynFseEnc&, sym: i64, cur_st: i64&,
                       bw: compress_core::BitWriter&, out: u8[>..]&) {
    if enc.mode == 1 { return; }
    let thresh = enc.sym_thresh[sym] as i64;
    let nb = (enc.sym_nb[sym] as i64) - (if cur_st < thresh { 1 } else { 0 });
    let shifted = cur_st + enc.sz;
    if nb > 0 {
        compress_core::bw_put(bw, out, (shifted as u64) & (((1 as u64) << (nb as! u64)) - 1), nb);
    }
    let next_st = shifted >> (nb as! u64);
    let idx: i64 = enc.sym_off[sym] + (next_st - enc.sym_c[sym]);
    cur_st = enc.state_lut[idx];
}

inline fn predef_fse_step(tbl: const u16[:], sym: i64, stride: i64, cur_st: i64&,
                          bw: compress_core::BitWriter&, out: u8[>..]&) {
    let tr = tbl[sym * stride + cur_st];
    let nb = (tr & 0xFF) as i64;
    if nb > 0 { compress_core::bw_put(bw, out, (cur_st as u64) & (((1 as u64) << (nb as! u64)) - 1), nb); }
    cur_st = tr >> 8;
}

inline fn emit_seq_extra_bits(sq: ZSeq, llc: i64, mlc: i64, ofc: i64,
                              bw: compress_core::BitWriter&, out: u8[>..]&) {
    let llb = LL_BITS[llc] as i64;
    if llb > 0 { compress_core::bw_put(bw, out, (sq.ll - LL_BASE[llc]) as! u64, llb); }
    let mlb = ML_BITS[mlc] as i64;
    if mlb > 0 { compress_core::bw_put(bw, out, (sq.ml - ML_BASE[mlc]) as! u64, mlb); }
    if ofc > 0 {
        let of_mask = ((1 as u64) << (ofc as! u64)) - 1;
        compress_core::bw_put(bw, out, sq.off & of_mask, ofc);
    }
}

// RFC 8878 §4.2.1.2 compact FSE weight-table encoder (`acc_log = 5`, `sz = 32`, symbols `0..=11`).
// Reuses `dyn_fse_init_table` + `dyn_fse_step` + `fse_write_table_header` (-6 KiB stack, 0 dup!).
fn fse_write_huff_weights(weights: const u8[:], n_w: i64, out: u8[>..]&) -> bool {
    if n_w < 2 || n_w > 255 || n_w > weights.len { return false; }
    var cnt: i32[13] = [0; 13];
    var max_w: i64 = 0;
    var active: i64 = 0;
    for i in 0..n_w {
        let w = weights[i] as i64;
        if w > 12 { return false; }
        if cnt[w] == 0 { active += 1; }
        cnt[w] += 1;
        if w > max_w { max_w = w; }
    }
    if active < 2 { return false; }

    // Normalize counts to sum == 32 (`acc_log = 5`) with every active weight >= 1.
    let acc_log: i64 = 5;
    let sz: i64 = 32;
    var norm: i16[13] = [0; 13];
    let rem_slots = sz - active;
    var norm_sum: i64 = 0;
    var best_s: i64 = 0;
    for s in 0..(max_w + 1) {
        if cnt[s] > 0 {
            let extra = (cnt[s] * rem_slots) / n_w;
            norm[s] = (1 + extra) as! i16;
            norm_sum += 1 + extra;
            if cnt[s] > cnt[best_s] { best_s = s; }
        }
    }
    norm[best_s] += (sz - norm_sum) as! i16;

    var enc = DynFseEnc {};
    if !dyn_fse_init_table(norm[..], max_w, acc_log, enc) { return false; }
    enc.mode = 2;

    // Encode RFC 8878 §4.1.1 FSE table header + 2-state stream directly into `out` (0 heap allocs!).
    let hdr_pos = out.len;
    out.push(0);
    if !fse_write_table_header(norm[..], max_w, acc_log, out) {
        out.resize(hdr_pos);
        return false;
    }

    var st1: i64 = 0;
    var st2: i64 = 0;
    if (n_w & 1) == 0 {
        st1 = enc.state_lut[enc.sym_off[weights[n_w - 2]]];
        st2 = enc.state_lut[enc.sym_off[weights[n_w - 1]]];
    } else {
        st2 = enc.state_lut[enc.sym_off[weights[n_w - 2]]];
        st1 = enc.state_lut[enc.sym_off[weights[n_w - 1]]];
    }
    var bbw = compress_core::BitWriter {};
    var k = n_w - 3;
    while k >= 0 {
        let sym = weights[k] as i64;
        if (k & 1) == 0 {
            dyn_fse_step(enc, sym, st1, bbw, out);
        } else {
            dyn_fse_step(enc, sym, st2, bbw, out);
        }
        k -= 1;
    }
    compress_core::bw_put(bbw, out, st2 as! u64, acc_log);
    compress_core::bw_put(bbw, out, st1 as! u64, acc_log);
    compress_core::bw_put(bbw, out, 1, 1);
    compress_core::bw_flush_all(bbw, out);

    let comp_sz = out.len - hdr_pos - 1;
    if comp_sz <= 0 || comp_sz >= 128 {
        out.resize(hdr_pos);
        return false;
    }
    out[hdr_pos] = comp_sz as! u8;
    return true;
}

// Emits RFC 8878 §4.2 literals section: RLE (`ltype=1`), Huffman (`ltype=2`, 1-stream or 4-stream),
// or Raw (`ltype=0`) fallback whenever smaller.
fn emit_literals_section(lits: const u8[:], payload: u8[>..]&, hbuf: u8[>..]&) {
    let lsz = lits.len;
    if lsz < 32 {
        emit_raw_lits(lits, payload);
        return;
    }
    var freqs: u32[256] = [0; 256];
    for b in lits { freqs[b] += 1; }
    var active: i64 = 0;
    var first_sym: u8 = 0;
    for s in 0..256 {
        if freqs[s] > 0 {
            active += 1;
            first_sym = s as! u8;
        }
    }
    if active == 1 {
        // RLE literals (`Literals_Block_Type = 1`, `lsz >= 32` guaranteed by early return above).
        if lsz < 4096 {
            let v = 1 | 4 | (lsz << 4);
            payload.push((v & 255) as! u8);
            payload.push(((v >> 8) & 255) as! u8);
        } else {
            let v = 1 | 12 | (lsz << 4);
            payload.push((v & 255) as! u8);
            payload.push(((v >> 8) & 255) as! u8);
            payload.push(((v >> 16) & 255) as! u8);
        }
        payload.push(first_sym);
        return;
    }
    if lsz < 64 {
        emit_raw_lits(lits, payload);
        return;
    }

    var lens: u8[256] = [0; 256];
    let _ = compress_core::build_huff_lengths(freqs[..], MAX_HUFF_BITS, lens[..]);
    var max_l: i64 = 0;
    var last_nz: i64 = 0;
    var est_bits: i64 = 0;
    for s in 0..256 {
        let l = lens[s] as i64;
        if l > 0 {
            if l > max_l { max_l = l; }
            last_nz = s;
            est_bits += freqs[s] * l;
        }
    }
    let est_hdr: i64 = if last_nz <= 128 { 1 + ((last_nz + 1) >> 1) } else { 72 };
    let raw_hdr: i64 = if lsz < 4096 { 2 } else { 3 };
    if max_l == 0 || last_nz == 0 || ((est_bits >> 3) + est_hdr + 16) >= (lsz + raw_hdr) {
        emit_raw_lits(lits, payload);
        return;
    }

    // RFC 8878 §4.2.2 canonical weights & longest-codes-at-0 code assignment.
    var weights: u8[256] = [0; 256];
    var rank_cnt: i32[16] = [0; 16];
    for s in 0..256 {
        let l = lens[s] as i64;
        if l > 0 {
            let w = max_l + 1 - l;
            weights[s] = w as! u8;
            rank_cnt[w] += 1;
        }
    }
    var rank_idx: i32[16] = [0; 16];
    var cur: i64 = 0;
    for w in 1..(max_l + 1) {
        rank_idx[w] = cur as! i32;
        cur += rank_cnt[w] << ((w - 1) as! u64);
    }
    var h_code: u16[256] = [0; 256];
    var h_nb:   u8[256]  = [0; 256];
    for s in 0..256 {
        let w = weights[s] as i64;
        if w == 0 { continue; }
        let nb = max_l + 1 - w;
        let span: i64 = 1 << ((w - 1) as! u64);
        let start = rank_idx[w] as i64;
        rank_idx[w] = (start + span) as! i32;
        h_code[s] = (start >> ((w - 1) as! u64)) as! u16;
        h_nb[s] = nb as! u8;
    }

    hbuf.clear();
    let n_w = last_nz;
    if n_w <= 128 {
        // Direct 4-bit weights header (`hb = 127 + n_w >= 128`, `n_w = last_nz`).
        hbuf.push((127 + n_w) as! u8);
        var wi: i64 = 0;
        while wi < n_w {
            let hi = weights[wi] << 4;
            let lo: u8 = if wi + 1 < n_w { weights[wi + 1] } else { 0 };
            hbuf.push(hi | lo);
            wi += 2;
        }
    } else {
        // RFC 8878 §4.2.1.2 FSE-compressed Huffman weights (`hb = comp_sz < 128`) for UTF-8/binary!
        if !fse_write_huff_weights(weights[..], n_w, hbuf) {
            emit_raw_lits(lits, payload);
            return;
        }
    }

    let use_4 = lsz >= 1024;
    if !use_4 {
        huff_encode_stream(lits, h_code, h_nb, hbuf);
    } else {
        let jt_pos = hbuf.len;
        hbuf.resize(jt_pos + 6, 0);
        let chunk = (lsz + 3) / 4;
        let p0 = hbuf.len;
        huff_encode_stream(lits[0..chunk], h_code, h_nb, hbuf);
        let s1 = hbuf.len - p0;
        let p1 = hbuf.len;
        huff_encode_stream(lits[chunk..chunk * 2], h_code, h_nb, hbuf);
        let s2 = hbuf.len - p1;
        let p2 = hbuf.len;
        huff_encode_stream(lits[chunk * 2..chunk * 3], h_code, h_nb, hbuf);
        let s3 = hbuf.len - p2;
        let p3 = hbuf.len;
        huff_encode_stream(lits[chunk * 3..lsz], h_code, h_nb, hbuf);
        let s4 = hbuf.len - p3;
        if s1 > 65535 || s2 > 65535 || s3 > 65535 || s4 <= 0 {
            emit_raw_lits(lits, payload);
            return;
        }
        hbuf[jt_pos]     = (s1 & 255) as! u8;
        hbuf[jt_pos + 1] = ((s1 >> 8) & 255) as! u8;
        hbuf[jt_pos + 2] = (s2 & 255) as! u8;
        hbuf[jt_pos + 3] = ((s2 >> 8) & 255) as! u8;
        hbuf[jt_pos + 4] = (s3 & 255) as! u8;
        hbuf[jt_pos + 5] = ((s3 >> 8) & 255) as! u8;
    }

    let comp = hbuf.len;
    let h_hdr: i64 = if !use_4 && lsz < 1024 && comp < 1024 { 3 }
                     else if use_4 && lsz < 16384 && comp < 16384 { 4 }
                     else { 5 };
    if comp + h_hdr >= lsz + raw_hdr || (!use_4 && (lsz >= 1024 || comp >= 1024)) {
        emit_raw_lits(lits, payload);
        return;
    }
    if h_hdr == 3 {
        // ltype=2, sfmt=0 (1 stream, 10b regen, 10b comp)
        let v: u64 = 2 | ((lsz as! u64) << 4) | ((comp as! u64) << 14);
        payload.push((v & 255) as! u8);
        payload.push(((v >> 8) & 255) as! u8);
        payload.push(((v >> 16) & 255) as! u8);
    } else if h_hdr == 4 {
        // ltype=2, sfmt=2 (4 streams, 14b regen, 14b comp)
        let v: u64 = 2 | (2 << 2) | ((lsz as! u64) << 4) | ((comp as! u64) << 18);
        let p = payload.len;
        payload.resize(p + 4, 0);
        store_le32(payload[..], p, v as! u32);
    } else {
        // ltype=2, sfmt=3 (4 streams, 18b regen, 18b comp)
        let v: u64 = 2 | (3 << 2) | ((lsz as! u64) << 4) | ((comp as! u64) << 22);
        let p = payload.len;
        payload.resize(p + 5, 0);
        store_le32(payload[..], p, (v & 0xFFFFFFFF) as! u32);
        payload[p + 4] = ((v >> 32) & 255) as! u8;
    }
    payload.append(hbuf[..]);
}

// Encodes one Zstd block (`win[base..end]`, `end - base <= MAX_BLOCK_SIZE`) using persistent
// `htab`, reusable scratch buffers, & RFC 8878 repeat-offset state `rep[0..3]`.
fn encode_block_gen(win: const u8[:], base: i64, end: i64, htab: i32[:], max_dist: i64,
                    rep: i64[3]&, lits: u8[>..]&, seqs: ZSeq[>..]&, payload: u8[>..]&, hbuf: u8[>..]&,
                    is_last: bool, out: u8[>..]&, hshift: u32, tag: u16[:], gen: u16) {
    assert(end >= base && end - base <= MAX_BLOCK_SIZE);
    let n = end - base;
    if n == 0 {
        emit_block_header(out, is_last, 0, 0);
        return;
    }

    // Fast RLE check when all bytes match `win[base]`.
    let b0 = win[base];
    var all_same = true;
    var ri = base + 1;
    while ri < end {
        if win[ri] != b0 { all_same = false; break; }
        ri += 1;
    }
    if all_same && n >= 4 {
        emit_block_header(out, is_last, 1, n);
        out.push(b0);
        return;
    }

    lits.clear();
    seqs.clear();
    let save_r0 = rep[0];
    let save_r1 = rep[1];
    let save_r2 = rep[2];
    var r0 = save_r0;
    var r1 = save_r1;
    var r2 = save_r2;

    var ip = base;
    var anchor = base;
    let lim_end = end - 4;
    let use_gen = gen != 0 && tag.len >= htab.len;
    while ip <= lim_end {
        let v = load_le32(win, ip) as! u32;
        let h = compress_core::hash4(v, hshift);
        let ref_i = if !use_gen || tag[h] == gen { htab[h] as i64 } else { -1 };
        if use_gen { tag[h] = gen; }
        htab[h] = ip as! i32;
        let dist = ip - ref_i;
        if ref_i >= 0 && dist > 0 && dist <= max_dist && (load_le32(win, ref_i) as! u32) == v {
            let mlen = 4 + compress_core::match_len_fast(win, ref_i + 4, ip + 4, end - (ip + 4));
            let ll = ip - anchor;
            if ll > 0 { lits.append(win[anchor..ip]); }
            // RFC 8878 §3.1.1.5 repeat-offset encoding (including `ll == 0` index shift!).
            var of_val: i64 = 0;
            if ll > 0 {
                if dist == r0 {
                    of_val = 1;
                } else if dist == r1 {
                    of_val = 2;
                    r1 = r0; r0 = dist;
                } else if dist == r2 {
                    of_val = 3;
                    r2 = r1; r1 = r0; r0 = dist;
                } else {
                    of_val = dist + 3;
                    r2 = r1; r1 = r0; r0 = dist;
                }
            } else {
                if dist == r1 {
                    of_val = 1;
                    r1 = r0; r0 = dist;
                } else if dist == r2 {
                    of_val = 2;
                    r2 = r1; r1 = r0; r0 = dist;
                } else if r0 > 1 && dist == r0 - 1 {
                    of_val = 3;
                    r2 = r1; r1 = r0; r0 = dist;
                } else {
                    of_val = dist + 3;
                    r2 = r1; r1 = r0; r0 = dist;
                }
            }
            seqs.push(ZSeq { ll: ll as! u32, ml: mlen as! u32, off: of_val as! u32 });
            if ip + 2 <= lim_end {
                let h1 = compress_core::hash4(load_le32(win, ip + 1) as! u32, hshift);
                if use_gen { tag[h1] = gen; }
                htab[h1] = (ip + 1) as! i32;
            }
            ip += mlen;
            anchor = ip;
        } else {
            ip += 1 + ((ip - anchor) >> 6);
        }
    }
    if anchor < end { lits.append(win[anchor..end]); }

    let n_seq = seqs.len;
    if n_seq == 0 {
        // Check if Huffman literals alone beat Raw (e.g., skewed ASCII with no 4-byte repeats).
        payload.clear();
        emit_literals_section(lits[..], payload, hbuf);
        payload.push(0); // Number_of_Sequences = 0
        if payload.len < n {
            rep[0] = save_r0; rep[1] = save_r1; rep[2] = save_r2;
            emit_block_header(out, is_last, 2, payload.len);
            out.append(payload[..]);
            return;
        }
        rep[0] = save_r0; rep[1] = save_r1; rep[2] = save_r2;
        emit_block_header(out, is_last, 0, n);
        out.append(win[base..end]);
        return;
    }

    payload.clear();

    // 1. Literals section (RLE / Huffman 1- or 4-stream / Raw fallback).
    emit_literals_section(lits[..], payload, hbuf);

    // 2. Sequences section header: `Number_of_Sequences` + adaptive modes (RLE / Dynamic FSE / Predefined).
    if n_seq < 128 {
        payload.push(n_seq as! u8);
    } else if n_seq < 32512 {
        payload.push(((n_seq >> 8) + 128) as! u8);
        payload.push((n_seq & 255) as! u8);
    } else {
        let d = n_seq - 32512;
        payload.push(255);
        payload.push((d & 255) as! u8);
        payload.push(((d >> 8) & 255) as! u8);
    }

    var ll_enc = DynFseEnc {};
    var of_enc = DynFseEnc {};
    var ml_enc = DynFseEnc {};
    if n_seq >= 2 || (n_seq == 1 && (63 - clz(seqs[0].off)) >= 29) {
        var ll_cnt: i32[36] = [0; 36];
        var of_cnt: i32[32] = [0; 32];
        var ml_cnt: i32[53] = [0; 53];
        for sq in seqs {
            ll_cnt[ll_to_code(sq.ll)] += 1;
            of_cnt[63 - clz(sq.off)] += 1;
            ml_cnt[ml_to_code(sq.ml)] += 1;
        }
        dyn_fse_build(ll_cnt[..], n_seq, 35, 9, LL_DEFAULT[..], 6, hbuf, ll_enc);
        dyn_fse_build(of_cnt[..], n_seq, 31, 8, OF_DEFAULT[..], 5, hbuf, of_enc);
        dyn_fse_build(ml_cnt[..], n_seq, 52, 9, ML_DEFAULT[..], 6, hbuf, ml_enc);
    }
    let modes_byte: u8 = (ll_enc.mode << 6) | (of_enc.mode << 4) | (ml_enc.mode << 2);
    payload.push(modes_byte);
    if ll_enc.hdr_len > 0 { payload.append(ll_enc.hdr[..ll_enc.hdr_len]); }
    if of_enc.hdr_len > 0 { payload.append(of_enc.hdr[..of_enc.hdr_len]); }
    if ml_enc.hdr_len > 0 { payload.append(ml_enc.hdr[..ml_enc.hdr_len]); }

    // 3. Encode sequences backward using `compress_core::BitWriter` (exact RFC 8878 reverse order).
    var bw = compress_core::BitWriter {};
    let last = seqs[n_seq - 1];
    let l_llc = ll_to_code(last.ll);
    let l_mlc = ml_to_code(last.ml);
    let l_ofc = 63 - clz(last.off);
    emit_seq_extra_bits(last, l_llc, l_mlc, l_ofc, bw, payload);

    if modes_byte == 0 {
        var ll_st = PREDEF_FSE_ENC.ll_init[l_llc] as i64;
        var ml_st = PREDEF_FSE_ENC.ml_init[l_mlc] as i64;
        var of_st = PREDEF_FSE_ENC.of_init[l_ofc] as i64;

        var si = n_seq - 2;
        while si >= 0 {
            let sq = seqs[si];
            let llc = ll_to_code(sq.ll);
            let mlc = ml_to_code(sq.ml);
            let ofc = 63 - clz(sq.off);
            predef_fse_step(PREDEF_FSE_ENC.of_enc[..], ofc, 32, of_st, bw, payload);
            predef_fse_step(PREDEF_FSE_ENC.ml_enc[..], mlc, 64, ml_st, bw, payload);
            predef_fse_step(PREDEF_FSE_ENC.ll_enc[..], llc, 64, ll_st, bw, payload);
            emit_seq_extra_bits(sq, llc, mlc, ofc, bw, payload);
            si -= 1;
        }
        compress_core::bw_put(bw, payload, ml_st as! u64, 6);
        compress_core::bw_put(bw, payload, of_st as! u64, 5);
        compress_core::bw_put(bw, payload, ll_st as! u64, 6);
    } else {
        // Initialize any `mode == 0` stream onto `DynFseEnc` once so the hot loop stays branch-free across modes!
        if ll_enc.mode == 0 { let _ = dyn_fse_init_table(LL_DEFAULT[..], 35, 6, ll_enc); }
        if of_enc.mode == 0 { let _ = dyn_fse_init_table(OF_DEFAULT[..], 28, 5, of_enc); }
        if ml_enc.mode == 0 { let _ = dyn_fse_init_table(ML_DEFAULT[..], 52, 6, ml_enc); }
        var ll_st: i64 = if ll_enc.mode == 1 { 0 } else { ll_enc.state_lut[ll_enc.sym_off[l_llc]] };
        var ml_st: i64 = if ml_enc.mode == 1 { 0 } else { ml_enc.state_lut[ml_enc.sym_off[l_mlc]] };
        var of_st: i64 = if of_enc.mode == 1 { 0 } else { of_enc.state_lut[of_enc.sym_off[l_ofc]] };

        var si = n_seq - 2;
        while si >= 0 {
            let sq = seqs[si];
            let llc = ll_to_code(sq.ll);
            let mlc = ml_to_code(sq.ml);
            let ofc = 63 - clz(sq.off);
            dyn_fse_step(of_enc, ofc, of_st, bw, payload);
            dyn_fse_step(ml_enc, mlc, ml_st, bw, payload);
            dyn_fse_step(ll_enc, llc, ll_st, bw, payload);
            emit_seq_extra_bits(sq, llc, mlc, ofc, bw, payload);
            si -= 1;
        }
        if ml_enc.log > 0 { compress_core::bw_put(bw, payload, ml_st as! u64, ml_enc.log); }
        if of_enc.log > 0 { compress_core::bw_put(bw, payload, of_st as! u64, of_enc.log); }
        if ll_enc.log > 0 { compress_core::bw_put(bw, payload, ll_st as! u64, ll_enc.log); }
    }
    // Sentinel `1` bit + pad to byte boundary.
    compress_core::bw_put(bw, payload, 1, 1);
    compress_core::bw_flush_all(bw, payload);

    if payload.len >= n {
        rep[0] = save_r0; rep[1] = save_r1; rep[2] = save_r2;
        emit_block_header(out, is_last, 0, n);
        out.append(win[base..end]);
        return;
    }
    rep[0] = r0; rep[1] = r1; rep[2] = r2;
    emit_block_header(out, is_last, 2, payload.len);
    out.append(payload[..]);
}

// Fixed-size POD reusable workspace (O(1) `u16 gen` tag eliminates per-call 16 KiB `htab` zero-init!).
struct ZstdWorkspace {
    htab: i32[4096] = [0; 4096],
    tag:  u16[4096] = [0; 4096],
    gen:  u16       = 0,
}

// `53A-OSSPERF`: Reusable full scratch encoder (`htab` + O(1) `gen` tag + 4 dynamic scratch arrays + lazy O(1) 15-bit `htab15`/`tag15`!).
root struct ZstdEncoder {
    htab:    i32[4096] = [0; 4096],
    tag:     u16[4096] = [0; 4096],
    gen:     u16       = 0,
    htab15:  i32[>..]  = [],
    tag15:   u16[>..]  = [],
    gen15:   u16       = 0,
    lits:    u8[>..]   = [],
    seqs:    ZSeq[>..] = [],
    payload: u8[>..]   = [],
    hbuf:    u8[>..]   = [],
    win:     u8[>..]   = [],
}

// Persistent 64 KiB sliding-window streaming Zstd encoder (~68 KiB total RAM; `-13.1 KiB` via global `PREDEF_FSE_ENC`).
struct ZstdStream {
    win_len: i64        = 0,
    htab:    i32[4096],  // 16 KiB L1D-hot LZ77 hash table
    rep:     i64[3],
    started: bool       = false,
    win:     u8[>..]    = [], // Heap-backed 128 KiB buffer (64 KiB persistent history + 64 KiB chunk)
}

fn zstd_stream_init(s: ZstdStream&, out: u8[>..]&) {
    if s.win.len < 131072 { s.win.resize(131072, 0); }
    s.win_len = 0;
    for i in 0..4096 { s.htab[i] = -1; }
    s.rep[0] = 1;
    s.rep[1] = 4;
    s.rep[2] = 8;
    s.started = true;
    // RFC 8878 frame header: Magic (4B) + FHD=0x00 (window desc present, no FCS, no cksum) + WD=0x30 (64 KiB).
    var hdr: u8[6] = [0; 6];
    store_le32(hdr[..], 0, MAGIC_FRAME);
    hdr[4] = 0x00;
    hdr[5] = 0x30; // exp=6, mant=0 -> 1 << (10+6) = 65536 B
    out.append(hdr[..]);
}

// Compresses `chunk` referencing the persistent 64 KiB window and emits complete non-last Zstd block(s)
// so streaming decoders output every SSE event immediately upon flush.
fn zstd_stream_push_flush(s: ZstdStream&, chunk: const u8[:], out: u8[>..]&) {
    if !s.started { zstd_stream_init(s, out); }
    if chunk.len == 0 { return; }
    var lits: u8[>..] = [];
    var seqs: ZSeq[>..] = [];
    var payload: u8[>..] = [];
    var hbuf: u8[>..] = [];
    var off: i64 = 0;
    while off < chunk.len {
        let take = min(chunk.len - off, 65536);
        if s.win_len + take > 131072 {
            let keep = min(s.win_len, 65536);
            let drop = s.win_len - keep;
            if keep > 0 { s.win[0..keep].copy_from(s.win[drop..s.win_len]); }
            for i in 0..4096 {
                let p = s.htab[i] as i64;
                s.htab[i] = if p >= drop { (p - drop) as! i32 } else { -1 };
            }
            s.win_len = keep;
        }
        let base = s.win_len;
        s.win[base..base + take].copy_from(chunk[off..off + take]);
        s.win_len = base + take;
        var no_tag: u16[0] = [];
        encode_block_gen(s.win[..], base, base + take, s.htab[..], 65536,
                         s.rep, lits, seqs, payload, hbuf, false, out, 20, no_tag[..], 0);
        off += take;
    }
}

// Finishes a `ZstdStream` with an empty final raw block (`Last_Block = 1`).
fn zstd_stream_finish(s: ZstdStream&, out: u8[>..]&) {
    if !s.started { zstd_stream_init(s, out); }
    emit_block_header(out, true, 0, 0);
    s.started = false;
}

// One-shot RFC 8878 Zstandard compressor using explicit reusable `htab` + optional O(1) `tag`/`gen` + 4 scratch arrays.
// Applies `53A-OSSPERF` lossless tiny raw bypass (`<4` or `<16 && !all_same`) & adaptive `htab` (`<=2 KiB -> 1024`).
fn compress_with_bufs_gen(htab: i32[:], lits: u8[>..]&, seqs: ZSeq[>..]&, payload: u8[>..]&, hbuf: u8[>..]&,
                          src: const u8[:], out: u8[>..]&, tag: u16[:], gen: u16) {
    var hdr: u8[6] = [0; 6];
    store_le32(hdr[..], 0, MAGIC_FRAME);
    hdr[4] = 0x00;
    hdr[5] = 0x38; // exp=7, mant=0 -> 128 KiB window (allows 128 KiB blocks)
    out.append(hdr[..]);
    if src.len == 0 {
        emit_block_header(out, true, 0, 0);
        return;
    }
    if src.len < 4 || (src.len < 16 && !compress_core::is_all_same_byte(src)) {
        emit_block_header(out, true, 0, src.len);
        out.append(src);
        return;
    }
    if htab.len < 1024 {
        var rpos: i64 = 0;
        while rpos < src.len {
            let take = min(src.len - rpos, MAX_BLOCK_SIZE);
            emit_block_header(out, rpos + take >= src.len, 0, take);
            out.append(src[rpos..rpos + take]);
            rpos += take;
        }
        return;
    }
    let hlen: i64 = if src.len <= 2048 || htab.len < 4096 { 1024 }
                    else if src.len > 16384 && htab.len >= 32768 { 32768 }
                    else { 4096 };
    let hshift: u32 = if hlen == 1024 { 22 } else if hlen == 32768 { 17 } else { 20 };
    let use_gen = gen != 0 && tag.len >= hlen;
    if !use_gen {
        for i in 0..hlen { htab[i] = -1; }
    }
    var rep: i64[3] = [1, 4, 8];
    var pos: i64 = 0;
    var no_tag: u16[0] = [];
    while pos < src.len {
        let take = min(src.len - pos, MAX_BLOCK_SIZE);
        let is_last = pos + take >= src.len;
        if use_gen {
            encode_block_gen(src, pos, pos + take, htab[..hlen], MAX_BLOCK_SIZE,
                             rep, lits, seqs, payload, hbuf, is_last, out, hshift, tag[..hlen], gen);
        } else {
            encode_block_gen(src, pos, pos + take, htab[..hlen], MAX_BLOCK_SIZE,
                             rep, lits, seqs, payload, hbuf, is_last, out, hshift, no_tag[..], 0);
        }
        pos += take;
    }
}

fn compress_with_bufs(htab: i32[:], lits: u8[>..]&, seqs: ZSeq[>..]&, payload: u8[>..]&, hbuf: u8[>..]&,
                      src: const u8[:], out: u8[>..]&) {
    var no_tag: u16[0] = [];
    compress_with_bufs_gen(htab, lits, seqs, payload, hbuf, src, out, no_tag[..], 0);
}

inline fn bump_gen(tag: u16[:], gen: u16&) -> u16 {
    gen += 1;
    if gen == 0 {
        for i in 0..tag.len { tag[i] = 0; }
        gen = 1;
    }
    return gen;
}

inline fn zstd_emit_tiny_raw(src: const u8[:], out: u8[>..]&) -> bool {
    if !(src.len < 4 || (src.len < 16 && !compress_core::is_all_same_byte(src))) { return false; }
    var hdr: u8[6] = [0; 6];
    store_le32(hdr[..], 0, MAGIC_FRAME);
    hdr[4] = 0x00;
    hdr[5] = 0x38;
    out.append(hdr[..]);
    emit_block_header(out, true, 0, src.len);
    if src.len > 0 { out.append(src); }
    return true;
}

fn compress_large_oneshot(src: const u8[:], out: u8[>..]&) {
    var lits: u8[>..] = [];
    var seqs: ZSeq[>..] = [];
    var payload: u8[>..] = [];
    var hbuf: u8[>..] = [];
    var htab15: i32[>..] = [];
    htab15.resize(32768, 0);
    var no_tag: u16[0] = [];
    compress_with_bufs_gen(htab15[..], lits, seqs, payload, hbuf, src, out, no_tag[..], 0);
}

// One-shot RFC 8878 Zstandard compressor using reusable `ZstdWorkspace`.
fn compress_with(ws: ZstdWorkspace&, src: const u8[:], out: u8[>..]&) {
    if zstd_emit_tiny_raw(src, out) { return; }
    if src.len > 16384 {
        compress_large_oneshot(src, out);
        return;
    }
    var lits: u8[>..] = [];
    var seqs: ZSeq[>..] = [];
    var payload: u8[>..] = [];
    var hbuf: u8[>..] = [];
    let g = bump_gen(ws.tag[..], ws.gen);
    compress_with_bufs_gen(ws.htab[..], lits, seqs, payload, hbuf, src, out, ws.tag[..], g);
}

// Zero-alloc reusable `ZstdEncoder` entrypoints (`12.6-55.7x` faster on repeated small/medium/large frames!).
fn compress_with_enc(enc: ZstdEncoder&, src: const u8[:], out: u8[>..]&) {
    if zstd_emit_tiny_raw(src, out) { return; }
    if src.len > 16384 {
        if enc.htab15.len < 32768 { enc.htab15.resize(32768, 0); }
        if enc.tag15.len < 32768 { enc.tag15.resize(32768, 0); enc.gen15 = 0; }
        let g15 = bump_gen(enc.tag15[..], enc.gen15);
        compress_with_bufs_gen(enc.htab15[..], enc.lits, enc.seqs, enc.payload, enc.hbuf, src, out, enc.tag15[..], g15);
        return;
    }
    let g = bump_gen(enc.tag[..], enc.gen);
    compress_with_bufs_gen(enc.htab[..], enc.lits, enc.seqs, enc.payload, enc.hbuf, src, out, enc.tag[..], g);
}

fn compress_with_dict_bufs_gen(htab: i32[:], lits: u8[>..]&, seqs: ZSeq[>..]&, payload: u8[>..]&,
                               hbuf: u8[>..]&, win: u8[>..]&, src: const u8[:], dict: const ZstdDict&,
                               out: u8[>..]&, tag: u16[:], gen: u16) {
    let has_id = dict.id != 0;
    var hdr: u8[10] = [0; 10];
    store_le32(hdr[..], 0, MAGIC_FRAME);
    hdr[4] = if has_id { 0x03 } else { 0x00 }; // dict_flag=3 (4B ID) when formatted dict
    hdr[5] = 0x30; // 64 KiB window
    if has_id {
        store_le32(hdr[..], 6, dict.id);
        out.append(hdr[..10]);
    } else {
        out.append(hdr[..6]);
    }
    if src.len == 0 {
        emit_block_header(out, true, 0, 0);
        return;
    }
    let dict_take = min(dict.content.len, 65536);
    var rep: i64[3] = [1, 4, 8];
    if dict.has_tables {
        rep[0] = dict.rep[0];
        rep[1] = dict.rep[1];
        rep[2] = dict.rep[2];
    }
    var no_tag: u16[0] = [];
    if dict_take == 0 {
        if src.len < 4 || (src.len < 16 && !compress_core::is_all_same_byte(src)) {
            emit_block_header(out, true, 0, src.len);
            out.append(src);
            return;
        }
        let hlen: i64 = if src.len <= 2048 { 1024 } else { 4096 };
        let hshift: u32 = if hlen == 1024 { 22 } else { 20 };
        let use_gen = gen != 0 && tag.len >= hlen;
        if !use_gen {
            for i in 0..hlen { htab[i] = -1; }
        }
        var pos: i64 = 0;
        while pos < src.len {
            let take = min(src.len - pos, 65536);
            let is_last = pos + take >= src.len;
            if use_gen {
                encode_block_gen(src, pos, pos + take, htab[..hlen], 65536, rep,
                                 lits, seqs, payload, hbuf, is_last, out, hshift, tag[..hlen], gen);
            } else {
                encode_block_gen(src, pos, pos + take, htab[..hlen], 65536, rep,
                                 lits, seqs, payload, hbuf, is_last, out, hshift, no_tag[..], 0);
            }
            pos += take;
        }
        return;
    }
    // Stage 53A (`CP-207b`): Prepend dictionary suffix and copy precomputed `dict.init_htab` (`19.1x` faster!).
    win.resize(dict_take + src.len, 0);
    let dstart = dict.content.len - dict_take;
    win[0..dict_take].copy_from(dict.content[dstart..dict.content.len]);
    win[dict_take..dict_take + src.len].copy_from(src);
    if dict.init_htab_ready && dict.dict_take == dict_take {
        htab[0..4096].copy_from(dict.init_htab[..]);
    } else {
        for i in 0..4096 { htab[i] = -1; }
        var di: i64 = 0;
        while di + 4 <= dict_take {
            let h = compress_core::hash4(load_le32(win[..], di) as! u32, 20);
            htab[h] = di as! i32;
            di += 1;
        }
    }
    var pos: i64 = 0;
    while pos < src.len {
        let take = min(src.len - pos, 65536);
        let is_last = pos + take >= src.len;
        encode_block_gen(win[..], dict_take + pos, dict_take + pos + take, htab[..], 65536,
                         rep, lits, seqs, payload, hbuf, is_last, out, 20, no_tag[..], 0);
        pos += take;
    }
}

fn compress_with_dict_bufs(htab: i32[:], lits: u8[>..]&, seqs: ZSeq[>..]&, payload: u8[>..]&,
                           hbuf: u8[>..]&, win: u8[>..]&, src: const u8[:], dict: const ZstdDict&,
                           out: u8[>..]&) {
    var no_tag: u16[0] = [];
    compress_with_dict_bufs_gen(htab, lits, seqs, payload, hbuf, win, src, dict, out, no_tag[..], 0);
}

fn compress_with_dict_enc(enc: ZstdEncoder&, src: const u8[:], dict: const ZstdDict&, out: u8[>..]&) {
    if dict.content.len == 0 && dict.id == 0 && zstd_emit_tiny_raw(src, out) { return; }
    let g: u16 = if dict.content.len == 0 { bump_gen(enc.tag[..], enc.gen) } else { 0 };
    compress_with_dict_bufs_gen(enc.htab[..], enc.lits, enc.seqs, enc.payload, enc.hbuf, enc.win, src, dict, out, enc.tag[..], g);
}

// One-shot RFC 8878 Zstandard compressor with dictionary support using reusable `ZstdWorkspace`.
fn compress_with_dict_ws(ws: ZstdWorkspace&, src: const u8[:], dict: const ZstdDict&, out: u8[>..]&) {
    if dict.content.len == 0 && dict.id == 0 && zstd_emit_tiny_raw(src, out) { return; }
    let g: u16 = if dict.content.len == 0 { bump_gen(ws.tag[..], ws.gen) } else { 0 };
    var lits: u8[>..] = [];
    var seqs: ZSeq[>..] = [];
    var payload: u8[>..] = [];
    var hbuf: u8[>..] = [];
    var win: u8[>..] = [];
    compress_with_dict_bufs_gen(ws.htab[..], lits, seqs, payload, hbuf, win, src, dict, out, ws.tag[..], g);
}

// One-shot RFC 8878 Zstandard compressor with dictionary support (`dict` may be raw or formatted).
fn compress_with_dict(src: const u8[:], dict: const ZstdDict&, out: u8[>..]&) {
    if dict.content.len == 0 && dict.id == 0 && zstd_emit_tiny_raw(src, out) { return; }
    var ws = ZstdWorkspace { .. };
    compress_with_dict_ws(ws, src, dict, out);
}

// One-shot RFC 8878 Zstandard compressor (skips 24 KiB stack workspace on `>16 KiB` inputs).
fn compress(src: const u8[:], out: u8[>..]&) {
    if zstd_emit_tiny_raw(src, out) { return; }
    if src.len > 16384 {
        compress_large_oneshot(src, out);
        return;
    }
    var ws = ZstdWorkspace { .. };
    compress_with(ws, src, out);
}
