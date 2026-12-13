// Pure-Goose RFC 8878 Zstandard (`.zst`) decompressor + xxHash64 (`stdlib/zstd.goose`).
// Supports multi-frame streams, skippable frames, Raw/RLE/Compressed blocks, 1- & 4-stream
// Huffman literals (direct & FSE-compressed weights, treeless repeat), Predefined/RLE/FSE/Repeat
// sequence tables, repeat offsets, and optional xxHash64 content checksum verification.
// Zero C dependencies — powers in-process `ggrep -z`, `GforkColumns`, and BLAKE3 DR snapshots.
namespace zstd;

import std;

const MAGIC_FRAME:    u64 = 4247762216;  // 0xFD2FB528
const MAGIC_SKIP_LO:  u64 = 407710288;   // 0x184D2A50
const MAGIC_SKIP_HI:  u64 = 407710303;   // 0x184D2A5F
const MAX_BLOCK_SIZE: i64 = 131072;      // 128 KiB
const MAX_HUFF_BITS:  i64 = 11;
const MAX_FSE_LOG:    i64 = 9;

// ---- xxHash64 (RFC 8878 §3.1.1.4 content checksum verification) ----
const XXH_P1: u64 = 11400714785074694791;
const XXH_P2: u64 = 14029467366897019727;
const XXH_P3: u64 = 1609587929392839161;
const XXH_P4: u64 = 9650029242287828579;
const XXH_P5: u64 = 2870177450012600261;

pure fn rotl64(x: u64, r: u64) -> u64 { return (x << r) | (x >> (64 - r)); }

pure fn xxh_round(acc: u64, inp: u64) -> u64 {
    return rotl64(acc + inp * XXH_P2, 31) * XXH_P1;
}

pure fn xxh_merge(acc: u64, val: u64) -> u64 {
    return (acc ^ xxh_round(0, val)) * XXH_P1 + XXH_P4;
}

pure fn xxhash64(data: const u8[:], seed: u64 = 0) -> u64 {
    let n = data.len;
    var p: i64 = 0;
    var h: u64 = 0;
    if n >= 32 {
        var v1 = seed + XXH_P1 + XXH_P2;
        var v2 = seed + XXH_P2;
        var v3 = seed;
        var v4 = seed - XXH_P1;
        while p + 32 <= n {
            v1 = xxh_round(v1, load_le64(data, p));
            v2 = xxh_round(v2, load_le64(data, p + 8));
            v3 = xxh_round(v3, load_le64(data, p + 16));
            v4 = xxh_round(v4, load_le64(data, p + 24));
            p += 32;
        }
        h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
        h = xxh_merge(h, v1);
        h = xxh_merge(h, v2);
        h = xxh_merge(h, v3);
        h = xxh_merge(h, v4);
    } else {
        h = seed + XXH_P5;
    }
    h += n as! u64;
    while p + 8 <= n {
        h ^= xxh_round(0, load_le64(data, p));
        h = rotl64(h, 27) * XXH_P1 + XXH_P4;
        p += 8;
    }
    if p + 4 <= n {
        h ^= load_le32(data, p) * XXH_P1;
        h = rotl64(h, 23) * XXH_P2 + XXH_P3;
        p += 4;
    }
    while p < n {
        h ^= data[p] * XXH_P5;
        h = rotl64(h, 11) * XXH_P1;
        p += 1;
    }
    h ^= h >> 33;
    h *= XXH_P2;
    h ^= h >> 29;
    h *= XXH_P3;
    h ^= h >> 32;
    return h;
}

pure fn load_le16(b: const u8[:], at: i64) -> u16 {
    return b[at] | ((b[at + 1] as u16) << 8);
}

pure fn is_zstd(src: const u8[:]) -> bool {
    if src.len < 4 { return false; }
    let m = load_le32(src, 0);
    return m == MAGIC_FRAME || (m >= MAGIC_SKIP_LO && m <= MAGIC_SKIP_HI);
}

// ---- Backward Bitstream Reader (RFC 8878 §4.1 / §4.2) ----
// Bits are read from the highest bit of the last byte down to bit 0 of byte 0.
struct RevBits {
    buf:       const u8[:],
    byte_pos:  i64 = 0, // next byte index above the current container (exclusive)
    bits:      u64 = 0, // MSB-aligned bit container
    bits_have: i64 = 0, // valid bits in MSB of `bits`
    bits_left: i64 = 0, // total unread bits remaining in stream (can go negative on over-read)
}

fn rev_init(buf: const u8[:]) -> RevBits, bool {
    if buf.len == 0 { return RevBits { buf: buf, .. }, false; }
    let last = buf[buf.len - 1];
    if last == 0 { return RevBits { buf: buf, .. }, false; }
    // Sentinel `1` is the highest set bit of the last byte.
    let hi_bit = 63 - clz(last);
    let total_bits = (buf.len - 1) * 8 + hi_bit;
    var rb = RevBits {
        buf:       buf,
        byte_pos:  buf.len - 1,
        bits:      0,
        bits_have: hi_bit,
        bits_left: total_bits,
    };
    if hi_bit > 0 {
        let mask = ((1 as u64) << (hi_bit as! u64)) - 1;
        rb.bits = (last & mask) << ((64 - hi_bit) as! u64);
    }
    rev_refill(rb);
    return rb, true;
}

fn rev_refill(rb: RevBits&) {
    while rb.bits_have <= 56 && rb.byte_pos > 0 {
        rb.byte_pos -= 1;
        let b = rb.buf[rb.byte_pos] as u64;
        rb.bits |= b << ((56 - rb.bits_have) as! u64);
        rb.bits_have += 8;
    }
}

fn rev_read(rb: RevBits&, n: i64) -> u64 {
    if n <= 0 { return 0; }
    if rb.bits_have < n { rev_refill(rb); }
    let val = rb.bits >> ((64 - n) as! u64);
    rb.bits <<= (n as! u64);
    rb.bits_have -= n;
    if rb.bits_have < 0 { rb.bits_have = 0; }
    rb.bits_left -= n;
    return val;
}

fn rev_peek(rb: RevBits&, n: i64) -> u64 {
    if n <= 0 { return 0; }
    if rb.bits_have < n { rev_refill(rb); }
    return rb.bits >> ((64 - n) as! u64);
}

fn rev_consume(rb: RevBits&, n: i64) {
    if n <= 0 { return; }
    rb.bits <<= (n as! u64);
    rb.bits_have -= n;
    if rb.bits_have < 0 { rb.bits_have = 0; }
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
    let shifted = acc >> (bit_off as! u64);
    if n >= 32 { return shifted; }
    return shifted & (((1 as u64) << (n as! u64)) - 1);
}

fn fwd_consume(fb: FwdBits&, n: i64) { fb.bit_pos += n; }

// ---- FSE Table (§4.1) ----
struct FseEntry {
    sym:  u8  = 0,
    nb:   u8  = 0,
    base: u16 = 0,
}

struct FseTable {
    log:   i64 = 0,
    table: FseEntry[512], // max table size = 1 << 9 = 512
    ready: bool = false,
}

fn fse_build(norms: const i16[:], n_syms: i64, acc_log: i64, out: FseTable&) -> bool {
    if acc_log < 0 || acc_log > MAX_FSE_LOG || n_syms <= 0 || n_syms > 256 { return false; }
    let tsize: i64 = 1 << (acc_log as! u64);
    let mask = tsize - 1;
    var sym_next: i32[256] = [0; 256];
    var syms:     u8[512]  = [0; 512];
    var high = tsize - 1;

    // 1. Place low-probability (`-1`) symbols at high end of table.
    var sum: i64 = 0;
    for s in 0..n_syms {
        let c = norms[s] as i64;
        if c == -1 {
            if high < 0 { return false; }
            syms[high] = s as! u8;
            high -= 1;
            sym_next[s] = 1;
            sum += 1;
        } else if c > 0 {
            sym_next[s] = c as! i32;
            sum += c;
        }
    }
    if sum != tsize { return false; }

    // 2. Spread remaining symbols using RFC 8878 step formula.
    let step = (tsize >> 1) + (tsize >> 3) + 3;
    var pos: i64 = 0;
    for s in 0..n_syms {
        let c = norms[s] as i64;
        if c <= 0 { continue; }
        for _ in 0..c {
            syms[pos] = s as! u8;
            pos = (pos + step) & mask;
            while pos > high { pos = (pos + step) & mask; }
        }
    }
    if pos != 0 { return false; }

    // 3. Populate state transition entries.
    out.log = acc_log;
    for i in 0..tsize {
        let s = syms[i];
        let next_s = sym_next[s as i64] as i64;
        sym_next[s as i64] = (next_s + 1) as! i32;
        let hi_bit = 63 - clz(next_s as u64);
        let nb = acc_log - hi_bit;
        let base = (next_s << (nb as! u64)) - tsize;
        out.table[i] = FseEntry { sym: s, nb: nb as! u8, base: base as! u16 };
    }
    out.ready = true;
    return true;
}

fn fse_build_rle(sym: u8, out: FseTable&) {
    out.log = 0;
    out.table[0] = FseEntry { sym: sym, nb: 0, base: 0 };
    out.ready = true;
}

// Reads an FSE distribution header from `src`, builds `out`, and returns bytes consumed (or -1).
fn fse_read_table(src: const u8[:], max_sym: i64, max_log: i64, out: FseTable&) -> i64 {
    if src.len == 0 { return -1; }
    var fb = FwdBits { buf: src, bit_pos: 0 };
    let acc_log = (fwd_peek(fb, 4) as i64) + 5;
    fwd_consume(fb, 4);
    if acc_log > max_log { return -1; }

    var norms:  i16[256] = [0; 256];
    var rem:    i64      = (1 << (acc_log as! u64)) + 1;
    var thresh: i64      = 1 << (acc_log as! u64);
    var bit_cnt = acc_log + 1;
    var sym: i64 = 0;
    var prev_zero = false;
    let total_bits = src.len * 8;

    while rem > 1 && sym <= max_sym {
        if fb.bit_pos > total_bits { return -1; }
        if prev_zero {
            var n0 = fwd_peek(fb, 2) as i64;
            fwd_consume(fb, 2);
            while n0 == 3 {
                sym += 3;
                if sym > max_sym + 1 { return -1; }
                n0 = fwd_peek(fb, 2) as i64;
                fwd_consume(fb, 2);
            }
            sym += n0;
            prev_zero = false;
            if sym > max_sym { break; }
        }
        let max_v = 2 * thresh - 1 - rem;
        let small = fwd_peek(fb, bit_cnt - 1) as i64;
        var val: i64 = 0;
        if small < max_v {
            val = small;
            fwd_consume(fb, bit_cnt - 1);
        } else {
            val = fwd_peek(fb, bit_cnt) as i64;
            if val >= thresh { val -= max_v; }
            fwd_consume(fb, bit_cnt);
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
    if !fse_build(norms[..], sym, acc_log, out) { return -1; }
    return bytes_used;
}

// ---- Huffman Table (§4.2) ----
struct HuffEntry {
    sym: u8 = 0,
    nb:  u8 = 0,
}

struct HuffTable {
    max_bits: i64 = 0,
    table:    HuffEntry[2048], // 1 << MAX_HUFF_BITS
    ready:    bool = false,
}

fn huff_build_from_weights(weights: const u8[:], n_w: i64, out: HuffTable&) -> bool {
    if n_w <= 0 || n_w > 255 { return false; }
    var wsum: i64 = 0;
    for i in 0..n_w {
        let w = weights[i] as i64;
        if w > MAX_HUFF_BITS { return false; }
        if w > 0 { wsum += 1 << ((w - 1) as! u64); }
    }
    if wsum <= 0 { return false; }
    let max_bits = (63 - clz(wsum as u64)) + 1;
    if max_bits <= 0 || max_bits > MAX_HUFF_BITS { return false; }
    let total: i64 = 1 << (max_bits as! u64);
    let rem = total - wsum;
    // Remainder must be a single power of 2 (determines last symbol's weight).
    if rem <= 0 || (rem & (rem - 1)) != 0 { return false; }
    let last_w = ctz(rem as u64) + 1;
    if last_w > max_bits { return false; }

    var full_w:   u8[256] = [0; 256];
    var rank_cnt: i32[16] = [0; 16];
    for i in 0..n_w {
        full_w[i] = weights[i];
        if weights[i] > 0 { rank_cnt[weights[i] as i64] += 1; }
    }
    full_w[n_w] = last_w as! u8;
    rank_cnt[last_w] += 1;
    let total_syms = n_w + 1;

    var rank_start: i32[16] = [0; 16];
    var cur:        i32     = 0;
    for w in 1..max_bits + 1 {
        rank_start[w] = cur;
        cur += rank_cnt[w] << ((w - 1) as! u32);
    }
    if cur != total { return false; }

    out.max_bits = max_bits;
    for s in 0..total_syms {
        let w = full_w[s] as i64;
        if w == 0 { continue; }
        let nb = (max_bits + 1 - w) as! u8;
        let span = 1 << ((w - 1) as! u64);
        let base = rank_start[w] as i64;
        rank_start[w] = (base + span) as! i32;
        let ent = HuffEntry { sym: s as! u8, nb: nb };
        for k in 0..span { out.table[base + k] = ent; }
    }
    out.ready = true;
    return true;
}

// Reads Huffman tree description from `src`, builds `out`, and returns bytes consumed (or -1).
fn huff_read_table(src: const u8[:], out: HuffTable&) -> i64 {
    if src.len == 0 { return -1; }
    let hdr = src[0] as i64;
    var weights: u8[256] = [0; 256];
    if hdr >= 128 {
        let n_w = hdr - 127;
        let n_bytes = (n_w + 1) / 2;
        if 1 + n_bytes > src.len { return -1; }
        for i in 0..n_w {
            let b = src[1 + (i >> 1)];
            weights[i] = if (i & 1) == 0 { b >> 4 } else { b & 15 };
        }
        if !huff_build_from_weights(weights[..], n_w, out) { return -1; }
        return 1 + n_bytes;
    }
    let comp_sz = hdr;
    if comp_sz == 0 || 1 + comp_sz > src.len { return -1; }
    let comp = src[1..1 + comp_sz];
    var ft = FseTable { .. };
    let used = fse_read_table(comp, 12, 6, ft);
    if used < 0 || used >= comp.len { return -1; }
    var rb, ok_rb = rev_init(comp[used..]);
    if !ok_rb { return -1; }

    // Two interleaved FSE states decode weights until bitstream exhausted (§4.2.1.2).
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

fn huff_decode_stream(ht: const HuffTable&, stream: const u8[:], expect_n: i64,
                      out: u8[>..]&) -> bool {
    var rb, ok = rev_init(stream);
    if !ok { return false; }
    let mb = ht.max_bits;
    var decoded: i64 = 0;
    while rb.bits_left > 0 {
        if decoded >= expect_n { return false; }
        let idx = rev_peek(rb, mb) as i64;
        let e = ht.table[idx];
        out.push(e.sym);
        rev_consume(rb, e.nb);
        decoded += 1;
    }
    return rb.bits_left == 0 && decoded == expect_n;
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

const LL_BASE: i32[36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256, 512, 1024, 2048, 4096,
    8192, 16384, 32768, 65536,
];
const LL_BITS: u8[36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11, 12,
    13, 14, 15, 16,
];

const ML_BASE: i32[53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027, 2051,
    4099, 8195, 16387, 32771, 65539,
];
const ML_BITS: u8[53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

struct FrameState {
    huff:   HuffTable,
    ll_fse: FseTable,
    of_fse: FseTable,
    ml_fse: FseTable,
    rep:    i64[3],
    lits:   u8[>..],
}

fn load_seq_table(src: const u8[:], pos: i64&, mode: u8, def_norms: const i16[:], def_log: i64,
                  max_sym: i64, max_log: i64, tab: FseTable&) -> bool {
    if mode == 0 {
        return fse_build(def_norms, def_norms.len, def_log, tab);
    }
    if mode == 1 {
        if pos >= src.len { return false; }
        let sym = src[pos];
        pos += 1;
        if sym > max_sym { return false; }
        fse_build_rle(sym, tab);
        return true;
    }
    if mode == 2 {
        let used = fse_read_table(src[pos..], max_sym, max_log, tab);
        if used < 0 { return false; }
        pos += used;
        return true;
    }
    // mode == 3: Repeat_Mode (reuse previous table in this frame).
    return tab.ready;
}

fn decode_literals(blk: const u8[:], fs: FrameState&, blk_max: i64) -> i64 {
    if blk.len == 0 { return -1; }
    let b0 = blk[0] as i64;
    let ltype = b0 & 3;
    let sfmt = (b0 >> 2) & 3;
    fs.lits.clear();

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
            fs.lits.append(blk[hdr_sz..hdr_sz + regen]);
            return hdr_sz + regen;
        }
        if hdr_sz + 1 > blk.len { return -1; }
        let fill_b = blk[hdr_sz];
        fs.lits.resize(regen, fill_b);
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
        if !huff_decode_stream(fs.huff, blk[p..end_p], regen, fs.lits) { return -1; }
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
    if !huff_decode_stream(fs.huff, blk[p..p + s1], chunk, fs.lits) { return -1; }
    p += s1;
    if !huff_decode_stream(fs.huff, blk[p..p + s2], chunk, fs.lits) { return -1; }
    p += s2;
    if !huff_decode_stream(fs.huff, blk[p..p + s3], chunk, fs.lits) { return -1; }
    p += s3;
    if !huff_decode_stream(fs.huff, blk[p..p + s4], last_chunk, fs.lits) { return -1; }
    return end_p;
}

fn decode_compressed_block(blk: const u8[:], fs: FrameState&, frame_start: i64, win_size: i64,
                           blk_max: i64, out: u8[>..]&, max_out: i64) -> bool {
    let blk_start = out.len;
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
        n_seq = (load_le16(blk, p) as i64) + 32512; // 0x7F00
        p += 2;
    }

    if n_seq == 0 {
        if p != blk.len { return false; }
        if fs.lits.len > max_out - out.len { return false; }
        out.append(fs.lits[..]);
        return true;
    }

    if p >= blk.len { return false; }
    let modes = blk[p];
    p += 1;
    if (modes & 3) != 0 { return false; } // reserved bits must be 0
    let ll_mode = (modes >> 6) & 3;
    let of_mode = (modes >> 4) & 3;
    let ml_mode = (modes >> 2) & 3;

    if !load_seq_table(blk, p, ll_mode, LL_DEFAULT[..], 6, 35, 9, fs.ll_fse) { return false; }
    if !load_seq_table(blk, p, of_mode, OF_DEFAULT[..], 5, 31, 8, fs.of_fse) { return false; }
    if !load_seq_table(blk, p, ml_mode, ML_DEFAULT[..], 6, 52, 9, fs.ml_fse) { return false; }

    var rb, ok_rb = rev_init(blk[p..]);
    if !ok_rb { return false; }

    var ll_st = rev_read(rb, fs.ll_fse.log) as i64;
    var of_st = rev_read(rb, fs.of_fse.log) as i64;
    var ml_st = rev_read(rb, fs.ml_fse.log) as i64;
    if rb.bits_left < 0 { return false; }

    var lit_pos: i64 = 0;
    let lits_len = fs.lits.len;
    for seq_i in 0..n_seq {
        let ll_e = fs.ll_fse.table[ll_st];
        let of_e = fs.of_fse.table[of_st];
        let ml_e = fs.ml_fse.table[ml_st];
        let ll_code = ll_e.sym as i64;
        let of_code = of_e.sym as i64;
        let ml_code = ml_e.sym as i64;
        if ll_code > 35 || ml_code > 52 || of_code > 31 { return false; }

        // Extra bits read in exact RFC 8878 order: OF, ML, LL.
        let of_extra = rev_read(rb, of_code) as i64;
        let ml_extra = rev_read(rb, ML_BITS[ml_code]) as i64;
        let ll_extra = rev_read(rb, LL_BITS[ll_code]) as i64;
        if rb.bits_left < 0 { return false; }

        let of_val = (1 << (of_code as! u64)) + of_extra;
        let ml = ML_BASE[ml_code] + ml_extra;
        let ll = LL_BASE[ll_code] + ll_extra;

        // Resolve offset + repeat offsets (§3.1.1.5).
        var offset: i64 = 0;
        if of_code > 1 {
            offset = of_val - 3;
            fs.rep[2] = fs.rep[1];
            fs.rep[1] = fs.rep[0];
            fs.rep[0] = offset;
        } else {
            // of_val is 1, 2, or 3.
            let idx = of_val - 1 + (if ll == 0 { 1 } else { 0 });
            if idx == 0 {
                offset = fs.rep[0];
            } else if idx == 1 {
                offset = fs.rep[1];
                fs.rep[1] = fs.rep[0];
                fs.rep[0] = offset;
            } else if idx == 2 {
                offset = fs.rep[2];
                fs.rep[2] = fs.rep[1];
                fs.rep[1] = fs.rep[0];
                fs.rep[0] = offset;
            } else {
                offset = fs.rep[0] - 1;
                if offset <= 0 { return false; }
                fs.rep[2] = fs.rep[1];
                fs.rep[1] = fs.rep[0];
                fs.rep[0] = offset;
            }
        }

        // Copy literals (overflow-safe cap + RFC 8878 §3.1.1.2.1 min(Window_Size, 128 KiB) cap).
        if ll > lits_len - lit_pos { return false; }
        if ll > max_out - out.len || ml > max_out - out.len - ll { return false; }
        if (out.len - blk_start) + ll + ml > blk_max { return false; }
        if ll > 0 {
            out.append(fs.lits[lit_pos..lit_pos + ll]);
            lit_pos += ll;
        }

        // Copy LZ77 match (pre-resized copy handles both overlapping & non-overlapping matches).
        let avail = out.len - frame_start;
        if offset <= 0 || offset > avail || offset > win_size { return false; }
        let src_start = out.len - offset;
        let dst_off = out.len;
        if offset == 1 {
            out.resize(dst_off + ml, out[src_start]);
        } else {
            out.resize(dst_off + ml, 0);
            for k in 0..ml { out[dst_off + k] = out[src_start + k]; }
        }

        // Update FSE states (all sequences except the last) in RFC order: LL, ML, OF.
        if seq_i + 1 < n_seq {
            let ll_b = rev_read(rb, ll_e.nb) as i64;
            let ml_b = rev_read(rb, ml_e.nb) as i64;
            let of_b = rev_read(rb, of_e.nb) as i64;
            if rb.bits_left < 0 { return false; }
            ll_st = ll_e.base + ll_b;
            ml_st = ml_e.base + ml_b;
            of_st = of_e.base + of_b;
        }
    }

    if rb.bits_left != 0 { return false; }
    // Append trailing literals.
    let rem_lits = lits_len - lit_pos;
    if rem_lits > 0 {
        if rem_lits > max_out - out.len || (out.len - blk_start) + rem_lits > blk_max { return false; }
        out.append(fs.lits[lit_pos..lits_len]);
    }
    return true;
}

fn decompress_frames(src: const u8[:], out: u8[>..]&, max_out: i64) -> bool {
    var p: i64 = 0;
    var fs = FrameState { rep: [1, 4, 8], .. };

    while p < src.len {
        if p + 4 > src.len { return false; }
        let magic = load_le32(src, p);
        p += 4;
        if magic >= MAGIC_SKIP_LO && magic <= MAGIC_SKIP_HI {
            if p + 4 > src.len { return false; }
            let skip_sz = load_le32(src, p) as i64;
            p += 4;
            if p + skip_sz > src.len { return false; }
            p += skip_sz;
            continue;
        }
        if magic != MAGIC_FRAME { return false; }

        if p >= src.len { return false; }
        let fhd = src[p];
        p += 1;
        if ((fhd >> 3) & 1) != 0 { return false; } // reserved bit
        let fcs_flag = (fhd >> 6) & 3;
        let single_seg = ((fhd >> 5) & 1) != 0;
        let has_cksum = ((fhd >> 2) & 1) != 0;
        let dict_flag = fhd & 3;

        var win_size: i64 = 0;
        if !single_seg {
            if p >= src.len { return false; }
            let wd = src[p] as i64;
            p += 1;
            let exp = wd >> 3;
            let mant = wd & 7;
            if exp > 21 { return false; } // > 2 GiB window cap
            let base: i64 = 1 << ((10 + exp) as! u64);
            win_size = base + (base >> 3) * mant;
        }

        // Dictionary ID (external dictionaries not supported in standalone decode).
        var dict_id: u64 = 0;
        if dict_flag == 1 {
            if p + 1 > src.len { return false; }
            dict_id = src[p];
            p += 1;
        } else if dict_flag == 2 {
            if p + 2 > src.len { return false; }
            dict_id = load_le16(src, p);
            p += 2;
        } else if dict_flag == 3 {
            if p + 4 > src.len { return false; }
            dict_id = load_le32(src, p);
            p += 4;
        }
        if dict_id != 0 { return false; }

        // Frame Content Size.
        var fcs: i64 = -1;
        if fcs_flag == 0 {
            if single_seg {
                if p >= src.len { return false; }
                fcs = src[p];
                p += 1;
            }
        } else if fcs_flag == 1 {
            if p + 2 > src.len { return false; }
            fcs = (load_le16(src, p) as i64) + 256;
            p += 2;
        } else if fcs_flag == 2 {
            if p + 4 > src.len { return false; }
            fcs = load_le32(src, p) as i64;
            p += 4;
        } else {
            if p + 8 > src.len { return false; }
            let raw64 = load_le64(src, p);
            if raw64 > (max_out as! u64) { return false; }
            fcs = raw64 as! i64;
            p += 8;
        }
        if single_seg { win_size = if fcs > 0 { fcs } else { MAX_BLOCK_SIZE }; }
        if fcs >= 0 && fcs > max_out - out.len { return false; }
        let blk_max = if win_size < MAX_BLOCK_SIZE { win_size } else { MAX_BLOCK_SIZE };

        // Reset per-frame decoder state.
        fs.huff.ready = false;
        fs.ll_fse.ready = false;
        fs.of_fse.ready = false;
        fs.ml_fse.ready = false;
        fs.rep[0] = 1;
        fs.rep[1] = 4;
        fs.rep[2] = 8;
        let frame_start = out.len;

        // Decode blocks until Last_Block == 1.
        loop {
            if p + 3 > src.len { return false; }
            let bh = src[p] | ((src[p + 1] as u32) << 8) | ((src[p + 2] as u32) << 16);
            p += 3;
            let last_blk = (bh & 1) != 0;
            let btype = (bh >> 1) & 3;
            let bsz = (bh >> 3) as i64;
            if btype == 3 || bsz > blk_max { return false; }

            if btype == 0 {
                // Raw block.
                if bsz > src.len - p || bsz > max_out - out.len { return false; }
                out.append(src[p..p + bsz]);
                p += bsz;
            } else if btype == 1 {
                // RLE block.
                if p + 1 > src.len || bsz > max_out - out.len { return false; }
                let fill_b = src[p];
                p += 1;
                let dst_off = out.len;
                out.resize(dst_off + bsz, fill_b);
            } else {
                // Compressed block.
                if bsz > src.len - p { return false; }
                if !decode_compressed_block(src[p..p + bsz], fs, frame_start, win_size, blk_max, out, max_out) {
                    return false;
                }
                p += bsz;
            }
            if last_blk { break; }
        }

        let decoded_len = out.len - frame_start;
        if fcs >= 0 && decoded_len != fcs { return false; }

        if has_cksum {
            if p + 4 > src.len { return false; }
            let expect_ck = load_le32(src, p);
            p += 4;
            let actual_ck = xxhash64(out[frame_start..], 0) & 4294967295;
            if actual_ck != expect_ck { return false; }
        }
    }
    return true;
}

// Decompresses one or more RFC 8878 Zstandard frames in `src`, appending to `out`.
// Returns `false` on malformed input, unsupported external dictionary, checksum mismatch, or `> max_out`.
fn decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 268435456) -> bool {
    let orig_len = out.len;
    if max_out < orig_len || src.len < 4 { return false; }
    if !decompress_frames(src, out, max_out) {
        out.resize(orig_len, 0);
        return false;
    }
    return true;
}

// Returning overload (NRVO): decompresses `src` into a fresh `u8[>..]`.
fn decompress(src: const u8[:], max_out: i64 = 268435456) -> u8[>..], bool {
    var out: u8[>..] = [];
    let ok = decompress(src, out, max_out);
    return out, ok;
}
