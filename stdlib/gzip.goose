// Pure-Goose RFC 1951 DEFLATE and RFC 1952 GZIP compressor & decompressor:
//   - 11-bit flat primary canonical Huffman LUT + 64-bit `load_le64` BitReader
//   - Zero-`memset` 32 KiB + 128 KiB rolling decode buffer + 8-byte `wildcopy8`
//   - Pull-iterator `GzipDec` for zero-materialization 128 KiB streaming (`ggrep -z`)
//   - 4-way PCLMULQDQ IEEE CRC-32 + 64-bit `store_le64` encoder & `GzipStream` (`SYNC_FLUSH`)
namespace gzip;

import std;
import crc32;
import compress_core;

const LEN_BASE: u16[29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
    35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_EXTRA: u8[29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
    3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: u16[30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
    257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: u8[30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
    7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const CL_ORDER: u8[19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

// Precomputed fixed-Huffman encoding tables (eliminates per-symbol `rev_bits` & `LEN_BASE` scan).
pure fn build_fixed_lit_codes() -> u16[288] {
    var t: u16[288] = [0; 288];
    for s in 0..144 { t[s] = compress_core::rev_bits((0x30 + s) as! u32, 8) as! u16; }
    for s in 144..256 { t[s] = compress_core::rev_bits((0x190 + (s - 144)) as! u32, 9) as! u16; }
    for s in 256..280 { t[s] = compress_core::rev_bits((s - 256) as! u32, 7) as! u16; }
    for s in 280..288 { t[s] = compress_core::rev_bits((0xC0 + (s - 280)) as! u32, 8) as! u16; }
    return t;
}

pure fn build_fixed_lit_lens() -> u8[288] {
    var t: u8[288] = [0; 288];
    for s in 0..144 { t[s] = 8; }
    for s in 144..256 { t[s] = 9; }
    for s in 256..280 { t[s] = 7; }
    for s in 280..288 { t[s] = 8; }
    return t;
}

pure fn build_len_sym_lut() -> u8[259] {
    var t: u8[259] = [0; 259];
    var li: i64 = 0;
    for l in 3..259 {
        while li + 1 < 29 && LEN_BASE[li + 1] <= l { li += 1; }
        t[l] = li as! u8;
    }
    return t;
}

pure fn build_dist_rev5() -> u8[30] {
    var t: u8[30] = [0; 30];
    for d in 0..30 { t[d] = compress_core::rev_bits(d as! u32, 5) as! u8; }
    return t;
}

let FIXED_LIT_CODE: u16[288] = gzip::build_fixed_lit_codes();
let FIXED_LIT_LEN:  u8[288]  = gzip::build_fixed_lit_lens();
let LEN_SYM_LUT:    u8[259]  = gzip::build_len_sym_lut();
let DIST_REV5:      u8[30]   = gzip::build_dist_rev5();

pure inline fn dist_sym(d: i64) -> i64 {
    if d <= 4 { return d - 1; }
    let d1 = (d - 1) as u64;
    let msb = 63 - clz(d1);
    return (msb << 1) + (((d1 >> ((msb - 1) as! u64)) & 1) as i64);
}

inline fn emit_fixed_match(bw: compress_core::BitWriter&, out: u8[>..]&, mlen: i64, mdist: i64) {
    let li = LEN_SYM_LUT[mlen] as i64;
    let lsym = 257 + li;
    compress_core::bw_put(bw, out, FIXED_LIT_CODE[lsym], FIXED_LIT_LEN[lsym]);
    let lex = LEN_EXTRA[li] as i64;
    if lex > 0 { compress_core::bw_put(bw, out, (mlen - LEN_BASE[li]) as! u64, lex); }
    let di = dist_sym(mdist);
    compress_core::bw_put(bw, out, DIST_REV5[di], 5);
    let dex = DIST_EXTRA[di] as i64;
    if dex > 0 { compress_core::bw_put(bw, out, (mdist - DIST_BASE[di]) as! u64, dex); }
}

// Reusable compressor workspace (avoids per-call 32 KiB `htab` stack zero-init).
struct GzipWorkspace {
    htab: i32[8192],
    bw:   compress_core::BitWriter,
}

// Compresses `src` into raw RFC 1951 DEFLATE using reusable `ws` (LZ77 + fixed Huffman, stored fallback).
fn deflate_compress_with(ws: GzipWorkspace&, src: const u8[:], out: u8[>..]&) {
    let start = out.len;
    ws.bw = compress_core::BitWriter {};
    compress_core::bw_put(ws.bw, out, 1, 1); // BFINAL = 1
    compress_core::bw_put(ws.bw, out, 1, 2); // BTYPE = 01 (fixed Huffman)

    let n = src.len;
    let hlen: i64 = if n <= 2048 { 1024 } else if n <= 16384 { 4096 } else { 8192 };
    let hshift: u32 = if hlen == 1024 { 22 } else if hlen == 4096 { 20 } else { 19 };
    for i in 0..hlen { ws.htab[i] = -1; }
    var ip: i64 = 0;
    var anchor: i64 = 0;
    while ip < n {
        var best_len:  i64 = 0;
        var best_dist: i64 = 0;
        if ip + 4 <= n {
            let v = load_le32(src, ip) as! u32;
            let h = compress_core::hash4(v, hshift);
            let ref_i = ws.htab[h] as i64;
            ws.htab[h] = ip as! i32;
            if ref_i >= 0 && ip - ref_i <= 32768 && ip - ref_i > 0 && (load_le32(src, ref_i) as! u32) == v {
                let lim = min(n - ip, 258);
                best_len = 4 + compress_core::match_len_fast(src, ref_i + 4, ip + 4, lim - 4);
                best_dist = ip - ref_i;
            }
        }
        if best_len >= 4 {
            emit_fixed_match(ws.bw, out, best_len, best_dist);
            if ip + 2 < n && ip + best_len + 4 <= n {
                let h1 = compress_core::hash4(load_le32(src, ip + 1) as! u32, hshift);
                ws.htab[h1] = (ip + 1) as! i32;
            }
            ip += best_len;
            anchor = ip;
        } else {
            let step = min(1 + ((ip - anchor) >> 6), n - ip);
            for k in 0..step {
                let s = src[ip + k] as i64;
                compress_core::bw_put(ws.bw, out, FIXED_LIT_CODE[s], FIXED_LIT_LEN[s]);
            }
            ip += step;
        }
    }
    compress_core::bw_put(ws.bw, out, FIXED_LIT_CODE[256], FIXED_LIT_LEN[256]); // EOB
    compress_core::bw_flush_all(ws.bw, out);

    // If fixed Huffman expanded incompressible data, emit raw stored blocks instead.
    let stored_size = n + ((n / 65535) + 1) * 5;
    if out.len - start > stored_size {
        out.resize(start, 0);
        var pos: i64 = 0;
        loop {
            let chunk = min(n - pos, 65535);
            let is_last: u8 = if pos + chunk >= n { 1 } else { 0 };
            out.push(is_last);
            let l16 = chunk as! u16;
            let nl16 = ~l16;
            out.push((l16 & 255) as! u8);
            out.push((l16 >> 8) as! u8);
            out.push((nl16 & 255) as! u8);
            out.push((nl16 >> 8) as! u8);
            if chunk > 0 { out.append(src[pos..pos + chunk]); }
            pos += chunk;
            if is_last != 0 { break; }
        }
    }
}

// Compresses `src` into raw RFC 1951 DEFLATE (LZ77 + fixed Huffman, falling back to stored blocks if smaller).
fn deflate_compress(src: const u8[:], out: u8[>..]&) {
    var ws = GzipWorkspace { .. };
    deflate_compress_with(ws, src, out);
}

// Wraps `deflate_compress_with` in an RFC 1952 GZIP frame using reusable `ws`.
fn compress_with(ws: GzipWorkspace&, src: const u8[:], out: u8[>..]&) {
    let hdr: u8[10] = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
    out.append(hdr[..]);
    deflate_compress_with(ws, src, out);
    let c = crc32::checksum(src);
    let sz = (src.len as! u32);
    var tr: u8[8] = [0; 8];
    store_le32(tr[..], 0, c);
    store_le32(tr[..], 4, sz);
    out.append(tr[..]);
}

// Wraps `deflate_compress` in an RFC 1952 GZIP frame (header + CRC32 + ISIZE).
fn compress(src: const u8[:], out: u8[>..]&) {
    var ws = GzipWorkspace { .. };
    compress_with(ws, src, out);
}

// ---- Persistent Sliding-Window Streaming GZIP Encoder (`SYNC_FLUSH` for SSE) ----

struct GzipStream {
    win_len:  i64        = 0,
    htab:     i32[4096],
    bw:       compress_core::BitWriter,
    crc:      u32        = 0,
    total_in: u32        = 0,
    started:  bool       = false,
    win:      u8[>..]    = [], // Heap-backed 64 KiB buffer (32 KiB persistent history + 32 KiB chunk)
}

fn gzip_stream_init(s: GzipStream&, out: u8[>..]&) {
    if s.win.len < 65536 { s.win.resize(65536, 0); }
    s.win_len = 0;
    for i in 0..4096 { s.htab[i] = -1; }
    s.bw = compress_core::BitWriter {};
    s.crc = 0;
    s.total_in = 0;
    s.started = true;
    let hdr: u8[10] = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
    out.append(hdr[..]);
}

// Compresses `chunk` referencing persistent 32 KiB history and emits a byte-aligned `SYNC_FLUSH`
// boundary (`00 00 FF FF`) so HTTP/SSE clients decompress every event immediately.
fn gzip_stream_push_flush(s: GzipStream&, chunk: const u8[:], out: u8[>..]&) {
    if !s.started { gzip_stream_init(s, out); }
    if chunk.len == 0 { return; }
    s.crc = crc32::update(s.crc, chunk);
    s.total_in = (s.total_in + (chunk.len as! u32));

    var off: i64 = 0;
    while off < chunk.len {
        let take = min(chunk.len - off, 32768);
        // Slide window if needed to make room for `take` bytes while keeping 32 KiB history.
        if s.win_len + take > 65536 {
            let keep = min(s.win_len, 32768);
            let drop = s.win_len - keep;
            if keep > 0 {
                s.win[0..keep].copy_from(s.win[drop..s.win_len]);
            }
            for i in 0..4096 {
                let p = s.htab[i] as i64;
                s.htab[i] = if p >= drop { (p - drop) as! i32 } else { -1 };
            }
            s.win_len = keep;
        }
        let base = s.win_len;
        s.win[base..base + take].copy_from(chunk[off..off + take]);
        s.win_len = base + take;

        // Non-final fixed Huffman block (`BFINAL=0, BTYPE=01`).
        compress_core::bw_put(s.bw, out, 0, 1);
        compress_core::bw_put(s.bw, out, 1, 2);
        let end = base + take;
        var ip = base;
        var anchor = base;
        while ip < end {
            var best_len:  i64 = 0;
            var best_dist: i64 = 0;
            if ip + 4 <= end {
                let v = load_le32(s.win[..], ip) as! u32;
                let h = compress_core::hash4(v, 20);
                let ref_i = s.htab[h] as i64;
                s.htab[h] = ip as! i32;
                if ref_i >= 0 && ip - ref_i <= 32768 && ip - ref_i > 0 && (load_le32(s.win[..], ref_i) as! u32) == v {
                    let lim = min(end - ip, 258);
                    best_len = 4 + compress_core::match_len_fast(s.win[..], ref_i + 4, ip + 4, lim - 4);
                    best_dist = ip - ref_i;
                }
            }
            if best_len >= 4 {
                emit_fixed_match(s.bw, out, best_len, best_dist);
                ip += best_len;
                anchor = ip;
            } else {
                let step = min(1 + ((ip - anchor) >> 6), end - ip);
                for k in 0..step {
                    let sym = s.win[ip + k] as i64;
                    compress_core::bw_put(s.bw, out, FIXED_LIT_CODE[sym], FIXED_LIT_LEN[sym]);
                }
                ip += step;
            }
        }
        compress_core::bw_put(s.bw, out, FIXED_LIT_CODE[256], FIXED_LIT_LEN[256]);
        off += take;
    }

    // RFC 1951 SYNC_FLUSH: empty non-final stored block aligned to byte boundary.
    compress_core::bw_put(s.bw, out, 0, 3);
    compress_core::bw_flush_all(s.bw, out);
    let sync: u8[4] = [0, 0, 0xFF, 0xFF];
    out.append(sync[..]);
}

// Finishes a `GzipStream` with an empty final block and RFC 1952 CRC32 + ISIZE trailer.
fn gzip_stream_finish(s: GzipStream&, out: u8[>..]&) {
    if !s.started { gzip_stream_init(s, out); }
    compress_core::bw_put(s.bw, out, 1, 1); // BFINAL = 1
    compress_core::bw_put(s.bw, out, 1, 2); // BTYPE = 01
    compress_core::bw_put(s.bw, out, FIXED_LIT_CODE[256], FIXED_LIT_LEN[256]);
    compress_core::bw_flush_all(s.bw, out);
    var tr: u8[8] = [0; 8];
    store_le32(tr[..], 0, s.crc);
    store_le32(tr[..], 4, s.total_in);
    out.append(tr[..]);
    s.started = false;
}

// ---- RFC 1951 DEFLATE & RFC 1952 GZIP Fast Streaming Decompressor ----

const FAST_BITS: i64 = 11;
const FAST_SIZE: i64 = 2048;
const FAST_MASK: u64 = 2047;
const GZ_WIN:    i64 = 32768;
const GZ_CHUNK:  i64 = 131072;
const GZ_BUFSZ:  i64 = 164160; // 32768 history + 131072 chunk + 320 wildcopy slack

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

// 11-bit flat primary lookup table + secondary subtable pool for 12..15-bit codes.
// Direct entry (`bit 7 == 0`): `(sym << 8) | nbits`
// Subtable entry (`bit 7 == 1`): `(sub_off << 8) | 0x80 | sub_bits`
struct HuffTable {
    prim:     u32[2048],
    sub:      u32[512],
    sub_used: i64 = 0,
}

fn huff_build(ht: HuffTable&, lens: const u8[:], nsyms: i64) -> bool {
    var count: u16[16] = [0; 16];
    var max_len: i64 = 0;
    for i in 0..nsyms {
        let l = lens[i] as i64;
        if l > 15 { return false; }
        count[l] += 1;
        if l > max_len { max_len = l; }
    }
    for i in 0..FAST_SIZE { ht.prim[i] = 0; }
    ht.sub_used = 0;
    if count[0] == nsyms { return true; }

    var left: i64 = 1;
    for l in 1..16 {
        left <<= 1;
        left -= count[l];
        if left < 0 { return false; }
    }

    var offs: u16[16] = [0; 16];
    for l in 1..15 { offs[l + 1] = offs[l] + count[l]; }
    var sorted: u16[320] = [0; 320];
    for s in 0..nsyms {
        let l = lens[s] as i64;
        if l != 0 {
            sorted[offs[l] as i64] = s as! u16;
            offs[l] += 1;
        }
    }

    var code: u32 = 0;
    var si: i64 = 0;

    // 1. Fill direct primary entries for lengths `1..=FAST_BITS`.
    let direct_max = min(max_len, FAST_BITS);
    for l in 1..(direct_max + 1) {
        let cnt = count[l] as i64;
        let step: i64 = 1 << (l as! u64);
        for _ in 0..cnt {
            let sym = sorted[si] as u32;
            si += 1;
            let rev = compress_core::rev_bits(code, l) as i64;
            let entry = (sym << 8) | (l as! u32);
            var idx = rev;
            while idx < FAST_SIZE {
                ht.prim[idx] = entry;
                idx += step;
            }
            code += 1;
        }
        code <<= 1;
    }

    if max_len <= FAST_BITS { return true; }

    // 2. For lengths `(FAST_BITS+1)..=15`, determine max subtable depth per `FAST_BITS` prefix.
    var sub_max: u8[2048] = [0; 2048];
    var code2 = code;
    for l in (FAST_BITS + 1)..(max_len + 1) {
        let cnt = count[l] as i64;
        let sb = (l - FAST_BITS) as! u8;
        for _ in 0..cnt {
            let pref = compress_core::rev_bits(code2 >> ((l - FAST_BITS) as! u32), FAST_BITS) as i64;
            if sb > sub_max[pref] { sub_max[pref] = sb; }
            code2 += 1;
        }
        code2 <<= 1;
    }

    // Allocate subtables in `ht.sub`.
    for p in 0..FAST_SIZE {
        let sb = sub_max[p] as i64;
        if sb > 0 {
            let sz: i64 = 1 << (sb as! u64);
            if ht.sub_used + sz > 512 { return false; }
            let off = ht.sub_used;
            for k in 0..sz { ht.sub[off + k] = 0; }
            ht.prim[p] = ((off as! u32) << 8) | 0x80 | (sb as! u32);
            ht.sub_used += sz;
        }
    }

    // Populate subtable entries.
    for l in (FAST_BITS + 1)..(max_len + 1) {
        let cnt = count[l] as i64;
        let extra = l - FAST_BITS;
        let step: i64 = 1 << (extra as! u64);
        for _ in 0..cnt {
            let sym = sorted[si] as u32;
            si += 1;
            let rev_all = compress_core::rev_bits(code, l);
            let pref = (rev_all & (FAST_MASK as! u32)) as i64;
            let pe = ht.prim[pref];
            let sub_off = (pe >> 8) as i64;
            let sub_bits = (pe & 0x7F) as i64;
            let sub_sz: i64 = 1 << (sub_bits as! u64);
            let suf = (rev_all >> (FAST_BITS as! u32)) as i64;
            let entry = (sym << 8) | (extra as! u32);
            var idx = suf;
            while idx < sub_sz {
                ht.sub[sub_off + idx] = entry;
                idx += step;
            }
            code += 1;
        }
        code <<= 1;
    }
    return true;
}

// Fast lookup assuming caller already ensured `br.nb >= 15` (guaranteed by 64-bit fast refill).
inline fn huff_decode_fast(ht: const HuffTable&, br: BitReader&) -> i64 {
    let e = ht.prim[(br.bits & FAST_MASK) as i64];
    if likely((e & 0x80) == 0) {
        let nb = (e & 0x7F) as i64;
        if unlikely(nb == 0) { return -1; }
        br.bits >>= nb as! u64;
        br.nb -= nb;
        return e >> 8;
    }
    let sb = (e & 0x7F) as i64;
    let off = (e >> 8) as i64;
    let mask = ((1 as u64) << (sb as! u64)) - 1;
    let se = ht.sub[off + (((br.bits >> (FAST_BITS as! u64)) & mask) as i64)];
    let snb = (se & 0x7F) as i64;
    if unlikely(snb == 0) { return -1; }
    let tot = FAST_BITS + snb;
    br.bits >>= tot as! u64;
    br.nb -= tot;
    return se >> 8;
}

// Safe tail lookup when fewer than 8 bytes remain in `src`.
fn huff_decode_safe(ht: const HuffTable&, br: BitReader&, src: const u8[:]) -> i64, bool {
    while br.nb < 16 && br.pos < src.len {
        br.bits |= (src[br.pos] as u64) << (br.nb as! u64);
        br.pos += 1;
        br.nb += 8;
    }
    let e = ht.prim[(br.bits & FAST_MASK) as i64];
    if (e & 0x80) == 0 {
        let nb = (e & 0x7F) as i64;
        if nb == 0 || br.nb < nb { return 0, false; }
        br.bits >>= nb as! u64;
        br.nb -= nb;
        return e >> 8, true;
    }
    let sb = (e & 0x7F) as i64;
    let off = (e >> 8) as i64;
    let mask = ((1 as u64) << (sb as! u64)) - 1;
    let se = ht.sub[off + (((br.bits >> (FAST_BITS as! u64)) & mask) as i64)];
    let snb = (se & 0x7F) as i64;
    let tot = FAST_BITS + snb;
    if snb == 0 || br.nb < tot { return 0, false; }
    br.bits >>= tot as! u64;
    br.nb -= tot;
    return se >> 8, true;
}

pure fn build_fix_lit_table() -> HuffTable {
    var ht = HuffTable { prim: [0; 2048], sub: [0; 512] };
    for s in 0..288 {
        let code = FIXED_LIT_CODE[s] as i64;
        let l = FIXED_LIT_LEN[s] as i64;
        let step: i64 = 1 << (l as! u64);
        let entry = ((s as! u32) << 8) | (l as! u32);
        var idx = code;
        while idx < FAST_SIZE {
            ht.prim[idx] = entry;
            idx += step;
        }
    }
    return ht;
}

pure fn build_fix_dist_table() -> HuffTable {
    var ht = HuffTable { prim: [0; 2048], sub: [0; 512] };
    for d in 0..30 {
        let code = DIST_REV5[d] as i64;
        let entry = ((d as! u32) << 8) | 5;
        var idx = code;
        while idx < FAST_SIZE {
            ht.prim[idx] = entry;
            idx += 32;
        }
    }
    return ht;
}

let FIX_LIT_TABLE:  HuffTable = gzip::build_fix_lit_table();
let FIX_DIST_TABLE: HuffTable = gzip::build_fix_dist_table();

// Stateful pull-iterator decompressor with zero-`memset` 32 KiB + 128 KiB rolling window.
struct GzipDec {
    br:         BitReader,
    mode:       i64       = 0, // 0=next_block, 1=in_huff, 2=in_stored, 3=done, -1=err
    bfinal:     i64       = 0,
    is_gzip:    bool      = false,
    use_dyn:    bool      = false,
    crc:        u32       = 0,
    total_out:  i64       = 0,
    max_out:    i64       = 67108864,
    stored_rem: i64       = 0,
    win_len:    i64       = 0,
    op:         i64       = 0,
    dyn_lit:    HuffTable,
    dyn_dist:   HuffTable,
    buf:        u8[164160],
}

fn deflate_dec_init(d: GzipDec&, start_pos: i64 = 0, max_out: i64 = 67108864) {
    d.br = BitReader { pos: start_pos };
    d.mode = 0;
    d.bfinal = 0;
    d.is_gzip = false;
    d.use_dyn = false;
    d.crc = 0;
    d.total_out = 0;
    d.max_out = max_out;
    d.stored_rem = 0;
    d.win_len = 0;
    d.op = 0;
}

fn gzip_dec_init(d: GzipDec&, src: const u8[:], max_out: i64 = 67108864) -> bool {
    if src.len < 18 || src[0] != 0x1F || src[1] != 0x8B || src[2] != 8 { return false; }
    let flg = src[3];
    if (flg & 0xE0) != 0 { return false; } // RFC 1952 §2.3.1 reserved flag bits must be 0
    var pos: i64 = 10;
    if (flg & 4) != 0 {
        if pos + 2 > src.len { return false; }
        let xlen = src[pos] | ((src[pos + 1] as i64) << 8);
        if pos + 2 + xlen > src.len { return false; }
        pos += 2 + xlen;
    }
    if (flg & 8) != 0 {
        let z = find_byte(src[pos..], 0);
        if z < 0 { return false; }
        pos += z + 1;
    }
    if (flg & 16) != 0 {
        let z = find_byte(src[pos..], 0);
        if z < 0 { return false; }
        pos += z + 1;
    }
    if (flg & 2) != 0 { pos += 2; }
    if pos + 8 > src.len { return false; }

    deflate_dec_init(d, pos, max_out);
    d.is_gzip = true;
    return true;
}

// Inner hot inflate loop: decodes into `d.buf[..]` up to `op_limit` (`<= win_len + GZ_CHUNK`).
// Returns: `1` if `op_limit` reached (yield chunk), `2` if EOB reached, `-1` on error.
fn inflate_huff_chunk(d: GzipDec&, src: const u8[:], lit: const HuffTable&, dist: const HuffTable&,
                      op_limit: i64) -> i64 {
    let src_fast_end = src.len - 8;
    var op = d.op;
    let out_base = d.win_len;
    let max_rem = d.max_out - d.total_out;
    let cap_op = if max_rem < op_limit - out_base { out_base + max_rem } else { op_limit };

    // Fast path: 1 branchless 64-bit `load_le64` refill gives >= 56 bits (covers worst-case 48-bit match!).
    while d.br.pos <= src_fast_end && op < cap_op {
        br_refill_fast(d.br, src);
        var s = huff_decode_fast(lit, d.br);
        if unlikely(s < 0) { br_mask_top(d.br); d.op = op; return -1; }
        if s < 256 {
            d.buf[op] = s as! u8;
            op += 1;
            // Decode a second symbol from the same 64-bit refill if plenty of bits remain!
            if op < cap_op && d.br.nb >= 15 {
                s = huff_decode_fast(lit, d.br);
                if unlikely(s < 0) { br_mask_top(d.br); d.op = op; return -1; }
                if s < 256 {
                    d.buf[op] = s as! u8;
                    op += 1;
                    continue;
                }
                if s == 256 {
                    br_mask_top(d.br);
                    d.op = op;
                    return 2;
                }
                // Match on second symbol: refill once for >= 48 bits, or handle via safe tail if near EOF.
                if d.br.pos <= src_fast_end {
                    br_refill_fast(d.br, src);
                } else {
                    br_mask_top(d.br);
                    let li = s - 257;
                    if li < 0 || li >= 29 { d.op = op; return -1; }
                    let ex, ok1 = br_take(d.br, src, LEN_EXTRA[li]);
                    if !ok1 { d.op = op; return -1; }
                    let mlen = LEN_BASE[li] + ex;
                    let ds, ok2 = huff_decode_safe(dist, d.br, src);
                    if !ok2 || ds < 0 || ds >= 30 { d.op = op; return -1; }
                    let dex, ok3 = br_take(d.br, src, DIST_EXTRA[ds]);
                    if !ok3 { d.op = op; return -1; }
                    let dist_v = DIST_BASE[ds] + dex;
                    if dist_v <= 0 || dist_v > op || (op - out_base) + mlen > max_rem { d.op = op; return -1; }
                    compress_core::wildcopy8(d.buf[..], op, op - dist_v, mlen);
                    op += mlen;
                    continue;
                }
            } else {
                continue;
            }
        }
        if s == 256 {
            br_mask_top(d.br);
            d.op = op;
            return 2;
        }
        let li = s - 257;
        if unlikely(li < 0 || li >= 29) { br_mask_top(d.br); d.op = op; return -1; }
        let lex = LEN_EXTRA[li] as i64;
        let mlen = LEN_BASE[li] + ((d.br.bits & (((1 as u64) << (lex as! u64)) - 1)) as i64);
        d.br.bits >>= lex as! u64;
        d.br.nb -= lex;
        let ds = huff_decode_fast(dist, d.br);
        if unlikely(ds < 0 || ds >= 30) { br_mask_top(d.br); d.op = op; return -1; }
        let dex = DIST_EXTRA[ds] as i64;
        let dist_v = DIST_BASE[ds] + ((d.br.bits & (((1 as u64) << (dex as! u64)) - 1)) as i64);
        d.br.bits >>= dex as! u64;
        d.br.nb -= dex;
        if unlikely(dist_v <= 0 || dist_v > op || (op - out_base) + mlen > max_rem) { br_mask_top(d.br); d.op = op; return -1; }
        compress_core::wildcopy8(d.buf[..], op, op - dist_v, mlen);
        op += mlen;
    }

    // Mask out any preloaded bits above `d.br.nb` before safe tail or yield.
    br_mask_top(d.br);
    if op >= op_limit {
        d.op = op;
        return 1;
    }

    // Safe tail path (last < 8 bytes of input or near `max_out`).
    while op < op_limit {
        let s, ok = huff_decode_safe(lit, d.br, src);
        if !ok { d.op = op; return -1; }
        if s < 256 {
            if (op - out_base) >= max_rem { d.op = op; return -1; }
            d.buf[op] = s as! u8;
            op += 1;
        } else if s == 256 {
            d.op = op;
            return 2;
        } else {
            let li = s - 257;
            if li < 0 || li >= 29 { d.op = op; return -1; }
            let ex, ok1 = br_take(d.br, src, LEN_EXTRA[li]);
            if !ok1 { d.op = op; return -1; }
            let mlen = LEN_BASE[li] + ex;
            let ds, ok2 = huff_decode_safe(dist, d.br, src);
            if !ok2 || ds < 0 || ds >= 30 { d.op = op; return -1; }
            let dex, ok3 = br_take(d.br, src, DIST_EXTRA[ds]);
            if !ok3 { d.op = op; return -1; }
            let dist_v = DIST_BASE[ds] + dex;
            if dist_v <= 0 || dist_v > op || (op - out_base) + mlen > max_rem { d.op = op; return -1; }
            compress_core::wildcopy8(d.buf[..], op, op - dist_v, mlen);
            op += mlen;
        }
    }
    d.op = op;
    return 1;
}

fn parse_dynamic_header(d: GzipDec&, src: const u8[:]) -> bool {
    let hlit0, ok2 = br_take(d.br, src, 5);
    let hdist0, ok3 = br_take(d.br, src, 5);
    let hclen0, ok4 = br_take(d.br, src, 4);
    if !ok2 || !ok3 || !ok4 { return false; }
    let hlit = hlit0 + 257;
    let hdist = hdist0 + 1;
    let hclen = hclen0 + 4;
    if hlit > 286 || hdist > 32 { return false; }
    var cl_lens: u8[19] = [0; 19];
    for i in 0..hclen {
        let v, ok5 = br_take(d.br, src, 3);
        if !ok5 { return false; }
        cl_lens[CL_ORDER[i] as i64] = v as! u8;
    }
    var cl_dec = HuffTable { prim: [0; 2048], sub: [0; 512] };
    if !huff_build(cl_dec, cl_lens[..], 19) { return false; }
    var all_lens: u8[320] = [0; 320];
    let total = hlit + hdist;
    var idx: i64 = 0;
    while idx < total {
        let sym, ok5 = huff_decode_safe(cl_dec, d.br, src);
        if !ok5 { return false; }
        if sym < 16 {
            all_lens[idx] = sym as! u8;
            idx += 1;
        } else {
            var val: u8  = 0;
            var rep: i64 = 0;
            if sym == 16 {
                if idx == 0 { return false; }
                val = all_lens[idx - 1];
                let ex, ok6 = br_take(d.br, src, 2);
                if !ok6 { return false; }
                rep = 3 + ex;
            } else if sym == 17 {
                let ex, ok6 = br_take(d.br, src, 3);
                if !ok6 { return false; }
                rep = 3 + ex;
            } else if sym == 18 {
                let ex, ok6 = br_take(d.br, src, 7);
                if !ok6 { return false; }
                rep = 11 + ex;
            } else {
                return false;
            }
            if idx + rep > total { return false; }
            for _ in 0..rep { all_lens[idx] = val; idx += 1; }
        }
    }
    if !huff_build(d.dyn_lit, all_lens[0..hlit], hlit) { return false; }
    if !huff_build(d.dyn_dist, all_lens[hlit..total], hdist) { return false; }
    return true;
}

// Decodes the next chunk (up to 128 KiB) into `d.buf[chunk_start..chunk_end]`.
// Returns `(chunk_start, chunk_end, status)`:
//   - `status == 1`: non-empty chunk ready at `d.buf[chunk_start..chunk_end]`
//   - `status == 0`: stream complete (and GZIP CRC32+ISIZE verified if `d.is_gzip`)
//   - `status == -1`: corrupt / truncated / exceeded `max_out`
fn gzip_dec_next(d: GzipDec&, src: const u8[:]) -> i64, i64, i64 {
    if d.mode < 0 || d.max_out < 0 { d.mode = -1; return 0, 0, -1; }
    if d.mode == 3 { return 0, 0, 0; }

    // Slide history window from previous chunk so up to 32 KiB stays at `d.buf[0..win_len]`.
    if d.op > d.win_len {
        let keep = min(d.op, GZ_WIN);
        let drop = d.op - keep;
        if keep > 0 && drop > 0 {
            d.buf[0..keep].copy_from(d.buf[drop..d.op]);
        }
        d.win_len = keep;
        d.op = keep;
    }

    let chunk_start = d.win_len;
    let op_limit = d.win_len + GZ_CHUNK;

    loop {
        if d.mode == 0 {
            let bfinal, ok0 = br_take(d.br, src, 1);
            let btype, ok1 = br_take(d.br, src, 2);
            if !ok0 || !ok1 { d.mode = -1; return 0, 0, -1; }
            d.bfinal = bfinal;
            if btype == 0 {
                let drop = d.br.nb & 7;
                if drop > 0 { d.br.bits >>= drop as! u64; d.br.nb -= drop; }
                let blen, ok2 = br_take(d.br, src, 16);
                let nlen, ok3 = br_take(d.br, src, 16);
                if !ok2 || !ok3 || ((blen ^ nlen) & 65535) != 65535 {
                    d.mode = -1;
                    return 0, 0, -1;
                }
                // Rewind any whole buffered bytes back into `d.br.pos` so stored copy is contiguous!
                let whole = d.br.nb >> 3;
                d.br.pos -= whole;
                d.br.bits = 0;
                d.br.nb = 0;
                if d.br.pos + blen > src.len { d.mode = -1; return 0, 0, -1; }
                if blen > d.max_out - d.total_out - (d.op - chunk_start) { d.mode = -1; return 0, 0, -1; }
                d.stored_rem = blen;
                d.mode = 2;
            } else if btype == 1 {
                d.use_dyn = false;
                d.mode = 1;
            } else if btype == 2 {
                if !parse_dynamic_header(d, src) { d.mode = -1; return 0, 0, -1; }
                d.use_dyn = true;
                d.mode = 1;
            } else {
                d.mode = -1;
                return 0, 0, -1;
            }
        }

        if d.mode == 2 {
            let space = op_limit - d.op;
            let take = min(d.stored_rem, space);
            if take > 0 {
                d.buf[d.op..d.op + take].copy_from(src[d.br.pos..d.br.pos + take]);
                d.br.pos += take;
                d.op += take;
                d.stored_rem -= take;
            }
            if d.stored_rem == 0 {
                if d.bfinal != 0 {
                    d.mode = 3;
                    break;
                }
                d.mode = 0;
            }
            if d.op >= op_limit { break; }
        } else if d.mode == 1 {
            let rc = if d.use_dyn {
                inflate_huff_chunk(d, src, d.dyn_lit, d.dyn_dist, op_limit)
            } else {
                inflate_huff_chunk(d, src, FIX_LIT_TABLE, FIX_DIST_TABLE, op_limit)
            };
            if rc < 0 { d.mode = -1; return 0, 0, -1; }
            if rc == 2 {
                if d.bfinal != 0 {
                    d.mode = 3;
                    break;
                }
                d.mode = 0;
            }
            if d.op >= op_limit { break; }
        }
    }

    let produced = d.op - chunk_start;
    if produced > 0 {
        if d.is_gzip {
            d.crc = crc32::update(d.crc, d.buf[chunk_start..d.op]);
        }
        d.total_out += produced;
    }

    if d.mode == 3 && d.is_gzip {
        let trail_pos = d.br.pos - (d.br.nb / 8);
        if trail_pos + 8 > src.len { d.mode = -1; return 0, 0, -1; }
        let want_crc = load_le32(src, trail_pos) as! u32;
        let want_sz = load_le32(src, trail_pos + 4) as! u32;
        if d.crc != want_crc || (d.total_out as! u32) != want_sz {
            d.mode = -1;
            return 0, 0, -1;
        }
    }

    if produced > 0 {
        return chunk_start, d.op, 1;
    }
    return 0, 0, 0;
}

fn deflate_decompress_from(src: const u8[:], br: BitReader&, out: u8[>..]&, max_out: i64) -> bool {
    let start_len = out.len;
    var d = GzipDec { .. };
    deflate_dec_init(d, br.pos, max_out);
    d.br = br;
    loop {
        let s, e, st = gzip_dec_next(d, src);
        if st < 0 { out.resize(start_len, 0); return false; }
        if st == 1 { out.append(d.buf[s..e]); }
        if st == 0 {
            br = d.br;
            return true;
        }
    }
}

fn deflate_decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    var br = BitReader {};
    return deflate_decompress_from(src, br, out, max_out);
}

// Decompresses an RFC 1952 GZIP stream into `out` and verifies CRC-32 and ISIZE.
fn decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    let start_len = out.len;
    var d = GzipDec { .. };
    if !gzip_dec_init(d, src, max_out) { return false; }
    loop {
        let s, e, st = gzip_dec_next(d, src);
        if st < 0 { out.resize(start_len, 0); return false; }
        if st == 1 { out.append(d.buf[s..e]); }
        if st == 0 { return true; }
    }
}
