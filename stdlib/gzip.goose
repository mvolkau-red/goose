// Pure-Goose RFC 1951 DEFLATE and RFC 1952 GZIP compressor & decompressor
// (supports stored, fixed Huffman, and dynamic Huffman blocks; browser/zlib interoperable).
namespace gzip;

import std;
import crc32;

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

pure fn rev_bits(v0: u32, nbits: i64) -> u32 {
    var v = v0;
    var r: u32 = 0;
    for _ in 0..nbits {
        r = (r << 1) | (v & 1);
        v >>= 1;
    }
    return r;
}

struct BitWriter {
    bits: u64 = 0,
    nb:   i64 = 0,
}

fn bw_put(bw: BitWriter&, out: u8[>..]&, val: u64, n: i64) {
    bw.bits |= val << (bw.nb as! u64);
    bw.nb += n;
    while bw.nb >= 8 {
        out.push((bw.bits & 255) as! u8);
        bw.bits >>= 8;
        bw.nb -= 8;
    }
}

fn bw_flush(bw: BitWriter&, out: u8[>..]&) {
    if bw.nb > 0 {
        out.push((bw.bits & 255) as! u8);
        bw.bits = 0;
        bw.nb = 0;
    }
}

fn bw_put_fixed_lit(bw: BitWriter&, out: u8[>..]&, sym: i64) {
    if sym <= 143 {
        bw_put(bw, out, rev_bits((0x30 + sym) as! u32, 8), 8);
    } else if sym <= 255 {
        bw_put(bw, out, rev_bits((0x190 + (sym - 144)) as! u32, 9), 9);
    } else if sym <= 279 {
        bw_put(bw, out, rev_bits((sym - 256) as! u32, 7), 7);
    } else {
        bw_put(bw, out, rev_bits((0xC0 + (sym - 280)) as! u32, 8), 8);
    }
}

// Compresses `src` into raw RFC 1951 DEFLATE (LZ77 + fixed Huffman, falling back to stored blocks if smaller).
fn deflate_compress(src: const u8[:], out: u8[>..]&) {
    let start = out.len;
    var bw = BitWriter {};
    bw_put(bw, out, 1, 1); // BFINAL = 1
    bw_put(bw, out, 1, 2); // BTYPE = 01 (fixed Huffman)

    var htab: i32[4096] = [-1; 4096];
    let n = src.len;
    var ip: i64 = 0;
    while ip < n {
        var best_len:  i64 = 0;
        var best_dist: i64 = 0;
        if ip + 3 <= n {
            let k = (src[ip] | ((src[ip + 1] as u32) << 8) | ((src[ip + 2] as u32) << 16));
            let h = ((k * 2654435761) >> 20) as i64;
            let ref_i = htab[h] as i64;
            htab[h] = ip as! i32;
            if ref_i >= 0 && ip - ref_i <= 32768 && ip - ref_i > 0
               && src[ref_i] == src[ip] && src[ref_i + 1] == src[ip + 1] && src[ref_i + 2] == src[ip + 2] {
                let lim = min(n - ip, 258);
                var ml: i64 = 3;
                while ml + 8 <= lim {
                    let diff = load_le64(src, ref_i + ml) ^ load_le64(src, ip + ml);
                    if diff != 0 {
                        ml += ctz(diff) >> 3;
                        break;
                    }
                    ml += 8;
                }
                while ml < lim && src[ref_i + ml] == src[ip + ml] { ml += 1; }
                best_len = ml;
                best_dist = ip - ref_i;
            }
        }
        if best_len >= 3 {
            // Encode length symbol 257..285
            var li: i64 = 0;
            while li + 1 < 29 && LEN_BASE[li + 1] <= best_len { li += 1; }
            bw_put_fixed_lit(bw, out, 257 + li);
            let lex = LEN_EXTRA[li] as i64;
            if lex > 0 { bw_put(bw, out, (best_len - LEN_BASE[li]) as! u64, lex); }
            // Encode distance symbol 0..29 (5-bit MSB-first)
            var di: i64 = 0;
            while di + 1 < 30 && DIST_BASE[di + 1] <= best_dist { di += 1; }
            bw_put(bw, out, rev_bits(di as! u32, 5), 5);
            let dex = DIST_EXTRA[di] as i64;
            if dex > 0 { bw_put(bw, out, (best_dist - DIST_BASE[di]) as! u64, dex); }
            ip += best_len;
        } else {
            bw_put_fixed_lit(bw, out, src[ip]);
            ip += 1;
        }
    }
    bw_put_fixed_lit(bw, out, 256); // EOB
    bw_flush(bw, out);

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

// Wraps `deflate_compress` in an RFC 1952 GZIP frame (header + CRC32 + ISIZE).
fn compress(src: const u8[:], out: u8[>..]&) {
    let hdr: u8[10] = [0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 255];
    out.append(hdr[..]);
    deflate_compress(src, out);
    let c = crc32::checksum(src);
    let sz = (src.len as! u32);
    let tr: u8[8] = [
        (c & 255) as! u8, ((c >> 8) & 255) as! u8, ((c >> 16) & 255) as! u8, ((c >> 24) & 255) as! u8,
        (sz & 255) as! u8, ((sz >> 8) & 255) as! u8, ((sz >> 16) & 255) as! u8, ((sz >> 24) & 255) as! u8,
    ];
    out.append(tr[..]);
}

// ---- RFC 1951 DEFLATE & RFC 1952 GZIP Decompressor ----

struct BitReader {
    pos:  i64 = 0,
    bits: u64 = 0,
    nb:   i64 = 0,
}

fn br_fill(br: BitReader&, src: const u8[:], need: i64) -> bool {
    while br.nb < need {
        if br.pos >= src.len { return false; }
        br.bits |= (src[br.pos] as u64) << (br.nb as! u64);
        br.pos += 1;
        br.nb += 8;
    }
    return true;
}

fn br_take(br: BitReader&, src: const u8[:], n: i64) -> i64, bool {
    if n == 0 { return 0, true; }
    if !br_fill(br, src, n) { return 0, false; }
    let v = (br.bits & (((1 as u64) << (n as! u64)) - 1)) as! i64;
    br.bits >>= n as! u64;
    br.nb -= n;
    return v, true;
}

struct HuffDec {
    count: u16[16],
    sym:   u16[288],
}

fn huff_build(h: HuffDec&, lens: const u8[:], nsyms: i64) -> bool {
    for i in 0..16 { h.count[i] = 0; }
    for i in 0..nsyms {
        let l = lens[i] as i64;
        if l > 15 { return false; }
        h.count[l] += 1;
    }
    if h.count[0] == nsyms { return true; }
    var left: i64 = 1;
    for l in 1..16 {
        left <<= 1;
        left -= h.count[l];
        if left < 0 { return false; }
    }
    var offs: u16[16] = [0; 16];
    for l in 1..15 { offs[l + 1] = offs[l] + h.count[l]; }
    for s in 0..nsyms {
        let l = lens[s] as i64;
        if l != 0 {
            h.sym[offs[l] as i64] = s as! u16;
            offs[l] += 1;
        }
    }
    return true;
}

fn huff_decode(h: const HuffDec&, br: BitReader&, src: const u8[:]) -> i64, bool {
    // Bulk-fill up to 56 bits once per symbol instead of calling br_take per bit.
    while br.nb < 16 && br.pos < src.len {
        br.bits |= (src[br.pos] as u64) << (br.nb as! u64);
        br.pos += 1;
        br.nb += 8;
    }
    var code:  i64 = 0;
    var first: i64 = 0;
    var idx:   i64 = 0;
    for l in 1..16 {
        if br.nb == 0 { return 0, false; }
        let bit = (br.bits & 1) as! i64;
        br.bits >>= 1;
        br.nb -= 1;
        code |= bit;
        let cnt = h.count[l] as i64;
        if code - cnt < first { return h.sym[idx + (code - first)], true; }
        idx += cnt;
        first = (first + cnt) << 1;
        code <<= 1;
    }
    return 0, false;
}

fn inflate_huff_block(br: BitReader&, src: const u8[:], lit: const HuffDec&, dist: const HuffDec&,
                      out: u8[>..]&, start_len: i64, max_out: i64) -> bool {
    loop {
        let s, ok = huff_decode(lit, br, src);
        if !ok { return false; }
        if s < 256 {
            if out.len - start_len >= max_out { return false; }
            out.push(s as! u8);
        } else if s == 256 {
            return true;
        } else {
            let li = s - 257;
            if li < 0 || li >= 29 { return false; }
            let ex, ok1 = br_take(br, src, LEN_EXTRA[li]);
            if !ok1 { return false; }
            let mlen = LEN_BASE[li] + ex;
            let ds, ok2 = huff_decode(dist, br, src);
            if !ok2 || ds < 0 || ds >= 30 { return false; }
            let dex, ok3 = br_take(br, src, DIST_EXTRA[ds]);
            if !ok3 { return false; }
            let d = DIST_BASE[ds] + dex;
            if d <= 0 || d > out.len - start_len || (out.len - start_len) + mlen > max_out {
                return false;
            }
            let dst = out.len;
            out.resize(dst + mlen, 0);
            let src_off = dst - d;
            if d >= mlen {
                out[dst..dst + mlen].copy_from(out[src_off..src_off + mlen]);
            } else {
                // Doubling copy turns long overlapping RLE runs into O(log mlen) bulk copies.
                var copied = d;
                out[dst..dst + d].copy_from(out[src_off..src_off + d]);
                while copied < mlen {
                    let step = min(copied, mlen - copied);
                    out[dst + copied..dst + copied + step].copy_from(out[dst..dst + step]);
                    copied += step;
                }
            }
        }
    }
}

fn deflate_decompress_from(src: const u8[:], br: BitReader&, out: u8[>..]&, max_out: i64) -> bool {
    let start_len = out.len;
    var fix_lit = HuffDec { count: [0; 16], sym: [0; 288] };
    var fix_dist = HuffDec { count: [0; 16], sym: [0; 288] };
    var fix_ready = false;

    loop {
        let bfinal, ok0 = br_take(br, src, 1);
        let btype, ok1 = br_take(br, src, 2);
        if !ok0 || !ok1 { out.resize(start_len, 0); return false; }
        if btype == 0 {
            // Stored block: align to next byte boundary
            let drop = br.nb & 7;
            if drop > 0 { br.bits >>= drop as! u64; br.nb -= drop; }
            let blen, ok2 = br_take(br, src, 16);
            let nlen, ok3 = br_take(br, src, 16);
            if !ok2 || !ok3 || ((blen ^ nlen) & 65535) != 65535 {
                out.resize(start_len, 0);
                return false;
            }
            // Drain any buffered whole bytes first (br.nb is a multiple of 8).
            var rem = blen;
            if (out.len - start_len) + rem > max_out { out.resize(start_len, 0); return false; }
            while rem > 0 && br.nb >= 8 {
                out.push((br.bits & 255) as! u8);
                br.bits >>= 8;
                br.nb -= 8;
                rem -= 1;
            }
            if br.pos + rem > src.len { out.resize(start_len, 0); return false; }
            if rem > 0 {
                out.append(src[br.pos..br.pos + rem]);
                br.pos += rem;
            }
        } else if btype == 1 {
            if !fix_ready {
                var ll: u8[288] = [0; 288];
                for i in 0..144 { ll[i] = 8; }
                for i in 144..256 { ll[i] = 9; }
                for i in 256..280 { ll[i] = 7; }
                for i in 280..288 { ll[i] = 8; }
                var dl: u8[30] = [5; 30];
                let _ = huff_build(fix_lit, ll[..], 288);
                let _ = huff_build(fix_dist, dl[..], 30);
                fix_ready = true;
            }
            if !inflate_huff_block(br, src, fix_lit, fix_dist, out, start_len, max_out) {
                out.resize(start_len, 0);
                return false;
            }
        } else if btype == 2 {
            let hlit0, ok2 = br_take(br, src, 5);
            let hdist0, ok3 = br_take(br, src, 5);
            let hclen0, ok4 = br_take(br, src, 4);
            if !ok2 || !ok3 || !ok4 { out.resize(start_len, 0); return false; }
            let hlit = hlit0 + 257;
            let hdist = hdist0 + 1;
            let hclen = hclen0 + 4;
            if hlit > 286 || hdist > 32 { out.resize(start_len, 0); return false; }
            var cl_lens: u8[19] = [0; 19];
            for i in 0..hclen {
                let v, ok5 = br_take(br, src, 3);
                if !ok5 { out.resize(start_len, 0); return false; }
                cl_lens[CL_ORDER[i] as i64] = v as! u8;
            }
            var cl_dec = HuffDec { count: [0; 16], sym: [0; 288] };
            if !huff_build(cl_dec, cl_lens[..], 19) { out.resize(start_len, 0); return false; }
            var all_lens: u8[320] = [0; 320];
            let total = hlit + hdist;
            var idx: i64 = 0;
            while idx < total {
                let sym, ok5 = huff_decode(cl_dec, br, src);
                if !ok5 { out.resize(start_len, 0); return false; }
                if sym < 16 {
                    all_lens[idx] = sym as! u8;
                    idx += 1;
                } else {
                    var val: u8  = 0;
                    var rep: i64 = 0;
                    if sym == 16 {
                        if idx == 0 { out.resize(start_len, 0); return false; }
                        val = all_lens[idx - 1];
                        let ex, ok6 = br_take(br, src, 2);
                        if !ok6 { out.resize(start_len, 0); return false; }
                        rep = 3 + ex;
                    } else if sym == 17 {
                        let ex, ok6 = br_take(br, src, 3);
                        if !ok6 { out.resize(start_len, 0); return false; }
                        rep = 3 + ex;
                    } else if sym == 18 {
                        let ex, ok6 = br_take(br, src, 7);
                        if !ok6 { out.resize(start_len, 0); return false; }
                        rep = 11 + ex;
                    } else {
                        out.resize(start_len, 0);
                        return false;
                    }
                    if idx + rep > total { out.resize(start_len, 0); return false; }
                    for _ in 0..rep { all_lens[idx] = val; idx += 1; }
                }
            }
            var d_lit = HuffDec { count: [0; 16], sym: [0; 288] };
            var d_dist = HuffDec { count: [0; 16], sym: [0; 288] };
            if !huff_build(d_lit, all_lens[0..hlit], hlit) || !huff_build(d_dist, all_lens[hlit..total], hdist) {
                out.resize(start_len, 0);
                return false;
            }
            if !inflate_huff_block(br, src, d_lit, d_dist, out, start_len, max_out) {
                out.resize(start_len, 0);
                return false;
            }
        } else {
            out.resize(start_len, 0);
            return false;
        }
        if bfinal != 0 { return true; }
    }
}

fn deflate_decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
    var br = BitReader {};
    return deflate_decompress_from(src, br, out, max_out);
}

// Decompresses an RFC 1952 GZIP stream into `out` and verifies CRC-32 and ISIZE.
fn decompress(src: const u8[:], out: u8[>..]&, max_out: i64 = 67108864) -> bool {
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

    let start_len = out.len;
    var br = BitReader { pos: pos };
    if !deflate_decompress_from(src, br, out, max_out) { return false; }
    // Rewind unread whole bytes in bit buffer to read the 8-byte GZIP trailer.
    let trail_pos = br.pos - (br.nb / 8);
    if trail_pos + 8 > src.len { out.resize(start_len, 0); return false; }
    let want_crc = load_le32(src, trail_pos) as! u32;
    let want_sz = load_le32(src, trail_pos + 4) as! u32;
    let got_crc = crc32::checksum(out[start_len..]);
    let got_sz = ((out.len - start_len) as! u32);
    if got_crc != want_crc || got_sz != want_sz {
        out.resize(start_len, 0);
        return false;
    }
    return true;
}
