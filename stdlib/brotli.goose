// Pure-Goose RFC 7932 Brotli Fast Streaming Encoder (Q1-Q4 class, encoder-only):
//   - 64 KiB (`WBITS=16`, streaming `BrotliStream`) or 256 KiB (`WBITS=18`, one-shot) sliding window
//   - ZERO 122 KiB RFC 7932 static dictionary bloat (pure LZ77 + dynamic canonical Huffman)
//   - Shared `compress_core` 64-bit `store_le64` BitWriter, Huffman builder & `load_le64`+`ctz` matcher
//   - `BrotliStream` (~80 KiB RAM total) with RFC 7932 empty-metadata flush for Track 3 Safari/HTTP SSE
namespace brotli;

import std;
import compress_core;

// RFC 7932 §5 Insert-length & Copy-length base/extra tables (24 entries each).
const INS_BASE: i64[24] = [
    0, 1, 2, 3, 4, 5, 6, 8, 10, 14, 18, 26,
    34, 50, 66, 98, 130, 194, 322, 578, 1090, 2114, 6210, 22594,
];
const INS_EXTRA: u8[24] = [
    0, 0, 0, 0, 0, 0, 1, 1, 2, 2, 3, 3,
    4, 4, 5, 5, 6, 7, 8, 9, 10, 12, 14, 24,
];
const COPY_BASE: i64[24] = [
    2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 14, 18,
    22, 30, 38, 54, 70, 102, 134, 198, 326, 582, 1094, 2118,
];
const COPY_EXTRA: u8[24] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 2,
    3, 3, 4, 4, 5, 5, 6, 7, 8, 9, 10, 24,
];

// RFC 7932 §3.5 code-length-code order & fixed variable-length codes for lengths 0..5.
const CL_ORDER: u8[18] = [1, 2, 3, 4, 0, 5, 17, 6, 16, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const CL_FIX_CODE: u8[6] = [0, 7, 3, 2, 1, 15]; // LSB-first: 00, 0111, 011, 10, 01, 1111
const CL_FIX_BITS: u8[6] = [2, 4, 3, 2, 2, 4];

// Command base table indexed by `ir * 3 + cr` for explicit-distance cells (128..703).
const CMD_BASE: u16[9] = [128, 192, 384, 256, 320, 512, 448, 576, 640];

// Pre-baked O(1) lookup tables for RFC 7932 §5 insert/copy length codes (`n < 256` covers >99.5% of matches).
// Verified exhaustively against the RFC 7932 base/extra reference loop in `test/phase37c_perf2_w2a_verify.goose`.
const INS_CODE_LUT: u8[256] = [
     0,  1,  2,  3,  4,  5,  6,  6,  7,  7,  8,  8,  8,  8,  9,  9,
     9,  9, 10, 10, 10, 10, 10, 10, 10, 10, 11, 11, 11, 11, 11, 11,
    11, 11, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 12, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13, 13,
    13, 13, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
];
const COPY_CODE_LUT: u8[256] = [
     0,  0,  0,  1,  2,  3,  4,  5,  6,  7,  8,  8,  9,  9, 10, 10,
    10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 12, 12, 12, 12, 13, 13,
    13, 13, 13, 13, 13, 13, 14, 14, 14, 14, 14, 14, 14, 14, 14, 14,
    14, 14, 14, 14, 14, 14, 15, 15, 15, 15, 15, 15, 15, 15, 15, 15,
    15, 15, 15, 15, 15, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16,
    16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17,
    17, 17, 17, 17, 17, 17, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18, 18,
    18, 18, 18, 18, 18, 18, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
    19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19, 19,
];

pure inline fn insert_code(n: i64) -> i64 {
    if likely(n >= 0 && n < 256) { return INS_CODE_LUT[n]; }
    if n < 0 { return 0; }
    var lo: i64 = 17;
    while lo + 1 < 24 && INS_BASE[lo + 1] <= n { lo += 1; }
    return lo;
}

pure inline fn copy_code(n: i64) -> i64 {
    if likely(n >= 2 && n < 256) { return COPY_CODE_LUT[n]; }
    if n < 2 { return 0; }
    var lo: i64 = 19;
    while lo + 1 < 24 && COPY_BASE[lo + 1] <= n { lo += 1; }
    return lo;
}

// Encodes a Brotli prefix tree (RFC 7932 §3.4 simple / §3.5 complex) into `bw` and fills
// `codes[0..alph_sz]` (LSB-first) and `lens[0..alph_sz]` for symbol emission.
fn emit_prefix_tree(bw: compress_core::BitWriter&, out: u8[>..]&, freqs: const u32[:],
                    alph_sz: i64, alph_bits: i64, lens: u8[:], codes: u16[:]) {
    var active: i64 = 0;
    var syms: i64[4] = [0; 4];
    for i in 0..alph_sz {
        lens[i] = 0;
        codes[i] = 0;
        if freqs[i] > 0 {
            if active < 4 { syms[active] = i; }
            active += 1;
        }
    }

    // Empty alphabet (e.g., no distance symbols used): emit 1-symbol simple code for symbol 0.
    if active == 0 {
        compress_core::bw_put(bw, out, 1, 2); // HSkip = 1 (simple)
        compress_core::bw_put(bw, out, 0, 2); // NSYM - 1 = 0
        compress_core::bw_put(bw, out, 0, alph_bits);
        return;
    }

    // Simple prefix code (`1..4` symbols, RFC 7932 §3.4).
    if active <= 4 {
        // Sort active symbols by descending frequency so short codes go to frequent symbols.
        for i in 1..active {
            let ks = syms[i];
            let kf = freqs[ks];
            var j = i - 1;
            while j >= 0 && freqs[syms[j]] < kf {
                syms[j + 1] = syms[j];
                j -= 1;
            }
            syms[j + 1] = ks;
        }
        // RFC 7932 §3.4 requires tie-break / canonical order for equal-depth groups:
        //   NSYM=2: syms[0] < syms[1] -> codes 0 (1b), 1 (1b)
        //   NSYM=3: syms[1] < syms[2] -> codes 0 (1b), 10 (2b), 11 (2b)
        //   NSYM=4 (tree_select=0): sorted ascending -> 00, 10, 01, 11 (2b each)
        if active == 2 && syms[0] > syms[1] {
            let t = syms[0]; syms[0] = syms[1]; syms[1] = t;
        } else if active == 3 && syms[1] > syms[2] {
            let t = syms[1]; syms[1] = syms[2]; syms[2] = t;
        } else if active == 4 {
            for i in 1..4 {
                let k = syms[i];
                var j = i - 1;
                while j >= 0 && syms[j] > k { syms[j + 1] = syms[j]; j -= 1; }
                syms[j + 1] = k;
            }
        }
        compress_core::bw_put(bw, out, 1, 2); // HSkip = 1 (simple)
        compress_core::bw_put(bw, out, (active - 1) as! u64, 2);
        for i in 0..active {
            compress_core::bw_put(bw, out, syms[i] as! u64, alph_bits);
        }
        if active == 1 {
            lens[syms[0]] = 0;
            codes[syms[0]] = 0;
        } else if active == 2 {
            lens[syms[0]] = 1; codes[syms[0]] = 0;
            lens[syms[1]] = 1; codes[syms[1]] = 1;
        } else if active == 3 {
            lens[syms[0]] = 1; codes[syms[0]] = 0;
            lens[syms[1]] = 2; codes[syms[1]] = 1; // LSB-first of `10` is `01` = 1
            lens[syms[2]] = 2; codes[syms[2]] = 3; // LSB-first of `11` is `11` = 3
        } else {
            compress_core::bw_put(bw, out, 0, 1); // tree_select = 0: flat 2-bit codes
            lens[syms[0]] = 2; codes[syms[0]] = 0; // 00
            lens[syms[1]] = 2; codes[syms[1]] = 2; // rev(01) = 10
            lens[syms[2]] = 2; codes[syms[2]] = 1; // rev(10) = 01
            lens[syms[3]] = 2; codes[syms[3]] = 3; // 11
        }
        return;
    }

    // Complex prefix code (`>= 5` symbols, RFC 7932 §3.5).
    let _ = compress_core::build_huff_lengths(freqs[..alph_sz], 15, lens[..alph_sz]);
    compress_core::assign_canonical_codes(lens[..alph_sz], 15, true, codes[..alph_sz]);

    // Trim trailing zeros (RFC 7932 stops reading once Kraft space reaches 0).
    var last_nz = alph_sz - 1;
    while last_nz > 0 && lens[last_nz] == 0 { last_nz -= 1; }
    let n_emit = last_nz + 1;

    // RLE-encode `lens[0..n_emit]` into symbols `0..17` (16 = repeat prev nonzero 3..6, 17 = repeat zero 3..10).
    var rle_sym: u8[768] = [0; 768];
    var rle_ex:  u8[768] = [0; 768];
    var rle_n:   i64     = 0;
    var cl_freq: u32[18] = [0; 18];
    var i: i64 = 0;
    var prev_nz: u8 = 8; // RFC 7932 §3.5 initial previous non-zero length is 8
    while i < n_emit {
        let v = lens[i];
        var run: i64 = 1;
        while i + run < n_emit && lens[i + run] == v { run += 1; }
        if v == 0 {
            if run >= 3 {
                // RFC 7932 §3.5 multiplicative RLE for symbol 17 (`shift = 3, mask = 7`).
                var digs: u8[8] = [0; 8];
                var nd: i64 = 0;
                var rem = run - 2;
                while rem > 0 {
                    rem -= 1;
                    digs[nd] = (rem & 7) as! u8;
                    nd += 1;
                    rem >>= 3;
                }
                while nd > 0 {
                    nd -= 1;
                    rle_sym[rle_n] = 17;
                    rle_ex[rle_n] = digs[nd];
                    rle_n += 1;
                    cl_freq[17] += 1;
                }
            } else {
                for _ in 0..run {
                    rle_sym[rle_n] = 0;
                    rle_ex[rle_n] = 0;
                    rle_n += 1;
                    cl_freq[0] += 1;
                }
            }
        } else {
            var rem = run;
            if v != prev_nz {
                rle_sym[rle_n] = v;
                rle_ex[rle_n] = 0;
                rle_n += 1;
                cl_freq[v] += 1;
                rem -= 1;
                prev_nz = v;
            }
            if rem >= 3 {
                // RFC 7932 §3.5 multiplicative RLE for symbol 16 (`shift = 2, mask = 3`).
                var digs: u8[8] = [0; 8];
                var nd: i64 = 0;
                var rr = rem - 2;
                while rr > 0 {
                    rr -= 1;
                    digs[nd] = (rr & 3) as! u8;
                    nd += 1;
                    rr >>= 2;
                }
                while nd > 0 {
                    nd -= 1;
                    rle_sym[rle_n] = 16;
                    rle_ex[rle_n] = digs[nd];
                    rle_n += 1;
                    cl_freq[16] += 1;
                }
            } else {
                for _ in 0..rem {
                    rle_sym[rle_n] = v;
                    rle_ex[rle_n] = 0;
                    rle_n += 1;
                    cl_freq[v] += 1;
                }
            }
        }
        i += run;
    }

    // Build 5-bit length-limited canonical Huffman tree over `cl_freq[0..18]`.
    var cl_lens:  u8[18]  = [0; 18];
    var cl_codes: u16[18] = [0; 18];
    let cl_active = compress_core::build_huff_lengths(cl_freq[..], 5, cl_lens[..]);
    if cl_active == 1 {
        // RFC 7932 §3.5: single active code-length symbol uses length 1 (takes space 16 -> pad with 1 unused).
        for s in 0..18 {
            if cl_lens[s] == 0 {
                cl_lens[s] = 1;
                break;
            }
        }
    }
    compress_core::assign_canonical_codes(cl_lens[..], 5, true, cl_codes[..]);

    // Emit `HSkip = 0` (2 bits) + code-length-code lengths in `CL_ORDER` until Kraft space == 0.
    compress_core::bw_put(bw, out, 0, 2);
    var space: i64 = 32;
    for k in 0..18 {
        if space <= 0 { break; }
        let sym = CL_ORDER[k] as i64;
        let l = cl_lens[sym] as i64;
        compress_core::bw_put(bw, out, CL_FIX_CODE[l], CL_FIX_BITS[l]);
        if l > 0 { space -= 32 >> (l as! u64); }
    }

    // Emit RLE-encoded symbol lengths.
    for r in 0..rle_n {
        let s = rle_sym[r] as i64;
        compress_core::bw_put(bw, out, cl_codes[s], cl_lens[s]);
        if s == 16 {
            compress_core::bw_put(bw, out, rle_ex[r], 2);
        } else if s == 17 {
            compress_core::bw_put(bw, out, rle_ex[r], 3);
        }
    }
}

struct BrCmd {
    lit_start: i32 = 0,
    ins_len:   i32 = 0,
    copy_len:  i32 = 0,
    cmd_sym:   u16 = 0,
    ins_code:  u8  = 0,
    copy_code: u8  = 0,
    dist_code: u8  = 0, // `255` means implicit distance (`cmd_sym < 128`) or trailing-literal-only
    dist_nb:   u8  = 0,
    dist_ex:   u32 = 0,
}

fn emit_meta_len(bw: compress_core::BitWriter&, out: u8[>..]&, mlen: i64) {
    let m1 = (mlen - 1) as! u64;
    if mlen <= 65536 {
        compress_core::bw_put(bw, out, 0, 2); // MNIBBLES = 4 (16 bits)
        compress_core::bw_put(bw, out, m1, 16);
    } else if mlen <= 1048576 {
        compress_core::bw_put(bw, out, 1, 2); // MNIBBLES = 5 (20 bits)
        compress_core::bw_put(bw, out, m1, 20);
    } else {
        compress_core::bw_put(bw, out, 2, 2); // MNIBBLES = 6 (24 bits)
        compress_core::bw_put(bw, out, m1, 24);
    }
}

// Backward-compatible 11-arg `encode_metablock` overload (allocates local `cmds` scratch).
fn encode_metablock(bw: compress_core::BitWriter&, out: u8[>..]&, win: const u8[:], base: i64, end: i64,
                    htab: i32[:], hshift: u32, max_back: i64, dist_ring: i64[:], ring_idx: i64&,
                    is_last: bool) {
    var cmds: BrCmd[>..] = [];
    encode_metablock(bw, out, win, base, end, htab, hshift, max_back, dist_ring, ring_idx, cmds, is_last);
}

// Encodes one Brotli meta-block `win[base..end]` (`1 <= end - base <= 65536`) using persistent
// `htab`, reusable `cmds` scratch, & `dist_ring` over `win[0..end]` (`max_dist <= max_back`).
fn encode_metablock(bw: compress_core::BitWriter&, out: u8[>..]&, win: const u8[:], base: i64, end: i64,
                    htab: i32[:], hshift: u32, max_back: i64, dist_ring: i64[:], ring_idx: i64&,
                    cmds: BrCmd[>..]&, is_last: bool) {
    let n = end - base;
    if n <= 0 { return; }

    var lit_freq:  u32[256] = [0; 256];
    var cmd_freq:  u32[704] = [0; 704];
    var dist_freq: u32[64]  = [0; 64];
    cmds.clear();

    // Save ring state in case we fall back to uncompressed meta-block.
    let save_r0 = dist_ring[0];
    let save_r1 = dist_ring[1];
    let save_r2 = dist_ring[2];
    let save_r3 = dist_ring[3];
    let save_ri = ring_idx;

    var ip = base;
    var anchor = base;
    let lim_end = end - 4;
    var match_bytes: i64 = 0;

    while ip <= lim_end {
        let v = load_le32(win, ip) as! u32;
        let h = compress_core::hash4(v, hshift);
        let ref_i = htab[h] as i64;
        htab[h] = ip as! i32;
        let dist = ip - ref_i;
        if ref_i >= 0 && dist > 0 && dist <= max_back && (load_le32(win, ref_i) as! u32) == v {
            let mlen = 4 + compress_core::match_len_fast(win, ref_i + 4, ip + 4, end - (ip + 4));
            let ins_len = ip - anchor;
            for k in anchor..ip { lit_freq[win[k]] += 1; }
            let ic = insert_code(ins_len);
            let cc = copy_code(mlen);
            let ir = ic >> 3;
            let cr = cc >> 3;
            let il = ic & 7;
            let cl = cc & 7;

            let last_d = dist_ring[ring_idx & 3];
            var cmd_sym: i64 = 0;
            var dcode:   i64 = 255;
            var dnb:     i64 = 0;
            var dex:     u32 = 0;

            if dist == last_d && ir == 0 && cr <= 1 {
                // Implicit last-distance command (`0..127`): zero distance bits!
                cmd_sym = (cr << 6) + (il << 3) + cl;
                dcode = 255;
            } else {
                cmd_sym = CMD_BASE[ir * 3 + cr] + (il << 3) + cl;
                if dist == last_d {
                    dcode = 0;
                } else if dist == dist_ring[(ring_idx - 1) & 3] {
                    dcode = 1;
                    ring_idx += 1;
                    dist_ring[ring_idx & 3] = dist;
                } else if dist == dist_ring[(ring_idx - 2) & 3] {
                    dcode = 2;
                    ring_idx += 1;
                    dist_ring[ring_idx & 3] = dist;
                } else if dist == dist_ring[(ring_idx - 3) & 3] {
                    dcode = 3;
                    ring_idx += 1;
                    dist_ring[ring_idx & 3] = dist;
                } else {
                    let d3 = (dist + 3) as u64;
                    let nb = (63 - clz(d3)) - 1;
                    let lcode = ((d3 >> (nb as! u64)) & 1) as i64;
                    dcode = 16 + ((nb - 1) << 1) + lcode;
                    dnb = nb;
                    dex = (d3 - (((2 + lcode) as u64) << (nb as! u64))) as! u32;
                    ring_idx += 1;
                    dist_ring[ring_idx & 3] = dist;
                }
                dist_freq[dcode] += 1;
            }

            cmd_freq[cmd_sym] += 1;
            cmds.push(BrCmd {
                lit_start: anchor as! i32,
                ins_len:   ins_len as! i32,
                copy_len:  mlen as! i32,
                cmd_sym:   cmd_sym as! u16,
                ins_code:  ic as! u8,
                copy_code: cc as! u8,
                dist_code: dcode as! u8,
                dist_nb:   dnb as! u8,
                dist_ex:   dex,
            });
            match_bytes += mlen;
            if ip + 2 <= lim_end {
                let h1 = compress_core::hash4(load_le32(win, ip + 1) as! u32, hshift);
                htab[h1] = (ip + 1) as! i32;
            }
            ip += mlen;
            anchor = ip;
        } else {
            ip += 1 + ((ip - anchor) >> 6);
        }
    }

    // Trailing literals (RFC 7932 stops right after emitting literals when `pos == MLEN`).
    if anchor < end {
        let rem = end - anchor;
        for k in anchor..end { lit_freq[win[k]] += 1; }
        let ic = insert_code(rem);
        let cc: i64 = 2; // dummy copy_len = 4 (never executed)
        let ir = ic >> 3;
        let il = ic & 7;
        let cmd_sym = CMD_BASE[ir * 3] + (il << 3) + cc;
        cmd_freq[cmd_sym] += 1;
        cmds.push(BrCmd {
            lit_start: anchor as! i32,
            ins_len:   rem as! i32,
            copy_len:  0,
            cmd_sym:   cmd_sym as! u16,
            ins_code:  ic as! u8,
            copy_code: cc as! u8,
            dist_code: 255,
            dist_nb:   0,
            dist_ex:   0,
        });
    }

    // Emit uncompressed meta-block when incompressible (low match ratio AND high literal entropy).
    // Guarded against skewed low-entropy literals so 2-symbol or ASCII-skewed blocks still Huffman-compress!
    var use_uncomp = false;
    if match_bytes < (n >> 4) {
        if cmds.len <= 2 && n < 256 {
            use_uncomp = true;
        } else if match_bytes < (n >> 5) && n >= 256 {
            var unique_lits: i64 = 0;
            var max_f: u32 = 0;
            for s in 0..256 {
                let f = lit_freq[s];
                if f > 0 {
                    unique_lits += 1;
                    if f > max_f { max_f = f; }
                }
            }
            if unique_lits >= 192 && max_f < (n >> 4) {
                use_uncomp = true;
            }
        }
    }
    if use_uncomp {
        dist_ring[0] = save_r0;
        dist_ring[1] = save_r1;
        dist_ring[2] = save_r2;
        dist_ring[3] = save_r3;
        ring_idx = save_ri;
        compress_core::bw_put(bw, out, 0, 1); // ISLAST = 0 (RFC 7932 §9.2 forbids ISUNCOMPRESSED on ISLAST=1)
        emit_meta_len(bw, out, n);
        compress_core::bw_put(bw, out, 1, 1); // ISUNCOMPRESSED = 1
        compress_core::bw_put_aligned_bytes(bw, out, win[base..end]);
        if is_last {
            compress_core::bw_put(bw, out, 3, 2); // ISLAST = 1, ISLASTEMPTY = 1
        }
        return;
    }

    // Emit compressed meta-block header (RFC 7932 §9.2).
    compress_core::bw_put(bw, out, if is_last { 1 } else { 0 }, 1);
    if is_last { compress_core::bw_put(bw, out, 0, 1); } // ISLASTEMPTY = 0
    emit_meta_len(bw, out, n);
    if !is_last { compress_core::bw_put(bw, out, 0, 1); } // ISUNCOMPRESSED = 0

    // 1 block type each for L, I, D (`0, 0, 0`), NPOSTFIX=0 (2b), NDIRECT=0 (4b),
    // Literal context mode=0 (2b), NTREESL=1 (1b: 0), NTREESD=1 (1b: 0) -> 13 zero bits total!
    compress_core::bw_put(bw, out, 0, 13);

    // Emit the 3 canonical prefix trees (Literals 256, Commands 704, Distances 64).
    var lit_lens:   u8[256]  = [0; 256];
    var lit_codes:  u16[256] = [0; 256];
    var cmd_lens:   u8[704]  = [0; 704];
    var cmd_codes:  u16[704] = [0; 704];
    var dist_lens:  u8[64]   = [0; 64];
    var dist_codes: u16[64]  = [0; 64];
    emit_prefix_tree(bw, out, lit_freq[..], 256, 8, lit_lens[..], lit_codes[..]);
    emit_prefix_tree(bw, out, cmd_freq[..], 704, 10, cmd_lens[..], cmd_codes[..]);
    emit_prefix_tree(bw, out, dist_freq[..], 64, 6, dist_lens[..], dist_codes[..]);

    // Pack literal code + length into one L1D-hot `u32[256]` (`(code << 8) | len`).
    var lit_pack: u32[256] = [0; 256];
    for s in 0..256 {
        lit_pack[s] = ((lit_codes[s] as u32) << 8) | lit_lens[s];
    }

    // Emit command stream!
    for c in cmds {
        let cs = c.cmd_sym as i64;
        compress_core::bw_put(bw, out, cmd_codes[cs], cmd_lens[cs]);
        let ic = c.ins_code as i64;
        let iex = INS_EXTRA[ic] as i64;
        if iex > 0 { compress_core::bw_put(bw, out, (c.ins_len - INS_BASE[ic]) as! u64, iex); }
        let cc = c.copy_code as i64;
        let cex = COPY_EXTRA[cc] as i64;
        if cex > 0 && c.copy_len > 0 {
            compress_core::bw_put(bw, out, (c.copy_len - COPY_BASE[cc]) as! u64, cex);
        }
        let ls = c.lit_start as i64;
        let le = ls + c.ins_len;
        var k = ls;
        // 4-literal batch BitWriter: max code len is 15b, so 4 literals <= 60b -> 1 drain/4 lits!
        while k + 4 <= le {
            if bw.nb >= 8 { compress_core::bw_drain_bytes(bw, out); }
            if bw.nb <= 4 {
                let p0 = lit_pack[win[k] as i64];
                let p1 = lit_pack[win[k + 1] as i64];
                let p2 = lit_pack[win[k + 2] as i64];
                let p3 = lit_pack[win[k + 3] as i64];
                var bits = bw.bits;
                var nb = bw.nb;
                bits |= ((p0 >> 8) as u64) << (nb as! u64); nb += p0 & 0xFF;
                bits |= ((p1 >> 8) as u64) << (nb as! u64); nb += p1 & 0xFF;
                bits |= ((p2 >> 8) as u64) << (nb as! u64); nb += p2 & 0xFF;
                bits |= ((p3 >> 8) as u64) << (nb as! u64); nb += p3 & 0xFF;
                bw.bits = bits;
                bw.nb = nb;
                if bw.nb >= 32 { compress_core::bw_drain_bytes(bw, out); }
                k += 4;
            } else {
                // `bw.nb` is 5..7: 3 literals * 15b <= 45b, 7 + 45 = 52 < 64.
                let p0 = lit_pack[win[k] as i64];
                let p1 = lit_pack[win[k + 1] as i64];
                let p2 = lit_pack[win[k + 2] as i64];
                var bits = bw.bits;
                var nb = bw.nb;
                bits |= ((p0 >> 8) as u64) << (nb as! u64); nb += p0 & 0xFF;
                bits |= ((p1 >> 8) as u64) << (nb as! u64); nb += p1 & 0xFF;
                bits |= ((p2 >> 8) as u64) << (nb as! u64); nb += p2 & 0xFF;
                bw.bits = bits;
                bw.nb = nb;
                if bw.nb >= 32 { compress_core::bw_drain_bytes(bw, out); }
                k += 3;
            }
        }
        while k < le {
            let p = lit_pack[win[k] as i64];
            compress_core::bw_put(bw, out, p >> 8, p & 0xFF);
            k += 1;
        }
        if c.dist_code != 255 {
            let dc = c.dist_code as i64;
            compress_core::bw_put(bw, out, dist_codes[dc], dist_lens[dc]);
            if c.dist_nb > 0 {
                compress_core::bw_put(bw, out, c.dist_ex, c.dist_nb);
            }
        }
    }
}

// ---- Reusable One-Shot Workspace & Persistent 64 KiB Sliding-Window `BrotliStream` ----

// Fixed-size POD reusable workspace (eliminates 64 KiB per-call `htab` stack zero-init; embeddable anywhere!).
struct BrotliWorkspace {
    htab: i32[16384],
}

struct BrotliStream {
    win_len:   i64 = 0,
    htab:      i32[4096],  // 16 KiB L1D-hot LZ77 hash table
    dist_ring: i64[4],     // RFC 7932 §4 distance ring buffer `[4, 11, 15, 16]`
    ring_idx:  i64 = 3,    // most recent entry is `dist_ring[ring_idx & 3]`
    bw:        compress_core::BitWriter,
    started:   bool = false,
    win:       u8[>..] = [], // Heap-backed 128 KiB buffer (64 KiB persistent history + 64 KiB chunk)
}

fn brotli_stream_init(s: BrotliStream&, out: u8[>..]&) {
    if s.win.len < 131072 { s.win.resize(131072, 0); }
    s.win_len = 0;
    for i in 0..4096 { s.htab[i] = -1; }
    // RFC 7932 §4 initial ring buffer: last=4, 2nd=11, 3rd=15, 4th=16 -> index 3 holds 4!
    s.dist_ring[0] = 16;
    s.dist_ring[1] = 15;
    s.dist_ring[2] = 11;
    s.dist_ring[3] = 4;
    s.ring_idx = 3;
    s.bw = compress_core::BitWriter {};
    s.started = true;
    // WBITS = 16 (64 KiB window = 65520 max backward distance): single `0` bit!
    compress_core::bw_put(s.bw, out, 0, 1);
}

// Compresses `chunk` referencing the persistent 64 KiB window and emits a byte-aligned RFC 7932
// empty metadata flush block so Safari/Chrome decompress every SSE event immediately!
fn brotli_stream_push_flush(s: BrotliStream&, chunk: const u8[:], out: u8[>..]&) {
    if !s.started { brotli_stream_init(s, out); }
    if chunk.len == 0 { return; }

    var cmds: BrCmd[>..] = [];
    var off: i64 = 0;
    while off < chunk.len {
        let take = min(chunk.len - off, 65536);
        if s.win_len + take > 131072 {
            let keep = min(s.win_len, 65520);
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
        encode_metablock(s.bw, out, s.win[..], base, base + take, s.htab[..], 20, 65520,
                         s.dist_ring[..], s.ring_idx, cmds, false);
        off += take;
    }

    // RFC 7932 §9.2 empty metadata flush (`ISLAST=0 (1b), MNIBBLES=3 (2b: 11), RBIT=0 (1b), MSKIPBYTES=0 (2b: 00)`),
    // then zero-pad to byte boundary so all bytes flush immediately to the socket!
    compress_core::bw_put(s.bw, out, 6, 6);
    compress_core::bw_flush_all(s.bw, out);
}

// Finishes a `BrotliStream` with `ISLAST=1, ISLASTEMPTY=1` and byte-aligns output.
fn brotli_stream_finish(s: BrotliStream&, out: u8[>..]&) {
    if !s.started { brotli_stream_init(s, out); }
    compress_core::bw_put(s.bw, out, 3, 2); // ISLAST=1, ISLASTEMPTY=1
    compress_core::bw_flush_all(s.bw, out);
    s.started = false;
}

// One-shot RFC 7932 Brotli compressor using a reusable `BrotliWorkspace` (sized reusable `htab`, avoids 64 KiB stack zero-fill).
fn compress_with(ws: BrotliWorkspace&, src: const u8[:], out: u8[>..]&) {
    var bw = compress_core::BitWriter {};
    // RFC 7932 §9.1: WBITS = 18 is 4 bits: bit 0 = 1, bits 1..3 = 001 -> value 3.
    compress_core::bw_put(bw, out, 3, 4);
    if src.len == 0 {
        compress_core::bw_put(bw, out, 3, 2); // ISLAST=1, ISLASTEMPTY=1
        compress_core::bw_flush_all(bw, out);
        return;
    }
    let hlen: i64 = if src.len <= 2048 { 1024 } else if src.len <= 16384 { 4096 } else { 16384 };
    let hshift: u32 = if hlen == 1024 { 22 } else if hlen == 4096 { 20 } else { 18 };
    for i in 0..hlen { ws.htab[i] = -1; }
    var dist_ring: i64[4] = [16, 15, 11, 4];
    var ring_idx: i64 = 3;
    var cmds: BrCmd[>..] = [];
    let max_back: i64 = 262128; // (1 << 18) - 16
    var pos: i64 = 0;
    while pos < src.len {
        let take = min(src.len - pos, 65536);
        let is_last = pos + take >= src.len;
        encode_metablock(bw, out, src, pos, pos + take, ws.htab[..hlen], hshift, max_back,
                         dist_ring[..], ring_idx, cmds, is_last);
        pos += take;
    }
    compress_core::bw_flush_all(bw, out);
}

// One-shot RFC 7932 Brotli compressor (WBITS=18 = 256 KiB sliding window, zero static-dict bloat).
fn compress(src: const u8[:], out: u8[>..]&) {
    var ws = BrotliWorkspace { .. };
    compress_with(ws, src, out);
}
