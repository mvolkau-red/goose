// `stdlib/search.goose` — Comptime-generated 2x16B `pshufb` nibble-LUT byte-class scanners
// (.NET 8-11 Kestrel SearchValues + Lemire/Oku picohttpparser).
//
// Each `NibbleLut` encodes a byte set into two 16-byte tables (`lo[b & 15]` and `hi[b >> 4]`)
// such that byte `b` is in the set iff `(lo[b & 15] & hi[b >> 4]) != 0`. Hardware SSSE3
// `pshufb` / NEON `vqtbl1q_u8` checks 16 bytes per iteration at ~0.5 cycles/vec via `gs_nibble_find16`.
import std;
import vsimd;

namespace search;

pure extern fn nibble_find16_raw(lo: const u8[:], hi: const u8[:], s: const u8[:]) -> i64 ensures result >= -1 && result < s.len = "gs_nibble_find16";

struct NibbleLut {
    lo: u8[16],
    hi: u8[16],
}

// Builds an exact 2x16B nibble-LUT from a byte list via `build_nibble_lut_mask`
// (deduplicates high-nibble rows sharing identical low-nibble masks).
pure fn build_nibble_lut(chars: const u8[:]) -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in chars {
        let bi = b as i64;
        m[bi >> 6] |= (1 as u64) << ((bi & 63) as! u64);
    }
    return build_nibble_lut_mask(m);
}

// Builds an exact 2x16B nibble-LUT for a 256-entry boolean predicate bitmask (`u64[4]`).
// Groups high-nibble rows with identical 16-bit low masks so classes like JSON (`< 0x20 | '"' | '\\'`)
// or HTTP CTLs (`< 0x20 | 0x7F | ':'`) fit in <= 8 bit-planes with zero false positives.
pure fn build_nibble_lut_mask(mask: const u64[4]&) -> NibbleLut {
    var lo:        u8[16]  = [0; 16];
    var hi:        u8[16]  = [0; 16];
    var row_masks: u16[16] = [0; 16];
    for h in 0..16 {
        var rm: u16 = 0;
        for l in 0..16 {
            let b = h * 16 + l;
            if ((mask[b >> 6] >> ((b & 63) as! u64)) & 1) != 0 {
                rm |= (1 as u16) << (l as! u16);
            }
        }
        row_masks[h] = rm;
    }
    var uniq:   u16[8] = [0; 8];
    var n_uniq: i64    = 0;
    for h in 0..16 {
        let rm = row_masks[h];
        if rm == 0 { continue; }
        var idx: i64 = -1;
        for k in 0..n_uniq {
            if uniq[k] == rm { idx = k; break; }
        }
        if idx < 0 {
            assert(n_uniq < 8);
            idx = n_uniq;
            uniq[n_uniq] = rm;
            n_uniq += 1;
            let bit = (1 as u8) << (idx as! u8);
            for l in 0..16 {
                if ((rm >> (l as! u16)) & 1) != 0 { lo[l] |= bit; }
            }
        }
        hi[h] = (1 as u8) << (idx as! u8);
    }
    return NibbleLut { lo: lo, hi: hi };
}

pure fn lut_has(lut: const NibbleLut&, b: u8) -> bool {
    return (lut.lo[(b & 15) as i64] & lut.hi[(b >> 4) as i64]) != 0;
}

// Unified fast byte-class scanner returning the clean prefix length (`0..s.len`; equals `s.len` if no hit):
//   - `>= 16 B`: 32 B AVX2 `vpshufb` / 16 B SSSE3 `pshufb` / NEON `vqtbl1q_u8` 2x16B nibble-LUT (`nibble_find16_raw`)
//   - `< 16 B`: register-resident nibble-LUT scalar scan (0 FFI overhead)
#inline(always)
pure inline fn scan_fast(lut: const NibbleLut&, s: const u8[:]) -> i64
    ensures result >= 0 && result <= s.len
{
    if s.len >= 16 {
        let hit = nibble_find16_raw(lut.lo[..], lut.hi[..], s);
        return if hit < 0 { s.len } else { hit };
    }
    for i in 0..s.len {
        let b = s[i];
        if (lut.lo[(b & 15) as i64] & lut.hi[(b >> 4) as i64]) != 0 { return i; }
    }
    return s.len;
}

#inline(always)
pure inline fn find_any(lut: const NibbleLut&, s: const u8[:]) -> i64
    ensures result >= -1 && result < s.len
{
    let n = scan_fast(lut, s);
    return if n == s.len { -1 } else { n };
}

// Pre-baked standard byte-class LUTs (compile-time pure-const baked via Phase 23).
pure fn make_html_lut() -> NibbleLut { return build_nibble_lut("&<>\"'"); }
pure fn make_csv_lut() -> NibbleLut { return build_nibble_lut(",\r\n\""); }
pure fn make_http_delim_lut() -> NibbleLut { return build_nibble_lut("\r\n:"); }
pure fn make_url_dec_lut() -> NibbleLut { return build_nibble_lut("%+"); }

pure fn make_json_escape_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..32 { m[0] |= (1 as u64) << (b as! u64); }
    m[0] |= (1 as u64) << '"';
    m[1] |= (1 as u64) << ('\\' - 64);
    return build_nibble_lut_mask(m);
}

pure fn make_http_ctl_delim_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..32 { m[0] |= (1 as u64) << (b as! u64); }
    m[0] |= (1 as u64) << ':';
    m[1] |= (1 as u64) << (127 - 64);
    return build_nibble_lut_mask(m);
}

pure fn make_http_hdr_name_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..33 { m[0] |= (1 as u64) << (b as! u64); } // <= 0x20 (CTLs + SP)
    m[0] |= (1 as u64) << ':';
    m[1] |= (1 as u64) << (127 - 64);
    return build_nibble_lut_mask(m);
}

pure fn make_url_enc_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..256 {
        let c = b as! u8;
        let unres = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_' || c == '.' || c == '~';
        if !unres { m[b >> 6] |= (1 as u64) << ((b & 63) as! u64); }
    }
    return build_nibble_lut_mask(m);
}

// Non-tchar bytes per RFC 9110 §5.6.2 (includes ':', SP, CTLs, delimiters, >= 0x80; 6 unique high-nibble rows).
pure fn make_http_tchar_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..256 {
        let c = b as! u8;
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
                 c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
                 c == '`' || c == '|' || c == '~';
        if !ok { m[b >> 6] |= (1 as u64) << ((b & 63) as! u64); }
    }
    return build_nibble_lut_mask(m);
}

// Disallowed bytes in HTTP `Host` header value (RFC 9110 / CVE-2018-0787 host injection defense; 6 unique rows).
pure fn make_http_host_lut() -> NibbleLut {
    var m: u64[4] = [0; 4];
    for b in 0..256 {
        let c = b as! u8;
        let ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                 c == '-' || c == '.' || c == '_' || c == '~' || c == ':' || c == '[' || c == ']';
        if !ok { m[b >> 6] |= (1 as u64) << ((b & 63) as! u64); }
    }
    return build_nibble_lut_mask(m);
}

// Pre-baked `.rodata` 2x16B nibble LUT literals (zero comptime/startup init; verified 0..256 by `verify_all_luts()`).
const LUT_HTML:          NibbleLut = NibbleLut { lo: [0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 2, 0, 2, 0], hi: [0, 0, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_CSV:           NibbleLut = NibbleLut { lo: [0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 2, 1, 0, 0], hi: [1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_HTTP_DELIM:    NibbleLut = NibbleLut { lo: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 1, 0, 0], hi: [1, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_JSON_ESC:      NibbleLut = NibbleLut { lo: [1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 5, 1, 1, 1], hi: [1, 1, 2, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_HTTP_CTL:      NibbleLut = NibbleLut { lo: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 1, 1, 1, 1, 5], hi: [1, 1, 0, 2, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_HTTP_HDR_NAME: NibbleLut = NibbleLut { lo: [3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 5, 1, 1, 1, 1, 9], hi: [1, 1, 2, 4, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_HTTP_TCHAR:    NibbleLut = NibbleLut { lo: [11, 1, 3, 1, 1, 1, 1, 1, 3, 3, 5, 53, 23, 53, 5, 39], hi: [1, 1, 2, 4, 8, 16, 0, 32, 1, 1, 1, 1, 1, 1, 1, 1] };
const LUT_HTTP_HOST:     NibbleLut = NibbleLut { lo: [11, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 39, 55, 37, 21, 39], hi: [1, 1, 2, 4, 8, 16, 8, 32, 1, 1, 1, 1, 1, 1, 1, 1] };
const LUT_CRLF:          NibbleLut = NibbleLut { lo: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, 0], hi: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_URL_DEC:       NibbleLut = NibbleLut { lo: [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0], hi: [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0] };
const LUT_URL_ENC:       NibbleLut = NibbleLut { lo: [11, 3, 3, 3, 3, 3, 3, 3, 3, 3, 7, 55, 55, 53, 21, 39], hi: [1, 1, 2, 4, 8, 16, 8, 32, 1, 1, 1, 1, 1, 1, 1, 1] };

// Exhaustive 0..256 equivalence check for all 11 standard nibble LUTs.
// Verified at compile time via explicit `#run` in test suites (`assert(search::verify_all_luts())`).
pure fn verify_all_luts() -> bool {
    for b in 0..256 {
        let c = b as! u8;
        let want_html = c == '&' || c == '<' || c == '>' || c == '"' || c == '\'';
        if lut_has(LUT_HTML, c) != want_html { return false; }
        let want_csv = c == ',' || c == '\r' || c == '\n' || c == '"';
        if lut_has(LUT_CSV, c) != want_csv { return false; }
        let want_hdelim = c == '\r' || c == '\n' || c == ':';
        if lut_has(LUT_HTTP_DELIM, c) != want_hdelim { return false; }
        let want_json = c < 0x20 || c == '"' || c == '\\';
        if lut_has(LUT_JSON_ESC, c) != want_json { return false; }
        let want_hctl = c < 0x20 || c == ':' || c == 0x7F;
        if lut_has(LUT_HTTP_CTL, c) != want_hctl { return false; }
        let want_hname = c <= 0x20 || c == ':' || c == 0x7F;
        if lut_has(LUT_HTTP_HDR_NAME, c) != want_hname { return false; }
        let is_tchar = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
                       c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
                       c == '`' || c == '|' || c == '~';
        if lut_has(LUT_HTTP_TCHAR, c) != !is_tchar { return false; }
        let is_host = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                      c == '-' || c == '.' || c == '_' || c == '~' || c == ':' || c == '[' || c == ']';
        if lut_has(LUT_HTTP_HOST, c) != !is_host { return false; }
        let want_crlf = c == '\r' || c == '\n';
        if lut_has(LUT_CRLF, c) != want_crlf { return false; }
        let want_udec = c == '%' || c == '+';
        if lut_has(LUT_URL_DEC, c) != want_udec { return false; }
        let unres = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                    c == '-' || c == '_' || c == '.' || c == '~';
        if lut_has(LUT_URL_ENC, c) != !unres { return false; }
    }
    return true;
}

// ============================================================================
// Pure-Goose SIMD Teddy (8-bucket) & FatTeddy (16-bucket) Multi-Literal Prefilter
// ============================================================================
// Accelerates multi-literal search (`ggrep -e` / regex alternations) by evaluating
// 1..4-byte fingerprints across 32 bytes/iter (Slim, <=8 patterns) or
// 16 bytes x 16 buckets/iter (Fat, 9..64 patterns) via `vsimd::pshufb_u8x32`.
// Preserves exact leftmost-first semantics (`@verify::shadow("teddy_find_ref")`).

const TEDDY_MAX_PATS: i64 = 64;

struct Teddy {
    n_pats:   i64          = 0,
    min_len:  i64          = 0,
    fp_len:   i64          = 1,
    is_fat:   bool         = false,
    lo0:      u8[32]       = [0; 32],
    hi0:      u8[32]       = [0; 32],
    lo1:      u8[32]       = [0; 32],
    hi1:      u8[32]       = [0; 32],
    lo2:      u8[32]       = [0; 32],
    hi2:      u8[32]       = [0; 32],
    lo3:      u8[32]       = [0; 32],
    hi3:      u8[32]       = [0; 32],
    pat_offs: i32[64]      = [0; 64],
    pat_lens: i32[64]      = [0; 64],
    bkt_cnt:  i32[16]      = [0; 16],
    bkt_pats: i32[128]     = [0; 128], // 16 buckets x up to 8 pats/bucket
    pats:     u8[]         = [],
}

fn teddy_empty() -> Teddy {
    return Teddy { .. };
}

fn teddy_build(patterns: (const u8[:])[:]) -> Teddy {
    if patterns.len < 2 || patterns.len > TEDDY_MAX_PATS { return teddy_empty(); }
    var min_l: i64 = 2147483647;
    for i in 0..patterns.len {
        let p = patterns[i];
        if p.len <= 0 || p.len > 1048576 { return teddy_empty(); }
        if p.len < min_l { min_l = p.len; }
    }
    let is_fat = patterns.len > 8;
    let n_bkts: i64 = if is_fat { 16 } else { 8 };
    let fp_len: i64 = if min_l >= 4 { 4 } else { min_l };
    var lo0:      u8[32]   = [0; 32];
    var hi0:      u8[32]   = [0; 32];
    var lo1:      u8[32]   = [0; 32];
    var hi1:      u8[32]   = [0; 32];
    var lo2:      u8[32]   = [0; 32];
    var hi2:      u8[32]   = [0; 32];
    var lo3:      u8[32]   = [0; 32];
    var hi3:      u8[32]   = [0; 32];
    var pat_offs: i32[64]  = [0; 64];
    var pat_lens: i32[64]  = [0; 64];
    var bkt_cnt:  i32[16]  = [0; 16];
    var bkt_pats: i32[128] = [0; 128];
    var pats_buf: u8[>..]  = [];
    for i in 0..patterns.len {
        let p = patterns[i];
        pat_offs[i] = pats_buf.len as! i32;
        pat_lens[i] = p.len as! i32;
        pats_buf.append(p);
        let b = i % n_bkts;
        let slot: i64 = bkt_cnt[b];
        if slot >= 8 { return teddy_empty(); }
        bkt_pats[b * 8 + slot] = i as! i32;
        bkt_cnt[b] = (slot + 1) as! i32;
        let lane_off = if b < 8 { 0 } else { 16 };
        let bit = (1 as u8) << ((b & 7) as! u8);
        let b0 = p[0];
        lo0[lane_off + (b0 & 15)] |= bit;
        hi0[lane_off + (b0 >> 4)] |= bit;
        if !is_fat { lo0[16 + (b0 & 15)] |= bit; hi0[16 + (b0 >> 4)] |= bit; }
        if fp_len >= 2 {
            let b1 = p[1];
            lo1[lane_off + (b1 & 15)] |= bit;
            hi1[lane_off + (b1 >> 4)] |= bit;
            if !is_fat { lo1[16 + (b1 & 15)] |= bit; hi1[16 + (b1 >> 4)] |= bit; }
        }
        if fp_len >= 3 {
            let b2 = p[2];
            lo2[lane_off + (b2 & 15)] |= bit;
            hi2[lane_off + (b2 >> 4)] |= bit;
            if !is_fat { lo2[16 + (b2 & 15)] |= bit; hi2[16 + (b2 >> 4)] |= bit; }
        }
        if fp_len >= 4 {
            let b3 = p[3];
            lo3[lane_off + (b3 & 15)] |= bit;
            hi3[lane_off + (b3 >> 4)] |= bit;
            if !is_fat { lo3[16 + (b3 & 15)] |= bit; hi3[16 + (b3 >> 4)] |= bit; }
        }
    }
    return Teddy {
        n_pats:   patterns.len,
        min_len:  min_l,
        fp_len:   fp_len,
        is_fat:   is_fat,
        lo0:      lo0,
        hi0:      hi0,
        lo1:      lo1,
        hi1:      hi1,
        lo2:      lo2,
        hi2:      hi2,
        lo3:      lo3,
        hi3:      hi3,
        pat_offs: pat_offs,
        pat_lens: pat_lens,
        bkt_cnt:  bkt_cnt,
        bkt_pats: bkt_pats,
        pats:     copy(pats_buf),
    };
}

inline fn teddy_verify_buckets(t: const Teddy&, hay: const u8[:], pos: i64, bmask: u32) -> i64 {
    var m = bmask;
    var best: i64 = -1;
    while m != 0 {
        let b = ctz(m);
        let cnt: i64 = t.bkt_cnt[b];
        for k in 0..cnt {
            let pid: i64 = t.bkt_pats[b * 8 + k];
            if best >= 0 && pid >= best { break; }
            let po: i64 = t.pat_offs[pid];
            let pl: i64 = t.pat_lens[pid];
            if pos + pl <= hay.len && hay[pos..pos + pl] == t.pats[po..po + pl] {
                best = pid;
            }
        }
        m &= m - 1;
    }
    return best;
}

// Pure scalar leftmost-first multi-literal reference (`@verify::shadow` oracle).
pure fn teddy_find_ref(t: const Teddy&, hay: const u8[:], at: i64) -> i64, i64 {
    if t.n_pats <= 0 || at < 0 || at + t.min_len > hay.len { return -1, -1; }
    let limit = hay.len - t.min_len + 1;
    for pos in at..limit {
        for pid in 0..t.n_pats {
            let po = t.pat_offs[pid] as i64;
            let pl = t.pat_lens[pid] as i64;
            if pos + pl <= hay.len && hay[pos..pos + pl] == t.pats[po..po + pl] {
                return pos, pid;
            }
        }
    }
    return -1, -1;
}

extern fn avx2_teddy_find(lo0: const u8[:], hi0: const u8[:], lo1: const u8[:], hi1: const u8[:],
                          fp_len: i64, hay: const u8[:], at: i64, mask_out: u64&) -> i64 = "gs_avx2_teddy_find";

simd fn teddy_find_simd(t: const Teddy&, hay: const u8[:], at: i64) -> i64, i64 {
    if t.n_pats <= 0 || at < 0 || at + t.min_len > hay.len { return -1, -1; }
    #if !BUILD_RELEASE {
        if !t.is_fat && t.fp_len >= 1 && t.fp_len <= 2 && hay.len - at >= 31 + t.fp_len {
            let limit_f = hay.len - t.min_len + 1;
            var scan_off = at;
            while scan_off + 31 + t.fp_len <= hay.len && scan_off < limit_f {
                var hmask: u64 = 0;
                let hit_off = avx2_teddy_find(t.lo0[..], t.hi0[..], t.lo1[..], t.hi1[..],
                                              t.fp_len, hay, scan_off, hmask);
                if hit_off == -2 { break; }
                if hit_off < 0 {
                    scan_off = hay.len - (31 + t.fp_len) + 1;
                    if scan_off < at { scan_off = at; }
                    break;
                }
                while hmask != 0 {
                    let bit = ctz(hmask);
                    let pos = hit_off + bit;
                    if pos < limit_f {
                        let b0 = hay[pos];
                        var bm: u32 = t.lo0[b0 & 15] & t.hi0[b0 >> 4];
                        if t.fp_len >= 2 {
                            let b1 = hay[pos + 1];
                            bm &= t.lo1[b1 & 15] & t.hi1[b1 >> 4];
                        }
                        let pid = teddy_verify_buckets(t, hay, pos, bm);
                        if pid >= 0 { return pos, pid; }
                    }
                    hmask &= hmask - 1;
                }
                scan_off = hit_off + 32;
            }
            if scan_off > at {
                // Scalar tail from `scan_off` to `limit_f`.
                var tail_off = scan_off;
                while tail_off < limit_f {
                    let b0 = hay[tail_off];
                    var bm: u32 = t.lo0[b0 & 15] & t.hi0[b0 >> 4];
                    if t.fp_len >= 2 {
                        let b1 = hay[tail_off + 1];
                        bm &= t.lo1[b1 & 15] & t.hi1[b1 >> 4];
                    }
                    if bm != 0 {
                        let pid = teddy_verify_buckets(t, hay, tail_off, bm);
                        if pid >= 0 { return tail_off, pid; }
                    }
                    tail_off += 1;
                }
                return -1, -1;
            }
        }
    }
    let v_lo0  = vsimd::load_u8x32(t.lo0[..], 0);
    let v_hi0  = vsimd::load_u8x32(t.hi0[..], 0);
    let v_lo1  = vsimd::load_u8x32(t.lo1[..], 0);
    let v_hi1  = vsimd::load_u8x32(t.hi1[..], 0);
    let v_lo2  = vsimd::load_u8x32(t.lo2[..], 0);
    let v_hi2  = vsimd::load_u8x32(t.hi2[..], 0);
    let v_lo3  = vsimd::load_u8x32(t.lo3[..], 0);
    let v_hi3  = vsimd::load_u8x32(t.hi3[..], 0);
    let v_0f   = vsimd::splat_u8x32(0x0F);
    let v_zero = vsimd::splat_u8x32(0);
    let limit  = hay.len - t.min_len + 1;
    var off    = at;
    if !t.is_fat {
        // Slim Teddy (8 buckets, 32 bytes/iter, 1..4B fingerprint)
        let simd_end = hay.len - (31 + t.fp_len);
        while off <= simd_end && off < limit {
            let v0 = vsimd::load_u8x32(hay, off);
            var cand = vsimd::pshufb_u8x32(v_lo0, v0 & v_0f)
                     & vsimd::pshufb_u8x32(v_hi0, vsimd::shr4_u8x32(v0));
            if t.fp_len >= 2 {
                let v1 = vsimd::load_u8x32(hay, off + 1);
                cand = cand & vsimd::pshufb_u8x32(v_lo1, v1 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi1, vsimd::shr4_u8x32(v1));
            }
            if t.fp_len >= 3 {
                let v2 = vsimd::load_u8x32(hay, off + 2);
                cand = cand & vsimd::pshufb_u8x32(v_lo2, v2 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi2, vsimd::shr4_u8x32(v2));
            }
            if t.fp_len >= 4 {
                let v3 = vsimd::load_u8x32(hay, off + 3);
                cand = cand & vsimd::pshufb_u8x32(v_lo3, v3 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi3, vsimd::shr4_u8x32(v3));
            }
            var hit = ~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(cand, v_zero));
            while hit != 0 {
                let bit = ctz(hit);
                let pos = off + bit;
                if pos < limit {
                    let pid = teddy_verify_buckets(t, hay, pos, cand.v[bit]);
                    if pid >= 0 { return pos, pid; }
                }
                hit &= hit - 1;
            }
            off += 32;
        }
    } else {
        // FatTeddy (16 buckets across lo/hi 128b lanes of u8x32, 16 bytes/iter, 1..4B fingerprint)
        let simd_end = hay.len - (15 + t.fp_len);
        while off <= simd_end && off < limit {
            let v0 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off));
            var cand = vsimd::pshufb_u8x32(v_lo0, v0 & v_0f)
                     & vsimd::pshufb_u8x32(v_hi0, vsimd::shr4_u8x32(v0));
            if t.fp_len >= 2 {
                let v1 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 1));
                cand = cand & vsimd::pshufb_u8x32(v_lo1, v1 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi1, vsimd::shr4_u8x32(v1));
            }
            if t.fp_len >= 3 {
                let v2 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 2));
                cand = cand & vsimd::pshufb_u8x32(v_lo2, v2 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi2, vsimd::shr4_u8x32(v2));
            }
            if t.fp_len >= 4 {
                let v3 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 3));
                cand = cand & vsimd::pshufb_u8x32(v_lo3, v3 & v_0f)
                            & vsimd::pshufb_u8x32(v_hi3, vsimd::shr4_u8x32(v3));
            }
            let raw_hit = ~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(cand, v_zero));
            var hit = (raw_hit & 0xFFFF) | (raw_hit >> 16);
            while hit != 0 {
                let bit = ctz(hit);
                let pos = off + bit;
                if pos < limit {
                    let hi_b: u32 = cand.v[16 + bit];
                    let bmask: u32 = cand.v[bit] | (hi_b << 8);
                    let pid = teddy_verify_buckets(t, hay, pos, bmask);
                    if pid >= 0 { return pos, pid; }
                }
                hit &= hit - 1;
            }
            off += 16;
        }
    }
    // Tail scalar bucket check (exact leftmost-first).
    while off < limit {
        let b0 = hay[off];
        var bmask = (t.lo0[b0 & 15] & t.hi0[b0 >> 4]) as u32;
        if t.is_fat {
            bmask |= ((t.lo0[16 + (b0 & 15)] & t.hi0[16 + (b0 >> 4)]) as u32) << 8;
        }
        if t.fp_len >= 2 && bmask != 0 {
            let b1 = hay[off + 1];
            var m1 = (t.lo1[b1 & 15] & t.hi1[b1 >> 4]) as u32;
            if t.is_fat { m1 |= ((t.lo1[16 + (b1 & 15)] & t.hi1[16 + (b1 >> 4)]) as u32) << 8; }
            bmask &= m1;
        }
        if t.fp_len >= 3 && bmask != 0 {
            let b2 = hay[off + 2];
            var m2 = (t.lo2[b2 & 15] & t.hi2[b2 >> 4]) as u32;
            if t.is_fat { m2 |= ((t.lo2[16 + (b2 & 15)] & t.hi2[16 + (b2 >> 4)]) as u32) << 8; }
            bmask &= m2;
        }
        if t.fp_len >= 4 && bmask != 0 {
            let b3 = hay[off + 3];
            var m3 = (t.lo3[b3 & 15] & t.hi3[b3 >> 4]) as u32;
            if t.is_fat { m3 |= ((t.lo3[16 + (b3 & 15)] & t.hi3[16 + (b3 >> 4)]) as u32) << 8; }
            bmask &= m3;
        }
        if bmask != 0 {
            let pid = teddy_verify_buckets(t, hay, off, bmask);
            if pid >= 0 { return off, pid; }
        }
        off += 1;
    }
    return -1, -1;
}

@verify::shadow("teddy_find_ref")
fn teddy_find(t: const Teddy&, hay: const u8[:], at: i64 = 0) -> i64, i64 {
    return teddy_find_simd(t, hay, at);
}

// Verifies that every pattern in `t` has its fingerprint bits properly set in `lo0..lo3`/`hi0..hi3`.
fn teddy_verify_masks(t: const Teddy&) -> bool {
    let n_bkts: i64 = if t.is_fat { 16 } else { 8 };
    for i in 0..t.n_pats {
        let po = t.pat_offs[i] as i64;
        let pl = t.pat_lens[i] as i64;
        if pl < t.min_len { return false; }
        let b = i % n_bkts;
        let b0 = t.pats[po];
        let lane_off = if b < 8 { 0 } else { 16 };
        let bit = (1 as u8) << ((b & 7) as! u8);
        if ((t.lo0[lane_off + (b0 & 15)] & t.hi0[lane_off + (b0 >> 4)]) & bit) == 0 { return false; }
        if !t.is_fat && ((t.lo0[16 + (b0 & 15)] & t.hi0[16 + (b0 >> 4)]) & bit) == 0 { return false; }
        if t.fp_len >= 2 {
            let b1 = t.pats[po + 1];
            if ((t.lo1[lane_off + (b1 & 15)] & t.hi1[lane_off + (b1 >> 4)]) & bit) == 0 { return false; }
            if !t.is_fat && ((t.lo1[16 + (b1 & 15)] & t.hi1[16 + (b1 >> 4)]) & bit) == 0 { return false; }
        }
        if t.fp_len >= 3 {
            let b2 = t.pats[po + 2];
            if ((t.lo2[lane_off + (b2 & 15)] & t.hi2[lane_off + (b2 >> 4)]) & bit) == 0 { return false; }
            if !t.is_fat && ((t.lo2[16 + (b2 & 15)] & t.hi2[16 + (b2 >> 4)]) & bit) == 0 { return false; }
        }
        if t.fp_len >= 4 {
            let b3 = t.pats[po + 3];
            if ((t.lo3[lane_off + (b3 & 15)] & t.hi3[lane_off + (b3 >> 4)]) & bit) == 0 { return false; }
            if !t.is_fat && ((t.lo3[16 + (b3 & 15)] & t.hi3[16 + (b3 >> 4)]) & bit) == 0 { return false; }
        }
    }
    return true;
}

pure fn assert_all_luts() -> u8 {
    assert(verify_all_luts());
    return 1;
}

// Stage 43E (`CP-217`): Compile-time specialized `.rodata` Teddy SIMD multi-literal generator!
// Usage: `#insert #run emit(search::bake_teddy("scan_toks", ["ERROR", "FATAL", "PANIC"]));`
fn teddy_emit_u8_const(out: u8[>..]&, name: const u8[:], vals: const u8[:]) {
    format(out, "const ", name, ": u8[", vals.len, "] = [");
    for i in 0..vals.len {
        if i > 0 { out.append(", "); }
        format(out, vals[i] as i64);
    }
    out.append("];\n");
}

fn teddy_emit_i32_const(out: u8[>..]&, name: const u8[:], vals: const i32[:]) {
    format(out, "const ", name, ": i32[", vals.len, "] = [");
    for i in 0..vals.len {
        if i > 0 { out.append(", "); }
        format(out, vals[i] as i64);
    }
    out.append("];\n");
}

fn bake_teddy(fn_name: const u8[:], patterns: (const u8[:])[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let t = teddy_build(patterns);
    if t.n_pats <= 0 {
        if patterns.len > 0 {
            out.append("#assert false, \"search::bake_teddy: unsupported pattern set (need 1..64 non-empty patterns)\";\n");
            return out;
        }
        format(out, "fn ", fn_name, "(hay: const u8[:], at: i64 = 0) -> i64, i64 { return -1, -1; }\n");
        return out;
    }
    let pfx = str("_td_", fn_name, "_");
    teddy_emit_u8_const(out, str(pfx, "LO0"), t.lo0[..]);
    teddy_emit_u8_const(out, str(pfx, "HI0"), t.hi0[..]);
    if t.fp_len >= 2 {
        teddy_emit_u8_const(out, str(pfx, "LO1"), t.lo1[..]);
        teddy_emit_u8_const(out, str(pfx, "HI1"), t.hi1[..]);
    }
    if t.fp_len >= 3 {
        teddy_emit_u8_const(out, str(pfx, "LO2"), t.lo2[..]);
        teddy_emit_u8_const(out, str(pfx, "HI2"), t.hi2[..]);
    }
    if t.fp_len >= 4 {
        teddy_emit_u8_const(out, str(pfx, "LO3"), t.lo3[..]);
        teddy_emit_u8_const(out, str(pfx, "HI3"), t.hi3[..]);
    }
    teddy_emit_i32_const(out, str(pfx, "POFF"), t.pat_offs[..t.n_pats]);
    teddy_emit_i32_const(out, str(pfx, "PLEN"), t.pat_lens[..t.n_pats]);
    let nbkts: i64 = if t.is_fat { 16 } else { 8 };
    teddy_emit_i32_const(out, str(pfx, "BCNT"), t.bkt_cnt[..nbkts]);
    teddy_emit_i32_const(out, str(pfx, "BPAT"), t.bkt_pats[..nbkts * 8]);
    teddy_emit_u8_const(out, str(pfx, "PATS"), t.pats[..]);

    format(out, "inline fn ", pfx, "verify(hay: const u8[:], pos: i64, bmask: u32) -> i64 {\n");
    out.append("    var m = bmask;\n    var best: i64 = -1;\n    while m != 0 {\n        let b = ctz(m);\n");
    format(out, "        let cnt: i64 = ", pfx, "BCNT[b];\n");
    out.append("        for k in 0..cnt {\n");
    format(out, "            let pid: i64 = ", pfx, "BPAT[b * 8 + k];\n");
    out.append("            if best >= 0 && pid >= best { break; }\n");
    format(out, "            let po: i64 = ", pfx, "POFF[pid];\n            let pl: i64 = ", pfx, "PLEN[pid];\n");
    format(out, "            if pos + pl <= hay.len && hay[pos..pos + pl] == ", pfx, "PATS[po..po + pl] { best = pid; }\n");
    out.append("        }\n        m &= m - 1;\n    }\n    return best;\n}\n");

    format(out, "simd fn ", fn_name, "(hay: const u8[:], at: i64 = 0) -> i64, i64 {\n");
    format(out, "    if at < 0 || at + ", t.min_len, " > hay.len { return -1, -1; }\n");
    format(out, "    let v_lo0 = vsimd::load_u8x32(", pfx, "LO0[..], 0);\n");
    format(out, "    let v_hi0 = vsimd::load_u8x32(", pfx, "HI0[..], 0);\n");
    if t.fp_len >= 2 {
        format(out, "    let v_lo1 = vsimd::load_u8x32(", pfx, "LO1[..], 0);\n");
        format(out, "    let v_hi1 = vsimd::load_u8x32(", pfx, "HI1[..], 0);\n");
    }
    if t.fp_len >= 3 {
        format(out, "    let v_lo2 = vsimd::load_u8x32(", pfx, "LO2[..], 0);\n");
        format(out, "    let v_hi2 = vsimd::load_u8x32(", pfx, "HI2[..], 0);\n");
    }
    if t.fp_len >= 4 {
        format(out, "    let v_lo3 = vsimd::load_u8x32(", pfx, "LO3[..], 0);\n");
        format(out, "    let v_hi3 = vsimd::load_u8x32(", pfx, "HI3[..], 0);\n");
    }
    out.append("    let v_0f = vsimd::splat_u8x32(0x0F);\n    let v_zero = vsimd::splat_u8x32(0);\n");
    format(out, "    let limit = hay.len - ", t.min_len - 1, ";\n    var off = at;\n");
    if !t.is_fat {
        format(out, "    let simd_end = hay.len - ", 31 + t.fp_len, ";\n");
        out.append("    while off <= simd_end && off < limit {\n");
        out.append("        let v0 = vsimd::load_u8x32(hay, off);\n");
        out.append("        var cand = vsimd::pshufb_u8x32(v_lo0, v0 & v_0f) & vsimd::pshufb_u8x32(v_hi0, vsimd::shr4_u8x32(v0));\n");
        if t.fp_len >= 2 {
            out.append("        let v1 = vsimd::load_u8x32(hay, off + 1);\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo1, v1 & v_0f) & vsimd::pshufb_u8x32(v_hi1, vsimd::shr4_u8x32(v1));\n");
        }
        if t.fp_len >= 3 {
            out.append("        let v2 = vsimd::load_u8x32(hay, off + 2);\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo2, v2 & v_0f) & vsimd::pshufb_u8x32(v_hi2, vsimd::shr4_u8x32(v2));\n");
        }
        if t.fp_len >= 4 {
            out.append("        let v3 = vsimd::load_u8x32(hay, off + 3);\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo3, v3 & v_0f) & vsimd::pshufb_u8x32(v_hi3, vsimd::shr4_u8x32(v3));\n");
        }
        out.append("        var hit = ~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(cand, v_zero));\n");
        out.append("        while hit != 0 {\n            let bit = ctz(hit);\n            let pos = off + bit;\n");
        format(out, "            if pos < limit { let pid = ", pfx, "verify(hay, pos, cand.v[bit]); if pid >= 0 { return pos, pid; } }\n");
        out.append("            hit &= hit - 1;\n        }\n        off += 32;\n    }\n");
    } else {
        format(out, "    let simd_end = hay.len - ", 15 + t.fp_len, ";\n");
        out.append("    while off <= simd_end && off < limit {\n");
        out.append("        let v0 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off));\n");
        out.append("        var cand = vsimd::pshufb_u8x32(v_lo0, v0 & v_0f) & vsimd::pshufb_u8x32(v_hi0, vsimd::shr4_u8x32(v0));\n");
        if t.fp_len >= 2 {
            out.append("        let v1 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 1));\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo1, v1 & v_0f) & vsimd::pshufb_u8x32(v_hi1, vsimd::shr4_u8x32(v1));\n");
        }
        if t.fp_len >= 3 {
            out.append("        let v2 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 2));\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo2, v2 & v_0f) & vsimd::pshufb_u8x32(v_hi2, vsimd::shr4_u8x32(v2));\n");
        }
        if t.fp_len >= 4 {
            out.append("        let v3 = vsimd::broadcast16_u8x32(vsimd::load_u8x16(hay, off + 3));\n");
            out.append("        cand = cand & vsimd::pshufb_u8x32(v_lo3, v3 & v_0f) & vsimd::pshufb_u8x32(v_hi3, vsimd::shr4_u8x32(v3));\n");
        }
        out.append("        let raw_hit = ~vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(cand, v_zero));\n");
        out.append("        var hit = (raw_hit & 0xFFFF) | (raw_hit >> 16);\n");
        out.append("        while hit != 0 {\n            let bit = ctz(hit);\n            let pos = off + bit;\n");
        format(out, "            if pos < limit { let bmask: u32 = cand.v[bit] | ((cand.v[16 + bit] as u32) << 8); let pid = ", pfx, "verify(hay, pos, bmask); if pid >= 0 { return pos, pid; } }\n");
        out.append("            hit &= hit - 1;\n        }\n        off += 16;\n    }\n");
    }
    out.append("    while off < limit {\n        let b0 = hay[off];\n");
    format(out, "        var bmask = (", pfx, "LO0[b0 & 15] & ", pfx, "HI0[b0 >> 4]) as u32;\n");
    if t.is_fat {
        format(out, "        bmask |= ((", pfx, "LO0[16 + (b0 & 15)] & ", pfx, "HI0[16 + (b0 >> 4)]) as u32) << 8;\n");
    }
    if t.fp_len >= 2 {
        out.append("        if bmask != 0 { let b1 = hay[off + 1]; ");
        format(out, "var m1 = (", pfx, "LO1[b1 & 15] & ", pfx, "HI1[b1 >> 4]) as u32; ");
        if t.is_fat { format(out, "m1 |= ((", pfx, "LO1[16 + (b1 & 15)] & ", pfx, "HI1[16 + (b1 >> 4)]) as u32) << 8; "); }
        out.append("bmask &= m1; }\n");
    }
    if t.fp_len >= 3 {
        out.append("        if bmask != 0 { let b2 = hay[off + 2]; ");
        format(out, "var m2 = (", pfx, "LO2[b2 & 15] & ", pfx, "HI2[b2 >> 4]) as u32; ");
        if t.is_fat { format(out, "m2 |= ((", pfx, "LO2[16 + (b2 & 15)] & ", pfx, "HI2[16 + (b2 >> 4)]) as u32) << 8; "); }
        out.append("bmask &= m2; }\n");
    }
    if t.fp_len >= 4 {
        out.append("        if bmask != 0 { let b3 = hay[off + 3]; ");
        format(out, "var m3 = (", pfx, "LO3[b3 & 15] & ", pfx, "HI3[b3 >> 4]) as u32; ");
        if t.is_fat { format(out, "m3 |= ((", pfx, "LO3[16 + (b3 & 15)] & ", pfx, "HI3[16 + (b3 >> 4)]) as u32) << 8; "); }
        out.append("bmask &= m3; }\n");
    }
    format(out, "        if bmask != 0 { let pid = ", pfx, "verify(hay, off, bmask); if pid >= 0 { return off, pid; } }\n");
    out.append("        off += 1;\n    }\n    return -1, -1;\n}\n");
    return out;
}
