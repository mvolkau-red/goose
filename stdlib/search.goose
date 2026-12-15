// `stdlib/search.goose` — Comptime-generated 2x16B `pshufb` nibble-LUT byte-class scanners
// (.NET 8-11 Kestrel SearchValues + Lemire/Oku picohttpparser).
//
// Each `NibbleLut` encodes a byte set into two 16-byte tables (`lo[b & 15]` and `hi[b >> 4]`)
// such that byte `b` is in the set iff `(lo[b & 15] & hi[b >> 4]) != 0`. Hardware SSSE3
// `pshufb` / NEON `vqtbl1q_u8` checks 16 bytes per iteration at ~0.5 cycles/vec via `gs_nibble_find16`.
import std;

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

const LUT_HTML:          NibbleLut = search::make_html_lut();
const LUT_CSV:           NibbleLut = search::make_csv_lut();
const LUT_HTTP_DELIM:    NibbleLut = search::make_http_delim_lut();
const LUT_JSON_ESC:      NibbleLut = search::make_json_escape_lut();
const LUT_HTTP_CTL:      NibbleLut = search::make_http_ctl_delim_lut();
const LUT_HTTP_HDR_NAME: NibbleLut = search::make_http_hdr_name_lut();
const LUT_CRLF:          NibbleLut = search::build_nibble_lut("\r\n");
const LUT_URL_DEC:       NibbleLut = search::make_url_dec_lut();
const LUT_URL_ENC:       NibbleLut = search::make_url_enc_lut();

// Exhaustive 0..256 equivalence check for all 9 standard nibble LUTs.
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

pure fn assert_all_luts() -> u8 {
    assert(verify_all_luts());
    return 1;
}
