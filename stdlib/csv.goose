// Comma-separated values as RFC 4180 defines them (docs/stdlib.md): a
// reader that hands each record's fields to a block as slices of the text,
// and the quoting a writer needs.
// Accelerated via 64-byte `byte_mask64` + unquoted fast path (`nietras/Sep` style)
// and 8-byte SWAR `format_field` clean-span detection.

namespace csv;

import std;
import swar;
import search;
import vsimd;

// F(fields) for each record of `text`, in order: `fields` holds the
// record's fields, each a slice into the text, so nothing is copied. A
// quoted field comes without its surrounding quotes and with any doubled
// quotes inside left doubled; it may hold separators, quotes and line
// breaks. Records end at LF or CRLF, a final line break being optional. A
// header is a record like any other.
//
// Returns -1 on success, or the zero-based byte offset in `text` of the first
// malformed record (which F does not see): a quote in an unquoted field, a
// quoted field with no closing quote (reported as `text.len`), or anything but
// a separator or a line break after a closing quote.
fn each_record<F>(text: const u8[:], sep: u8 = ',') -> i64 {
    assert(sep != '"' && sep != '\n' && sep != '\r');
    var fields: (const u8[:])[>..] = [];
    // Build ByteSet once for {sep, '\n', '"'}: 64 bytes/call via SSSE3 pshufb.
    var special_chars: u8[3] = [sep, '\n', '"'];
    let special_set = byte_set(special_chars[..]);
    var pos:      i64 = 0;
    var blk_off:  i64 = -64;
    var blk_mask: u64 = 0;
    while pos < text.len {
        fields.clear();
        loop {
            if pos < text.len && text[pos] == '"' {
                pos++;
                let start = pos;
                loop {
                    let hit = find_byte(text[pos..], '"');
                    guard hit >= 0 else { return text.len; }
                    pos += hit;
                    if pos + 1 < text.len && text[pos + 1] == '"' { pos += 2; continue; }
                    break;
                }
                fields.push(text[start..pos]);
                pos++;
                if pos + 1 < text.len && text[pos] == '\r' && text[pos + 1] == '\n' { pos++; }
                guard pos >= text.len || text[pos] == sep || text[pos] == '\n' else { return pos; }
                blk_off = -64;
            } else {
                let start = pos;
                // Persistent 64-byte SIMD block mask across unquoted fields (1 `byte_mask64` per 64B).
                loop {
                    let rel = pos - blk_off;
                    if rel < 0 || rel >= 64 {
                        if pos >= text.len { break; }
                        blk_off = pos;
                        blk_mask = byte_mask64(text[pos..], special_set);
                    }
                    let shifted = blk_mask >> ((pos - blk_off) as! u64);
                    if shifted != 0 {
                        pos += ctz(shifted);
                        break;
                    }
                    pos = min(blk_off + 64, text.len);
                    blk_off = -64;
                }
                guard pos >= text.len || text[pos] != '"' else { return pos; }
                let crlf = pos > start && pos < text.len && text[pos] == '\n' && text[pos - 1] == '\r';
                fields.push(text[start..if crlf { pos - 1 } else { pos }]);
            }
            if pos >= text.len { break; }
            let c = text[pos];
            pos++;
            if c != sep { break; }
        }
        F(fields[..]);
    }
    return -1;
}

extern fn avx2_scan_delim_nl_64(s: const u8[:], off: i64, sep: u8, nl_out: u64&) -> u64 = "gs_avx2_scan_delim_nl_64";

// 64-byte AVX2/SSE2/NEON separator & newline bitmask pair (shared with `gawk`).
simd fn scan_delim_nl_64(text: const u8[:], off: i64, sep: u8) -> u64, u64
requires off >= 0 && off + 64 <= text.len {
    #if !BUILD_RELEASE {
        var nm_fast: u64 = 0;
        let sm_fast = avx2_scan_delim_nl_64(text, off, sep, nm_fast);
        return sm_fast, nm_fast;
    }
    let v0 = vsimd::load_u8x32(text, off);
    let v1 = vsimd::load_u8x32(text, off + 32);
    let vs = vsimd::splat_u8x32(sep);
    let vn = vsimd::splat_u8x32('\n');
    let sm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, vs))
           | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, vs)) as u64) << 32);
    let nm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, vn))
           | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, vn)) as u64) << 32);
    return sm, nm;
}

// High-throughput `Sep`-class AVX2 + `clmul64` flat-tape CSV scanner:
//   - Single 64-byte load (`2x u8x32`) per block for quotes, separators, and newlines.
//   - 3-tier cascade: (0) skip empty block; (1a) sep-only unquoted -> `vsimd::mask_to_indices_u32_in`
//     into stack `tmp[64]` (zero `memset`!); (1b) sep+nl unquoted; (2) quoted -> `vsimd::clmul64`.
simd fn scan_tape_simd(text: const u8[:], sep: u8, col_ends: u32[>..]&) {
    assert(sep != '"' && sep != '\n' && sep != '\r');
    assert(text.len < 2147483648);
    let vq = vsimd::splat_u8x32('"');
    let vs = vsimd::splat_u8x32(sep);
    let vn = vsimd::splat_u8x32('\n');
    var tmp: u32[64] = [0; 64];
    var in_quote_carry: u64 = 0;
    var off:            i64 = 0;
    while off + 64 <= text.len {
        let v0 = vsimd::load_u8x32(text, off);
        let v1 = vsimd::load_u8x32(text, off + 32);
        let qm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, vq))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, vq)) as u64) << 32);
        let sm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, vs))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, vs)) as u64) << 32);
        let nm = vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v0, vn))
               | ((vsimd::movemask_u8x32(vsimd::cmpeq_u8x32(v1, vn)) as u64) << 32);
        if (qm | sm | nm | in_quote_carry) == 0 {
            off += 64;
            continue;
        }
        let base = off as! u32;
        var real_sep = sm;
        var real_nl = nm;
        if (qm | in_quote_carry) != 0 {
            let in_q = vsimd::clmul64(qm, 0xFFFFFFFFFFFFFFFF) ^ in_quote_carry;
            in_quote_carry = ((in_q as! i64) >> 63) as! u64;
            real_sep = sm & ~in_q;
            real_nl = nm & ~in_q;
        }
        var d = real_sep | real_nl;
        if d != 0 {
            if real_nl == 0 {
                let cnt = vsimd::mask_to_indices_u32_in(real_sep, base, tmp[..]);
                col_ends.append(tmp[..cnt]);
            } else {
                var w: i64 = 0;
                while d != 0 {
                    let bit = ctz(d);
                    let flag: u32 = if ((real_nl >> (bit as! u64)) & 1) != 0 { 0x80000000 } else { 0 };
                    tmp[w] = (base + (bit as! u32)) | flag;
                    w += 1;
                    d &= d - 1;
                }
                col_ends.append(tmp[..w]);
            }
        }
        off += 64;
    }
    var in_q_b = in_quote_carry != 0;
    while off < text.len {
        let c = text[off];
        if c == '"' {
            in_q_b = !in_q_b;
        } else if !in_q_b {
            if c == sep { col_ends.push(off as! u32); }
            else if c == '\n' { col_ends.push((off as! u32) | 0x80000000); }
        }
        off += 1;
    }
    if text.len > 0 && text[text.len - 1] != '\n' {
        col_ends.push((text.len as! u32) | 0x80000000);
    }
}

fn scan_tape(text: const u8[:], sep: u8, col_ends: u32[>..]&) {
    scan_tape_simd(text, sep, col_ends);
}

// Fast in-place RFC 4180 doubled-quote (`""` -> `"`) unescaper.
// Skips clean fields in O(N/32) via SIMD `find_byte`; returns the compacted length.
fn unescape_in_place(buf: u8[:]) -> i64
ensures result >= 0 && result <= buf.len {
    let first = find_byte(buf, '"');
    if first < 0 { return buf.len; }
    var r = first;
    var w = first;
    while r < buf.len {
        let c = buf[r];
        buf[w] = c;
        w += 1;
        r += if c == '"' && r + 1 < buf.len && buf[r + 1] == '"' { 2 } else { 1 };
    }
    return w;
}

// Appends `s` as a field: as it is, or quoted with its quotes doubled where
// it holds the separator, a quote or a line break.
fn format_field(out: u8[>..]&, s: u8[:], sep: u8 = ',') {
    var plain = true;
    if sep == ',' {
        plain = search::scan_fast(search::LUT_CSV, s) == s.len;
    } else {
        let sep8 = swar::broadcast8(sep);
        let q8 = swar::broadcast8('"');
        let lf8 = swar::broadcast8('\n');
        let cr8 = swar::broadcast8('\r');
        var i: i64 = 0;
        while i + 8 <= s.len {
            let w = load_le64(s, i);
            if (swar::eq8(w, sep8) | swar::eq8(w, q8) | swar::eq8(w, lf8) | swar::eq8(w, cr8)) != 0 {
                plain = false;
                break;
            }
            i += 8;
        }
        if plain {
            while i < s.len {
                let c = s[i];
                if c == sep || c == '"' || c == '\n' || c == '\r' { plain = false; break; }
                i += 1;
            }
        }
    }
    if plain { out.append(s); return; }
    out.push('"');
    var start: i64 = 0;
    loop {
        let hit = find_byte(s[start..], '"');
        if hit < 0 { break; }
        out.append(s[start..start + hit]);
        out.append("\"\"");
        start += hit + 1;
    }
    out.append(s[start..]);
    out.push('"');
}

// Stage 43E (`CP-216`): Zero-copy `const for` typed CSV row decoder!
// Decodes every RFC 4180 record directly into a stack `var row: T` without allocating a per-row
// `fields` vector; invokes `F(row)` for each valid row. Returns -1 on success or the byte offset
// of the first malformed record / field parse error.
// shortcut: `const u8[:]` fields borrow directly from `text` without copying, leaving RFC 4180
// doubled quotes (`""`) intact (call `csv::unescape_in_place` on a mutable copy if unescaping is needed).
fn decode_rows<T, F>(text: const u8[:], sep: u8 = ',', skip_header: bool = false) -> i64
    #requires is_struct<T>, "csv::decode_rows requires a struct type" {
    assert(sep != '"' && sep != '\n' && sep != '\r');
    var special_chars: u8[3] = [sep, '\n', '"'];
    let special_set = byte_set(special_chars[..]);
    var pos:      i64 = 0;
    var blk_off:  i64 = -64;
    var blk_mask: u64 = 0;

    if skip_header && pos < text.len {
        let nl = find_byte(text[pos..], '\n');
        if nl < 0 { return -1; }
        pos += nl + 1;
    }

    while pos < text.len {
        let row_start = pos;
        var row = default<T>();
        var row_ended = false;
        var ok = true;
        var err_pos = row_start;
        const for <N, A, FTy> in fields<T> {
            if ok {
                if row_ended {
                    ok = false;
                    err_pos = pos;
                } else {
                    var cell: const u8[:] = text[0..0];
                    if pos < text.len && text[pos] == '"' {
                        pos += 1;
                        let start = pos;
                        var closed = false;
                        loop {
                            let hit = find_byte(text[pos..], '"');
                            if hit < 0 { err_pos = text.len; ok = false; break; }
                            pos += hit;
                            if pos + 1 < text.len && text[pos + 1] == '"' { pos += 2; continue; }
                            closed = true;
                            break;
                        }
                        if closed {
                            cell = text[start..pos];
                            pos += 1;
                            if pos + 1 < text.len && text[pos] == '\r' && text[pos + 1] == '\n' { pos += 1; }
                            if !(pos >= text.len || text[pos] == sep || text[pos] == '\n') {
                                err_pos = pos;
                                ok = false;
                            }
                            blk_off = -64;
                        }
                    } else {
                        let start = pos;
                        loop {
                            let rel = pos - blk_off;
                            if rel < 0 || rel >= 64 {
                                if pos >= text.len { break; }
                                blk_off = pos;
                                blk_mask = byte_mask64(text[pos..], special_set);
                            }
                            let shifted = blk_mask >> ((pos - blk_off) as! u64);
                            if shifted != 0 {
                                pos += ctz(shifted);
                                break;
                            }
                            pos = min(blk_off + 64, text.len);
                            blk_off = -64;
                        }
                        if pos < text.len && text[pos] == '"' {
                            err_pos = pos;
                            ok = false;
                        } else {
                            let crlf = pos > start && pos < text.len && text[pos] == '\n' && text[pos - 1] == '\r';
                            cell = text[start..if crlf { pos - 1 } else { pos }];
                        }
                    }
                    if ok {
                        if pos >= text.len {
                            row_ended = true;
                        } else {
                            let d = text[pos];
                            pos += 1;
                            if d != sep { row_ended = true; }
                        }
                        const if is_int<FTy> {
                            let iv, iok = parse_int(cell);
                            if !iok { ok = false; err_pos = row_start; } else { row.A = iv as! FTy; }
                        } else const if is_float<FTy> {
                            let fv, fok = parse_flt(cell);
                            if !fok { ok = false; err_pos = row_start; } else { row.A = fv as! FTy; }
                        } else const if same<FTy, bool> {
                            if cell == "true" || cell == "1" || cell == "TRUE" || cell == "t" { row.A = true; }
                            else if cell == "false" || cell == "0" || cell == "FALSE" || cell == "f" { row.A = false; }
                            else { ok = false; err_pos = row_start; }
                        } else const if same<FTy, const u8[:]> {
                            row.A = cell;
                        } else {
                            #assert false, "csv::decode_rows<T>: unsupported field type";
                        }
                    }
                }
            }
        }
        if !ok { return err_pos; }
        // Quote-aware skip of any trailing extra columns when `T` projects a prefix of the CSV.
        var in_q = false;
        while !row_ended && pos < text.len {
            let ch = text[pos];
            pos += 1;
            if in_q {
                if ch == '"' {
                    if pos < text.len && text[pos] == '"' { pos += 1; }
                    else { in_q = false; }
                }
            } else {
                if ch == '"' { in_q = true; }
                else if ch == '\n' { row_ended = true; }
            }
            blk_off = -64;
        }
        if in_q { return text.len; }
        F(row);
    }
    return -1;
}
