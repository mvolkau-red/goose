// Comma-separated values as RFC 4180 defines them (docs/stdlib.md): a
// reader that hands each record's fields to a block as slices of the text,
// and the quoting a writer needs.
// Accelerated via 64-byte `byte_mask64` + unquoted fast path (`nietras/Sep` style)
// and 8-byte SWAR `format_field` clean-span detection.

namespace csv;

import std;
import swar;

// F(fields) for each record of `text`, in order: `fields` holds the
// record's fields, each a slice into the text, so nothing is copied. A
// quoted field comes without its surrounding quotes and with any doubled
// quotes inside left doubled; it may hold separators, quotes and line
// breaks. Records end at LF or CRLF, a final line break being optional. A
// header is a record like any other.
//
// Returns false at the first malformed record, which F does not see: a
// quote in a field that is not quoted, a quoted field with no closing
// quote, or anything but a separator or a line break after a closing quote.
fn each_record<F>(text: const u8[:], sep: u8 = ',') -> bool {
    assert(sep != '"' && sep != '\n' && sep != '\r');
    var fields: (const u8[:])[>..] = [];
    // Build ByteSet once for {sep, '\n', '"'}: 64 bytes/call via SSSE3 pshufb.
    var special_chars: u8[3] = [sep, '\n', '"'];
    let special_set = byte_set(special_chars[..]);
    var pos: i64 = 0;
    while pos < text.len {
        fields.clear();
        loop {
            if pos < text.len && text[pos] == '"' {
                pos++;
                let start = pos;
                loop {
                    let hit = find_byte(text[pos..], '"');
                    guard hit >= 0 else { return false; }
                    pos += hit;
                    if pos + 1 < text.len && text[pos + 1] == '"' { pos += 2; continue; }
                    break;
                }
                fields.push(text[start..pos]);
                pos++;
                if pos + 1 < text.len && text[pos] == '\r' && text[pos + 1] == '\n' { pos++; }
                guard pos >= text.len || text[pos] == sep || text[pos] == '\n' else { return false; }
            } else {
                let start = pos;
                // 64-byte SIMD unquoted field scan via `byte_mask64` (nietras/Sep fast path).
                while pos < text.len {
                    let m = byte_mask64(text[pos..], special_set);
                    if m != 0 { pos += ctz(m); break; }
                    pos = min(pos + 64, text.len);
                }
                guard pos >= text.len || text[pos] != '"' else { return false; }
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
    return true;
}

// High-throughput flat-tape CSV scanner (`nietras/Sep` architecture):
// Scans 64 bytes per `byte_mask64` call and emits flat `u32` field end offsets
// (with bit 31 set for row-ending fields) without per-field slice allocations.
// Uses branchless `swar::prefix_xor64` quote masks on blocks containing quotes.
fn scan_tape(text: const u8[:], sep: u8, col_ends: u32[>..]&) {
    assert(sep != '"' && sep != '\n' && sep != '\r');
    assert(text.len < 2147483648);
    var sep_ch: u8[1] = [sep];
    let sep_set = byte_set(sep_ch[..]);
    let nl_set = byte_set("\n");
    let qt_set = byte_set("\"");
    var in_quote_carry: u64 = 0;
    var off:            i64 = 0;
    while off < text.len {
        let qm = byte_mask64(text[off..], qt_set);
        let sm = byte_mask64(text[off..], sep_set);
        let nm = byte_mask64(text[off..], nl_set);
        var real_sep: u64 = 0;
        var real_nl:  u64 = 0;
        if (qm | in_quote_carry) == 0 {
            // Unquoted fast path (95%+ of real CSVs): zero quote state machine!
            real_sep = sm;
            real_nl = nm;
        } else {
            let in_q = swar::prefix_xor64(qm) ^ in_quote_carry;
            in_quote_carry = ((in_q as! i64) >> 63) as! u64;
            real_sep = sm & ~in_q;
            real_nl = nm & ~in_q;
        }
        var d = real_sep | real_nl;
        let base = off as! u32;
        while d != 0 {
            let bit = ctz(d);
            let is_nl = ((real_nl >> (bit as! u64)) & 1) != 0;
            let end_pos = base + (bit as! u32);
            col_ends.push(if is_nl { end_pos | 0x80000000 } else { end_pos });
            d &= d - 1;
        }
        off += 64;
    }
    if text.len > 0 && text[text.len - 1] != '\n' {
        col_ends.push((text.len as! u32) | 0x80000000);
    }
}

// Appends `s` as a field: as it is, or quoted with its quotes doubled where
// it holds the separator, a quote or a line break.
fn format_field(out: u8[>..]&, s: u8[:], sep: u8 = ',') {
    let sep8 = swar::broadcast8(sep);
    let q8 = swar::broadcast8('"');
    let lf8 = swar::broadcast8('\n');
    let cr8 = swar::broadcast8('\r');
    var plain = true;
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
    if plain { out.append(s); return; }
    out.push('"');
    format_replaced(out, s, "\"", "\"\"");
    out.push('"');
}
