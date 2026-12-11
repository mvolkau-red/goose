// Shared compiled streaming template SDK (`stdlib/template.goose`) for `#template`, `#html`, `#md`, `#xml`, etc.
// Compiles static text, `${expr}` holes (via `hole_fn(w, expr)`), `${@raw}` unescaped holes,
// `@{ <any Goose statements> }` universal code escapes, and `@for` / `@if` / `@else` control flow
// directly into native Goose statements appending into `w: u8[>..]&` with zero runtime VM overhead.
namespace template;

import std, comptime;

fn emit_quoted_append(code: u8[>..]&, s: const u8[:]) {
    if s.len == 0 { return; }
    code.append("w.append(\"");
    ct_escape_quoted(s, code);
    code.append("\");\n");
}

// Scans balanced `{ ... }` starting at `seg[open] == '{'`, skipping comments and string/char literals.
// Returns index of matching `}`, or -1 if unterminated.
fn scan_balanced_brace(seg: const u8[:], open: i64) -> i64 {
    var i = open + 1;
    var depth: i64 = 1;
    while i < seg.len && depth > 0 {
        let c = seg[i];
        if c == '/' && i + 1 < seg.len && seg[i + 1] == '/' {
            i += 2;
            while i < seg.len && seg[i] != '\n' { i += 1; }
            continue;
        }
        if c == '/' && i + 1 < seg.len && seg[i + 1] == '*' {
            i += 2;
            var cdepth: i64 = 1;
            while i + 1 < seg.len && cdepth > 0 {
                if seg[i] == '/' && seg[i + 1] == '*' { cdepth += 1; i += 2; }
                else if seg[i] == '*' && seg[i + 1] == '/' { cdepth -= 1; i += 2; }
                else { i += 1; }
            }
            if cdepth > 0 { return -1; }
            continue;
        }
        if c == '"' || c == '\'' {
            let q = c;
            i += 1;
            while i < seg.len && seg[i] != q {
                if seg[i] == '\\' && i + 1 < seg.len { i += 2; continue; }
                i += 1;
            }
            if i < seg.len { i += 1; }
            continue;
        }
        if c == '{' { depth += 1; }
        else if c == '}' {
            depth -= 1;
            if depth == 0 { return i; }
        }
        i += 1;
    }
    return -1;
}

fn compile_seg(file: const u8[:], line: i64, tag: const u8[:], code: u8[>..]&, seg: const u8[:],
               depth: i64&, lit_braces: i64&, starts_at_bol: bool) {
    var i:         i64  = 0;
    var lit_start: i64  = 0;
    var at_bol:    bool = starts_at_bol;
    while i < seg.len {
        if seg[i] == '@' && i + 1 < seg.len && seg[i + 1] == '{' {
            let close = scan_balanced_brace(seg, i + 1);
            if close < 0 {
                fail(str(tag, " template has unterminated @{ ... } code escape"), file, line);
            }
            // Strip surrounding indent and trailing newline ONLY when `@{ ... }` stands alone on its line;
            // inline `Hello @{ let x = 1 }\nworld` and `    @{ let x = 1 }world` preserve whitespace verbatim.
            var cut = i;
            while cut > lit_start && (seg[cut - 1] == ' ' || seg[cut - 1] == '\t') { cut -= 1; }
            let clean_before = (cut > lit_start && seg[cut - 1] == '\n') || (cut == lit_start && at_bol);
            var next = close + 1;
            if clean_before {
                var ws = next;
                while ws < seg.len && (seg[ws] == ' ' || seg[ws] == '\t') { ws += 1; }
                if ws < seg.len && seg[ws] == '\r' && ws + 1 < seg.len && seg[ws + 1] == '\n' { next = ws + 2; }
                else if ws < seg.len && seg[ws] == '\n' { next = ws + 1; }
            }
            let own_line = clean_before && next > close + 1;
            if own_line {
                if cut == lit_start + 1 && seg[lit_start] == '\n' { cut = lit_start; }
                else if cut == lit_start + 2 && seg[lit_start] == '\r' && seg[lit_start + 1] == '\n' { cut = lit_start; }
            } else {
                cut = i;
            }
            emit_quoted_append(code, seg[lit_start..cut]);
            var body = seg[i + 2..close];
            var a: i64 = 0;
            var b: i64 = body.len;
            while a < b && (body[a] == ' ' || body[a] == '\t' || body[a] == '\r' || body[a] == '\n') { a += 1; }
            while b > a && (body[b - 1] == ' ' || body[b - 1] == '\t' || body[b - 1] == '\r' || body[b - 1] == '\n') { b -= 1; }
            if a < b {
                code.append(body[a..b]);
                code.push('\n');
            }
            i = next;
            lit_start = i;
            at_bol = own_line;
            continue;
        } else if seg[i] == '@' && (
            (i + 5 <= seg.len && seg[i..i + 5] == "@for ") ||
            (i + 4 <= seg.len && seg[i..i + 4] == "@if ")
        ) {
            var j = i + 1;
            while j < seg.len && seg[j] != '{' { j += 1; }
            if j < seg.len {
                emit_quoted_append(code, seg[lit_start..i]);
                code.append(seg[i + 1..j + 1]);
                code.push('\n');
                depth += 1;
                i = j + 1;
                lit_start = i;
                at_bol = false;
                continue;
            }
        } else if seg[i] == '{' && depth > 0 {
            lit_braces += 1;
        } else if seg[i] == '}' {
            if lit_braces > 0 {
                lit_braces -= 1;
            } else if depth > 0 {
                emit_quoted_append(code, seg[lit_start..i]);
                var k = i + 1;
                while k < seg.len && (seg[k] == ' ' || seg[k] == '\t' || seg[k] == '\r' || seg[k] == '\n') { k += 1; }
                if k + 5 <= seg.len && seg[k..k + 5] == "@else" &&
                   (k + 5 == seg.len || seg[k + 5] == ' ' || seg[k + 5] == '\t' ||
                    seg[k + 5] == '{' || seg[k + 5] == '\r' || seg[k + 5] == '\n') {
                    var j = k + 5;
                    while j < seg.len && seg[j] != '{' { j += 1; }
                    if j < seg.len {
                        code.append("} ");
                        code.append(seg[k + 1..j + 1]);
                        code.push('\n');
                        i = j + 1;
                        lit_start = i;
                        at_bol = false;
                        continue;
                    }
                }
                code.append("}\n");
                depth -= 1;
                i += 1;
                lit_start = i;
                at_bol = false;
                continue;
            }
        }
        i += 1;
    }
    if lit_start < seg.len {
        emit_quoted_append(code, seg[lit_start..seg.len]);
    }
}

fn compile_segments(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:],
                    hole_fn, tag: const u8[:]) {
    var code:       u8[>..] = [];
    var depth:      i64     = 0;
    var lit_braces: i64     = 0;
    for i in 0..segs.len {
        compile_seg(file, line, tag, code, segs[i], depth, lit_braces, i == 0);
        if i < holes.len {
            let h = holes[i];
            if h.len > 0 && h[0] == '@' {
                code.append("w.append(");
                code.append(h[1..]);
                code.append(");\n");
            } else {
                code.append(hole_fn);
                code.append("(w, ");
                code.append(h);
                code.append(");\n");
            }
        }
    }
    if depth != 0 {
        fail(str(tag, " template has unclosed @for/@if block"), file, line);
    }
    emit(code);
}

// Default `#template"""..."""` expander formatting holes via `format(w, expr)`.
fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    compile_segments(file, line, segs, holes, "format", "#template");
}
