// Shared compiled streaming template SDK (`stdlib/template.goose`) for `#template`, `#html`, `#md`, `#xml`, etc.
// Compiles static text, `${expr}` holes (via `hole_fn(w, expr)`), `${=raw}` unescaped holes,
// `$do { <any Goose statements> }` universal code escapes, `$for` / `$if` / `$else` control flow,
// and `$$` literal `$` escapes directly into native Goose statements appending into `w: u8[>..]&`
// with zero runtime VM overhead and zero `@` sigil collision.
namespace template;

import std, comptime;

fn emit_quoted_append(code: u8[>..]&, s: const u8[:]) {
    if s.len == 0 { return; }
    code.append("w.append(\"");
    ct_escape_quoted(s, code);
    code.append("\");\n");
}

fn flush_lit(code: u8[>..]&, lit: u8[>..]&) {
    if lit.len > 0 {
        emit_quoted_append(code, lit[..]);
        lit.clear();
    }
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

// Scans from `start` to the opening `{` of a `$for`/`$if`/`$else` header, skipping string/char literals.
fn scan_header_brace(seg: const u8[:], start: i64) -> i64 {
    var j = start;
    while j < seg.len {
        let c = seg[j];
        if c == '"' || c == '\'' {
            let q = c;
            j += 1;
            while j < seg.len && seg[j] != q {
                if seg[j] == '\\' && j + 1 < seg.len { j += 2; continue; }
                j += 1;
            }
            if j < seg.len { j += 1; }
            continue;
        }
        if c == '{' { return j; }
        j += 1;
    }
    return -1;
}

fn compile_seg(file: const u8[:], line: i64, tag: const u8[:], code: u8[>..]&, seg: const u8[:],
               depth: i64&, lit_braces: i64&, starts_at_bol: bool, is_last_seg: bool) {
    var i:                i64     = 0;
    var at_bol:           bool    = starts_at_bol;
    var after_block_open: bool    = false;
    var lit:              u8[>..] = [];
    while i < seg.len {
        // `$$` emits a literal `$`, except `$${` which `SplitTaggedString` already produced from `$$${`.
        if seg[i] == '$' && i + 1 < seg.len && seg[i + 1] == '$' &&
           !(i + 2 < seg.len && seg[i + 2] == '{') {
            lit.push('$');
            i += 2;
            at_bol = false;
            after_block_open = false;
            continue;
        } else if seg[i] == '$' && i + 3 <= seg.len && seg[i..i + 3] == "$do" {
            var ob = i + 3;
            while ob < seg.len && (seg[ob] == ' ' || seg[ob] == '\t') { ob += 1; }
            if ob < seg.len && seg[ob] == '{' {
                let close = scan_balanced_brace(seg, ob);
                if close < 0 {
                    fail(str(tag, " template has unterminated $do { ... } code escape"), file, line);
                }
                // Strip surrounding indent and trailing newline ONLY when `$do { ... }` stands alone on its line;
                // inline `Hello $do { let x = 1 }\nworld` and `    $do { let x = 1 }world` preserve whitespace verbatim.
                var cut = lit.len;
                while cut > 0 && (lit[cut - 1] == ' ' || lit[cut - 1] == '\t') { cut -= 1; }
                let clean_before = (cut > 0 && lit[cut - 1] == '\n') || (cut == 0 && at_bol);
                var next = close + 1;
                var own_line = false;
                if clean_before {
                    var ws = next;
                    while ws < seg.len && (seg[ws] == ' ' || seg[ws] == '\t') { ws += 1; }
                    if ws < seg.len && seg[ws] == '\r' && ws + 1 < seg.len && seg[ws + 1] == '\n' {
                        next = ws + 2;
                        own_line = true;
                    } else if ws < seg.len && seg[ws] == '\n' {
                        next = ws + 1;
                        own_line = true;
                    } else if is_last_seg && ws == seg.len {
                        next = ws;
                        own_line = true;
                    }
                }
                if own_line {
                    if after_block_open {
                        if cut == 1 && lit[0] == '\n' { cut = 0; }
                        else if cut == 2 && lit[0] == '\r' && lit[1] == '\n' { cut = 0; }
                    }
                    lit.resize(cut);
                }
                flush_lit(code, lit);
                var body = seg[ob + 1..close];
                var a: i64 = 0;
                var b: i64 = body.len;
                while a < b && (body[a] == ' ' || body[a] == '\t' || body[a] == '\r' || body[a] == '\n') { a += 1; }
                while b > a && (body[b - 1] == ' ' || body[b - 1] == '\t' || body[b - 1] == '\r' || body[b - 1] == '\n') { b -= 1; }
                if a < b {
                    code.append(body[a..b]);
                    code.push('\n');
                }
                i = next;
                at_bol = own_line;
                after_block_open = false;
                continue;
            }
        } else if seg[i] == '$' && (
            (i + 5 <= seg.len && seg[i..i + 5] == "$for ") ||
            (i + 4 <= seg.len && seg[i..i + 4] == "$if ")
        ) {
            let j = scan_header_brace(seg, i + 1);
            if j >= 0 {
                flush_lit(code, lit);
                code.append(seg[i + 1..j + 1]);
                code.push('\n');
                depth += 1;
                i = j + 1;
                at_bol = false;
                after_block_open = true;
                continue;
            }
        } else if seg[i] == '{' && depth > 0 {
            lit_braces += 1;
        } else if seg[i] == '}' {
            if lit_braces > 0 {
                lit_braces -= 1;
            } else if depth > 0 {
                flush_lit(code, lit);
                var k = i + 1;
                while k < seg.len && (seg[k] == ' ' || seg[k] == '\t' || seg[k] == '\r' || seg[k] == '\n') { k += 1; }
                if k + 5 <= seg.len && seg[k..k + 5] == "$else" &&
                   (k + 5 == seg.len || seg[k + 5] == ' ' || seg[k + 5] == '\t' ||
                    seg[k + 5] == '{' || seg[k + 5] == '\r' || seg[k + 5] == '\n') {
                       let j = scan_header_brace(seg, k + 5);
                       if j < 0 {
                           fail(str(tag, " template has $else without opening '{'"), file, line);
                       }
                       // Allow both `$else if cond {` and `$else $if cond {`.
                       var after_else = k + 5;
                       while after_else < j && (seg[after_else] == ' ' || seg[after_else] == '\t') { after_else += 1; }
                       code.append("} else");
                       if after_else + 4 <= j && seg[after_else..after_else + 4] == "$if " {
                           code.push(' ');
                           code.append(seg[after_else + 1..j + 1]);
                       } else {
                           code.append(seg[k + 5..j + 1]);
                       }
                       code.push('\n');
                       i = j + 1;
                       at_bol = false;
                       after_block_open = true;
                       continue;
                   }
                code.append("}\n");
                depth -= 1;
                i += 1;
                at_bol = false;
                after_block_open = false;
                continue;
            }
        }
        lit.push(seg[i]);
        i += 1;
    }
    flush_lit(code, lit);
}

fn compile_segments(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:],
                    hole_fn: const u8[:], tag: const u8[:]) {
    var code:       u8[>..] = [];
    var depth:      i64     = 0;
    var lit_braces: i64     = 0;
    for i in 0..segs.len {
        compile_seg(file, line, tag, code, segs[i], depth, lit_braces, i == 0, i + 1 == segs.len);
        if i < holes.len {
            let h = holes[i];
            if h.len > 0 && h[0] == '=' {
                var a: i64 = 1;
                var b: i64 = h.len;
                while a < b && (h[a] == ' ' || h[a] == '\t' || h[a] == '\r' || h[a] == '\n') { a += 1; }
                while b > a && (h[b - 1] == ' ' || h[b - 1] == '\t' || h[b - 1] == '\r' || h[b - 1] == '\n') { b -= 1; }
                if a >= b {
                    fail(str(tag, " template has empty $${=...} hole"), file, line);
                }
                code.append("w.append(");
                code.append(h[a..b]);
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
        fail(str(tag, " template has unclosed $for/$if block"), file, line);
    }
    emit(code);
}

// Default `#template"""..."""` expander formatting holes via `format(w, expr)`.
fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    compile_segments(file, line, segs, holes, "format", "#template");
}
