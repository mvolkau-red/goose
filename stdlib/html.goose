// Safe HTML tagged-literal DSL (`html"""<p>Hello, ${user}!</p>"""`).
// Static template segments are validated at compile time via `@const_check`;
// interpolated values are HTML-escaped unless already wrapped in `html::Html`.
namespace html;
import std;
import swar;
import search;
import comptime;

// Host SSE2/NEON scanner returning the clean prefix length before `& < > " '`.
pure extern fn escape_scan(s: const u8[:]) -> i64 ensures result >= 0 && result <= s.len = "gs_html_escape_scan";

struct Html {
    raw: u8[>..],
}

// Zero-byte sealed proof witness that a byte slice contains no unescaped HTML metacharacters.
sealed struct SafeHtmlWitness {}

trusted fn prove_safe_html(s: const u8[:]) -> SafeHtmlWitness, bool {
    if escape_scan(s) != s.len { return SafeHtmlWitness {}, false; }
    return SafeHtmlWitness {}, true;
}

@const_check
pure fn check_segments(parts: (const u8[:])[:]) -> const u8[:] {
    for p in parts {
        for i in 0..p.len {
            if i + 7 <= p.len && eq_ignore_ascii_case(p[i..i + 7], "<script") {
                return "html literal disallows <script> tag";
            }
            if i + 11 <= p.len && eq_ignore_ascii_case(p[i..i + 11], "javascript:") {
                return "html literal disallows javascript: URI";
            }
        }
    }
    return "";
}

// Hybrid SIMD/SWAR HTML escaping:
//   - Spans >= 16 bytes use AVX2/SSSE3/NEON `search::find_any(search::LUT_HTML, ...)`
//   - Spans 8..15 bytes use inline 8-byte SWAR (0 FFI overhead)
//   - Tail < 8 bytes scans inline
fn escape(out: u8[>..]&, s: const u8[:]) {
    var pos: i64 = 0;
    let n = s.len;
    while pos < n {
        var clean: i64 = 0;
        if n - pos >= 16 {
            let hit = search::find_any(search::LUT_HTML, s[pos..]);
            clean = if hit < 0 { n - pos } else { hit };
        } else {
            var p = pos;
            if p + 8 <= n {
                let w = load_le64(s, p);
                let bad = swar::eq8(w, swar::broadcast8(38))
                        | swar::eq8(w, swar::broadcast8(60))
                        | swar::eq8(w, swar::broadcast8(62))
                        | swar::eq8(w, swar::broadcast8(34))
                        | swar::eq8(w, swar::broadcast8(39));
                p += if bad != 0 { swar::first_lane8(bad) } else { 8 };
            }
            while p < n {
                let c = s[p];
                if c == 38 || c == 60 || c == 62 || c == 34 || c == 39 { break; }
                p += 1;
            }
            clean = p - pos;
        }
        if clean > 0 {
            out.append(s[pos..pos + clean]);
            pos += clean;
        }
        if pos < n {
            match s[pos] {
                38 => out.append("&amp;"),
                60 => out.append("&lt;"),
                62 => out.append("&gt;"),
                34 => out.append("&quot;"),
                39 => out.append("&#39;"),
                _ => out.push(s[pos]),
            }
            pos += 1;
        }
    }
}

pure fn raw(s: const u8[:]) -> Html {
    var out: u8[>..] = [];
    out.append(s);
    return Html { raw: out };
}

@const_check
pure fn from_quote(s: const u8[:]) -> Html {
    let err = check_segments([s]);
    if err.len > 0 { abort(err); }
    return raw(s);
}

// Streaming interpolation directly into an existing output buffer (zero intermediate allocation).
fn render<A>(out: u8[>..]&, parts: (const u8[:])[:], args: A) {
    var idx: i64 = 0;
    if parts.len > 0 { out.append(parts[0]); }
    const for <N, F> in fields<A> {
        ::html_append(out, args.F);
        idx += 1;
        if idx < parts.len { out.append(parts[idx]); }
    }
}

fn from_interpolation<A>(parts: (const u8[:])[:], args: A) -> Html {
    var out: u8[>..] = [];
    render(out, parts, args);
    return Html { raw: out };
}

// ============================================================================
// Compiled Streaming `#html"""..."""` Templates (zero runtime VM overhead)
// ============================================================================
// Compiles static HTML, `${expr}` escaped holes, `@for <pat> in <iter> {`,
// `@if <cond> {`, `@else {`, and `}` directly into native Goose statements
// appending into `w: u8[>..]&` (using AVX2/SSSE3 `search::LUT_HTML` and direct
// numeric formatting). Static segments are XSS-checked at compile time.

fn emit_quoted_append(code: u8[>..]&, s: const u8[:]) {
    if s.len == 0 { return; }
    code.append("w.append(\"");
    ct_escape_quoted(s, code);
    code.append("\");\n");
}

fn compile_html_seg(code: u8[>..]&, seg: const u8[:], depth: i64&, lit_braces: i64&) {
    var i:         i64 = 0;
    var lit_start: i64 = 0;
    while i < seg.len {
        if seg[i] == '@' && (
            (i + 5 <= seg.len && seg[i..i + 5] == "@let ") ||
            (i + 5 <= seg.len && seg[i..i + 5] == "@var ")
        ) {
            // Trim indentation on the directive's own line (and a single leading newline
            // right after `{` / another `@let` so `@let` lines emit zero HTML bytes).
            var cut = i;
            while cut > lit_start && (seg[cut - 1] == ' ' || seg[cut - 1] == '\t') { cut -= 1; }
            if cut == lit_start + 1 && seg[lit_start] == '\n' { cut = lit_start; }
            else if cut == lit_start + 2 && seg[lit_start] == '\r' && seg[lit_start + 1] == '\n' { cut = lit_start; }
            emit_quoted_append(code, seg[lit_start..cut]);
            var j = i + 1;
            while j < seg.len && seg[j] != '\n' { j += 1; }
            var stmt_end = j;
            if stmt_end > i + 1 && seg[stmt_end - 1] == '\r' { stmt_end -= 1; }
            while stmt_end > i + 1 && (seg[stmt_end - 1] == ' ' || seg[stmt_end - 1] == '\t') { stmt_end -= 1; }
            code.append(seg[i + 1..stmt_end]);
            if stmt_end > i + 1 && seg[stmt_end - 1] != ';' { code.push(';'); }
            code.push('\n');
            i = if j < seg.len { j + 1 } else { j };
            lit_start = i;
            continue;
        } else if seg[i] == '@' && (
            (i + 5 <= seg.len && seg[i..i + 5] == "@for ") ||
            (i + 4 <= seg.len && seg[i..i + 4] == "@if ")
        ) {
            emit_quoted_append(code, seg[lit_start..i]);
            var j = i + 1;
            while j < seg.len && seg[j] != '{' { j += 1; }
            if j < seg.len {
                code.append(seg[i + 1..j + 1]);
                code.push('\n');
                depth += 1;
                i = j + 1;
                lit_start = i;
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
                if k + 5 <= seg.len && seg[k..k + 5] == "@else" {
                    var j = k + 5;
                    while j < seg.len && seg[j] != '{' { j += 1; }
                    if j < seg.len {
                        code.append("} ");
                        code.append(seg[k + 1..j + 1]);
                        code.push('\n');
                        i = j + 1;
                        lit_start = i;
                        continue;
                    }
                }
                code.append("}\n");
                depth -= 1;
                i += 1;
                lit_start = i;
                continue;
            }
        }
        i += 1;
    }
    if lit_start < seg.len {
        emit_quoted_append(code, seg[lit_start..seg.len]);
    }
}

fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    let err = check_segments(segs);
    if err.len > 0 { fail(err, file, line); }
    var code:       u8[>..] = [];
    var depth:      i64     = 0;
    var lit_braces: i64     = 0;
    for i in 0..segs.len {
        compile_html_seg(code, segs[i], depth, lit_braces);
        if i < holes.len {
            let h = holes[i];
            if h.len > 0 && h[0] == '@' {
                // `${@raw_expr}` emits unescaped trusted HTML/fragment directly.
                code.append("w.append(");
                code.append(h[1..]);
                code.append(");\n");
            } else {
                code.append("html_append(w, ");
                code.append(h);
                code.append(");\n");
            }
        }
    }
    if depth != 0 {
        fail("#html template has unclosed @for/@if block", file, line);
    }
    emit(code);
}

// Global extensible `#html` hole hook (matches `json::write_value`): user value-formatter
// structs (e.g. `Kr`, `Day`, `TwoD`) can define `fn html_append(w: u8[>..]&, v: T)` for
// zero-allocation direct rendering inside `#html"""..."""`.
fn ::html_append(out: u8[>..]&, v: const html::Html&) { out.append(v.raw); }
fn ::html_append(out: u8[>..]&, v: const u8[:]) { html::escape(out, v); }
fn ::html_append(out: u8[>..]&, v: const u8[>..]&) { html::escape(out, v); }
fn ::html_append(out: u8[>..]&, v: i64) { format(out, v); }
fn ::html_append(out: u8[>..]&, v: u64) { format(out, v); }
fn ::html_append(out: u8[>..]&, v: i32) { format(out, v); }
fn ::html_append(out: u8[>..]&, v: u32) { format(out, v); }
fn ::html_append(out: u8[>..]&, v: f64) { format(out, v); }
fn ::html_append(out: u8[>..]&, v: bool) { format(out, v); }
fn ::html_append<T>(out: u8[>..]&, v: const T&) {
    var tmp: u8[>..] = [];
    format(tmp, v);
    html::escape(out, tmp);
}
