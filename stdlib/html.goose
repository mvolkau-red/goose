// Safe HTML tagged-literal DSL (`html"""<p>Hello, ${user}!</p>"""`).
// Static template segments are validated at compile time via `#const_check`;
// interpolated values are HTML-escaped unless already wrapped in `html::Html`.
namespace html;
import std;
import search;
import comptime;
import template;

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

#const_check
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

// Unified `search::scan_fast` HTML escaping (16B SSSE3/NEON `pshufb` + inline LUT tail).
fn escape(out: u8[>..]&, s: const u8[:]) {
    var pos: i64 = 0;
    let n = s.len;
    while pos < n {
        let clean = search::scan_fast(search::LUT_HTML, s[pos..]);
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

#const_check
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
// Compiled Streaming `#html"""..."""` Templates (backed by `stdlib/template.goose`)
// ============================================================================
// Compiles static HTML, `${expr}` escaped holes, `${=raw}` unescaped holes,
// `$do { <any Goose statements> }` universal code escapes, and `$for`/`$if`/`$else`
// directly into native Goose statements appending into `w: u8[>..]&`.
// Static segments are XSS-checked at compile time.

fn expand(file: const u8[:], line: i64, segs: (const u8[:])[:], holes: (const u8[:])[:]) {
    let err = check_segments(segs);
    if err.len > 0 { fail(err, file, line); }
    template::compile_segments(file, line, segs, holes, "html_append", "#html");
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
