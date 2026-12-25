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

// `53A-SEC-P0` (WEB-04): Strict URL allowlist for `href`/`src`/`action` attributes (`https://`, `http://`, `/`, `#`).
pure fn safe_url(raw_u: const u8[:]) -> const u8[:] {
    let s = trim(raw_u);
    if s.len == 0 { return "#"; }
    for b in s {
        if b < 0x20 || b == 0x7F { return "#"; }
    }
    if s[0] == '#' { return s; }
    if s[0] == '\\' { return "#"; } // Reject backslash protocol-relative `\\evil.com`!
    if s[0] == '/' {
        // Reject protocol-relative `//evil.com` or `/\evil.com`
        if s.len >= 2 && (s[1] == '/' || s[1] == '\\') { return "#"; }
        return s;
    }
    if s.len >= 8 && eq_ignore_ascii_case(s[0..8], "https://") { return s; }
    if s.len >= 7 && eq_ignore_ascii_case(s[0..7], "http://") { return s; }
    // Allow relative path only if no scheme colon `:` or backslash `\` precedes first `/` or `?` or `#`
    for b in s {
        if b == ':' || b == '\\' { return "#"; }
        if b == '/' || b == '?' || b == '#' { return s; }
    }
    return s;
}

#const_check
pure fn is_html_ident_char(b: u8) -> bool {
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-';
}

#const_check
pure fn check_segments(parts: (const u8[:])[:]) -> const u8[:] {
    var in_tag = false;
    var quote_ch: u8 = 0;
    for pi in 0..parts.len {
        let p = parts[pi];
        for i in 0..p.len {
            let c = p[i];
            if quote_ch != 0 {
                if c == quote_ch { quote_ch = 0; }
            } else if in_tag {
                if c == '"' || c == '\'' { quote_ch = c; }
                else if c == '>' { in_tag = false; }
            } else if c == '<' {
                in_tag = true;
            }
            if i + 7 <= p.len && eq_ignore_ascii_case(p[i..i + 7], "<script") {
                return "html literal disallows <script> tag";
            }
            if i + 4 <= p.len && eq_ignore_ascii_case(p[i..i + 4], "<svg") &&
               (i + 4 == p.len || !is_html_ident_char(p[i + 4])) {
                return "html literal disallows <svg> tag";
            }
            if i + 7 <= p.len && eq_ignore_ascii_case(p[i..i + 7], "<iframe") &&
               (i + 7 == p.len || !is_html_ident_char(p[i + 7])) {
                return "html literal disallows <iframe> tag";
            }
            if i + 6 <= p.len && eq_ignore_ascii_case(p[i..i + 6], "srcdoc") &&
               (i == 0 || !is_html_ident_char(p[i - 1])) {
                var js = i + 6;
                while js < p.len && (p[js] == ' ' || p[js] == '\t') { js += 1; }
                if js < p.len && p[js] == '=' {
                    return "html literal disallows srcdoc attribute";
                }
            }
            if i + 11 <= p.len && eq_ignore_ascii_case(p[i..i + 11], "javascript:") {
                return "html literal disallows javascript: URI";
            }
            if i + 9 <= p.len && eq_ignore_ascii_case(p[i..i + 9], "vbscript:") {
                return "html literal disallows vbscript: URI";
            }
            if i + 5 <= p.len && eq_ignore_ascii_case(p[i..i + 5], "data:") &&
               (i == 0 || p[i - 1] == '"' || p[i - 1] == '\'' || p[i - 1] == '=' || p[i - 1] == ' ') {
                return "html literal disallows data: URI";
            }
            // Reject inline `on*=` DOM event handler attributes (including `<img src="x"onerror=...>`!).
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '/' || c == '"' || c == '\'') &&
               i + 4 < p.len && (p[i + 1] == 'o' || p[i + 1] == 'O') && (p[i + 2] == 'n' || p[i + 2] == 'N') &&
               ((p[i + 3] >= 'a' && p[i + 3] <= 'z') || (p[i + 3] >= 'A' && p[i + 3] <= 'Z')) {
                var j = i + 3;
                while j < p.len && ((p[j] >= 'a' && p[j] <= 'z') || (p[j] >= 'A' && p[j] <= 'Z')) { j += 1; }
                while j < p.len && (p[j] == ' ' || p[j] == '\t') { j += 1; }
                if j < p.len && p[j] == '=' {
                    return "html literal disallows inline on*= event handler attribute";
                }
            }
        }
        // Reject unquoted attribute value interpolation (`<tag attr=${expr}>`) ONLY inside an open tag!
        if in_tag && quote_ch == 0 && pi + 1 < parts.len && p.len > 0 {
            var e = p.len - 1;
            while e >= 0 && (p[e] == ' ' || p[e] == '\t') { e -= 1; }
            if e >= 0 && p[e] == '=' {
                return "html literal disallows unquoted attribute interpolation (wrap in quotes)";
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
