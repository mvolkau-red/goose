// Safe HTML tagged-literal DSL (`html"""<p>Hello, ${user}!</p>"""`).
// Static template segments are validated at compile time via `#const_check`;
// interpolated values are HTML-escaped unless already wrapped in `html::Html`.
namespace html;
import std;
import search;
import url;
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

// `53A-SEC-P0` (WEB-04) + `53C-WEB-PE-HYGIENE-V2`: Delegates to canonical `url::safe_web_url`.
pure fn safe_url(raw_u: const u8[:]) -> const u8[:] = url::safe_web_url(raw_u);

// Zero-alloc URL-attribute wrappers for compile-time `#html` / runtime `html` auto-sanitization.
struct SafeUrlSlice { s: const u8[:] }
struct SafeUrlOwned { s: u8[>..] }

pure fn url_val(v: const u8[:]) -> SafeUrlSlice = SafeUrlSlice { s: safe_url(v) };
pure fn url_val(v: const u8[>..]&) -> SafeUrlSlice = SafeUrlSlice { s: safe_url(v[..]) };
pure fn url_val(v: const Html&) -> SafeUrlSlice = SafeUrlSlice { s: safe_url(v.raw[..]) };
fn url_val<T>(v: const T&) -> SafeUrlOwned {
    var tmp: u8[>..] = [];
    format(tmp, v);
    return SafeUrlOwned { s: tmp };
}

// ============================================================================
// 6-State HTML Context Automaton (`53C-WEB-PE-HYGIENE-V2`)
// Tracks `TEXT -> TAG_NAME -> ATTR_NAME -> ATTR_EQ -> ATTR_VAL_DQ | ATTR_VAL_SQ`
// to auto-apply `html::safe_url` on holes starting `href`/`src`/`action`/`formaction`.
// ============================================================================
const HTML_ST_TEXT:        u8 = 0;
const HTML_ST_TAG_NAME:    u8 = 1;
const HTML_ST_ATTR_NAME:   u8 = 2;
const HTML_ST_ATTR_EQ:     u8 = 3;
const HTML_ST_ATTR_VAL_DQ: u8 = 4;
const HTML_ST_ATTR_VAL_SQ: u8 = 5;

struct HtmlCtx {
    state:          u8     = 0,
    is_url_attr:    bool   = false,
    val_started:    bool   = false,
    attr_ws:        bool   = false,
    in_comment:     bool   = false,
    comment_dashes: u8     = 0,
    attr_buf:       u8[16] = [0; 16],
    attr_len:       i32    = 0,
}

#const_check
pure fn is_html_ws(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r';
}

pure fn is_url_attr_name(name: const u8[:]) -> bool {
    return (name.len == 4 && eq_ignore_ascii_case(name, "href")) ||
           (name.len == 3 && eq_ignore_ascii_case(name, "src")) ||
           (name.len == 6 && eq_ignore_ascii_case(name, "action")) ||
           (name.len == 10 && eq_ignore_ascii_case(name, "formaction"));
}

fn html_ctx_feed(ctx: HtmlCtx&, seg: const u8[:]) {
    var i: i64 = 0;
    while i < seg.len {
        let c = seg[i];
        if ctx.in_comment {
            if c == '-' {
                if ctx.comment_dashes < 2 { ctx.comment_dashes += 1; }
            } else if c == '>' && ctx.comment_dashes >= 2 {
                ctx.in_comment = false;
                ctx.comment_dashes = 0;
            } else {
                ctx.comment_dashes = 0;
            }
            i += 1;
            continue;
        }
        if ctx.state == HTML_ST_TEXT {
            if c == '<' && i + 3 < seg.len && seg[i + 1] == '!' && seg[i + 2] == '-' && seg[i + 3] == '-' {
                ctx.in_comment = true;
                ctx.comment_dashes = 0;
                i += 4;
                continue;
            }
            // Only enter `TAG_NAME` on `<[A-Za-z]` (ignores `$if a < b {` comparisons!).
            if c == '<' && i + 1 < seg.len &&
               ((seg[i + 1] >= 'a' && seg[i + 1] <= 'z') || (seg[i + 1] >= 'A' && seg[i + 1] <= 'Z')) {
                ctx.state = HTML_ST_TAG_NAME;
                ctx.is_url_attr = false;
                ctx.val_started = false;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
            }
        } else if ctx.state == HTML_ST_TAG_NAME {
            if c == '>' {
                ctx.state = HTML_ST_TEXT;
            } else if is_html_ws(c) || c == '/' {
                ctx.state = HTML_ST_ATTR_NAME;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
                ctx.is_url_attr = false;
            }
        } else if ctx.state == HTML_ST_ATTR_NAME {
            if c == '>' {
                ctx.state = HTML_ST_TEXT;
                ctx.attr_len = 0;
                ctx.is_url_attr = false;
            } else if c == '=' {
                ctx.is_url_attr = ctx.attr_len <= 16 && is_url_attr_name(ctx.attr_buf[..ctx.attr_len]);
                ctx.state = HTML_ST_ATTR_EQ;
                ctx.val_started = false;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
            } else if is_html_ws(c) || c == '/' {
                if ctx.attr_len > 0 { ctx.attr_ws = true; }
            } else {
                if ctx.attr_ws {
                    ctx.attr_len = 0;
                    ctx.attr_ws = false;
                }
                if ctx.attr_len < 16 {
                    ctx.attr_buf[ctx.attr_len] = c;
                    ctx.attr_len += 1;
                } else {
                    ctx.attr_len = 17; // sentinel: longer than any URL attribute name
                }
            }
        } else if ctx.state == HTML_ST_ATTR_EQ {
            if is_html_ws(c) {
                // skip OWS after `=`
            } else if c == '"' {
                ctx.state = HTML_ST_ATTR_VAL_DQ;
                ctx.val_started = false;
            } else if c == '\'' {
                ctx.state = HTML_ST_ATTR_VAL_SQ;
                ctx.val_started = false;
            } else if c == '>' {
                ctx.state = HTML_ST_TEXT;
                ctx.is_url_attr = false;
            } else {
                // Unquoted attribute value: skip until whitespace or `>`.
                ctx.is_url_attr = false;
                while i + 1 < seg.len && !is_html_ws(seg[i + 1]) && seg[i + 1] != '>' { i += 1; }
                ctx.state = HTML_ST_ATTR_NAME;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
            }
        } else if ctx.state == HTML_ST_ATTR_VAL_DQ {
            if c == '"' {
                ctx.state = HTML_ST_ATTR_NAME;
                ctx.is_url_attr = false;
                ctx.val_started = false;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
            } else if !is_html_ws(c) {
                ctx.val_started = true;
            }
        } else {
            // HTML_ST_ATTR_VAL_SQ
            if c == '\'' {
                ctx.state = HTML_ST_ATTR_NAME;
                ctx.is_url_attr = false;
                ctx.val_started = false;
                ctx.attr_len = 0;
                ctx.attr_ws = false;
            } else if !is_html_ws(c) {
                ctx.val_started = true;
            }
        }
        i += 1;
    }
}

pure fn html_ctx_needs_safe_url(ctx: const HtmlCtx&) -> bool {
    return !ctx.in_comment &&
           (ctx.state == HTML_ST_ATTR_VAL_DQ || ctx.state == HTML_ST_ATTR_VAL_SQ || ctx.state == HTML_ST_ATTR_EQ) &&
           ctx.is_url_attr && !ctx.val_started;
}

// Skips `#html` template directives (`$do { ... }`, `$if ... {`, `$for ... {`, `$else ... {`, matching `}`)
// using canonical `comptime` Goose lexer helpers, maintaining a branch-context stack so `$else` branches
// and post-`$if` continuations never lose `val_started == false` inside URL attributes!
fn html_ctx_feed_template(ctx: HtmlCtx&, seg: const u8[:], tpl_depth: i64&, lit_braces: i64&,
                          branch_ctx: HtmlCtx[8]&) {
    var lit: u8[>..] = [];
    var i: i64 = 0;
    while i < seg.len {
        if seg[i] == '$' && i + 1 < seg.len && seg[i + 1] == '$' &&
           !(i + 2 < seg.len && seg[i + 2] == '{') {
            lit.push('$');
            i += 2;
            continue;
        }
        if seg[i] == '$' && i + 3 <= seg.len && seg[i..i + 3] == "$do" {
            var ob = i + 3;
            while ob < seg.len && (seg[ob] == ' ' || seg[ob] == '\t') { ob += 1; }
            if ob < seg.len && seg[ob] == '{' {
                let close = ct_skip_goose_delim(seg, ob, '{', '}');
                if close >= 0 { i = close + 1; continue; }
            }
        }
        let is_if   = seg[i] == '$' && i + 4 <= seg.len && seg[i..i + 3] == "$if" && (seg[i + 3] == ' ' || seg[i + 3] == '\t');
        let is_for  = seg[i] == '$' && i + 5 <= seg.len && seg[i..i + 4] == "$for" && (seg[i + 4] == ' ' || seg[i + 4] == '\t');
        let is_else = seg[i] == '$' && i + 5 <= seg.len && seg[i..i + 5] == "$else" &&
                      (i + 5 == seg.len || is_html_ws(seg[i + 5]) || seg[i + 5] == '{');
        if is_if || is_for || is_else {
            var j = i + (if is_if { 3 } else if is_for { 4 } else { 5 });
            while j < seg.len {
                if seg[j] == '"' || seg[j] == '\'' { j = ct_skip_goose_string(seg, j); continue; }
                let ws = ct_skip_goose_ws_comments(seg, j);
                if ws > j { j = ws; continue; }
                if seg[j] == '{' { break; }
                j += 1;
            }
            if j < seg.len && seg[j] == '{' {
                if lit.len > 0 { html_ctx_feed(ctx, lit[..]); lit.clear(); }
                if is_else {
                    if tpl_depth >= 0 && tpl_depth < 8 { ctx = branch_ctx[tpl_depth]; }
                } else {
                    if tpl_depth >= 0 && tpl_depth < 8 { branch_ctx[tpl_depth] = ctx; }
                }
                tpl_depth += 1;
                i = j + 1;
                continue;
            }
        }
        if seg[i] == '}' && lit_braces == 0 && tpl_depth > 0 {
            if lit.len > 0 { html_ctx_feed(ctx, lit[..]); lit.clear(); }
            tpl_depth -= 1;
            var j = i + 1;
            while j < seg.len && is_html_ws(seg[j]) { j += 1; }
            if j + 5 <= seg.len && seg[j..j + 5] == "$else" &&
               (j + 5 == seg.len || is_html_ws(seg[j + 5]) || seg[j + 5] == '{') {
                i = j;
                continue;
            }
            if tpl_depth >= 0 && tpl_depth < 8 {
                ctx.val_started = ctx.val_started && branch_ctx[tpl_depth].val_started;
            }
            i += 1;
            continue;
        }
        if seg[i] == '{' && tpl_depth > 0 { lit_braces += 1; }
        else if seg[i] == '}' && lit_braces > 0 { lit_braces -= 1; }
        lit.push(seg[i]);
        i += 1;
    }
    if lit.len > 0 { html_ctx_feed(ctx, lit[..]); }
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
                while js < p.len && is_html_ws(p[js]) { js += 1; }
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
               (i == 0 || p[i - 1] == '"' || p[i - 1] == '\'' || p[i - 1] == '=' || is_html_ws(p[i - 1])) {
                return "html literal disallows data: URI";
            }
            // Reject inline `on*=` DOM event handler attributes (including `<img src="x"onerror=...>`!).
            if (is_html_ws(c) || c == '/' || c == '"' || c == '\'') &&
               i + 4 < p.len && (p[i + 1] == 'o' || p[i + 1] == 'O') && (p[i + 2] == 'n' || p[i + 2] == 'N') &&
               ((p[i + 3] >= 'a' && p[i + 3] <= 'z') || (p[i + 3] >= 'A' && p[i + 3] <= 'Z')) {
                var j = i + 3;
                while j < p.len && ((p[j] >= 'a' && p[j] <= 'z') || (p[j] >= 'A' && p[j] <= 'Z')) { j += 1; }
                while j < p.len && is_html_ws(p[j]) { j += 1; }
                if j < p.len && p[j] == '=' {
                    return "html literal disallows inline on*= event handler attribute";
                }
            }
        }
        // Reject unquoted attribute value interpolation (`<tag attr=${expr}>`) ONLY inside an open tag!
        if in_tag && quote_ch == 0 && pi + 1 < parts.len && p.len > 0 {
            var e = p.len - 1;
            while e >= 0 && is_html_ws(p[e]) { e -= 1; }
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
// Runs the shared 6-state HTML context automaton so `href="${u}"`/`src="${u}"`/`action="${u}"`/`formaction="${u}"`
// automatically sanitize dynamic URLs via `html::safe_url`!
fn render<A>(out: u8[>..]&, parts: (const u8[:])[:], args: A) {
    var ctx = HtmlCtx {};
    var idx: i64 = 0;
    if parts.len > 0 {
        out.append(parts[0]);
        html_ctx_feed(ctx, parts[0]);
    }
    const for <N, F> in fields<A> {
        if html_ctx_needs_safe_url(ctx) {
            ::html_append_url(out, args.F);
            ctx.val_started = true;
        } else {
            ::html_append(out, args.F);
            if ctx.state == HTML_ST_ATTR_VAL_DQ || ctx.state == HTML_ST_ATTR_VAL_SQ {
                ctx.val_started = true;
            }
        }
        idx += 1;
        if idx < parts.len {
            out.append(parts[idx]);
            html_ctx_feed(ctx, parts[idx]);
        }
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
    var ctx = HtmlCtx {};
    var branch_ctx: HtmlCtx[8] = [HtmlCtx {}; 8];
    var tpl_depth: i64 = 0;
    var lit_braces: i64 = 0;
    var arena: u8[>..] = [];
    var h_off: i64[>..] = [];
    var h_len: i64[>..] = [];
    var any_wrapped = false;
    for i in 0..holes.len {
        if i < segs.len { html_ctx_feed_template(ctx, segs[i], tpl_depth, lit_braces, branch_ctx); }
        let h = holes[i];
        let trimmed = trim(h);
        let is_raw = trimmed.len > 0 && trimmed[0] == '=';
        let off = arena.len;
        if html_ctx_needs_safe_url(ctx) && !is_raw && trimmed.len > 0 {
            arena.append("html::url_val(");
            arena.append(h);
            arena.push(')');
            any_wrapped = true;
            ctx.val_started = true;
        } else {
            arena.append(h);
            if ctx.state == HTML_ST_ATTR_VAL_DQ || ctx.state == HTML_ST_ATTR_VAL_SQ {
                ctx.val_started = true;
            }
        }
        h_off.push(off);
        h_len.push(arena.len - off);
    }
    if !any_wrapped {
        template::compile_segments(file, line, segs, holes, "html_append", "#html");
        return;
    }
    var holes2: (const u8[:])[>..] = [];
    for i in 0..h_off.len {
        holes2.push(arena[h_off[i]..h_off[i] + h_len[i]]);
    }
    template::compile_segments(file, line, segs, holes2[..], "html_append", "#html");
}

// Global extensible `#html` hole hook (matches `json::write_value`): user value-formatter
// structs (e.g. `Kr`, `Day`, `TwoD`) can define `fn html_append(w: u8[>..]&, v: T)` for
// zero-allocation direct rendering inside `#html"""..."""`.
fn ::html_append(out: u8[>..]&, v: const html::Html&) { out.append(v.raw); }
fn ::html_append(out: u8[>..]&, v: html::SafeUrlSlice) { html::escape(out, v.s); }
fn ::html_append(out: u8[>..]&, v: const html::SafeUrlOwned&) { html::escape(out, html::safe_url(v.s[..])); }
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

fn ::html_append_url(out: u8[>..]&, v: const html::Html&) { html::escape(out, html::safe_url(v.raw[..])); }
fn ::html_append_url(out: u8[>..]&, v: const u8[:]) { html::escape(out, html::safe_url(v)); }
fn ::html_append_url(out: u8[>..]&, v: const u8[>..]&) { html::escape(out, html::safe_url(v[..])); }
fn ::html_append_url<T>(out: u8[>..]&, v: const T&) {
    var tmp: u8[>..] = [];
    format(tmp, v);
    html::escape(out, html::safe_url(tmp[..]));
}
