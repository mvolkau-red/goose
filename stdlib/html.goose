// Safe HTML tagged-literal DSL (`html"""<p>Hello, ${user}!</p>"""`).
// Static template segments are validated at compile time via `@const_check`;
// interpolated values are HTML-escaped unless already wrapped in `html::Html`.
namespace html;
import swar;

struct Html {
    raw: u8[>..],
}

pure fn eq_ascii_ci(s: const u8[:], pos: i64, pat: const u8[:]) -> bool {
    if pos + pat.len > s.len { return false; }
    for i in 0..pat.len {
        var c = s[pos + i];
        if c >= 65 && c <= 90 { c = c + 32; }
        if c != pat[i] { return false; }
    }
    return true;
}

@const_check
pure fn check_segments(parts: (const u8[:])[:]) -> const u8[:] {
    for p in parts {
        for i in 0..p.len {
            if eq_ascii_ci(p, i, "<script") {
                return "html literal disallows <script> tag";
            }
            if eq_ascii_ci(p, i, "javascript:") {
                return "html literal disallows javascript: URI";
            }
        }
    }
    return "";
}

// SIMD-accelerated HTML escaping: scans 16 bytes at a time via `swar::html_escape_scan`
// and bulk-copies clean spans directly into `out`.
fn escape(out: u8[>..]&, s: const u8[:]) {
    var pos: i64 = 0;
    while pos < s.len {
        let clean = swar::html_escape_scan(s[pos..]);
        if clean > 0 {
            out.append(s[pos..pos + clean]);
            pos += clean;
        }
        if pos < s.len {
            match s[pos] {
                38 => out.append("&amp;"),
                60 => out.append("&lt;"),
                62 => out.append("&gt;"),
                34 => out.append("&quot;"),
                39 => out.append("&#39;"),
                _  => out.push(s[pos]),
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

fn append_hole(out: u8[>..]&, v: const Html&) {
    out.append(v.raw);
}

fn append_hole(out: u8[>..]&, v: const u8[:]) {
    escape(out, v);
}

fn append_hole(out: u8[>..]&, v: const u8[>..]&) {
    escape(out, v);
}

// Numeric and bool values contain no HTML metacharacters: format directly into `out`.
fn append_hole(out: u8[>..]&, v: i64) { format(out, v); }
fn append_hole(out: u8[>..]&, v: u64) { format(out, v); }
fn append_hole(out: u8[>..]&, v: i32) { format(out, v); }
fn append_hole(out: u8[>..]&, v: u32) { format(out, v); }
fn append_hole(out: u8[>..]&, v: f64) { format(out, v); }
fn append_hole(out: u8[>..]&, v: bool) { format(out, v); }

fn append_hole<T>(out: u8[>..]&, v: const T&) {
    var tmp: u8[>..] = [];
    format(tmp, v);
    escape(out, tmp);
}

fn from_interpolation<A>(parts: (const u8[:])[:], args: A) -> Html {
    var out: u8[>..] = [];
    var idx: i64 = 0;
    if parts.len > 0 { out.append(parts[0]); }
    const for <N, F> in fields<A> {
        append_hole(out, args.F);
        idx += 1;
        if idx < parts.len { out.append(parts[idx]); }
    }
    return Html { raw: out };
}
