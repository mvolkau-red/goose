// General comptime string & route dispatcher (`stdlib/dispatch.goose`, `#insert #run`).
// Compiles any static table of `(key, body)` pairs into an O(1) length-switched `match`
// using `load_le64`/`load_le32` word comparisons, plus zero-alloc `:param` route matching.
// Dogfooded by `stdlib/platform/web.goose` (`__web_dispatch`) and CLI/protocol routers.
import std;

namespace dispatch;

struct Case {
    key:  u8[],
    body: u8[],
}

struct RouteSpec {
    method: u8[],
    path:   u8[],
    body:   u8[],
}

pure fn hex_digit(v: u64) -> u8 {
    let d = v & 15;
    return (if d < 10 { '0' + d } else { 'a' + (d - 10) }) as! u8;
}

fn append_hex64(out: u8[>..]&, v: u64) {
    out.append("0x");
    var started = false;
    var sh: i64 = 60;
    while sh >= 0 {
        let nib = (v >> (sh as! u64)) & 15;
        if nib != 0 || started || sh == 0 {
            out.push(hex_digit(nib));
            started = true;
        }
        sh -= 4;
    }
}

pure fn is_ascii_alpha(b: u8) -> bool = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z');

// Emits a minimal word-compare boolean expression checking `var_name == key` given `var_name.len == key.len`.
fn emit_word_eq(out: u8[>..]&, var_name: const u8[:], key: const u8[:], ci: bool) {
    if key.len == 0 {
        out.append("true");
        return;
    }
    var off: i64 = 0;
    var first = true;
    while off < key.len {
        let rem = key.len - off;
        if !first { out.append(" && "); }
        first = false;
        if rem >= 8 {
            var w: u64 = 0;
            var m: u64 = 0;
            for k in 0..8 {
                var b = key[off + k];
                if ci && is_ascii_alpha(b) {
                    b |= 0x20;
                    m |= (0x20 as u64) << ((k * 8) as! u64);
                }
                w |= (b as u64) << ((k * 8) as! u64);
            }
            if m != 0 {
                format(out, "(load_le64(", var_name, ", ", off, ") | ");
                append_hex64(out, m);
                out.append(") == ");
                append_hex64(out, w);
            } else {
                format(out, "load_le64(", var_name, ", ", off, ") == ");
                append_hex64(out, w);
            }
            off += 8;
        } else if rem >= 4 {
            var w: u64 = 0;
            var m: u64 = 0;
            for k in 0..4 {
                var b = key[off + k];
                if ci && is_ascii_alpha(b) {
                    b |= 0x20;
                    m |= (0x20 as u64) << ((k * 8) as! u64);
                }
                w |= (b as u64) << ((k * 8) as! u64);
            }
            if m != 0 {
                format(out, "(load_le32(", var_name, ", ", off, ") | ");
                append_hex64(out, m);
                out.append(") == ");
                append_hex64(out, w);
            } else {
                format(out, "load_le32(", var_name, ", ", off, ") == ");
                append_hex64(out, w);
            }
            off += 4;
        } else {
            let b = key[off];
            if ci && is_ascii_alpha(b) {
                format(out, "(", var_name, "[", off, "] | 0x20) == ", (b | 0x20) as i64);
            } else {
                format(out, var_name, "[", off, "] == ", b as i64);
            }
            off += 1;
        }
    }
}

// Emits an O(1) length-switched `match var_name.len` statement dispatching static string keys.
fn emit_match(var_name: const u8[:], cases: const Case[:], default_body: const u8[:],
                   case_insensitive: bool = false) -> u8[>..] {
    var out: u8[>..] = [];
    if cases.len == 0 {
        format(out, "{ ", default_body, " }\n");
        return out;
    }
    // Collect distinct sorted lengths.
    var lens: i64[>..] = [];
    for c in cases {
        let l = c.key.len;
        var seen = false;
        for x in lens { if x == l { seen = true; break; } }
        if !seen { lens.push(l); }
    }
    // Simple insertion sort (pure fn compatible).
    for i in 1..lens.len {
        let k = lens[i];
        var j = i - 1;
        while j >= 0 && lens[j] > k {
            lens[j + 1] = lens[j];
            j -= 1;
        }
        lens[j + 1] = k;
    }
    format(out, "match ", var_name, ".len {\n");
    for l in lens {
        format(out, "    ", l, " => {\n");
        var first = true;
        for c in cases {
            if c.key.len != l { continue; }
            out.append(if first { "        if " } else { "        else if " });
            first = false;
            emit_word_eq(out, var_name, c.key[..], case_insensitive);
            format(out, " { ", c.body[..], " }\n");
        }
        format(out, "        else { ", default_body, " }\n    },\n");
    }
    format(out, "    _ => { ", default_body, " },\n}\n");
    return out;
}

pure fn find_colon(s: const u8[:]) -> i64 {
    for i in 0..s.len { if s[i] == ':' { return i; } }
    return -1;
}

fn emit_meth_cond(out: u8[>..]&, meth_var: const u8[:], meth: const u8[:]) {
    if meth == "*" { out.append("true"); return; }
    format(out, meth_var, ".len == ", meth.len, " && ");
    emit_word_eq(out, meth_var, meth, false);
}

fn append_escaped_str(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    for i in 0..s.len {
        let b = s[i];
        if b == '\\' { out.append("\\\\"); }
        else if b == '"' { out.append("\\\""); }
        else if b == '\n' { out.append("\\n"); }
        else if b == '\r' { out.append("\\r"); }
        else if b == '\t' { out.append("\\t"); }
        else if b == 0 { out.append("\\0"); }
        else if b == '$' && i + 1 < s.len && s[i + 1] == '{' { out.append("$$"); }
        else { out.push(b); }
    }
    out.push('"');
}

// Emits O(1) length-switched word-compare dispatch for exact routes, falling through to
// zero-alloc `:param` prefix/suffix matching (e.g. `/api/articles/:slug/comments`).
// Extracted parameter slices are passed to `param_setter` (default `"ctx.set_param0"`).
fn emit_route_dispatch(path_var: const u8[:], meth_var: const u8[:],
                       routes: const RouteSpec[:], fallback_body: const u8[:],
                       param_setter: const u8[:] = "ctx.set_param0") -> u8[>..] {
    var out: u8[>..] = [];

    // Build fallback block containing `:param` routes followed by `fallback_body`.
    var fb: u8[>..] = [];
    var first_p = true;
    var exact_count: i64 = 0;
    var lens: i64[>..] = [];
    for rt in routes {
        let p = rt.path[..];
        let cpos = find_colon(p);
        if cpos < 0 {
            exact_count += 1;
            let l = p.len;
            var seen = false;
            for x in lens { if x == l { seen = true; break; } }
            if !seen { lens.push(l); }
        } else {
            var send = cpos + 1;
            while send < p.len && p[send] != '/' { send += 1; }
            assert(send > cpos + 1);
            let pfx = p[0..cpos];
            let sfx = p[send..p.len];
            // shortcut: single `:param` segment per route; upgrade to multi-segment trie if needed.
            assert(find_colon(sfx) < 0);
            fb.append(if first_p { "if " } else { "else if " });
            first_p = false;
            emit_meth_cond(fb, meth_var, rt.method[..]);
            format(fb, " && ", path_var, ".len > ", pfx.len + sfx.len);
            if pfx.len > 0 {
                format(fb, " && ", path_var, "[0..", pfx.len, "] == ");
                append_escaped_str(fb, pfx);
            }
            if sfx.len > 0 {
                format(fb, " && ", path_var, "[", path_var, ".len - ", sfx.len, "..] == ");
                append_escaped_str(fb, sfx);
            }
            // Single-segment guard: captured `:param` contains no '/'.
            format(fb, " && find_byte(", path_var, "[", pfx.len, "..", path_var, ".len - ", sfx.len, "], '/') < 0");
            format(fb, " { ", param_setter, "(", path_var, "[", pfx.len, "..", path_var, ".len - ", sfx.len, "]); ", rt.body[..], " return; }\n");
        }
    }
    if !first_p {
        format(fb, "else { ", fallback_body, " }");
    } else {
        fb.append(fallback_body);
    }

    if exact_count == 0 {
        format(out, fb[..], "\n");
        return out;
    }

    for i in 1..lens.len {
        let k = lens[i];
        var j = i - 1;
        while j >= 0 && lens[j] > k {
            lens[j + 1] = lens[j];
            j -= 1;
        }
        lens[j + 1] = k;
    }

    // Emits early `return;` inside every matched branch so linear values (like `ResponsePort`)
    // remain statically live on the fallthrough path with zero boolean flags.
    format(out, "match ", path_var, ".len {\n");
    for l in lens {
        format(out, "    ", l, " => {\n");
        var first = true;
        for rt in routes {
            if find_colon(rt.path[..]) >= 0 || rt.path.len != l { continue; }
            out.append(if first { "        if " } else { "        else if " });
            first = false;
            emit_word_eq(out, path_var, rt.path[..], false);
            if rt.method[..] != "*" {
                out.append(" && ");
                emit_meth_cond(out, meth_var, rt.method[..]);
            }
            format(out, " { ", rt.body[..], " return; }\n");
        }
        out.append("    },\n");
    }
    out.append("    _ => {},\n}\n");
    format(out, fb[..], "\n");
    return out;
}
