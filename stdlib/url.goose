// Zero-allocation RFC 3986 URL parser & percent-encoding codec.
namespace url;

import std, search;

struct Url {
    scheme:   const u8[:],
    userinfo: const u8[:],
    host:     const u8[:],
    port:     i64, // -1 if omitted
    path:     const u8[:],
    query:    const u8[:],
    fragment: const u8[:],
}

pure fn is_valid_scheme(s: const u8[:]) -> bool {
    if s.len == 0 || !ascii::is_alpha(s[0]) { return false; }
    for b in s[1..] {
        if !ascii::is_alnum(b) && b != '+' && b != '-' && b != '.' { return false; }
    }
    return true;
}

pure fn parse_port(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 5 { return -1, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return -1, false; }
        v = v * 10 + (b - '0');
    }
    if v > 65535 { return -1, false; }
    return v, true;
}

// Parses `s` into borrowed slices (`scheme://[userinfo@]host[:port][/path][?query][#fragment]`).
fn parse(s: const u8[:]) -> Url, bool {
    let empty = s[0..0];
    let bad = Url { scheme: empty, userinfo: empty, host: empty, port: -1, path: empty, query: empty, fragment: empty };
    var pos: i64 = 0;
    var scheme = empty;
    var userinfo = empty;
    var host = empty;
    var port: i64 = -1;
    var fragment = empty;
    var query = empty;

    // Split fragment `#`
    var end = s.len;
    let hash = find_byte(s, '#');
    if hash >= 0 {
        fragment = s[hash + 1..end];
        end = hash;
    }
    // Split query `?`
    let qm = find_byte(s[..end], '?');
    if qm >= 0 {
        query = s[qm + 1..end];
        end = qm;
    }
    // Scheme `scheme://` (only when prefix before `://` is a valid RFC 3986 scheme; reject bare `://`).
    let sep = find(s[..end], "://");
    if sep == 0 { return bad, false; }
    if sep > 0 && is_valid_scheme(s[..sep]) {
        scheme = s[..sep];
        pos = sep + 3;
        let slash = find_byte(s[pos..end], '/');
        let auth_end = if slash < 0 { end } else { pos + slash };
        var auth = s[pos..auth_end];
        let at = rfind_byte(auth, '@');
        if at >= 0 {
            userinfo = auth[..at];
            auth = auth[at + 1..];
        }
        if auth.len > 0 && auth[0] == '[' {
            // IPv6 literal `[::1]:8080`
            let rb = find_byte(auth, ']');
            if rb < 0 { return bad, false; }
            host = auth[1..rb];
            if rb + 1 < auth.len {
                if auth[rb + 1] != ':' { return bad, false; }
                let p, ok = parse_port(auth[rb + 2..]);
                if !ok { return bad, false; }
                port = p;
            }
        } else {
            let colon = find_byte(auth, ':');
            if colon >= 0 {
                host = auth[..colon];
                let p, ok = parse_port(auth[colon + 1..]);
                if !ok { return bad, false; }
                port = p;
            } else {
                host = auth;
            }
        }
        pos = auth_end;
    }
    let path = s[pos..end];
    return Url {
        scheme:   scheme,
        userinfo: userinfo,
        host:     host,
        port:     port,
        path:     path,
        query:    query,
        fragment: fragment,
    }, true;
}

pure fn is_unreserved(b: u8) -> bool {
    return ascii::is_alnum(b) || b == '-' || b == '_' || b == '.' || b == '~';
}

fn encode_component(out: u8[>..]&, s: const u8[:]) {
    let hex = "0123456789ABCDEF";
    var pos: i64 = 0;
    while pos < s.len {
        let clean = search::scan_fast(search::LUT_URL_ENC, s[pos..]);
        if clean > 0 {
            out.append(s[pos..pos + clean]);
            pos += clean;
        }
        if pos < s.len {
            let b = s[pos];
            out.push('%');
            out.push(hex[(b >> 4) as i64]);
            out.push(hex[(b & 15) as i64]);
            pos += 1;
        }
    }
}

fn decode_component(out: u8[>..]&, s: const u8[:]) -> bool {
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        let pct = find_byte(s[i..], '%');
        if pct < 0 {
            out.append(s[i..]);
            return true;
        }
        if pct > 0 { out.append(s[i..i + pct]); }
        i += pct;
        if i + 3 > s.len { out.resize(start, 0); return false; }
        let hi = ascii::hex_value(s[i + 1]);
        let lo = ascii::hex_value(s[i + 2]);
        if hi < 0 || lo < 0 { out.resize(start, 0); return false; }
        out.push(((hi << 4) | lo) as! u8);
        i += 3;
    }
    return true;
}
