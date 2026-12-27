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
    if s.len == 0 || s.len > 5 || s[0] == '0' { return -1, false; }
    var v: i64 = 0;
    for b in s {
        if b < '0' || b > '9' { return -1, false; }
        v = v * 10 + (b - '0');
    }
    if v < 1 || v > 65535 { return -1, false; }
    return v, true;
}

pure fn has_ctrl_or_space(s: const u8[:]) -> bool {
    for b in s {
        if b <= 0x20 || b >= 0x7f { return true; }
    }
    return false;
}

// Parses `s` into borrowed slices (`scheme://[userinfo@]host[:port][/path][?query][#fragment]`).
fn parse(s: const u8[:]) -> Url, bool {
    let empty = s[0..0];
    let bad = Url { scheme: empty, userinfo: empty, host: empty, port: -1, path: empty, query: empty, fragment: empty };
    if has_ctrl_or_space(s) { return bad, false; }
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

// `53B-SEC-DPOP-DSSE`: `ada`-lite strict HTTP/HTTPS URL parser & canonicalizer.
// Rejects control bytes, whitespace, backslashes, `userinfo@`, port `0`, leading-zero ports,
// empty hosts, and non-`http`/`https` schemes; lowercases scheme & host, resolves default
// ports (`80`/`443`), strips `#fragment`, and normalizes empty path -> `"/"`.
fn parse_http(raw: const u8[:], is_https_out: bool&, host_out: u8[>..]&, port_out: i64&,
              path_out: u8[>..]&, query_out: u8[>..]&) -> bool {
    is_https_out = false;
    host_out.clear();
    port_out = 80;
    path_out.clear();
    query_out.clear();
    if raw.len < 8 || has_ctrl_or_space(raw) || find_byte(raw, '\\') >= 0 { return false; }
    var rest_off: i64 = 0;
    if raw.len >= 8 && eq_ignore_ascii_case(raw[..8], "https://") {
        is_https_out = true;
        port_out = 443;
        rest_off = 8;
    } else if raw.len >= 7 && eq_ignore_ascii_case(raw[..7], "http://") {
        is_https_out = false;
        port_out = 80;
        rest_off = 7;
    } else {
        return false;
    }
    let rest = raw[rest_off..];
    var auth_end = rest.len;
    for i in 0..rest.len {
        let c = rest[i];
        if c == '/' || c == '?' || c == '#' { auth_end = i; break; }
        if c == '@' { return false; }
    }
    let auth = rest[..auth_end];
    if auth.len == 0 { return false; }
    var raw_host = auth;
    var is_v6 = false;
    if auth[0] == '[' {
        let rb = find_byte(auth, ']');
        if rb < 3 || rb - 1 > 45 { return false; }
        raw_host = auth[1..rb];
        is_v6 = true;
        if rb + 1 < auth.len {
            if auth[rb + 1] != ':' { return false; }
            let p, pok = parse_port(auth[rb + 2..]);
            if !pok { return false; }
            port_out = p;
        }
    } else {
        let col = find_byte(auth, ':');
        if col >= 0 {
            raw_host = auth[..col];
            let p, pok = parse_port(auth[col + 1..]);
            if !pok { return false; }
            port_out = p;
        }
    }
    if raw_host.len == 0 { return false; }
    if is_v6 {
        if find_byte(raw_host, ':') < 0 { return false; }
        for b in raw_host {
            let ok = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F') || b == ':' || b == '.';
            if !ok { return false; }
            host_out.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b });
        }
    } else {
        for b in raw_host {
            let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-';
            if !ok { return false; }
            host_out.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b });
        }
    }
    // Strip `#fragment`, then split `?query` from `path`.
    let tail0 = if auth_end < rest.len { rest[auth_end..] } else { "" };
    let hpos = find_byte(tail0, '#');
    let tail = if hpos >= 0 { tail0[..hpos] } else { tail0 };
    let qpos = find_byte(tail, '?');
    let p_part = if qpos >= 0 { tail[..qpos] } else { tail };
    if p_part.len == 0 {
        path_out.push('/');
    } else {
        if p_part[0] != '/' { return false; }
        path_out.append(p_part);
    }
    if qpos >= 0 {
        query_out.append(tail[qpos + 1..]);
    }
    return true;
}

// Canonicalizes an HTTP/HTTPS URL into `out` (lowercase scheme & host, default `:80`/`:443`
// omitted, `#fragment` stripped, empty path -> `"/"`). With `include_query == false` (default),
// produces the exact RFC 9449 §4.2 DPoP `htu` canonical URI!
fn normalize_http(raw: const u8[:], out: u8[>..]&, include_query: bool = false) -> bool {
    out.clear();
    var is_https = false;
    var host: u8[>..] = [];
    var port: i64 = 80;
    var path: u8[>..] = [];
    var query: u8[>..] = [];
    if !parse_http(raw, is_https, host, port, path, query) { return false; }
    out.append(if is_https { "https://" } else { "http://" });
    if find_byte(host[..], ':') >= 0 {
        out.push('[');
        out.append(host[..]);
        out.push(']');
    } else {
        out.append(host[..]);
    }
    let def_port = if is_https { 443 } else { 80 };
    if port != def_port {
        out.push(':');
        format(out, port);
    }
    out.append(path[..]);
    if include_query && query.len > 0 {
        out.push('?');
        out.append(query[..]);
    }
    return true;
}
