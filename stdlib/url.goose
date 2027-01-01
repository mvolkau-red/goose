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
        if find_byte(auth, '\\') >= 0 { return bad, false; }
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
    if !is_valid_host_bytes(raw_host, is_v6) { return false; }
    for b in raw_host {
        host_out.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b });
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

// RFC 3986 §5.2.4 `remove_dot_segments`: collapses `.` and `..` path segments into `out` (appending after `out.len`).
fn remove_dot_segments_into(path: const u8[:], out: u8[>..]&) {
    let base_len = out.len;
    var i: i64 = 0;
    var lead_slash = false;
    while lead_slash || i < path.len {
        let vlen = (if lead_slash { 1 } else { 0 }) + (path.len - i);
        let c0 = if lead_slash { '/' as u8 } else { path[i] };
        let c1 = if vlen > 1 { if lead_slash { path[i] } else { path[i + 1] } } else { 0 as u8 };
        let c2 = if vlen > 2 { if lead_slash { path[i + 1] } else { path[i + 2] } } else { 0 as u8 };
        let c3 = if vlen > 3 { if lead_slash { path[i + 2] } else { path[i + 3] } } else { 0 as u8 };
        // Step A: strip leading `../` or `./`
        if !lead_slash {
            if vlen >= 3 && c0 == '.' && c1 == '.' && c2 == '/' { i += 3; continue; }
            if vlen >= 2 && c0 == '.' && c1 == '/' { i += 2; continue; }
        }
        // Step B: replace leading `/./` or `/.` with `/`
        if c0 == '/' && vlen >= 2 && c1 == '.' {
            if vlen >= 3 && c2 == '/' {
                i += if lead_slash { 2 } else { 3 };
                lead_slash = true;
                continue;
            }
            if vlen == 2 {
                i = path.len;
                lead_slash = true;
                continue;
            }
        }
        // Step C: replace leading `/../` or `/..` with `/` and pop last output segment
        if c0 == '/' && vlen >= 3 && c1 == '.' && c2 == '.' {
            if (vlen >= 4 && c3 == '/') || vlen == 3 {
                var cut = out.len;
                while cut > base_len && out[cut - 1] != '/' { cut -= 1; }
                if cut > base_len && out[cut - 1] == '/' { cut -= 1; }
                out.resize(cut, 0);
                if vlen == 3 {
                    i = path.len;
                } else {
                    i += if lead_slash { 3 } else { 4 };
                }
                lead_slash = true;
                continue;
            }
        }
        // Step D: strip bare `.` or `..`
        if !lead_slash && ((vlen == 1 && c0 == '.') || (vlen == 2 && c0 == '.' && c1 == '.')) {
            i = path.len;
            break;
        }
        // Step E: move first path segment (including initial `/` if present) into `out`
        if lead_slash {
            out.push('/');
            lead_slash = false;
        } else if i < path.len && path[i] == '/' {
            out.push('/');
            i += 1;
        }
        while i < path.len && path[i] != '/' {
            out.push(path[i]);
            i += 1;
        }
    }
}

fn remove_dot_segments(path: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    remove_dot_segments_into(path, out);
    return out;
}

// Canonicalizes an HTTP/HTTPS URL into `out` (lowercase scheme & host, default `:80`/`:443`
// omitted, `#fragment` stripped, RFC 3986 §5.2.4 dot-segments removed, empty path -> `"/"`).
// With `include_query == false` (default), produces the exact RFC 9449 §4.2 DPoP `htu` canonical URI!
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
    let p_start = out.len;
    remove_dot_segments_into(path[..], out);
    if out.len == p_start { out.push('/'); }
    if include_query && query.len > 0 {
        out.push('?');
        out.append(query[..]);
    }
    return true;
}

// ============================================================================
// Canonical URL / Authority Validators (`53C-WEB-PE-HYGIENE-V2`)
// Single source of truth shared across `html`, `oidc`, `cap`, and `secret`.
// ============================================================================

// Strict URL allowlist for HTML `href`/`src`/`action`/`formaction` attributes (`https://`, `http://`, `/`, `#`, relative path).
// Rejects `javascript:`, `vbscript:`, `data:`, protocol-relative `//`, backslash `\\` / `/\`, and control bytes.
pure fn safe_web_url(raw_u: const u8[:]) -> const u8[:] {
    let s = trim(raw_u);
    if s.len == 0 { return "#"; }
    for b in s {
        if b < 0x20 || b == 0x7F { return "#"; }
    }
    if s[0] == '#' { return s; }
    if s[0] == '\\' { return "#"; }
    if s[0] == '/' {
        if s.len >= 2 && (s[1] == '/' || s[1] == '\\') { return "#"; }
        return s;
    }
    if s.len >= 8 && eq_ignore_ascii_case(s[0..8], "https://") { return s; }
    if s.len >= 7 && eq_ignore_ascii_case(s[0..7], "http://") { return s; }
    for b in s {
        if b == ':' || b == '\\' { return "#"; }
        if b == '/' || b == '?' || b == '#' { return s; }
    }
    return s;
}

// Strict loopback-HTTP validator: requires exact `http://127.0.0.1:<1..65535>`,
// `http://localhost:<1..65535>`, or `http://[::1]:<1..65535>` followed ONLY by end-of-string, `/`, or `?`.
pure fn is_loopback_http(u: const u8[:]) -> bool {
    var p: i64 = 0;
    if starts_with(u, "http://127.0.0.1:") { p = 17; }
    else if starts_with(u, "http://localhost:") { p = 17; }
    else if starts_with(u, "http://[::1]:") { p = 13; }
    else { return false; }
    var pe = p;
    while pe < u.len && u[pe] >= '0' && u[pe] <= '9' { pe += 1; }
    let _, ok_p = parse_port(u[p..pe]);
    if !ok_p { return false; }
    if pe < u.len && u[pe] != '/' && u[pe] != '?' { return false; }
    for i in pe..u.len {
        let c = u[i];
        if c <= 0x20 || c >= 0x7f || c == '#' || c == '\\' { return false; }
    }
    return true;
}

// Strict RFC 4291 / RFC 3986 IPv6 literal validator (1-4 hex digits/group, <=1 `::`, canonical IPv4 tail).
pure fn is_valid_ipv6(s: const u8[:]) -> bool {
    if s.len < 2 || s.len > 45 { return false; }
    var groups: i64 = 0;
    var has_dc = false;
    var i: i64 = 0;
    if s[0] == ':' {
        if s.len < 2 || s[1] != ':' { return false; }
        has_dc = true;
        i = 2;
        if i == s.len { return true; } // `::`
    }
    while i < s.len {
        // Check if remaining suffix is an embedded canonical IPv4 tail (`::ffff:127.0.0.1`).
        let dot = find_byte(s[i..], '.');
        let col = find_byte(s[i..], ':');
        if dot >= 0 && (col < 0 || dot < col) {
            if !is_canonical_ipv4(s[i..]) { return false; }
            groups += 2;
            i = s.len;
            break;
        }
        let gstart = i;
        while i < s.len && s[i] != ':' {
            let b = s[i];
            let hx = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
            if !hx { return false; }
            i += 1;
        }
        let glen = i - gstart;
        if glen < 1 || glen > 4 { return false; }
        groups += 1;
        if groups > 8 { return false; }
        if i < s.len {
            i += 1; // consume ':'
            if i == s.len { return false; } // trailing single ':'
            if s[i] == ':' {
                if has_dc { return false; }
                has_dc = true;
                i += 1;
                if i == s.len { break; } // trailing `::`
                if s[i] == ':' { return false; } // `:::`
            }
        }
    }
    return if has_dc { groups <= 7 } else { groups == 8 };
}

// Strict canonical 4-octet decimal IPv4 (`0..255` each, no leading zeros except `"0"`, no trailing dot).
pure fn is_canonical_ipv4(s: const u8[:]) -> bool {
    var parts: i64 = 0;
    var i: i64 = 0;
    while i < s.len {
        if parts >= 4 { return false; }
        let start = i;
        var val: i64 = 0;
        while i < s.len && s[i] != '.' {
            let b = s[i];
            if b < '0' || b > '9' { return false; }
            val = val * 10 + (b - '0');
            i += 1;
            if i - start > 3 || val > 255 { return false; }
        }
        let dlen = i - start;
        if dlen == 0 || (dlen > 1 && s[start] == '0') { return false; }
        parts += 1;
        if i < s.len {
            i += 1; // skip '.'
            if i == s.len { return false; } // trailing dot forbidden on IPv4
        }
    }
    return parts == 4;
}

pure fn is_valid_host_bytes(s: const u8[:], is_v6: bool) -> bool {
    if s.len == 0 { return false; }
    if is_v6 {
        return is_valid_ipv6(s);
    }
    if s[0] == '.' { return false; }
    let had_trail = s[s.len - 1] == '.';
    let chk = if had_trail { s[..s.len - 1] } else { s };
    if chk.len == 0 || chk.len > 253 { return false; }
    var label_len: i64 = 0;
    var prev_hyphen = false;
    for b in chk {
        if b == '.' {
            if label_len == 0 || prev_hyphen { return false; }
            label_len = 0;
            prev_hyphen = false;
        } else if b == '-' {
            if label_len == 0 { return false; }
            label_len += 1;
            if label_len > 63 { return false; }
            prev_hyphen = true;
        } else {
            let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9');
            if !ok { return false; }
            label_len += 1;
            if label_len > 63 { return false; }
            prev_hyphen = false;
        }
    }
    if label_len == 0 || prev_hyphen { return false; }
    // WHATWG / RFC 3986 / curl "ends in a number" rule: reject octal/hex/all-numeric/shorthand IPv4!
    let last_dot = rfind_byte(chk, '.');
    let last_lbl = if last_dot < 0 { chk } else { chk[last_dot + 1..] };
    var all_digits = last_lbl.len > 0;
    for b in last_lbl {
        if b < '0' || b > '9' { all_digits = false; break; }
    }
    var is_hex_num = last_lbl.len >= 2 && last_lbl[0] == '0' && (last_lbl[1] == 'x' || last_lbl[1] == 'X');
    if is_hex_num {
        for j in 2..last_lbl.len {
            let b = last_lbl[j];
            let hx = (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F');
            if !hx { is_hex_num = false; break; }
        }
    }
    if all_digits || is_hex_num {
        return !had_trail && is_canonical_ipv4(chk);
    }
    return true;
}

// Canonical authority parser (`host`, `host:port`, `[ipv6]`, `[ipv6]:port`, bare IPv6).
// Rejects control bytes, spaces, `@`, `\`, `?`, `#`, and `/` (unless `allow_path` is true).
fn parse_authority(raw: const u8[:], allow_path: bool, host_out: u8[>..]&, port_out: i64&) -> bool {
    host_out.clear();
    port_out = -1;
    if raw.len == 0 || has_ctrl_or_space(raw) { return false; }
    var auth_end = raw.len;
    for i in 0..raw.len {
        let c = raw[i];
        if c == '@' || c == '\\' || c == '?' || c == '#' { return false; }
        if c == '/' {
            if !allow_path { return false; }
            auth_end = i;
            break;
        }
    }
    let auth = raw[..auth_end];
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
        let first_col = find_byte(auth, ':');
        let last_col = rfind_byte(auth, ':');
        if first_col >= 0 && first_col != last_col {
            // Bare IPv6 literal (`::1`, `fe80::1`).
            is_v6 = true;
            raw_host = auth;
        } else if first_col >= 0 {
            raw_host = auth[..first_col];
            let p, pok = parse_port(auth[first_col + 1..]);
            if !pok { return false; }
            port_out = p;
        }
    }
    if !is_valid_host_bytes(raw_host, is_v6) { return false; }
    for b in raw_host {
        host_out.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b });
    }
    return true;
}

// Zero-alloc strict `https://` authority extractor returning exact host & path byte offsets + port (default 443).
fn parse_https_authority(raw: const u8[:], host_start: i64&, host_end: i64&,
                         path_start: i64&, port_out: i64&) -> bool {
    host_start = 0;
    host_end = 0;
    path_start = 0;
    port_out = 443;
    if raw.len < 9 || !starts_with(raw, "https://") || has_ctrl_or_space(raw) { return false; }
    if find_byte(raw, '\\') >= 0 { return false; }
    var auth_end = raw.len;
    for i in 8..raw.len {
        let c = raw[i];
        if c == '/' || c == '?' || c == '#' { auth_end = i; break; }
        if c == '@' { return false; }
    }
    if auth_end <= 8 { return false; }
    path_start = auth_end;
    var is_v6 = false;
    if raw[8] == '[' {
        let rb = find_byte(raw[8..auth_end], ']');
        if rb < 3 || rb - 1 > 45 { return false; }
        host_start = 9;
        host_end = 8 + rb;
        is_v6 = true;
        if host_end + 1 < auth_end {
            if raw[host_end + 1] != ':' { return false; }
            let p, pok = parse_port(raw[host_end + 2..auth_end]);
            if !pok { return false; }
            port_out = p;
        }
    } else {
        let col = find_byte(raw[8..auth_end], ':');
        host_start = 8;
        if col >= 0 {
            host_end = 8 + col;
            let p, pok = parse_port(raw[host_end + 1..auth_end]);
            if !pok { return false; }
            port_out = p;
        } else {
            host_end = auth_end;
        }
    }
    return is_valid_host_bytes(raw[host_start..host_end], is_v6);
}
