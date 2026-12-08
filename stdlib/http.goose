// Fourneau-class HTTP/1.1 & HTTP/2 + HPACK codec in pure Goose.
//   - HTTP/1.1 parser accelerated by SSE2 `swar::http_find_crlf` (zero per-header allocs)
//   - HTTP/2 binary framing (RFC 9113), stream & flow-control state machine
//     (verified by `docs/design/http2_conn.tla`), and HPACK static + dynamic table (RFC 7541)
//   - Zero-copy route pattern & percent-decoded query parameter extraction
import std;
import swar;

namespace http;

// ============================================================================
// HTTP/1.1 Zero-Copy Request Parser & Response Writer
// ============================================================================

root struct Req {
    method_off:  i64 = 0, method_len: i64 = 0,
    target_off:  i64 = 0, target_len: i64 = 0,
    path_off:    i64 = 0, path_len:   i64 = 0,
    query_off:   i64 = 0, query_len:  i64 = 0,
    body_off:    i64 = 0, body_len:   i64 = 0,
    content_len: i64 = 0,
    keep_alive:  bool = true,
    hdr_name_off: i64[>..] = [],
    hdr_name_len: i64[>..] = [],
    hdr_val_off:  i64[>..] = [],
    hdr_val_len:  i64[>..] = [],
}

pure fn ascii_lower(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

pure fn eq_ci(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if ascii_lower(a[i]) != ascii_lower(b[i]) { return false; }
    }
    return true;
}

pure fn parse_dec_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var acc: i64 = 0;
    for c in s {
        if c < '0' || c > '9' { return 0, false; }
        acc = acc * 10 + (c - '0');
    }
    return acc, true;
}

fn req_reset(r: Req&) {
    r.method_off = 0; r.method_len = 0;
    r.target_off = 0; r.target_len = 0;
    r.path_off = 0;   r.path_len = 0;
    r.query_off = 0;  r.query_len = 0;
    r.body_off = 0;   r.body_len = 0;
    r.content_len = 0;
    r.keep_alive = true;
    r.hdr_name_off.clear();
    r.hdr_name_len.clear();
    r.hdr_val_off.clear();
    r.hdr_val_len.clear();
}

// Parses one HTTP/1.1 request from `raw`.
// Returns >0 (total bytes consumed including body), 0 if incomplete, -1 if malformed.
fn parse_request(raw: const u8[:], r: Req&) -> i64 {
    req_reset(r);
    let eol0 = swar::http_find_crlf(raw);
    if eol0 < 0 { return 0; }
    // Request line: METHOD SP TARGET SP HTTP/1.x
    var sp1: i64 = -1;
    var sp2: i64 = -1;
    for i in 0..eol0 {
        if raw[i] == ' ' {
            if sp1 < 0 { sp1 = i; } else if sp2 < 0 { sp2 = i; break; }
        }
    }
    if sp1 <= 0 || sp2 <= sp1 + 1 || sp2 + 8 > eol0 { return -1; }
    r.method_off = 0;
    r.method_len = sp1;
    r.target_off = sp1 + 1;
    r.target_len = sp2 - (sp1 + 1);

    // Split target into path and optional ?query
    var qpos: i64 = -1;
    for i in r.target_off..r.target_off + r.target_len {
        if raw[i] == '?' { qpos = i; break; }
    }
    if qpos >= 0 {
        r.path_off = r.target_off;
        r.path_len = qpos - r.target_off;
        r.query_off = qpos + 1;
        r.query_len = r.target_off + r.target_len - (qpos + 1);
    } else {
        r.path_off = r.target_off;
        r.path_len = r.target_len;
        r.query_off = 0;
        r.query_len = 0;
    }

    // HTTP/1.0 defaults to close unless Connection: keep-alive; HTTP/1.1 defaults to keep-alive.
    r.keep_alive = !(raw[sp2 + 1..eol0] == "HTTP/1.0");

    var saw_cl = false;
    var pos = eol0 + 2;
    loop {
        if pos >= raw.len { return 0; }
        let rel = swar::http_find_crlf(raw[pos..]);
        if rel < 0 { return 0; }
        if rel == 0 {
            pos += 2;
            break;
        }
        let line_end = pos + rel;
        var colon: i64 = -1;
        for i in pos..line_end {
            if raw[i] == ':' { colon = i; break; }
        }
        if colon <= pos { return -1; }
        let noff = pos;
        let nlen = colon - pos;
        var voff = colon + 1;
        while voff < line_end && (raw[voff] == ' ' || raw[voff] == '\t') { voff += 1; }
        var vend = line_end;
        while vend > voff && (raw[vend - 1] == ' ' || raw[vend - 1] == '\t') { vend -= 1; }
        let vlen = vend - voff;
        r.hdr_name_off.push(noff);
        r.hdr_name_len.push(nlen);
        r.hdr_val_off.push(voff);
        r.hdr_val_len.push(vlen);
        let hname = raw[noff..noff + nlen];
        let hval = raw[voff..voff + vlen];
        if eq_ci(hname, "content-length") {
            if saw_cl { return -1; }   // reject duplicate Content-Length (request smuggling)
            saw_cl = true;
            let cl, ok = parse_dec_i64(hval);
            if !ok || cl < 0 || cl > 67108864 { return -1; }
            r.content_len = cl;
        } else if eq_ci(hname, "connection") {
            if eq_ci(hval, "close") { r.keep_alive = false; }
            else if eq_ci(hval, "keep-alive") { r.keep_alive = true; }
        }
        pos = line_end + 2;
    }
    if pos + r.content_len > raw.len { return 0; }
    r.body_off = pos;
    r.body_len = r.content_len;
    return pos + r.content_len;
}

pure fn req_method(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.method_off..r.method_off + r.method_len] }
pure fn req_path(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.path_off..r.path_off + r.path_len] }
pure fn req_query(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.query_off..r.query_off + r.query_len] }
pure fn req_body(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.body_off..r.body_off + r.body_len] }

pure fn req_header(raw: const u8[:], r: const Req&, name: const u8[:]) -> const u8[:] {
    for i in 0..r.hdr_name_off.len {
        let no = r.hdr_name_off[i];
        let nl = r.hdr_name_len[i];
        if eq_ci(raw[no..no + nl], name) {
            let vo = r.hdr_val_off[i];
            let vl = r.hdr_val_len[i];
            return raw[vo..vo + vl];
        }
    }
    return "";
}

pure fn status_reason(code: i64) -> const u8[:] {
    return match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        _   => "OK",
    };
}

fn write_response(out: u8[>..]&, status: i64, content_type: const u8[:], body: const u8[:], keep_alive: bool = true) {
    format(out, "HTTP/1.1 ", status, " ", status_reason(status),
           "\r\nContent-Type: ", content_type,
           "\r\nContent-Length: ", body.len,
           if keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
    if body.len > 0 { out.append(body); }
}

fn write_sse_headers(out: u8[>..]&) {
    out.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n");
}

fn write_hex_u64(out: u8[>..]&, v: u64) {
    let digits = "0123456789abcdef";
    var tmp: u8[16] = [0; 16];
    var n: i64 = 0;
    var x = v;
    if x == 0 { out.push('0'); return; }
    while x > 0 {
        tmp[n] = digits[(x & 15) as! i64];
        x >>= 4;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        out.push(tmp[n]);
    }
}

fn write_chunk(out: u8[>..]&, data: const u8[:]) {
    if data.len == 0 { return; }
    write_hex_u64(out, data.len as! u64);
    out.append("\r\n");
    out.append(data);
    out.append("\r\n");
}

fn write_chunk_end(out: u8[>..]&) {
    out.append("0\r\n\r\n");
}

// ============================================================================
// URL Percent-Decoding, Query Extraction & Zero-Copy Route Matching
// ============================================================================

pure fn hex_val(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return c - 'a' + 10; }
    if c >= 'A' && c <= 'F' { return c - 'A' + 10; }
    return -1;
}

fn url_decode(s: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == '%' && i + 2 < s.len {
            let hi = hex_val(s[i + 1]);
            let lo = hex_val(s[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as! u8);
                i += 3;
                continue;
            }
        } else if c == '+' {
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(c);
        i += 1;
    }
}

fn query_param(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < query.len {
        var amp = pos;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        var eq = pos;
        while eq < amp && query[eq] != '=' { eq += 1; }
        if query[pos..eq] == key {
            out.clear();
            if eq < amp { url_decode(query[eq + 1..amp], out); }
            return true;
        }
        pos = amp + 1;
    }
    return false;
}

// Matches a route pattern like "/articles/{slug}" or "/api/articles/{slug}/comments"
// against `path`. Writes the single `{param}` capture into `param_out` when present.
fn match_route(pattern: const u8[:], path: const u8[:], param_out: u8[>..]&) -> bool {
    var pi: i64 = 0;
    var si: i64 = 0;
    param_out.clear();
    while pi < pattern.len && si < path.len {
        if pattern[pi] == '{' {
            while pi < pattern.len && pattern[pi] != '}' { pi += 1; }
            if pi >= pattern.len { return false; }
            pi += 1;
            let cap_start = si;
            while si < path.len && path[si] != '/' { si += 1; }
            if si == cap_start { return false; }
            param_out.append(path[cap_start..si]);
        } else {
            if pattern[pi] != path[si] { return false; }
            pi += 1;
            si += 1;
        }
    }
    return pi == pattern.len && si == path.len;
}

// ============================================================================
// HTTP/2 Framing (RFC 9113), HPACK (RFC 7541) & Flow-Control State Machine
// ============================================================================

const H2_PREFACE: const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const H2_DATA:          u8 = 0;
const H2_HEADERS:       u8 = 1;
const H2_RST_STREAM:    u8 = 3;
const H2_SETTINGS:      u8 = 4;
const H2_PING:          u8 = 6;
const H2_GOAWAY:        u8 = 7;
const H2_WINDOW_UPDATE: u8 = 8;

const H2_FLAG_END_STREAM:  u8 = 1;
const H2_FLAG_ACK:         u8 = 1;
const H2_FLAG_END_HEADERS: u8 = 4;

const H2_INIT_WIN: i64 = 65535;
const H2_MAX_WIN:  i64 = 2147483647;

struct H2FrameHeader {
    length:    i64 = 0,
    ftype:     u8  = 0,
    flags:     u8  = 0,
    stream_id: u32 = 0,
}

// Parses one HTTP/2 frame header at `buf[off..]`.
// Returns total frame bytes (9 + length) if complete, 0 if incomplete, -1 if invalid.
fn h2_read_frame(buf: const u8[:], off: i64, hdr: H2FrameHeader&) -> i64 {
    if off + 9 > buf.len { return 0; }
    let len: i64 = ((buf[off] as i64) << 16) | ((buf[off + 1] as i64) << 8) | buf[off + 2];
    if len > 16777215 { return -1; }
    if off + 9 + len > buf.len { return 0; }
    hdr.length = len;
    hdr.ftype = buf[off + 3];
    hdr.flags = buf[off + 4];
    hdr.stream_id = (((buf[off + 5] & 127) as u32) << 24)
                  | ((buf[off + 6] as u32) << 16)
                  | ((buf[off + 7] as u32) << 8)
                  | buf[off + 8];
    return 9 + len;
}

fn h2_write_frame(out: u8[>..]&, ftype: u8, flags: u8, stream_id: u32, payload: const u8[:]) {
    let n = payload.len;
    out.push(((n >> 16) & 255) as! u8);
    out.push(((n >> 8) & 255) as! u8);
    out.push((n & 255) as! u8);
    out.push(ftype);
    out.push(flags);
    let sid = stream_id & 2147483647;
    out.push(((sid >> 24) & 255) as! u8);
    out.push(((sid >> 16) & 255) as! u8);
    out.push(((sid >> 8) & 255) as! u8);
    out.push((sid & 255) as! u8);
    if n > 0 { out.append(payload); }
}

fn h2_write_settings_ack(out: u8[>..]&) {
    h2_write_frame(out, H2_SETTINGS, H2_FLAG_ACK, 0, "");
}

fn h2_write_window_update(out: u8[>..]&, stream_id: u32, inc: u32) {
    var p: u8[4] = [0; 4];
    let v = inc & 2147483647;
    p[0] = ((v >> 24) & 255) as! u8;
    p[1] = ((v >> 16) & 255) as! u8;
    p[2] = ((v >> 8) & 255) as! u8;
    p[3] = (v & 255) as! u8;
    h2_write_frame(out, H2_WINDOW_UPDATE, 0, stream_id, p[..]);
}

// ---- HPACK (RFC 7541) Static + Dynamic Table Codec ----

fn hpack_encode_int(out: u8[>..]&, val: i64, prefix_bits: i64, prefix_mask: u8) {
    let max_p: i64 = (1 << prefix_bits) - 1;
    if val < max_p {
        out.push(prefix_mask | (val as! u8));
        return;
    }
    out.push(prefix_mask | (max_p as! u8));
    var rem = val - max_p;
    while rem >= 128 {
        out.push(((rem & 127) | 128) as! u8);
        rem >>= 7;
    }
    out.push(rem as! u8);
}

fn hpack_decode_int(buf: const u8[:], pos: i64&, prefix_bits: i64) -> i64, bool {
    if pos >= buf.len { return 0, false; }
    let max_p: i64 = (1 << prefix_bits) - 1;
    var val: i64 = buf[pos] & max_p;
    pos += 1;
    if val < max_p { return val, true; }
    var shift: i64 = 0;
    loop {
        if pos >= buf.len || shift > 28 { return 0, false; }
        let b = buf[pos] as i64;
        pos += 1;
        val += (b & 127) << shift;
        if (b & 128) == 0 { return val, true; }
        shift += 7;
    }
}

fn hpack_encode_str(out: u8[>..]&, s: const u8[:]) {
    hpack_encode_int(out, s.len, 7, 0);
    out.append(s);
}

fn hpack_decode_str(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    if pos >= buf.len { return false; }
    let huffman = (buf[pos] & 128) != 0;
    let n, ok = hpack_decode_int(buf, pos, 7);
    if !ok || pos + n > buf.len { return false; }
    if huffman { return false; }   // raw literal path (RFC 7541 §5.2)
    out.clear();
    out.append(buf[pos..pos + n]);
    pos += n;
    return true;
}

pure fn hpack_static_entry(idx: i64) -> const u8[:], const u8[:] {
    return match idx {
        1  => ":authority",       // empty val handled below
        2  => ":method",
        3  => ":method",
        4  => ":path",
        5  => ":path",
        6  => ":scheme",
        7  => ":scheme",
        8  => ":status",
        9  => ":status",
        10 => ":status",
        11 => ":status",
        12 => ":status",
        13 => ":status",
        14 => ":status",
        23 => "authorization",
        24 => "cache-control",
        28 => "content-length",
        31 => "content-type",
        38 => "host",
        58 => "user-agent",
        _  => "",
    }, match idx {
        2  => "GET",
        3  => "POST",
        4  => "/",
        5  => "/index.html",
        6  => "http",
        7  => "https",
        8  => "200",
        9  => "204",
        10 => "206",
        11 => "304",
        12 => "400",
        13 => "404",
        14 => "500",
        _  => "",
    };
}

root struct HpackTable {
    max_size: i64 = 4096,
    cur_size: i64 = 0,
    buf:      u8[>..] = [],
    n_off:    i64[>..] = [],
    n_len:    i64[>..] = [],
    v_off:    i64[>..] = [],
    v_len:    i64[>..] = [],
}

fn hpack_dyn_add(t: HpackTable&, name: const u8[:], val: const u8[:]) {
    let esz = name.len + val.len + 32;
    if esz > t.max_size {
        t.cur_size = 0; t.buf.clear();
        t.n_off.clear(); t.n_len.clear(); t.v_off.clear(); t.v_len.clear();
        return;
    }
    let no = t.buf.len; t.buf.append(name);
    let vo = t.buf.len; t.buf.append(val);
    t.n_off.push(no); t.n_len.push(name.len);
    t.v_off.push(vo); t.v_len.push(val.len);
    t.cur_size += esz;
    // Evict oldest entries from front if over max_size.
    var drop: i64 = 0;
    while t.cur_size > t.max_size && drop < t.n_off.len {
        t.cur_size -= (t.n_len[drop] + t.v_len[drop] + 32);
        drop += 1;
    }
    if drop > 0 {
        let keep = t.n_off.len - drop;
        for i in 0..keep {
            t.n_off[i] = t.n_off[i + drop]; t.n_len[i] = t.n_len[i + drop];
            t.v_off[i] = t.v_off[i + drop]; t.v_len[i] = t.v_len[i + drop];
        }
        t.n_off.resize(keep); t.n_len.resize(keep);
        t.v_off.resize(keep); t.v_len.resize(keep);
        if keep == 0 {
            t.buf.clear();
        } else if t.buf.len > t.max_size * 4 {
            // Compact arena so long-lived HTTP/2 connections never leak memory in `buf`.
            var nbuf: u8[>..] = [];
            for i in 0..keep {
                let nno = nbuf.len; nbuf.append(t.buf[t.n_off[i]..t.n_off[i] + t.n_len[i]]);
                let nvo = nbuf.len; nbuf.append(t.buf[t.v_off[i]..t.v_off[i] + t.v_len[i]]);
                t.n_off[i] = nno; t.v_off[i] = nvo;
            }
            t.buf.clear();
            t.buf.append(nbuf);
        }
    }
}

fn hpack_lookup(t: const HpackTable&, idx: i64, name_out: u8[>..]&, val_out: u8[>..]&) -> bool {
    name_out.clear();
    val_out.clear();
    if idx <= 0 { return false; }
    if idx <= 61 {
        let n, v = hpack_static_entry(idx);
        if n.len == 0 { return false; }
        name_out.append(n);
        val_out.append(v);
        return true;
    }
    let dyn_i = idx - 62;
    if dyn_i >= t.n_off.len { return false; }
    // Dynamic table is indexed newest-first (RFC 7541 §2.3.3).
    let slot = t.n_off.len - 1 - dyn_i;
    name_out.append(t.buf[t.n_off[slot]..t.n_off[slot] + t.n_len[slot]]);
    val_out.append(t.buf[t.v_off[slot]..t.v_off[slot] + t.v_len[slot]]);
    return true;
}

// Encodes a minimal HTTP/2 response header block (`:status`, `content-type`, `content-length`).
fn hpack_encode_response(out: u8[>..]&, status: i64, content_type: const u8[:], content_len: i64) {
    if status == 200 { out.push(0x88); }        // indexed :status 200 (idx 8)
    else if status == 204 { out.push(0x89); }   // indexed :status 204 (idx 9)
    else if status == 404 { out.push(0x8d); }   // indexed :status 404 (idx 13)
    else if status == 500 { out.push(0x8e); }   // indexed :status 500 (idx 14)
    else {
        hpack_encode_int(out, 8, 4, 0);         // literal without indexing, name idx 8 (:status)
        var sbuf: u8[>..] = [];
        format(sbuf, status);
        hpack_encode_str(out, sbuf);
    }
    // content-type (static idx 31)
    hpack_encode_int(out, 31, 4, 0);
    hpack_encode_str(out, content_type);
    // content-length (static idx 28)
    hpack_encode_int(out, 28, 4, 0);
    var lbuf: u8[>..] = [];
    format(lbuf, content_len);
    hpack_encode_str(out, lbuf);
}

// Encodes a minimal HTTP/2 request header block (`:method`, `:path`, `:scheme http`).
fn hpack_encode_request(out: u8[>..]&, method: const u8[:], path: const u8[:]) {
    if method == "GET" { out.push(0x82); }
    else if method == "POST" { out.push(0x83); }
    else {
        hpack_encode_int(out, 2, 4, 0);
        hpack_encode_str(out, method);
    }
    if path == "/" { out.push(0x84); }
    else {
        hpack_encode_int(out, 4, 4, 0);
        hpack_encode_str(out, path);
    }
    out.push(0x86); // :scheme http
}

// Decodes an HPACK header block into parallel `(names, vals)` byte buffers with offsets.
fn hpack_decode_block(t: HpackTable&, blk: const u8[:],
                      out_buf: u8[>..]&, n_off: i64[>..]&, n_len: i64[>..]&,
                      v_off: i64[>..]&, v_len: i64[>..]&) -> bool {
    var pos: i64 = 0;
    var name: u8[>..] = [];
    var val: u8[>..] = [];
    while pos < blk.len {
        let b = blk[pos];
        if (b & 128) != 0 {
            // Indexed Header Field (RFC 7541 §6.1)
            let idx, ok = hpack_decode_int(blk, pos, 7);
            if !ok || !hpack_lookup(t, idx, name, val) { return false; }
        } else if (b & 64) != 0 {
            // Literal Header Field with Incremental Indexing (§6.2.1)
            let idx, ok = hpack_decode_int(blk, pos, 6);
            if !ok { return false; }
            if idx > 0 {
                var dummy: u8[>..] = [];
                if !hpack_lookup(t, idx, name, dummy) { return false; }
            } else {
                if !hpack_decode_str(blk, pos, name) { return false; }
            }
            if !hpack_decode_str(blk, pos, val) { return false; }
            hpack_dyn_add(t, name, val);
        } else if (b & 32) != 0 {
            // Dynamic Table Size Update (§6.3)
            let ns, ok = hpack_decode_int(blk, pos, 5);
            if !ok { return false; }
            t.max_size = ns;
            continue;
        } else {
            // Literal without / never indexing (§6.2.2 / §6.2.3)
            let idx, ok = hpack_decode_int(blk, pos, 4);
            if !ok { return false; }
            if idx > 0 {
                var dummy: u8[>..] = [];
                if !hpack_lookup(t, idx, name, dummy) { return false; }
            } else {
                if !hpack_decode_str(blk, pos, name) { return false; }
            }
            if !hpack_decode_str(blk, pos, val) { return false; }
        }
        let no = out_buf.len; out_buf.append(name);
        let vo = out_buf.len; out_buf.append(val);
        n_off.push(no); n_len.push(name.len);
        v_off.push(vo); v_len.push(val.len);
    }
    return true;
}

// ---- HTTP/2 Connection & Stream Flow-Control State Machine (`docs/design/http2_conn.tla`) ----

const H2S_IDLE:        i64 = 0;
const H2S_OPEN:        i64 = 1;
const H2S_HALF_CLOSED: i64 = 2;
const H2S_CLOSED:      i64 = 3;

root struct H2Conn {
    conn_win:  i64 = 65535,
    last_id:   u32 = 0,
    goaway:    bool = false,
    s_id:      u32[>..] = [],
    s_state:   i64[>..] = [],
    s_win:     i64[>..] = [],
}

fn h2_find_stream(c: const H2Conn&, sid: u32) -> i64 {
    for i in 0..c.s_id.len {
        if c.s_id[i] == sid { return i; }
    }
    return -1;
}

// Enforces `docs/design/http2_conn.tla`: strictly increasing odd stream IDs, never after GOAWAY.
fn h2_open_stream(c: H2Conn&, sid: u32, end_stream: bool) -> bool {
    if c.goaway || sid == 0 || (sid & 1) == 0 || sid <= c.last_id { return false; }
    c.last_id = sid;
    c.s_id.push(sid);
    c.s_state.push(if end_stream { H2S_HALF_CLOSED } else { H2S_OPEN });
    c.s_win.push(H2_INIT_WIN);
    return true;
}

fn h2_consume_send_window(c: H2Conn&, sid: u32, bytes: i64) -> bool {
    if bytes < 0 || c.conn_win < bytes { return false; }
    let idx = h2_find_stream(c, sid);
    if idx < 0 { return false; }
    let st = c.s_state[idx];
    if st != H2S_OPEN && st != H2S_HALF_CLOSED { return false; }
    if c.s_win[idx] < bytes { return false; }
    c.conn_win -= bytes;
    c.s_win[idx] -= bytes;
    return true;
}

fn h2_apply_window_update(c: H2Conn&, sid: u32, inc: i64) -> bool {
    if inc <= 0 { return false; }
    if sid == 0 {
        if c.conn_win + inc > H2_MAX_WIN { return false; }
        c.conn_win += inc;
        return true;
    }
    let idx = h2_find_stream(c, sid);
    if idx < 0 { return false; }
    if c.s_win[idx] + inc > H2_MAX_WIN { return false; }
    c.s_win[idx] += inc;
    return true;
}

fn h2_close_stream(c: H2Conn&, sid: u32) {
    let idx = h2_find_stream(c, sid);
    if idx >= 0 { c.s_state[idx] = H2S_CLOSED; }
}

fn h2_send_goaway(c: H2Conn&) {
    c.goaway = true;
}
