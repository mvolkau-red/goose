// Fourneau-class HTTP/1.1 & HTTP/2 + HPACK codec in pure Goose.
//   - HTTP/1.1 parser accelerated by SSE2 `http::find_crlf` (zero per-header allocs)
//   - HTTP/2 binary framing (RFC 9113), stream & flow-control state machine
//     (verified by `docs/design/http2_conn.tla`), and HPACK static + dynamic table (RFC 7541)
//   - Zero-copy route pattern & percent-decoded query parameter extraction
import std;
import search;
import vsimd;

namespace http;

pure extern fn find_crlf(s: const u8[:]) -> i64 ensures result >= -1 && result < s.len && (result < 0 || result + 1 < s.len) = "gs_http_find_crlf";

// Zero-FFI inline fast path for short HTTP lines (< 32 B) and empty header-terminator `\r\n`,
// delegating longer lines to SSE2 `gs_http_find_crlf`.
#inline(always)
pure inline fn find_crlf_fast(s: const u8[:]) -> i64
    ensures result >= -1 && result < s.len && (result < 0 || result + 1 < s.len)
{
    if s.len < 2 { return -1; }
    if s[0] == '\r' && s[1] == '\n' { return 0; }
    let lim = if s.len - 1 < 32 { s.len - 1 } else { 32 };
    for i in 1..lim {
        if s[i] == '\r' && s[i + 1] == '\n' { return i; }
    }
    if lim >= s.len - 1 { return -1; }
    let r = find_crlf(s[lim..]);
    if r < 0 { return -1; }
    return lim + r;
}

// ============================================================================
// HTTP/1.1 Zero-Copy Request Parser & Response Writer
// ============================================================================

// Known standard HTTP/1.1 headers stored in fixed O(1) bitmask + offset slots (Kestrel pattern:
// zero dynamic `r.hdrs.push()` calls on standard requests, 1-instruction `req_has_header` checks).
const KH_HOST:            i64 = 0;
const KH_CONNECTION:      i64 = 1;
const KH_CONTENT_LENGTH:  i64 = 2;
const KH_CONTENT_TYPE:    i64 = 3;
const KH_ACCEPT_ENCODING: i64 = 4;
const KH_COOKIE:          i64 = 5;
const KH_AUTHORIZATION:   i64 = 6;
const KH_IF_NONE_MATCH:   i64 = 7;
const KH_UPGRADE:         i64 = 8;
const KH_SEC_WS_KEY:      i64 = 9;
const KH_ORIGIN:          i64 = 10;
const KH_SEC_FETCH_SITE:  i64 = 11;
const KH_RANGE:           i64 = 12;
const KH_COUNT:           i64 = 13;

// `53A-SEC-P0` (WEB-02): Hard header count & byte caps preventing header-flood DoS!
const MAX_HEADERS:        i64 = 128;
const MAX_HEADER_BYTES:   i64 = 16384;

// O(1) length-switched SWAR word-compare matcher for known HTTP/1.1 headers
// (uses `| 0x20` ASCII lowercase mask for letter words; 0 per-byte loops on hot headers).
#inline(always)
pure inline fn match_known_header(name: const u8[:]) -> i64 {
    return match name.len {
        4 => if (load_le32(name, 0) | 0x20202020) == 0x74736f68 { KH_HOST } else { -1 },
        5 => if (load_le32(name, 0) | 0x20202020) == 0x676e6172 && ((name[4] | 0x20) == 'e') { KH_RANGE } else { -1 },
        6 => if (load_le32(name, 0) | 0x20202020) == 0x6b6f6f63 &&
                 ((name[4] | 0x20) == 'i') && ((name[5] | 0x20) == 'e') { KH_COOKIE }
             else if (load_le32(name, 0) | 0x20202020) == 0x6769726f &&
                 ((name[4] | 0x20) == 'i') && ((name[5] | 0x20) == 'n') { KH_ORIGIN }
             else { -1 },
        7 => if (load_le32(name, 0) | 0x20202020) == 0x72677075 &&
                 ((name[4] | 0x20) == 'a') && ((name[5] | 0x20) == 'd') && ((name[6] | 0x20) == 'e') { KH_UPGRADE } else { -1 },
        10 => if (load_le64(name, 0) | 0x2020202020202020) == 0x697463656e6e6f63 &&
                 ((name[8] | 0x20) == 'o') && ((name[9] | 0x20) == 'n') { KH_CONNECTION } else { -1 },
        12 => if (load_le64(name, 0) | 0x0020202020202020) == 0x2d746e65746e6f63 &&
                 (load_le32(name, 8) | 0x20202020) == 0x65707974 { KH_CONTENT_TYPE } else { -1 },
        13 => if (load_le64(name, 0) | 0x2020202020202020) == 0x7a69726f68747561 &&
                 (load_le32(name, 8) | 0x20202020) == 0x6f697461 && ((name[12] | 0x20) == 'n') { KH_AUTHORIZATION }
              else if eq_ignore_ascii_case(name, "if-none-match") { KH_IF_NONE_MATCH }
              else { -1 },
        14 => if (load_le64(name, 0) | 0x0020202020202020) == 0x2d746e65746e6f63 &&
                 (load_le32(name, 8) | 0x20202020) == 0x676e656c &&
                 ((name[12] | 0x20) == 't') && ((name[13] | 0x20) == 'h') { KH_CONTENT_LENGTH }
              else if eq_ignore_ascii_case(name, "sec-fetch-site") { KH_SEC_FETCH_SITE }
              else { -1 },
        15 => if (load_le64(name, 0) | 0x2000202020202020) == 0x652d747065636361 &&
                 (load_le64(name, 7) | 0x2020202020202020) == 0x676e69646f636e65 { KH_ACCEPT_ENCODING } else { -1 },
        17 => if eq_ignore_ascii_case(name, "sec-websocket-key") { KH_SEC_WS_KEY } else { -1 },
        _ => -1,
    };
}

soa struct ReqHeader {
    name_off: u32,
    name_len: u16,
    val_off:  u32,
    val_len:  u16,
}

root struct Req {
    method_off:   i64            = 0, method_len: i64 = 0,
    target_off:   i64            = 0, target_len: i64 = 0,
    path_off:     i64            = 0, path_len: i64 = 0,
    query_off:    i64            = 0, query_len: i64 = 0,
    body_off:     i64            = 0, body_len: i64 = 0,
    content_len:  i64            = 0,
    kh_mask:      u32            = 0,
    kh_off:       u32[13]        = [0; 13],
    kh_len:       u16[13]        = [0; 13],
    keep_alive:   bool           = true,
    chunked:      bool           = false,
    hdrs:         ReqHeader[>..] = [],
    decoded_body: u8[>..]        = [],
}

// Non-negative decimal parser delegating to `std::parse_uint` (SWAR 8-digit fast path).
pure fn parse_dec_i64(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 18 { return 0, false; }
    let v, ok = parse_uint(s);
    if !ok || v > 9223372036854775807 { return 0, false; }
    return v as! i64, true;
}

// RFC 9110 `Content-Length` parser (`1*DIGIT`): accepts leading zeros (`"00005"` -> 5) and saturates
// huge valid digit strings (e.g. 20-digit CL) above `MAX_BODY_BYTES` so callers distinguish 413 vs 400.
const MAX_BODY_BYTES: i64 = 67108864;

pure fn parse_cl_saturated(s: const u8[:]) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var acc: i64 = 0;
    let sat = MAX_BODY_BYTES + 1;
    for b in s {
        if b < '0' || b > '9' { return 0, false; }
        if acc < sat {
            acc = acc * 10 + (b - '0');
            if acc > sat { acc = sat; }
        }
    }
    return acc, true;
}

// Validates RFC 9110 §5.5 header field value: forbids bare CR, LF, NUL, DEL, and CTLs (`< 0x20` except HTAB).
pure inline fn valid_http_field_val(v: const u8[:]) -> bool {
    for b in v {
        if (b < 0x20 && b != '\t') || b == 0x7F { return false; }
    }
    return true;
}

// Strict RFC 9110 `Host` syntax validation (`LUT_HTTP_HOST` + IPv6 `[...]` + optional `:port <= 65535`).
// Closes CVE-2018-0787 host-injection (`@`, `/`, `\`, whitespace, bad port, empty host).
pure fn valid_http_host(h: const u8[:]) -> bool {
    if h.len == 0 || h.len > 255 { return false; }
    if search::scan_fast(search::LUT_HTTP_HOST, h) != h.len { return false; }
    var port_start: i64 = -1;
    if h[0] == '[' {
        var rb: i64 = -1;
        for i in 1..h.len {
            let b = h[i];
            if b == '[' { return false; }
            if b == ']' { rb = i; break; }
        }
        if rb <= 1 { return false; }
        if rb + 1 < h.len {
            if h[rb + 1] != ':' { return false; }
            port_start = rb + 2;
        }
    } else {
        for i in 0..h.len {
            let b = h[i];
            if b == '[' || b == ']' { return false; }
            if b == ':' {
                if i == 0 || port_start >= 0 { return false; }
                port_start = i + 1;
            }
        }
    }
    if port_start >= 0 {
        let p = h[port_start..];
        if p.len == 0 || p.len > 5 { return false; }
        var pv: i64 = 0;
        for b in p {
            if b < '0' || b > '9' { return false; }
            pv = pv * 10 + (b - '0');
        }
        if pv > 65535 { return false; }
    }
    return true;
}

// Case-insensitive comma-separated token matcher for `Connection:` headers (`keep-alive, close`).
pure fn conn_has_token(val: const u8[:], tok: const u8[:]) -> bool {
    var i: i64 = 0;
    while i < val.len {
        while i < val.len && (val[i] == ' ' || val[i] == '\t' || val[i] == ',') { i += 1; }
        let start = i;
        while i < val.len && val[i] != ',' { i += 1; }
        var end = i;
        while end > start && (val[end - 1] == ' ' || val[end - 1] == '\t') { end -= 1; }
        if end - start == tok.len && eq_ignore_ascii_case(val[start..end], tok) { return true; }
    }
    return false;
}

pure fn has_cr_or_lf(s: const u8[:]) -> bool {
    for b in s {
        if b == '\r' || b == '\n' { return true; }
    }
    return false;
}

const MAX_CHUNK_TRAILERS:     i64 = 64;
const MAX_CHUNK_SIZE_LINE:    i64 = 128;  // 54A-LINEAR-PARSER: pre-CRLF cap kills O(N^2) no-CRLF drip DoS
const MAX_CHUNK_TRAILER_LINE: i64 = 8192;

const CHUNK_ST_SIZE:      u8 = 0;
const CHUNK_ST_DATA:      u8 = 1;
const CHUNK_ST_DATA_CRLF: u8 = 2;
const CHUNK_ST_TRAILERS:  u8 = 3;
const CHUNK_ST_DONE:      u8 = 4;

// Incremental O(N) RFC 9112 §7.1 chunked transfer state (copyable POD; 0 heap allocs).
struct ChunkedState {
    phase:     u8   = CHUNK_ST_SIZE,
    rem:       i64  = 0,
    n_trail:   i64  = 0,
    total_out: i64  = 0,
    hdr_len:   i64  = 0,
    active:    bool = false,
}

// RFC 9112 §7.1 chunk-size line parser. When `strict_req == true`, rejects chunk extensions (`;`) too.
pure fn parse_chunk_size_line(line: const u8[:], strict_req: bool = false) -> i64, bool {
    if line.len == 0 || line.len > MAX_CHUNK_SIZE_LINE || has_cr_or_lf(line) { return 0, false; }
    let semi = find_byte(line, ';');
    if semi >= 0 && strict_req { return 0, false; }
    let sz_raw = if semi >= 0 { line[..semi] } else { line };
    if semi >= 0 && !valid_http_field_val(line[semi + 1..]) { return 0, false; }
    if sz_raw.len == 0 || ascii::hex_value(sz_raw[0]) < 0 { return 0, false; }
    var sz_end = sz_raw.len;
    if semi >= 0 {
        while sz_end > 0 && (sz_raw[sz_end - 1] == ' ' || sz_raw[sz_end - 1] == '\t') { sz_end -= 1; }
    }
    if sz_end == 0 || sz_end > 15 { return 0, false; }
    var sz: i64 = 0;
    for i in 0..sz_end {
        let d = ascii::hex_value(sz_raw[i]);
        if d < 0 { return 0, false; }
        sz = (sz << 4) | d;
    }
    return sz, true;
}

pure fn valid_trailer_line(line: const u8[:]) -> bool {
    if line.len == 0 || line.len > MAX_CHUNK_TRAILER_LINE || line[0] == ' ' || line[0] == '\t' || has_cr_or_lf(line) {
        return false;
    }
    let col = search::scan_fast(search::LUT_HTTP_TCHAR, line);
    if col <= 0 || col >= line.len || line[col] != ':' { return false; }
    return valid_http_field_val(line[col + 1..]);
}

// Incremental O(N) RFC 9112 §7.1 chunked decoder: appends ONLY newly decoded payload bytes to `out`
// (never clears `out`!), caps pre-CRLF chunk-size lines at `<= 128 B` and trailers at `<= 8192 B`.
// Returns `(consumed_bytes, complete, err_code)`.
fn decode_chunked_advance(st: ChunkedState&, raw: const u8[:], max_bytes: i64, out: u8[>..]&,
                          strict_req: bool = false) -> i64, bool, i64 {
    var p: i64 = 0;
    loop {
        if st.phase == CHUNK_ST_DONE { return p, true, 0; }
        if st.phase == CHUNK_ST_SIZE {
            let rem_raw = raw.len - p;
            let scan_lim = if rem_raw > MAX_CHUNK_SIZE_LINE + 2 { p + MAX_CHUNK_SIZE_LINE + 2 } else { raw.len };
            let rel_crlf = find_crlf_fast(raw[p..scan_lim]);
            if rel_crlf < 0 {
                if rem_raw > MAX_CHUNK_SIZE_LINE + 1 ||
                   (rem_raw == MAX_CHUNK_SIZE_LINE + 1 && raw[raw.len - 1] != '\r') {
                    return p, false, PARSE_ERR_BAD_REQ;
                }
                let chk_end = if raw.len > p && scan_lim == raw.len && raw[raw.len - 1] == '\r' { scan_lim - 1 } else { scan_lim };
                if has_cr_or_lf(raw[p..chk_end]) { return p, false, PARSE_ERR_BAD_REQ; }
                return p, false, 0;
            }
            if rel_crlf > MAX_CHUNK_SIZE_LINE { return p, false, PARSE_ERR_BAD_REQ; }
            let sz, ok_sz = parse_chunk_size_line(raw[p..p + rel_crlf], strict_req);
            if !ok_sz { return p, false, PARSE_ERR_BAD_REQ; }
            p += rel_crlf + 2;
            if sz == 0 {
                st.phase = CHUNK_ST_TRAILERS;
                continue;
            }
            if sz > max_bytes || st.total_out > max_bytes - sz {
                return p, false, PARSE_ERR_TOO_LARGE_BODY;
            }
            st.rem = sz;
            st.phase = CHUNK_ST_DATA;
        }
        if st.phase == CHUNK_ST_DATA {
            let avail = raw.len - p;
            if avail <= 0 { return p, false, 0; }
            let take = if avail < st.rem { avail } else { st.rem };
            out.append(raw[p..p + take]);
            p += take;
            st.rem -= take;
            st.total_out += take;
            if st.rem > 0 { return p, false, 0; }
            st.phase = CHUNK_ST_DATA_CRLF;
        }
        if st.phase == CHUNK_ST_DATA_CRLF {
            if raw.len - p < 2 {
                if raw.len - p == 1 && raw[p] != '\r' { return p, false, PARSE_ERR_BAD_REQ; }
                return p, false, 0;
            }
            if raw[p] != '\r' || raw[p + 1] != '\n' { return p, false, PARSE_ERR_BAD_REQ; }
            p += 2;
            st.phase = CHUNK_ST_SIZE;
            continue;
        }
        // `CHUNK_ST_TRAILERS`
        if p >= raw.len { return p, false, 0; }
        if p + 1 < raw.len && raw[p] == '\r' && raw[p + 1] == '\n' {
            st.phase = CHUNK_ST_DONE;
            return p + 2, true, 0;
        }
        if strict_req {
            if p + 1 == raw.len && raw[p] == '\r' { return p, false, 0; }
            return p, false, PARSE_ERR_BAD_REQ;
        }
        let rem_t = raw.len - p;
        let t_lim = if rem_t > MAX_CHUNK_TRAILER_LINE + 2 { p + MAX_CHUNK_TRAILER_LINE + 2 } else { raw.len };
        let t_rel = find_crlf_fast(raw[p..t_lim]);
        if t_rel < 0 {
            if rem_t > MAX_CHUNK_TRAILER_LINE + 1 ||
               (rem_t == MAX_CHUNK_TRAILER_LINE + 1 && raw[raw.len - 1] != '\r') {
                return p, false, PARSE_ERR_BAD_REQ;
            }
            let chk_t = if raw.len > p && t_lim == raw.len && raw[raw.len - 1] == '\r' { t_lim - 1 } else { t_lim };
            if has_cr_or_lf(raw[p..chk_t]) { return p, false, PARSE_ERR_BAD_REQ; }
            return p, false, 0;
        }
        if t_rel > MAX_CHUNK_TRAILER_LINE { return p, false, PARSE_ERR_BAD_REQ; }
        st.n_trail += 1;
        if st.n_trail > MAX_CHUNK_TRAILERS || !valid_trailer_line(raw[p..p + t_rel]) {
            return p, false, PARSE_ERR_BAD_REQ;
        }
        p += t_rel + 2;
    }
}

// Shared RFC 9112 §7.1 one-shot chunked transfer decoder (delegates to `decode_chunked_advance`).
// Returns `(consumed_bytes, complete, err_code)`: `err_code == 0` ok (`complete == false` means need more bytes),
// `PARSE_ERR_BAD_REQ` (-400) on malformed chunk/ext/trailer/bare-LF/>128B size line, `PARSE_ERR_TOO_LARGE_BODY` (-413) on > `max_bytes`.
fn decode_chunked_consumed(raw: const u8[:], max_bytes: i64, out: u8[>..]&,
                           strict_req: bool = false) -> i64, bool, i64 {
    out.clear();
    var st = ChunkedState {};
    return decode_chunked_advance(st, raw, max_bytes, out, strict_req);
}

fn req_reset(r: Req&) {
    r.method_off = 0; r.method_len = 0;
    r.target_off = 0; r.target_len = 0;
    r.path_off = 0;   r.path_len = 0;
    r.query_off = 0;  r.query_len = 0;
    r.body_off = 0;   r.body_len = 0;
    r.content_len = 0;
    r.kh_mask = 0;
    r.keep_alive = true;
    r.chunked = false;
    if r.hdrs.len > 0 { r.hdrs.clear(); }
    if r.decoded_body.len > 0 { r.decoded_body.clear(); }
}

const PARSE_ERR_BAD_REQ:        i64 = -400;
const PARSE_ERR_TOO_LARGE_BODY: i64 = -413;
const PARSE_ERR_TOO_LARGE_HDR:  i64 = -431;
const PARSE_ERR_NOT_IMPL:       i64 = -501;
const PARSE_ERR_BAD_VER:        i64 = -505;

// Shared single-pass HTTP/1.1 request-line + header parser.
// Returns `(body_pos, saw_te)`: `body_pos > 0` complete headers, `0` incomplete, `< 0` `PARSE_ERR_*`.
#hot
inline fn parse_request_head(raw: const u8[:], r: Req&) -> i64, bool {
    req_reset(r);
    let eol0 = find_crlf_fast(raw);
    if eol0 < 0 {
        if find_byte(raw, '\n') >= 0 { return PARSE_ERR_BAD_REQ, false; }
        return (if raw.len > MAX_HEADER_BYTES { PARSE_ERR_TOO_LARGE_HDR } else { 0 }), false;
    }
    if eol0 > MAX_HEADER_BYTES { return PARSE_ERR_TOO_LARGE_HDR, false; }
    // Fast 4-byte `load_le32` HTTP method dispatch ("GET ", "POST", "PUT ").
    var sp1: i64 = -1;
    var sp2: i64 = -1;
    var fast_method = false;
    if eol0 >= 12 {
        let m4 = load_le32(raw, 0);
        if m4 == 0x20544547 || m4 == 0x20545550 { sp1 = 3; fast_method = true; }
        else if m4 == 0x54534F50 && raw[4] == ' ' { sp1 = 4; fast_method = true; }
    }
    if !fast_method {
        let r1 = find_byte(raw[0..eol0], ' ');
        if r1 <= 0 { return PARSE_ERR_BAD_REQ, false; }
        sp1 = r1;
        // Validate fallback method bytes against RFC 9110 tchar LUT.
        for mi in 0..sp1 {
            if search::lut_has(search::LUT_HTTP_TCHAR, raw[mi]) { return PARSE_ERR_BAD_REQ, false; }
        }
    }
    // Single-pass inline target scan finding `' '` (end of target) & `'?'` (query start) while rejecting
    // bare CR/LF/NUL/CTL and non-ASCII bytes (`<= 0x20 || >= 0x7F`).
    var qpos: i64 = -1;
    if sp1 + 1 < eol0 {
        var ti = sp1 + 1;
        while ti < eol0 {
            let b = raw[ti];
            if b == ' ' { sp2 = ti; break; }
            if b <= 0x20 || b >= 0x7F { return PARSE_ERR_BAD_REQ, false; }
            if b == '?' && qpos < 0 { qpos = ti; }
            ti += 1;
        }
    }
    if sp1 <= 0 || sp2 <= sp1 + 1 || sp2 + 9 != eol0 { return PARSE_ERR_BAD_REQ, false; }
    r.method_off = 0;
    r.method_len = sp1;
    r.target_off = sp1 + 1;
    r.target_len = sp2 - (sp1 + 1);
    // Validate origin-form target (`/...`), or asterisk-form `*` for `OPTIONS`.
    let t0 = raw[r.target_off];
    if t0 != '/' {
        if !(t0 == '*' && r.target_len == 1 && sp1 == 7 && raw[0..7] == "OPTIONS") {
            return PARSE_ERR_BAD_REQ, false;
        }
    }

    // Split target into path and optional ?query
    if qpos >= 0 {
        r.path_off = r.target_off;
        r.path_len = qpos - r.target_off;
        r.query_off = qpos + 1;
        r.query_len = sp2 - (qpos + 1);
    } else {
        r.path_off = r.target_off;
        r.path_len = r.target_len;
        r.query_off = 0;
        r.query_len = 0;
    }

    // Strict RFC 9112 HTTP version validation via single 8-byte LE64 compare ("HTTP/1.1" / "HTTP/1.0").
    let v8 = load_le64(raw, sp2 + 1);
    var is_http11 = false;
    if v8 == 0x312e312f50545448 { r.keep_alive = true; is_http11 = true; }
    else if v8 == 0x302e312f50545448 { r.keep_alive = false; }
    else if raw[sp2 + 1..sp2 + 6] == "HTTP/" { return PARSE_ERR_BAD_VER, false; }
    else { return PARSE_ERR_BAD_REQ, false; }

    var saw_cl = false;
    var saw_te = false;
    var saw_conn_close = false;
    var hdr_count: i64 = 0;
    var pos = eol0 + 2;
    loop {
        if pos > MAX_HEADER_BYTES { return PARSE_ERR_TOO_LARGE_HDR, false; }
        if pos >= raw.len { return 0, false; }
        let rel = find_crlf_fast(raw[pos..]);
        if rel < 0 {
            if find_byte(raw[pos..], '\n') >= 0 { return PARSE_ERR_BAD_REQ, false; }
            return (if raw.len > MAX_HEADER_BYTES { PARSE_ERR_TOO_LARGE_HDR } else { 0 }), false;
        }
        if rel == 0 {
            pos += 2;
            break;
        }
        hdr_count += 1;
        if hdr_count > MAX_HEADERS { return PARSE_ERR_TOO_LARGE_HDR, false; }
        let line_end = pos + rel;
        if line_end > MAX_HEADER_BYTES { return PARSE_ERR_TOO_LARGE_HDR, false; }
        // RFC 9110 §5.6.2 tchar nibble-LUT scan: inline for `<= 24 B` (zero FFI), SIMD beyond.
        // Rejects spaces, CTLs, CR/LF, delimiters, and non-ASCII in header names of ANY length.
        var crel: i64 = -1;
        let scan_lim = if rel < 24 { rel } else { 24 };
        for ci in 0..scan_lim {
            let b = raw[pos + ci];
            if (search::LUT_HTTP_TCHAR.lo[(b & 15) as i64] & search::LUT_HTTP_TCHAR.hi[(b >> 4) as i64]) != 0 {
                crel = ci;
                break;
            }
        }
        if crel < 0 && scan_lim < rel {
            let r2 = search::scan_fast(search::LUT_HTTP_TCHAR, raw[pos + scan_lim..line_end]);
            if scan_lim + r2 < rel { crel = scan_lim + r2; }
        }
        if crel <= 0 || raw[pos + crel] != ':' { return PARSE_ERR_BAD_REQ, false; }
        let colon = pos + crel;
        let noff = pos;
        let nlen = colon - pos;
        var voff = colon + 1;
        while voff < line_end && (raw[voff] == ' ' || raw[voff] == '\t') { voff += 1; }
        var vend = line_end;
        while vend > voff && (raw[vend - 1] == ' ' || raw[vend - 1] == '\t') { vend -= 1; }
        let vlen = vend - voff;
        if nlen > 65535 || vlen > 65535 { return PARSE_ERR_BAD_REQ, false; }
        let hname = raw[noff..noff + nlen];
        let hval = raw[voff..voff + vlen];
        if !valid_http_field_val(hval) { return PARSE_ERR_BAD_REQ, false; }
        let kh = match_known_header(hname);
        if kh >= 0 {
            let kbit = (1 as u32) << (kh as! u32);
            // `53A-SEC-P0` (WEB-02): Reject duplicate security-critical headers (kills H1 first-vs-last smuggling!).
            if (r.kh_mask & kbit) != 0 &&
               (kh == KH_HOST || kh == KH_AUTHORIZATION || kh == KH_ORIGIN ||
                kh == KH_SEC_FETCH_SITE || kh == KH_COOKIE) {
                return PARSE_ERR_BAD_REQ, false;
            }
            if kh == KH_HOST && !valid_http_host(hval) { return PARSE_ERR_BAD_REQ, false; }
            r.kh_mask |= kbit;
            r.kh_off[kh] = voff as! u32;
            r.kh_len[kh] = vlen as! u16;
            if kh == KH_CONTENT_LENGTH {
                if saw_cl || saw_te { return PARSE_ERR_BAD_REQ, false; } // reject dup-CL & CL+TE smuggling (RFC 9112 §6.3)
                saw_cl = true;
                let cl, ok = parse_cl_saturated(hval);
                if !ok || cl < 0 { return PARSE_ERR_BAD_REQ, false; }
                if cl > MAX_BODY_BYTES { return PARSE_ERR_TOO_LARGE_BODY, false; }
                r.content_len = cl;
            } else if kh == KH_CONNECTION {
                if conn_has_token(hval, "close") {
                    saw_conn_close = true;
                    r.keep_alive = false;
                } else if !saw_conn_close && conn_has_token(hval, "keep-alive") {
                    r.keep_alive = true;
                }
            }
        } else {
            if nlen == 17 && eq_ignore_ascii_case(hname, "transfer-encoding") {
                if !is_http11 || saw_te || saw_cl { return PARSE_ERR_BAD_REQ, false; } // reject HTTP/1.0 TE, dup-TE & CL+TE smuggling
                if eq_ignore_ascii_case(hval, "chunked") {
                    saw_te = true;
                } else if find_byte(hval, ',') >= 0 {
                    return PARSE_ERR_BAD_REQ, false;
                } else {
                    return PARSE_ERR_NOT_IMPL, false;
                }
            } else {
                r.hdrs.push(ReqHeader {
                    name_off: noff as! u32,
                    name_len: nlen as! u16,
                    val_off:  voff as! u32,
                    val_len:  vlen as! u16,
                });
            }
        }
        pos = line_end + 2;
    }
    if is_http11 && !req_has_header(r, KH_HOST) { return PARSE_ERR_BAD_REQ, false; }
    return pos, saw_te;
}

// Parses one HTTP/1.1 request from `raw`.
// Returns >0 (total bytes consumed including body), 0 if incomplete, <0 if malformed (PARSE_ERR_*).
#hot
fn parse_request(raw: const u8[:], r: Req&) -> i64 {
    let pos, saw_te = parse_request_head(raw, r);
    if pos <= 0 { return pos; }
    if unlikely(saw_te) {
        let c_bytes, done, err_rc = decode_chunked_consumed(raw[pos..], MAX_BODY_BYTES, r.decoded_body, true);
        if err_rc < 0 { return err_rc; }
        if !done { return 0; }
        r.chunked = true;
        r.body_off = pos;
        r.body_len = r.decoded_body.len;
        r.content_len = r.decoded_body.len;
        return pos + c_bytes;
    }
    if pos + r.content_len > raw.len { return 0; }
    r.body_off = pos;
    r.body_len = r.content_len;
    return pos + r.content_len;
}

// Streaming O(N) HTTP/1.1 request parser for proactor servers (`web_rt`):
// - On non-chunked requests (`!cst.active` and `!saw_te`), runs ONE single `parse_request_head` scan (0% tax!).
// - On chunked requests, parses headers ONCE with 0 heap probe copies, advances `cst` over ONLY newly arrived
//   bytes into `delta_out`, and returns `(consumed_total, chunk_bytes_advanced)`.
#hot
fn parse_request_streaming(raw: const u8[:], r: Req&, cst: ChunkedState&, delta_out: u8[>..]&,
                           max_body: i64 = MAX_BODY_BYTES) -> i64, i64 {
    delta_out.clear();
    if unlikely(cst.active) {
        if raw.len < cst.hdr_len {
            cst = ChunkedState {};
            return PARSE_ERR_BAD_REQ, 0;
        }
        let c_bytes, done, err_rc = decode_chunked_advance(cst, raw[cst.hdr_len..], max_body, delta_out, true);
        if err_rc < 0 {
            cst = ChunkedState {};
            return err_rc, 0;
        }
        if !done { return 0, c_bytes; }
        // Re-populate `r` metadata from retained header prefix (`raw[0..cst.hdr_len]`) with 0 heap copies.
        let hdr_n = cst.hdr_len;
        let tot_out = cst.total_out;
        let hpos, _ = parse_request_head(raw[..hdr_n], r);
        cst = ChunkedState {};
        if hpos != hdr_n { return (if hpos < 0 { hpos } else { PARSE_ERR_BAD_REQ }), 0; }
        r.chunked = true;
        r.body_off = hdr_n;
        r.body_len = tot_out;
        r.content_len = tot_out;
        return hdr_n + c_bytes, 0;
    }
    let pos, saw_te = parse_request_head(raw, r);
    if pos <= 0 { return pos, 0; }
    if likely(!saw_te) {
        if pos + r.content_len > raw.len { return 0, 0; }
        r.body_off = pos;
        r.body_len = r.content_len;
        return pos + r.content_len, 0;
    }
    cst = ChunkedState { active: true, hdr_len: pos, .. };
    let c_bytes, done, err_rc = decode_chunked_advance(cst, raw[pos..], max_body, delta_out, true);
    if err_rc < 0 {
        cst = ChunkedState {};
        return err_rc, 0;
    }
    if !done { return 0, c_bytes; }
    let tot_out = cst.total_out;
    cst = ChunkedState {};
    r.chunked = true;
    r.body_off = pos;
    r.body_len = tot_out;
    r.content_len = tot_out;
    return pos + c_bytes, 0;
}

pure fn req_method(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.method_off..r.method_off + r.method_len] }
pure fn req_path(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.path_off..r.path_off + r.path_len] }
pure fn req_query(raw: const u8[:], r: const Req&) -> const u8[:] { raw[r.query_off..r.query_off + r.query_len] }
pure fn req_body(raw: const u8[:], r: const Req&) -> const u8[:] {
    if r.chunked { return r.decoded_body[..]; }
    return raw[r.body_off..r.body_off + r.body_len];
}

pure fn req_has_header(r: const Req&, kh: i64) -> bool {
    return kh >= 0 && kh < KH_COUNT && (r.kh_mask & ((1 as u32) << (kh as! u32))) != 0;
}

pure fn req_known_header(raw: const u8[:], r: const Req&, kh: i64) -> const u8[:] {
    if !req_has_header(r, kh) { return ""; }
    let vo = r.kh_off[kh] as i64;
    let vl = r.kh_len[kh] as i64;
    return raw[vo..vo + vl];
}

const ENC_NONE: u8 = 0;
const ENC_GZIP: u8 = 1;
const ENC_BR:   u8 = 2;
const ENC_ZSTD: u8 = 3;

pure fn encoding_name(enc: u8) -> const u8[:] {
    return match enc {
        3 => "zstd",
        2 => "br",
        1 => "gzip",
        _ => "",
    };
}

// Strict RFC 9110 §12.4.2 qvalue parser returning `0..1000` (`1000` if omitted, `-1` if malformed).
pure fn ae_parse_q(rest: const u8[:]) -> i64 {
    var i: i64 = 0;
    while i < rest.len {
        while i < rest.len && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == ';') { i += 1; }
        if i + 2 <= rest.len && (rest[i] == 'q' || rest[i] == 'Q') && rest[i + 1] == '=' {
            i += 2;
            if i >= rest.len { return -1; }
            let lead = rest[i];
            if lead != '0' && lead != '1' { return -1; }
            i += 1;
            var q: i64 = if lead == '1' { 1000 } else { 0 };
            if i < rest.len && rest[i] == '.' {
                i += 1;
                var scale: i64 = 100;
                var digs: i64 = 0;
                while i < rest.len && rest[i] >= '0' && rest[i] <= '9' {
                    if digs >= 3 { return -1; }
                    let d = (rest[i] - '0') as i64;
                    if lead == '1' && d != 0 { return -1; }
                    q += d * scale;
                    scale /= 10;
                    digs += 1;
                    i += 1;
                }
            }
            while i < rest.len && (rest[i] == ' ' || rest[i] == '\t') { i += 1; }
            if i < rest.len && rest[i] != ';' { return -1; }
            return q;
        }
        while i < rest.len && rest[i] != ';' { i += 1; }
    }
    return 1000;
}

// Strict RFC 9110 §12.5.3 `Accept-Encoding` negotiator:
//   - Parses q-weights (`0..1000`), `*` wildcard, `x-gzip` alias, and explicit `;q=0` exclusions
//   - Picks highest `q > 0`, breaking ties by server priority `zstd > br > gzip`
//   - Returns `(best_enc, gzip_accepted)` so legacy callers check actual gzip acceptability.
pure fn negotiate_encoding_ex(ae: const u8[:]) -> u8, bool {
    var q_zst: i64 = -1;
    var q_br: i64 = -1;
    var q_gz: i64 = -1;
    var q_star: i64 = -1;
    var i: i64 = 0;
    let n = ae.len;
    while i < n {
        while i < n && (ae[i] == ' ' || ae[i] == '\t' || ae[i] == ',') { i += 1; }
        let start = i;
        while i < n && ae[i] != ',' { i += 1; }
        let item = ae[start..i];
        var semi = item.len;
        for k in 0..item.len { if item[k] == ';' { semi = k; break; } }
        var tend = semi;
        while tend > 0 && (item[tend - 1] == ' ' || item[tend - 1] == '\t') { tend -= 1; }
        let tok = item[..tend];
        if tok.len == 0 { continue; }
        let q = if semi < item.len { ae_parse_q(item[semi..]) } else { 1000 };
        if q < 0 { continue; }
        if eq_ignore_ascii_case(tok, "zstd") {
            if q_zst != 0 { q_zst = q; }
        } else if eq_ignore_ascii_case(tok, "br") {
            if q_br != 0 { q_br = q; }
        } else if eq_ignore_ascii_case(tok, "gzip") || eq_ignore_ascii_case(tok, "x-gzip") {
            if q_gz != 0 { q_gz = q; }
        } else if tok == "*" {
            if q_star != 0 { q_star = q; }
        }
    }
    let ez = if q_zst >= 0 { q_zst } else if q_star >= 0 { q_star } else { 0 };
    let eb = if q_br >= 0 { q_br } else if q_star >= 0 { q_star } else { 0 };
    let eg = if q_gz >= 0 { q_gz } else if q_star >= 0 { q_star } else { 0 };
    var best_q: i64 = 0;
    var best: u8 = ENC_NONE;
    if ez > best_q { best_q = ez; best = ENC_ZSTD; }
    if eb > best_q { best_q = eb; best = ENC_BR; }
    if eg > best_q { best_q = eg; best = ENC_GZIP; }
    return best, eg > 0;
}

pure fn negotiate_encoding(ae: const u8[:]) -> u8 {
    let enc, _ = negotiate_encoding_ex(ae);
    return enc;
}

pure fn req_accept_encoding(raw: const u8[:], r: const Req&) -> u8 {
    if !req_has_header(r, KH_ACCEPT_ENCODING) { return ENC_NONE; }
    return negotiate_encoding(req_known_header(raw, r, KH_ACCEPT_ENCODING));
}

pure fn accepts_gzip(raw: const u8[:], r: const Req&) -> bool {
    if !req_has_header(r, KH_ACCEPT_ENCODING) { return false; }
    let _, gz = negotiate_encoding_ex(req_known_header(raw, r, KH_ACCEPT_ENCODING));
    return gz;
}

pure fn req_header(raw: const u8[:], r: const Req&, name: const u8[:]) -> const u8[:] {
    let kh = match_known_header(name);
    if kh >= 0 { return req_known_header(raw, r, kh); }
    for i in 0..r.hdrs.len {
        let nl = r.hdrs.name_len[i] as i64;
        if nl != name.len { continue; }
        let no = r.hdrs.name_off[i] as i64;
        if eq_ignore_ascii_case(raw[no..no + nl], name) {
            let vo = r.hdrs.val_off[i] as i64;
            let vl = r.hdrs.val_len[i] as i64;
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
        206 => "Partial Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        422 => "Unprocessable Entity",
        426 => "Upgrade Required",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "OK",
    };
}

fn write_response(out: u8[>..]&, status: i64, content_type: const u8[:], body: const u8[:], keep_alive: bool = true) {
    if (status >= 100 && status < 200) || status == 204 || status == 304 {
        format(out, "HTTP/1.1 ", status, " ", status_reason(status),
               if keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
        return;
    }
    if status == 200 && content_type == "application/json" {
        out.append(HDR_200_JSON_PREFIX);
    } else if status == 200 && content_type == "text/plain" {
        out.append(HDR_200_TEXT_PREFIX);
    } else if status == 200 && content_type == "text/html; charset=utf-8" {
        out.append(HDR_200_HTML_PREFIX);
    } else {
        assert(search::find_any(search::LUT_CRLF, content_type) < 0);
        format(out, "HTTP/1.1 ", status, " ", status_reason(status),
               "\r\nContent-Type: ", content_type, "\r\nContent-Length: ");
    }
    format(out, body.len, if keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
    if body.len > 0 { out.append(body); }
}

fn write_sse_headers(out: u8[>..]&) {
    out.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n");
}

// Writes HTTP/1.1 chunked SSE headers with optional 3-tier `Content-Encoding` (`zstd`/`br`/`gzip`)
// and causal Read-Your-Writes `X-Gfork-LSN` header.
fn write_sse_headers_ext(out: u8[>..]&, enc: u8, gfork_lsn: u64 = 0) {
    out.append("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive");
    let ename = encoding_name(enc);
    if ename.len > 0 { format(out, "\r\nContent-Encoding: ", ename, "\r\nVary: Accept-Encoding"); }
    if gfork_lsn > 0 { format(out, "\r\nX-Gfork-LSN: ", gfork_lsn); }
    out.append("\r\nTransfer-Encoding: chunked\r\n\r\n");
}

fn write_chunk(out: u8[>..]&, data: const u8[:]) {
    if data.len == 0 { return; }
    format_uint(out, data.len as! u64, 16);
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

// Unified `search::scan_fast` URL percent-decoder (bulk-appends unescaped runs).
fn url_decode(s: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        let clean = search::scan_fast(search::LUT_URL_DEC, s[i..]);
        if clean > 0 {
            out.append(s[i..i + clean]);
            i += clean;
        }
        if i >= s.len { break; }
        let c = s[i];
        if c == '%' && i + 2 < s.len {
            let hi = ascii::hex_value(s[i + 1]);
            let lo = ascii::hex_value(s[i + 2]);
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
        let arel = find_byte(query[pos..], '&');
        let amp = if arel < 0 { query.len } else { pos + arel };
        let erel = find_byte(query[pos..amp], '=');
        let eq = if erel < 0 { amp } else { pos + erel };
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
            let close = find_byte(pattern[pi..], '}');
            if close < 0 { return false; }
            pi += close + 1;
            let cap_start = si;
            let slash = find_byte(path[si..], '/');
            si = if slash < 0 { path.len } else { si + slash };
            if si == cap_start { return false; }
            param_out.append(path[cap_start..si]);
        } else {
            let brace = find_byte(pattern[pi..], '{');
            let seg_len = if brace < 0 { pattern.len - pi } else { brace };
            if si + seg_len > path.len || pattern[pi..pi + seg_len] != path[si..si + seg_len] { return false; }
            pi += seg_len;
            si += seg_len;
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
const H2_FLAG_PADDED:      u8 = 8;
const H2_FLAG_PRIORITY:    u8 = 32;

const H2_INIT_WIN:       i64 = 65535;
const H2_MAX_WIN:        i64 = 2147483647;
const H2_MAX_FRAME_SIZE: i64 = 16384;

struct H2FrameHeader {
    length:    i64 = 0,
    stream_id: u32 = 0,
    ftype:     u8  = 0,
    flags:     u8  = 0,
}

// Parses one HTTP/2 frame header at `buf[off..]` using 2x `load_le32` + `byte_swap`.
// Returns total frame bytes (9 + length) if complete, 0 if incomplete, -1 if invalid.
fn h2_read_frame(buf: const u8[:], off: i64, hdr: H2FrameHeader&) -> i64 {
    if off < 0 || off + 9 > buf.len { return 0; }
    let w0 = byte_swap(load_le32(buf, off) as! u32);
    let len = (w0 >> 8) as i64;
    if len > H2_MAX_FRAME_SIZE { return -1; }
    if off + 9 + len > buf.len { return 0; }
    hdr.length = len;
    hdr.ftype = (w0 & 255) as! u8;
    hdr.flags = buf[off + 4];
    hdr.stream_id = byte_swap(load_le32(buf, off + 5) as! u32) & 2147483647;
    return 9 + len;
}

fn h2_write_frame(out: u8[>..]&, ftype: u8, flags: u8, stream_id: u32, payload: const u8[:]) {
    let n = payload.len;
    assert(n <= 16777215);
    let sid = stream_id & 2147483647;
    var hdr: u8[9] = [
        ((n >> 16) & 255) as! u8,
        ((n >> 8) & 255) as! u8,
        (n & 255) as! u8,
        ftype,
        flags,
        ((sid >> 24) & 255) as! u8,
        ((sid >> 16) & 255) as! u8,
        ((sid >> 8) & 255) as! u8,
        (sid & 255) as! u8,
    ];
    out.append(hdr[..]);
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

fn h2_write_goaway(out: u8[>..]&, last_stream_id: u32, error_code: u32) {
    var p: u8[8] = [0; 8];
    let sid = last_stream_id & 2147483647;
    p[0] = ((sid >> 24) & 255) as! u8;
    p[1] = ((sid >> 16) & 255) as! u8;
    p[2] = ((sid >> 8) & 255) as! u8;
    p[3] = (sid & 255) as! u8;
    p[4] = ((error_code >> 24) & 255) as! u8;
    p[5] = ((error_code >> 16) & 255) as! u8;
    p[6] = ((error_code >> 8) & 255) as! u8;
    p[7] = (error_code & 255) as! u8;
    h2_write_frame(out, H2_GOAWAY, 0, 0, p[..]);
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

fn hpack_decode_int(buf: const u8[:], pos: i64&, prefix_bits: i64) -> i64, bool
    requires prefix_bits >= 1 && prefix_bits <= 8
{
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

// ---- RFC 7541 Appendix B Canonical HPACK Huffman Codec ----
// Bit lengths for symbols 0..255 (verbatim from IETF RFC 7541; EOS=256 has len 30, code 0x3fffffff).
const HPACK_HUFF_LEN: u8[256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
    13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
    20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

// Precomputed RFC 7541 Appendix B canonical Huffman tables (immutable: zero runtime init, zero data races).
const HPACK_HUFF_CODE: u32[256] = [
    8184, 8388568, 268435426, 268435427, 268435428, 268435429, 268435430, 268435431, 268435432, 16777194, 1073741820, 268435433,
    268435434, 1073741821, 268435435, 268435436, 268435437, 268435438, 268435439, 268435440, 268435441, 268435442, 1073741822, 268435443,
    268435444, 268435445, 268435446, 268435447, 268435448, 268435449, 268435450, 268435451, 20, 1016, 1017, 4090,
    8185, 21, 248, 2042, 1018, 1019, 249, 2043, 250, 22, 23, 24,
    0, 1, 2, 25, 26, 27, 28, 29, 30, 31, 92, 251,
    32764, 32, 4091, 1020, 8186, 33, 93, 94, 95, 96, 97, 98,
    99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110,
    111, 112, 113, 114, 252, 115, 253, 8187, 524272, 8188, 16380, 34,
    32765, 3, 35, 4, 36, 5, 37, 38, 39, 6, 116, 117,
    40, 41, 42, 7, 43, 118, 44, 8, 9, 45, 119, 120,
    121, 122, 123, 32766, 2044, 16381, 8189, 268435452, 1048550, 4194258, 1048551, 1048552,
    4194259, 4194260, 4194261, 8388569, 4194262, 8388570, 8388571, 8388572, 8388573, 8388574, 16777195, 8388575,
    16777196, 16777197, 4194263, 8388576, 16777198, 8388577, 8388578, 8388579, 8388580, 2097116, 4194264, 8388581,
    4194265, 8388582, 8388583, 16777199, 4194266, 2097117, 1048553, 4194267, 4194268, 8388584, 8388585, 2097118,
    8388586, 4194269, 4194270, 16777200, 2097119, 4194271, 8388587, 8388588, 2097120, 2097121, 4194272, 2097122,
    8388589, 4194273, 8388590, 8388591, 1048554, 4194274, 4194275, 4194276, 8388592, 4194277, 4194278, 8388593,
    67108832, 67108833, 1048555, 524273, 4194279, 8388594, 4194280, 33554412, 67108834, 67108835, 67108836, 134217694,
    134217695, 67108837, 16777201, 33554413, 524274, 2097123, 67108838, 134217696, 134217697, 67108839, 134217698, 16777202,
    2097124, 2097125, 67108840, 67108841, 268435453, 134217699, 134217700, 134217701, 1048556, 16777203, 1048557, 2097126,
    4194281, 2097127, 2097128, 8388595, 4194282, 4194283, 33554414, 33554415, 16777204, 16777205, 67108842, 8388596,
    67108843, 134217702, 67108844, 67108845, 134217703, 134217704, 134217705, 134217706, 134217707, 268435454, 134217708, 134217709,
    134217710, 134217711, 134217712, 67108846,
];
const HPACK_HUFF_FIRST_CODE: u32[31] = [
    0, 0, 0, 0, 0, 0, 20, 92, 248, 508, 1016, 2042,
    4090, 8184, 16380, 32764, 65534, 131068, 262136, 524272, 1048550, 2097116, 4194258, 8388568,
    16777194, 33554412, 67108832, 134217694, 268435426, 536870910, 1073741820,
];
const HPACK_HUFF_COUNT: u16[31] = [
    0, 0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3,
    0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19, 29, 0, 3,
];
const HPACK_HUFF_FIRST_IDX: u16[31] = [
    0, 0, 0, 0, 0, 0, 10, 36, 68, 74, 74, 79, 82, 84, 90, 92,
    95, 95, 95, 95, 98, 106, 119, 145, 174, 186, 190, 205, 224, 253, 253,
];
const HPACK_HUFF_SYMS: u8[256] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51, 52, 53, 54, 55, 56, 57, 61, 65,
    95, 98, 100, 102, 103, 104, 108, 109, 110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76,
    77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118, 119, 120, 121, 122, 38, 42, 44, 59,
    88, 90, 33, 34, 40, 41, 63, 39, 43, 124, 35, 62, 0, 36, 64, 91, 93, 126, 94, 125, 60, 96, 123, 92,
    195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177, 179, 209, 216, 217, 227, 229, 230, 129,
    132, 133, 134, 136, 146, 154, 156, 160, 163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232,
    233, 1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157, 158, 165, 166, 168, 174, 175, 180, 182,
    183, 188, 191, 197, 231, 239, 9, 142, 144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193,
    200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211, 212, 214, 221, 222, 223, 241, 244, 245,
    246, 247, 248, 250, 251, 252, 253, 254, 2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20,
    21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249, 10, 13, 22,
];
const HPACK_HUFF_FAST8: u16[256] = [
    1328, 1328, 1328, 1328, 1328, 1328, 1328, 1328, 1329, 1329, 1329, 1329, 1329, 1329, 1329, 1329,
    1330, 1330, 1330, 1330, 1330, 1330, 1330, 1330, 1377, 1377, 1377, 1377, 1377, 1377, 1377, 1377,
    1379, 1379, 1379, 1379, 1379, 1379, 1379, 1379, 1381, 1381, 1381, 1381, 1381, 1381, 1381, 1381,
    1385, 1385, 1385, 1385, 1385, 1385, 1385, 1385, 1391, 1391, 1391, 1391, 1391, 1391, 1391, 1391,
    1395, 1395, 1395, 1395, 1395, 1395, 1395, 1395, 1396, 1396, 1396, 1396, 1396, 1396, 1396, 1396,
    1568, 1568, 1568, 1568, 1573, 1573, 1573, 1573, 1581, 1581, 1581, 1581, 1582, 1582, 1582, 1582,
    1583, 1583, 1583, 1583, 1587, 1587, 1587, 1587, 1588, 1588, 1588, 1588, 1589, 1589, 1589, 1589,
    1590, 1590, 1590, 1590, 1591, 1591, 1591, 1591, 1592, 1592, 1592, 1592, 1593, 1593, 1593, 1593,
    1597, 1597, 1597, 1597, 1601, 1601, 1601, 1601, 1631, 1631, 1631, 1631, 1634, 1634, 1634, 1634,
    1636, 1636, 1636, 1636, 1638, 1638, 1638, 1638, 1639, 1639, 1639, 1639, 1640, 1640, 1640, 1640,
    1644, 1644, 1644, 1644, 1645, 1645, 1645, 1645, 1646, 1646, 1646, 1646, 1648, 1648, 1648, 1648,
    1650, 1650, 1650, 1650, 1653, 1653, 1653, 1653, 1850, 1850, 1858, 1858, 1859, 1859, 1860, 1860,
    1861, 1861, 1862, 1862, 1863, 1863, 1864, 1864, 1865, 1865, 1866, 1866, 1867, 1867, 1868, 1868,
    1869, 1869, 1870, 1870, 1871, 1871, 1872, 1872, 1873, 1873, 1874, 1874, 1875, 1875, 1876, 1876,
    1877, 1877, 1878, 1878, 1879, 1879, 1881, 1881, 1898, 1898, 1899, 1899, 1905, 1905, 1910, 1910,
    1911, 1911, 1912, 1912, 1913, 1913, 1914, 1914, 2086, 2090, 2092, 2107, 2136, 2138, 0, 0,
];

// Encodes `src` using RFC 7541 Appendix B HPACK Huffman coding (with 1-bit EOS padding).
fn hpack_huffman_encode(src: const u8[:], out: u8[>..]&) {
    var acc:  u64 = 0;
    var bits: i64 = 0;
    for b in src {
        let s = b as i64;
        let l = HPACK_HUFF_LEN[s] as i64;
        acc = (acc << (l as! u64)) | HPACK_HUFF_CODE[s];
        bits += l;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> (bits as! u64)) & 255) as! u8);
        }
    }
    if bits > 0 {
        let pad_bits = 8 - bits;
        let last = ((acc << (pad_bits as! u64)) | (((1 as u64) << (pad_bits as! u64)) - 1)) & 255;
        out.push(last as! u8);
    }
}

// Decodes RFC 7541 Appendix B HPACK Huffman bytes appending directly into `out`.
fn hpack_huffman_decode_append(src: const u8[:], out: u8[>..]&) -> bool {
    var acc:  u64 = 0;
    var bits: i64 = 0;
    var i:    i64 = 0;
    loop {
        while bits < 32 && i < src.len {
            acc = (acc << 8) | src[i];
            bits += 8;
            i += 1;
        }
        if bits == 0 { return true; }
        // Fast 8-bit direct LUT path (covers 95%+ of ASCII HTTP header bytes in 1 lookup!).
        if bits >= 8 {
            let top8 = ((acc >> ((bits - 8) as! u64)) & 255) as! i64;
            let ent = HPACK_HUFF_FAST8[top8];
            if ent != 0 {
                let l = (ent >> 8) as i64;
                out.push((ent & 255) as! u8);
                bits -= l;
                continue;
            }
        }
        // Canonical length search (5..30 bits; FAST8 already covers 5..8 when bits >= 8 and len 9 has 0 codes).
        var matched = false;
        let max_l = if bits < 30 { bits } else { 30 };
        var l: i64 = if bits >= 8 { 10 } else { 5 };
        while l <= max_l {
            let cnt = HPACK_HUFF_COUNT[l] as u32;
            if cnt > 0 {
                let cand = ((acc >> ((bits - l) as! u64)) & (((1 as u64) << (l as! u64)) - 1)) as! u32;
                let fc = HPACK_HUFF_FIRST_CODE[l];
                if cand >= fc && (cand - fc) < cnt {
                    let sym = HPACK_HUFF_SYMS[(HPACK_HUFF_FIRST_IDX[l] as i64) + (cand - fc)];
                    out.push(sym);
                    bits -= l;
                    matched = true;
                    break;
                }
            }
            l += 1;
        }
        if !matched {
            if i < src.len { return false; }
            // Remaining bits must be strict RFC 7541 §5.2 EOS padding: < 8 bits, all 1s.
            if bits >= 8 { return false; }
            let mask = ((1 as u64) << (bits as! u64)) - 1;
            return (acc & mask) == mask;
        }
    }
}

fn hpack_huffman_decode(src: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    return hpack_huffman_decode_append(src, out);
}

fn hpack_encode_str(out: u8[>..]&, s: const u8[:]) {
    hpack_encode_int(out, s.len, 7, 0);
    out.append(s);
}

fn hpack_encode_str_huffman(out: u8[>..]&, s: const u8[:]) {
    var enc: u8[>..] = [];
    hpack_huffman_encode(s, enc);
    hpack_encode_int(out, enc.len, 7, 128);
    out.append(enc);
}

fn hpack_decode_str_append(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    if pos >= buf.len { return false; }
    let huffman = (buf[pos] & 128) != 0;
    let n, ok = hpack_decode_int(buf, pos, 7);
    if !ok || pos + n > buf.len { return false; }
    let slice = buf[pos..pos + n];
    pos += n;
    if huffman { return hpack_huffman_decode_append(slice, out); }
    out.append(slice);
    return true;
}

fn hpack_decode_str(buf: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    return hpack_decode_str_append(buf, pos, out);
}

// Complete RFC 7541 Appendix A Static Table (all 61 entries).
pure fn hpack_static_entry(idx: i64) -> const u8[:], const u8[:] {
    return match idx {
        1 => ":authority",
        2 => ":method",
        3 => ":method",
        4 => ":path",
        5 => ":path",
        6 => ":scheme",
        7 => ":scheme",
        8 => ":status",
        9 => ":status",
        10 => ":status",
        11 => ":status",
        12 => ":status",
        13 => ":status",
        14 => ":status",
        15 => "accept-charset",
        16 => "accept-encoding",
        17 => "accept-language",
        18 => "accept-ranges",
        19 => "accept",
        20 => "access-control-allow-origin",
        21 => "age",
        22 => "allow",
        23 => "authorization",
        24 => "cache-control",
        25 => "content-disposition",
        26 => "content-encoding",
        27 => "content-language",
        28 => "content-length",
        29 => "content-location",
        30 => "content-range",
        31 => "content-type",
        32 => "cookie",
        33 => "date",
        34 => "etag",
        35 => "expect",
        36 => "expires",
        37 => "from",
        38 => "host",
        39 => "if-match",
        40 => "if-modified-since",
        41 => "if-none-match",
        42 => "if-range",
        43 => "if-unmodified-since",
        44 => "last-modified",
        45 => "link",
        46 => "location",
        47 => "max-forwards",
        48 => "proxy-authenticate",
        49 => "proxy-authorization",
        50 => "range",
        51 => "referer",
        52 => "refresh",
        53 => "retry-after",
        54 => "server",
        55 => "set-cookie",
        56 => "strict-transport-security",
        57 => "transfer-encoding",
        58 => "user-agent",
        59 => "vary",
        60 => "via",
        61 => "www-authenticate",
        _ => "",
    }, match idx {
        2 => "GET",
        3 => "POST",
        4 => "/",
        5 => "/index.html",
        6 => "http",
        7 => "https",
        8 => "200",
        9 => "204",
        10 => "206",
        11 => "304",
        12 => "400",
        13 => "404",
        14 => "500",
        16 => "gzip, deflate",
        _ => "",
    };
}

// Stage 43E (`CP-217`): 128-byte `.rodata` PtrHash reverse index for all 52 unique RFC 7541 Appendix A
// static header names -> first canonical static table index (1..61), or 0 if not in static table.
const HPACK_REV_PILOTS: u8[64] = [
    1, 0, 0, 2, 0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0,
    0, 2, 0, 0, 2, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 2, 1, 5, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 7,
    0, 5, 0, 0, 0, 0, 0, 23, 0, 4, 0, 0, 0, 0, 0, 0,
];
const HPACK_REV_SLOTS: u8[64] = [
    30, 52, 0, 36, 0, 0, 57, 0, 21, 19, 6, 44, 18, 24, 4, 46,
    27, 0, 54, 33, 42, 32, 47, 41, 50, 16, 45, 49, 25, 26, 23, 31,
    40, 56, 61, 17, 0, 59, 51, 35, 15, 34, 43, 0, 20, 0, 29, 38,
    0, 0, 22, 60, 0, 37, 53, 8, 55, 0, 48, 58, 2, 28, 1, 39,
];

pure fn hpack_static_index(name: const u8[:]) -> i64 {
    if name.len < 3 || name.len > 27 { return 0; }
    let h = fnv1a_64(name);
    let bkt = ((h >> 58) & 63) as! i64;
    let p = HPACK_REV_PILOTS[bkt] as u64;
    let sl = ((h ^ (p * 0x517cc1b727220a95)) & 63) as! i64;
    let idx = HPACK_REV_SLOTS[sl] as i64;
    if idx == 0 { return 0; }
    let nm, _ = hpack_static_entry(idx);
    return if nm == name { idx } else { 0 };
}

const HPACK_MAX_CAP:     i64 = 4096;
const HPACK_MAX_ENTRIES: i64 = 128; // RFC 7541 §4.1: each entry >= 32 B -> max 4096/32 = 128 entries.

// Value-type SoA HPACK dynamic table (0 heap allocs; storable directly in `bitmap_pool<HpackTable>`).
struct HpackTable {
    max_size: i64      = 4096,
    cur_size: i64      = 0,
    count:    i64      = 0,
    buf_len:  i64      = 0,
    n_off:    u16[128] = [0; 128],
    n_len:    u16[128] = [0; 128],
    v_off:    u16[128] = [0; 128],
    v_len:    u16[128] = [0; 128],
    buf:      u8[4096] = [0; 4096],
}

fn hpack_compact(t: HpackTable&) {
    var pos: i64 = 0;
    for i in 0..t.count {
        let no: i64 = t.n_off[i];
        let nl: i64 = t.n_len[i];
        if pos != no {
            for k in 0..nl { t.buf[pos + k] = t.buf[no + k]; }
            t.n_off[i] = pos as! u16;
        }
        pos += nl;
        let vo: i64 = t.v_off[i];
        let vl: i64 = t.v_len[i];
        if pos != vo {
            for k in 0..vl { t.buf[pos + k] = t.buf[vo + k]; }
            t.v_off[i] = pos as! u16;
        }
        pos += vl;
    }
    t.buf_len = pos;
}

fn hpack_evict_to(t: HpackTable&, target: i64) {
    var drop: i64 = 0;
    while (t.cur_size > target || (t.count - drop) > HPACK_MAX_ENTRIES) && drop < t.count {
        let nl: i64 = t.n_len[drop];
        let vl: i64 = t.v_len[drop];
        t.cur_size -= nl + vl + 32;
        drop += 1;
    }
    if drop == 0 { return; }
    let keep = t.count - drop;
    for i in 0..keep {
        t.n_off[i] = t.n_off[i + drop];
        t.n_len[i] = t.n_len[i + drop];
        t.v_off[i] = t.v_off[i + drop];
        t.v_len[i] = t.v_len[i + drop];
    }
    t.count = keep;
    if keep == 0 {
        t.buf_len = 0;
        t.cur_size = 0;
    }
}

fn hpack_dyn_add(t: HpackTable&, name: const u8[:], val: const u8[:]) {
    let lim = min(t.max_size, HPACK_MAX_CAP);
    let esz = name.len + val.len + 32;
    if esz > lim {
        t.cur_size = 0; t.count = 0; t.buf_len = 0;
        return;
    }
    hpack_evict_to(t, lim - esz);
    if t.count >= HPACK_MAX_ENTRIES {
        hpack_evict_to(t, t.cur_size - 1);
    }
    if t.buf_len + name.len + val.len > HPACK_MAX_CAP {
        hpack_compact(t);
    }
    let no = t.buf_len;
    if name.len > 0 { copy_from(t.buf[no..no + name.len], name); }
    t.buf_len = no + name.len;
    let vo = t.buf_len;
    if val.len > 0 { copy_from(t.buf[vo..vo + val.len], val); }
    t.buf_len = vo + val.len;
    let slot = t.count;
    t.n_off[slot] = no as! u16;
    t.n_len[slot] = name.len as! u16;
    t.v_off[slot] = vo as! u16;
    t.v_len[slot] = val.len as! u16;
    t.count = slot + 1;
    t.cur_size += esz;
}

fn hpack_append_entry(t: const HpackTable&, idx: i64, out: u8[>..]&, with_val: bool) -> i64, i64, i64, i64, bool {
    if idx <= 0 { return 0, 0, 0, 0, false; }
    if idx <= 61 {
        let n, v = hpack_static_entry(idx);
        if n.len == 0 { return 0, 0, 0, 0, false; }
        let no = out.len; out.append(n);
        let vo = out.len; if with_val { out.append(v); }
        return no, n.len, vo, if with_val { v.len } else { 0 }, true;
    }
    let dyn_i = idx - 62;
    if dyn_i >= t.count { return 0, 0, 0, 0, false; }
    let slot = t.count - 1 - dyn_i;
    let sno: i64 = t.n_off[slot];
    let snl: i64 = t.n_len[slot];
    let svo: i64 = t.v_off[slot];
    let svl: i64 = t.v_len[slot];
    let no = out.len; out.append(t.buf[sno..sno + snl]);
    let vo = out.len; if with_val { out.append(t.buf[svo..svo + svl]); }
    return no, snl, vo, if with_val { svl } else { 0 }, true;
}

// Encodes a non-negative integer as an HPACK string using a stack `u8[20]` buffer (zero alloc).
fn hpack_encode_dec_str(out: u8[>..]&, v: i64) {
    assert(v >= 0);
    var dig: u8[20] = [0; 20];
    var n:   i64    = 0;
    var x = v as! u64;
    if x == 0 {
        dig[19] = '0';
        n = 1;
    } else {
        while x > 0 {
            n += 1;
            dig[20 - n] = ('0' + (x % 10)) as! u8;
            x /= 10;
        }
    }
    hpack_encode_str(out, dig[20 - n..20]);
}

// Pre-baked static HPACK response header prefixes (`:status` + common `content-type`, zero-copy).
const HPACK_200_TEXT: const u8[14] = [0x88, 0x0f, 0x10, 10, 't', 'e', 'x', 't', '/', 'p', 'l', 'a', 'i', 'n'];
const HPACK_200_JSON: const u8[20] = [0x88, 0x0f, 0x10, 16, 'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'j', 's', 'o', 'n'];
const HPACK_200_HTML: const u8[28] = [0x88, 0x0f, 0x10, 24, 't', 'e', 'x', 't', '/', 'h', 't', 'm', 'l', ';', ' ', 'c', 'h', 'a', 'r', 's', 'e', 't', '=', 'u', 't', 'f', '-', '8'];
const HPACK_200_SSE:  const u8[21] = [0x88, 0x0f, 0x10, 17, 't', 'e', 'x', 't', '/', 'e', 'v', 'e', 'n', 't', '-', 's', 't', 'r', 'e', 'a', 'm'];
const HPACK_201_JSON: const u8[24] = [0x08, 3, '2', '0', '1', 0x0f, 0x10, 16, 'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'j', 's', 'o', 'n'];
const HPACK_404_JSON: const u8[20] = [0x8d, 0x0f, 0x10, 16, 'a', 'p', 'p', 'l', 'i', 'c', 'a', 't', 'i', 'o', 'n', '/', 'j', 's', 'o', 'n'];
const HPACK_404_TEXT: const u8[14] = [0x8d, 0x0f, 0x10, 10, 't', 'e', 'x', 't', '/', 'p', 'l', 'a', 'i', 'n'];
const HPACK_CL_NAME:  const u8[2]  = [0x0f, 0x0d]; // literal without indexing, static idx 28 (`content-length`)

// Encodes a minimal HTTP/2 response header block (`:status`, `content-type`, optional `content-length`).
// Pass `content_len < 0` to omit `content-length` (e.g. HTTP/2 streaming SSE).
fn hpack_encode_response(out: u8[>..]&, status: i64, content_type: const u8[:], content_len: i64) {
    if status == 200 {
        if content_type == "text/plain" { out.append(HPACK_200_TEXT[..]); }
        else if content_type == "application/json" { out.append(HPACK_200_JSON[..]); }
        else if content_type == "text/html; charset=utf-8" { out.append(HPACK_200_HTML[..]); }
        else if content_type == "text/event-stream" { out.append(HPACK_200_SSE[..]); }
        else {
            out.push(0x88);
            hpack_encode_int(out, 31, 4, 0);
            hpack_encode_str(out, content_type);
        }
    } else if status == 201 && content_type == "application/json" {
        out.append(HPACK_201_JSON[..]);
    } else if status == 404 && content_type == "application/json" {
        out.append(HPACK_404_JSON[..]);
    } else if status == 404 && content_type == "text/plain" {
        out.append(HPACK_404_TEXT[..]);
    } else {
        if status == 204 { out.push(0x89); }
        else if status == 304 { out.push(0x8b); }
        else if status == 404 { out.push(0x8d); }
        else if status == 500 { out.push(0x8e); }
        else {
            hpack_encode_int(out, 8, 4, 0);
            hpack_encode_dec_str(out, status);
        }
        if content_type.len > 0 && status != 204 && status != 304 {
            hpack_encode_int(out, 31, 4, 0);
            hpack_encode_str(out, content_type);
        }
    }
    if content_len >= 0 && status != 204 && status != 304 {
        out.append(HPACK_CL_NAME[..]);
        hpack_encode_dec_str(out, content_len);
    }
}

// Shared RFC 7541 field decoder: returns (no, nl, vo, vl, status) where status = 1 (header),
// 0 (table-size update, skip), -1 (decode error).
fn hpack_decode_field(t: HpackTable&, blk: const u8[:], pos: i64&, out_buf: u8[>..]&) -> i64, i64, i64, i64, i64 {
    if pos < 0 || pos >= blk.len { return 0, 0, 0, 0, -1; }
    let b = blk[pos];
    if (b & 128) != 0 {
        // Indexed Header Field (RFC 7541 §6.1)
        let idx, ok = hpack_decode_int(blk, pos, 7);
        if !ok { return 0, 0, 0, 0, -1; }
        let n0, nl0, v0, vl0, ok2 = hpack_append_entry(t, idx, out_buf, true);
        if !ok2 { return 0, 0, 0, 0, -1; }
        return n0, nl0, v0, vl0, 1;
    }
    if (b & 64) == 0 && (b & 32) != 0 {
        // Dynamic Table Size Update (§6.3): update limit (<= 4096) and immediately evict excess.
        let ns, ok = hpack_decode_int(blk, pos, 5);
        if !ok || ns > HPACK_MAX_CAP { return 0, 0, 0, 0, -1; }
        t.max_size = ns;
        hpack_evict_to(t, ns);
        return 0, 0, 0, 0, 0;
    }
    // Literal Header Field (§6.2.1 incremental indexing when bit 6 set, else §6.2.2/§6.2.3).
    let inc = (b & 64) != 0;
    let idx, ok = hpack_decode_int(blk, pos, if inc { 6 } else { 4 });
    if !ok { return 0, 0, 0, 0, -1; }
    var no: i64 = 0; var nl: i64 = 0;
    if idx > 0 {
        let n0, nl0, _, _, ok2 = hpack_append_entry(t, idx, out_buf, false);
        if !ok2 { return 0, 0, 0, 0, -1; }
        no = n0; nl = nl0;
    } else {
        no = out_buf.len;
        if !hpack_decode_str_append(blk, pos, out_buf) { return 0, 0, 0, 0, -1; }
        nl = out_buf.len - no;
    }
    let vo = out_buf.len;
    if !hpack_decode_str_append(blk, pos, out_buf) { return 0, 0, 0, 0, -1; }
    let vl = out_buf.len - vo;
    if inc { hpack_dyn_add(t, out_buf[no..no + nl], out_buf[vo..vo + vl]); }
    return no, nl, vo, vl, 1;
}

// Compact single-pass HTTP/2 decoded request (`53A-SEC-P0` WEB-02: unified H1/H2 security header slots!).
struct H2Req {
    method_off:         i64     = 0, method_len:         i64 = 0,
    path_off:           i64     = 0, path_len:           i64 = 0,
    query_off:          i64     = 0, query_len:          i64 = 0,
    auth_off:           i64     = 0, auth_len:           i64 = 0,
    traceparent_off:    i64     = 0, traceparent_len:    i64 = 0,
    x_gfork_lsn_off:    i64     = 0, x_gfork_lsn_len:    i64 = 0,
    last_event_id_off:  i64     = 0, last_event_id_len:  i64 = 0,
    origin_off:         i64     = 0, origin_len:         i64 = 0,
    sec_fetch_site_off: i64     = 0, sec_fetch_site_len: i64 = 0,
    host_off:           i64     = 0, host_len:           i64 = 0,
    if_none_match_off:  i64      = 0, if_none_match_len:  i64 = 0,
    range_off:          i64      = 0, range_len:          i64 = 0,
    cookie_len:         i64      = 0,
    accept_enc:         u8       = 0,
    cookie_buf:         u8[2048] = [0; 2048],
    buf:                u8[>..]  = [],
}

pure fn h2_req_method(r: const H2Req&) -> const u8[:] {
    return r.buf[r.method_off..r.method_off + r.method_len];
}
pure fn h2_req_path(r: const H2Req&) -> const u8[:] {
    return r.buf[r.path_off..r.path_off + r.path_len];
}
pure fn h2_req_query(r: const H2Req&) -> const u8[:] {
    return r.buf[r.query_off..r.query_off + r.query_len];
}
pure fn h2_req_auth(r: const H2Req&) -> const u8[:] {
    return r.buf[r.auth_off..r.auth_off + r.auth_len];
}
pure fn h2_req_traceparent(r: const H2Req&) -> const u8[:] {
    return r.buf[r.traceparent_off..r.traceparent_off + r.traceparent_len];
}
pure fn h2_req_gfork_lsn(r: const H2Req&) -> const u8[:] {
    return r.buf[r.x_gfork_lsn_off..r.x_gfork_lsn_off + r.x_gfork_lsn_len];
}
pure fn h2_req_last_event_id(r: const H2Req&) -> const u8[:] {
    return r.buf[r.last_event_id_off..r.last_event_id_off + r.last_event_id_len];
}
pure fn h2_req_cookie(r: const H2Req&) -> const u8[:] {
    return r.cookie_buf[0..r.cookie_len];
}
pure fn h2_req_origin(r: const H2Req&) -> const u8[:] {
    return r.buf[r.origin_off..r.origin_off + r.origin_len];
}
pure fn h2_req_sec_fetch_site(r: const H2Req&) -> const u8[:] {
    return r.buf[r.sec_fetch_site_off..r.sec_fetch_site_off + r.sec_fetch_site_len];
}
pure fn h2_req_host(r: const H2Req&) -> const u8[:] {
    return r.buf[r.host_off..r.host_off + r.host_len];
}
pure fn h2_req_if_none_match(r: const H2Req&) -> const u8[:] {
    return r.buf[r.if_none_match_off..r.if_none_match_off + r.if_none_match_len];
}
pure fn h2_req_range(r: const H2Req&) -> const u8[:] {
    return r.buf[r.range_off..r.range_off + r.range_len];
}

const HPACK_MAX_HEADERS: i64 = 128;
const HPACK_MAX_BUF:     i64 = 65536;

// Single-pass HPACK decoder extracting required `:method` & `:path` (split into path + query),
// `accept-encoding`, and `authorization`. Enforces RFC 7541 §4.2 (no mid-block dyn-table resize),
// RFC 9113 §8.3 (pseudo-headers first, no duplicate `:method`/`:path`/`:scheme`/`:authority`,
// lowercase-only header names), and DoS bounds (`HPACK_MAX_HEADERS`, `HPACK_MAX_BUF`).
fn hpack_decode_req(t: HpackTable&, blk: const u8[:], r: H2Req&) -> bool {
    r.buf.clear();
    r.cookie_len = 0;
    r.method_off = 0; r.method_len = 0;
    r.path_off = 0;   r.path_len = 0;
    r.query_off = 0;  r.query_len = 0;
    r.auth_off = 0;   r.auth_len = 0;
    r.traceparent_off = 0; r.traceparent_len = 0;
    r.x_gfork_lsn_off = 0; r.x_gfork_lsn_len = 0;
    r.last_event_id_off = 0; r.last_event_id_len = 0;
    r.origin_off = 0; r.origin_len = 0;
    r.sec_fetch_site_off = 0; r.sec_fetch_site_len = 0;
    r.host_off = 0; r.host_len = 0;
    r.if_none_match_off = 0; r.if_none_match_len = 0;
    r.range_off = 0; r.range_len = 0;
    r.accept_enc = ENC_NONE;
    if blk.len > HPACK_MAX_BUF { return false; }
    var pos: i64 = 0;
    var n_hdrs: i64 = 0;
    var saw_header = false;
    var saw_regular = false;
    var seen_method = false;
    var seen_path = false;
    var seen_scheme = false;
    var seen_authority = false;
    var seen_auth = false;
    var seen_origin = false;
    var seen_sfs = false;
    var seen_host_hdr = false;
    while pos < blk.len {
        let no, nl, vo, vl, st = hpack_decode_field(t, blk, pos, r.buf);
        if st < 0 { return false; }
        if r.buf.len > HPACK_MAX_BUF { return false; }
        if st == 0 {
            // RFC 7541 §4.2: Dynamic Table Size Update MUST occur only at the beginning of the header block.
            if saw_header { return false; }
            continue;
        }
        saw_header = true;
        n_hdrs += 1;
        if n_hdrs > HPACK_MAX_HEADERS || nl <= 0 { return false; }
        let nm = r.buf[no..no + nl];
        let vl_slice = r.buf[vo..vo + vl];
        // RFC 9113 §8.2.1: reject CTLs/CR/LF/NUL in all header values.
        if !valid_http_field_val(vl_slice) { return false; }
        if nm[0] == ':' {
            // RFC 9113 §8.3: all pseudo-headers MUST precede regular header fields.
            if saw_regular { return false; }
            if nl == 5 && nm == ":path" {
                if seen_path || vl <= 0 { return false; }
                for pk in 0..vl {
                    let pb = vl_slice[pk];
                    if pb <= 0x20 || pb >= 0x7F { return false; }
                }
                seen_path = true;
                let qrel = find_byte(vl_slice, '?');
                if qrel >= 0 {
                    r.path_off = vo; r.path_len = qrel;
                    r.query_off = vo + qrel + 1; r.query_len = vl - (qrel + 1);
                } else {
                    r.path_off = vo; r.path_len = vl;
                    r.query_off = 0; r.query_len = 0;
                }
            } else if nl == 7 && nm == ":method" {
                if seen_method || vl <= 0 { return false; }
                if search::scan_fast(search::LUT_HTTP_TCHAR, vl_slice) != vl { return false; }
                seen_method = true;
                r.method_off = vo; r.method_len = vl;
            } else if nl == 7 && nm == ":scheme" {
                if seen_scheme || vl <= 0 { return false; }
                if vl_slice != "http" && vl_slice != "https" { return false; }
                seen_scheme = true;
            } else if nl == 10 && nm == ":authority" {
                if seen_authority { return false; }
                if vl > 0 && !valid_http_host(vl_slice) { return false; }
                seen_authority = true;
                r.host_off = vo; r.host_len = vl;
            } else {
                // Unknown request pseudo-header (RFC 9113 §8.3.1).
                return false;
            }
        } else {
            saw_regular = true;
            // RFC 9113 §8.2.1: regular field names MUST be lowercase RFC 9110 tchar (no uppercase, CTL, space, delimiters).
            for k in 0..nl {
                let ch = nm[k];
                if (ch >= 'A' && ch <= 'Z') || search::lut_has(search::LUT_HTTP_TCHAR, ch) { return false; }
            }
            // RFC 9113 §8.2.2: forbid HTTP/1.1 connection-specific headers (and `te` != `trailers`).
            if (nl == 10 && nm == "connection") || (nl == 10 && nm == "keep-alive") ||
               (nl == 16 && nm == "proxy-connection") || (nl == 17 && nm == "transfer-encoding") ||
               (nl == 7 && nm == "upgrade") || (nl == 2 && nm == "te" && vl_slice != "trailers") {
                return false;
            }
            if nl == 11 && nm == "traceparent" {
                r.traceparent_off = vo; r.traceparent_len = vl;
            } else if nl == 11 && nm == "x-gfork-lsn" {
                r.x_gfork_lsn_off = vo; r.x_gfork_lsn_len = vl;
            } else if nl == 13 && nm == "last-event-id" {
                r.last_event_id_off = vo; r.last_event_id_len = vl;
            } else if nl == 13 && nm == "authorization" {
                if seen_auth { return false; }
                seen_auth = true;
                r.auth_off = vo; r.auth_len = vl;
            } else if nl == 6 && nm == "cookie" {
                // RFC 9113 §8.2.3: join multiple H2 `cookie` fields with `"; "`!
                let sep_len: i64 = if r.cookie_len > 0 { 2 } else { 0 };
                if r.cookie_len + sep_len + vl > 2048 { return false; }
                if sep_len == 2 {
                    r.cookie_buf[r.cookie_len] = ';';
                    r.cookie_buf[r.cookie_len + 1] = ' ';
                    r.cookie_len += 2;
                }
                if vl > 0 {
                    copy_from(r.cookie_buf[r.cookie_len..r.cookie_len + vl], r.buf[vo..vo + vl]);
                    r.cookie_len += vl;
                }
            } else if nl == 6 && nm == "origin" {
                if seen_origin { return false; }
                seen_origin = true;
                r.origin_off = vo; r.origin_len = vl;
            } else if nl == 14 && nm == "sec-fetch-site" {
                if seen_sfs { return false; }
                seen_sfs = true;
                r.sec_fetch_site_off = vo; r.sec_fetch_site_len = vl;
            } else if nl == 4 && nm == "host" {
                // RFC 9113 §8.3.1: reject duplicate `host`, invalid host syntax, or mismatch against `:authority`!
                if seen_host_hdr || !valid_http_host(vl_slice) { return false; }
                seen_host_hdr = true;
                if seen_authority {
                    if !eq_ignore_ascii_case(r.buf[r.host_off..r.host_off + r.host_len], vl_slice) {
                        return false;
                    }
                } else {
                    r.host_off = vo; r.host_len = vl;
                }
            } else if nl == 13 && nm == "if-none-match" {
                r.if_none_match_off = vo; r.if_none_match_len = vl;
            } else if nl == 5 && nm == "range" {
                r.range_off = vo; r.range_len = vl;
            } else if nl == 15 && nm == "accept-encoding" {
                let enc = negotiate_encoding(vl_slice);
                if enc > r.accept_enc { r.accept_enc = enc; }
            }
        }
    }
    if !seen_method || !seen_path || !seen_scheme || r.method_len <= 0 || r.path_len <= 0 { return false; }
    let p0 = r.buf[r.path_off];
    if p0 != '/' && !(p0 == '*' && r.path_len == 1 && r.method_len == 7 && r.buf[r.method_off..r.method_off + 7] == "OPTIONS") {
        return false;
    }
    return true;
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

// Decodes an HPACK header block directly into `out_buf` (0 temp allocs, 0 double copies).
fn hpack_decode_block(t: HpackTable&, blk: const u8[:],
                      out_buf: u8[>..]&, n_off: i64[>..]&, n_len: i64[>..]&,
                      v_off: i64[>..]&, v_len: i64[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < blk.len {
        let no, nl, vo, vl, st = hpack_decode_field(t, blk, pos, out_buf);
        if st < 0 { return false; }
        if st == 0 { continue; }
        n_off.push(no); n_len.push(nl);
        v_off.push(vo); v_len.push(vl);
    }
    return true;
}

// ---- HTTP/2 Connection & Stream Flow-Control State Machine (`docs/design/http2_conn.tla`) ----

const H2S_IDLE:        u8 = 0;
const H2S_OPEN:        u8 = 1;
const H2S_HALF_CLOSED: u8 = 2;
const H2S_CLOSED:      u8 = 3;

soa struct H2Stream {
    id:    u32,
    state: u8,
    win:   i32,
}

root struct H2Conn {
    conn_win:     i64           = 65535,
    closed_count: i64           = 0,
    last_id:      u32           = 0,
    goaway:       bool          = false,
    streams:      H2Stream[>..] = [],
}

// O(log N) binary search (`streams.id` is strictly increasing by `h2_open_stream`).
fn h2_find_stream(c: const H2Conn&, sid: u32) -> i64 {
    var lo: i64 = 0;
    var hi: i64 = c.streams.len;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        let cur = c.streams.id[mid];
        if cur < sid { lo = mid + 1; }
        else if cur > sid { hi = mid; }
        else { return mid; }
    }
    return -1;
}

// Enforces `docs/design/http2_conn.tla`: strictly increasing odd stream IDs, never after GOAWAY.
fn h2_open_stream(c: H2Conn&, sid: u32, end_stream: bool) -> bool {
    if c.goaway || sid == 0 || (sid & 1) == 0 || sid <= c.last_id { return false; }
    c.last_id = sid;
    c.streams.push(H2Stream {
        id:    sid,
        state: if end_stream { H2S_HALF_CLOSED } else { H2S_OPEN },
        win:   H2_INIT_WIN as! i32,
    });
    return true;
}

fn h2_consume_send_window(c: H2Conn&, sid: u32, bytes: i64) -> bool {
    if bytes < 0 || c.conn_win < bytes { return false; }
    let idx = h2_find_stream(c, sid);
    if idx < 0 { return false; }
    let st = c.streams.state[idx];
    if st != H2S_OPEN && st != H2S_HALF_CLOSED { return false; }
    let cur_win: i64 = c.streams.win[idx];
    if cur_win < bytes { return false; }
    c.conn_win -= bytes;
    c.streams.win[idx] = (cur_win - bytes) as! i32;
    return true;
}

fn h2_apply_window_update(c: H2Conn&, sid: u32, inc: i64) -> bool {
    if inc <= 0 { return false; }
    if sid == 0 {
        if inc > H2_MAX_WIN - c.conn_win { return false; }
        c.conn_win += inc;
        return true;
    }
    let idx = h2_find_stream(c, sid);
    if idx < 0 || c.streams.state[idx] == H2S_CLOSED { return false; }
    let cur: i64 = c.streams.win[idx];
    if inc > H2_MAX_WIN - cur { return false; }
    c.streams.win[idx] = (cur + inc) as! i32;
    return true;
}

fn h2_close_stream(c: H2Conn&, sid: u32) {
    let idx = h2_find_stream(c, sid);
    if idx >= 0 && c.streams.state[idx] != H2S_CLOSED {
        c.streams.state[idx] = H2S_CLOSED;
        c.closed_count += 1;
    }
    // Compact closed entries in amortized O(1) once enough closed slots accumulate.
    if c.closed_count >= 128 {
        var keep: i64 = 0;
        for i in 0..c.streams.len {
            if c.streams.state[i] != H2S_CLOSED {
                if keep != i {
                    c.streams.id[keep] = c.streams.id[i];
                    c.streams.state[keep] = c.streams.state[i];
                    c.streams.win[keep] = c.streams.win[i];
                }
                keep += 1;
            }
        }
        if keep < c.streams.len {
            c.streams.resize(keep, H2Stream { id: 0, state: H2S_IDLE, win: 0 });
        }
        c.closed_count = 0;
    }
}

fn h2_send_goaway(c: H2Conn&) {
    c.goaway = true;
}

// ============================================================================
// Zero-Cost Linear Dual-Port Protocol Obligations & Sealed Proof Witnesses
// (0 new reserved keywords — uses Goose's existing `linear` + `sealed`!)
// ============================================================================

sealed struct ResponsePort {}
sealed struct StreamPort {}

// Creates a zero-byte linear HTTP response obligation: every handler path MUST consume it
// via exactly one terminal call (`send_response`, `start_sse_response`, or `abort_response`).
trusted fn open_response(id: i64 = 0) -> linear ResponsePort {
    let _ = id;
    return ResponsePort {};
}

trusted fn send_response(port: linear ResponsePort, out: u8[>..]&,
                         status: i64, content_type: const u8[:], body: const u8[:],
                         keep_alive: bool = true) {
    let _ .= port;
    write_response(out, status, content_type, body, keep_alive);
}

// Consumes `ResponsePort` by appending a pre-baked complete HTTP/1.1 response verbatim (0 formatting).
trusted fn send_response_raw(port: linear ResponsePort, out: u8[>..]&, raw_resp: const u8[:]) {
    let _ .= port;
    out.append(raw_resp);
}

// Zero-copy streaming body framing: writes headers with a 10-digit OWS `Content-Length` slot
// so callers render directly into `out`, then `end_response` patches the exact length in-place!
struct BodyPort { sealed cl_pos: i64, sealed body_start: i64 }

const DEC_PAIRS:  const u8[:] = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
const HEX_DIGITS: const u8[:] = "0123456789abcdef";

const HDR_200_HTML_PREFIX: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ";
const HDR_200_JSON_PREFIX: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ";
const HDR_200_TEXT_PREFIX: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ";

trusted fn begin_response(port: linear ResponsePort, out: u8[>..]&,
                          status: i64, content_type: const u8[:],
                          keep_alive: bool = true) -> linear BodyPort {
    let _ .= port;
    if status == 200 && content_type == "text/html; charset=utf-8" {
        out.append(HDR_200_HTML_PREFIX);
    } else if status == 200 && content_type == "application/json" {
        out.append(HDR_200_JSON_PREFIX);
    } else if status == 200 && content_type == "text/plain" {
        out.append(HDR_200_TEXT_PREFIX);
    } else {
        assert(search::find_any(search::LUT_CRLF, content_type) < 0);
        format(out, "HTTP/1.1 ", status, " ", status_reason(status),
               "\r\nContent-Type: ", content_type,
               "\r\nContent-Length: ");
    }
    let cl_pos = out.len;
    out.append("          ");
    out.append(if keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
    return BodyPort { cl_pos: cl_pos, body_start: out.len };
}

trusted fn end_response(port: linear BodyPort, out: u8[>..]&) {
    var v = out.len - port.body_start;
    assert(v >= 0 && v < 10000000000);
    var p = port.cl_pos + 9;
    if v == 0 {
        out[p] = '0';
        return;
    }
    while v >= 100 {
        let rem = (v % 100) * 2;
        v /= 100;
        out[p - 1] = DEC_PAIRS[rem];
        out[p] = DEC_PAIRS[rem + 1];
        p -= 2;
    }
    if v >= 10 {
        let rem = v * 2;
        out[p - 1] = DEC_PAIRS[rem];
        out[p] = DEC_PAIRS[rem + 1];
    } else {
        out[p] = ('0' + (v as! u8));
    }
}

// Single-pass zero-copy HTTP/1.1 chunked framing (mirrors `BodyPort`):
// reserves an 8-hex-digit size prefix (leading zeros are RFC 9112 §7.1 compliant), lets callers
// write directly into `out`, and `end_chunk` patches the exact hex length + `\r\n` in-place!
struct ChunkPort { sealed len_pos: i64, sealed data_start: i64 }

trusted fn begin_chunk(out: u8[>..]&) -> linear ChunkPort {
    let lp = out.len;
    out.append("00000000\r\n");
    return ChunkPort { len_pos: lp, data_start: out.len };
}

trusted fn end_chunk(port: linear ChunkPort, out: u8[>..]&) {
    let n = out.len - port.data_start;
    if n <= 0 {
        // Empty chunk: rewind the 10-byte placeholder so we never emit a premature terminator!
        out.resize(port.len_pos, 0);
        return;
    }
    assert(n <= 0xFFFFFFFF);
    var v = n as! u64;
    for k in 0..8 {
        out[port.len_pos + 7 - k] = HEX_DIGITS[(v & 15) as i64];
        v >>= 4;
    }
    out.append("\r\n");
}

trusted fn start_sse_response(port: linear ResponsePort, out: u8[>..]&) -> linear StreamPort {
    let _ .= port;
    write_sse_headers(out);
    return StreamPort {};
}

trusted fn finish_stream(port: linear StreamPort, out: u8[>..]&) {
    let _ .= port;
    write_chunk_end(out);
}

trusted fn abort_response(port: linear ResponsePort) {
    let _ .= port;
}

// Backward-compatible re-exports of UTF-8 witnesses lifted to `stdlib/std.goose`.
type ValidUtf8Witness = ::ValidUtf8Witness;

fn prove_utf8(s: const u8[:]) -> ValidUtf8Witness, bool {
    return ::prove_utf8(s);
}

type ValidUtf8Slice = ::ValidUtf8Slice;

pure fn validate_utf8_slice(s: const u8[:]) -> ValidUtf8Slice, bool {
    return ::validate_utf8_slice(s);
}

pure inline fn utf8_bytes(w: ValidUtf8Slice) -> const u8[:] {
    return ::utf8_bytes(w);
}

sealed struct AsciiSlice {
    raw: const u8[:] = "",
}

pure fn validate_ascii_slice(s: const u8[:]) -> AsciiSlice, bool {
    var i: i64 = 0;
    while i + 16 <= s.len {
        if vsimd::movemask_u8x16(vsimd::load_u8x16(s, i)) != 0 { return AsciiSlice { raw: s[0..0] }, false; }
        i += 16;
    }
    if i + 8 <= s.len {
        if (load_le64(s, i) & 0x8080808080808080) != 0 { return AsciiSlice { raw: s[0..0] }, false; }
        i += 8;
    }
    while i < s.len {
        if s[i] >= 128 { return AsciiSlice { raw: s[0..0] }, false; }
        i += 1;
    }
    return AsciiSlice { raw: s }, true;
}

pure inline fn ascii_bytes(w: AsciiSlice) -> const u8[:] {
    return w.raw;
}

// ---- HTTP/1.1 Client, Cookie & MIME Helpers ----

fn write_request(out: u8[>..]&, method: const u8[:], path: const u8[:], host: const u8[:],
                 body: const u8[:] = "", content_type: const u8[:] = "",
                 extra_headers: const u8[:] = "", keep_alive: bool = true) {
    assert(search::find_any(search::LUT_CRLF, method) < 0 &&
           search::find_any(search::LUT_CRLF, path) < 0 &&
           search::find_any(search::LUT_CRLF, host) < 0 &&
           (content_type.len == 0 || search::find_any(search::LUT_CRLF, content_type) < 0));
    format(out, method, " ", path, " HTTP/1.1\r\nHost: ", host, "\r\n");
    if content_type.len > 0 { format(out, "Content-Type: ", content_type, "\r\n"); }
    if body.len > 0 { format(out, "Content-Length: ", body.len, "\r\n"); }
    if extra_headers.len > 0 { out.append(extra_headers); }
    out.append(if keep_alive { "Connection: keep-alive\r\n\r\n" } else { "Connection: close\r\n\r\n" });
    if body.len > 0 { out.append(body); }
}

root struct Response {
    status:   i64            = 0,
    headers:  ReqHeader[>..] = [],
    body_off: i64            = 0,
    body_len: i64            = 0,
}

pure fn resp_body(raw: const u8[:], resp: const Response&) -> const u8[:] {
    return raw[resp.body_off..resp.body_off + resp.body_len];
}

pure fn resp_header(raw: const u8[:], resp: const Response&, name: const u8[:]) -> const u8[:], bool {
    for i in 0..resp.headers.len {
        let nl = resp.headers.name_len[i] as i64;
        if nl != name.len { continue; }
        let no = resp.headers.name_off[i] as i64;
        if eq_ignore_ascii_case(raw[no..no + nl], name) {
            let vo = resp.headers.val_off[i] as i64;
            let vl = resp.headers.val_len[i] as i64;
            return raw[vo..vo + vl], true;
        }
    }
    return raw[0..0], false;
}

// Parses an HTTP/1.1 response from `buf`. Returns total bytes consumed, 0 if incomplete, -1 if malformed.
fn parse_response(buf: const u8[:], resp: Response&) -> i64 {
    resp.status = 0;
    resp.headers.clear();
    resp.body_off = 0;
    resp.body_len = 0;
    let first_end = find_crlf_fast(buf);
    if first_end < 0 {
        if find_byte(buf, '\n') >= 0 { return -1; }
        return if buf.len > 8192 { -1 } else { 0 };
    }
    let line = buf[..first_end];
    if line.len < 12 || line[0..7] != "HTTP/1." || (line[7] != '0' && line[7] != '1') || line[8] != ' ' {
        return -1;
    }
    if line.len > 12 && line[12] != ' ' { return -1; }
    if line.len > 13 && !valid_http_field_val(line[13..]) { return -1; }
    let st, sok = parse_dec_i64(line[9..12]);
    if !sok || st < 100 || st > 599 { return -1; }
    resp.status = st;

    var pos = first_end + 2;
    var cl: i64 = 0;
    var saw_cl = false;
    var nhdrs: i64 = 0;
    loop {
        let rel = find_crlf_fast(buf[pos..]);
        if rel < 0 {
            if find_byte(buf[pos..], '\n') >= 0 { return -1; }
            return if buf.len - pos > 32768 { -1 } else { 0 };
        }
        if rel == 0 {
            pos += 2;
            break;
        }
        nhdrs += 1;
        if nhdrs > MAX_HEADERS || pos > 65536 { return -1; }
        let hline = buf[pos..pos + rel];
        let colon = search::scan_fast(search::LUT_HTTP_TCHAR, hline);
        if colon <= 0 || colon >= hline.len || colon > 65535 || hline[colon] != ':' { return -1; }
        var vs = colon + 1;
        while vs < hline.len && (hline[vs] == ' ' || hline[vs] == '\t') { vs += 1; }
        var ve = hline.len;
        while ve > vs && (hline[ve - 1] == ' ' || hline[ve - 1] == '\t') { ve -= 1; }
        if ve - vs > 65535 { return -1; }
        let name = hline[..colon];
        let val = hline[vs..ve];
        if !valid_http_field_val(val) { return -1; }
        resp.headers.push(ReqHeader {
            name_off: pos as! u32,
            name_len: colon as! u16,
            val_off:  (pos + vs) as! u32,
            val_len:  (ve - vs) as! u16,
        });
        if eq_ignore_ascii_case(name, "content-length") {
            if saw_cl { return -1; } // RFC 9112 §6.3 reject duplicate Content-Length
            let v, ok = parse_dec_i64(val);
            if !ok || v < 0 { return -1; }
            cl = v;
            saw_cl = true;
        } else if eq_ignore_ascii_case(name, "transfer-encoding") {
            return -1; // chunked responses not framed by fixed Content-Length parser
        }
        pos += rel + 2;
    }
    if (st >= 100 && st < 200) || st == 204 || st == 304 {
        resp.body_off = pos;
        resp.body_len = 0;
        return pos;
    }
    if cl > buf.len - pos { return 0; }
    resp.body_off = pos;
    resp.body_len = cl;
    return pos + cl;
}

// Extracts the value of cookie `name` from a `Cookie:` header (`a=1; b=2`).
pure fn parse_cookie(header: const u8[:], name: const u8[:]) -> const u8[:], bool {
    var pos: i64 = 0;
    while pos < header.len {
        while pos < header.len && (header[pos] == ' ' || header[pos] == '\t' || header[pos] == ';') { pos += 1; }
        if pos >= header.len { break; }
        let semi = find_byte(header[pos..], ';');
        let end = if semi < 0 { header.len } else { pos + semi };
        let pair = header[pos..end];
        let eq = find_byte(pair, '=');
        if eq > 0 {
            var ke = eq;
            while ke > 0 && (pair[ke - 1] == ' ' || pair[ke - 1] == '\t') { ke -= 1; }
            if pair[..ke] == name {
                var vs = eq + 1;
                var ve = pair.len;
                while vs < ve && (pair[vs] == ' ' || pair[vs] == '\t') { vs += 1; }
                while ve > vs && (pair[ve - 1] == ' ' || pair[ve - 1] == '\t') { ve -= 1; }
                return pair[vs..ve], true;
            }
        }
        pos = end + 1;
    }
    return header[0..0], false;
}

// Maps common file extensions (with or without leading '.') to MIME types (Stage 32D O(1) `match` trie).
pure fn mime_for_ext(ext0: const u8[:]) -> const u8[:] {
    let ext = if ext0.len > 0 && ext0[0] == '.' { ext0[1..] } else { ext0 };
    if ext.len < 2 || ext.len > 4 { return "application/octet-stream"; }
    var low: u8[4] = [0; 4];
    for i in 0..ext.len {
        let c = ext[i];
        low[i] = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
    }
    return match low[..ext.len] {
        "html", "htm" => "text/html; charset=utf-8",
        "css"         => "text/css; charset=utf-8",
        "js", "mjs"   => "application/javascript; charset=utf-8",
        "json"        => "application/json; charset=utf-8",
        "txt"         => "text/plain; charset=utf-8",
        "svg"         => "image/svg+xml",
        "png"         => "image/png",
        "jpg", "jpeg" => "image/jpeg",
        "webp"        => "image/webp",
        "wasm"        => "application/wasm",
        "ico"         => "image/x-icon",
        _             => "application/octet-stream",
    };
}

// ---- `53C-WEB-BATTERIES`: Zero-Copy `application/x-www-form-urlencoded` & RFC 7578 Multipart ----

const MAX_FORM_FIELDS:            i64 = 1024;
const MAX_MULTIPART_PARTS:        i64 = 128;
const MAX_MULTIPART_PART_HEADERS: i64 = 32;

// Strict form-urlencoded decoder: maps raw `'+'` -> `' '` and percent-decodes `%XX` fail-closed
// (`%2B` decodes to `'+'`, never `' '`). Restores `out` on failure.
fn decode_form_component(out: u8[>..]&, s: const u8[:]) -> bool {
    let start = out.len;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if c == '+' {
            out.push(' ');
            i += 1;
        } else if c == '%' {
            if i + 2 >= s.len { out.resize(start, 0); return false; }
            let hi = ascii::hex_value(s[i + 1]);
            let lo = ascii::hex_value(s[i + 2]);
            if hi < 0 || lo < 0 { out.resize(start, 0); return false; }
            out.push(((hi << 4) | lo) as! u8);
            i += 3;
        } else {
            out.push(c);
            i += 1;
        }
    }
    return true;
}

// Iterates `application/x-www-form-urlencoded` pairs reusing caller `k_buf`/`v_buf` (`0` per-field allocs).
// Caps at `MAX_FORM_FIELDS` (1024) and fails closed on any malformed `%XX`.
fn parse_form_urlencoded<F>(body: const u8[:], k_buf: u8[>..]&, v_buf: u8[>..]&) -> bool {
    if body.len == 0 { return true; }
    var pos: i64 = 0;
    var count: i64 = 0;
    while pos <= body.len {
        let amp = find_byte(body[pos..], '&');
        let end = if amp < 0 { body.len } else { pos + amp };
        let pair = body[pos..end];
        if pair.len > 0 {
            count += 1;
            if count > MAX_FORM_FIELDS { return false; }
            let eq = find_byte(pair, '=');
            let kr = if eq < 0 { pair } else { pair[..eq] };
            let vr = if eq < 0 { pair[0..0] } else { pair[eq + 1..] };
            k_buf.clear();
            v_buf.clear();
            if !decode_form_component(k_buf, kr) || !decode_form_component(v_buf, vr) { return false; }
            F(k_buf[..], v_buf[..]);
        }
        if amp < 0 { break; }
        pos = end + 1;
    }
    return true;
}

struct MultipartPart {
    name:         const u8[:],
    filename:     const u8[:],
    content_type: const u8[:],
    headers:      const u8[:],
    data:         const u8[:],
}

// Finds next `;` outside RFC 9110 quoted strings (prevents quoted-semicolon parameter smuggling).
pure fn find_unquoted_semi(s: const u8[:]) -> i64 {
    var in_q = false;
    var i: i64 = 0;
    while i < s.len {
        let c = s[i];
        if in_q {
            if c == '\\' && i + 1 < s.len { i += 2; continue; }
            if c == '"' { in_q = false; }
        } else {
            if c == '"' { in_q = true; }
            else if c == ';' { return i; }
        }
        i += 1;
    }
    return -1;
}

fn extract_multipart_boundary(ct: const u8[:], out: u8[:]) -> i64 {
    if ct.len < 10 || !eq_ignore_ascii_case(ct[..10], "multipart/") { return -1; }
    var pos: i64 = 10;
    var found_len: i64 = -1;
    while pos < ct.len {
        let semi = find_unquoted_semi(ct[pos..]);
        if semi < 0 { break; }
        pos += semi + 1;
        while pos < ct.len && (ct[pos] == ' ' || ct[pos] == '\t') { pos += 1; }
        if pos + 9 <= ct.len && eq_ignore_ascii_case(ct[pos..pos + 9], "boundary=") {
            if found_len >= 0 { return -1; } // reject duplicate boundary=
            var p = pos + 9;
            var n: i64 = 0;
            if p < ct.len && ct[p] == '"' {
                p += 1;
                while p < ct.len && ct[p] != '"' {
                    if ct[p] == '\\' && p + 1 < ct.len { p += 1; }
                    let ch = ct[p];
                    if ch < 0x20 || ch == 0x7F || n >= 70 || n >= out.len { return -1; }
                    out[n] = ch; n += 1; p += 1;
                }
                if p >= ct.len || ct[p] != '"' { return -1; }
                p += 1;
                while p < ct.len && (ct[p] == ' ' || ct[p] == '\t') { p += 1; }
                if p < ct.len && ct[p] != ';' { return -1; }
            } else {
                while p < ct.len && ct[p] != ';' && ct[p] != ' ' && ct[p] != '\t' {
                    let ch = ct[p];
                    if ch < 0x20 || ch == 0x7F || ch == '"' || n >= 70 || n >= out.len { return -1; }
                    out[n] = ch; n += 1; p += 1;
                }
                while p < ct.len && (ct[p] == ' ' || ct[p] == '\t') { p += 1; }
                if p < ct.len && ct[p] != ';' { return -1; }
            }
            if n < 1 || n > 70 || out[n - 1] == ' ' { return -1; }
            found_len = n;
            pos = p;
        }
    }
    return found_len;
}

pure fn extract_cd_param(val: const u8[:], param: const u8[:]) -> const u8[:] {
    var pos: i64 = 0;
    while pos < val.len {
        let semi = find_unquoted_semi(val[pos..]);
        if semi < 0 { break; }
        pos += semi + 1;
        while pos < val.len && (val[pos] == ' ' || val[pos] == '\t') { pos += 1; }
        if pos + param.len + 1 <= val.len &&
           eq_ignore_ascii_case(val[pos..pos + param.len], param) &&
           val[pos + param.len] == '=' {
            let v0 = pos + param.len + 1;
            if v0 < val.len && val[v0] == '"' {
                var q = v0 + 1;
                while q < val.len {
                    if val[q] == '\\' && q + 1 < val.len { q += 2; continue; }
                    if val[q] == '"' { return val[v0 + 1..q]; }
                    q += 1;
                }
                return val[0..0];
            }
            var ve = v0;
            while ve < val.len && val[ve] != ';' && val[ve] != ' ' && val[ve] != '\t' { ve += 1; }
            return val[v0..ve];
        }
    }
    return val[0..0];
}

// Zero-copy RFC 7578 `multipart/form-data` scanner: stack `u8[74]` delimiter, exact boundary match
// (no prefix match), fail closed on missing closing `--boundary--`, capped at `MAX_MULTIPART_PARTS` &
// `MAX_MULTIPART_PART_HEADERS`, yielding borrowed slices into `body` (`0` allocations).
fn each_multipart_part<F>(content_type: const u8[:], body: const u8[:]) -> bool {
    var delim: u8[74] = [0; 74];
    delim[0] = '-'; delim[1] = '-';
    let blen = extract_multipart_boundary(content_type, delim[2..]);
    if blen <= 0 { return false; }
    let dlen = blen + 2;
    let d = delim[..dlen];

    // Locate first exact delimiter (either at byte 0 or after `\r\n`), always requiring exact suffix `\r\n` or `--`.
    var pos: i64 = -1;
    var scan: i64 = 0;
    while scan < body.len {
        let hit = find_bytes(body[scan..], d);
        if hit < 0 { break; }
        let at = scan + hit;
        let after = at + dlen;
        let prev_ok = at == 0 || (at >= 2 && body[at - 2] == '\r' && body[at - 1] == '\n');
        let next_ok = (after + 2 <= body.len && body[after] == '\r' && body[after + 1] == '\n') ||
                      (after + 2 <= body.len && body[after] == '-' && body[after + 1] == '-');
        if prev_ok && next_ok { pos = at; break; }
        scan = at + 1;
    }
    if pos < 0 { return false; }

    var parts: i64 = 0;
    loop {
        let after_d = pos + dlen;
        if after_d + 2 <= body.len && body[after_d] == '-' && body[after_d + 1] == '-' {
            // Closing delimiter `--boundary--`: allow EOF, optional OWS, or `\r\n` epilogue.
            let tail = after_d + 2;
            if tail == body.len ||
               (tail + 2 <= body.len && body[tail] == '\r' && body[tail + 1] == '\n') ||
               body[tail] == ' ' || body[tail] == '\t' {
                return true;
            }
            return false;
        }
        if after_d + 2 > body.len || body[after_d] != '\r' || body[after_d + 1] != '\n' { return false; }
        parts += 1;
        if parts > MAX_MULTIPART_PARTS { return false; }
        let hdr_start = after_d + 2;
        var hp = hdr_start;
        var nhdrs: i64 = 0;
        var p_name = body[0..0];
        var p_file = body[0..0];
        var p_ct = body[0..0];
        var found_end = false;
        while hp < body.len {
            let eol = find_crlf_fast(body[hp..]);
            if eol < 0 { return false; }
            if eol == 0 { found_end = true; break; }
            nhdrs += 1;
            if nhdrs > MAX_MULTIPART_PART_HEADERS { return false; }
            let hline = body[hp..hp + eol];
            let col = find_byte(hline, ':');
            if col <= 0 { return false; }
            let hn = hline[..col];
            var vs = col + 1;
            var ve = hline.len;
            while vs < ve && (hline[vs] == ' ' || hline[vs] == '\t') { vs += 1; }
            while ve > vs && (hline[ve - 1] == ' ' || hline[ve - 1] == '\t') { ve -= 1; }
            let hv = hline[vs..ve];
            if eq_ignore_ascii_case(hn, "content-disposition") {
                p_name = extract_cd_param(hv, "name");
                p_file = extract_cd_param(hv, "filename");
            } else if eq_ignore_ascii_case(hn, "content-type") {
                p_ct = hv;
            }
            hp += eol + 2;
        }
        if !found_end { return false; }
        let hdrs_slice = body[hdr_start..hp];
        let data_start = hp + 2;
        // Scan for next exact `\r\n--boundary` followed by `\r\n` or `--` (skip prefix matches!).
        var next_pos: i64 = -1;
        var scan = data_start;
        while scan < body.len {
            let hit = find_bytes(body[scan..], d);
            if hit < 0 { break; }
            let at = scan + hit;
            let nxt = at + dlen;
            if at >= data_start + 2 && body[at - 2] == '\r' && body[at - 1] == '\n' &&
               ((nxt + 2 <= body.len && body[nxt] == '\r' && body[nxt + 1] == '\n') ||
                (nxt + 2 <= body.len && body[nxt] == '-' && body[nxt + 1] == '-')) {
                next_pos = at;
                break;
            }
            scan = at + 1;
        }
        if next_pos < 0 { return false; }
        F(MultipartPart {
            name: p_name,
            filename: p_file,
            content_type: p_ct,
            headers: hdrs_slice,
            data: body[data_start..next_pos - 2],
        });
        pos = next_pos;
    }
    return false;
}
