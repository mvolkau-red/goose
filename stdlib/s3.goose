// Stage 37A-3: Pure-Goose S3 / MinIO / R2 Object Store Client (AWS SigV4).
// - Implements the shared `<C>` `ObjectStore` ADL seam (`::obj_has`, `::obj_put`,
//   `::obj_get`, `::obj_get_range`, `::obj_put_if_absent` via `If-None-Match: *`,
//   `::obj_put_cas` via `If-Match: <etag>`, `::obj_del`, `::obj_list` w/ ListObjectsV2 pagination).
// - Reuses `stdlib/http_client.goose`, `stdlib/crypto.goose` (SHA-256 / HMAC-SHA256),
//   `stdlib/storage_sim.goose` (`OBJ_*` constants), and `stdlib/time.goose`.
import std;
import os;
import time;
import crypto;
import base64;
import storage_sim;
import http_client;
import search;
import csr;

namespace s3;

const OBJ_OK:  i64 = storage_sim::OBJ_OK;
const OBJ_404: i64 = storage_sim::OBJ_404;
const OBJ_412: i64 = storage_sim::OBJ_412;
const OBJ_ERR: i64 = storage_sim::OBJ_ERR;

const MAX_LIST_PAGES:   i64 = 1000;
const MAX_WORM_RET_SEC: i64 = 3153600000; // 100-year cap prevents i64 / year-9999 overflow in `format_time`

struct S3Config {
    endpoint:      u8[] = "",       // e.g. "http://127.0.0.1:9000" or "https://s3.us-east-1.amazonaws.com"
    region:        u8[] = "us-east-1",
    bucket:        u8[] = "",
    access_key:    u8[] = "",
    secret_key:    u8[] = "",
    session_token: u8[] = "",
    allow_local:         bool = false,    // false = SSRF-safe public HTTPS by default!
    timeout_ms:          i64  = 15000,
    max_retries:         i64  = 4,        // Jittered retries on 503/429/5xx/transport (never terminal 4xx)
    retry_base_ms:       i64  = 50,
    retry_max_ms:        i64  = 2000,
    worm_compliance_sec: i64  = 0,        // >0 sends S3 Object Lock COMPLIANCE + SHA-256 checksum on PUT
    verify_tls:          bool = true,     // CP-011: TLS certificate verification forwarded to http_client
    min_tls13:           bool = true,     // Require TLS 1.3 minimum by default
    ca_pem:              u8[] = "",       // Optional PEM CA bundle override
}

root struct S3Client {
    endpoint:            u8[>..]                  = [],
    region:              u8[>..]                  = [],
    bucket:              u8[>..]                  = [],
    access_key:          u8[>..]                  = [],
    secret_key:          u8[>..]                  = [],
    session_token:       u8[>..]                  = [],
    ca_pem:              u8[>..]                  = [],
    allow_local:         bool                     = false,
    verify_tls:          bool                     = true,
    min_tls13:           bool                     = true,
    timeout_ms:          i64                      = 15000,
    max_retries:         i64                      = 4,
    worm_compliance_sec: i64                      = 0,
    retry_pol:           http_client::RetryPolicy   = http_client::RetryPolicy {},
    dns:                 http_client::DnsCache      = http_client::DnsCache {},
    pool:                http_client::HttpConnPool  = http_client::HttpConnPool {},
    last_status:         i64                      = 0,
    last_ttfb_ms:        i64                      = 0,
    last_total_ms:       i64                      = 0,
    retries_total:       i64                      = 0,
    throttles_503:       i64                      = 0,
    last_err:            u8[>..]                  = [],
}

fn client_close(c: S3Client&) {
    http_client::pool_close(c.pool);
    if c.access_key.len > 0 { secure_zero(c.access_key[..]); c.access_key.clear(); }
    if c.secret_key.len > 0 { secure_zero(c.secret_key[..]); c.secret_key.clear(); }
    if c.session_token.len > 0 { secure_zero(c.session_token[..]); c.session_token.clear(); }
}

fn client_init(c: S3Client&, cfg: S3Config) {
    http_client::pool_close(c.pool);
    c.endpoint.clear();      c.endpoint.append(cfg.endpoint[..]);
    c.region.clear();        c.region.append(cfg.region[..]);
    c.bucket.clear();        c.bucket.append(cfg.bucket[..]);
    c.access_key.clear();    c.access_key.append(cfg.access_key[..]);
    c.secret_key.clear();    c.secret_key.append(cfg.secret_key[..]);
    c.session_token.clear(); c.session_token.append(cfg.session_token[..]);
    c.ca_pem.clear();        c.ca_pem.append(cfg.ca_pem[..]);
    c.allow_local         = cfg.allow_local;
    c.verify_tls          = cfg.verify_tls;
    c.min_tls13           = cfg.min_tls13;
    c.timeout_ms          = cfg.timeout_ms;
    c.max_retries         = if cfg.max_retries < 0 { 0 } else { cfg.max_retries };
    c.worm_compliance_sec = clamp(cfg.worm_compliance_sec, 0, MAX_WORM_RET_SEC);
    c.retry_pol           = http_client::RetryPolicy {
        max_attempts:   c.max_retries + 1,
        base_ms:        cfg.retry_base_ms,
        max_backoff_ms: cfg.retry_max_ms,
        ..
    };
    c.dns.ttl_ms          = 60000;
    c.last_status         = 0;
    c.last_ttfb_ms        = 0;
    c.last_total_ms       = 0;
    c.retries_total       = 0;
    c.throttles_503       = 0;
    c.last_err.clear();
}

// ---- RFC 3986 URI Percent-Encoding for AWS SigV4 (SIMD `search::LUT_URL_ENC`) ----

fn uri_encode(s: const u8[:], encode_slash: bool, out: u8[>..]&) {
    let hex = "0123456789ABCDEF";
    var pos: i64 = 0;
    while pos < s.len {
        let clean = search::scan_fast(search::LUT_URL_ENC, s[pos..]);
        if clean > 0 { out.append(s[pos..pos + clean]); pos += clean; }
        if pos >= s.len { break; }
        let b = s[pos];
        if !encode_slash && b == '/' {
            out.push('/');
        } else {
            out.push('%');
            out.push(hex[((b >> 4) & 15) as i64]);
            out.push(hex[(b & 15) as i64]);
        }
        pos += 1;
    }
}

pure fn hex_val(b: u8) -> i64 { ascii::hex_value(b) }

// Formats UTC `WallSec` into AWS SigV4 `amz_date` (`YYYYMMDDTHHMMSSZ`, 16B) and `date_stamp` (`YYYYMMDD`, 8B).
fn format_amz_dates(wall: time::WallSec, amz_date: u8[>..]&, date_stamp: u8[>..]&) {
    amz_date.clear();
    date_stamp.clear();
    var rfc: u8[>..] = [];
    time::format_time(rfc, wall.sec); // "YYYY-MM-DDTHH:MM:SSZ" (20B)
    date_stamp.append(rfc[0..4]);
    date_stamp.append(rfc[5..7]);
    date_stamp.append(rfc[8..10]);
    amz_date.append(date_stamp[..]);
    amz_date.push('T');
    amz_date.append(rfc[11..13]);
    amz_date.append(rfc[14..16]);
    amz_date.append(rfc[17..19]);
    amz_date.push('Z');
}

// Extracts canonical `Host` header value from an origin-only endpoint URL (stripping default `:443`/`:80`
// to match `http_client`'s wire `Host:` header verbatim, and rejecting non-root paths/queries/fragments).
pure fn endpoint_host(ep: const u8[:]) -> const u8[:] {
    var start: i64 = 0;
    var is_https = false;
    if ep.len >= 8 && eq_ignore_ascii_case(ep[..8], "https://") {
        start = 8;
        is_https = true;
    } else if ep.len >= 7 && eq_ignore_ascii_case(ep[..7], "http://") {
        start = 7;
    } else {
        return "";
    }
    var trimmed_end = ep.len;
    while trimmed_end > start && ep[trimmed_end - 1] == '/' { trimmed_end -= 1; }
    let auth = ep[start..trimmed_end];
    if auth.len == 0 { return ""; }
    for b in auth {
        if b <= 0x20 || b == 0x7F || b == '/' || b == '?' || b == '#' || b == '@' {
            return "";
        }
    }
    if is_https && auth.len > 4 && auth[auth.len - 4..] == ":443" {
        return auth[..auth.len - 4];
    }
    if !is_https && auth.len > 3 && auth[auth.len - 3..] == ":80" {
        return auth[..auth.len - 3];
    }
    return auth;
}

pure fn trim_ows(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t') { b -= 1; }
    return s[a..b];
}

struct SigHdr {
    n_off: i64 = 0,
    n_len: i64 = 0,
    v_off: i64 = 0,
    v_len: i64 = 0,
}

fn push_sig_hdr(arena: u8[>..]&, list: SigHdr[>..]&, name: const u8[:], val: const u8[:]) {
    let no = arena.len;
    for b in name {
        arena.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b });
    }
    let nl = arena.len - no;
    let tv = trim_ows(val);
    let vo = arena.len;
    var prev_sp = false;
    for b in tv {
        if b == ' ' || b == '\t' {
            if !prev_sp { arena.push(' '); prev_sp = true; }
        } else {
            arena.push(b);
            prev_sp = false;
        }
    }
    let vl = arena.len - vo;
    list.push(SigHdr { n_off: no, n_len: nl, v_off: vo, v_len: vl });
}

pure fn bytes_lt(a: const u8[:], b: const u8[:]) -> bool {
    let m = if a.len < b.len { a.len } else { b.len };
    for i in 0..m {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

// Derives AWS SigV4 signing key (`kSigning`) and zeroizes intermediate key material.
fn sigv4_signing_key(secret_key: const u8[:], date_stamp: const u8[:],
                     region: const u8[:], service: const u8[:]) -> u8[32] {
    var k_init: u8[>..] = [];
    k_init.append("AWS4");
    k_init.append(secret_key);
    var k_date = crypto::hmac_sha256(k_init[..], date_stamp);
    secure_zero(k_init[..]);
    var k_region = crypto::hmac_sha256(k_date[..], region);
    secure_zero(k_date[..]);
    var k_service = crypto::hmac_sha256(k_region[..], service);
    secure_zero(k_region[..]);
    let k_signing = crypto::hmac_sha256(k_service[..], "aws4_request");
    secure_zero(k_service[..]);
    return k_signing;
}

// Computes AWS Signature Version 4 `Authorization` header value (sorts all canonical headers alphabetically
// and applies SigV4 Trimall, deterministic & testable against official AWS vectors).
fn sigv4_authorization(method: const u8[:], canonical_uri: const u8[:], canonical_query: const u8[:],
                       host: const u8[:], region: const u8[:], service: const u8[:],
                       access_key: const u8[:], secret_key: const u8[:],
                       amz_date: const u8[:], date_stamp: const u8[:],
                       payload_sha256_hex: const u8[:],
                       extra_signed_hdrs: const u8[:], // optional "name:val\n..." lines
                       extra_signed_names: const u8[:], // kept for API compatibility
                       session_token: const u8[:],
                       auth_out: u8[>..]&) {
    let _ = extra_signed_names;
    auth_out.clear();
    var h_arena: u8[>..] = [];
    var hdrs: SigHdr[>..] = [];
    push_sig_hdr(h_arena, hdrs, "host", host);
    push_sig_hdr(h_arena, hdrs, "x-amz-content-sha256", payload_sha256_hex);
    push_sig_hdr(h_arena, hdrs, "x-amz-date", amz_date);
    if session_token.len > 0 {
        push_sig_hdr(h_arena, hdrs, "x-amz-security-token", session_token);
    }
    // Parse any newline-delimited extra headers (`name:val\n`) and sort together with standard headers!
    var ep: i64 = 0;
    while ep < extra_signed_hdrs.len {
        let rel_nl = find_byte(extra_signed_hdrs[ep..], '\n');
        let nl = if rel_nl >= 0 { ep + rel_nl } else { extra_signed_hdrs.len };
        let line = extra_signed_hdrs[ep..nl];
        let col = find_byte(line, ':');
        if col > 0 {
            push_sig_hdr(h_arena, hdrs, trim_ows(line[..col]), line[col + 1..]);
        }
        ep = nl + 1;
    }
    // Insertion sort by lowercase header name (<= 8 headers).
    for i in 1..hdrs.len {
        let cur = hdrs[i];
        var j = i - 1;
        while j >= 0 && bytes_lt(h_arena[cur.n_off..cur.n_off + cur.n_len],
                                 h_arena[hdrs[j].n_off..hdrs[j].n_off + hdrs[j].n_len]) {
            hdrs[j + 1] = hdrs[j];
            j -= 1;
        }
        hdrs[j + 1] = cur;
    }

    var canon_hdrs: u8[>..] = [];
    var signed_hdrs: u8[>..] = [];
    for i in 0..hdrs.len {
        let h = hdrs[i];
        let nm = h_arena[h.n_off..h.n_off + h.n_len];
        let vl = h_arena[h.v_off..h.v_off + h.v_len];
        canon_hdrs.append(nm);
        canon_hdrs.push(':');
        canon_hdrs.append(vl);
        canon_hdrs.push('\n');
        if i > 0 { signed_hdrs.push(';'); }
        signed_hdrs.append(nm);
    }

    var canon_req: u8[>..] = [];
    canon_req.append(method);
    canon_req.push('\n');
    canon_req.append(canonical_uri);
    canon_req.push('\n');
    canon_req.append(canonical_query);
    canon_req.push('\n');
    canon_req.append(canon_hdrs[..]);
    canon_req.push('\n');
    canon_req.append(signed_hdrs[..]);
    canon_req.push('\n');
    canon_req.append(payload_sha256_hex);

    var canon_hash: u8[>..] = [];
    crypto::sha256_hex(canon_req[..], canon_hash);

    var scope: u8[>..] = [];
    scope.append(date_stamp);
    scope.push('/');
    scope.append(region);
    scope.push('/');
    scope.append(service);
    scope.append("/aws4_request");

    var sts: u8[>..] = [];
    sts.append("AWS4-HMAC-SHA256\n");
    sts.append(amz_date);
    sts.push('\n');
    sts.append(scope[..]);
    sts.push('\n');
    sts.append(canon_hash[..]);

    var k_signing = sigv4_signing_key(secret_key, date_stamp, region, service);
    let sig = crypto::hmac_sha256(k_signing[..], sts[..]);
    secure_zero(k_signing[..]);

    var sig_hex: u8[>..] = [];
    crypto::to_hex(sig[..], sig_hex);

    auth_out.append("AWS4-HMAC-SHA256 Credential=");
    auth_out.append(access_key);
    auth_out.push('/');
    auth_out.append(scope[..]);
    auth_out.append(", SignedHeaders=");
    auth_out.append(signed_hdrs[..]);
    auth_out.append(", Signature=");
    auth_out.append(sig_hex[..]);
}

// Stage 37C: AWS SigV4 Query-String Presigned URL (`GET` / `PUT`) over `S3Config`.
// Bounded `expires_sec` in `1..604800` (7-day AWS max), origin-pinned via `endpoint_host`,
// and optionally signs exact `content-length` on `PUT` (`content_length > 0`) for bounded uploads!
const MAX_PRESIGN_EXPIRES: i64 = 604800;
const MAX_PRESIGN_WALL_SEC: i64 = 253402300799; // 9999-12-31T23:59:59Z

pure fn has_ctrl_byte(s: const u8[:]) -> bool {
    for b in s { if b < 0x20 || b == 0x7F { return true; } }
    return false;
}

pure fn has_dot_segment(k: const u8[:]) -> bool {
    var pos: i64 = 0;
    while pos <= k.len {
        var end = pos;
        while end < k.len && k[end] != '/' { end += 1; }
        let seg = k[pos..end];
        if seg == "." || seg == ".." { return true; }
        if end >= k.len { break; }
        pos = end + 1;
    }
    return false;
}

fn presign_url(cfg: const S3Config&, method: const u8[:], key: const u8[:],
               now: time::WallSec, expires_sec: i64, content_length: i64,
               url_out: u8[>..]&) -> bool {
    url_out.clear();
    if method != "GET" && method != "PUT" && method != "HEAD" && method != "DELETE" { return false; }
    if now.sec < 0 || now.sec > MAX_PRESIGN_WALL_SEC { return false; }
    if expires_sec < 1 || expires_sec > MAX_PRESIGN_EXPIRES || content_length < 0 { return false; }
    if key.len == 0 || cfg.bucket.len == 0 || cfg.region.len == 0 ||
       cfg.access_key.len == 0 || cfg.secret_key.len == 0 { return false; }
    if has_ctrl_byte(cfg.endpoint[..]) || has_ctrl_byte(key) || has_ctrl_byte(cfg.bucket[..]) ||
       has_ctrl_byte(cfg.region[..]) || has_ctrl_byte(cfg.access_key[..]) ||
       has_ctrl_byte(cfg.session_token[..]) { return false; }
    let host_raw = endpoint_host(cfg.endpoint[..]);
    if host_raw.len == 0 { return false; }
    var host_lc: u8[>..] = [];
    for b in host_raw { host_lc.push(if b >= 'A' && b <= 'Z' { b + 32 } else { b }); }

    var ep_base = cfg.endpoint[..];
    while ep_base.len > 0 && ep_base[ep_base.len - 1] == '/' { ep_base = ep_base[..ep_base.len - 1]; }

    var canon_uri: u8[>..] = [];
    canon_uri.push('/');
    uri_encode(cfg.bucket[..], true, canon_uri);
    canon_uri.push('/');
    var k_trim = key;
    while k_trim.len > 0 && k_trim[0] == '/' { k_trim = k_trim[1..]; }
    if k_trim.len == 0 || has_dot_segment(k_trim) { return false; }
    uri_encode(k_trim, false, canon_uri);

    var amz_date: u8[>..] = [];
    var date_stamp: u8[>..] = [];
    format_amz_dates(now, amz_date, date_stamp);

    var scope: u8[>..] = [];
    format(scope, date_stamp[..], "/", cfg.region[..], "/s3/aws4_request");
    var cred_raw: u8[>..] = [];
    format(cred_raw, cfg.access_key[..], "/", scope[..]);

    let sign_cl = (method == "PUT" && content_length > 0);
    let signed_hdrs: const u8[:] = if sign_cl { "content-length;host" } else { "host" };

    // AWS SigV4 canonical query string (strictly sorted by query parameter name):
    // X-Amz-Algorithm, X-Amz-Credential, X-Amz-Date, X-Amz-Expires, [X-Amz-Security-Token], X-Amz-SignedHeaders.
    var canon_query: u8[>..] = [];
    canon_query.append("X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=");
    uri_encode(cred_raw[..], true, canon_query);
    format(canon_query, "&X-Amz-Date=", amz_date[..], "&X-Amz-Expires=", expires_sec);
    if cfg.session_token.len > 0 {
        canon_query.append("&X-Amz-Security-Token=");
        uri_encode(cfg.session_token[..], true, canon_query);
    }
    canon_query.append("&X-Amz-SignedHeaders=");
    uri_encode(signed_hdrs, true, canon_query);

    var canon_hdrs: u8[>..] = [];
    if sign_cl { format(canon_hdrs, "content-length:", content_length, "\n"); }
    format(canon_hdrs, "host:", host_lc[..], "\n");

    var canon_req: u8[>..] = [];
    format(canon_req, method, "\n", canon_uri[..], "\n", canon_query[..], "\n",
           canon_hdrs[..], "\n", signed_hdrs, "\nUNSIGNED-PAYLOAD");

    var canon_hash: u8[>..] = [];
    crypto::sha256_hex(canon_req[..], canon_hash);

    var sts: u8[>..] = [];
    format(sts, "AWS4-HMAC-SHA256\n", amz_date[..], "\n", scope[..], "\n", canon_hash[..]);

    var k_signing = sigv4_signing_key(cfg.secret_key[..], date_stamp[..], cfg.region[..], "s3");
    let sig = crypto::hmac_sha256(k_signing[..], sts[..]);
    secure_zero(k_signing[..]);

    var sig_hex: u8[>..] = [];
    crypto::to_hex(sig[..], sig_hex);

    format(url_out, ep_base, canon_uri[..], "?", canon_query[..], "&X-Amz-Signature=", sig_hex[..]);
    return true;
}

fn presign_get(cfg: const S3Config&, key: const u8[:], now: time::WallSec,
               expires_sec: i64, url_out: u8[>..]&) -> bool {
    return presign_url(cfg, "GET", key, now, expires_sec, 0, url_out);
}

fn presign_put(cfg: const S3Config&, key: const u8[:], now: time::WallSec,
               expires_sec: i64, content_length: i64, url_out: u8[>..]&) -> bool {
    return presign_url(cfg, "PUT", key, now, expires_sec, content_length, url_out);
}

// Internal signed S3 HTTP request execution with jittered 503/429/5xx retry + optional Object Lock WORM.
fn s3_exec(c: S3Client&, method: const u8[:], key: const u8[:], query: const u8[:],
           body: const u8[:], extra_name: const u8[:], extra_val: const u8[:],
           resp: http_client::Response&) -> bool {
    c.last_status = 0;
    c.last_ttfb_ms = 0;
    c.last_total_ms = 0;
    c.last_err.clear();
    let host = endpoint_host(c.endpoint[..]);
    if host.len == 0 || c.bucket.len == 0 {
        c.last_err.append("s3: invalid endpoint or empty bucket");
        return false;
    }

    var canon_uri: u8[>..] = [];
    canon_uri.push('/');
    uri_encode(c.bucket[..], true, canon_uri);
    if key.len > 0 {
        if key[0] != '/' { canon_uri.push('/'); }
        uri_encode(key, false, canon_uri);
    }

    var url: u8[>..] = [];
    var ep_len = c.endpoint.len;
    while ep_len > 0 && c.endpoint[ep_len - 1] == '/' { ep_len -= 1; }
    url.append(c.endpoint[..ep_len]);
    url.append(canon_uri[..]);
    if query.len > 0 {
        url.push('?');
        url.append(query);
    }

    let payload_dig = crypto::sha256(body);
    var payload_hex: u8[>..] = [];
    crypto::to_hex(payload_dig[..], payload_hex);

    let use_worm = method == "PUT" && key.len > 0 && c.worm_compliance_sec > 0;
    var csum_b64: u8[>..] = [];
    if use_worm { base64::encode(csum_b64, payload_dig[..]); }

    let max_attempts = if c.max_retries > 0 { c.max_retries + 1 } else { 1 };
    let sc = time::system_clock();

    for attempt in 0..max_attempts {
        let wall = time::clock_wall(sc);
        var amz_date: u8[>..] = [];
        var date_stamp: u8[>..] = [];
        format_amz_dates(wall, amz_date, date_stamp);
        var retain_iso: u8[>..] = [];
        var extra_canon: u8[>..] = [];
        if extra_name.len > 0 {
            extra_canon.append(extra_name);
            extra_canon.push(':');
            extra_canon.append(extra_val);
            extra_canon.push('\n');
        }
        if use_worm {
            let ret_sec = clamp(wall.sec, 0, MAX_PRESIGN_WALL_SEC - c.worm_compliance_sec) + c.worm_compliance_sec;
            time::format_time(retain_iso, ret_sec);
            extra_canon.append("x-amz-checksum-sha256:");
            extra_canon.append(csum_b64[..]);
            extra_canon.append("\nx-amz-object-lock-mode:COMPLIANCE\nx-amz-object-lock-retain-until-date:");
            extra_canon.append(retain_iso[..]);
            extra_canon.push('\n');
        }

        var auth_val: u8[>..] = [];
        sigv4_authorization(method, canon_uri[..], query, host, c.region[..], "s3",
                            c.access_key[..], c.secret_key[..],
                            amz_date[..], date_stamp[..], payload_hex[..],
                            extra_canon[..], "", c.session_token[..], auth_val);

        var hdrs: http_client::Header[>..] = [];
        hdrs.push(http_client::Header { name: "x-amz-content-sha256", value: payload_hex[..] });
        hdrs.push(http_client::Header { name: "x-amz-date", value: amz_date[..] });
        if c.session_token.len > 0 {
            hdrs.push(http_client::Header { name: "x-amz-security-token", value: c.session_token[..] });
        }
        if extra_name.len > 0 {
            hdrs.push(http_client::Header { name: extra_name, value: extra_val });
        }
        if use_worm {
            hdrs.push(http_client::Header { name: "x-amz-checksum-sha256", value: csum_b64[..] });
            hdrs.push(http_client::Header { name: "x-amz-object-lock-mode", value: "COMPLIANCE" });
            hdrs.push(http_client::Header { name: "x-amz-object-lock-retain-until-date", value: retain_iso[..] });
        }
        hdrs.push(http_client::Header { name: "Authorization", value: auth_val[..] });

        let opts = http_client::RequestOpts {
            timeout_ms:    c.timeout_ms,
            max_redirects: 0,
            allow_local:   c.allow_local,
            verify_tls:    c.verify_tls,
            min_tls13:     c.min_tls13,
            ca_pem:        c.ca_pem[..],
        };
        http_client::request_pooled(method, url[..], hdrs[..], body, opts, c.dns, c.pool, resp);
        c.last_status = resp.status;
        c.last_ttfb_ms = resp.ttfb_ms;
        c.last_total_ms = resp.total_ms;

        let throttled = resp.ok && (resp.status == 503 || resp.status == 429);
        if throttled { c.throttles_503 += 1; }
        // Only retry transient transport errors or retryable 503/429/5xx statuses — never local SSRF/validation rejections!
        let retryable = resp.transport_err || (resp.ok && http_client::is_retryable_status(resp.status));
        if !retryable { break; }
        if attempt + 1 < max_attempts {
            c.retries_total += 1;
            let delay_ms = http_client::retry_backoff_ms(c.retry_pol, attempt);
            if delay_ms > 0 { sleep_ms(delay_ms); }
        }
    }
    if !resp.ok {
        c.last_err.append(resp.err[..]);
        return false;
    }
    return true;
}

pure fn contains_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 || needle.len > hay.len { return false; }
    for i in 0..hay.len - needle.len + 1 {
        if hay[i..i + needle.len] == needle { return true; }
    }
    return false;
}

// Creates bucket if missing (sends LocationConstraint outside `us-east-1` and verifies ownership on 409).
fn ensure_bucket(c: S3Client&) -> bool {
    var body: u8[>..] = [];
    if c.region.len > 0 && c.region[..] != "us-east-1" {
        body.append("<CreateBucketConfiguration><LocationConstraint>");
        body.append(c.region[..]);
        body.append("</LocationConstraint></CreateBucketConfiguration>");
    }
    var resp = http_client::Response {};
    if !s3_exec(c, "PUT", "", "", body[..], "", "", resp) { return false; }
    if resp.status == 200 || resp.status == 204 { return true; }
    if resp.status == 409 {
        if contains_sub(resp.body[..], "BucketAlreadyOwnedByYou") { return true; }
        // Some S3-compatible servers return generic 409; verify ownership via HEAD bucket == 200.
        var hresp = http_client::Response {};
        if s3_exec(c, "HEAD", "", "", "", "", "", hresp) && hresp.status == 200 { return true; }
    }
    return false;
}

// Stage 45B (`CP-031`) + Step 46-0 (`CP-156`/`CP-157`): Concurrent keep-alive S3 range fetcher
// (`S3RangePool` persistent workers + one-shot `get_ranges_par`, canonical `csr::CsrBytes` output!).
struct ByteRange {
    off: i64 = 0,
    len: i64 = 0,
}

fn get_ranges_seq(c: S3Client&, key: const u8[:], ranges: const ByteRange[:], out: csr::CsrBytes&) -> bool {
    var tmp: u8[>..] = [];
    for i in 0..ranges.len {
        tmp.clear();
        if !::obj_get_range(c, key, ranges[i].off, ranges[i].len, tmp) {
            csr::csr_clear(out);
            return false;
        }
        let _ = csr::csr_push(out, tmp[..]);
    }
    return true;
}

#if TARGET_OS != "wasi" {
struct RangeRes {
    batch_id: u64     = 0,
    idx:      i64     = 0,
    ok:       bool    = false,
    data:     u8[>..] = [],
}

struct RangePoolTask {
    stop:     bool  = false,
    batch_id: u64   = 0,
    reply:    i64   = 0,
    key:      u8[]  = [],
    idxs:     i64[] = [],
    offs:     i64[] = [],
    lens:     i64[] = [],
}

fn s3_worker_init_client(cli: S3Client&, ep: const u8[:], reg: const u8[:], bkt: const u8[:],
                         ak: const u8[:], sk: const u8[:], tok: const u8[:], ca: const u8[:],
                         flags: i64, timeout_ms: i64, max_retries: i64,
                         retry_base_ms: i64, retry_max_ms: i64, worm_sec: i64) {
    client_init(cli, S3Config {
        endpoint: ep, region: reg, bucket: bkt,
        access_key: ak, secret_key: sk, session_token: tok,
        allow_local: (flags & 1) != 0, timeout_ms: timeout_ms, max_retries: max_retries,
        retry_base_ms: retry_base_ms, retry_max_ms: retry_max_ms,
        worm_compliance_sec: worm_sec, verify_tls: (flags & 2) != 0, min_tls13: (flags & 4) != 0,
        ca_pem: ca, ..
    });
}

thread_fn s3_range_worker(parent: i64, batch_id: u64, ep: u8[>..], reg: u8[>..], bkt: u8[>..],
                          ak: u8[>..], var sk: u8[>..], var tok: u8[>..], ca: u8[>..], key: u8[>..],
                          idxs: i64[>..], offs: i64[>..], lens: i64[>..],
                          flags: i64, timeout_ms: i64, max_retries: i64,
                          retry_base_ms: i64, retry_max_ms: i64, worm_sec: i64) {
    var cli = S3Client {};
    s3_worker_init_client(cli, ep[..], reg[..], bkt[..], ak[..], sk[..], tok[..], ca[..],
                          flags, timeout_ms, max_retries, retry_base_ms, retry_max_ms, worm_sec);
    secure_zero(sk[..]);
    secure_zero(tok[..]);
    defer {
        secure_zero(cli.secret_key[..]);
        secure_zero(cli.session_token[..]);
        client_close(cli);
    }
    for j in 0..idxs.len {
        var out: u8[>..] = [];
        let ok = ::obj_get_range(cli, key[..], offs[j], lens[j], out);
        let _ = mput(parent, RangeRes { batch_id: batch_id, idx: idxs[j], ok: ok, data: copy(out) });
    }
}

thread_fn s3_range_pool_worker(ep: u8[>..], reg: u8[>..], bkt: u8[>..],
                               ak: u8[>..], var sk: u8[>..], var tok: u8[>..], ca: u8[>..],
                               flags: i64, timeout_ms: i64, max_retries: i64,
                               retry_base_ms: i64, retry_max_ms: i64, worm_sec: i64) {
    var cli = S3Client {};
    s3_worker_init_client(cli, ep[..], reg[..], bkt[..], ak[..], sk[..], tok[..], ca[..],
                          flags, timeout_ms, max_retries, retry_base_ms, retry_max_ms, worm_sec);
    secure_zero(sk[..]);
    secure_zero(tok[..]);
    defer {
        secure_zero(cli.secret_key[..]);
        secure_zero(cli.session_token[..]);
        client_close(cli);
    }
    loop {
        let task = mget<RangePoolTask>();
        if task.stop { break; }
        for j in 0..task.idxs.len {
            var out: u8[>..] = [];
            let ok = ::obj_get_range(cli, task.key[..], task.offs[j], task.lens[j], out);
            let _ = mput(task.reply, RangeRes { batch_id: task.batch_id, idx: task.idxs[j], ok: ok, data: copy(out) });
        }
    }
}

// Shared `batch_id`-tagged mailbox collector (ignores late replies from any previously timed-out batch!).
fn collect_range_results(n: i64, batch_id: u64, timeout_ms: i64, sleep_s: f64,
                         out: csr::CsrBytes&) -> bool {
    var all_ok = true;
    var tmp_buf: u8[>..] = [];
    var tmp_offs: i64[>..] = []; tmp_offs.resize(n, 0);
    var tmp_lens: i64[>..] = []; tmp_lens.resize(n, 0);
    var seen: bool[>..] = []; seen.resize(n, false);
    let wait_ms = if timeout_ms > 0 { min(timeout_ms, 60000) * 2 } else { 30000 };
    let deadline_ns = clock_ns() + wait_ms * time::NS_PER_MS;
    var got_cnt: i64 = 0;
    while got_cnt < n {
        let r, got = mpoll<RangeRes>();
        if got {
            if r.batch_id != batch_id { continue; }
            got_cnt += 1;
            if !r.ok || r.idx < 0 || r.idx >= n || seen[r.idx] {
                all_ok = false;
            } else {
                seen[r.idx] = true;
                tmp_offs[r.idx] = tmp_buf.len;
                tmp_lens[r.idx] = r.data.len;
                tmp_buf.append(r.data[..]);
            }
            continue;
        }
        if clock_ns() >= deadline_ns {
            all_ok = false;
            break;
        }
        sleep(sleep_s);
    }
    for i in 0..n { if !seen[i] { all_ok = false; } }
    if !all_ok {
        csr::csr_clear(out);
        return false;
    }
    for i in 0..n {
        let _ = csr::csr_push(out, tmp_buf[tmp_offs[i]..tmp_offs[i] + tmp_lens[i]]);
    }
    return true;
}
}

// Persistent warm keep-alive worker pool (`CP-157`): amortizes thread spawn & TCP/TLS handshake
// across repeated `s3_range_pool_get` batches (0 per-call spawn/dial overhead, batch_id-safe!).
root struct S3RangePool {
    workers:        i64[>..] = [],
    next_batch_id:  u64      = 1,
    timeout_ms:     i64      = 15000,
    max_retries:    i64      = 4,
    retry_base_ms:  i64      = 50,
    retry_max_ms:   i64      = 2000,
    worm_sec:       i64      = 0,
    endpoint:       u8[>..]  = [],
    region:         u8[>..]  = [],
    bucket:         u8[>..]  = [],
    access_key:     u8[>..]  = [],
    secret_key:     u8[>..]  = [],
    tok:            u8[>..]  = [],
    ca_pem:         u8[>..]  = [],
    flags:          i64      = 0,
}

fn s3_range_pool_open(pool: S3RangePool&, cfg: const S3Config&, n_workers: i64 = 4) {
    s3_range_pool_close(pool);
    pool.timeout_ms = cfg.timeout_ms;
    pool.max_retries = cfg.max_retries;
    pool.retry_base_ms = cfg.retry_base_ms;
    pool.retry_max_ms = cfg.retry_max_ms;
    pool.worm_sec = cfg.worm_compliance_sec;
    let flags: i64 = (if cfg.allow_local { 1 } else { 0 }) | (if cfg.verify_tls { 2 } else { 0 }) | (if cfg.min_tls13 { 4 } else { 0 });
    pool.flags = flags;
    #if TARGET_OS == "wasi" {
        pool.endpoint.clear(); pool.endpoint.append(cfg.endpoint[..]);
        pool.region.clear(); pool.region.append(cfg.region[..]);
        pool.bucket.clear(); pool.bucket.append(cfg.bucket[..]);
        pool.access_key.clear(); pool.access_key.append(cfg.access_key[..]);
        pool.secret_key.clear(); pool.secret_key.append(cfg.secret_key[..]);
        pool.tok.clear(); pool.tok.append(cfg.session_token[..]);
        pool.ca_pem.clear(); pool.ca_pem.append(cfg.ca_pem[..]);
    } else {
        let nw = clamp(n_workers, 1, 16);
        for _ in 0..nw {
            var ep_c: u8[>..] = []; ep_c.append(cfg.endpoint[..]);
            var rg_c: u8[>..] = []; rg_c.append(cfg.region[..]);
            var bk_c: u8[>..] = []; bk_c.append(cfg.bucket[..]);
            var ak_c: u8[>..] = []; ak_c.append(cfg.access_key[..]);
            var sk_c: u8[>..] = []; sk_c.append(cfg.secret_key[..]);
            var tk_c: u8[>..] = []; tk_c.append(cfg.session_token[..]);
            var ca_c: u8[>..] = []; ca_c.append(cfg.ca_pem[..]);
            pool.workers.push(thread_spawn(s3_range_pool_worker, copy(ep_c), copy(rg_c), copy(bk_c),
                                           copy(ak_c), copy(sk_c), copy(tk_c), copy(ca_c),
                                           flags, cfg.timeout_ms, cfg.max_retries,
                                           cfg.retry_base_ms, cfg.retry_max_ms, cfg.worm_compliance_sec));
            secure_zero(sk_c[..]);
            secure_zero(tk_c[..]);
        }
    }
}

fn s3_range_pool_close(pool: S3RangePool&) {
    #if TARGET_OS != "wasi" {
        for tid in pool.workers {
            let _ = mput(tid, RangePoolTask { stop: true, .. });
        }
        for tid in pool.workers {
            let _ = thread_wait(tid);
        }
        pool.workers.clear();
        while true {
            let _, stale = mpoll<RangeRes>();
            if !stale { break; }
        }
    }
    secure_zero(pool.secret_key[..]); pool.secret_key.clear();
    secure_zero(pool.tok[..]); pool.tok.clear();
}

fn s3_range_pool_get(pool: S3RangePool&, key: const u8[:], ranges: const ByteRange[:],
                     out: csr::CsrBytes&) -> bool {
    csr::csr_clear(out);
    let n = ranges.len;
    if n == 0 { return true; }
    #if TARGET_OS == "wasi" {
        var cli = S3Client {};
        client_init(cli, S3Config {
            endpoint: pool.endpoint[..], region: pool.region[..], bucket: pool.bucket[..],
            access_key: pool.access_key[..], secret_key: pool.secret_key[..], session_token: pool.tok[..],
            allow_local: (pool.flags & 1) != 0, timeout_ms: pool.timeout_ms, max_retries: pool.max_retries,
            retry_base_ms: pool.retry_base_ms, retry_max_ms: pool.retry_max_ms,
            worm_compliance_sec: pool.worm_sec, verify_tls: (pool.flags & 2) != 0,
            min_tls13: (pool.flags & 4) != 0, ca_pem: pool.ca_pem[..], ..
        });
        defer { secure_zero(cli.secret_key[..]); secure_zero(cli.session_token[..]); client_close(cli); }
        return get_ranges_seq(cli, key, ranges, out);
    } else {
        if pool.workers.len == 0 { return false; }
        let bid = pool.next_batch_id;
        pool.next_batch_id += 1;
        let nw = min(n, pool.workers.len);
        let me = worker_id();
        for w in 0..nw {
            var kcopy: u8[>..] = []; kcopy.append(key);
            var w_idxs: i64[>..] = [];
            var w_offs: i64[>..] = [];
            var w_lens: i64[>..] = [];
            var j = w;
            while j < n {
                w_idxs.push(j);
                w_offs.push(ranges[j].off);
                w_lens.push(ranges[j].len);
                j += nw;
            }
            let _ = mput(pool.workers[w], RangePoolTask {
                stop: false, batch_id: bid, reply: me, key: kcopy[..],
                idxs: w_idxs[..], offs: w_offs[..], lens: w_lens[..],
            });
        }
        return collect_range_results(n, bid, pool.timeout_ms, 0.0002, out);
    }
}

fn get_ranges_par(c: S3Client&, key: const u8[:], ranges: const ByteRange[:],
                  out: csr::CsrBytes&, max_workers: i64 = 8) -> bool {
    csr::csr_clear(out);
    let n = ranges.len;
    if n == 0 { return true; }
    // Sequential keep-alive fast path for 1 range, `max_workers <= 1`, or WASI.
    #if TARGET_OS == "wasi" {
        return get_ranges_seq(c, key, ranges, out);
    } else {
        if n <= 1 || max_workers <= 1 {
            return get_ranges_seq(c, key, ranges, out);
        }
        let nw = min(n, min(max_workers, 16));
        let flags: i64 = (if c.allow_local { 1 } else { 0 }) | (if c.verify_tls { 2 } else { 0 }) | (if c.min_tls13 { 4 } else { 0 });
        let me = worker_id();
        let bid = (clock_ns() as! u64) | 0x8000000000000000;
        var tids: i64[>..] = [];
        for w in 0..nw {
            var ep_c: u8[>..] = []; ep_c.append(c.endpoint[..]);
            var rg_c: u8[>..] = []; rg_c.append(c.region[..]);
            var bk_c: u8[>..] = []; bk_c.append(c.bucket[..]);
            var ak_c: u8[>..] = []; ak_c.append(c.access_key[..]);
            var sk_c: u8[>..] = []; sk_c.append(c.secret_key[..]);
            var tk_c: u8[>..] = []; tk_c.append(c.session_token[..]);
            var ca_c: u8[>..] = []; ca_c.append(c.ca_pem[..]);
            var kcopy: u8[>..] = []; kcopy.append(key);
            var w_idxs: i64[>..] = [];
            var w_offs: i64[>..] = [];
            var w_lens: i64[>..] = [];
            var j = w;
            while j < n {
                w_idxs.push(j);
                w_offs.push(ranges[j].off);
                w_lens.push(ranges[j].len);
                j += nw;
            }
            tids.push(thread_spawn(s3_range_worker, me, bid, copy(ep_c), copy(rg_c), copy(bk_c),
                                   copy(ak_c), copy(sk_c), copy(tk_c), copy(ca_c), copy(kcopy),
                                   copy(w_idxs), copy(w_offs), copy(w_lens),
                                   flags, c.timeout_ms, c.max_retries,
                                   c.retry_pol.base_ms, c.retry_pol.max_backoff_ms, c.worm_compliance_sec));
            secure_zero(sk_c[..]);
            secure_zero(tk_c[..]);
        }
        let ok = collect_range_results(n, bid, c.timeout_ms, 0.001, out);
        for tid in tids { let _ = thread_wait(tid); }
        while true {
            let _, stale = mpoll<RangeRes>();
            if !stale { break; }
        }
        if !ok {
            c.last_err.clear(); c.last_err.append("s3 get_ranges_par failed");
        }
        return ok;
    }
}

// ---- Shared `<C>` ObjectStore ADL Seam ----

fn ::obj_has(c: s3::S3Client&, key: const u8[:]) -> bool {
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "HEAD", key, "", "", "", "", resp) { return false; }
    return resp.status == 200;
}

fn ::obj_put(c: s3::S3Client&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> bool {
    etag_out.clear();
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "PUT", key, "", data, "", "", resp) { return false; }
    if resp.status < 200 || resp.status >= 300 { return false; }
    let _ = http_client::get_header(resp.headers[..], "etag", etag_out);
    return true;
}

fn ::obj_put_if_absent(c: s3::S3Client&, key: const u8[:], data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "PUT", key, "", data, "If-None-Match", "*", resp) { return s3::OBJ_ERR; }
    if resp.status == 412 || resp.status == 409 { return s3::OBJ_412; }
    if resp.status >= 200 && resp.status < 300 {
        let _ = http_client::get_header(resp.headers[..], "etag", etag_out);
        return s3::OBJ_OK;
    }
    return s3::OBJ_ERR;
}

fn ::obj_put_cas(c: s3::S3Client&, key: const u8[:], expected_etag: const u8[:],
                 data: const u8[:], etag_out: u8[>..]&) -> i64 {
    etag_out.clear();
    if expected_etag.len == 0 { return s3::OBJ_ERR; }
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "PUT", key, "", data, "If-Match", expected_etag, resp) { return s3::OBJ_ERR; }
    if resp.status == 412 || resp.status == 409 || resp.status == 404 { return s3::OBJ_412; }
    if resp.status >= 200 && resp.status < 300 {
        let _ = http_client::get_header(resp.headers[..], "etag", etag_out);
        return s3::OBJ_OK;
    }
    return s3::OBJ_ERR;
}

fn ::obj_get_status(c: s3::S3Client&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> i64 {
    out.clear();
    etag_out.clear();
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "GET", key, "", "", "", "", resp) { return s3::OBJ_ERR; }
    if resp.status == 404 { return s3::OBJ_404; }
    if resp.status != 200 { return s3::OBJ_ERR; }
    out.append(resp.body[..]);
    let _ = http_client::get_header(resp.headers[..], "etag", etag_out);
    return s3::OBJ_OK;
}

fn ::obj_get(c: s3::S3Client&, key: const u8[:], out: u8[>..]&, etag_out: u8[>..]&) -> bool {
    return ::obj_get_status(c, key, out, etag_out) == s3::OBJ_OK;
}

fn ::obj_get(c: s3::S3Client&, key: const u8[:], out: u8[>..]&) -> bool {
    var etag_ig: u8[>..] = [];
    return ::obj_get(c, key, out, etag_ig);
}

fn ::obj_get_range(c: s3::S3Client&, key: const u8[:], off: i64, len: i64, out: u8[>..]&) -> bool {
    out.clear();
    if off < 0 || len <= 0 || off > 0x7FFFFFFFFFFFFFFF - len { return false; }
    var rng: u8[>..] = [];
    rng.append("bytes=");
    format(rng, off);
    rng.push('-');
    format(rng, off + len - 1);
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "GET", key, "", "", "Range", rng[..], resp) { return false; }
    if resp.status == 206 {
        if resp.body.len > len { return false; }
        out.append(resp.body[..]);
        return true;
    }
    if resp.status == 200 {
        if off >= resp.body.len { return false; }
        var end = off + len;
        if end > resp.body.len { end = resp.body.len; }
        out.append(resp.body[off..end]);
        return true;
    }
    return false;
}

// Returns object size in bytes via HEAD Content-Length, or `-1` on missing/error.
fn ::obj_size(c: s3::S3Client&, key: const u8[:]) -> i64 {
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "HEAD", key, "", "", "", "", resp) { return -1; }
    if resp.status != 200 { return -1; }
    var cl: u8[>..] = [];
    if !http_client::get_header(resp.headers[..], "content-length", cl) { return -1; }
    let v, ok = http_client::parse_dec_i64(cl[..]);
    if !ok || v < 0 { return -1; }
    return v;
}

// Fetches the last `suffix_len` bytes via HTTP suffix range (`Range: bytes=-N`) in 1 RTT,
// returning the full object size in `total_size_out`.
fn ::obj_get_suffix(c: s3::S3Client&, key: const u8[:], suffix_len: i64,
                    out: u8[>..]&, total_size_out: i64&) -> bool {
    out.clear();
    total_size_out = 0;
    if suffix_len <= 0 { return false; }
    var rng: u8[>..] = [];
    rng.append("bytes=-");
    format(rng, suffix_len);
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "GET", key, "", "", "Range", rng[..], resp) { return false; }
    if resp.status == 206 {
        if resp.body.len > suffix_len { return false; }
        var cr: u8[>..] = [];
        if http_client::get_header(resp.headers[..], "content-range", cr) {
            let sl = find_byte(cr[..], '/');
            if sl >= 0 && sl + 1 < cr.len {
                let tv, ok_t = http_client::parse_dec_i64(cr[sl + 1..]);
                if ok_t && tv >= resp.body.len {
                    total_size_out = tv;
                    out.append(resp.body[..]);
                    return true;
                }
            }
        }
        // Fallback if server omitted `/total` in Content-Range: query HEAD once.
        let sz = ::obj_size(c, key);
        if sz < resp.body.len { return false; }
        total_size_out = sz;
        out.append(resp.body[..]);
        return true;
    }
    if resp.status == 200 {
        total_size_out = resp.body.len;
        let start = if resp.body.len > suffix_len { resp.body.len - suffix_len } else { 0 };
        out.append(resp.body[start..]);
        return true;
    }
    return false;
}

fn ::obj_del(c: s3::S3Client&, key: const u8[:]) -> bool {
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "DELETE", key, "", "", "", "", resp) { return false; }
    return resp.status == 204 || resp.status == 200;
}

// Decodes basic named and numeric (`&#...;` / `&#x...;`) XML entities.
fn xml_unescape(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var k: i64 = 0;
    while k < raw.len {
        if raw[k] == '&' {
            if k + 5 <= raw.len && raw[k..k + 5] == "&amp;"  { out.push('&');  k += 5; continue; }
            if k + 4 <= raw.len && raw[k..k + 4] == "&lt;"   { out.push('<');  k += 4; continue; }
            if k + 4 <= raw.len && raw[k..k + 4] == "&gt;"   { out.push('>');  k += 4; continue; }
            if k + 6 <= raw.len && raw[k..k + 6] == "&quot;" { out.push('"');  k += 6; continue; }
            if k + 6 <= raw.len && raw[k..k + 6] == "&apos;" { out.push('\''); k += 6; continue; }
            if k + 4 <= raw.len && raw[k + 1] == '#' {
                var semi: i64 = -1;
                var scan = k + 2;
                while scan < raw.len && scan < k + 10 {
                    if raw[scan] == ';' { semi = scan; break; }
                    scan += 1;
                }
                if semi > k + 2 {
                    var cp: i64 = 0;
                    var ok_n = true;
                    if raw[k + 2] == 'x' || raw[k + 2] == 'X' {
                        if semi == k + 3 { ok_n = false; }
                        for d in k + 3..semi {
                            let hv = hex_val(raw[d]);
                            if hv < 0 { ok_n = false; break; }
                            cp = cp * 16 + hv;
                        }
                    } else {
                        for d in k + 2..semi {
                            if raw[d] < '0' || raw[d] > '9' { ok_n = false; break; }
                            cp = cp * 10 + (raw[d] - '0');
                        }
                    }
                    if ok_n && cp >= 0 && cp <= 127 {
                        out.push(cp as! u8);
                        k = semi + 1;
                        continue;
                    }
                }
            }
        }
        out.push(raw[k]);
        k += 1;
    }
}

// Extracts text inside the first `<open>...</close>` element starting at `start_pos`.
fn find_xml_tag(xml: const u8[:], open_tag: const u8[:], close_tag: const u8[:],
                start_pos: i64, val_out: u8[>..]&) -> i64 {
    val_out.clear();
    if start_pos < 0 || start_pos + open_tag.len + close_tag.len > xml.len { return -1; }
    var found: i64 = -1;
    for i in start_pos..xml.len - open_tag.len + 1 {
        if xml[i..i + open_tag.len] == open_tag { found = i + open_tag.len; break; }
    }
    if found < 0 { return -1; }
    var end: i64 = -1;
    for j in found..xml.len - close_tag.len + 1 {
        if xml[j..j + close_tag.len] == close_tag { end = j; break; }
    }
    if end < 0 { return -1; }
    xml_unescape(xml[found..end], val_out);
    return end + close_tag.len;
}

// Parses ListObjectsV2 XML `<Key>` entries + `<IsTruncated>` + `<NextContinuationToken>`.
// Returns `(is_truncated)`.
fn parse_list_page_xml(xml: const u8[:], keys_out: u8[][>..]&, next_token_out: u8[>..]&) -> bool {
    next_token_out.clear();
    var p: i64 = 0;
    var val: u8[>..] = [];
    while true {
        let nxt = find_xml_tag(xml, "<Key>", "</Key>", p, val);
        if nxt < 0 { break; }
        keys_out.push(str(val[..]));
        p = nxt;
    }
    var trunc_s: u8[>..] = [];
    let is_trunc = find_xml_tag(xml, "<IsTruncated>", "</IsTruncated>", 0, trunc_s) >= 0 &&
                   eq_ignore_ascii_case(trunc_s[..], "true");
    if is_trunc {
        let _ = find_xml_tag(xml, "<NextContinuationToken>", "</NextContinuationToken>", 0, next_token_out);
    }
    return is_trunc;
}

fn ::obj_list(c: s3::S3Client&, prefix: const u8[:], keys_out: u8[][>..]&) -> bool {
    keys_out.clear();
    var token: u8[>..] = [];
    var next_tok: u8[>..] = [];
    for _ in 0..s3::MAX_LIST_PAGES {
        // Canonical query parameters MUST be sorted alphabetically for AWS SigV4:
        // `continuation-token` < `list-type` < `prefix`!
        var q: u8[>..] = [];
        if token.len > 0 {
            q.append("continuation-token=");
            s3::uri_encode(token[..], true, q);
            q.push('&');
        }
        q.append("list-type=2");
        if prefix.len > 0 {
            q.append("&prefix=");
            s3::uri_encode(prefix, true, q);
        }
        var resp = http_client::Response {};
        if !s3::s3_exec(c, "GET", "", q[..], "", "", "", resp) { return false; }
        if resp.status != 200 { return false; }
        let is_trunc = s3::parse_list_page_xml(resp.body[..], keys_out, next_tok);
        if !is_trunc { return true; }
        if next_tok.len == 0 { return false; } // Fail closed: truncated response without continuation token!
        token.clear();
        token.append(next_tok[..]);
    }
    return false; // Exceeded MAX_LIST_PAGES -> fail closed rather than silently truncating!
}

// Queries object `LastModified` timestamp (UTC Unix seconds) via ListObjectsV2; returns `-1` if missing/error.
fn ::obj_mtime(c: s3::S3Client&, key: const u8[:]) -> i64 {
    if key.len == 0 { return -1; }
    var q: u8[>..] = [];
    q.append("list-type=2&max-keys=1&prefix=");
    s3::uri_encode(key, true, q);
    var resp = http_client::Response {};
    if !s3::s3_exec(c, "GET", "", q[..], "", "", "", resp) { return -1; }
    if resp.status != 200 { return -1; }
    var got_key: u8[>..] = [];
    let after_k = s3::find_xml_tag(resp.body[..], "<Key>", "</Key>", 0, got_key);
    if after_k < 0 || got_key[..] != key { return -1; }
    var lm: u8[>..] = [];
    if s3::find_xml_tag(resp.body[..], "<LastModified>", "</LastModified>", after_k, lm) < 0 { return -1; }
    let ns, ok = time::parse_iso8601(lm[..]);
    if !ok { return -1; }
    return div_euclid(ns, time::NS_PER_SEC);
}

// Stage 53B (`53B-STORAGE-HARDEN`): Single-pass ListObjectsV2 returning keys + `<LastModified>` Unix seconds!
fn parse_list_page_mtimes_xml(xml: const u8[:], keys_out: u8[][>..]&, mtimes_out: i64[>..]&,
                              next_token_out: u8[>..]&) -> bool {
    next_token_out.clear();
    var p: i64 = 0;
    var val: u8[>..] = [];
    var lm: u8[>..] = [];
    while true {
        let nxt = find_xml_tag(xml, "<Key>", "</Key>", p, val);
        if nxt < 0 { break; }
        keys_out.push(str(val[..]));
        // Locate next `<LastModified>` before the next `<Key>` (or end of `<Contents>`).
        var mt: i64 = -1;
        let end_c = find_xml_tag(xml, "<LastModified>", "</LastModified>", nxt, lm);
        let next_k = find(xml[nxt..], "<Key>");
        if end_c >= 0 && (next_k < 0 || end_c <= nxt + next_k) {
            let ns, ok_t = time::parse_iso8601(lm[..]);
            if ok_t { mt = div_euclid(ns, time::NS_PER_SEC); }
        }
        mtimes_out.push(mt);
        p = nxt;
    }
    var trunc_s: u8[>..] = [];
    let is_trunc = find_xml_tag(xml, "<IsTruncated>", "</IsTruncated>", 0, trunc_s) >= 0 &&
                   eq_ignore_ascii_case(trunc_s[..], "true");
    if is_trunc {
        let _ = find_xml_tag(xml, "<NextContinuationToken>", "</NextContinuationToken>", 0, next_token_out);
    }
    return is_trunc;
}

fn ::obj_list_mtimes(c: s3::S3Client&, prefix: const u8[:],
                     keys_out: u8[][>..]&, mtimes_out: i64[>..]&) -> bool {
    keys_out.clear();
    mtimes_out.clear();
    var token: u8[>..] = [];
    var next_tok: u8[>..] = [];
    for _ in 0..s3::MAX_LIST_PAGES {
        var q: u8[>..] = [];
        if token.len > 0 {
            q.append("continuation-token=");
            s3::uri_encode(token[..], true, q);
            q.push('&');
        }
        q.append("list-type=2");
        if prefix.len > 0 {
            q.append("&prefix=");
            s3::uri_encode(prefix, true, q);
        }
        var resp = http_client::Response {};
        if !s3::s3_exec(c, "GET", "", q[..], "", "", "", resp) { return false; }
        if resp.status != 200 { return false; }
        let is_trunc = s3::parse_list_page_mtimes_xml(resp.body[..], keys_out, mtimes_out, next_tok);
        if !is_trunc { return true; }
        if next_tok.len == 0 { return false; }
        token.clear();
        token.append(next_tok[..]);
    }
    return false;
}

fn xml_append_escaped(out: u8[>..]&, s: const u8[:]) {
    for b in s {
        if b == '&' { out.append("&amp;"); }
        else if b == '<' { out.append("&lt;"); }
        else if b == '>' { out.append("&gt;"); }
        else if b == '"' { out.append("&quot;"); }
        else if b == '\'' { out.append("&apos;"); }
        else { out.push(b); }
    }
}

fn s3_del_batch_flush(c: S3Client&, body: u8[>..]&, sha_b64: u8[>..]&, batch_n: i64) -> i64, bool {
    body.append("</Delete>");
    let dig = crypto::sha256(body[..]);
    sha_b64.clear();
    base64::encode(sha_b64, dig[..]);
    var resp = http_client::Response {};
    if !s3_exec(c, "POST", "", "delete=", body[..], "x-amz-checksum-sha256", sha_b64[..], resp) {
        return 0, false;
    }
    if resp.status != 200 || find(resp.body[..], "<DeleteResult") < 0 { return 0, false; }
    // Count `<Error>` entries returned by S3 Quiet DeleteObjects (only failed keys appear!).
    var errs: i64 = 0;
    var ep: i64 = 0;
    while ep < resp.body.len {
        let f = find(resp.body[ep..], "<Error>");
        if f < 0 { break; }
        errs += 1;
        ep += f + 7;
    }
    return if errs < batch_n { batch_n - errs } else { 0 }, true;
}

// Batched S3 `DeleteObjects` (`POST /?delete`, <= 1000 keys/request, SHA-256 checksum header).
fn ::obj_del_batch(c: s3::S3Client&, keys: const u8[][:]) -> i64 {
    if keys.len == 0 { return 0; }
    var deleted: i64 = 0;
    var batch_n: i64 = 0;
    var body: u8[>..] = [];
    var sha_b64: u8[>..] = [];
    for kv in keys {
        if batch_n == 0 {
            body.clear();
            body.append("<Delete><Quiet>true</Quiet>");
        }
        body.append("<Object><Key>");
        s3::xml_append_escaped(body, kv[..]);
        body.append("</Key></Object>");
        batch_n += 1;
        if batch_n >= 1000 {
            let d, ok = s3::s3_del_batch_flush(c, body, sha_b64, batch_n);
            deleted += d;
            if !ok { return deleted; }
            batch_n = 0;
        }
    }
    if batch_n > 0 {
        let d, _ = s3::s3_del_batch_flush(c, body, sha_b64, batch_n);
        deleted += d;
    }
    return deleted;
}
