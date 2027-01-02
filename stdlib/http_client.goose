// Stage 37A-2: Hardened HTTP/1.1 & TLS 1.3 HTTPS/1.1 Client + Lean Resilience.
// - `CancelCtx` (`MonoNs` deadlines & cooperative cancellation)
// - Deterministic jittered exponential backoff + retry budget
// - `@spec`-verified `CircuitBreaker` (Closed / Open / HalfOpen)
// - `getaddrinfo` (`tcp::resolve`) TTL DNS cache (`DnsCache`)
// - Default SSRF & DNS-rebinding defense (`secret::SafeExternalUrl` + `secret::validate_resolved_ip`
//   on initial URL and every redirect target, connecting directly to validated IPs!)
// - Hardened RFC 9110/9112 framing, non-blocking TLS 1.3 memory-BIO (truncation-safe),
//   W3C `traceparent` injection, & OTLP/HTTP JSON trace exporter.
import std;
import time;
import crypto;
import secret;
import url;
import cap;
import log;
import spec;
import trace_ir;
import tcp;
import tls_crypto;
import zstd;
import gzip;
import json;
import http;
import search;

namespace http_client;

// ============================================================================
// 1. CancelCtx (MonoNs Deadlines & Cancellation)
// ============================================================================

const MAX_TIMEOUT_MS: i64 = 315360000000; // 10 years in ms (prevents i64 ns overflow)

struct CancelCtx {
    has_deadline: bool         = false,
    deadline:     time::MonoNs = time::MonoNs { ns: 0 },
    cancelled:    bool         = false,
}

pure fn cancel_none() -> CancelCtx {
    return CancelCtx { has_deadline: false, deadline: time::MonoNs { ns: 0 }, cancelled: false };
}

pure fn cancel_with_timeout(now: time::MonoNs, timeout_ms: i64) -> CancelCtx {
    let ms = if timeout_ms < 0 { 0 } else if timeout_ms > MAX_TIMEOUT_MS { MAX_TIMEOUT_MS } else { timeout_ms };
    return CancelCtx { has_deadline: true, deadline: time::mono_add_ms(now, ms), cancelled: false };
}

fn cancel_now(c: CancelCtx&) {
    c.cancelled = true;
}

pure fn is_cancelled(c: const CancelCtx&, now: time::MonoNs) -> bool {
    if c.cancelled { return true; }
    if c.has_deadline && time::mono_ge(now, c.deadline) { return true; }
    return false;
}

pure fn remaining_ms(c: const CancelCtx&, now: time::MonoNs) -> i64 {
    if c.cancelled { return 0; }
    if !c.has_deadline { return 30000; }
    let rem_ns = c.deadline.ns - now.ns;
    if rem_ns <= 0 { return 0; }
    let ms = rem_ns / time::NS_PER_MS;
    return if ms > 0 { ms } else { 1 };
}

// ============================================================================
// 2. Deterministic Jittered Backoff + Retry Budget
// ============================================================================

struct RetryPolicy {
    max_attempts:   i64 = 3,
    base_ms:        i64 = 50,
    max_backoff_ms: i64 = 2000,
    budget_tokens:  i64 = 10,
    max_budget:     i64 = 20,
    seed:           u64 = 0x9E3779B97F4A7C15,
}

pure fn retry_default() -> RetryPolicy { return RetryPolicy {}; }

pure fn retry_can_attempt(p: const RetryPolicy&, attempt: i64) -> bool {
    return attempt >= 0 && attempt < p.max_attempts;
}

pure fn splitmix64_next(x: u64) -> u64 {
    var z = x + 0x9E3779B97F4A7C15;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB;
    return z ^ (z >> 31);
}

// Full-jitter backoff in `[0, min(max_backoff_ms, base_ms * 2^attempt)]` (inclusive, overflow-safe).
fn retry_backoff_ms(p: RetryPolicy&, attempt: i64) -> i64 {
    let max_b = if p.max_backoff_ms <= 0 { 0 }
                else if p.max_backoff_ms > 3600000 { 3600000 }
                else { p.max_backoff_ms };
    if max_b == 0 { return 0; }
    let sh = if attempt < 0 { 0 } else if attempt > 16 { 16 } else { attempt };
    var cap = if p.base_ms <= 0 { 1 } else if p.base_ms > max_b { max_b } else { p.base_ms };
    var i: i64 = 0;
    while i < sh && cap < max_b {
        if cap > max_b / 2 { cap = max_b; break; }
        cap *= 2;
        i += 1;
    }
    p.seed = splitmix64_next(p.seed);
    return (p.seed % ((cap + 1) as! u64)) as! i64;
}

fn retry_consume_budget(p: RetryPolicy&) -> bool {
    if p.budget_tokens <= 0 { return false; }
    p.budget_tokens -= 1;
    return true;
}

fn retry_record_success(p: RetryPolicy&) {
    if p.budget_tokens < p.max_budget { p.budget_tokens += 1; }
}

pure fn is_retryable_status(status: i64) -> bool {
    return status == 408 || status == 429 || status == 500 || status == 502 || status == 503 || status == 504;
}

// ============================================================================
// 3. `@spec`-Verified CircuitBreaker (Closed / Open / HalfOpen)
// ============================================================================

enum CbState {
    Closed,
    Open,
    HalfOpen,
}

struct CircuitBreaker {
    state:                CbState      = CbState.Closed,
    failures:             i64          = 0,
    fail_threshold:       i64          = 5,
    open_until:           time::MonoNs = time::MonoNs { ns: 0 },
    cooldown_ms:          i64          = 30000,
    half_open_in_flight:  i64          = 0,
    max_half_open_probes: i64          = 1,
    half_open_successes:  i64          = 0,
    success_threshold:    i64          = 2,
}

pure fn cb_init(fail_threshold: i64 = 5, cooldown_ms: i64 = 30000,
                success_threshold: i64 = 2, max_half_open_probes: i64 = 1) -> CircuitBreaker {
    let ft = if fail_threshold < 1 { 1 } else { fail_threshold };
    let cm = if cooldown_ms < 1 { 1 } else if cooldown_ms > MAX_TIMEOUT_MS { MAX_TIMEOUT_MS } else { cooldown_ms };
    let st = if success_threshold < 1 { 1 } else { success_threshold };
    let mp = if max_half_open_probes < 1 { 1 } else { max_half_open_probes };
    return CircuitBreaker {
        state:                CbState.Closed,
        failures:             0,
        fail_threshold:       ft,
        open_until:           time::MonoNs { ns: 0 },
        cooldown_ms:          cm,
        half_open_in_flight:  0,
        max_half_open_probes: mp,
        half_open_successes:  0,
        success_threshold:    st,
    };
}

fn cb_allow(cb: CircuitBreaker&, now: time::MonoNs) -> bool {
    match cb.state {
        .Closed => { return true; },
        .Open => {
            if time::mono_ge(now, cb.open_until) {
                cb.state = CbState.HalfOpen;
                cb.half_open_in_flight = 1;
                cb.half_open_successes = 0;
                return true;
            }
            return false;
        },
        .HalfOpen => {
            if cb.half_open_in_flight < cb.max_half_open_probes {
                cb.half_open_in_flight += 1;
                return true;
            }
            return false;
        },
    }
}

// Releases a HalfOpen probe slot if the caller cancelled before observing a result.
fn cb_release_probe(cb: CircuitBreaker&) {
    if cb.state == CbState.HalfOpen && cb.half_open_in_flight > 0 {
        cb.half_open_in_flight -= 1;
    }
}

fn cb_record_success(cb: CircuitBreaker&) {
    match cb.state {
        .Closed => {
            cb.failures = 0;
        },
        .Open => {},
        .HalfOpen => {
            if cb.half_open_in_flight <= 0 { return; }
            cb.half_open_in_flight -= 1;
            cb.half_open_successes += 1;
            if cb.half_open_successes >= cb.success_threshold {
                cb.state = CbState.Closed;
                cb.failures = 0;
                cb.half_open_in_flight = 0;
                cb.half_open_successes = 0;
            }
        },
    }
}

fn cb_record_failure(cb: CircuitBreaker&, now: time::MonoNs) {
    match cb.state {
        .Closed => {
            cb.failures += 1;
            if cb.failures >= cb.fail_threshold {
                cb.state = CbState.Open;
                cb.failures = 0;
                cb.open_until = time::mono_add_ms(now, cb.cooldown_ms);
                cb.half_open_in_flight = 0;
                cb.half_open_successes = 0;
            }
        },
        .Open => {
            // Do not extend `open_until` on late failures from prior requests (prevents livelock).
        },
        .HalfOpen => {
            if cb.half_open_in_flight <= 0 { return; }
            cb.state = CbState.Open;
            cb.failures = 0;
            cb.open_until = time::mono_add_ms(now, cb.cooldown_ms);
            cb.half_open_in_flight = 0;
            cb.half_open_successes = 0;
        },
    }
}

// Formal `@spec` model matching `CircuitBreaker` transitions 1:1 (verified via `verify_circuit_breaker_spec`).
struct CbSpecModel {
    st:           i8 = 0, // 0=Closed, 1=Open, 2=HalfOpen
    fails:        i8 = 0, // 0..1 (fail_threshold=2)
    probes:       i8 = 0, // 0..1 (max_half_open_probes=1)
    ho_ok:        i8 = 0, // 0..1 (success_threshold=2 -> closes on 2nd)
    cooldown_due: i8 = 0, // 0=waiting, 1=expired
    saw_open:     i8 = 0,
    recovered:    i8 = 0,
}

fn ::spec_step(s: const http_client::CbSpecModel&, em: spec::Emitter<http_client::CbSpecModel>&) {
    // 0: ClosedSuccess
    if s.st == 0 {
        var n = s;
        n.fails = 0;
        spec::emit(em, 0, n);
    }
    // 1: ClosedFail (fault)
    if s.st == 0 {
        var n = s;
        n.fails += 1;
        if n.fails >= 2 {
            n.st = 1;
            n.fails = 0;
            n.probes = 0;
            n.ho_ok = 0;
            n.cooldown_due = 0;
            n.saw_open = 1;
        }
        spec::emit(em, 1, n);
    }
    // 2: CooldownExpire
    if s.st == 1 && s.cooldown_due == 0 {
        var n = s;
        n.cooldown_due = 1;
        spec::emit(em, 2, n);
    }
    // 3: OpenToHalfOpenProbe
    if s.st == 1 && s.cooldown_due == 1 {
        var n = s;
        n.st = 2;
        n.probes = 1;
        n.ho_ok = 0;
        n.cooldown_due = 0;
        spec::emit(em, 3, n);
    }
    // 4: HalfOpenAdmitProbe (bounded by max_half_open_probes=1)
    if s.st == 2 && s.probes == 0 {
        var n = s;
        n.probes = 1;
        spec::emit(em, 4, n);
    }
    // 5: HalfOpenSuccess
    if s.st == 2 && s.probes > 0 {
        var n = s;
        n.probes -= 1;
        if n.ho_ok + 1 >= 2 {
            n.st = 0;
            n.fails = 0;
            n.ho_ok = 0;
            if n.saw_open == 1 { n.recovered = 1; }
        } else {
            n.ho_ok += 1;
        }
        spec::emit(em, 5, n);
    }
    // 6: HalfOpenFail (fault)
    if s.st == 2 && s.probes > 0 {
        var n = s;
        n.st = 1;
        n.fails = 0;
        n.probes = 0;
        n.ho_ok = 0;
        n.cooldown_due = 0;
        n.saw_open = 1;
        spec::emit(em, 6, n);
    }
    // 7: HalfOpenReleaseProbe (cancelled probe)
    if s.st == 2 && s.probes > 0 {
        var n = s;
        n.probes -= 1;
        spec::emit(em, 7, n);
    }
}

pure fn ::spec_inv(s: const http_client::CbSpecModel&, idx: i64) -> bool {
    if idx == 0 {
        return s.st >= 0 && s.st <= 2 &&
               !(s.st == 0 && (s.fails < 0 || s.fails >= 2 || s.probes != 0));
    }
    if idx == 1 {
        return !(s.st == 1 && (s.fails != 0 || s.probes != 0 || s.ho_ok != 0)) &&
               !(s.st == 2 && (s.probes < 0 || s.probes > 1 || s.ho_ok < 0 || s.ho_ok >= 2));
    }
    return true;
}

pure fn ::spec_wit(s: const http_client::CbSpecModel&, idx: i64) -> bool {
    if idx == 0 { return s.st == 1 && s.saw_open == 1; }
    if idx == 1 { return s.st == 0 && s.recovered == 1; }
    return false;
}

pure fn ::spec_temp(s: const http_client::CbSpecModel&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    if idx == 0 { return s.st == 0; }
    return false;
}

fn verify_circuit_breaker_spec(rep: spec::VerifyReport&) {
    let inits: CbSpecModel[1] = [CbSpecModel {}];
    let acts: (const u8[:])[8] = [
        "ClosedSuccess", "ClosedFail", "CooldownExpire",
        "OpenToHalfOpenProbe", "HalfOpenAdmitProbe", "HalfOpenSuccess", "HalfOpenFail", "HalfOpenReleaseProbe",
    ];
    let invs: (const u8[:])[2] = ["ClosedBounds", "OpenAndHalfOpenProbeCap"];
    let wits: (const u8[:])[2] = ["TripsOpenOnFailures", "PostFaultRecoveryToClosed"];
    let temps: spec::TemporalDesc[1] = [
        spec::TemporalDesc { name: "AlwaysCanRecoverToClosed", kind: spec::TEMP_RESETTABLE },
    ];
    spec::verify_exact(
        inits[..], acts[..], invs[..], wits[..], temps[..],
        spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, progress_every: 0, .. },
        rep,
    );
}

// ============================================================================
// 4. TTL DNS Cache over `tcp::resolve`
// ============================================================================

const DNS_CACHE_SLOTS: i64 = 64;

struct DnsEntry {
    valid:      bool         = false,
    host_len:   i32          = 0,
    host_buf:   u8[256]      = [0; 256],
    ip_len:     i32          = 0,
    ip_buf:     u8[512]      = [0; 512],
    expires_at: time::MonoNs = time::MonoNs { ns: 0 },
}

struct DnsCache {
    ttl_ms:  i64                    = 60000,
    hits:    i64                    = 0,
    misses:  i64                    = 0,
    entries: DnsEntry[DNS_CACHE_SLOTS] = [DnsEntry {}; DNS_CACHE_SLOTS],
}

fn dns_cache_new(ttl_ms: i64 = 60000) -> DnsCache {
    let ttl = if ttl_ms < 100 { 100 } else if ttl_ms > MAX_TIMEOUT_MS { MAX_TIMEOUT_MS } else { ttl_ms };
    return DnsCache { ttl_ms: ttl };
}

pure fn fnv1a_host(s: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for b in s {
        let lo = if b >= 'A' && b <= 'Z' { b + 32 } else { b };
        h = (h ^ lo) * 1099511628211;
    }
    return h;
}

fn dns_resolve_cached(cache: DnsCache&, host: const u8[:], now: time::MonoNs, out_ips: u8[>..]&) -> bool {
    out_ips.clear();
    if host.len == 0 || host.len > 255 { return false; }
    let h = fnv1a_host(host);
    let slot = (h % (DNS_CACHE_SLOTS as! u64)) as! i64;
    if cache.entries[slot].valid &&
       time::mono_lt(now, cache.entries[slot].expires_at) &&
       eq_ignore_ascii_case(cache.entries[slot].host_buf[..cache.entries[slot].host_len as i64], host) {
        cache.hits += 1;
        out_ips.append(cache.entries[slot].ip_buf[..cache.entries[slot].ip_len as i64]);
        return out_ips.len > 0;
    }
    cache.misses += 1;
    let ok = tcp::resolve(host, out_ips);
    if ok && out_ips.len > 0 && out_ips.len <= 512 {
        cache.entries[slot].valid = true;
        cache.entries[slot].host_len = host.len as! i32;
        for i in 0..host.len { cache.entries[slot].host_buf[i] = host[i]; }
        cache.entries[slot].ip_len = out_ips.len as! i32;
        for i in 0..out_ips.len { cache.entries[slot].ip_buf[i] = out_ips[i]; }
        cache.entries[slot].expires_at = time::mono_add_ms(now, cache.ttl_ms);
    }
    return ok && out_ips.len > 0;
}

// ============================================================================
// 5. HTTP/1.1 & TLS 1.3 HTTPS/1.1 Client (SSRF-Safe Redirects + W3C Trace)
// ============================================================================

struct Header {
    name:  const u8[:] = "",
    value: const u8[:] = "",
}

struct RequestOpts {
    timeout_ms:         i64           = 15000,
    max_redirects:      i64           = 5,
    max_response_bytes: i64           = 16777216,
    allow_local:        bool          = false, // false = SafeExternalUrl + validate_resolved_ip enforced!
    verify_tls:         bool          = true,
    min_tls13:          bool          = true,
    ca_pem:             const u8[:]   = "",
    client_cert_pem:    const u8[:]   = "",
    client_key_pem:     const u8[:]   = "",
    auto_decompress:    bool          = true,
    trace:              log::TraceCtx = log::TraceCtx {},
}

root struct Response {
    ok:            bool    = false,
    transport_err: bool    = false, // true ONLY on transient network/socket/TLS failures (safe to retry); false on local validation/SSRF!
    status:        i64     = 0,
    ttfb_ms:       i64     = 0,
    total_ms:      i64     = 0,
    err:           u8[>..] = [],
    headers:       u8[>..] = [],
    body:          u8[>..] = [],
    final_url:     u8[>..] = [],
}

// RFC 9110 §5.6.2 token characters (method names and header field names).
pure fn is_http_token(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for b in s {
        let ok = (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
                 b == '!' || b == '#' || b == '$' || b == '%' || b == '&' || b == '\'' ||
                 b == '*' || b == '+' || b == '-' || b == '.' || b == '^' || b == '_' ||
                 b == '`' || b == '|' || b == '~';
        if !ok { return false; }
    }
    return true;
}

// RFC 9110 §5.5 field-value validation (rejects CR/LF/NUL and CTLs except HTAB).
// Uses `search::LUT_HTTP_CTL` (`< 0x20 | 0x7F | ':'`) AVX2/SSSE3 fast-skip with exact HTAB/`:` pass-through.
pure fn is_valid_header_value(s: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < s.len {
        let step = search::scan_fast(search::LUT_HTTP_CTL, s[off..]);
        off += step;
        if off >= s.len { break; }
        let b = s[off];
        if b != '\t' && b != ':' { return false; }
        off += 1;
    }
    return true;
}

root struct ParsedUrl {
    is_https: bool    = false,
    host:     u8[>..] = [],
    port:     i64     = 80,
    path:     u8[>..] = [],
}

fn normalize_wire_path(raw_path: const u8[:], out_path: u8[>..]&) {
    out_path.clear();
    // Strip `#fragment` (RFC 9110 §7.1: never sent on the wire).
    let hash_pos = find_byte(raw_path, '#');
    let p = if hash_pos >= 0 { raw_path[..hash_pos] } else { raw_path };
    if p.len == 0 {
        out_path.push('/');
    } else if p[0] == '?' {
        out_path.push('/');
        out_path.append(p);
    } else {
        out_path.append(p);
    }
}

fn parse_url_any(url: const u8[:], allow_local: bool, out: ParsedUrl&, err: u8[>..]&) -> bool {
    out.host.clear();
    out.path.clear();
    err.clear();
    if url::has_ctrl_or_space(url) || url.len < 8 {
        err.append("invalid URL");
        return false;
    }
    if !allow_local {
        let su, ok = secret::parse_safe_external_url(url);
        if !ok {
            err.append("SSRF guard blocked URL (requires public https:// host)");
            return false;
        }
        out.is_https = true;
        let h = secret::url_host(su);
        if h.len >= 2 && h[0] == '[' && h[h.len - 1] == ']' {
            out.host.append(h[1..h.len - 1]);
        } else {
            out.host.append(h);
        }
        out.port = secret::url_port(su);
        normalize_wire_path(secret::url_path(su), out.path);
        return true;
    }
    var p_only: u8[>..] = [];
    var q_only: u8[>..] = [];
    if !url::parse_http(url, out.is_https, out.host, out.port, p_only, q_only) {
        err.append("invalid HTTP/HTTPS URL");
        return false;
    }
    out.path.append(p_only[..]);
    if q_only.len > 0 {
        out.path.push('?');
        out.path.append(q_only[..]);
    }
    return true;
}

// RFC 9110 §5.6.3 OWS trimmer: strips SP and HTAB ONLY (never `\r`!).
pure fn trim_ht_sp(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t') { b -= 1; }
    return s[a..b];
}

pure fn trim_ht_sp_right(s: const u8[:]) -> const u8[:] {
    var b = s.len;
    while b > 0 && (s[b - 1] == ' ' || s[b - 1] == '\t') { b -= 1; }
    return s[..b];
}

pure fn trim_ows(s: const u8[:]) -> const u8[:] {
    var a: i64 = 0;
    var b = s.len;
    while a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r') { a += 1; }
    while b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r') { b -= 1; }
    return s[a..b];
}

pure fn has_cr_or_lf(s: const u8[:]) -> bool {
    for b in s {
        if b == '\r' || b == '\n' { return true; }
    }
    return false;
}

// Case-insensitive header lookup over raw `\r\n`-delimited header block.
fn get_header(raw_headers: const u8[:], want: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < raw_headers.len {
        let rel_nl = find_byte(raw_headers[p..], '\n');
        let e = if rel_nl >= 0 { p + rel_nl } else { raw_headers.len };
        let line = trim_ows(raw_headers[p..e]);
        p = if e < raw_headers.len { e + 1 } else { e };
        let col = find_byte(line, ':');
        if col > 0 && eq_ignore_ascii_case(trim_ows(line[..col]), want) {
            out.append(trim_ows(line[col + 1..]));
            return true;
        }
    }
    return false;
}

fn find_header_end(buf: const u8[:]) -> i64 {
    let pos = find(buf, "\r\n\r\n");
    return if pos >= 0 { pos + 4 } else { -1 };
}

fn parse_dec_i64(s: const u8[:]) -> i64, bool {
    let t = trim_ht_sp(s);
    if t.len == 0 || t.len > 18 { return 0, false; }
    var v: i64 = 0;
    for b in t {
        if b < '0' || b > '9' { return 0, false; }
        v = v * 10 + (b - '0');
    }
    return v, true;
}

const MAX_INTERIM_1XX: i64 = 16;

// Delegates to shared `http::decode_chunked_consumed` (`strict_req = false`, allows valid RFC 9112 response trailers/ext).
fn decode_chunked_consumed(raw: const u8[:], max_bytes: i64, out: u8[>..]&) -> i64, bool, bool {
    let consumed, done, err_rc = http::decode_chunked_consumed(raw, max_bytes, out, false);
    return consumed, done, err_rc == 0;
}

fn decode_chunked_status(raw: const u8[:], max_bytes: i64, out: u8[>..]&) -> bool, bool {
    let _, done, ok = decode_chunked_consumed(raw, max_bytes, out);
    return done, ok;
}

struct FramingInfo {
    valid:       bool = false,
    bodyless:    bool = false,
    is_chunked:  bool = false,
    has_cl:      bool = false,
    conn_close:  bool = false,
    content_len: i64  = 0,
    status:      i64  = 0,
    hdr_end:     i64  = 0,
    hdr_start:   i64  = 0,
}

// Parses status line + framing headers (skipping up to 16 valid HTTP/1.1 1xx interim responses;
// rejects unsolicited 101, 1xx on HTTP/1.0, bare CR/LF, obs-fold, SP before `:`, and duplicate CL!).
// Returns `have_headers`.
fn inspect_response_headers(raw: const u8[:], method: const u8[:], max_body: i64,
                            info: FramingInfo&, err: u8[>..]&) -> bool {
    info = FramingInfo {};
    err.clear();
    var base: i64 = 0;
    var interim_cnt: i64 = 0;
    loop {
        let rel_end = find_header_end(raw[base..]);
        if rel_end < 0 { return false; }
        let hend = base + rel_end;
        let head = raw[base..hend - 4];
        let crlf = find(head, "\r\n");
        let sline = if crlf >= 0 { head[..crlf] } else { head };
        if has_cr_or_lf(sline) {
            err.append("bare CR/LF in HTTP status line");
            return true;
        }
        // RFC 9112 §4: exact case-sensitive `HTTP/1.1 ` or `HTTP/1.0 ` + 3 digits + optional SP + reason-phrase.
        if sline.len < 12 || (sline[..9] != "HTTP/1.1 " && sline[..9] != "HTTP/1.0 ") {
            err.append("invalid HTTP status line");
            return true;
        }
        if sline.len > 12 && sline[12] != ' ' {
            err.append("bad HTTP status code delimiter");
            return true;
        }
        if sline.len > 13 && !is_valid_header_value(sline[13..]) {
            err.append("invalid HTTP reason phrase");
            return true;
        }
        let sc, ok_sc = parse_dec_i64(sline[9..12]);
        if !ok_sc || sc < 100 || sc > 599 {
            err.append("bad HTTP status code");
            return true;
        }
        let is_http10 = sline[7] == '0';
        // Reject unsolicited 101 Switching Protocols (client never sent Upgrade; never mark ok or pool!).
        if sc == 101 {
            err.append("unsolicited 101 Switching Protocols response");
            return true;
        }
        let hblk = if crlf >= 0 { head[crlf + 2..] } else { "" };
        var has_cl = false;
        var cl_val: i64 = 0;
        var has_te = false;
        var saw_ka = false;
        var saw_close = false;
        var p: i64 = 0;
        while p < hblk.len {
            let rel_e = find(hblk[p..], "\r\n");
            let e = if rel_e < 0 { hblk.len } else { p + rel_e };
            let line = hblk[p..e];
            p = if rel_e < 0 { hblk.len } else { e + 2 };
            if has_cr_or_lf(line) {
                err.append("bare CR/LF in HTTP header");
                return true;
            }
            if line.len == 0 || line[0] == ' ' || line[0] == '\t' {
                err.append("obs-fold or empty HTTP header line");
                return true;
            }
            let col = find_byte(line, ':');
            if col <= 0 {
                err.append("malformed HTTP header line");
                return true;
            }
            let hname = line[..col];
            if !is_http_token(hname) {
                err.append("invalid HTTP header name");
                return true;
            }
            let hval = trim_ht_sp(line[col + 1..]);
            if !is_valid_header_value(hval) {
                err.append("invalid HTTP header value");
                return true;
            }
            if hname.len == 14 && (load_le64(hname, 0) | 0x0020202020202020) == 0x2D746E65746E6F63 &&
               eq_ignore_ascii_case(hname[8..], "length") {
                if has_cl {
                    err.append("conflicting/duplicate Content-Length headers");
                    return true;
                }
                let cv, ok_cv = parse_dec_i64(hval);
                if !ok_cv || cv < 0 || (method != "HEAD" && cv > max_body) {
                    err.append("invalid or oversized Content-Length");
                    return true;
                }
                has_cl = true;
                cl_val = cv;
            } else if hname.len == 17 && (load_le64(hname, 0) | 0x2020202020202020) == 0x726566736E617274 &&
                      eq_ignore_ascii_case(hname[8..], "-encoding") {
                if is_http10 || has_te || hval.len != 7 || !eq_ignore_ascii_case(hval, "chunked") {
                    err.append("unsupported or duplicate Transfer-Encoding");
                    return true;
                }
                has_te = true;
            } else if hname.len == 10 && eq_ignore_ascii_case(hname, "connection") {
                var cp: i64 = 0;
                while cp < hval.len {
                    let cm = find_byte(hval[cp..], ',');
                    let ce = if cm < 0 { hval.len } else { cp + cm };
                    let tok = trim_ht_sp(hval[cp..ce]);
                    if eq_ignore_ascii_case(tok, "close") { saw_close = true; }
                    else if eq_ignore_ascii_case(tok, "keep-alive") { saw_ka = true; }
                    cp = if cm < 0 { hval.len } else { ce + 1 };
                }
            }
        }
        if has_te && has_cl {
            err.append("ambiguous response with both Transfer-Encoding and Content-Length");
            return true;
        }
        // RFC 9112 §6.1/§6.3: 1xx & 204 MUST NOT carry Content-Length or Transfer-Encoding (defeats pool smuggling!).
        if ((sc >= 100 && sc < 200) || sc == 204) && (has_cl || has_te) {
            err.append("forbidden framing header on 1xx/204 response");
            return true;
        }
        if sc == 304 && has_te {
            err.append("forbidden Transfer-Encoding on 304 response");
            return true;
        }
        // Skip valid HTTP/1.1 1xx interim responses (100 Continue, 103 Early Hints), bounded <= 16.
        if sc >= 100 && sc < 200 {
            if is_http10 {
                err.append("1xx interim response forbidden on HTTP/1.0");
                return true;
            }
            interim_cnt += 1;
            if interim_cnt > MAX_INTERIM_1XX {
                err.append("too many 1xx interim responses");
                return true;
            }
            base = hend;
            continue;
        }
        info.valid = true;
        info.status = sc;
        info.hdr_start = if crlf >= 0 { base + crlf + 2 } else { hend - 4 };
        info.hdr_end = hend;
        info.bodyless = method == "HEAD" || sc == 204 || sc == 304;
        info.is_chunked = has_te;
        info.has_cl = has_cl;
        info.conn_close = saw_close || (is_http10 && !saw_ka);
        info.content_len = cl_val;
        return true;
    }
}

// Incremental O(N) zero-allocation HTTP response framing tracker (no per-packet rescan or copy).
struct RecvFraming {
    headers_seen:   bool        = false,
    fi:             FramingInfo = FramingInfo {},
    chunk_pos:      i64         = 0, // offset inside `raw[fi.hdr_end..]`
    chunk_body_len: i64         = 0,
    trailer_count:  i64         = 0,
    in_trailers:    bool        = false,
    complete:       bool        = false,
}

fn recv_framing_advance(st: RecvFraming&, raw: const u8[:], method: const u8[:], max_body: i64) -> bool {
    if st.complete { return true; }
    if !st.headers_seen {
        if find_header_end(raw) < 0 { return false; }
        var err: u8[>..] = [];
        if !inspect_response_headers(raw, method, max_body, st.fi, err) { return false; }
        st.headers_seen = true;
        if !st.fi.valid || st.fi.bodyless {
            st.complete = true;
            return true;
        }
    }
    let body = raw[st.fi.hdr_end..];
    if st.fi.has_cl {
        if body.len >= st.fi.content_len { st.complete = true; return true; }
        return false;
    }
    if st.fi.is_chunked {
        loop {
            if st.in_trailers {
                if st.chunk_pos >= body.len { return false; }
                if st.chunk_pos + 1 < body.len && body[st.chunk_pos] == '\r' && body[st.chunk_pos + 1] == '\n' {
                    st.complete = true;
                    return true;
                }
                let rel_te = find(body[st.chunk_pos..], "\r\n");
                if rel_te < 0 {
                    if has_cr_or_lf(body[st.chunk_pos..]) && body[body.len - 1] != '\r' {
                        st.complete = true;
                        return true;
                    }
                    return false;
                }
                st.trailer_count += 1;
                if st.trailer_count > http::MAX_CHUNK_TRAILERS || !http::valid_trailer_line(body[st.chunk_pos..st.chunk_pos + rel_te]) {
                    st.complete = true;
                    return true;
                }
                st.chunk_pos = st.chunk_pos + rel_te + 2;
                continue;
            }
            let rel_e = find(body[st.chunk_pos..], "\r\n");
            if rel_e < 0 {
                if st.chunk_pos < body.len && has_cr_or_lf(body[st.chunk_pos..]) && body[body.len - 1] != '\r' {
                    st.complete = true;
                    return true;
                }
                return false;
            }
            let e = st.chunk_pos + rel_e;
            let sz, ok_sz = http::parse_chunk_size_line(body[st.chunk_pos..e], false);
            if !ok_sz { st.complete = true; return true; }
            let data_start = e + 2;
            if sz == 0 {
                st.chunk_pos = data_start;
                st.in_trailers = true;
                continue;
            }
            if sz > max_body || st.chunk_body_len > max_body - sz { st.complete = true; return true; }
            if data_start + sz + 2 > body.len { return false; }
            if body[data_start + sz] != '\r' || body[data_start + sz + 1] != '\n' { st.complete = true; return true; }
            st.chunk_body_len += sz;
            st.chunk_pos = data_start + sz + 2;
        }
    }
    return false;
}

// Transparent bounded `Content-Encoding` decompression (`zstd` / `gzip` only — NO `br`!).
// Rejects stacked encodings (`depth > 1`), unknown codings, and zip-bombs exceeding `max_body`.
fn maybe_decompress_response(raw_headers: const u8[:], method: const u8[:], status: i64, max_body: i64,
                             opts: const RequestOpts&, has_custom_ae: bool, has_range: bool,
                             body: u8[>..]&, err: u8[>..]&) -> bool {
    if !opts.auto_decompress || has_custom_ae || has_range || method == "HEAD" ||
       status == 204 || status == 304 || body.len == 0 {
        return true;
    }
    var enc_kind: i64 = 0; // 0=none, 1=zstd, 2=gzip
    var depth: i64 = 0;
    var p: i64 = 0;
    while p < raw_headers.len {
        let rel_e = find(raw_headers[p..], "\r\n");
        let e = if rel_e < 0 { raw_headers.len } else { p + rel_e };
        let line = raw_headers[p..e];
        p = if rel_e < 0 { raw_headers.len } else { e + 2 };
        let col = find_byte(line, ':');
        if col <= 0 { continue; }
        let hname = trim_ht_sp(line[..col]);
        if !eq_ignore_ascii_case(hname, "content-encoding") { continue; }
        let hval = trim_ht_sp(line[col + 1..]);
        var cp: i64 = 0;
        while cp < hval.len {
            let cm = find_byte(hval[cp..], ',');
            let ce = if cm < 0 { hval.len } else { cp + cm };
            let tok = trim_ht_sp(hval[cp..ce]);
            cp = if cm < 0 { hval.len } else { ce + 1 };
            if tok.len == 0 || eq_ignore_ascii_case(tok, "identity") { continue; }
            depth += 1;
            if depth > 1 {
                err.append("stacked Content-Encoding rejected");
                return false;
            }
            if eq_ignore_ascii_case(tok, "zstd") {
                enc_kind = 1;
            } else if eq_ignore_ascii_case(tok, "gzip") || eq_ignore_ascii_case(tok, "x-gzip") {
                enc_kind = 2;
            } else {
                err.append("unsupported Content-Encoding");
                return false;
            }
        }
    }
    if enc_kind == 0 { return true; }
    var dec: u8[>..] = [];
    let ok_dec = if enc_kind == 1 {
        zstd::decompress(body[..], dec, max_body)
    } else {
        gzip::decompress(body[..], dec, max_body)
    };
    if !ok_dec || dec.len > max_body {
        err.append("response decompression failed or exceeded max_response_bytes");
        return false;
    }
    body.clear();
    if dec.len > 0 { body.append(dec[..]); }
    return true;
}

// Drains ALL queued ciphertext from TLS `wbio` to TCP (loops past 16 MiB drain cap).
// Returns `(total_flushed, ok)`.
fn tls_flush_out(sock: i64, conn: const tls_crypto::TlsConn&, timeout_ms: i64) -> i64, bool {
    var total: i64 = 0;
    var wire: u8[>..] = [];
    loop {
        wire.clear();
        let n = tls_crypto::conn_drain_net(conn, wire);
        if n < 0 { return total, false; }
        if wire.len == 0 { return total, true; }
        if !tcp::send(sock, wire[..], timeout_ms) { return total, false; }
        total += wire.len;
    }
}

fn now_mono() -> time::MonoNs {
    let sc = time::system_clock();
    return time::clock_mono(sc);
}

fn reset_response(resp: Response&, url: const u8[:] = "") {
    resp.ok = false;
    resp.transport_err = false;
    resp.status = 0;
    resp.ttfb_ms = 0;
    resp.total_ms = 0;
    resp.err.clear();
    resp.headers.clear();
    resp.body.clear();
    resp.final_url.clear();
    if url.len > 0 { resp.final_url.append(url); }
}

fn send_http_once(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
                  opts: const RequestOpts&, ctx: const CancelCtx&, cache: DnsCache&,
                  is_cross_origin_redir: bool, method_rewritten_get: bool, resp: Response&) {
    reset_response(resp, url);

    let max_body = if opts.max_response_bytes < 0 { 0 }
                   else if opts.max_response_bytes > 1073741824 { 1073741824 }
                   else { opts.max_response_bytes };
    let max_wire = max_body + 65536;

    let now0 = now_mono();
    if is_cancelled(ctx, now0) { resp.err.append("cancelled or deadline exceeded"); return; }
    if !is_http_token(method) { resp.err.append("invalid HTTP method"); return; }

    var pu = ParsedUrl {};
    if !parse_url_any(url, opts.allow_local, pu, resp.err) { return; }

    // Validate & assemble HTTP/1.1 wire request BEFORE any DNS/network side effects!
    var req: u8[>..] = [];
    var has_auth_hdr = false;
    defer { if has_auth_hdr { secure_zero(req[..]); } }
    req.append(method);
    req.push(' ');
    req.append(pu.path[..]);
    req.append(" HTTP/1.1\r\nHost: ");
    let is_v6_host = find_byte(pu.host[..], ':') >= 0;
    if is_v6_host { req.push('['); req.append(pu.host[..]); req.push(']'); }
    else { req.append(pu.host[..]); }
    let def_port = if pu.is_https { 443 } else { 80 };
    if pu.port != def_port { req.push(':'); format(req, pu.port); }
    // `send_http_once` always closes its ephemeral socket on return; never advertise keep-alive without a pool!
    req.append("\r\nConnection: close\r\nUser-Agent: gfork-http/1.0\r\n");

    var has_traceparent = false;
    var has_accept_enc = false;
    var has_range = false;
    for h in hdrs {
        if !is_http_token(h.name) || !is_valid_header_value(h.value) {
            resp.err.append("invalid header name or CR/LF/CTL in header value");
            return;
        }
        // Length-bucketed SWAR header guard (`CP-217`: skips 9 linear CI scans on non-matching lengths!).
        var skip_hdr = false;
        match h.name.len {
            4 => {
                if (load_le32(h.name, 0) | 0x20202020) == 0x74736F68 {
                    resp.err.append("caller cannot override framing header (Host/Connection/Transfer-Encoding/Content-Length)");
                    return;
                }
            },
            5 => {
                if eq_ignore_ascii_case(h.name, "range") { has_range = true; }
            },
            6 => {
                if eq_ignore_ascii_case(h.name, "cookie") {
                    if is_cross_origin_redir { skip_hdr = true; } else { has_auth_hdr = true; }
                }
            },
            10 => {
                if eq_ignore_ascii_case(h.name, "connection") {
                    resp.err.append("caller cannot override framing header (Host/Connection/Transfer-Encoding/Content-Length)");
                    return;
                }
            },
            11 => {
                if eq_ignore_ascii_case(h.name, "traceparent") { has_traceparent = true; }
            },
            12 => {
                if method_rewritten_get && eq_ignore_ascii_case(h.name, "content-type") { skip_hdr = true; }
            },
            13 => {
                if eq_ignore_ascii_case(h.name, "authorization") {
                    if is_cross_origin_redir { skip_hdr = true; } else { has_auth_hdr = true; }
                }
            },
            14 => {
                if eq_ignore_ascii_case(h.name, "content-length") {
                    resp.err.append("caller cannot override framing header (Host/Connection/Transfer-Encoding/Content-Length)");
                    return;
                }
            },
            15 => {
                if eq_ignore_ascii_case(h.name, "accept-encoding") { has_accept_enc = true; }
            },
            17 => {
                if eq_ignore_ascii_case(h.name, "transfer-encoding") {
                    resp.err.append("caller cannot override framing header (Host/Connection/Transfer-Encoding/Content-Length)");
                    return;
                }
            },
            19 => {
                if eq_ignore_ascii_case(h.name, "proxy-authorization") {
                    if is_cross_origin_redir { skip_hdr = true; } else { has_auth_hdr = true; }
                }
            },
            _ => {},
        };
        if skip_hdr { continue; }
        req.append(h.name);
        req.append(": ");
        req.append(h.value);
        req.append("\r\n");
    }
    if opts.auto_decompress && !has_accept_enc && !has_range && method != "HEAD" {
        req.append("Accept-Encoding: zstd, gzip\r\n");
    }
    if !has_traceparent && log::trace_valid(opts.trace) {
        req.append("traceparent: ");
        let _ = log::format_traceparent(req, opts.trace);
        req.append("\r\n");
    }
    if body.len > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
        req.append("Content-Length: ");
        format(req, body.len);
        req.append("\r\n");
    }
    req.append("\r\n");
    req.append(body);

    // Resolve DNS through TTL cache and validate EVERY resolved IP BEFORE connect() (defeats DNS rebinding!).
    var ips_buf: u8[>..] = [];
    if !dns_resolve_cached(cache, pu.host[..], now0, ips_buf) {
        resp.transport_err = true;
        resp.err.append("DNS resolution failed");
        return;
    }
    var ip_count: i64 = 0;
    var ip_p: i64 = 0;
    while ip_p < ips_buf.len {
        let rel = find_byte(ips_buf[ip_p..], '\n');
        let e = if rel < 0 { ips_buf.len } else { ip_p + rel };
        let cand = ips_buf[ip_p..e];
        ip_p = if e < ips_buf.len { e + 1 } else { e };
        if cand.len == 0 { continue; }
        if !opts.allow_local && !secret::validate_resolved_ip(cand) {
            resp.err.append("SSRF guard blocked resolved private/non-public IP");
            return;
        }
        ip_count += 1;
    }
    if ip_count == 0 { resp.err.append("no usable resolved IP"); return; }

    var sock: i64 = 0;
    var ok_conn = false;
    var cp: i64 = 0;
    while cp < ips_buf.len {
        let rel = find_byte(ips_buf[cp..], '\n');
        let e = if rel < 0 { ips_buf.len } else { cp + rel };
        let cand = ips_buf[cp..e];
        cp = if e < ips_buf.len { e + 1 } else { e };
        if cand.len == 0 { continue; }
        let rem0 = remaining_ms(ctx, now_mono());
        if rem0 <= 0 { resp.transport_err = true; resp.err.append("deadline exceeded before connect"); return; }
        let s_try, ok_try = tcp::connect(cand, pu.port, rem0);
        if ok_try {
            sock = s_try;
            ok_conn = true;
            break;
        }
    }
    if !ok_conn { resp.transport_err = true; resp.err.append("TCP connect failed"); return; }
    defer { let _ = tcp::close(sock); }

    var raw_resp: u8[>..] = [];
    var rframe = RecvFraming {};
    var tls_premature_eof = false;
    let t_send = now_mono();
    var saw_first_byte = false;
    var t_first = t_send;
    if !pu.is_https {
        let rem1 = remaining_ms(ctx, now_mono());
        if rem1 <= 0 || !tcp::send(sock, req[..], rem1) {
            resp.transport_err = true;
            resp.err.append("HTTP send failed");
            return;
        }
        loop {
            if recv_framing_advance(rframe, raw_resp[..], method, max_body) { break; }
            let rem = remaining_ms(ctx, now_mono());
            if rem <= 0 { resp.transport_err = true; resp.err.append("HTTP read deadline exceeded"); return; }
            let n = tcp::recv(sock, raw_resp, rem);
            if n == 0 { break; }
            if n < 0 { resp.transport_err = true; resp.err.append("HTTP recv failed"); return; }
            if !saw_first_byte { saw_first_byte = true; t_first = now_mono(); }
            if raw_resp.len > max_wire {
                resp.err.append("response exceeded max_response_bytes");
                return;
            }
        }
    } else {
        if tls_crypto::available() == 0 { resp.err.append("TLS library unavailable"); return; }
        let tctx, ok_ctx = tls_crypto::ctx_client(opts.verify_tls, opts.min_tls13,
                                                  opts.ca_pem, opts.client_cert_pem, opts.client_key_pem);
        defer tls_crypto::ctx_close(tctx);
        if !ok_ctx { resp.err.append("TLS client context init failed"); return; }
        let tconn, ok_tc = tls_crypto::conn_client(tctx, pu.host[..], "\x08http/1.1");
        defer tls_crypto::conn_close(tconn);
        if !ok_tc { resp.err.append("TLS connection init failed"); return; }

        // TLS 1.3 non-blocking memory-BIO handshake loop.
        var rx_tmp: u8[>..] = [];
        loop {
            let rem = remaining_ms(ctx, now_mono());
            if rem <= 0 { resp.transport_err = true; resp.err.append("TLS handshake deadline exceeded"); return; }
            let hr = tls_crypto::conn_handshake(tconn);
            let _, fok = tls_flush_out(sock, tconn, rem);
            if !fok { resp.transport_err = true; resp.err.append("TLS handshake send failed"); return; }
            if hr == 1 { break; }
            if hr < 0 { resp.err.append("TLS handshake failed"); return; }
            rx_tmp.clear();
            let n = tcp::recv(sock, rx_tmp, rem);
            if n <= 0 { resp.transport_err = true; resp.err.append("TLS handshake peer EOF/error"); return; }
            if tls_crypto::conn_feed_net(tconn, rx_tmp[..]) < 0 {
                resp.err.append("TLS feed_net failed");
                return;
            }
        }

        // Write HTTP request over TLS (handles `WANT_READ`/`WANT_WRITE` `-2` & >16 MiB flush loops).
        var sent: i64 = 0;
        while sent < req.len {
            let rem = remaining_ms(ctx, now_mono());
            if rem <= 0 { resp.transport_err = true; resp.err.append("TLS write deadline exceeded"); return; }
            let w = tls_crypto::conn_write_app(tconn, req[sent..]);
            let flushed, fok = tls_flush_out(sock, tconn, rem);
            if !fok { resp.transport_err = true; resp.err.append("TLS cipher send failed"); return; }
            if w > 0 {
                sent += w;
                continue;
            }
            if w == -2 {
                if flushed > 0 { continue; }
                rx_tmp.clear();
                let n = tcp::recv(sock, rx_tmp, rem);
                if n <= 0 { resp.transport_err = true; resp.err.append("TLS peer closed during write"); return; }
                if tls_crypto::conn_feed_net(tconn, rx_tmp[..]) < 0 {
                    resp.err.append("TLS feed_net failed during write");
                    return;
                }
                continue;
            }
            resp.err.append("TLS write_app failed");
            return;
        }

        // Read HTTP response over TLS until complete frame or genuine TLS `close_notify` (`r == 0`).
        loop {
            if recv_framing_advance(rframe, raw_resp[..], method, max_body) { break; }
            let rem = remaining_ms(ctx, now_mono());
            if rem <= 0 { resp.transport_err = true; resp.err.append("TLS read deadline exceeded"); return; }
            let r = tls_crypto::conn_read_app(tconn, raw_resp, 16384);
            if r > 0 {
                if !saw_first_byte { saw_first_byte = true; t_first = now_mono(); }
                if raw_resp.len > max_wire {
                    resp.err.append("response exceeded max_response_bytes");
                    return;
                }
                continue;
            }
            if r == 0 { break; } // Authenticated TLS close_notify.
            if r == -2 {
                let flushed, fok = tls_flush_out(sock, tconn, rem);
                if !fok { resp.transport_err = true; resp.err.append("TLS flush failed during read"); return; }
                if flushed > 0 { continue; }
                rx_tmp.clear();
                let n = tcp::recv(sock, rx_tmp, rem);
                if n == 0 {
                    tls_premature_eof = true;
                    break;
                }
                if n < 0 { resp.transport_err = true; resp.err.append("TLS recv failed"); return; }
                if tls_crypto::conn_feed_net(tconn, rx_tmp[..]) < 0 {
                    resp.err.append("TLS feed_net failed");
                    return;
                }
                continue;
            }
            resp.err.append("TLS read_app error");
            return;
        }
        let _ = tls_crypto::conn_shutdown(tconn);
        let rem_sd = remaining_ms(ctx, now_mono());
        if rem_sd > 0 {
            let _, _ = tls_flush_out(sock, tconn, if rem_sd < 200 { rem_sd } else { 200 });
        }
    }

    var fi = FramingInfo {};
    var ferr: u8[>..] = [];
    if !inspect_response_headers(raw_resp[..], method, max_body, fi, ferr) {
        resp.err.append("malformed HTTP response (missing CRLFCRLF)");
        return;
    }
    if !fi.valid {
        resp.err.append(ferr[..]);
        return;
    }
    resp.status = fi.status;
    if fi.hdr_start < fi.hdr_end - 4 {
        resp.headers.append(raw_resp[fi.hdr_start..fi.hdr_end - 4]);
    }
    let t_done = now_mono();
    resp.ttfb_ms = if saw_first_byte { max(0, time::mono_elapsed_ms(t_first, t_send)) } else { max(0, time::mono_elapsed_ms(t_done, t_send)) };
    resp.total_ms = max(0, time::mono_elapsed_ms(t_done, t_send));
    if fi.bodyless {
        resp.ok = true;
        return;
    }

    let raw_body = raw_resp[fi.hdr_end..];
    if fi.is_chunked {
        let done, ok_ch = decode_chunked_status(raw_body, max_body, resp.body);
        if !ok_ch || !done {
            resp.err.append("malformed or incomplete chunked response body");
            return;
        }
    } else if fi.has_cl {
        if raw_body.len < fi.content_len {
            resp.err.append("truncated HTTP response body");
            return;
        }
        resp.body.append(raw_body[..fi.content_len]);
    } else {
        // Close-delimited body: under TLS, require authenticated close_notify to defeat truncation attacks!
        if tls_premature_eof {
            resp.err.append("TLS truncation: premature TCP EOF without close_notify");
            return;
        }
        if raw_body.len > max_body {
            resp.err.append("response body exceeded max_response_bytes");
            return;
        }
        resp.body.append(raw_body);
    }
    if !maybe_decompress_response(resp.headers[..], method, fi.status, max_body, opts,
                                  has_accept_enc, has_range, resp.body, resp.err) {
        return;
    }
    resp.ok = true;
}

fn append_origin(pu: const ParsedUrl&, out: u8[>..]&) {
    out.append(if pu.is_https { "https://" } else { "http://" });
    if find_byte(pu.host[..], ':') >= 0 {
        out.push('[');
        out.append(pu.host[..]);
        out.push(']');
    } else {
        out.append(pu.host[..]);
    }
    out.push(':');
    format(out, pu.port);
}

// Detects RFC 3986 §3.1 URI scheme prefix `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".") ":"`
// appearing before any `/`, `?`, or `#` delimiter.
pure fn has_uri_scheme(loc: const u8[:]) -> bool {
    if loc.len < 2 { return false; }
    let c0 = loc[0];
    if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z')) { return false; }
    for i in 1..loc.len {
        let c = loc[i];
        if c == ':' { return true; }
        if c == '/' || c == '?' || c == '#' { return false; }
        let ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.';
        if !ok { return false; }
    }
    return false;
}

// RFC 3986 §3.2 authority end: first index of `/`, `?`, or `#` (or `s.len`).
pure fn find_authority_end(s: const u8[:]) -> i64 {
    for i in 0..s.len {
        let c = s[i];
        if c == '/' || c == '?' || c == '#' { return i; }
    }
    return s.len;
}

// Splits off `?query` / `#fragment` suffix and appends RFC 3986 §5.2.4 dot-segment-normalized path + suffix.
fn append_normalized_path_tail(raw_path_and_tail: const u8[:], out: u8[>..]&) {
    var split = raw_path_and_tail.len;
    for i in 0..raw_path_and_tail.len {
        let c = raw_path_and_tail[i];
        if c == '?' || c == '#' { split = i; break; }
    }
    let p_start = out.len;
    url::remove_dot_segments_into(raw_path_and_tail[..split], out);
    if out.len == p_start { out.push('/'); }
    if split < raw_path_and_tail.len { out.append(raw_path_and_tail[split..]); }
}

// RFC 3986 redirect target resolution supporting absolute/explicit schemes (passed verbatim so
// `parse_url_any` fails closed on non-HTTP(S) schemes like `file:`/`ftp:`/`gopher:`),
// `//scheme-relative`, `/root-relative`, `?query-relative`, `#fragment-only`, and relative paths,
// collapsing `.` / `..` segments per RFC 3986 §5.2.4 on HTTP(S) paths without touching `?query`/`#frag`.
fn resolve_redirect_url(cur_pu: const ParsedUrl&, loc: const u8[:], out: u8[>..]&) {
    out.clear();
    if loc.len == 0 { return; }
    if has_uri_scheme(loc) {
        var scheme_len: i64 = 0;
        if loc.len >= 8 && eq_ignore_ascii_case(loc[..8], "https://") { scheme_len = 8; }
        else if loc.len >= 7 && eq_ignore_ascii_case(loc[..7], "http://") { scheme_len = 7; }
        if scheme_len > 0 {
            let ae = scheme_len + find_authority_end(loc[scheme_len..]);
            if ae < loc.len && loc[ae] == '/' {
                out.append(loc[..ae]);
                append_normalized_path_tail(loc[ae..], out);
                return;
            }
        }
        out.append(loc);
        return;
    }
    if loc.len >= 2 && loc[0] == '/' && loc[1] == '/' {
        out.append(if cur_pu.is_https { "https:" } else { "http:" });
        let ae = 2 + find_authority_end(loc[2..]);
        if ae < loc.len && loc[ae] == '/' {
            out.append(loc[..ae]);
            append_normalized_path_tail(loc[ae..], out);
            return;
        }
        out.append(loc);
        return;
    }
    append_origin(cur_pu, out);
    if loc[0] == '/' {
        append_normalized_path_tail(loc, out);
    } else if loc[0] == '#' {
        out.append(cur_pu.path[..]);
        out.append(loc);
    } else if loc[0] == '?' {
        let qpos = find_byte(cur_pu.path[..], '?');
        let base_p = if qpos >= 0 { cur_pu.path[..qpos] } else { cur_pu.path[..] };
        out.append(base_p);
        out.append(loc);
    } else {
        // Relative path against directory of current path, collapsed via RFC 3986 §5.2.4.
        let qpos = find_byte(cur_pu.path[..], '?');
        let base_p = if qpos >= 0 { cur_pu.path[..qpos] } else { cur_pu.path[..] };
        var last_sl: i64 = -1;
        for i in 0..base_p.len {
            if base_p[i] == '/' { last_sl = i; }
        }
        var merged: u8[>..] = [];
        if last_sl >= 0 { merged.append(base_p[..last_sl + 1]); } else { merged.push('/'); }
        merged.append(loc);
        append_normalized_path_tail(merged[..], out);
    }
}

// High-level HTTP/HTTPS request with SSRF-safe, downgrade-safe redirect following.
fn request(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
           opts: const RequestOpts&, cache: DnsCache&, resp: Response&) {
    let ctx = cancel_with_timeout(now_mono(), opts.timeout_ms);
    request_ctx(method, url, hdrs, body, opts, ctx, cache, resp);
}

// Shared RFC 9110 §15.4 + SSRF + HTTPS-downgrade + cross-origin redirect validator used by BOTH
// real-socket `request_ctx_core` and zero-WireMock `request_with_transport`.
// Returns: 0 = final response (not a redirect), 1 = follow redirect (`cur_*` updated), -1 = blocked/error in `resp`.
fn advance_redirect_hop(opts: const RequestOpts&, use_net_cap: bool, net: const cap::Net&,
                        have_orig: bool, orig_pu: const ParsedUrl&, hops: i64&,
                        cur_url: u8[>..]&, cur_method: u8[>..]&, cur_body: u8[>..]&,
                        cross_origin: bool&, method_rewritten_get: bool&, resp: Response&) -> i64 {
    let is_redir = resp.status == 301 || resp.status == 302 || resp.status == 303 ||
                   resp.status == 307 || resp.status == 308;
    if !is_redir { return 0; }
    var loc: u8[>..] = [];
    if !get_header(resp.headers[..], "location", loc) || loc.len == 0 { return 0; }
    if hops >= opts.max_redirects {
        resp.ok = false; resp.err.clear(); resp.err.append("too many redirects");
        return -1;
    }
    var cur_pu = ParsedUrl {};
    var cur_err: u8[>..] = [];
    if !parse_url_any(cur_url[..], opts.allow_local, cur_pu, cur_err) {
        resp.ok = false; resp.err.clear(); resp.err.append(cur_err[..]);
        return -1;
    }
    var next_url: u8[>..] = [];
    resolve_redirect_url(cur_pu, loc[..], next_url);
    var npu = ParsedUrl {};
    var nerr: u8[>..] = [];
    if !parse_url_any(next_url[..], opts.allow_local, npu, nerr) {
        resp.ok = false; resp.err.clear(); resp.err.append(nerr[..]);
        return -1;
    }
    if use_net_cap && !cap::net_check(net, npu.host[..], npu.port) {
        resp.ok = false; resp.err.clear(); resp.err.append("cap::Net denied redirect host");
        return -1;
    }
    // Always refuse `https:// -> http://` downgrade redirects BEFORE public->local check (accurate diagnostics!).
    if cur_pu.is_https && !npu.is_https {
        resp.ok = false; resp.err.clear(); resp.err.append("blocked HTTPS to HTTP downgrade redirect");
        return -1;
    }
    // `53A-SEC-P0` (WEB-06): NEVER allow public -> local/private redirect even when `allow_local == true`!
    if is_public_to_local_redirect(cur_url[..], next_url[..], opts.allow_local) {
        resp.ok = false; resp.err.clear(); resp.err.append("blocked public-to-local redirect");
        return -1;
    }
    if have_orig &&
       (npu.is_https != orig_pu.is_https || npu.port != orig_pu.port ||
        !eq_ignore_ascii_case(npu.host[..], orig_pu.host[..])) {
        cross_origin = true;
    }
    // Method & body rewrite per RFC 9110 §15.4 + cross-origin body-leak guard.
    if resp.status == 303 && cur_method[..] != "GET" && cur_method[..] != "HEAD" {
        cur_method.clear(); cur_method.append("GET"); cur_body.clear();
        method_rewritten_get = true;
    } else if (resp.status == 301 || resp.status == 302) && cur_method[..] == "POST" {
        cur_method.clear(); cur_method.append("GET"); cur_body.clear();
        method_rewritten_get = true;
    } else if cross_origin && cur_body.len > 0 {
        resp.ok = false; resp.err.clear(); resp.err.append("refusing cross-origin body redirect");
        return -1;
    }
    cur_url.clear(); cur_url.append(next_url[..]);
    hops += 1;
    return 1;
}

// `53C-TEST-STORY-WEB-AUTH`: Zero-WireMock outbound HTTP transport hook with FULL SSRF, downgrade,
// method/header/framing validation, cross-origin header-stripping, and RFC 9110 §15.4 redirect-loop parity!
// Dispatches each hop to `F(cur_method, cur_url, eff_hdrs, cur_body, resp)` with 0 sockets.
fn request_with_transport<F>(method: const u8[:], url: const u8[:], hdrs: const Header[:],
                             body: const u8[:], opts: const RequestOpts&, resp: Response&) {
    reset_response(resp, url);
    if !is_http_token(method) { resp.err.append("invalid HTTP method"); return; }
    var cur_url: u8[>..] = [];
    cur_url.append(url);
    var cur_method: u8[>..] = [];
    cur_method.append(method);
    var cur_body: u8[>..] = [];
    cur_body.append(body);
    var orig_pu = ParsedUrl {};
    var orig_err: u8[>..] = [];
    if !parse_url_any(url, opts.allow_local, orig_pu, orig_err) {
        resp.err.append(orig_err[..]);
        return;
    }
    var cross_origin = false;
    var method_rewritten_get = false;
    var hops: i64 = 0;
    var eff_hdrs: Header[>..] = [];
    let dummy_net = cap::Net {};
    loop {
        reset_response(resp, cur_url[..]);
        eff_hdrs.clear();
        for h in hdrs {
            if !is_http_token(h.name) || !is_valid_header_value(h.value) {
                resp.err.append("invalid header name or CR/LF/CTL in header value");
                return;
            }
            if eq_ignore_ascii_case(h.name, "host") || eq_ignore_ascii_case(h.name, "connection") ||
               eq_ignore_ascii_case(h.name, "transfer-encoding") || eq_ignore_ascii_case(h.name, "content-length") {
                resp.err.append("caller cannot override framing header (Host/Connection/Transfer-Encoding/Content-Length)");
                return;
            }
            if cross_origin &&
               (eq_ignore_ascii_case(h.name, "authorization") ||
                eq_ignore_ascii_case(h.name, "proxy-authorization") ||
                eq_ignore_ascii_case(h.name, "cookie")) {
                continue;
            }
            if method_rewritten_get && eq_ignore_ascii_case(h.name, "content-type") {
                continue;
            }
            eff_hdrs.push(h);
        }
        F(cur_method[..], cur_url[..], eff_hdrs[..], cur_body[..], resp);
        if !resp.ok { return; }
        if advance_redirect_hop(opts, false, dummy_net, true, orig_pu, hops,
                                cur_url, cur_method, cur_body,
                                cross_origin, method_rewritten_get, resp) != 1 {
            return;
        }
    }
}

// Circuit-breaker + deterministic `time::MonoNs` (`SimClock`) wrapper around `request_with_transport<F>`!
fn request_with_transport_cb<F>(cb: CircuitBreaker&, now: time::MonoNs,
                                method: const u8[:], url: const u8[:], hdrs: const Header[:],
                                body: const u8[:], opts: const RequestOpts&, resp: Response&) -> bool {
    if !cb_allow(cb, now) {
        reset_response(resp, url);
        resp.transport_err = true;
        resp.err.append("circuit breaker open");
        return false;
    }
    request_with_transport(method, url, hdrs, body, opts, resp) { m, u, hs, b, r => F(m, u, hs, b, r); };
    if resp.ok && resp.status >= 200 && resp.status < 500 {
        cb_record_success(cb);
    } else {
        cb_record_failure(cb, now);
    }
    return resp.ok;
}

fn request_ctx_core(use_pool: bool, use_net_cap: bool, net: const cap::Net&,
                    method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
                    opts: const RequestOpts&, ctx: const CancelCtx&, cache: DnsCache&,
                    pool: HttpConnPool&, resp: Response&) {
    var cur_url: u8[>..] = [];
    cur_url.append(url);
    var cur_method: u8[>..] = [];
    cur_method.append(method);
    var cur_body: u8[>..] = [];
    cur_body.append(body);
    var orig_pu = ParsedUrl {};
    var orig_err: u8[>..] = [];
    let have_orig = parse_url_any(url, opts.allow_local, orig_pu, orig_err);
    if use_net_cap && (!have_orig || !cap::net_check(net, orig_pu.host[..], orig_pu.port)) {
        reset_response(resp, url);
        resp.err.append(if !have_orig { orig_err[..] } else { "cap::Net denied target host" });
        return;
    }
    var cross_origin = false;
    var method_rewritten_get = false;

    var hops: i64 = 0;
    loop {
        if use_pool {
            send_http_once_pooled(cur_method[..], cur_url[..], hdrs, cur_body[..], opts, ctx, cache,
                                  pool, cross_origin, method_rewritten_get, resp);
        } else {
            send_http_once(cur_method[..], cur_url[..], hdrs, cur_body[..], opts, ctx, cache,
                           cross_origin, method_rewritten_get, resp);
        }
        if !resp.ok { return; }
        if advance_redirect_hop(opts, use_net_cap, net, have_orig, orig_pu, hops,
                                cur_url, cur_method, cur_body,
                                cross_origin, method_rewritten_get, resp) != 1 {
            return;
        }
    }
}

fn request_ctx(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
               opts: const RequestOpts&, ctx: const CancelCtx&, cache: DnsCache&, resp: Response&) {
    let empty_net = cap::Net {};
    var dummy_pool = HttpConnPool {};
    request_ctx_core(false, false, empty_net, method, url, hdrs, body, opts, ctx, cache, dummy_pool, resp);
}

// `53B-SEC-DPOP-DSSE` (CAP-02): Capability-gated HTTP/HTTPS request enforcing `cap::net_check`
// on both initial target and every redirect hop!
fn request_ctx_cap(net: const cap::Net&, method: const u8[:], url: const u8[:],
                   hdrs: const Header[:], body: const u8[:], opts: const RequestOpts&,
                   ctx: const CancelCtx&, cache: DnsCache&, resp: Response&) {
    var dummy_pool = HttpConnPool {};
    request_ctx_core(false, true, net, method, url, hdrs, body, opts, ctx, cache, dummy_pool, resp);
}

fn request_cap(net: const cap::Net&, method: const u8[:], url: const u8[:],
               hdrs: const Header[:], body: const u8[:], opts: const RequestOpts&,
               cache: DnsCache&, resp: Response&) {
    let ctx = cancel_with_timeout(now_mono(), opts.timeout_ms);
    request_ctx_cap(net, method, url, hdrs, body, opts, ctx, cache, resp);
}

// Convenience OTLP/HTTP JSON trace exporter (`POST /v1/traces`).
fn post_otlp_traces(endpoint_url: const u8[:], service_name: const u8[:], tlog: const trace_ir::TraceLog&,
                    opts: const RequestOpts&, cache: DnsCache&, resp: Response&) {
    var payload: u8[>..] = [];
    trace_ir::emit_otlp_json(tlog, service_name, payload);
    let hdrs: Header[1] = [Header { name: "Content-Type", value: "application/json" }];
    request("POST", endpoint_url, hdrs[..], payload[..], opts, cache, resp);
}

// ============================================================================
// Stage 45B (`CP-031`): Keep-Alive `HttpConnPool` + Shared `SSL_CTX` (`20-50x` S3!)
// ============================================================================
const HTTP_POOL_SLOTS: i64 = 16;

struct HttpPoolSlot {
    active:           bool         = false,
    is_https:         bool         = false,
    verify_tls:       bool         = true,
    min_tls13:        bool         = true,
    validated_public: bool         = false,
    port:             i64          = 0,
    sock:             i64          = -1,
    tls_conn_h:       u64          = 0,
    ctx_key:          u8[32]       = [0; 32],
    last_used:        time::MonoNs = time::MonoNs { ns: 0 },
    host_len:         i32          = 0,
    host_buf:         u8[256]      = [0; 256],
}

struct HttpConnPool {
    slots:           HttpPoolSlot[16] = [HttpPoolSlot {}; 16],
    idle_timeout_ms: i64              = 60000,
    cached_ctx_h:    u64              = 0,
    cached_ctx_key:  u8[32]           = [0; 32],
    hits:            i64              = 0,
    misses:          i64              = 0,
}

// `53A-SEC-P0` (WEB-06): Full cryptographic SHA-256 over TLS verification/CA/mTLS config (no bare 64-bit FNV collision!).
fn pool_tls_ctx_key(opts: const RequestOpts&) -> u8[32] {
    var st = crypto::sha256_init();
    var flags: u8[2] = [if opts.verify_tls { 1 } else { 0 }, if opts.min_tls13 { 1 } else { 0 }];
    crypto::sha256_update(st, flags[..]);
    var lb: u8[8] = [0; 8];
    store_le64(lb[..], 0, opts.ca_pem.len as! u64); crypto::sha256_update(st, lb[..]);
    crypto::sha256_update(st, opts.ca_pem);
    store_le64(lb[..], 0, opts.client_cert_pem.len as! u64); crypto::sha256_update(st, lb[..]);
    crypto::sha256_update(st, opts.client_cert_pem);
    store_le64(lb[..], 0, opts.client_key_pem.len as! u64); crypto::sha256_update(st, lb[..]);
    crypto::sha256_update(st, opts.client_key_pem);
    return crypto::sha256_final(st);
}

fn pool_slot_close(sl: HttpPoolSlot&) {
    if sl.tls_conn_h != 0 {
        tls_crypto::raw_conn_free(sl.tls_conn_h);
        sl.tls_conn_h = 0;
    }
    if sl.sock >= 0 {
        let _ = tcp::close(sl.sock);
        sl.sock = -1;
    }
    sl.active = false;
    sl.host_len = 0;
}

fn pool_close(p: HttpConnPool&) {
    for i in 0..HTTP_POOL_SLOTS {
        if p.slots[i].active { pool_slot_close(p.slots[i]); }
    }
    if p.cached_ctx_h != 0 {
        tls_crypto::raw_ctx_free(p.cached_ctx_h);
        p.cached_ctx_h = 0;
        p.cached_ctx_key = [0; 32];
    }
}

fn pool_get_tls_ctx(p: HttpConnPool&, opts: const RequestOpts&) -> u64, u8[32] {
    let key = pool_tls_ctx_key(opts);
    if p.cached_ctx_h != 0 && p.cached_ctx_key[..] == key[..] {
        return p.cached_ctx_h, key;
    }
    // Note: if any idle TLS sockets belong to the old context, close them before freeing old SSL_CTX!
    if p.cached_ctx_h != 0 {
        for i in 0..HTTP_POOL_SLOTS {
            if p.slots[i].active && p.slots[i].is_https { pool_slot_close(p.slots[i]); }
        }
        tls_crypto::raw_ctx_free(p.cached_ctx_h);
        p.cached_ctx_h = 0;
        p.cached_ctx_key = [0; 32];
    }
    let h = tls_crypto::raw_ctx_new(0, if opts.verify_tls { 1 } else { 0 }, if opts.min_tls13 { 1 } else { 0 },
                                    opts.ca_pem, opts.client_cert_pem, opts.client_key_pem);
    if h != 0 {
        p.cached_ctx_h = h;
        p.cached_ctx_key = key;
    }
    return h, key;
}

fn pool_take(p: HttpConnPool&, host: const u8[:], port: i64, is_https: bool,
             opts: const RequestOpts&, ctx_key: const u8[32]&, now: time::MonoNs) -> i64, u64, bool, bool {
    if host.len <= 0 || host.len > 256 { return -1, 0, false, false; }
    let eff_ms = if p.idle_timeout_ms > 0 { min(p.idle_timeout_ms, MAX_TIMEOUT_MS) } else { 60000 };
    let ttl_ns = eff_ms * time::NS_PER_MS;
    for i in 0..HTTP_POOL_SLOTS {
        if !p.slots[i].active { continue; }
        if now.ns - p.slots[i].last_used.ns > ttl_ns {
            pool_slot_close(p.slots[i]);
            continue;
        }
        if p.slots[i].is_https == is_https && p.slots[i].port == port &&
           p.slots[i].verify_tls == opts.verify_tls && p.slots[i].min_tls13 == opts.min_tls13 &&
           (opts.allow_local || p.slots[i].validated_public) &&
           (!is_https || p.slots[i].ctx_key[..] == ctx_key[..]) &&
           p.slots[i].host_len == host.len &&
           eq_ignore_ascii_case(p.slots[i].host_buf[..p.slots[i].host_len], host) {
            let s = p.slots[i].sock;
            let th = p.slots[i].tls_conn_h;
            let vpub = p.slots[i].validated_public;
            p.slots[i].active = false;
            p.slots[i].sock = -1;
            p.slots[i].tls_conn_h = 0;
            p.hits += 1;
            return s, th, vpub, true;
        }
    }
    p.misses += 1;
    return -1, 0, false, false;
}

fn pool_put(p: HttpConnPool&, host: const u8[:], port: i64, is_https: bool,
            opts: const RequestOpts&, ctx_key: const u8[32]&, validated_public: bool,
            sock: i64, tls_conn_h: u64, now: time::MonoNs) {
    if sock < 0 || host.len <= 0 || host.len > 256 {
        if tls_conn_h != 0 { tls_crypto::raw_conn_free(tls_conn_h); }
        if sock >= 0 { let _ = tcp::close(sock); }
        return;
    }
    var dst: i64 = -1;
    var oldest: i64 = 0;
    var oldest_ns: i64 = 9223372036854775807;
    for i in 0..HTTP_POOL_SLOTS {
        if !p.slots[i].active { dst = i; break; }
        if p.slots[i].last_used.ns < oldest_ns {
            oldest_ns = p.slots[i].last_used.ns;
            oldest = i;
        }
    }
    if dst < 0 {
        pool_slot_close(p.slots[oldest]);
        dst = oldest;
    }
    p.slots[dst].active = true;
    p.slots[dst].is_https = is_https;
    p.slots[dst].verify_tls = opts.verify_tls;
    p.slots[dst].min_tls13 = opts.min_tls13;
    p.slots[dst].validated_public = validated_public;
    p.slots[dst].port = port;
    p.slots[dst].sock = sock;
    p.slots[dst].tls_conn_h = tls_conn_h;
    p.slots[dst].ctx_key = ctx_key;
    p.slots[dst].last_used = now;
    p.slots[dst].host_len = host.len as! i32;
    copy_from(p.slots[dst].host_buf[..host.len], host);
}

fn tls_flush_out_raw(sock: i64, th: u64, timeout_ms: i64) -> i64, bool {
    var out: u8[>..] = [];
    var total: i64 = 0;
    loop {
        out.clear();
        let n = tls_crypto::raw_drain_net(th, out);
        if n < 0 { return total, false; }
        if n == 0 { break; }
        if !tcp::send(sock, out[..], timeout_ms) { return total, false; }
        total += n;
    }
    return total, true;
}

pure fn is_idempotent_http_method(m: const u8[:]) -> bool {
    return m == "GET" || m == "HEAD" || m == "PUT" || m == "DELETE" || m == "OPTIONS";
}

fn send_http_once_pooled(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
                         opts: const RequestOpts&, ctx: const CancelCtx&, cache: DnsCache&,
                         pool: HttpConnPool&, is_cross_origin_redir: bool, method_rewritten_get: bool,
                         resp: Response&) {
    reset_response(resp, url);
    let now0 = now_mono();
    if is_cancelled(ctx, now0) { resp.transport_err = true; resp.err.append("request cancelled/expired"); return; }
    if !is_http_token(method) { resp.err.append("invalid HTTP method"); return; }
    var pu = ParsedUrl {};
    var perr: u8[>..] = [];
    if !parse_url_any(url, opts.allow_local, pu, perr) { resp.err.append(perr[..]); return; }
    let max_body = if opts.max_response_bytes > 0 { min(opts.max_response_bytes, 1073741824) } else { 16777216 };
    let max_wire = max_body + 65536;

    // Build HTTP/1.1 request advertising `Connection: keep-alive` (zeroized on exit if auth/cookie present!).
    var req: u8[>..] = [];
    var has_auth_hdr = false;
    defer { if has_auth_hdr { secure_zero(req[..]); } }
    req.append(method); req.push(' '); req.append(pu.path[..]); req.append(" HTTP/1.1\r\nHost: ");
    if find_byte(pu.host[..], ':') >= 0 { req.push('['); req.append(pu.host[..]); req.push(']'); }
    else { req.append(pu.host[..]); }
    let def_port = if pu.is_https { 443 } else { 80 };
    if pu.port != def_port { req.push(':'); format(req, pu.port); }
    req.append("\r\nConnection: keep-alive\r\nUser-Agent: gfork-http/1.0\r\n");
    var has_tp = false;
    var has_accept_enc = false;
    var has_range = false;
    for h in hdrs {
        if !is_http_token(h.name) || !is_valid_header_value(h.value) {
            resp.err.append("invalid header name or value"); return;
        }
        if eq_ignore_ascii_case(h.name, "host") || eq_ignore_ascii_case(h.name, "connection") ||
           eq_ignore_ascii_case(h.name, "content-length") || eq_ignore_ascii_case(h.name, "transfer-encoding") {
            resp.err.append("caller cannot override framing header"); return;
        }
        if eq_ignore_ascii_case(h.name, "cookie") || eq_ignore_ascii_case(h.name, "authorization") || eq_ignore_ascii_case(h.name, "proxy-authorization") {
            if is_cross_origin_redir { continue; }
            has_auth_hdr = true;
        }
        if method_rewritten_get && eq_ignore_ascii_case(h.name, "content-type") { continue; }
        if eq_ignore_ascii_case(h.name, "traceparent") { has_tp = true; }
        else if eq_ignore_ascii_case(h.name, "accept-encoding") { has_accept_enc = true; }
        else if eq_ignore_ascii_case(h.name, "range") { has_range = true; }
        req.append(h.name); req.append(": "); req.append(h.value); req.append("\r\n");
    }
    if opts.auto_decompress && !has_accept_enc && !has_range && method != "HEAD" {
        req.append("Accept-Encoding: zstd, gzip\r\n");
    }
    if !has_tp && log::trace_valid(opts.trace) {
        req.append("traceparent: "); let _ = log::format_traceparent(req, opts.trace); req.append("\r\n");
    }
    if body.len > 0 || method == "POST" || method == "PUT" || method == "PATCH" {
        req.append("Content-Length: "); format(req, body.len); req.append("\r\n");
    }
    req.append("\r\n"); req.append(body);

    var ctx_h: u64 = 0;
    var ctx_key: u8[32] = [0; 32];
    if pu.is_https {
        if tls_crypto::available() == 0 { resp.err.append("TLS library unavailable"); return; }
        ctx_h, ctx_key = pool_get_tls_ctx(pool, opts);
        if ctx_h == 0 { resp.err.append("TLS client context init failed"); return; }
    }

    // Attempt 0: reuse idle keep-alive slot if present; on stale-socket EOF before 1st byte (idempotent methods only), redial once cleanly!
    for attempt in 0..2 {
        var sock: i64 = -1;
        var th: u64 = 0;
        var conn_validated_public = false;
        var from_pool = false;
        if attempt == 0 {
            sock, th, conn_validated_public, from_pool = pool_take(pool, pu.host[..], pu.port, pu.is_https, opts, ctx_key, now_mono());
        }
        if !from_pool {
            var ips_buf: u8[>..] = [];
            if !dns_resolve_cached(cache, pu.host[..], now_mono(), ips_buf) {
                resp.transport_err = true; resp.err.append("DNS resolution failed"); return;
            }
            // Pass 1: validate ALL resolved IPs BEFORE dialing any (eliminates multi-record DNS SSRF bypass!).
            var all_pub = true;
            var ip_v: i64 = 0;
            while ip_v < ips_buf.len {
                let rel = find_byte(ips_buf[ip_v..], '\n');
                let e = if rel < 0 { ips_buf.len } else { ip_v + rel };
                let cand = ips_buf[ip_v..e];
                ip_v = if e < ips_buf.len { e + 1 } else { e };
                if cand.len == 0 { continue; }
                if !secret::validate_resolved_ip(cand) {
                    all_pub = false;
                    if !opts.allow_local {
                        resp.err.append("SSRF guard blocked resolved private/non-public IP"); return;
                    }
                }
            }
            conn_validated_public = all_pub;
            // Pass 2: connect to first reachable validated IP.
            var ok_conn = false;
            var ip_p: i64 = 0;
            while ip_p < ips_buf.len {
                let rel = find_byte(ips_buf[ip_p..], '\n');
                let e = if rel < 0 { ips_buf.len } else { ip_p + rel };
                let cand = ips_buf[ip_p..e];
                ip_p = if e < ips_buf.len { e + 1 } else { e };
                if cand.len == 0 { continue; }
                let rem0 = remaining_ms(ctx, now_mono());
                if rem0 <= 0 { resp.transport_err = true; resp.err.append("deadline exceeded"); return; }
                let s_try, ok_try = tcp::connect(cand, pu.port, rem0);
                if ok_try { sock = s_try; ok_conn = true; break; }
            }
            if !ok_conn { resp.transport_err = true; resp.err.append("TCP connect failed"); return; }
            if pu.is_https {
                th = tls_crypto::raw_conn_new(ctx_h, 0, pu.host[..], "\x08http/1.1");
                if th == 0 { let _ = tcp::close(sock); resp.err.append("TLS conn init failed"); return; }
                var rx_tmp: u8[>..] = [];
                loop {
                    let rem = remaining_ms(ctx, now_mono());
                    if rem <= 0 { tls_crypto::raw_conn_free(th); let _ = tcp::close(sock); resp.transport_err = true; resp.err.append("TLS handshake timeout"); return; }
                    let hr = tls_crypto::raw_handshake(th);
                    let _, fok = tls_flush_out_raw(sock, th, rem);
                    if !fok { tls_crypto::raw_conn_free(th); let _ = tcp::close(sock); resp.transport_err = true; resp.err.append("TLS handshake send failed"); return; }
                    if hr == 1 { break; }
                    if hr < 0 { tls_crypto::raw_conn_free(th); let _ = tcp::close(sock); resp.err.append("TLS handshake failed"); return; }
                    rx_tmp.clear();
                    let n = tcp::recv(sock, rx_tmp, rem);
                    if n <= 0 || tls_crypto::raw_feed_net(th, rx_tmp[..]) < 0 {
                        tls_crypto::raw_conn_free(th); let _ = tcp::close(sock); resp.transport_err = true; resp.err.append("TLS handshake peer EOF"); return;
                    }
                }
            }
        }

        var raw_resp: u8[>..] = [];
        var rframe = RecvFraming {};
        var tls_premature_eof = false;
        let t_send = now_mono();
        var saw_first = false;
        var t_first = t_send;
        var io_failed = false;
        var oversized = false;

        if !pu.is_https {
            let rem1 = remaining_ms(ctx, now_mono());
            if rem1 <= 0 || !tcp::send(sock, req[..], rem1) {
                io_failed = true;
            } else {
                loop {
                    if recv_framing_advance(rframe, raw_resp[..], method, max_body) { break; }
                    let rem = remaining_ms(ctx, now_mono());
                    if rem <= 0 { io_failed = true; break; }
                    let n = tcp::recv(sock, raw_resp, rem);
                    if n == 0 { break; }
                    if n < 0 { io_failed = true; break; }
                    if !saw_first { saw_first = true; t_first = now_mono(); }
                    if raw_resp.len > max_wire { oversized = true; resp.err.append("response exceeded max_response_bytes"); break; }
                }
            }
        } else {
            var rx_tmp: u8[>..] = [];
            var sent: i64 = 0;
            while sent < req.len {
                let rem = remaining_ms(ctx, now_mono());
                if rem <= 0 { io_failed = true; break; }
                let w = tls_crypto::raw_write_app(th, req[sent..]);
                let flushed, fok = tls_flush_out_raw(sock, th, rem);
                if !fok { io_failed = true; break; }
                if w > 0 { sent += w; continue; }
                if w == -2 {
                    if flushed > 0 { continue; }
                    rx_tmp.clear();
                    let n = tcp::recv(sock, rx_tmp, rem);
                    if n <= 0 || tls_crypto::raw_feed_net(th, rx_tmp[..]) < 0 { io_failed = true; break; }
                    continue;
                }
                io_failed = true; break;
            }
            if !io_failed {
                loop {
                    if recv_framing_advance(rframe, raw_resp[..], method, max_body) { break; }
                    let rem = remaining_ms(ctx, now_mono());
                    if rem <= 0 { io_failed = true; break; }
                    let r = tls_crypto::raw_read_app(th, raw_resp, 16384);
                    if r > 0 {
                        if !saw_first { saw_first = true; t_first = now_mono(); }
                        if raw_resp.len > max_wire { oversized = true; resp.err.append("response exceeded max_response_bytes"); break; }
                        continue;
                    }
                    if r == 0 { break; }
                    if r == -2 {
                        let flushed, fok = tls_flush_out_raw(sock, th, rem);
                        if !fok { io_failed = true; break; }
                        if flushed > 0 { continue; }
                        rx_tmp.clear();
                        let n = tcp::recv(sock, rx_tmp, rem);
                        if n == 0 { tls_premature_eof = true; break; }
                        if n < 0 || tls_crypto::raw_feed_net(th, rx_tmp[..]) < 0 { io_failed = true; break; }
                        continue;
                    }
                    io_failed = true; break;
                }
            }
        }

        if oversized {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(sock);
            return;
        }
        // Transparent 1-retry on stale pooled keep-alive socket before any response bytes arrived (RFC 9110 idempotent methods only!).
        if from_pool && !saw_first && (io_failed || raw_resp.len == 0) && attempt == 0 && is_idempotent_http_method(method) {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(sock);
            resp.err.clear();
            continue;
        }
        if io_failed {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(sock);
            resp.transport_err = true;
            if resp.err.len == 0 { resp.err.append("HTTP pooled I/O error"); }
            return;
        }

        var fi = FramingInfo {};
        var ferr: u8[>..] = [];
        if !inspect_response_headers(raw_resp[..], method, max_body, fi, ferr) || !fi.valid {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(sock);
            resp.err.append(if ferr.len > 0 { ferr[..] } else { "malformed HTTP response" });
            return;
        }
        resp.status = fi.status;
        if fi.hdr_start < fi.hdr_end - 4 { resp.headers.append(raw_resp[fi.hdr_start..fi.hdr_end - 4]); }
        let raw_body = raw_resp[fi.hdr_end..];
        var can_reuse = !fi.conn_close && !tls_premature_eof;
        if fi.bodyless {
            if raw_body.len != 0 { can_reuse = false; }
        } else if fi.is_chunked {
            let cons_c, done_c, ok_c = decode_chunked_consumed(raw_body, max_body, resp.body);
            if !ok_c || !done_c {
                if th != 0 { tls_crypto::raw_conn_free(th); }
                let _ = tcp::close(sock);
                resp.transport_err = !done_c && ok_c;
                resp.err.append(if !ok_c { "invalid chunked HTTP body" } else { "truncated chunked HTTP body" });
                return;
            }
            // Allow HTTP/1.1 keep-alive reuse when chunked framing consumed exact `raw_body.len` (close on trailing bytes).
            if cons_c != raw_body.len { can_reuse = false; }
        } else if fi.has_cl {
            if raw_body.len < fi.content_len {
                if th != 0 { tls_crypto::raw_conn_free(th); }
                let _ = tcp::close(sock);
                resp.transport_err = true;
                resp.err.append("truncated HTTP body");
                return;
            }
            if raw_body.len != fi.content_len { can_reuse = false; }
            if fi.content_len > 0 { resp.body.append(raw_body[..fi.content_len]); }
        } else {
            can_reuse = false;
            if tls_premature_eof {
                if th != 0 { tls_crypto::raw_conn_free(th); }
                let _ = tcp::close(sock);
                resp.transport_err = true;
                resp.err.append("TLS truncation: premature TCP EOF without close_notify");
                return;
            }
            if raw_body.len > max_body {
                if th != 0 { tls_crypto::raw_conn_free(th); }
                let _ = tcp::close(sock);
                resp.err.append("response exceeded max_response_bytes");
                return;
            }
            if raw_body.len > 0 { resp.body.append(raw_body); }
        }
        if !maybe_decompress_response(resp.headers[..], method, fi.status, max_body, opts,
                                      has_accept_enc, has_range, resp.body, resp.err) {
            if th != 0 { tls_crypto::raw_conn_free(th); }
            let _ = tcp::close(sock);
            return;
        }
        let t_done = now_mono();
        resp.ttfb_ms = if saw_first { (t_first.ns - t_send.ns) / time::NS_PER_MS } else { (t_done.ns - t_send.ns) / time::NS_PER_MS };
        resp.total_ms = (t_done.ns - now0.ns) / time::NS_PER_MS;
        resp.ok = true;
        if can_reuse {
            pool_put(pool, pu.host[..], pu.port, pu.is_https, opts, ctx_key, conn_validated_public, sock, th, t_done);
        } else {
            if th != 0 {
                let _ = tls_crypto::raw_shutdown(th);
                let _, _ = tls_flush_out_raw(sock, th, 200);
                tls_crypto::raw_conn_free(th);
            }
            let _ = tcp::close(sock);
        }
        return;
    }
}

fn is_public_to_local_redirect(cur_url: const u8[:], next_url: const u8[:], allow_local: bool) -> bool {
    if !allow_local { return false; }
    var cur_pub = ParsedUrl {};
    var next_pub = ParsedUrl {};
    var dummy_e: u8[>..] = [];
    let cur_is_pub = parse_url_any(cur_url, false, cur_pub, dummy_e);
    dummy_e.clear();
    let next_is_pub = parse_url_any(next_url, false, next_pub, dummy_e);
    return cur_is_pub && !next_is_pub;
}

fn request_ctx_pooled(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
                      opts: const RequestOpts&, ctx: const CancelCtx&, cache: DnsCache&,
                      pool: HttpConnPool&, resp: Response&) {
    let empty_net = cap::Net {};
    request_ctx_core(true, false, empty_net, method, url, hdrs, body, opts, ctx, cache, pool, resp);
}

fn request_ctx_pooled_cap(net: const cap::Net&, method: const u8[:], url: const u8[:],
                          hdrs: const Header[:], body: const u8[:], opts: const RequestOpts&,
                          ctx: const CancelCtx&, cache: DnsCache&, pool: HttpConnPool&, resp: Response&) {
    request_ctx_core(true, true, net, method, url, hdrs, body, opts, ctx, cache, pool, resp);
}

fn request_pooled(method: const u8[:], url: const u8[:], hdrs: const Header[:], body: const u8[:],
                  opts: const RequestOpts&, cache: DnsCache&, pool: HttpConnPool&, resp: Response&) {
    let ctx = cancel_with_timeout(now_mono(), opts.timeout_ms);
    request_ctx_pooled(method, url, hdrs, body, opts, ctx, cache, pool, resp);
}

fn request_pooled_cap(net: const cap::Net&, method: const u8[:], url: const u8[:],
                      hdrs: const Header[:], body: const u8[:], opts: const RequestOpts&,
                      cache: DnsCache&, pool: HttpConnPool&, resp: Response&) {
    let ctx = cancel_with_timeout(now_mono(), opts.timeout_ms);
    request_ctx_pooled_cap(net, method, url, hdrs, body, opts, ctx, cache, pool, resp);
}

// Convenience one-liners for common GET/POST requests (populates `resp` with default RequestOpts).
fn get(url: const u8[:], resp: Response&, opts: RequestOpts = RequestOpts {}) -> bool {
    var hdrs: Header[>..] = [];
    var cache = DnsCache {};
    request("GET", url, hdrs[..], "", opts, cache, resp);
    return resp.ok;
}
fn post(url: const u8[:], body: const u8[:], resp: Response&,
        content_type: const u8[:] = "application/json",
        opts: RequestOpts = RequestOpts {}) -> bool {
    var hdrs: Header[>..] = [];
    if content_type.len > 0 { hdrs.push(Header { name: "Content-Type", value: content_type }); }
    var cache = DnsCache {};
    request("POST", url, hdrs[..], body, opts, cache, resp);
    return resp.ok;
}

// Typed JSON GET/POST helpers (`53C-WEB-BATTERIES`): require 2xx status and valid JSON decode.
fn get_json<T>(url: const u8[:], out: T&, resp: Response&,
               opts: RequestOpts = RequestOpts {}) -> bool
    #requires is_struct<T>, "http_client::get_json requires a struct type"
{
    let hdrs: Header[1] = [Header { name: "Accept", value: "application/json" }];
    var cache = DnsCache {};
    request("GET", url, hdrs[..], "", opts, cache, resp);
    if !resp.ok || resp.status < 200 || resp.status >= 300 { return false; }
    if !json::decode<T>(resp.body[..], out) {
        resp.ok = false;
        resp.err.append("invalid JSON response body");
        return false;
    }
    return true;
}

fn post_json<Req, Resp>(url: const u8[:], req_val: const Req&, out: Resp&, resp: Response&,
                        opts: RequestOpts = RequestOpts {}) -> bool
    #requires is_struct<Req> && is_struct<Resp>, "http_client::post_json requires struct types"
{
    var body: u8[>..] = [];
    json::encode<Req>(body, req_val);
    let hdrs: Header[2] = [
        Header { name: "Content-Type", value: "application/json" },
        Header { name: "Accept", value: "application/json" },
    ];
    var cache = DnsCache {};
    request("POST", url, hdrs[..], body[..], opts, cache, resp);
    if !resp.ok || resp.status < 200 || resp.status >= 300 { return false; }
    if !json::decode<Resp>(resp.body[..], out) {
        resp.ok = false;
        resp.err.append("invalid JSON response body");
        return false;
    }
    return true;
}

// Pooled VictoriaStack push helpers (`53C-WEB-BATTERIES`): inherit `opts.allow_local = false` by default!
fn append_endpoint_url(base_url: const u8[:], suffix: const u8[:], out: u8[>..]&) {
    out.clear();
    var b = base_url;
    while b.len > 0 && b[b.len - 1] == '/' { b = b[..b.len - 1]; }
    out.append(b);
    out.append(suffix);
}

fn push_victoria_metrics(base_url: const u8[:], prom_text: const u8[:],
                         pool: HttpConnPool&, cache: DnsCache&, resp: Response&,
                         opts: RequestOpts = RequestOpts {}) -> bool {
    var ep: u8[>..] = [];
    append_endpoint_url(base_url, "/api/v1/import/prometheus", ep);
    let hdrs: Header[1] = [Header { name: "Content-Type", value: "text/plain; version=0.0.4" }];
    request_pooled("POST", ep[..], hdrs[..], prom_text, opts, cache, pool, resp);
    return resp.ok && resp.status >= 200 && resp.status < 300;
}

fn push_victoria_logs(base_url: const u8[:], jsonl: const u8[:],
                      pool: HttpConnPool&, cache: DnsCache&, resp: Response&,
                      opts: RequestOpts = RequestOpts {}) -> bool {
    var ep: u8[>..] = [];
    append_endpoint_url(base_url, "/insert/jsonline?_msg_field=msg&_time_field=ts", ep);
    let hdrs: Header[1] = [Header { name: "Content-Type", value: "application/stream+json" }];
    request_pooled("POST", ep[..], hdrs[..], jsonl, opts, cache, pool, resp);
    return resp.ok && resp.status >= 200 && resp.status < 300;
}

fn push_victoria_traces(base_url: const u8[:], service_name: const u8[:], tlog: const trace_ir::TraceLog&,
                        pool: HttpConnPool&, cache: DnsCache&, resp: Response&,
                        opts: RequestOpts = RequestOpts {}) -> bool {
    var ep: u8[>..] = [];
    append_endpoint_url(base_url, "/insert/opentelemetry/v1/traces", ep);
    var payload: u8[>..] = [];
    trace_ir::emit_otlp_json(tlog, service_name, payload);
    let hdrs: Header[1] = [Header { name: "Content-Type", value: "application/json" }];
    request_pooled("POST", ep[..], hdrs[..], payload[..], opts, cache, pool, resp);
    return resp.ok && resp.status >= 200 && resp.status < 300;
}
