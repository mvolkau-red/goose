// Stage 40.5G / 40D: Effect-Quarantined HTTP/1.1 Transport (`EF_NET | EF_BLOCKING`)
// + Strict SSRF Guard (blocks RFC 1918, IMDS, port/authority smuggling, CRLF, `#`, `\`)
// + `@spec`-Verified `http_client::CircuitBreaker` + `CancelCtx` + Collision-Free `SingleFlight`.
namespace gfork_decide;

import http_client, secret;

pure fn has_prefix(s: const u8[:], pref: const u8[:]) -> bool {
    if s.len < pref.len { return false; }
    for i in 0..pref.len {
        if s[i] != pref[i] { return false; }
    }
    return true;
}

// Strict loopback-only check for local `llama-server`:
//   `http://127.0.0.1:<1..65535>[/<safe-ascii-path>]` or `http://[::1]:<1..65535>[/<safe-ascii-path>]`
// Rejects `:0`, `:99999`, `:80.evil.com`, `@` in authority, `#`, `\`, and control/non-ASCII bytes!
pure fn is_strict_loopback_http(url: const u8[:]) -> bool {
    if url.len == 0 || url.len > 1024 { return false; }
    var p: i64 = 0;
    if has_prefix(url, "http://127.0.0.1:") { p = 17; }
    else if has_prefix(url, "http://[::1]:") { p = 13; }
    else { return false; }

    var port: i64 = 0;
    var digits: i64 = 0;
    while p < url.len && url[p] >= '0' && url[p] <= '9' {
        if digits >= 5 { return false; }
        port = port * 10 + (url[p] - '0');
        digits += 1;
        p += 1;
    }
    if digits == 0 || port < 1 || port > 65535 { return false; }
    if p < url.len && url[p] != '/' { return false; } // Rejects `:80.evil.com`, `:80@evil`, `:80#frag`, `:80\x`!
    while p < url.len {
        let c = url[p];
        if c <= 0x20 || c >= 0x7f || c == '\\' || c == '#' { return false; }
        p += 1;
    }
    return true;
}

// Validates endpoint URL before ANY socket opens:
//   - Remote endpoints MUST pass `secret::parse_safe_external_url` (`https://`, public GUA IP only!)
//   - Local loopback (`http://127.0.0.1:PORT/...` / `http://[::1]:PORT/...`) allowed ONLY when `allow_loopback_local == true`!
fn validate_endpoint_url(url: const u8[:], allow_loopback_local: bool) -> bool {
    if url.len == 0 || url.len > 1024 { return false; }
    if allow_loopback_local && is_strict_loopback_http(url) { return true; }
    let _, ok = secret::parse_safe_external_url(url);
    return ok;
}

// ---- Collision-Free Worker-Local SingleFlight Table (64 Linear-Scanned Slots, 0 Heap Allocs!) ----
const SF_CAP: i64 = 64;

struct SingleFlight {
    in_flight:  bool[64] = [false; 64],
    hashes:     u64[64]  = [0; 64],
    dedup_hits: i64      = 0,
}

// Returns `true` if caller acquired a dedicated slot; `false` if duplicate in-flight OR table saturated (fail-closed!).
fn sf_try_acquire(sf: SingleFlight&, key_hash: u64) -> bool {
    var free_slot: i64 = -1;
    for i in 0..SF_CAP {
        if sf.in_flight[i] {
            if sf.hashes[i] == key_hash {
                sf.dedup_hits += 1;
                return false;
            }
        } else if free_slot < 0 {
            free_slot = i;
        }
    }
    if free_slot < 0 { return false; }
    sf.in_flight[free_slot] = true;
    sf.hashes[free_slot] = key_hash;
    return true;
}

fn sf_release(sf: SingleFlight&, key_hash: u64) {
    for i in 0..SF_CAP {
        if sf.in_flight[i] && sf.hashes[i] == key_hash {
            sf.in_flight[i] = false;
            sf.hashes[i] = 0;
            return;
        }
    }
}

// ---- Isolated Blocking/Network HTTP POST Boundary (`EF_NET | EF_BLOCKING`) ----
// NOTE: Records CB failure on transport/non-2xx errors; caller MUST record CB success/failure AFTER
// strict schema decode (`parse_*_json`), so HTTP 200 garbage/injection trips the circuit breaker!
fn http_post_decide(endpoint_url: const u8[:], allow_loopback_local: bool, timeout_ms: i64,
                    req_body: const u8[:], cb: http_client::CircuitBreaker&,
                    dns_cache: http_client::DnsCache&, resp_body_out: u8[>..]&) -> bool {
    resp_body_out.clear();
    if endpoint_url.len == 0 || endpoint_url.len > 1024 { return false; }
    let is_local = allow_loopback_local && is_strict_loopback_http(endpoint_url);
    if !is_local {
        let _, ok = secret::parse_safe_external_url(endpoint_url);
        if !ok { return false; }
    }
    let now = http_client::now_mono();
    if !http_client::cb_allow(cb, now) { return false; }

    let tmo = if timeout_ms <= 0 { 2000 } else if timeout_ms > 30000 { 30000 } else { timeout_ms };
    let opts = http_client::RequestOpts {
        timeout_ms: tmo,
        max_redirects: 0, // Never follow redirects on model inference POST (prevents SSRF redirect hop!)
        max_response_bytes: 65536,
        allow_local: is_local,
    };
    let ctx = http_client::cancel_with_timeout(now, tmo);
    let hdrs: http_client::Header[1] = [
        http_client::Header { name: "Content-Type", value: "application/json" },
    ];
    var resp = http_client::Response {};
    http_client::request_ctx("POST", endpoint_url, hdrs[..], req_body, opts, ctx, dns_cache, resp);

    if resp.ok && resp.status >= 200 && resp.status < 300 && resp.body.len > 0 {
        resp_body_out.append(resp.body[..]);
        return true;
    }
    http_client::cb_record_failure(cb, http_client::now_mono());
    return false;
}
