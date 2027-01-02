// Phase 37 / Stage 37A Track 2 Verification Suite (Post-Audit Hardened):
//   1. Pit-of-Success ONE-way strict typed JSON (`json::encode<T>` / `json::decode<T>`,
//      required-field bitmask, duplicate-key rejection, unknown-key reject + RFC-8259-validating
//      skip, escaped keys, full `u64`, 32-deep JSONPath errors, nested structs/enums/arrays, `#secret`).
//   2. Zero-copy async pipeline & CoW slab backbone (`linear PageBuf<T>` encapsulated `page_mput`/`page_mget`
//      0-memcpy transfer + `SharedPage<T>` atomic CAS refcount clone/release).
//   3. Causal `trace_ir` (`parent_span_id`, `cause_lsn`, OTLP non-zero IDs & full-`u64` attrs),
//      secret-safe `log.goose` (nested `"fields"`, W3C `traceparent`, safe `WallSec`),
//      & lock-free `metrics.goose` (finite bounds, non-negative obs, consistent `le="+Inf" == _count`, CR/LF guard).
//   4. `http_client.goose`: `CancelCtx` (`MonoNs(0)` + `has_deadline`), overflow-safe jittered backoff & retry budget,
//      `@spec`-verified `CircuitBreaker` (with `cb_release_probe` & exact runtime/spec parity),
//      `DnsCache` (`tcp::resolve`), SSRF/CRLF/token/framing-override/downgrade/cross-origin guards,
//      live loopback HTTP/1.1 (`HEAD`, `100 Continue`, `303`, chunked, OTLP, conflicting `CL`, `TE+CL`,
//      `max_response_bytes`, `max_redirects`, cross-origin auth strip) + live TLS 1.3 HTTPS (verified + untrusted CA fail)!
import std;
import os;
import fs;
import proc;
import test;
import time;
import json;
import secret;
import trace_ir;
import log;
import metrics;
import spec;
import tcp;
import tls_crypto;
import http_client;

// ---- Test Types for Strict JSON ----

enum Role {
    Viewer,
    Admin { level: i32 = 1 },
}

struct Addr {
    zip:  i32,
    city: u8[>..] = "",
}

root struct Account {
    id:     u64,
    name:   u8[>..],
    active: bool       = true,
    role:   Role       = Role.Viewer,
    addr:   Addr       = Addr { zip: 0, city: "" },
    tags:   u8[][>..]  = [],
    scores: i64[>..]   = [],
}

struct LogEvt {
    req_id: u64 = 0,
    level:  u8[] = "spoofed_error",
    path:   u8[] = "",
    status: i32 = 200,
}

// ---- Worker Thread for Zero-Copy Encapsulated `page_mput`/`page_mget` ----

struct PageMeta {
    caller_tid: i64,
    orig_ptr:   u64,
}

thread_fn page_worker(wid: i64) {
    let _ = wid;
    let meta = mget<PageMeta>();
    let buf = page_mget<u64>();
    let same_ptr = page_ptr(buf) == meta.orig_ptr;
    var rd: u8[16] = [0; 16];
    let ok_r = page_read_bytes(buf, 0, rd[..]);
    let w0 = load_le64(rd[..], 0);
    let w1 = load_le64(rd[..], 8);
    let sp, ok_f = freeze_shared(buf);
    let sp_ptr = shared_ptr(sp);
    let sp2 = shared_clone(sp);
    let refs2 = shared_refs(sp);
    var rd2: u8[16] = [0; 16];
    let ok_sr = shared_read_bytes(sp2, 0, rd2[..]);
    let sw0 = load_le64(rd2[..], 0);
    let sw1 = load_le64(rd2[..], 8);
    shared_release(sp2);
    let refs1 = shared_refs(sp);
    shared_release(sp);
    let ok = same_ptr && ok_r && w0 == 0x1122334455667788 && w1 == 0xCAFEBABEDEADBEEF &&
             ok_f && sp_ptr == meta.orig_ptr && refs2 == 2 && refs1 == 1 &&
             ok_sr && sw0 == w0 && sw1 == w1;
    let _ = mput(meta.caller_tid, if ok { 1 as i64 } else { 0 as i64 });
}

// ---- Loopback HTTP/1.1 Server Thread ----

struct Srv1Res { code: i64 }
struct Srv2Res { clean: i64 }

struct HttpSrvCfg {
    caller_tid: i64,
    listener:   i64,
    reqs:       i64,
    port2:      i64,
}

thread_fn loopback_http_server(wid: i64) {
    let _ = wid;
    let cfg = mget<HttpSrvCfg>();
    var seen_traceparent: i64 = 0;
    var seen_otlp_post: i64 = 0;
    var seen_303_get_no_ct: i64 = 0;
    for _ in 0..cfg.reqs {
        let c, ok_a = tcp::accept(cfg.listener, 5000);
        if !ok_a { break; }
        var req: u8[>..] = [];
        var tries: i64 = 0;
        while tries < 32 {
            let n = tcp::recv(c, req, 2000);
            if n <= 0 { break; }
            if http_client::find_header_end(req[..]) >= 0 { break; }
            tries += 1;
        }
        if test::contains(req[..], "traceparent: 00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01") {
            seen_traceparent += 1;
        }
        if test::contains(req[..], "GET /redir ") {
            let _ = tcp::send(c, "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 2000);
        } else if test::contains(req[..], "GET /target ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nTARGET_OK", 2000);
        } else if test::contains(req[..], "GET /chunked ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nHello\r\n7\r\n, Gfork\r\n0\r\nX-Trail: 1\r\n\r\n", 2000);
        } else if test::contains(req[..], "HEAD /head ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Length: 9999\r\nConnection: close\r\n\r\n", 2000);
        } else if test::contains(req[..], "GET /interim ") {
            let _ = tcp::send(c, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nAFTER1X", 2000);
        } else if test::contains(req[..], "POST /see-other ") {
            let _ = tcp::send(c, "HTTP/1.1 303 See Other\r\nLocation: /after303\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 2000);
        } else if test::contains(req[..], "GET /after303 ") {
            if !test::contains(req[..], "Content-Type:") && !test::contains(req[..], "Content-Length:") {
                seen_303_get_no_ct += 1;
            }
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nOK_303", 2000);
        } else if test::contains(req[..], "GET /dupcl ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 8\r\nConnection: close\r\n\r\n1234", 2000);
        } else if test::contains(req[..], "GET /tecl ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n4\r\n1234\r\n0\r\n\r\n", 2000);
        } else if test::contains(req[..], "GET /loop ") {
            let _ = tcp::send(c, "HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 2000);
        } else if test::contains(req[..], "GET /big ") {
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\nConnection: close\r\n\r\n0123456789", 2000);
        } else if test::contains(req[..], "GET /xorigin ") {
            let loc = str("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:", cfg.port2, "/check_auth\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = tcp::send(c, loc[..], 2000);
        } else if test::contains(req[..], "POST /xorigin307 ") {
            let loc = str("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:", cfg.port2, "/check_auth\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            let _ = tcp::send(c, loc[..], 2000);
        } else if test::contains(req[..], "POST /v1/traces ") {
            let hend = http_client::find_header_end(req[..]);
            var cl_val: u8[>..] = [];
            if hend >= 0 && http_client::get_header(req[..hend - 4], "content-length", cl_val) {
                let cl, ok_cl = http_client::parse_dec_i64(cl_val[..]);
                while ok_cl && req.len - hend < cl {
                    let n = tcp::recv(c, req, 2000);
                    if n <= 0 { break; }
                }
            }
            if test::contains(req[..], "\"resourceSpans\"") && test::contains(req[..], "\"gfork.cause_lsn\"") {
                seen_otlp_post += 1;
            }
            let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}", 2000);
        } else {
            let _ = tcp::send(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMISS", 2000);
        }
        let _ = tcp::close(c);
    }
    let _ = tcp::close(cfg.listener);
    let _ = mput(cfg.caller_tid, Srv1Res { code: seen_traceparent * 1000 + seen_otlp_post * 10 + seen_303_get_no_ct });
}

// Secondary origin server (different port -> cross-origin) verifying Authorization/Cookie/Proxy-Authorization were stripped!
struct Origin2Cfg {
    caller_tid: i64,
    listener:   i64,
}

thread_fn origin2_server(wid: i64) {
    let _ = wid;
    let cfg = mget<Origin2Cfg>();
    var clean: i64 = 0;
    let c, ok_a = tcp::accept(cfg.listener, 5000);
    if ok_a {
        var req: u8[>..] = [];
        for _ in 0..16 {
            let n = tcp::recv(c, req, 2000);
            if n <= 0 || http_client::find_header_end(req[..]) >= 0 { break; }
        }
        if !test::contains(req[..], "Authorization:") &&
           !test::contains(req[..], "Proxy-Authorization:") &&
           !test::contains(req[..], "Cookie:") {
            clean = 1;
        }
        let _ = tcp::send(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nCLEAN", 2000);
        let _ = tcp::close(c);
    }
    let _ = tcp::close(cfg.listener);
    let _ = mput(cfg.caller_tid, Srv2Res { clean: clean });
}

// ---- Loopback TLS 1.3 HTTPS/1.1 Server Thread ----

struct HttpsSrvCfg {
    caller_tid: i64,
    listener:   i64,
    cert_pem:   u8[],
    key_pem:    u8[],
    reqs:       i64,
}

thread_fn loopback_https_server(wid: i64) {
    let _ = wid;
    let cfg = mget<HttpsSrvCfg>();
    var ok_srv: i64 = 0;
    for _ in 0..cfg.reqs {
        let c, ok_a = tcp::accept(cfg.listener, 5000);
        if !ok_a { break; }
        let sctx, ok_sc = tls_crypto::ctx_server(cfg.cert_pem[..], cfg.key_pem[..], "", false, true);
        defer tls_crypto::ctx_close(sctx);
        if ok_sc {
            let sconn, ok_tc = tls_crypto::conn_server(sctx);
            defer tls_crypto::conn_close(sconn);
            if ok_tc {
                var rx: u8[>..] = [];
                var hs_ok = false;
                for _ in 0..64 {
                    let hr = tls_crypto::conn_handshake(sconn);
                    var wire: u8[>..] = [];
                    let _ = tls_crypto::conn_drain_net(sconn, wire);
                    if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                    if hr == 1 { hs_ok = true; break; }
                    if hr < 0 { break; }
                    rx.clear();
                    let n = tcp::recv(c, rx, 3000);
                    if n <= 0 { break; }
                    let _ = tls_crypto::conn_feed_net(sconn, rx[..]);
                }
                if hs_ok {
                    var req: u8[>..] = [];
                    for _ in 0..32 {
                        let r = tls_crypto::conn_read_app(sconn, req, 16384);
                        if r > 0 && http_client::find_header_end(req[..]) >= 0 { break; }
                        if r == 0 { break; }
                        rx.clear();
                        let n = tcp::recv(c, rx, 3000);
                        if n <= 0 { break; }
                        let _ = tls_crypto::conn_feed_net(sconn, rx[..]);
                    }
                    if test::contains(req[..], "GET /secure ") {
                        let resp_bytes = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nTLS13_LIVE";
                        let _ = tls_crypto::conn_write_app(sconn, resp_bytes);
                        var wire: u8[>..] = [];
                        let _ = tls_crypto::conn_drain_net(sconn, wire);
                        if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                        let _ = tls_crypto::conn_shutdown(sconn);
                        wire.clear();
                        let _ = tls_crypto::conn_drain_net(sconn, wire);
                        if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                        ok_srv += 1;
                    } else if test::contains(req[..], "GET /downgrade ") {
                        let resp_bytes = "HTTP/1.1 302 Found\r\nLocation: http://localhost:80/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = tls_crypto::conn_write_app(sconn, resp_bytes);
                        var wire: u8[>..] = [];
                        let _ = tls_crypto::conn_drain_net(sconn, wire);
                        if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                        let _ = tls_crypto::conn_shutdown(sconn);
                        wire.clear();
                        let _ = tls_crypto::conn_drain_net(sconn, wire);
                        if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                        ok_srv += 1;
                    } else if test::contains(req[..], "GET /trunc ") {
                        // Send close-delimited body WITHOUT TLS close_notify (simulates TCP FIN truncation attack!).
                        let resp_bytes = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nPARTIAL_BODY";
                        let _ = tls_crypto::conn_write_app(sconn, resp_bytes);
                        var wire: u8[>..] = [];
                        let _ = tls_crypto::conn_drain_net(sconn, wire);
                        if wire.len > 0 { let _ = tcp::send(c, wire[..], 3000); }
                        ok_srv += 1;
                    }
                }
            }
        }
        let _ = tcp::close(c);
    }
    let _ = tcp::close(cfg.listener);
    let _ = mput(cfg.caller_tid, ok_srv);
}

fn find_goose_exe() -> u8[>..], bool {
    var out: u8[>..] = [];
    if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return out, true; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_unity/goose") { out.append("/home/dadhi/goose_wsl_unity/goose"); return out, true; }
        if file_exists("build/goose") { out.append("build/goose"); return out, true; }
    }
    return out, false;
}

fn main() {
    var r = test::begin(20261216);
    print("=== Phase 37 / Stage 37A Track 2 Verification Suite ===\n");

    // ------------------------------------------------------------------------
    // 1. Strict ONE-Way Typed JSON (`json::encode<T>` / `json::decode<T>`)
    // ------------------------------------------------------------------------
    {
        var orig = Account {
            id: 18446744073709551615, // max u64!
            name: "Ada \"Lovelace\"",
            active: false,
            role: Role.Admin { level: 7 },
            addr: Addr { zip: 10001, city: "London" },
            tags: ["math", "eng"],
            scores: [10, -20, 300],
        };
        var enc: u8[>..] = [];
        json::encode(enc, orig);

        var dec = Account { id: 0, name: [] };
        let ok, err = json::decode(enc[..], dec);
        var tag_join: u8[>..] = [];
        for t in dec.tags {
            if tag_join.len > 0 { tag_join.push(','); }
            tag_join.append(t[..]);
        }
        test::check(r, "json_strict_roundtrip_u64max_nested_enum_arrays",
                    ok && err.len == 0 &&
                    dec.id == 18446744073709551615 &&
                    dec.name[..] == "Ada \"Lovelace\"" &&
                    !dec.active &&
                    dec.addr.city[..] == "London" && dec.addr.zip == 10001 &&
                    dec.tags.len == 2 && tag_join[..] == "math,eng" &&
                    dec.scores.len == 3 && dec.scores[1] == -20);

        var miss = Account { id: 0, name: [] };
        let ok_miss, err_miss = json::decode("{\"name\":\"Bob\"}", miss);
        test::check(r, "json_strict_missing_required_field_with_path",
                    !ok_miss && test::contains(err_miss[..], "$.id") && test::contains(err_miss[..], "missing required"));

        var unk = Account { id: 0, name: [] };
        let ok_unk, err_unk = json::decode("{\"id\":1,\"name\":\"Bob\",\"rogue\":{\"a\":[1,2,3]}}", unk);
        test::check(r, "json_strict_unknown_field_rejected_by_default",
                    !ok_unk && test::contains(err_unk[..], "$.rogue") && test::contains(err_unk[..], "unknown field"));

        // Duplicate key rejected in `strict = true` mode!
        var dup = Account { id: 0, name: [] };
        let ok_dup, err_dup = json::decode("{\"id\":1,\"id\":2,\"name\":\"Bob\"}", dup);
        test::check(r, "json_strict_duplicate_field_rejected",
                    !ok_dup && test::contains(err_dup[..], "$.id") && test::contains(err_dup[..], "duplicate field"));

        // `skip_unknown = true` skips valid nested containers AND still rejects malformed RFC 8259 JSON inside!
        var big_unk: u8[>..] = [];
        big_unk.append("{\"id\":42,\"name\":\"Ada\",\"blob\":{\"nested\":[");
        for i in 0..40 {
            if i > 0 { big_unk.push(','); }
            big_unk.append("{\"k\":\"hello \\\"world\\\" [{}]\",\"v\":123456}");
        }
        big_unk.append("]},\"active\":true}");
        var dec_skip = Account { id: 0, name: [] };
        let ok_skip, err_skip = json::decode(big_unk[..], dec_skip, true, true);
        var bad_skip = Account { id: 0, name: [] };
        let ok_bskip, _ = json::decode("{\"id\":1,\"name\":\"A\",\"blob\":{not json!}}", bad_skip, true, true);
        test::check(r, "json_skip_unknown_validates_rfc8259",
                    ok_skip && err_skip.len == 0 && dec_skip.id == 42 && dec_skip.name[..] == "Ada" && !ok_bskip);

        // Escaped object key + bad key escape reported before `:`.
        var esc_acc = Account { id: 0, name: [] };
        let ok_esc, err_esc = json::decode("{\"\\u0069d\":99,\"na\\u006de\":\"Escaped\"}", esc_acc);
        var bad_esc = Account { id: 0, name: [] };
        let ok_besc, err_besc = json::decode("{\"\\q\" 1}", bad_esc);
        test::check(r, "json_strict_escaped_key_and_bad_escape_pos",
                    ok_esc && err_esc.len == 0 && esc_acc.id == 99 && esc_acc.name[..] == "Escaped" &&
                    !ok_besc && test::contains(err_besc[..], "bad escape"));

        var bad_arr = Account { id: 0, name: [] };
        let ok_ba, err_ba = json::decode("{\"id\":1,\"name\":\"A\",\"scores\":[10,\"oops\"]}", bad_arr);
        test::check(r, "json_strict_nested_jsonpath_error",
                    !ok_ba && test::contains(err_ba[..], "$.scores[1]"));

        var part = Account { id: 77, name: "KeepMe", active: true };
        let ok_p, err_p = json::decode("{\"active\":false}", part, false, false);
        test::check(r, "json_partial_update_preserves_existing",
                    ok_p && err_p.len == 0 && part.id == 77 && part.name[..] == "KeepMe" && !part.active);

        var uv = Account { id: 0, name: [] };
        let ok_uv, _ = json::decode("{\"id\":5,\"name\":\"U\",\"role\":\"Viewer\"}", uv);
        let is_viewer = match uv.role { .Viewer => true, _ => false };
        var ov = Account { id: 0, name: [] };
        let ok_ov, _ = json::decode("{\"id\":1,\"name\":\"O\",\"addr\":{\"zip\":999999999999}}", ov);
        var tr = Account { id: 0, name: [] };
        let ok_tr, _ = json::decode("{\"id\":1,\"name\":\"T\"} extra", tr);
        test::check(r, "json_strict_unit_enum_range_and_trailing_checks",
                    ok_uv && is_viewer && !ok_ov && !ok_tr);
    }

    // ------------------------------------------------------------------------
    // 2. Zero-Copy Encapsulated `page_mput`/`page_mget` + `SharedPage<T>` CAS
    // ------------------------------------------------------------------------
    {
        let pbuf, ok_a = page_alloc<u64>(512);
        let orig_ptr = page_ptr(pbuf);
        let vals: u64[2] = [0x1122334455667788, 0xCAFEBABEDEADBEEF];
        let ok_w = page_write_slice(pbuf, 0, vals[..]);
        let wid = thread_spawn(page_worker, 1);
        let _ = mput(wid, PageMeta { caller_tid: worker_id(), orig_ptr: orig_ptr });
        let ok_mp = page_mput(wid, pbuf);
        let wres = mget<i64>();
        let _ = thread_wait(wid);
        test::check(r, "page_buf_encapsulated_zero_copy_mput_and_shared_cas",
                    ok_a && ok_w && ok_mp && orig_ptr != 0 && wres == 1);
    }

    // ------------------------------------------------------------------------
    // 3. Causal `trace_ir` + OTLP + Secret-Safe `log.goose` + `metrics.goose`
    // ------------------------------------------------------------------------
    {
        var tlog = trace_ir::TraceLog {};
        // Zero trace_id/span_id must still emit non-zero OTLP IDs; u64 > i64::MAX must emit stringValue!
        trace_ir::record(tlog, 1000, 18446744073709551615, 0, 0, trace_ir::EventKind.Call, "api", "kv", "put", 0, 0);
        trace_ir::record(tlog, 1050, 11, 0xABCD, 0x101, trace_ir::EventKind.Commit, "kv", "wal", "fsync", 0x100, 10, 0x1234);
        var jsonl: u8[>..] = [];
        trace_ir::emit_jsonl(tlog, jsonl);
        var otlp: u8[>..] = [];
        trace_ir::emit_otlp_json(tlog, "gfork-svc", otlp);
        var doc: json::Node[>..] = [];
        var dec: u8[>..] = [];
        let root, jerr = json::parse(otlp[..], doc, dec);
        test::check(r, "trace_ir_causal_fields_and_otlp_nonzero_ids_u64",
                    root != null && jerr.len == 0 &&
                    test::contains(jsonl[..], "\"parent_span_id\":256") &&
                    test::contains(jsonl[..], "\"cause_lsn\":10") &&
                    !test::contains(otlp[..], "\"traceId\":\"00000000000000000000000000000000\"") &&
                    !test::contains(otlp[..], "\"spanId\":\"0000000000000000\"") &&
                    test::contains(otlp[..], "\"traceId\":\"0000000000001234000000000000abcd\"") &&
                    test::contains(otlp[..], "\"stringValue\":\"18446744073709551615\"") &&
                    test::contains(otlp[..], "\"gfork.cause_lsn\""));

        let tctx = log::TraceCtx {
            trace_hi: 0x0102030405060708,
            trace_lo: 0x090a0b0c0d0e0f10,
            span_id:  0x1112131415161718,
            flags:    1,
        };
        var tp: u8[>..] = [];
        let ok_fmt = log::format_traceparent(tp, tctx);
        let parsed_tp, ok_par = log::parse_traceparent(tp[..]);
        let _, bad_ver = log::parse_traceparent("ff-0102030405060708090a0b0c0d0e0f10-1112131415161718-01");
        let _, bad_zero = log::parse_traceparent("00-00000000000000000000000000000000-1112131415161718-01");
        test::check(r, "log_w3c_traceparent_roundtrip_and_strict_reject",
                    ok_fmt && tp[..] == "00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01" &&
                    ok_par && parsed_tp.trace_hi == tctx.trace_hi && parsed_tp.trace_lo == tctx.trace_lo &&
                    parsed_tp.span_id == tctx.span_id && parsed_tp.flags == 1 && !bad_ver && !bad_zero);

        // Structured JSONL log nests fields under `"fields":{...}` (no collision with top-level `"level"`)
        // AND handles out-of-range WallSec without aborting!
        let lg = log::logger_init(log::Level.Info, tctx);
        var lbuf: u8[>..] = [];
        let ev = LogEvt { req_id: 99, level: "spoofed_error", path: "/v1/items", status: 201 };
        let wall = time::wall_from_sec(1700000000);
        log::debug(lbuf, lg, wall, "filtered", ev);
        let after_dbg = lbuf.len;
        log::info(lbuf, lg, wall, "handled", ev);
        var lbuf_oor: u8[>..] = [];
        log::info(lbuf_oor, lg, time::wall_from_sec(999999999999), "far-future", ev);
        var ldoc: json::Node[>..] = [];
        var ldec: u8[>..] = [];
        let lroot, lerr = json::parse(lbuf[..], ldoc, ldec);
        test::check(r, "log_structured_jsonl_nested_fields_and_safe_wallsec",
                    after_dbg == 0 && lroot != null && lerr.len == 0 &&
                    test::contains(lbuf[..], "\"ts\":\"2023-11-14T22:13:20Z\"") &&
                    test::contains(lbuf[..], "\"level\":\"info\"") &&
                    test::contains(lbuf[..], "\"fields\":{") &&
                    test::contains(lbuf[..], "\"req_id\":99") &&
                    test::contains(lbuf_oor[..], "\"ts\":\"999999999999\""));

        // Lock-free CachePadded Metrics + finite-bound filter + non-negative obs + CR/LF sanitization
        var ctr = metrics::counter_init(0);
        let t0 = clock_ns();
        for _ in 0..100000 { metrics::counter_inc(ctr); }
        let dt_ns = clock_ns() - t0;
        var g = metrics::gauge_init(10);
        metrics::gauge_dec(g);
        metrics::gauge_dec(g);
        let inf_val = 1.0e308 * 10.0;
        let bad_bounds: f64[4] = [1.0, 5.0, inf_val, 10.0];
        var hist = metrics::histogram_init(bad_bounds[..]);
        metrics::histogram_observe(hist, -5.0);    // negative rejected!
        metrics::histogram_observe(hist, inf_val); // +Inf rejected!
        metrics::histogram_observe(hist, 0.25);
        metrics::histogram_observe(hist, 7.5);
        metrics::histogram_observe(hist, 2500.0);
        var prom: u8[>..] = [];
        metrics::format_prometheus_counter(prom, "http_requests_total\nINJECTED", "Total\r\nHTTP", ctr, "method=\"GET\"");
        metrics::format_prometheus_gauge(prom, "active_conns", "Active sockets", g);
        metrics::format_prometheus_histogram(prom, "req_latency_ms", "Request latency", hist);
        print("  [metrics::counter_inc: 100k ops in ", dt_ns, " ns (~", dt_ns / 100000, " ns/op)]\n");
        test::check(r, "metrics_lockfree_finite_bounds_nonneg_and_prom_sanitize",
                    metrics::counter_get(ctr) == 100000 &&
                    metrics::gauge_get(g) == 8 &&
                    hist.n_bounds == 3 &&
                    metrics::histogram_count(hist) == 3 &&
                    !test::contains(prom[..], "\nINJECTED") &&
                    !test::contains(prom[..], "le=\"inf\"") &&
                    test::contains(prom[..], "req_latency_ms_bucket{le=\"+Inf\"} 3\n") &&
                    test::contains(prom[..], "req_latency_ms_count 3\n"));
    }

    // ------------------------------------------------------------------------
    // 4. Compile-Fail `#secret` Guard on BOTH `json::encode<T>` and `log::emit<T>`
    // ------------------------------------------------------------------------
    {
        let exe_s, have_exe = find_goose_exe();
        var sec_cf_ok = false;
        if have_exe {
            var td: u8[>..] = [];
            let _ = temp_dir(td);
            var wdir: u8[>..] = [];
            fs::join(wdir, td[..], str("gfork_37a2_cf_", clock_ns()));
            let _ = make_dir(wdir[..]);
            defer { let _ = fs::remove_tree(wdir[..]); }

            var p1: u8[>..] = [];
            fs::join(p1, wdir[..], "bad_json_secret.goose");
            let _ = write_file(p1[..], """
import std, json, secret;
struct Leak { tok: secret::SecretBytes }
fn main() {
    let sb, _ = secret::from_bytes("topsecret");
    defer secret::zeroize(sb);
    let lk = Leak { tok: sb };
    var out: u8[>..] = [];
    json::encode(out, lk);
}
""");
            var p2: u8[>..] = [];
            fs::join(p2, wdir[..], "bad_log_secret.goose");
            let _ = write_file(p2[..], """
import std, time, log, secret;
struct Leak { tok: secret::SecretBytes }
fn main() {
    let sb, _ = secret::from_bytes("topsecret");
    defer secret::zeroize(sb);
    let lk = Leak { tok: sb };
    let lg = log::logger_init();
    var out: u8[>..] = [];
    log::info(out, lg, time::wall_from_sec(1700000000), "oops", lk);
}
""");
            let av1: (const u8[:])[3] = [exe_s[..], "check", p1[..]];
            let r1 = proc::run(av1[..], "", "");
            let av2: (const u8[:])[3] = [exe_s[..], "check", p2[..]];
            let r2 = proc::run(av2[..], "", "");
            sec_cf_ok = r1.code != 0 && r2.code != 0;
        }
        test::check(r, "compile_fail_secret_blocked_in_json_encode_and_log_emit", sec_cf_ok);
    }

    // ------------------------------------------------------------------------
    // 5. `CancelCtx` (`MonoNs(0)`), Overflow-Safe Backoff & `@spec CircuitBreaker`
    // ------------------------------------------------------------------------
    {
        // `timeout_ms = 0` at `MonoNs(0)` MUST be immediately cancelled (no 0-sentinel bug!).
        let zctx = http_client::cancel_with_timeout(time::mono_from_ns(0), 0);
        let z_ok = http_client::is_cancelled(zctx, time::mono_from_ns(0)) &&
                   http_client::remaining_ms(zctx, time::mono_from_ns(0)) == 0;

        var clk = time::sim_clock_init(1000000, 1700000000);
        var ctx = http_client::cancel_with_timeout(time::clock_mono(clk), 500);
        let ok_before = !http_client::is_cancelled(ctx, time::clock_mono(clk)) &&
                        http_client::remaining_ms(ctx, time::clock_mono(clk)) == 500;
        time::sim_clock_advance_ms(clk, 600);
        let ok_expired = http_client::is_cancelled(ctx, time::clock_mono(clk)) &&
                         http_client::remaining_ms(ctx, time::clock_mono(clk)) == 0;

        var rp = http_client::retry_default();
        rp.budget_tokens = 2;
        let b0 = http_client::retry_backoff_ms(rp, 0);
        let b1 = http_client::retry_backoff_ms(rp, 2);
        var rp_zero = http_client::RetryPolicy { max_backoff_ms: -10 };
        let bz = http_client::retry_backoff_ms(rp_zero, 5);
        let c1 = http_client::retry_consume_budget(rp);
        let c2 = http_client::retry_consume_budget(rp);
        let c3 = http_client::retry_consume_budget(rp);
        http_client::retry_record_success(rp);
        let c4 = http_client::retry_consume_budget(rp);
        test::check(r, "cancel_ctx_mono0_and_retry_budget_backoff",
                    z_ok && ok_before && ok_expired && b0 >= 0 && b0 <= 50 && b1 >= 0 && b1 <= 200 && bz == 0 &&
                    http_client::retry_can_attempt(rp, 2) && !http_client::retry_can_attempt(rp, 3) &&
                    c1 && c2 && !c3 && c4 &&
                    http_client::is_retryable_status(503) && !http_client::is_retryable_status(400));

        // Runtime CircuitBreaker exact parity with `@spec::model("circuit_breaker")`!
        var cb = http_client::cb_init(2, 1000, 2, 1);
        let t_a = time::clock_mono(clk);
        let a0 = http_client::cb_allow(cb, t_a);
        http_client::cb_record_failure(cb, t_a);
        http_client::cb_record_failure(cb, t_a);
        let open_at = cb.open_until.ns;
        // Late failure while Open must NOT extend cooldown or livelock!
        time::sim_clock_advance_ms(clk, 500);
        http_client::cb_record_failure(cb, time::clock_mono(clk));
        let no_extend = cb.open_until.ns == open_at && cb.failures == 0;
        let blocked_open = !http_client::cb_allow(cb, time::clock_mono(clk));
        time::sim_clock_advance_ms(clk, 500);
        let t_b = time::clock_mono(clk);
        let probe1 = http_client::cb_allow(cb, t_b);
        let probe2_capped = !http_client::cb_allow(cb, t_b);
        // Cancelled probe releases slot cleanly instead of wedging HalfOpen!
        http_client::cb_release_probe(cb);
        let probe_re = http_client::cb_allow(cb, t_b);
        http_client::cb_record_success(cb);
        let probe3 = http_client::cb_allow(cb, t_b);
        http_client::cb_record_success(cb);
        let closed_again = cb.state == http_client::CbState.Closed;

        var rep = spec::VerifyReport { .. };
        http_client::verify_circuit_breaker_spec(rep);
        print("  [@spec circuit_breaker: ok=", rep.ok, " states=", rep.states, " trans=", rep.transitions, "]\n");
        test::check(r, "circuit_breaker_runtime_and_formal_spec_verified",
                    a0 && no_extend && blocked_open && probe1 && probe2_capped && probe_re && probe3 && closed_again &&
                    rep.ok && rep.states > 0 && rep.transitions > 0);
    }

    // ------------------------------------------------------------------------
    // 6. `http_client`: SSRF/Token/Framing/Redirect/Truncation & Live HTTP/HTTPS
    // ------------------------------------------------------------------------
    {
        var dns = http_client::dns_cache_new(60000);
        var resp = http_client::Response {};
        let strict_opts = http_client::RequestOpts {}; // allow_local = false
        let local_tmp = http_client::RequestOpts { allow_local: true, timeout_ms: 1000 };
        let empty_hdrs: http_client::Header[>..] = [];

        // SSRF blocks private/loopback/IMDS by default
        http_client::request("GET", "http://127.0.0.1:80/", empty_hdrs[..], "", strict_opts, dns, resp);
        let blk_http = !resp.ok && test::contains(resp.err[..], "SSRF");
        http_client::request("GET", "https://169.254.169.254/latest/meta-data/", empty_hdrs[..], "", strict_opts, dns, resp);
        let blk_imds = !resp.ok && test::contains(resp.err[..], "SSRF");
        http_client::request("GET", "https://127.0.0.1/", empty_hdrs[..], "", strict_opts, dns, resp);
        let blk_loop = !resp.ok && test::contains(resp.err[..], "SSRF");

        // Method injection, header-name injection, framing-header override, CRLF value, & CancelCtx
        http_client::request("GET /admin", "http://127.0.0.1:1/", empty_hdrs[..], "", local_tmp, dns, resp);
        let blk_meth = !resp.ok && test::contains(resp.err[..], "invalid HTTP method");
        let bad_hname: http_client::Header[1] = [http_client::Header { name: "X: 1", value: "v" }];
        http_client::request("GET", "http://127.0.0.1:1/", bad_hname[..], "", local_tmp, dns, resp);
        let blk_hname = !resp.ok && test::contains(resp.err[..], "invalid header");
        let bad_cl: http_client::Header[1] = [http_client::Header { name: "Content-Length", value: "999" }];
        http_client::request("POST", "http://127.0.0.1:1/", bad_cl[..], "hi", local_tmp, dns, resp);
        let blk_cl = !resp.ok && test::contains(resp.err[..], "framing header");
        let crlf_hdrs: http_client::Header[1] = [http_client::Header { name: "X-Evil", value: "ok\r\nInjected: 1" }];
        http_client::request("GET", "http://127.0.0.1:1/", crlf_hdrs[..], "", local_tmp, dns, resp);
        let blk_crlf = !resp.ok && test::contains(resp.err[..], "CR/LF");
        var cancelled_ctx = http_client::cancel_with_timeout(time::mono_from_ns(clock_ns()), 10000);
        http_client::cancel_now(cancelled_ctx);
        http_client::request_ctx("GET", "http://127.0.0.1:1/", empty_hdrs[..], "", local_tmp, cancelled_ctx, dns, resp);
        let blk_cancel = !resp.ok && test::contains(resp.err[..], "cancelled");

        // RFC 3986 URL normalization & redirect resolution (scheme-relative `//`, IPv6 `[::1]`,
        // `#fragment`, `?query`, empty loc guard, and non-HTTP scheme passthrough for fail-closed reject)
        var pu_q = http_client::ParsedUrl {};
        var pu_e: u8[>..] = [];
        let ok_pq = http_client::parse_url_any("http://[::1]:8080?a=1#frag", true, pu_q, pu_e);
        var r_sr: u8[>..] = [];
        http_client::resolve_redirect_url(pu_q, "//evil.example/p", r_sr);
        var r_v6: u8[>..] = [];
        http_client::resolve_redirect_url(pu_q, "/next", r_v6);
        var r_empty: u8[>..] = [];
        http_client::resolve_redirect_url(pu_q, "", r_empty);
        var r_file: u8[>..] = [];
        http_client::resolve_redirect_url(pu_q, "file:///etc/passwd", r_file);
        var pu_bad = http_client::ParsedUrl {};
        let ok_file_scheme = http_client::parse_url_any(r_file[..], true, pu_bad, pu_e);
        test::check(r, "http_client_ssrf_token_framing_cancel_and_rfc3986_guards",
                    blk_http && blk_imds && blk_loop && blk_meth && blk_hname && blk_cl && blk_crlf && blk_cancel &&
                    ok_pq && pu_q.host[..] == "::1" && pu_q.path[..] == "/?a=1" &&
                    r_sr[..] == "http://evil.example/p" && r_v6[..] == "http://[::1]:8080/next" &&
                    r_empty.len == 0 && r_file[..] == "file:///etc/passwd" && !ok_file_scheme);

        // Live loopback HTTP/1.1 + cross-origin secondary server
        let lst1, ok_l1 = tcp::listen("127.0.0.1", 0);
        let port1, ok_p1 = tcp::local_port(lst1);
        let lst2, ok_l2 = tcp::listen("127.0.0.1", 0);
        let port2, ok_p2 = tcp::local_port(lst2);
        if ok_l1 && ok_p1 && ok_l2 && ok_p2 {
            // Requests to server 1: /redir, /target, /chunked, /v1/traces, /head, /interim,
            // /see-other, /after303, /dupcl, /tecl, /loop x3 (max_redirects=2), /big, /xorigin, /xorigin307 = 16
            let sid1 = thread_spawn(loopback_http_server, 1);
            let _ = mput(sid1, HttpSrvCfg { caller_tid: worker_id(), listener: lst1, reqs: 16, port2: port2 });
            let sid2 = thread_spawn(origin2_server, 2);
            let _ = mput(sid2, Origin2Cfg { caller_tid: worker_id(), listener: lst2 });

            let tctx = log::TraceCtx {
                trace_hi: 0x0102030405060708,
                trace_lo: 0x090a0b0c0d0e0f10,
                span_id:  0x1112131415161718,
                flags:    1,
            };
            let local_opts = http_client::RequestOpts { allow_local: true, timeout_ms: 5000, max_redirects: 2, trace: tctx };

            // 1-2. Redirect /redir -> /target
            http_client::request("GET", str("http://127.0.0.1:", port1, "/redir#ignore"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_redir = resp.ok && resp.status == 200 && resp.body[..] == "TARGET_OK";

            // 3. Chunked with trailer
            http_client::request("GET", str("http://127.0.0.1:", port1, "/chunked"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_chunk = resp.ok && resp.status == 200 && resp.body[..] == "Hello, Gfork";

            // 4. OTLP/HTTP JSON POST
            var tlog = trace_ir::TraceLog {};
            trace_ir::record(tlog, 2000, 42, 0x999, 0x200, trace_ir::EventKind.Commit, "node", "wal", "ok", 0x199, 41);
            http_client::post_otlp_traces(str("http://127.0.0.1:", port1, "/v1/traces"), "gfork-test", tlog, local_opts, dns, resp);
            let ok_otlp = resp.ok && resp.status == 200 && resp.body[..] == "{}";

            // 5. HEAD with Content-Length > 0 succeeds with empty body!
            http_client::request("HEAD", str("http://127.0.0.1:", port1, "/head"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_head = resp.ok && resp.status == 200 && resp.body.len == 0;

            // 6. 100 Continue interim skipped cleanly
            http_client::request("GET", str("http://127.0.0.1:", port1, "/interim"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_1xx = resp.ok && resp.status == 200 && resp.body[..] == "AFTER1X";

            // 7-8. 303 POST -> GET rewrite strips Content-Type & body
            let ct_h: http_client::Header[1] = [http_client::Header { name: "Content-Type", value: "application/json" }];
            http_client::request("POST", str("http://127.0.0.1:", port1, "/see-other"), ct_h[..], "{\"x\":1}", local_opts, dns, resp);
            let ok_303 = resp.ok && resp.status == 200 && resp.body[..] == "OK_303";

            // 9. Duplicate conflicting Content-Length rejected
            http_client::request("GET", str("http://127.0.0.1:", port1, "/dupcl"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_dupcl = !resp.ok && test::contains(resp.err[..], "conflicting");

            // 10. TE + CL smuggling response rejected
            http_client::request("GET", str("http://127.0.0.1:", port1, "/tecl"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_tecl = !resp.ok && test::contains(resp.err[..], "both Transfer-Encoding and Content-Length");

            // 11-13. max_redirects=2 exhaustion (3 hops)
            http_client::request("GET", str("http://127.0.0.1:", port1, "/loop"), empty_hdrs[..], "", local_opts, dns, resp);
            let ok_maxr = !resp.ok && test::contains(resp.err[..], "too many redirects");

            // 14. max_response_bytes cap enforced
            let small_opts = http_client::RequestOpts { allow_local: true, timeout_ms: 5000, max_response_bytes: 100 };
            http_client::request("GET", str("http://127.0.0.1:", port1, "/big"), empty_hdrs[..], "", small_opts, dns, resp);
            let ok_cap = !resp.ok && test::contains(resp.err[..], "oversized");

            // 15. Cross-origin redirect strips Authorization / Proxy-Authorization / Cookie!
            let auth_h: http_client::Header[3] = [
                http_client::Header { name: "Authorization", value: "Bearer secret" },
                http_client::Header { name: "Proxy-Authorization", value: "Basic secret" },
                http_client::Header { name: "Cookie", value: "sid=secret" },
            ];
            http_client::request("GET", str("http://127.0.0.1:", port1, "/xorigin"), auth_h[..], "", local_opts, dns, resp);
            let ok_xo = resp.ok && resp.status == 200 && resp.body[..] == "CLEAN";

            // 16. Cross-origin 307 with non-empty POST body refused!
            http_client::request("POST", str("http://127.0.0.1:", port1, "/xorigin307"), empty_hdrs[..], "secret-body", local_opts, dns, resp);
            let ok_xo307 = !resp.ok && test::contains(resp.err[..], "cross-origin body redirect");

            let srv1 = mget<Srv1Res>();
            let srv2 = mget<Srv2Res>();
            let _ = thread_wait(sid1);
            let _ = thread_wait(sid2);
            test::check(r, "http_client_live_http11_framing_redirects_smuggling_and_cross_origin",
                        ok_redir && ok_chunk && ok_otlp && ok_head && ok_1xx && ok_303 &&
                        ok_dupcl && ok_tecl && ok_maxr && ok_cap && ok_xo && ok_xo307 &&
                        srv2.clean == 1 && (srv1.code % 100) == 11 && (srv1.code / 1000) >= 10 && dns.hits >= 10);
        } else {
            test::check(r, "http_client_live_http11_framing_redirects_smuggling_and_cross_origin", false);
        }

        // Live loopback TLS 1.3 HTTPS: (1) verified CA succeeds, (2) wrong CA rejected,
        // (3) https->http downgrade redirect blocked, (4) premature TCP FIN truncation rejected!
        if tls_crypto::available() != 0 {
            var priv_pem: u8[>..] = [];
            var pub_pem: u8[>..] = [];
            var cert_pem: u8[>..] = [];
            var bad_priv: u8[>..] = [];
            var bad_pub: u8[>..] = [];
            var bad_cert: u8[>..] = [];
            let ok_kg = tls_crypto::keygen_pem(tls_crypto::ALG_ES256, priv_pem, pub_pem) == 1 &&
                        tls_crypto::self_signed_cert("localhost", priv_pem[..], cert_pem) == 1 &&
                        tls_crypto::keygen_pem(tls_crypto::ALG_ES256, bad_priv, bad_pub) == 1 &&
                        tls_crypto::self_signed_cert("other.example", bad_priv[..], bad_cert) == 1;
            let slst, ok_sl = tcp::listen("127.0.0.1", 0);
            let sport, ok_sp = tcp::local_port(slst);
            if ok_kg && ok_sl && ok_sp {
                let hsid = thread_spawn(loopback_https_server, 1);
                let _ = mput(hsid, HttpsSrvCfg {
                    caller_tid: worker_id(),
                    listener:   slst,
                    cert_pem:   str(cert_pem[..]),
                    key_pem:    str(priv_pem[..]),
                    reqs:       4,
                });
                let good_opts = http_client::RequestOpts {
                    allow_local: true, timeout_ms: 5000, verify_tls: true, min_tls13: true, ca_pem: cert_pem[..],
                };
                http_client::request("GET", str("https://localhost:", sport, "/secure"), empty_hdrs[..], "", good_opts, dns, resp);
                let ok_tls = resp.ok && resp.status == 200 && resp.body[..] == "TLS13_LIVE";

                // Untrusted CA MUST fail handshake!
                let bad_opts = http_client::RequestOpts {
                    allow_local: true, timeout_ms: 5000, verify_tls: true, min_tls13: true, ca_pem: bad_cert[..],
                };
                http_client::request("GET", str("https://localhost:", sport, "/secure"), empty_hdrs[..], "", bad_opts, dns, resp);
                let ok_bad_ca = !resp.ok && test::contains(resp.err[..], "TLS handshake");

                // HTTPS -> HTTP downgrade redirect MUST be blocked!
                http_client::request("GET", str("https://localhost:", sport, "/downgrade"), empty_hdrs[..], "", good_opts, dns, resp);
                let ok_dg = !resp.ok && test::contains(resp.err[..], "downgrade");

                // Premature TCP FIN without close_notify on close-delimited body MUST be rejected!
                http_client::request("GET", str("https://localhost:", sport, "/trunc"), empty_hdrs[..], "", good_opts, dns, resp);
                let ok_trunc = !resp.ok && test::contains(resp.err[..], "truncation");

                let hsrv_ok = mget<i64>();
                let _ = thread_wait(hsid);
                test::check(r, "http_client_live_tls13_verified_untrusted_downgrade_and_truncation",
                            ok_tls && ok_bad_ca && ok_dg && ok_trunc && hsrv_ok == 3);
            } else {
                test::check(r, "http_client_live_tls13_verified_untrusted_downgrade_and_truncation", false);
            }
        } else {
            test::check(r, "http_client_live_tls13_verified_untrusted_downgrade_and_truncation", false);
        }
    }

    if test::finish(r, "phase37a_track2_verify") != 0 { abort("phase37a_track2_verify failed"); }
}
