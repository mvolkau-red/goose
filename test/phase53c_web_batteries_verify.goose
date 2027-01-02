// Stage 53C (`53C-WEB-BATTERIES`): End-to-End Verification Suite covering all 8 gates:
//   1. WireLab M5 strict HTTP/1.1 client framing closure
//   2. http_client transparent zstd/gzip decompression + zip-bomb/stacked reject + get_json/post_json + VictoriaStack push
//   3. http parse_form_urlencoded + streaming each_multipart_part
//   4. config apply_dotenv + #secret/#pii redaction
//   5. ws client upgrade + MsgAssembler fragmented/interleaved control frames
//   6. log zero-alloc TsCache + JSONL scrubbing + #pii compile-fail
//   7. metrics Prometheus 0.0.4 single-header + label escaping + #secret sink taint
//   8. checks EF_BLOCKING SQLite mediation + web_rt::inject_h1 + /metrics aggregation
import std;
import os;
import fs;
import proc;
import test;
import http;
import http_client;
import config;
import ws;
import log;
import metrics;
import web_rt;
import tcp;
import zstd;
import gzip;
import json;
import trace_ir;
import crypto;
import time;

fn has_sub(hay: const u8[:], needle: const u8[:]) -> bool {
    if needle.len == 0 { return true; }
    return find(hay, needle) >= 0;
}

fn count_sub(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 { return 0; }
    var cnt: i64 = 0;
    var p: i64 = 0;
    while p + needle.len <= hay.len {
        let rel = find(hay[p..], needle);
        if rel < 0 { break; }
        cnt += 1;
        p = p + rel + needle.len;
    }
    return cnt;
}

struct DemoCfg {
    port:   i64     = 8080,
    #secret token: i64 = 0,
    #pii    email: i64 = 0,
    note:   u8[>..] = [],
}

struct JsonReq {
    val:  i64     = 0,
    name: u8[>..] = [],
}

struct JsonResp {
    ok:      bool    = false,
    doubled: i64     = 0,
    reply:   u8[>..] = [],
}

// Local loopback HTTP mock server for Gate 2 live wire tests.
thread_fn mock_http_server(lst: i64) {
    defer { let _ = tcp::close(lst); }

    // Pre-compress test bodies once.
    var plain_txt: u8[>..] = [];
    for _ in 0..32 { plain_txt.append("gfork-web-batteries-zstd-gzip-ok!"); }
    var zstd_body: u8[>..] = [];
    zstd::compress(plain_txt[..], zstd_body);
    var gzip_body: u8[>..] = [];
    gzip::compress(plain_txt[..], gzip_body);

    var served: i64 = 0;
    while served < 16 {
        let cs, ok_a = tcp::accept(lst, 5000);
        if !ok_a { break; }
        defer { let _ = tcp::close(cs); }
        loop {
            var req: u8[>..] = [];
            var got_hdr = false;
            var cl: i64 = 0;
            var hend: i64 = -1;
            loop {
                let n = tcp::recv(cs, req, 3000);
                if n <= 0 { break; }
                if !got_hdr {
                    let hp = find(req[..], "\r\n\r\n");
                    if hp >= 0 {
                        got_hdr = true;
                        hend = hp + 4;
                        var cl_s: u8[>..] = [];
                        if http_client::get_header(req[..hp], "content-length", cl_s) {
                            let cv, ok_c = parse_int(cl_s[..]);
                            if ok_c && cv > 0 { cl = cv; }
                        }
                    }
                }
                if got_hdr && req.len >= hend + cl { break; }
            }
            if !got_hdr { break; }
            served += 1;
            let nl = find(req[..], "\r\n");
            let rline = if nl > 0 { req[..nl] } else { "" };
            var ae: u8[>..] = [];
            let has_ae = http_client::get_header(req[..hend - 4], "accept-encoding", ae);
            let ae_no_br = has_ae && has_sub(ae[..], "zstd") && has_sub(ae[..], "gzip") && !has_sub(ae[..], "br");
            var resp: u8[>..] = [];
            var keep = true;
            if has_sub(rline, " /zstd ") {
                if !ae_no_br {
                    resp.append("HTTP/1.1 400 Bad Request\r\nContent-Length: 6\r\nConnection: close\r\n\r\nbad-ae");
                    keep = false;
                } else {
                    format(resp, "HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nContent-Length: ", zstd_body.len,
                           "\r\nConnection: keep-alive\r\n\r\n");
                    resp.append(zstd_body[..]);
                }
            } else if has_sub(rline, " /gzip ") {
                format(resp, "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ", gzip_body.len,
                       "\r\nConnection: keep-alive\r\n\r\n");
                resp.append(gzip_body[..]);
            } else if has_sub(rline, " /json-get ") {
                let jb = "{\"ok\":true,\"reply\":\"hi\",\"doubled\":42}";
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ", jb.len,
                       "\r\nConnection: close\r\n\r\n", jb);
                keep = false;
            } else if has_sub(rline, " /json-post ") {
                var jr = JsonReq {};
                let ok_j = json::decode<JsonReq>(req[hend..hend + cl], jr);
                var jb: u8[>..] = [];
                format(jb, "{\"ok\":", if ok_j { "true" } else { "false" },
                       ",\"reply\":\"", jr.name[..], "\",\"doubled\":", jr.val * 2, "}");
                format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ", jb.len,
                       "\r\nConnection: close\r\n\r\n", jb[..]);
                keep = false;
            } else if has_sub(rline, " /json-500 ") {
                resp.append("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
                keep = false;
            } else if has_sub(rline, " /unsolicited-101 ") {
                resp.append("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n");
                keep = false;
            } else if has_sub(rline, " /api/v1/import/prometheus ") ||
                      has_sub(rline, " /insert/jsonline?_msg_field=msg&_time_field=ts ") ||
                      has_sub(rline, " /insert/opentelemetry/v1/traces ") {
                resp.append("HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n");
            } else if has_sub(rline, " /done ") {
                resp.append("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye");
                let _ = tcp::send(cs, resp[..], 2000);
                return;
            } else {
                resp.append("HTTP/1.1 404 Not Found\r\nContent-Length: 3\r\nConnection: close\r\n\r\n404");
                keep = false;
            }
            if !tcp::send(cs, resp[..], 2000) || !keep { break; }
        }
    }
}

fn main() {
    var exe: u8[>..] = [];
    if arg_count() >= 2 { arg(1, exe); } else { exe.append("build_win/goose.exe"); }
    let exe_s: const u8[:] = exe[..];
    var r = test::begin();

    // ========================================================================
    // Gate 1: WireLab M5 strict HTTP/1.1 client framing closure
    // ========================================================================
    {
        var fi = http_client::FramingInfo {};
        var ferr: u8[>..] = [];
        // 1a. Duplicate identical Content-Length -> rejected!
        let h_dup_cl = http_client::inspect_response_headers(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello", "GET", 1024, fi, ferr);
        let ok_dup_cl = h_dup_cl && !fi.valid;
        // 1b. Unsolicited 101 Switching Protocols -> rejected!
        let h_101 = http_client::inspect_response_headers(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_101 = h_101 && !fi.valid;
        // 1c. Obs-fold -> rejected!
        let h_obs = http_client::inspect_response_headers(
            "HTTP/1.1 200 OK\r\nX-Foo: a\r\n continued\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_obs = h_obs && !fi.valid;
        // 1d. Bare LF in status line -> rejected!
        let h_blf = http_client::inspect_response_headers(
            "HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_blf = h_blf && !fi.valid;
        // 1e. Bare CR in header value -> rejected!
        let h_bcr = http_client::inspect_response_headers(
            "HTTP/1.1 200 OK\r\nX-A: b\rc\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_bcr = h_bcr && !fi.valid;
        // 1f. Whitespace before colon -> rejected!
        let h_spc = http_client::inspect_response_headers(
            "HTTP/1.1 200 OK\r\nX-Foo : bar\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_spc = h_spc && !fi.valid;
        // 1g. 100 Continue on HTTP/1.0 -> rejected!
        let h_100_10 = http_client::inspect_response_headers(
            "HTTP/1.0 100 Continue\r\n\r\nHTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_100_10 = h_100_10 && !fi.valid;
        // 1h. >16 1xx interim loop -> rejected!
        var flood1xx: u8[>..] = [];
        for _ in 0..17 { flood1xx.append("HTTP/1.1 100 Continue\r\n\r\n"); }
        flood1xx.append("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let h_1xx_cap = http_client::inspect_response_headers(flood1xx[..], "GET", 1024, fi, ferr);
        let ok_1xx_cap = h_1xx_cap && !fi.valid;
        // 1i. Valid 100 Continue + 200 OK on HTTP/1.1 -> accepted!
        let h_100_ok = http_client::inspect_response_headers(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", "GET", 1024, fi, ferr);
        let ok_100_ok = h_100_ok && fi.valid && fi.status == 200 && fi.has_cl && fi.content_len == 2;
        // 1j. 1xx & 204 MUST reject Content-Length / Transfer-Encoding (RFC 9112 §6.1/§6.3)
        let h_204_cl = http_client::inspect_response_headers(
            "HTTP/1.1 204 No Content\r\nContent-Length: 5\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_204_cl = h_204_cl && !fi.valid;
        let h_100_cl = http_client::inspect_response_headers(
            "HTTP/1.1 100 Continue\r\nContent-Length: 5\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", "GET", 1024, fi, ferr);
        let ok_100_cl = h_100_cl && !fi.valid;
        // 1k. Chunked framing strict checks (leading OWS, CTL ext, invalid trailer, bare-LF trailer, >64 trailers, valid ext+trailer)
        var cout: u8[>..] = [];
        let _, _, ok_ch_ows = http_client::decode_chunked_consumed(" 5\r\nhello\r\n0\r\n\r\n", 1024, cout);
        let _, _, ok_ch_ctl = http_client::decode_chunked_consumed("5;e=\x01\r\nhello\r\n0\r\n\r\n", 1024, cout);
        let _, _, ok_ch_badtr = http_client::decode_chunked_consumed("0\r\nbad trailer\r\n\r\n", 1024, cout);
        let _, _, ok_ch_barelf = http_client::decode_chunked_consumed("0\r\n\n", 1024, cout);
        var tr_flood: u8[>..] = [];
        tr_flood.append("0\r\n");
        for _ in 0..65 { tr_flood.append("X-T: 1\r\n"); }
        tr_flood.append("\r\n");
        let _, _, ok_ch_trcap = http_client::decode_chunked_consumed(tr_flood[..], 1024, cout);
        let cons_good, done_good, ok_ch_good = http_client::decode_chunked_consumed(
            "5 ;ext=1\r\nhello\r\n0\r\nX-Check: ok\r\n\r\n", 1024, cout);
        test::check(r, "gate1_wirelab_m5_client_framing",
                    ok_dup_cl && ok_101 && ok_obs && ok_blf && ok_bcr && ok_spc &&
                    ok_100_10 && ok_1xx_cap && ok_100_ok && ok_204_cl && ok_100_cl &&
                    !ok_ch_ows && !ok_ch_ctl && !ok_ch_badtr && !ok_ch_barelf && !ok_ch_trcap &&
                    ok_ch_good && done_good && cons_good == 35 && cout[..] == "hello",
                    str("dup=", ok_dup_cl, " 101=", ok_101, " obs=", ok_obs, " blf=", ok_blf,
                        " bcr=", ok_bcr, " spc=", ok_spc, " 100_10=", ok_100_10, " 1xx_cap=", ok_1xx_cap,
                        " 100_ok=", ok_100_ok, " ch_good=", ok_ch_good));
    }

    // ========================================================================
    // Gate 2: http_client zstd/gzip auto-decompress + get_json/post_json + VictoriaStack
    // ========================================================================
    {
        var big_zeros: u8[>..] = [];
        big_zeros.resize(4096, 'A');
        var zbomb: u8[>..] = [];
        zstd::compress(big_zeros[..], zbomb);
        var gbomb: u8[>..] = [];
        gzip::compress(big_zeros[..], gbomb);
        let dopts = http_client::RequestOpts { auto_decompress: true };
        var derr: u8[>..] = [];
        // 2a. Zip-bomb cap enforced for both zstd and gzip
        var b1: u8[>..] = [];
        b1.append(zbomb[..]);
        let ok_zbomb = !http_client::maybe_decompress_response("Content-Encoding: zstd", "GET", 200, 1024, dopts, false, false, b1, derr);
        var b2: u8[>..] = [];
        b2.append(gbomb[..]);
        let ok_gbomb = !http_client::maybe_decompress_response("Content-Encoding: gzip", "GET", 200, 1024, dopts, false, false, b2, derr);
        // 2b. Stacked encoding & unsupported `br` rejected
        var b3: u8[>..] = [];
        b3.append(zbomb[..]);
        let ok_stack = !http_client::maybe_decompress_response("Content-Encoding: gzip, zstd", "GET", 200, 8192, dopts, false, false, b3, derr);
        var b4: u8[>..] = [];
        b4.append("raw-br");
        let ok_nobr = !http_client::maybe_decompress_response("Content-Encoding: br", "GET", 200, 8192, dopts, false, false, b4, derr);
        // 2c. Skipped on Range / HEAD / auto_decompress=false
        var b5: u8[>..] = [];
        b5.append(zbomb[..]);
        let ok_skip_rng = http_client::maybe_decompress_response("Content-Encoding: zstd", "GET", 200, 8192, dopts, false, true, b5, derr) && b5[..] == zbomb[..];

        // 2d. Live loopback mock server tests
        let lst, ok_l = tcp::listen("127.0.0.1", 0);
        let port, ok_p = tcp::local_port(lst);
        assert(ok_l && ok_p && port > 0);
        let mt = thread_spawn(mock_http_server, lst);
        var base: u8[>..] = [];
        format(base, "http://127.0.0.1:", port);
        var expected_plain: u8[>..] = [];
        for _ in 0..32 { expected_plain.append("gfork-web-batteries-zstd-gzip-ok!"); }

        let lopts = http_client::RequestOpts { allow_local: true, timeout_ms: 4000 };
        var pool = http_client::HttpConnPool {};
        defer http_client::pool_close(pool);
        var cache = http_client::DnsCache {};
        var resp = http_client::Response {};
        let empty_h: http_client::Header[0] = [];

        // Pooled zstd + pooled gzip (verifies Accept-Encoding: zstd, gzip without br + pool reuse!)
        http_client::request_pooled("GET", str(base[..], "/zstd"), empty_h[..], "", lopts, cache, pool, resp);
        let ok_live_zstd = resp.ok && resp.status == 200 && resp.body[..] == expected_plain[..];
        http_client::request_pooled("GET", str(base[..], "/gzip"), empty_h[..], "", lopts, cache, pool, resp);
        let ok_live_gzip = resp.ok && resp.status == 200 && resp.body[..] == expected_plain[..] && pool.hits >= 1;

        // Unsolicited 101 rejected & not ok
        http_client::request_pooled("GET", str(base[..], "/unsolicited-101"), empty_h[..], "", lopts, cache, pool, resp);
        let ok_live_101 = !resp.ok;

        // get_json + post_json + 500 fail-closed
        var jout = JsonResp {};
        let ok_gj = http_client::get_json<JsonResp>(str(base[..], "/json-get"), jout, resp, lopts) &&
                    jout.ok && jout.reply[..] == "hi" && jout.doubled == 42;
        var pout = JsonResp {};
        var req_j = JsonReq { val: 21 };
        req_j.name.append("goose");
        let ok_pj = http_client::post_json<JsonReq, JsonResp>(
                        str(base[..], "/json-post"), req_j, pout, resp, lopts) &&
                    pout.ok && pout.reply[..] == "goose" && pout.doubled == 42;
        let ok_j500 = !http_client::get_json<JsonResp>(str(base[..], "/json-500"), jout, resp, lopts);

        // VictoriaStack pooled push helpers + default SSRF guard when allow_local=false
        let ok_vm = http_client::push_victoria_metrics(base[..], "up 1\n", pool, cache, resp, lopts);
        let ok_vl = http_client::push_victoria_logs(base[..], "{\"msg\":\"ok\",\"ts\":1}\n", pool, cache, resp, lopts);
        var tlog = trace_ir::TraceLog {};
        let ok_vt = http_client::push_victoria_traces(base[..], "svc", tlog, pool, cache, resp, lopts);
        let ok_v_ssrf = !http_client::push_victoria_metrics(base[..], "up 1\n", pool, cache, resp); // default allow_local=false!

        http_client::request_pooled("GET", str(base[..], "/done"), empty_h[..], "", lopts, cache, pool, resp);
        thread_wait(mt);

        test::check(r, "gate2_http_client_compress_json_victoria",
                    ok_zbomb && ok_gbomb && ok_stack && ok_nobr && ok_skip_rng &&
                    ok_live_zstd && ok_live_gzip && ok_live_101 &&
                    ok_gj && ok_pj && ok_j500 &&
                    ok_vm && ok_vl && ok_vt && ok_v_ssrf,
                    str("zb=", ok_zbomb, " gb=", ok_gbomb, " st=", ok_stack, " br=", ok_nobr,
                        " lz=", ok_live_zstd, " lg=", ok_live_gzip, " 101=", ok_live_101,
                        " gj=", ok_gj, " pj=", ok_pj, " vm=", ok_vm, " vl=", ok_vl, " vt=", ok_vt, " ssrf=", ok_v_ssrf));
    }

    // ========================================================================
    // Gate 3: http parse_form_urlencoded + streaming each_multipart_part
    // ========================================================================
    {
        var fk_cnt: i64 = 0;
        var ok_fvals = true;
        var kb: u8[>..] = [];
        var vb: u8[>..] = [];
        let ok_f = http::parse_form_urlencoded("a=hello+world&b=a%2Bb&c=%2520&empty=", kb, vb) { k, v =>
            fk_cnt += 1;
            if k == "a" && v != "hello world" { ok_fvals = false; }
            if k == "b" && v != "a+b" { ok_fvals = false; }
            if k == "c" && v != "%20" { ok_fvals = false; }
            if k == "empty" && v != "" { ok_fvals = false; }
        };
        let bad_f = !http::parse_form_urlencoded("a=%ZZ", kb, vb) { _k, _v => };

        let mp_ct = "multipart/form-data; charset=utf-8; boundary=\"abc123\"";
        var bbuf: u8[70] = [0; 70];
        let blen = http::extract_multipart_boundary(mp_ct, bbuf[..]);
        let ok_b = blen > 0;
        let bnd = if blen > 0 { bbuf[..blen] } else { bbuf[..0] };
        let mp_body = "--abc123\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--abc123\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\nline1\r\nline2\r\n--abc123--\r\n";
        var p_cnt: i64 = 0;
        var p_ok = true;
        let ok_mp = http::each_multipart_part(mp_ct, mp_body) { part =>
            p_cnt += 1;
            if p_cnt == 1 {
                if part.name != "title" || part.filename != "" || part.data != "hello" { p_ok = false; }
            } else if p_cnt == 2 {
                if part.name != "file" || part.filename != "a.bin" ||
                   part.content_type != "application/octet-stream" || part.data != "line1\r\nline2" { p_ok = false; }
            }
        };
        let bad_mp = !http::each_multipart_part(mp_ct, "--abc123\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nhi\r\n") { _p => };
        // Preamble prefix-match (`--abc123extra`) & quoted-semicolon smuggling guards
        let mp_pre = "--abc123extra\r\n--abc123\r\nContent-Disposition: form-data; name=\"a; filename=evil.sh\"\r\n\r\nv\r\n--abc123--\r\n";
        var pre_ok = false;
        let ok_pre = http::each_multipart_part(mp_ct, mp_pre) { part =>
            pre_ok = part.name == "a; filename=evil.sh" && part.filename == "" && part.data == "v";
        };
        let bad_bnd1 = http::extract_multipart_boundary("multipart/form-data; boundary=\"abc\"junk", bbuf[..]) < 0;
        let bad_bnd2 = http::extract_multipart_boundary("multipart/form-data; boundary=a; boundary=b", bbuf[..]) < 0;
        test::check(r, "gate3_http_form_and_multipart",
                    ok_f && fk_cnt == 4 && ok_fvals && bad_f &&
                    ok_b && bnd == "abc123" && ok_mp && p_cnt == 2 && p_ok && bad_mp &&
                    ok_pre && pre_ok && bad_bnd1 && bad_bnd2,
                    str("f=", ok_f, " cnt=", fk_cnt, " b=", ok_b, " mp=", ok_mp, " p_cnt=", p_cnt, " bad_mp=", bad_mp));
    }

    // ========================================================================
    // Gate 4: config apply_dotenv + #secret/#pii redaction
    // ========================================================================
    {
        var cfg = DemoCfg {};
        let dotenv_ok = "\xEF\xBB\xBF# comment\r\nexport APP_PORT=9090 # trailing comment\r\nAPP_NOTE=\"hi\\nworld\"\r\n";
        let ok_de, _ = config::apply_dotenv<DemoCfg>(cfg, "APP_", dotenv_ok);
        var cfg_url = DemoCfg {};
        let ok_du, _ = config::apply_dotenv<DemoCfg>(cfg_url, "APP_", "APP_NOTE=http://example.com/a#frag # end\r\n");
        var cfg_cmt = DemoCfg {};
        cfg_cmt.note.append("old");
        let ok_dc, _ = config::apply_dotenv<DemoCfg>(cfg_cmt, "APP_", "APP_NOTE= # comment\r\n");
        let ok_vals = cfg.port == 9090 && cfg.note[..] == "hi\nworld" &&
                      ok_du && cfg_url.note[..] == "http://example.com/a#frag" &&
                      ok_dc && cfg_cmt.note.len == 0;

        // Atomic rollback on malformed line (unclosed quote)
        var cfg2 = DemoCfg { port: 1234 };
        let ok_a0, _ = config::apply_dotenv<DemoCfg>(cfg2, "APP_", "APP_PORT=7777\nAPP_NOTE=\"unclosed\n");
        let ok_atomic = !ok_a0 && cfg2.port == 1234;

        // #secret & #pii parse error redaction (must NEVER contain raw invalid secret value!)
        let ok_s0, cerr_s = config::apply_dotenv<DemoCfg>(cfg2, "APP_", "APP_TOKEN=SUPER_SECRET_999\n");
        let ok_sec_red = !ok_s0 && has_sub(cerr_s[..], "[REDACTED]") && !has_sub(cerr_s[..], "SUPER_SECRET_999");
        let argv_p: (const u8[:])[1] = ["--email=alice@secret.test"];
        let ok_p0, cerr_p = config::apply_args<DemoCfg>(cfg2, argv_p[..]);
        let ok_pii_red = !ok_p0 && has_sub(cerr_p[..], "[REDACTED]") && !has_sub(cerr_p[..], "alice@secret.test");

        test::check(r, "gate4_config_dotenv_and_redaction",
                    ok_de && ok_vals && ok_atomic && ok_sec_red && ok_pii_red,
                    str("de=", ok_de, " vals=", ok_vals, " atom=", ok_atomic, " sec=", ok_sec_red, " pii=", ok_pii_red));
    }

    // ========================================================================
    // Gate 5: ws client upgrade + MsgAssembler
    // ========================================================================
    {
        var up_req: u8[>..] = [];
        let up_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let ok_u = ws::build_client_upgrade("example.com", "/chat", up_key, up_req);
        let bad_u = !ws::build_client_upgrade("evil.com\r\nX: 1", "/chat", up_key, up_req);
        let bad_u_sp = !ws::build_client_upgrade("example.com", "/chat HTTP/1.1", up_key, up_req);
        let bad_u_xh = !ws::build_client_upgrade("example.com", "/chat", up_key, up_req, "X-A: 1\r\n\r\nGET / HTTP/1.1\r\n");
        let bad_u_noeol = !ws::build_client_upgrade("example.com", "/chat", up_key, up_req, "X-A: 1");
        var acc: u8[>..] = [];
        ws::accept_key(up_key, acc);
        var good_resp: u8[>..] = [];
        format(good_resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", acc[..], "\r\n\r\n");
        let ok_ver = ws::verify_upgrade_resp(good_resp[..], up_key) == good_resp.len;
        let bad_ver1 = ws::verify_upgrade_resp("HTTP/1.1 200 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n", up_key) < 0;
        let bad_ver2 = ws::verify_upgrade_resp("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n\r\n", up_key) < 0;
        var ext_resp: u8[>..] = [];
        format(ext_resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", acc[..], "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n");
        let bad_ver_ext = ws::verify_upgrade_resp(ext_resp[..], up_key) < 0;

        // MsgAssembler: fragmented TEXT with interleaved PING control frame
        var asm = ws::MsgAssembler {};
        var out_op: u8 = 0;
        var out_pay: u8[>..] = [];
        let f1 = ws::Frame { fin: false, opcode: ws::OP_TEXT, .. };
        let fp = ws::Frame { fin: true, opcode: ws::OP_PING, .. };
        let f2 = ws::Frame { fin: true, opcode: ws::OP_CONT, .. };
        let fb = ws::Frame { fin: true, opcode: ws::OP_CONT, .. };
        let frsv = ws::Frame { fin: true, opcode: 11, .. };
        let k1 = ws::assembler_feed(asm, f1, "hel", out_op, out_pay);
        let k2 = ws::assembler_feed(asm, fp, "pg", out_op, out_pay);
        let ping_ok = k2 == ws::MSG_CTRL && out_op == ws::OP_PING && out_pay[..] == "pg";
        let k3 = ws::assembler_feed(asm, f2, "lo", out_op, out_pay);
        let data_ok = k3 == ws::MSG_DATA && out_op == ws::OP_TEXT && out_pay[..] == "hello";
        // Continuation without start & reserved control opcode 0xB -> MSG_ERR
        let kbad = ws::assembler_feed(asm, fb, "x", out_op, out_pay);
        let krsv = ws::assembler_feed(asm, frsv, "", out_op, out_pay);

        test::check(r, "gate5_ws_client_upgrade_and_assembler",
                    ok_u && bad_u && bad_u_sp && bad_u_xh && bad_u_noeol &&
                    ok_ver && bad_ver1 && bad_ver2 && bad_ver_ext &&
                    k1 == ws::MSG_MORE && ping_ok && data_ok && kbad == ws::MSG_ERR && krsv == ws::MSG_ERR,
                    str("u=", ok_u, " ver=", ok_ver, " k1=", k1, " ping=", ping_ok, " data=", data_ok, " kbad=", kbad));
    }

    // ========================================================================
    // Gate 6 & Gate 7 & Gate 8 (Compile-fail + Unit checks)
    // ========================================================================
    {
        // 6a. Zero-alloc TsCache RFC 3339 formatting + JSONL scrubbing
        var tc = log::TsCache {};
        var ts0: u8[>..] = [];
        log::write_ts_cached(ts0, tc, time::WallSec { sec: 0 });
        var ts1: u8[>..] = [];
        log::write_ts_cached(ts1, tc, time::WallSec { sec: 1776470405 }); // 2026-04-18T00:00:05Z
        var ts2: u8[>..] = [];
        log::write_ts_cached(ts2, tc, time::WallSec { sec: 1776470405 }); // cache hit
        var lout: u8[>..] = [];
        let lg = log::logger_init(log::Level.Info);
        log::emit_msg_cached(lout, tc, lg, log::Level.Info, time::WallSec { sec: 1776470405 }, "line1\nBearer secret_tok\r\"q\"\\");
        var lout_ck: u8[>..] = [];
        log::emit_msg_cached(lout_ck, tc, lg, log::Level.Info, time::WallSec { sec: 1776470405 }, "cookie=__Host-sid=SECRET_SESS");
        let ok_scrub = count_sub(lout[..], "\n") == 1 && !has_sub(lout[..], "secret_tok") &&
                       has_sub(lout[..], "<redacted>") && has_sub(lout[..], "\\\"") &&
                       !has_sub(lout_ck[..], "SECRET_SESS") && has_sub(lout_ck[..], "__Host-sid=<redacted>");

        // 7a. Prometheus 0.0.4 single-header + label escaping + key sanitize + empty-label guard
        var pout: u8[>..] = [];
        metrics::append_prom_header(pout, "demo_reqs", "Demo requests.", "counter");
        var lbl: u8[>..] = [];
        var lfirst = true;
        metrics::append_prom_label(lbl, lfirst, "bad-key", "/a\"b\\c\nfake 1");
        metrics::format_prometheus_counter_value(pout, "demo_reqs", 7, lbl[..]);
        metrics::format_prometheus_counter_value(pout, "demo_reqs", 3, "   ");
        let ok_prom = count_sub(pout[..], "# HELP demo_reqs") == 1 &&
                      count_sub(pout[..], "# TYPE demo_reqs counter") == 1 &&
                      has_sub(pout[..], "bad_key=\"/a\\\"b\\\\c\\nfake 1\"") &&
                      has_sub(pout[..], "} 7\n") && has_sub(pout[..], "demo_reqs 3\n");

        // 8a. web_rt::inject_h1_ctx + /metrics + multi-worker GMET peer aggregation + HEAD + 400
        var ctx = web_rt::Ctx { wid: 0, w_metrics: web_rt::WorkerMetrics { wid: 0, active_conns: 2, .. }, .. };
        var peer_raw: u8[>..] = [];
        let pm = web_rt::WorkerMetrics { wid: 1, req_2xx: 10, req_4xx: 2, active_conns: 3, .. };
        web_rt::encode_metrics_snapshot(pm, peer_raw);
        let ok_snap = web_rt::apply_metrics_snapshot(ctx, peer_raw[..]);
        var rbuf: u8[>..] = [];
        let _ = web_rt::inject_h1_ctx(ctx, "GET /ok HTTP/1.1\r\nHost: x\r\n\r\n", rbuf) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "hi");
        };
        let _ = web_rt::inject_h1_ctx(ctx, "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n", rbuf) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::dispatch_builtin_fallback(c, port, web_rt::path(c));
        };
        let _ = web_rt::inject_h1_ctx(ctx, "GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n", rbuf) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::dispatch_builtin_fallback(c, port, web_rt::path(c));
        };
        let ok_met = ok_snap && has_sub(rbuf[..], "HTTP/1.1 200 OK") &&
                     has_sub(rbuf[..], "text/plain; version=0.0.4") &&
                     count_sub(rbuf[..], "# HELP gfork_http_requests_total") == 1 &&
                     has_sub(rbuf[..], "gfork_http_requests_total{status=\"2xx\"} 11\n") &&
                     has_sub(rbuf[..], "gfork_http_requests_total{status=\"4xx\"} 3\n") &&
                     has_sub(rbuf[..], "gfork_http_active_connections 5\n");

        var head_resp: u8[>..] = [];
        let _ = web_rt::inject_h1("HEAD /ok HTTP/1.1\r\nHost: x\r\n\r\n", head_resp) { c =>
            let port = http::open_response(c.conn_fd);
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "secret-body");
        };
        let ok_head = has_sub(head_resp[..], "HTTP/1.1 200 OK") && !has_sub(head_resp[..], "secret-body");

        var bad_resp: u8[>..] = [];
        let bad_rc = web_rt::inject_h1("BADREQ\r\n\r\n", bad_resp) { _ => };
        let ok_bad = bad_rc < 0 && has_sub(bad_resp[..], "400 Bad Request");

        test::check(r, "gate6_7_8_log_metrics_inject_h1",
                    ts0[..] == "1970-01-01T00:00:00Z" && ts1[..] == "2026-04-18T00:00:05Z" &&
                    ts2[..] == ts1[..] && ok_scrub && ok_prom && ok_met && ok_head && ok_bad,
                    str("ts0=", ts0[..], " ts1=", ts1[..], " scrub=", ok_scrub, " prom=", ok_prom, " met=", ok_met, " head=", ok_head));
    }

    // ========================================================================
    // Compile-Fail Negative Gates (Gates 6, 7, 8 via `goose check`)
    // ========================================================================
    {
        var tmp: u8[>..] = [];
        let ok_tmp = fs::make_temp_dir("p53c_wb", tmp);
        assert(ok_tmp);
        defer { let _ = fs::remove_tree(tmp[..]); }

        // CF-1: #pii in log::info
        var p_pii: u8[>..] = []; fs::join(p_pii, tmp[..], "cf_pii_log.goose");
        assert(write_file(p_pii[..], "import std; import time; import log;\nstruct U { #pii email: u8[] = \"a@b\"; }\nfn main() { let u = U {}; let lg = log::logger_init(); var out: u8[>..] = []; log::info(out, lg, time::WallSec { sec: 1 }, \"hi\", u); }\n"));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let rc_pii = proc::run3(exe_s, "check", p_pii[..], o1, e1);

        // CF-2: #secret in metrics::*
        var p_sm: u8[>..] = []; fs::join(p_sm, tmp[..], "cf_sec_metrics.goose");
        assert(write_file(p_sm[..], "import std; import metrics;\nstruct S { #secret k: u8[] = \"tok\"; }\nfn main() { var s = S {}; var out: u8[>..] = []; var f = true; metrics::append_prom_label(out, f, \"k\", s.k[..]); }\n"));
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let rc_sm = proc::run3(exe_s, "check", p_sm[..], o2, e2);

        // CF-3: #secret in trace_ir::*
        var p_st: u8[>..] = []; fs::join(p_st, tmp[..], "cf_sec_trace.goose");
        assert(write_file(p_st[..], "import std; import trace_ir;\nstruct S { #secret k: u8[] = \"tok\"; }\nfn main() { var s = S {}; var tl = trace_ir::TraceLog {}; var out: u8[>..] = []; trace_ir::emit_otlp_json(tl, s.k[..], out); }\n"));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let rc_st = proc::run3(exe_s, "check", p_st[..], o3, e3);

        // CF-4: #secret in log::*
        var p_sl: u8[>..] = []; fs::join(p_sl, tmp[..], "cf_sec_log.goose");
        assert(write_file(p_sl[..], "import std; import time; import log;\nstruct S { #secret k: u8[] = \"tok\"; }\nfn main() { var s = S {}; let lg = log::logger_init(); var out: u8[>..] = []; log::emit_msg(out, lg, log::Level.Warn, time::WallSec { sec: 1 }, s.k[..]); }\n"));
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let rc_sl = proc::run3(exe_s, "check", p_sl[..], o4, e4);

        // CF-5: #platform web(db = true) forbids sleep_ms / file_exists / sqlite::exec while allowing sqlite reads!
        var p_wb_bad: u8[>..] = []; fs::join(p_wb_bad, tmp[..], "cf_web_db_blk.goose");
        assert(write_file(p_wb_bad[..], "#platform web(db = true);\n#web::get(\"/bad\")\nfn handle_bad(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {\n    let _ = file_exists(\"nope.txt\");\n    web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"x\");\n}\n"));
        var o5: u8[>..] = []; var e5: u8[>..] = [];
        let rc_wb_bad = proc::run3(exe_s, "check", p_wb_bad[..], o5, e5);

        // CF-6: #platform web(db = true) forbids unmediated sqlite::exec inside handler!
        var p_wb_exec: u8[>..] = []; fs::join(p_wb_exec, tmp[..], "cf_web_db_exec.goose");
        assert(write_file(p_wb_exec[..], "#platform web(db = true);\n#web::get(\"/exec\")\nfn handle_exec(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {\n    let _ = sqlite::exec(ctx.rdb_handle, \"SELECT 1\");\n    web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"x\");\n}\n"));
        var o6: u8[>..] = []; var e6: u8[>..] = [];
        let rc_wb_exec = proc::run3(exe_s, "check", p_wb_exec[..], o6, e6);

        // CF-7: #platform web(db = true) ALLOWS mediated sqlite reads!
        var p_wb_ok: u8[>..] = []; fs::join(p_wb_ok, tmp[..], "cf_web_db_ok.goose");
        assert(write_file(p_wb_ok[..], "#platform web(db = true);\n#web::get(\"/ok\")\nfn handle_ok(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {\n    let st = sqlite::prepare(ctx.rdb_handle, \"SELECT 1\");\n    if st != 0 { let _ = sqlite::step(st); sqlite::stmt_reset(st); }\n    web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"ok\");\n}\n"));
        var o7: u8[>..] = []; var e7: u8[>..] = [];
        let rc_wb_ok = proc::run3(exe_s, "check", p_wb_ok[..], o7, e7);

        // CF-8: checks::suite("default") auto-activates handler non-blocking lint on web::Route!
        var p_suite: u8[>..] = []; fs::join(p_suite, tmp[..], "cf_suite_web.goose");
        assert(write_file(p_suite[..], "import std; import os; import http; import web_rt;\n#import checks;\n#check #run checks::suite();\n@web::Route\nfn handle_x() { let _ = file_exists(\"a\"); }\nfn main() { handle_x(); }\n"));
        var o8: u8[>..] = []; var e8: u8[>..] = [];
        let rc_suite = proc::run3(exe_s, "check", p_suite[..], o8, e8);

        // CF-9: #platform web(db = true) catches blocking builtin `mget` EVEN when handler also calls mediated `sqlite::prepare`!
        var p_mget: u8[>..] = []; fs::join(p_mget, tmp[..], "cf_web_db_mget.goose");
        assert(write_file(p_mget[..], "#platform web(db = true);\n#web::get(\"/mget\")\nfn handle_mget(ctx: web_rt::Ctx&, port: linear http::ResponsePort, w: u8[>..]&) {\n    let st = sqlite::prepare(ctx.rdb_handle, \"SELECT 1\");\n    if st != 0 { sqlite::stmt_reset(st); }\n    let _ = mget<i64>();\n    web_rt::send_bytes(ctx, port, w, 200, \"text/plain\", \"x\");\n}\n"));
        var o9: u8[>..] = []; var e9: u8[>..] = [];
        let rc_mget = proc::run3(exe_s, "check", p_mget[..], o9, e9);

        test::check(r, "gate6_7_8_compile_fail_taint_and_blocking",
                    rc_pii != 0 && rc_sm != 0 && rc_st != 0 && rc_sl != 0 &&
                    rc_wb_bad != 0 && rc_wb_exec != 0 && rc_wb_ok == 0 && rc_suite != 0 && rc_mget != 0,
                    str("pii=", rc_pii, " sm=", rc_sm, " st=", rc_st, " sl=", rc_sl,
                        " wb_bad=", rc_wb_bad, " wb_exec=", rc_wb_exec, " wb_ok=", rc_wb_ok, " suite=", rc_suite,
                        " mget=", rc_mget, " | ok_err=", e7[..]));
    }

    let code = test::finish(r, "phase53c_web_batteries_verify");
    if code != 0 { exit(code); }
}
