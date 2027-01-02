// Phase 54A (`54A-LINEAR-PARSER-DOS-AND-SIMD-SPLIT`) Verification Suite:
//   [1] `#check #run assert(base64::verify_luts());` exhaustive 0..255 Std+URL LUT proof
//   [2] `http::decode_chunked_advance` & `parse_request_streaming`: <=128B pre-CRLF cap,
//       <=8192B trailer cap, 1B/1KiB drip parity, and `prof::audit_scaling_pmu` O(N) proof
//   [3] Live `web_rt::serve_worker_proactor` keep-alive chunked->CL->pipelined->400-reset test
//   [4] `json::jsonb_key_hash32` CSPRNG seeding (`validate_unique_keys`) + JSONB determinism
//   [5] `base64` cold AVX2 split + 0-overhang 24B store (`23..25B` canary + invalid-at-pos-0..31)

import std, test, http, web_rt, io_ring, tcp, json, base64, prof, vsimd;

// Compile-time exhaustive 0..255 Std + URL AVX2 LUT equivalence proof (0 runtime tax!).
#check #run assert(base64::verify_luts());

fn build_chunked_payload(total_bytes: i64, chunk_sz: i64, out: u8[>..]&) {
    out.clear();
    var rem = total_bytes;
    var seq: i64 = 0;
    while rem > 0 {
        let take = if rem < chunk_sz { rem } else { chunk_sz };
        // Emit lowercase hex chunk size.
        var hbuf: u8[16] = [0; 16];
        var hl: i64 = 0;
        var v = take;
        while v > 0 {
            let d = (v & 15) as! u8;
            hbuf[hl] = if d < 10 { '0' + d } else { 'a' + (d - 10) };
            hl += 1;
            v >>= 4;
        }
        var hi = hl - 1;
        while hi >= 0 {
            out.push(hbuf[hi]);
            hi -= 1;
        }
        out.append("\r\n");
        for i in 0..take {
            out.push((((seq + i) * 31 + 17) & 0x7F) as! u8);
        }
        out.append("\r\n");
        seq += take;
        rem -= take;
    }
    out.append("0\r\n\r\n");
}

fn drip_chunked_work(n: i64) -> u64 {
    let hdr = "POST /drip HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";
    var payload: u8[>..] = [];
    build_chunked_payload(n, 256, payload);
    var r = http::Req {};
    var cst = http::ChunkedState {};
    var delta: u8[>..] = [];
    var stash: u8[>..] = [];
    var next_stash: u8[>..] = [];
    stash.append(hdr);
    var pos: i64 = 0;
    var sum: u64 = 0;
    var total_decoded: i64 = 0;
    while pos < payload.len {
        let step = if payload.len - pos < 256 { payload.len - pos } else { 256 };
        stash.append(payload[pos..pos + step]);
        pos += step;
        let c_tot, c_adv = http::parse_request_streaming(stash[..], r, cst, delta);
        for b in delta { sum = (sum * 131) ^ b; }
        total_decoded += delta.len;
        if c_tot > 0 { break; }
        if c_tot < 0 { sum = 0; break; }
        if cst.active {
            next_stash.clear();
            next_stash.append(stash[..cst.hdr_len]);
            let tail_at = cst.hdr_len + c_adv;
            if tail_at < stash.len { next_stash.append(stash[tail_at..]); }
            stash.clear();
            stash.append(next_stash[..]);
        }
    }
    return sum ^ (total_decoded as! u64);
}

fn verify_http_chunked_dos_and_linear(t: test::Suite&) {
    // 1. Pre-CRLF chunk-size <= 128B fail-closed guard.
    var over129: u8[>..] = [];
    for _ in 0..129 { over129.push('0'); }
    var out: u8[>..] = [];
    let _, done_129, err_129 = http::decode_chunked_consumed(over129[..], http::MAX_BODY_BYTES, out, true);
    test::check(t, "129B pre-CRLF chunk size fails closed (-400)", !done_129 && err_129 == http::PARSE_ERR_BAD_REQ);

    // 128B without CRLF is still incomplete (not rejected yet), and 128B + \r\n with ext passes when !strict_req.
    var exact128: u8[>..] = [];
    exact128.append("1;");
    for _ in 0..126 { exact128.push('a'); }
    let _, done_128_inc, err_128_inc = http::decode_chunked_consumed(exact128[..], http::MAX_BODY_BYTES, out, false);
    test::check(t, "128B pre-CRLF incomplete returns 0", !done_128_inc && err_128_inc == 0);
    exact128.append("\r\nX\r\n0\r\n\r\n");
    let c128, done_128, err_128 = http::decode_chunked_consumed(exact128[..], http::MAX_BODY_BYTES, out, false);
    test::check(t, "128B chunk-ext line decodes cleanly", done_128 && err_128 == 0 && c128 == exact128.len && out[..] == "X");

    // 129B chunk-ext line fails closed even with CRLF.
    var ext129: u8[>..] = [];
    ext129.append("1;");
    for _ in 0..127 { ext129.push('a'); }
    ext129.append("\r\nX\r\n0\r\n\r\n");
    let _, done_e129, err_e129 = http::decode_chunked_consumed(ext129[..], http::MAX_BODY_BYTES, out, false);
    test::check(t, "129B chunk-ext line fails closed (-400)", !done_e129 && err_e129 == http::PARSE_ERR_BAD_REQ);

    // Bare CR before trailing CR rejects immediately.
    let _, done_bcr, err_bcr = http::decode_chunked_consumed("5\rX\r", http::MAX_BODY_BYTES, out, true);
    test::check(t, "bare CR before trailing CR fails closed (-400)", !done_bcr && err_bcr == http::PARSE_ERR_BAD_REQ);

    // Trailer > 8192B without CRLF fails closed; exact 8192B trailer passes when !strict_req.
    var tr_over: u8[>..] = [];
    tr_over.append("0\r\nX:");
    for _ in 0..8191 { tr_over.push('b'); }
    let _, done_tro, err_tro = http::decode_chunked_consumed(tr_over[..], http::MAX_BODY_BYTES, out, false);
    test::check(t, ">8192B pre-CRLF trailer fails closed (-400)", !done_tro && err_tro == http::PARSE_ERR_BAD_REQ);

    var tr_ok: u8[>..] = [];
    tr_ok.append("0\r\nX:");
    for _ in 0..8190 { tr_ok.push('b'); }
    tr_ok.append("\r\n\r\n");
    let _, done_tok, err_tok = http::decode_chunked_consumed(tr_ok[..], http::MAX_BODY_BYTES, out, false);
    test::check(t, "8192B trailer line decodes cleanly", done_tok && err_tok == 0 && out.len == 0);

    // 2. 1-byte-at-a-time drip parity of `decode_chunked_advance` vs one-shot `decode_chunked_consumed`.
    var wire: u8[>..] = [];
    build_chunked_payload(4096, 257, wire);
    var ref_body: u8[>..] = [];
    let c_ref, ok_ref, err_ref = http::decode_chunked_consumed(wire[..], http::MAX_BODY_BYTES, ref_body, true);
    test::check(t, "one-shot 4KiB chunked decode", ok_ref && err_ref == 0 && c_ref == wire.len && ref_body.len == 4096);

    var st = http::ChunkedState {};
    var inc_body: u8[>..] = [];
    var tail: u8[>..] = [];
    var done_inc = false;
    var err_inc: i64 = 0;
    for i in 0..wire.len {
        tail.push(wire[i]);
        let adv, d, er = http::decode_chunked_advance(st, tail[..], http::MAX_BODY_BYTES, inc_body, true);
        if er < 0 { err_inc = er; break; }
        if adv > 0 {
            var nxt: u8[>..] = [];
            if adv < tail.len { nxt.append(tail[adv..]); }
            tail = copy(nxt);
        }
        if d { done_inc = true; break; }
    }
    test::check(t, "1-byte drip decode_chunked_advance exact parity",
                done_inc && err_inc == 0 && tail.len == 0 && inc_body[..] == ref_body[..]);

    // 3. Non-chunked Content-Length request with `X-Note: transfer-encoding` must not stall!
    let cl_req = "POST /ok HTTP/1.1\r\nHost: localhost\r\nX-Note: transfer-encoding\r\nContent-Length: 10\r\n\r\n0123456789";
    var r_cl = http::Req {};
    var cst_cl = http::ChunkedState {};
    var delta_cl: u8[>..] = [];
    let cons_cl, adv_cl = http::parse_request_streaming(cl_req, r_cl, cst_cl, delta_cl);
    test::check(t, "non-chunked CL request with transfer-encoding in header value does not stall",
                cons_cl == cl_req.len && adv_cl == 0 && !r_cl.chunked && !cst_cl.active &&
                http::req_body(cl_req, r_cl) == "0123456789");

    // 3b. Partial header with bare LF (with AND without trailing CRLF) must fail closed immediately (-400)!
    let bare_lf_req = "GET / HTTP/1.1\r\nHost: a\nX: b\r\n";
    let cons_lf, _ = http::parse_request_streaming(bare_lf_req, r_cl, cst_cl, delta_cl);
    let bare_lf_tail = "GET / HTTP/1.1\r\nHost: a\nX: b";
    let cons_lft, _ = http::parse_request_streaming(bare_lf_tail, r_cl, cst_cl, delta_cl);
    test::check(t, "partial header with bare LF (with or without CRLF) fails closed (-400)",
                cons_lf == http::PARSE_ERR_BAD_REQ && cons_lft == http::PARSE_ERR_BAD_REQ && !cst_cl.active);

    // 3c. Direct `web_rt::ChunkStaging` tail-coalescing & compaction proof (0 descriptor amplification on 1B drips!).
    var cs = web_rt::ChunkStaging {};
    var one_b: u8[1] = [0];
    var coal_ok = true;
    for i in 0..1000 {
        one_b[0] = ('A' + (i % 26)) as! u8;
        if !web_rt::chunk_staging_append(cs, 7, one_b[..], 16384) { coal_ok = false; break; }
    }
    var collected: u8[>..] = [];
    web_rt::chunk_staging_collect(cs, 7, collected);
    test::check(t, "ChunkStaging coalesces 1000 contiguous 1B drips into 1 descriptor",
                coal_ok && cs.seg_sidx.len == 1 && cs.seg_live == 1000 && collected.len == 1000 && collected[0] == 'A');
    // Interleaved second slot + drop first slot + compact reclaims dead bytes cleanly.
    assert(web_rt::chunk_staging_append(cs, 9, "hello", 16384));
    web_rt::chunk_staging_drop(cs, 7);
    web_rt::chunk_staging_compact(cs);
    web_rt::chunk_staging_collect(cs, 9, collected);
    test::check(t, "ChunkStaging drop + compact reclaims dead bytes while preserving live slot",
                cs.seg_live == 5 && cs.seg_data.len == 5 && collected[..] == "hello");

    // 4. Anti-vacuity Big-O O(N) scaling proof on dripped `parse_request_streaming` (16 KiB vs 128 KiB, 256B packets).
    let audit = prof::audit_scaling_pmu(16384, 131072, 1.45, 9, -1, 0.45, drip_chunked_work);
    var ad_msg: u8[>..] = [];
    format(ad_msg, "emp_exp=", audit.emp_exp, " m1=", audit.metric1, " m2=", audit.metric2, " sink=", audit.sink);
    test::check(t, "parse_request_streaming dripped chunked scales linearly O(N) (anti-vacuity PMU audit)",
                audit.passed && drip_chunked_work(16384) != 0 && audit.sink != 0, ad_msg[..]);
}

fn live_echo_handler(c: web_rt::Ctx&) {
    let p = web_rt::ctx_path(c);
    let port = http::open_response(c.conn_fd);
    if p == "/_quit" {
        c.quit_req = true;
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "bye");
        return;
    }
    let body = web_rt::ctx_body(c);
    web_rt::send_bytes(c, port, c.wbuf, 200, "application/octet-stream", body);
}

thread_fn live_chunked_server(port: i64) {
    web_rt::serve_worker_proactor<false>(0, -1, "127.0.0.1", port, -1, "", false, true, 0, 1) { c =>
        live_echo_handler(c);
    };
}

fn pick_free_port() -> i64 {
    let probe = io_ring::ring_new(8, 8, 4096);
    assert(io_ring::listen(probe, "127.0.0.1", 0, false) >= 0);
    let port = io_ring::local_port(probe);
    io_ring::ring_free(probe);
    return port;
}

pure fn find_cl_hdr(hdrs: const u8[:]) -> i64 {
    let needle = "\r\ncontent-length:";
    if hdrs.len < needle.len { return -1; }
    for i in 0..hdrs.len - needle.len + 1 {
        var ok = true;
        for k in 0..needle.len {
            let b = hdrs[i + k];
            let lo = if b >= 'A' && b <= 'Z' { b + 32 } else { b };
            if lo != needle[k] { ok = false; break; }
        }
        if ok { return i; }
    }
    return -1;
}

fn read_one_http_resp(fd: i64, buf: u8[>..]&, out_body: u8[>..]&) -> i64 {
    var tmp: u8[>..] = [];
    loop {
        // Check if `buf` already holds a complete HTTP/1.1 response with Content-Length.
        var hdr_end: i64 = -1;
        if buf.len >= 4 {
            for i in 0..buf.len - 3 {
                if buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
                    hdr_end = i;
                    break;
                }
            }
        }
        if hdr_end >= 0 {
            let hdrs = buf[..hdr_end];
            var status: i64 = 0;
            if hdrs.len >= 12 {
                let d0: i64 = hdrs[9] - '0';
                let d1: i64 = hdrs[10] - '0';
                let d2: i64 = hdrs[11] - '0';
                status = d0 * 100 + d1 * 10 + d2;
            }
            var cl: i64 = 0;
            let cl_pos = find_cl_hdr(hdrs);
            if cl_pos >= 0 {
                var j = cl_pos + 17;
                while j < hdrs.len && (hdrs[j] == ' ' || hdrs[j] == '\t') { j += 1; }
                while j < hdrs.len && hdrs[j] >= '0' && hdrs[j] <= '9' {
                    cl = cl * 10 + (hdrs[j] - '0');
                    j += 1;
                }
            }
            let total = hdr_end + 4 + cl;
            if buf.len >= total {
                out_body.clear();
                if cl > 0 { out_body.append(buf[hdr_end + 4..total]); }
                var rem: u8[>..] = [];
                if total < buf.len { rem.append(buf[total..]); }
                buf.clear();
                buf.append(rem[..]);
                return status;
            }
        }
        tmp.clear();
        let n = tcp::recv(fd, tmp, 5000);
        if n <= 0 { return -1; }
        buf.append(tmp[..]);
    }
}

fn verify_live_web_rt_keepalive_chunked(t: test::Suite&) {
    let port = pick_free_port();
    let srv = thread_spawn(live_chunked_server, port);
    var fd: i64 = -1;
    var ok_conn = false;
    for _ in 0..80 {
        let s_fd, ok_c = tcp::connect("127.0.0.1", port);
        if ok_c { fd = s_fd; ok_conn = true; break; }
        sleep_ms(10);
    }
    test::check(t, "connected to live proactor server", ok_conn);
    if !ok_conn {
        thread_wait(srv);
        return;
    }

    var rx_buf: u8[>..] = [];
    var resp_body: u8[>..] = [];

    // Req #1: Dripped 8 KiB chunked request across 7 TCP writes (including split \r\n!).
    var wire1: u8[>..] = [];
    build_chunked_payload(8192, 1024, wire1);
    var expected1: u8[>..] = [];
    let _, ok_e1, err_e1 = http::decode_chunked_consumed(wire1[..], http::MAX_BODY_BYTES, expected1, true);
    assert(ok_e1 && err_e1 == 0);

    let req1_hdr = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert(tcp::send(fd, req1_hdr));
    sleep_ms(5);
    var p1: i64 = 0;
    let splits = [13, 1030, 1029, 2050, 2050, 1031, wire1.len];
    for sp in splits {
        let lim = if sp < wire1.len { sp } else { wire1.len };
        if lim > p1 {
            assert(tcp::send(fd, wire1[p1..lim]));
            p1 = lim;
            sleep_ms(3);
        }
    }
    let st1 = read_one_http_resp(fd, rx_buf, resp_body);
    test::check(t, "live proactor dripped 8KiB chunked req #1 exact body",
                st1 == 200 && resp_body[..] == expected1[..]);

    // Req #2 on SAME keep-alive socket: plain Content-Length request (proves 0 ChunkedState leak!).
    let req2 = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 11\r\n\r\nhello-world";
    assert(tcp::send(fd, req2));
    let st2 = read_one_http_resp(fd, rx_buf, resp_body);
    test::check(t, "live proactor keep-alive CL req #2 after chunked (0 ChunkedState leak)",
                st2 == 200 && resp_body[..] == "hello-world");

    // Req #3 (chunked) + Req #4 (CL) pipelined in a single TCP send on SAME socket!
    var req34: u8[>..] = [];
    req34.append("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nalpha\r\n4\r\nbeta\r\n0\r\n\r\n");
    req34.append("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\n\r\ngamma");
    assert(tcp::send(fd, req34[..]));
    let st3 = read_one_http_resp(fd, rx_buf, resp_body);
    test::check(t, "live proactor pipelined chunked req #3 exact body",
                st3 == 200 && resp_body[..] == "alphabeta");
    let st4 = read_one_http_resp(fd, rx_buf, resp_body);
    test::check(t, "live proactor pipelined CL req #4 right after chunked req #3",
                st4 == 200 && resp_body[..] == "gamma");
    tcp::close(fd);

    // Conn #2: Pre-CRLF >128B chunked DoS payload -> server returns 400 Bad Request immediately!
    let fd2, ok_c2 = tcp::connect("127.0.0.1", port);
    test::check(t, "connected conn #2 for chunked DoS test", ok_c2);
    if ok_c2 {
        var dos_req: u8[>..] = [];
        dos_req.append("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n");
        for _ in 0..140 { dos_req.push('0'); }
        assert(tcp::send(fd2, dos_req[..]));
        var rx2: u8[>..] = [];
        var b2: u8[>..] = [];
        let st_dos = read_one_http_resp(fd2, rx2, b2);
        var dos_msg: u8[>..] = [];
        format(dos_msg, "st_dos=", st_dos, " rx_len=", rx2.len);
        test::check(t, "live proactor rejects >128B pre-CRLF chunked DoS with 400", st_dos == 400, dos_msg[..]);
        tcp::close(fd2);
    }

    // Conn #2b: Concurrent interleaved multi-connection chunked drips (tests segment coalescing & isolation).
    let fda, ok_ca = tcp::connect("127.0.0.1", port);
    let fdb, ok_cb = tcp::connect("127.0.0.1", port);
    if ok_ca && ok_cb {
        let ha = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert(tcp::send(fda, ha));
        assert(tcp::send(fdb, ha));
        sleep_ms(3);
        assert(tcp::send(fda, "4\r\nAA"));
        assert(tcp::send(fdb, "4\r\nBB"));
        sleep_ms(3);
        assert(tcp::send(fda, "aa\r\n3\r\n123\r\n0\r\n\r\n"));
        assert(tcp::send(fdb, "bb\r\n3\r\n789\r\n0\r\n\r\n"));
        var rxa: u8[>..] = []; var ba: u8[>..] = [];
        var rxb: u8[>..] = []; var bb: u8[>..] = [];
        let sta = read_one_http_resp(fda, rxa, ba);
        let stb = read_one_http_resp(fdb, rxb, bb);
        test::check(t, "live proactor concurrent interleaved chunked drips stay isolated",
                    sta == 200 && ba[..] == "AAaa123" && stb == 200 && bb[..] == "BBbb789");
    }
    if ok_ca { tcp::close(fda); }
    if ok_cb { tcp::close(fdb); }

    // Conn #2c: Chunked body exceeding default max_body_bytes (1 MiB) returns 413 immediately.
    let fd_big, ok_big = tcp::connect("127.0.0.1", port);
    if ok_big {
        let big_req = "POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n100001\r\n";
        assert(tcp::send(fd_big, big_req));
        var rxb2: u8[>..] = []; var bb2: u8[>..] = [];
        let st_big = read_one_http_resp(fd_big, rxb2, bb2);
        test::check(t, "live proactor rejects >max_body_bytes chunked request with 413", st_big == 413);
        tcp::close(fd_big);
    }

    // Conn #3: Clean shutdown.
    let fd3, ok_c3 = tcp::connect("127.0.0.1", port);
    if ok_c3 {
        assert(tcp::send(fd3, "GET /_quit HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"));
        var rx3: u8[>..] = [];
        var b3: u8[>..] = [];
        let st_q = read_one_http_resp(fd3, rx3, b3);
        test::check(t, "live proactor clean shutdown", st_q == 200 && b3[..] == "bye");
        tcp::close(fd3);
    }
    thread_wait(srv);
}

var g_coll_128:  u8[>..] = [];
var g_coll_1024: u8[>..] = [];

fn build_fnv1a_slot0_json(count: i64, out: u8[>..]&) {
    out.clear();
    out.push('{');
    var key: u8[6] = ['k', '0', '0', '0', '0', '0'];
    var found: i64 = 0;
    var seq: u64 = 0;
    while found < count {
        var v = seq;
        for j in 0..5 {
            let d = (v & 31) as! u8;
            key[1 + j] = if d < 26 { 'a' + d } else { '0' + (d - 26) };
            v >>= 5;
        }
        seq += 1;
        if (json::jsonb_key_hash32(key[..]) & 0xFFF) == 0 {
            if found > 0 { out.push(','); }
            out.push('"');
            out.append(key[..]);
            out.append("\":1");
            found += 1;
        }
    }
    out.push('}');
}

fn validate_colliding_json_work(n: i64) -> u64 {
    let raw = if n <= 128 { g_coll_128[..] } else { g_coll_1024[..] };
    let ok = json::validate_unique_keys(raw);
    return if ok { (raw.len as! u64) ^ 0xA5A5 } else { 0 };
}

fn verify_json_seeded_hash_and_unique_keys(t: test::Suite&) {
    // 1. Default JSONB hash remains deterministic for binary JSONB format compatibility.
    let h_det1 = json::jsonb_key_hash32("alpha");
    let h_det2 = json::jsonb_key_hash32("alpha");
    test::check(t, "default jsonb_key_hash32 deterministic", h_det1 == h_det2 && h_det1 != 0);

    // Known 32-bit FNV-1a collision pair under unseeded basis (2166136261): "costarring" vs "liquid".
    test::check(t, "known FNV-1a unseeded collision pair matches under default seed",
                json::jsonb_key_hash32("costarring") == json::jsonb_key_hash32("liquid"));

    // 2. Runtime CSPRNG seed is non-zero, stable per process, and diverges from default FNV-1a basis.
    let s1 = json::json_runtime_hash_seed();
    let s2 = json::json_runtime_hash_seed();
    test::check(t, "json_runtime_hash_seed stable non-zero per-process seed", s1 != 0 && s1 == s2);
    let diff_any = (json::jsonb_key_hash32("alpha", s1) != h_det1) ||
                   (json::jsonb_key_hash32("beta", s1) != json::jsonb_key_hash32("beta")) ||
                   (json::jsonb_key_hash32("gamma", s1) != json::jsonb_key_hash32("gamma"));
    test::check(t, "seeded jsonb_key_hash32 diverges from static FNV-1a", diff_any);

    // JSONB binary encode + lookup still works with deterministic default hash.
    var jb: u8[>..] = [];
    assert(json::jsonb_encode("{\"alpha\":42,\"costarring\":1,\"liquid\":2}", jb));
    let va, ok_a = json::jsonb_get_path(jb[..], "alpha");
    let vc, ok_c = json::jsonb_get_path(jb[..], "costarring");
    let vl, ok_l = json::jsonb_get_path(jb[..], "liquid");
    test::check(t, "JSONB binary encode/get intact with deterministic default hash",
                ok_a && ok_c && ok_l && va.len > 0 && vc.len > 0 && vl.len > 0);

    // 3. `validate_unique_keys` correctness: unique ok, dup rejected, escaped dup rejected, FNV-1a colliding distinct keys ok!
    test::check(t, "validate_unique_keys accepts distinct FNV-1a colliding keys",
                json::validate_unique_keys("{\"costarring\":1,\"liquid\":2,\"declinate\":3,\"macallums\":4}"));
    test::check(t, "validate_unique_keys rejects direct duplicate key",
                !json::validate_unique_keys("{\"a\":1,\"b\":2,\"a\":3}"));
    test::check(t, "validate_unique_keys rejects JSON-escaped duplicate key",
                !json::validate_unique_keys("{\"a\":1,\"\\u0061\":2}"));
    test::check(t, "validate_unique_keys rejects nested duplicate key",
                !json::validate_unique_keys("{\"outer\":{\"k\":1,\"k\":2}}"));

    // 4. Anti-vacuity O(N) scaling proof on 128 vs 1024 keys pre-crafted to collide at bucket 0 under unseeded FNV-1a!
    // Unseeded FNV-1a hits O(K^2) (64x slower, emp_exp ~2.0); seeded `validate_unique_keys` stays O(K) (~8x, emp_exp ~1.0).
    build_fnv1a_slot0_json(128, g_coll_128);
    build_fnv1a_slot0_json(1024, g_coll_1024);
    let coll_audit = prof::audit_scaling_pmu(128, 1024, 1.45, 7, -1, 0.35, validate_colliding_json_work);
    var cm: u8[>..] = [];
    format(cm, "emp_exp=", coll_audit.emp_exp, " m1=", coll_audit.metric1, " m2=", coll_audit.metric2);
    test::check(t, "validate_unique_keys defeats unseeded FNV-1a bucket-0 collision flood in O(N)",
                coll_audit.passed && coll_audit.sink != 0, cm[..]);
}

fn ref_b64_encode(out: u8[>..]&, src: const u8[:], url: bool) {
    out.clear();
    var i: i64 = 0;
    while i + 3 <= src.len {
        let a = src[i];
        let b = src[i + 1];
        let c = src[i + 2];
        out.push(base64::symbol(a >> 2, url));
        out.push(base64::symbol(((a & 3) << 4) | (b >> 4), url));
        out.push(base64::symbol(((b & 15) << 2) | (c >> 6), url));
        out.push(base64::symbol(c & 63, url));
        i += 3;
    }
    let rem = src.len - i;
    if rem == 1 {
        let a = src[i];
        out.push(base64::symbol(a >> 2, url));
        out.push(base64::symbol((a & 3) << 4, url));
        if !url { out.push('='); out.push('='); }
    } else if rem == 2 {
        let a = src[i];
        let b = src[i + 1];
        out.push(base64::symbol(a >> 2, url));
        out.push(base64::symbol(((a & 3) << 4) | (b >> 4), url));
        out.push(base64::symbol((b & 15) << 2, url));
        if !url { out.push('='); }
    }
}

fn verify_base64_cold_split_and_24b_boundary(t: test::Suite&) {
    test::check(t, "runtime base64::verify_luts() passes 0..255 Std+URL", base64::verify_luts());

    // 1. Exhaustive 0..=128 B round-trip + scalar-oracle parity (Std + URL), hitting 23..25B & 28..32B boundaries!
    var raw: u8[>..] = [];
    var enc: u8[>..] = [];
    var ref_e: u8[>..] = [];
    var dec: u8[>..] = [];
    var all_ok = true;
    for len in 0..129 {
        raw.resize(len, 0);
        for i in 0..len { raw[i] = ((i * 73 + len * 19 + 5) & 255) as! u8; }
        for mode in 0..2 {
            let url = mode == 1;
            enc.clear();
            if url { base64::encode_url(enc, raw[..]); } else { base64::encode(enc, raw[..]); }
            ref_b64_encode(ref_e, raw[..], url);
            if enc[..] != ref_e[..] { all_ok = false; break; }
            dec.clear();
            dec.append("PRE");
            let ok = if url { base64::decode_url(dec, enc[..]) } else { base64::decode(dec, enc[..]) };
            if !ok || dec.len != 3 + len || dec[0..3] != "PRE" || dec[3..] != raw[..] {
                all_ok = false;
                break;
            }
        }
        if !all_ok { break; }
    }
    test::check(t, "base64 Std+URL exhaustive 0..=128B encode/decode oracle parity (incl. 23..25B)", all_ok);

    // 2. Direct 0-overhang canary check on `decode_avx2` for exact 24B destination slice (0 write past byte 23!).
    if (vsimd::caps() & vsimd::CAP_AVX2) != 0 {
        var in24: u8[24] = [0; 24];
        for i in 0..24 { in24[i] = ((i * 11 + 3) & 255) as! u8; }
        var enc32_std: u8[>..] = [];
        var enc32_url: u8[>..] = [];
        base64::encode(enc32_std, in24[..]);
        base64::encode_url(enc32_url, in24[..]);
        assert(enc32_std.len == 32 && enc32_url.len == 32);

        var canary_buf: u8[48] = [0xA5; 48];
        let s1, o1, b1 = base64::decode_avx2(canary_buf[8..32], enc32_std[..], false);
        var canary_ok = (s1 == 32 && o1 == 24 && b1 == 0 && canary_buf[8..32] == in24[..]);
        for i in 0..8 { if canary_buf[i] != 0xA5 { canary_ok = false; } }
        for i in 32..48 { if canary_buf[i] != 0xA5 { canary_ok = false; } }
        test::check(t, "decode_avx2 24B exact slice writes 0 overhang bytes (canary intact)", canary_ok);

        var canary_url: u8[48] = [0x5A; 48];
        let s2, o2, b2 = base64::decode_avx2(canary_url[8..32], enc32_url[..], true);
        var canary_url_ok = (s2 == 32 && o2 == 24 && b2 == 0 && canary_url[8..32] == in24[..]);
        for i in 0..8 { if canary_url[i] != 0x5A { canary_url_ok = false; } }
        for i in 32..48 { if canary_url[i] != 0x5A { canary_url_ok = false; } }
        test::check(t, "decode_avx2 URL 24B exact slice writes 0 overhang bytes (canary intact)", canary_url_ok);
    }

    // 3. Invalid byte at EVERY position 0..31 inside 32-char AVX2 block & 0..63 inside 64-char block (Std + URL).
    let bad_std: u8[7] = ['-', '_', '!', ' ', 0, 0x80, 0xFF];
    let bad_url: u8[8] = ['+', '/', '=', '!', ' ', 0, 0x80, 0xFF];
    var pos_ok = true;
    for blk_len in [32, 64] {
        var good_s: u8[>..] = [];
        var good_u: u8[>..] = [];
        var src_b: u8[>..] = [];
        src_b.resize(blk_len / 4 * 3, 0);
        for i in 0..src_b.len { src_b[i] = ((i * 29 + 7) & 255) as! u8; }
        base64::encode(good_s, src_b[..]);
        base64::encode_url(good_u, src_b[..]);
        assert(good_s.len == blk_len && good_u.len == blk_len);

        for pos in 0..blk_len {
            for ch in bad_std {
                var mut_s = copy(good_s);
                mut_s[pos] = ch;
                dec.clear();
                dec.append("KEEP");
                if base64::decode(dec, mut_s[..]) || dec[..] != "KEEP" { pos_ok = false; break; }
            }
            for ch in bad_url {
                var mut_u = copy(good_u);
                mut_u[pos] = ch;
                dec.clear();
                dec.append("KEEP");
                if base64::decode_url(dec, mut_u[..]) || dec[..] != "KEEP" { pos_ok = false; break; }
            }
            if !pos_ok { break; }
        }
        if !pos_ok { break; }
    }
    test::check(t, "base64 AVX2 rejects every invalid byte at every lane 0..63 (Std+URL) & rolls back out", pos_ok);
}

fn main() {
    var t = test::begin(20270102);
    verify_http_chunked_dos_and_linear(t);
    verify_live_web_rt_keepalive_chunked(t);
    verify_json_seeded_hash_and_unique_keys(t);
    verify_base64_cold_split_and_24b_boundary(t);
    exit(test::finish(t, "54A-LINEAR-PARSER-DOS-AND-SIMD-SPLIT"));
}
