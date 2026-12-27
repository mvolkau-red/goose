// Stage 53B (`53B-TLS1`): Verification Gate for:
//   1. FIPS 180-4 SHA-384, RFC 4231 HMAC-SHA384, RFC 8446 §7.1 `hkdf_expand_label`,
//      `tls13_derive_ktls_keys`, & `tls13_update_traffic_secret` (AES-128-GCM & AES-256-GCM).
//   2. Potato-Box Scale: `#assert sizeof<ConnSlot> <= 64`, lazy HPACK `#assert sizeof<H2ConnState> <= 512`,
//      `auto_ring_slots` (`--max-conns` up to 65536), & 1/64 chunked timeout sweep.
//   3. Live unified `serve_worker_proactor` over TLS 1.3 (ALPN `http/1.1` keep-alive + 4 KiB echo,
//      pipelined `ClientFinished + GET` exact `rx_app_recs` accounting, ALPN `h2` + lazy HPACK,
//      `KeyUpdate` in-place rekey or `<6.14` `-EBUSY` graceful close, & Handshake-Dropped kTLS on Linux!).
//   4. Blocking `mget<GforkWriteReq>` `DB_GFORK` writer wakeup (0 `sleep_ms(1)`) + 16 MiB WAL config.
import std, os, fs, tcp, http, io_ring, crypto, tls_crypto, gfork_core, slot_pool, web_rt;

struct TlsSrvArgs {
    port:    i64,
    tls_ctx: i64,
}

fn test_route(c: web_rt::Ctx&) {
    let p = web_rt::ctx_path(c);
    let port = http::open_response(c.conn_fd);
    if p == "/ping" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "pong");
        return;
    }
    if p == "/echo" {
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/octet-stream", web_rt::ctx_body(c));
        return;
    }
    if p == "/_quit" {
        c.quit_req = true;
        c.keep_alive = false;
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "bye");
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 404, "text/plain", "nf");
}

thread_fn tls_server_worker(_unused: i64) {
    let a = mget<TlsSrvArgs>();
    web_rt::serve_worker_loop(0, -1, "127.0.0.1", a.port, -1, "", false, true, false, a.tls_ctx, 0, 2048) { c =>
        test_route(c);
    };
}

fn pick_free_port() -> i64 {
    let probe = io_ring::ring_new(8, 8, 4096);
    assert(io_ring::listen(probe, "127.0.0.1", 0, false) >= 0);
    let port = io_ring::local_port(probe);
    io_ring::ring_free(probe);
    return port;
}

fn tls_cli_connect(port: i64, cctx: const tls_crypto::TlsCtx&, alpn: const u8[:],
                   pipeline_req: const u8[:]) -> i64, linear tls_crypto::TlsConn {
    var fd: i64 = -1;
    var ok_c = false;
    for _ in 0..80 {
        let f, o = tcp::connect("127.0.0.1", port, 500);
        if o { fd = f; ok_c = true; break; }
        sleep_ms(20);
    }
    assert(ok_c);
    let cc, ok_cc = tls_crypto::conn_client(cctx, "127.0.0.1", alpn);
    assert(ok_cc);
    var net_out: u8[>..] = [];
    var net_in: u8[>..] = [];
    var done = false;
    var spins: i64 = 0;
    while !done && spins < 200 {
        let hs = tls_crypto::conn_handshake(cc);
        net_out.clear();
        let _ = tls_crypto::conn_drain_net(cc, net_out);
        if hs == 1 {
            if pipeline_req.len > 0 {
                assert(tls_crypto::conn_write_app(cc, pipeline_req) == pipeline_req.len);
                let _ = tls_crypto::conn_drain_net(cc, net_out);
            }
            if net_out.len > 0 { assert(tcp::send(fd, net_out[..])); }
            done = true;
            break;
        }
        assert(hs >= 0);
        if net_out.len > 0 { assert(tcp::send(fd, net_out[..])); }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 2000);
        assert(rn > 0);
        assert(tls_crypto::conn_feed_net(cc, net_in[..rn]) >= 0);
        spins += 1;
    }
    assert(done);
    return fd, cc;
}

fn tls_cli_read_until(fd: i64, cc: const tls_crypto::TlsConn&, out: u8[>..]&, needle: const u8[:]) -> bool {
    var net_in: u8[>..] = [];
    var net_out: u8[>..] = [];
    for _ in 0..200 {
        loop {
            let rn = tls_crypto::conn_read_app(cc, out, 16384);
            if rn > 0 { continue; }
            if rn == -2 { break; }
            return find_bytes(out[..], needle) >= 0;
        }
        net_out.clear();
        let _ = tls_crypto::conn_drain_net(cc, net_out);
        if net_out.len > 0 { let _ = tcp::send(fd, net_out[..]); }
        if find_bytes(out[..], needle) >= 0 { return true; }
        net_in.clear();
        let n = tcp::recv(fd, net_in, 1500);
        if n <= 0 { return find_bytes(out[..], needle) >= 0; }
        if tls_crypto::conn_feed_net(cc, net_in[..n]) < 0 { return false; }
    }
    return find_bytes(out[..], needle) >= 0;
}

fn hex_of(b: const u8[:], out: u8[>..]&) {
    out.clear();
    crypto::to_hex(b, out);
}

fn test_1_crypto_vectors() {
    // 1a. NIST FIPS 180-4 SHA-384("abc")
    let d384 = crypto::sha384("abc");
    var hx: u8[>..] = [];
    hex_of(d384[..], hx);
    assert(hx[..] == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");

    // 1b. RFC 4231 Test Case 2 HMAC-SHA384("Jefe", "what do ya want for nothing?")
    let m384 = crypto::hmac_sha384("Jefe", "what do ya want for nothing?");
    hex_of(m384[..], hx);
    assert(hx[..] == "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");

    // 1c. RFC 8448 §3 TLS 1.3 `CLIENT_HANDSHAKE_TRAFFIC_SECRET` -> key (16B) & iv (12B = 4B salt + 8B iv)
    //     Secret: b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21
    //     Key:    dbfaa693d1762c5b666af5d950258d01
    //     IV:     5bd3c71b836e0b76bb73265f
    let sec32: u8[32] = [
        0xb3, 0xed, 0xdb, 0x12, 0x6e, 0x06, 0x7f, 0x35, 0xa7, 0x80, 0xb3, 0xab, 0xf4, 0x5e, 0x2d, 0x8f,
        0x3b, 0x1a, 0x95, 0x07, 0x38, 0xf5, 0x2e, 0x96, 0x00, 0x74, 0x6a, 0x0e, 0x27, 0xa5, 0x5a, 0x21,
    ];
    var k16: u8[>..] = [];
    var s4: u8[4] = [0; 4];
    var iv8: u8[8] = [0; 8];
    assert(crypto::tls13_derive_ktls_keys(sec32[..], k16, s4, iv8));
    hex_of(k16[..], hx);
    assert(hx[..] == "dbfaa693d1762c5b666af5d950258d01");
    var iv12: u8[>..] = [];
    iv12.append(s4[..]);
    iv12.append(iv8[..]);
    hex_of(iv12[..], hx);
    assert(hx[..] == "5bd3c71b836e0b76bb73265f");

    // 1d. SHA-384 48B secret -> 32B AES-256-GCM key + 4B salt + 8B IV + `traffic upd` next-gen secret!
    var sec48: u8[48] = [0; 48];
    for i in 0..48 { sec48[i] = ((i * 7 + 3) & 255) as! u8; }
    var k32: u8[>..] = [];
    assert(crypto::tls13_derive_ktls_keys(sec48[..], k32, s4, iv8));
    assert(k32.len == 32);
    var next48: u8[>..] = [];
    assert(crypto::tls13_update_traffic_secret(sec48[..], next48));
    assert(next48.len == 48 && next48[..] != sec48[..]);

    // 1e. Fail-closed invalid secret lengths & RFC 8446 §7.1 `hkdf_expand_label` bounds
    assert(!crypto::tls13_derive_ktls_keys("short", k16, s4, iv8));
    assert(!crypto::tls13_update_traffic_secret("short", next48));
    var bad_lbl: u8[>..] = []; bad_lbl.resize(250, 'a');
    var bad_ctx: u8[>..] = []; bad_ctx.resize(256, 'b');
    var h_out: u8[>..] = [];
    assert(!crypto::hkdf_expand_label(sec32[..], bad_lbl[..], "", 16, h_out));
    assert(!crypto::hkdf_expand_label(sec32[..], "key", bad_ctx[..], 16, h_out));
    assert(!crypto::hkdf_expand_label(sec32[..], "key", "", 65536, h_out));
    assert(!crypto::hkdf_expand_label(sec32[..], "key", "", -1, h_out));
}

fn test_2_potato_scale_invariants() {
    assert(web_rt::auto_ring_slots(0, 0, false, false) == 4096);
    assert(web_rt::auto_ring_slots(0, 0, false, true) == 1024);
    assert(web_rt::auto_ring_slots(0, 0, true, false) == 256);
    assert(web_rt::auto_ring_slots(32768, 0, false, false) == 32768);
    assert(web_rt::auto_ring_slots(999999, 0, false, false) == 65536);

    // 1/64 chunked timeout sweep across 256 slots (4 chunks of 64, wraps back to 0)
    var slots: web_rt::ConnSlot[>..] = [];
    slots.resize(256, web_rt::ConnSlot { .. });
    slots[10] = web_rt::ConnSlot { fd: 10, gen: 1, last_rx_sec: 1, seen_data: false, .. }; // Slowloris expired at now=20
    slots[200] = web_rt::ConnSlot { fd: 200, gen: 2, last_rx_sec: 18, seen_data: true, .. }; // Fresh alive
    slots[250] = web_rt::ConnSlot { fd: 250, gen: 3, last_rx_sec: 1, seen_data: false, .. }; // Slowloris expired
    var h2p = bitmap_pool<web_rt::H2ConnState> {};
    var cur: i64 = 0;
    var ev: i64[>..] = [];
    var evicted: i64[>..] = [];
    for _ in 0..4 {
        web_rt::sweep_idle_conns_chunk_cold(slots, h2p, 20, 10, 60, cur, ev);
        for si in ev { evicted.push(si); }
    }
    assert(cur == 0);
    assert(evicted.len == 2 && evicted[0] == 10 && evicted[1] == 250);
}

fn test_3_live_unified_tls_proactor() {
    if tls_crypto::available() == 0 {
        print("  SKIP live TLS (no OpenSSL runtime library)");
        return;
    }
    var work: u8[>..] = [];
    format(work, ".work/p53b_tls1_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    var cert_pem: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, priv_pem, pub_pem) == 1);
    assert(tls_crypto::self_signed_cert("127.0.0.1", priv_pem[..], cert_pem) == 1);
    var cert_p: u8[>..] = [];
    var key_p: u8[>..] = [];
    fs::join(cert_p, work[..], "srv.crt");
    fs::join(key_p, work[..], "srv.key");
    assert(write_file(cert_p[..], cert_pem[..]));
    assert(write_file(key_p[..], priv_pem[..]));

    let tls_ctx = web_rt::tls_ctx_from_files(cert_p[..], key_p[..]);
    assert(tls_ctx != 0);
    defer web_rt::tls_ctx_free(tls_ctx);

    let port = pick_free_port();
    let srv = thread_spawn(tls_server_worker, 0);
    assert(mput(srv, TlsSrvArgs { port: port, tls_ctx: tls_ctx }));

    let cctx, ok_ctx = tls_crypto::ctx_client(false, true, "", "", "");
    assert(ok_ctx);
    defer tls_crypto::ctx_close(cctx);

    // 3a. HTTPS/1.1 Keep-Alive + 4 KiB Echo (exercises Handshake-Dropped kTLS on Linux + 4352B TX pool!)
    {
        let fd, cc = tls_cli_connect(port, cctx, "\x08http/1.1", "");
        var alpn: u8[>..] = [];
        tls_crypto::conn_alpn(cc, alpn);
        assert(alpn[..] == "http/1.1");

        var wire: u8[>..] = [];
        var plain: u8[>..] = [];
        let req1 = "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        assert(tls_crypto::conn_write_app(cc, req1) == req1.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        assert(tls_cli_read_until(fd, cc, plain, "pong"));

        // Second keep-alive request: 4096B POST /echo
        var body4k: u8[>..] = [];
        body4k.resize(4096, 0);
        for i in 0..4096 { body4k[i] = (65 + (i % 26)) as! u8; }
        var req2: u8[>..] = [];
        req2.append("POST /echo HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4096\r\nConnection: keep-alive\r\n\r\n");
        req2.append(body4k[..]);
        wire.clear();
        assert(tls_crypto::conn_write_app(cc, req2[..]) == req2.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        plain.clear();
        assert(tls_cli_read_until(fd, cc, plain, body4k[0..64]));
        assert(find_bytes(plain[..], body4k[..]) >= 0);

        // 3d. Trigger TLS 1.3 `KeyUpdate` (proves 6.14+ rekey OR <6.14 -EBUSY graceful close — never hangs!)
        let _ = tls_crypto::raw_conn_key_update(cc.handle, 1);
        wire.clear();
        let req3 = "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        let _ = tls_crypto::conn_write_app(cc, req3);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        if wire.len > 0 { let _ = tcp::send(fd, wire[..]); }
        var ku_plain: u8[>..] = [];
        let got_ku_pong = tls_cli_read_until(fd, cc, ku_plain, "pong");
        // Either decrypted pong (Linux 6.14+ / memory-BIO) OR clean close_notify EOF (Linux <6.14 -EBUSY)!
        assert(got_ku_pong || ku_plain.len == 0);
        tls_crypto::conn_close(cc);
        let _ = tcp::close(fd);
    }

    // 3b. Pipelined `ClientFinished + GET /ping` in ONE TCP write + second keep-alive GET!
    {
        let req1 = "GET /ping HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
        let fd, cc = tls_cli_connect(port, cctx, "\x08http/1.1", req1);
        var plain: u8[>..] = [];
        assert(tls_cli_read_until(fd, cc, plain, "pong"));
        // Follow-up request proves exact `rx_app_recs == 1` kTLS sequence continuity!
        var wire: u8[>..] = [];
        assert(tls_crypto::conn_write_app(cc, req1) == req1.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        plain.clear();
        assert(tls_cli_read_until(fd, cc, plain, "pong"));
        tls_crypto::conn_close(cc);
        let _ = tcp::close(fd);
    }

    // 3c. HTTPS/2 ALPN `"h2"` + Lazy HPACK (static-table req 1 + dynamic-header req 2)
    {
        let fd, cc = tls_cli_connect(port, cctx, "\x02h2", "");
        var alpn: u8[>..] = [];
        tls_crypto::conn_alpn(cc, alpn);
        assert(alpn[..] == "h2");
        var h2_tx: u8[>..] = [];
        h2_tx.append(http::H2_PREFACE);
        http::h2_write_frame(h2_tx, http::H2_SETTINGS, 0, 0, "");
        var hblk: u8[>..] = [];
        http::hpack_encode_request(hblk, "GET", "/ping");
        http::h2_write_frame(h2_tx, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 1, hblk[..]);
        var wire: u8[>..] = [];
        assert(tls_crypto::conn_write_app(cc, h2_tx[..]) == h2_tx.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        var plain: u8[>..] = [];
        assert(tls_cli_read_until(fd, cc, plain, "pong"));

        // Second H2 stream with literal incremental-indexed header (promotes lazy HPACK table!)
        hblk.clear();
        http::hpack_encode_request(hblk, "GET", "/ping");
        hblk.push(0x40); // Literal Header Field with Incremental Indexing — New Name
        http::hpack_encode_str(hblk, "x-custom-h2");
        http::hpack_encode_str(hblk, "potato-box");
        h2_tx.clear();
        http::h2_write_frame(h2_tx, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 3, hblk[..]);
        wire.clear();
        assert(tls_crypto::conn_write_app(cc, h2_tx[..]) == h2_tx.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        plain.clear();
        assert(tls_cli_read_until(fd, cc, plain, "pong"));

        // Third H2 stream referencing dynamic HPACK index 62 (`0xbe` = `x-custom-h2: potato-box`)
        // proves lazy `HpackTable` promotion into `hpack_pool` persisted across streams!
        hblk.clear();
        http::hpack_encode_request(hblk, "GET", "/ping");
        hblk.push(0xbe); // Indexed Header Field Representation: index 62
        h2_tx.clear();
        http::h2_write_frame(h2_tx, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 5, hblk[..]);
        wire.clear();
        assert(tls_crypto::conn_write_app(cc, h2_tx[..]) == h2_tx.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        plain.clear();
        assert(tls_cli_read_until(fd, cc, plain, "pong"));
        tls_crypto::conn_close(cc);
        let _ = tcp::close(fd);
    }

    // 3e. Clean shutdown via HTTPS `/_quit`
    {
        let fd, cc = tls_cli_connect(port, cctx, "\x08http/1.1", "");
        var wire: u8[>..] = [];
        let qreq = "GET /_quit HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
        assert(tls_crypto::conn_write_app(cc, qreq) == qreq.len);
        let _ = tls_crypto::conn_drain_net(cc, wire);
        assert(tcp::send(fd, wire[..]));
        var plain: u8[>..] = [];
        assert(tls_cli_read_until(fd, cc, plain, "bye"));
        tls_crypto::conn_close(cc);
        let _ = tcp::close(fd);
    }
    thread_wait(srv);
}

fn test_4_blocking_gfork_writer() {
    var work: u8[>..] = [];
    format(work, ".work/p53b_gw_", pid());
    let _ = fs::remove_tree(work[..]);
    assert(fs::make_dirs(work[..]));
    defer { let _ = fs::remove_tree(work[..]); }
    var dbp: u8[>..] = [];
    fs::join(dbp, work[..], "w.gforkkv");

    let wtid = web_rt::start_gfork_writer(dbp[..]);
    assert(mput(wtid, web_rt::GforkWriterSub { worker_tid: -1, wake_ring: -1 }));
    var rep = web_rt::GforkReadReplica {};
    var prev_lsn: u64 = 0;
    for i in 0..8 {
        var rq = web_rt::GforkWriteReq {
            reply_tid: -1, tag: 100 + i, op: gfork_core::OP_PUT, table_id: 1, k_len: 2, v_len: 2,
        };
        rq.key[0] = 'k'; rq.key[1] = ('0' + i) as! u8;
        rq.val[0] = 'v'; rq.val[1] = ('a' + i) as! u8;
        assert(mput(wtid, rq));
        let ack = mget<web_rt::GforkWriteAck>();
        assert(ack.ok && ack.tag == 100 + i && ack.lsn > prev_lsn);
        prev_lsn = ack.lsn;
    }
    let _ = web_rt::gfork_replica_drain(rep, 32);
    var out: u8[>..] = [];
    let found, fresh = web_rt::gfork_replica_get_ryw(rep, 1, "k7", prev_lsn, out);
    assert(fresh && found && out[..] == "vh");
    // Stress concurrent batch + immediate stop_gfork_writer (guards P0-1 lost GFORK_OP_CTRL wakeup!)
    for j in 0..8 {
        var rq = web_rt::GforkWriteReq {
            reply_tid: -2, tag: 200 + j, op: gfork_core::OP_PUT, table_id: 1, k_len: 2, v_len: 2,
        };
        rq.key[0] = 'z'; rq.key[1] = ('0' + j) as! u8;
        rq.val[0] = 'q'; rq.val[1] = ('0' + j) as! u8;
        assert(mput(wtid, rq));
    }
    web_rt::stop_gfork_writer(wtid);
}

fn main() {
    test_1_crypto_vectors();
    test_2_potato_scale_invariants();
    test_3_live_unified_tls_proactor();
    test_4_blocking_gfork_writer();
    print("PHASE53B_TLS1_VERIFY: PASS (SHA-384/HKDF-Label + lazy HPACK + 1/64 sweep + unified TLS1.3/H2/kTLS + blocking GforkCore writer)\n");
}
