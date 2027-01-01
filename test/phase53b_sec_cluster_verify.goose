// Stage 53B (`53B-SEC-CLUSTER`): Unified Cross-Platform TLS 1.3 / mTLS-SPIFFE / Hot Reload,
// Zero-Trust VSR Peers, CT Auth, Multi-Tenant Isolation, Live `cert_admit`, & `GforkImmu` Audit Verification.
import std, os, fs, proc, sim, time, binary, blake3, base64, crypto, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_vsr, merkle_log, cert_admit, trace_ir, tcp, tls_crypto, oidc, ws, web_rt, test;

fn pick_free_port() -> i64 {
    let lfd, ok = tcp::listen("127.0.0.1", 0);
    assert(ok);
    let p = tcp::local_port(lfd);
    let _ = tcp::close(lfd);
    return p;
}

fn hex_encode_lower(src: const u8[:], out: u8[>..]&) {
    out.clear();
    let hex = "0123456789abcdef";
    for b in src {
        out.push(hex[((b >> 4) & 15) as i64]);
        out.push(hex[(b & 15) as i64]);
    }
}

fn drive_mem_tls_handshake(cli: const tls_crypto::TlsConn&, srv: const tls_crypto::TlsConn&) -> bool {
    var c2s: u8[>..] = [];
    var s2c: u8[>..] = [];
    var c_ok = false;
    var s_ok = false;
    for _ in 0..32 {
        if !c_ok {
            let hc = tls_crypto::conn_handshake(cli);
            if hc < 0 { return false; }
            if hc == 1 { c_ok = true; }
        }
        c2s.clear();
        let _ = tls_crypto::conn_drain_net(cli, c2s);
        if c2s.len > 0 && tls_crypto::conn_feed_net(srv, c2s[..]) < 0 { return false; }
        if !s_ok {
            let hs = tls_crypto::conn_handshake(srv);
            if hs < 0 { return false; }
            if hs == 1 { s_ok = true; }
        }
        s2c.clear();
        let _ = tls_crypto::conn_drain_net(srv, s2c);
        if s2c.len > 0 && tls_crypto::conn_feed_net(cli, s2c[..]) < 0 { return false; }
        if c_ok && s_ok { return true; }
    }
    return false;
}

fn tcp_tls_connect_and_hs(host: const u8[:], port: i64, ctx: const tls_crypto::TlsCtx&) -> i64, u64, bool {
    let fd, ok_f = tcp::connect(host, port, 3000);
    if !ok_f { return -1, 0, false; }
    let th = tls_crypto::raw_conn_new(ctx.handle, 0, host, "");
    if th == 0 { let _ = tcp::close(fd); return -1, 0, false; }
    var net_out: u8[>..] = [];
    var net_in: u8[>..] = [];
    for _ in 0..32 {
        let hs = tls_crypto::raw_handshake(th);
        net_out.clear();
        let _ = tls_crypto::raw_drain_net(th, net_out);
        if net_out.len > 0 && !tcp::send(fd, net_out[..], 3000) { break; }
        if hs == 1 { return fd, th, true; }
        if hs < 0 { break; }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 3000);
        if rn <= 0 || tls_crypto::raw_feed_net(th, net_in[..rn]) < 0 { break; }
    }
    tls_crypto::raw_conn_free(th);
    let _ = tcp::close(fd);
    return -1, 0, false;
}

fn tcp_tls_rpc(fd: i64, th: u64, req: const u8[:], st_out: u8&, rid_out: u32&, lsn_out: u64&, val_out: u8[>..]&) -> bool {
    val_out.clear();
    var off: i64 = 0;
    var enc: u8[>..] = [];
    while off < req.len {
        let w = tls_crypto::raw_write_app(th, req[off..]);
        let dn = tls_crypto::raw_drain_net(th, enc);
        if w <= 0 || dn < 0 { return false; }
        off += w;
    }
    if enc.len > 0 && !tcp::send(fd, enc[..], 3000) { return false; }
    var plain: u8[>..] = [];
    var net_in: u8[>..] = [];
    for _ in 0..64 {
        if plain.len >= gfork_wire::RESP_HDR_BYTES {
            let vl = binary::u32le(plain[..], 16) as i64;
            if plain.len >= gfork_wire::RESP_HDR_BYTES + vl {
                var pos: i64 = 0;
                return gfork_wire::decode_resp_val(plain[..], pos, st_out, rid_out, lsn_out, val_out);
            }
        }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 3000);
        if rn <= 0 || tls_crypto::raw_feed_net(th, net_in[..rn]) < 0 { return false; }
        loop {
            let got = tls_crypto::raw_read_app(th, plain, 16384);
            if got > 0 { continue; }
            if got == -2 { break; }
            return false;
        }
    }
    return false;
}

fn tcp_plain_rpc(fd: i64, req: const u8[:], st_out: u8&, rid_out: u32&, lsn_out: u64&, val_out: u8[>..]&) -> bool {
    val_out.clear();
    if !tcp::send(fd, req, 3000) { return false; }
    var rx: u8[>..] = [];
    var chunk: u8[>..] = [];
    for _ in 0..64 {
        if rx.len >= gfork_wire::RESP_HDR_BYTES {
            let vl = binary::u32le(rx[..], 16) as i64;
            if rx.len >= gfork_wire::RESP_HDR_BYTES + vl {
                var pos: i64 = 0;
                return gfork_wire::decode_resp_val(rx[..], pos, st_out, rid_out, lsn_out, val_out);
            }
        }
        chunk.clear();
        let rn = tcp::recv(fd, chunk, 3000);
        if rn <= 0 { return false; }
        rx.append(chunk[..rn]);
    }
    return false;
}

fn build_sealed_synth_elf(priv_pem: const u8[:], pub_pem: const u8[:], tmp_path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let txt: const u8[:] = "SYNTH_GFORK_TEXT_CODE_53B_SEC_CLUSTER_OK";
    let td = blake3::hash(txt);
    var td_hex: u8[>..] = [];
    cert_admit::cert_hex_encode(td[..], td_hex);
    let sl_hex = "1111111111111111111111111111111111111111111111111111111111111111";
    var init_json: u8[>..] = [];
    format(init_json, "{\"schema\":\"gfork.cert.v1\",\"verdict\":\"PASS\",\"mode\":\"full\",",
           "\"text_blake3\":\"", td_hex[..], "\",\"spec_lock_blake3\":\"", sl_hex,
           "\",\"hardened_spec_lock_blake3\":\"", sl_hex, "\",\"assumed_extern_fns\":[],",
           "\"trusted_fns\":[],\"comptime_tcb_fns\":[],\"partial_recursive_fns\":[],",
           "\"contracts_proved\":1,\"contracts_total\":1,\"laws_proved\":0,\"bce_elided\":0,\"surviving_traps\":0}");
    var raw: u8[>..] = [];
    // Reserve ample section capacity for sealed JSON payload.
    var padded: u8[>..] = [];
    padded.append(init_json[..]);
    while padded.len < 2048 { padded.push(' '); }
    cert_admit::build_synthetic_elf64_cert_bin(txt, padded[..], raw);
    // Patch payload length back to exact `init_json.len` while keeping `2048` section capacity.
    let moff = find_bytes(raw[..], cert_admit::CERT_MAGIC);
    if moff < 0 { return false; }
    binary::put_u32le(raw[..], moff + 12, init_json.len as! u32);
    if !write_file(tmp_path, raw[..]) { return false; }
    var serr: u8[>..] = [];
    if !cert_admit::seal_binary_cert(tmp_path, priv_pem, pub_pem, "", "", "", "", serr) { return false; }
    return read_file(tmp_path, out);
}

// ---- Test 1: mTLS SPIFFE SAN DER extraction, Cert SHA-256 & `oidc::viewer_from_mtls_spiffe` ----
fn test_mtls_spiffe_and_viewer(t: test::Suite&) {
    var ca_key: u8[>..] = []; var ca_pub: u8[>..] = []; var ca_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, ca_key, ca_pub) == 1);
    assert(tls_crypto::issue_cert("gfork-test-ca", "", 1, "", "", ca_key[..], ca_crt) == 1);

    var srv_key: u8[>..] = []; var srv_pub: u8[>..] = []; var srv_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, srv_key, srv_pub) == 1);
    assert(tls_crypto::issue_cert("127.0.0.1", "IP:127.0.0.1,URI:spiffe://acme.prod/svc/api", 0,
                                  ca_crt[..], ca_key[..], srv_key[..], srv_crt) == 1);

    var cli_key: u8[>..] = []; var cli_pub: u8[>..] = []; var cli_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, cli_key, cli_pub) == 1);
    assert(tls_crypto::issue_cert("billing", "URI:spiffe://acme.prod/svc/billing", 0,
                                  ca_crt[..], ca_key[..], cli_key[..], cli_crt) == 1);

    // CN-spoofed cert (puts `spiffe://...` in CN with NO SAN URI!): MUST NOT parse as SPIFFE!
    var spoof_key: u8[>..] = []; var spoof_pub: u8[>..] = []; var spoof_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, spoof_key, spoof_pub) == 1);
    assert(tls_crypto::issue_cert("spiffe://acme.prod/svc/admin", "", 0,
                                  ca_crt[..], ca_key[..], spoof_key[..], spoof_crt) == 1);

    // Duplicate URI SAN cert: MUST fail closed per SPIFFE spec!
    var dup_key: u8[>..] = []; var dup_pub: u8[>..] = []; var dup_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, dup_key, dup_pub) == 1);
    assert(tls_crypto::issue_cert("dup", "URI:spiffe://acme.prod/a,URI:spiffe://acme.prod/b", 0,
                                  ca_crt[..], ca_key[..], dup_key[..], dup_crt) == 1);

    let sctx, ok_s = tls_crypto::ctx_server(srv_crt[..], srv_key[..], ca_crt[..], true, true);
    let cctx, ok_c = tls_crypto::ctx_client(true, true, ca_crt[..], cli_crt[..], cli_key[..]);
    assert(ok_s && ok_c);
    let sconn, ok_sc = tls_crypto::conn_server(sctx);
    let cconn, ok_cc = tls_crypto::conn_client(cctx, "127.0.0.1", "");
    assert(ok_sc && ok_cc);
    assert(drive_mem_tls_handshake(cconn, sconn));

    var peer_uri: u8[>..] = [];
    var peer_sha: u8[>..] = [];
    let got_uri = tls_crypto::conn_peer_spiffe_uri(sconn, peer_uri);
    let got_sha = tls_crypto::conn_peer_cert_sha256(sconn, peer_sha);
    var srv_uri: u8[>..] = [];
    let got_suri = tls_crypto::conn_peer_spiffe_uri(cconn, srv_uri);
    test::check(t, "mtls_peer_spiffe_and_sha256",
                got_uri && peer_uri[..] == "spiffe://acme.prod/svc/billing" &&
                got_sha && peer_sha.len == 32 &&
                got_suri && srv_uri[..] == "spiffe://acme.prod/svc/api", "");

    // Map SPIFFE URI -> unforgeable `oidc::VerifiedViewer` (`acr == 3`)
    let v, ok_v = oidc::viewer_from_mtls_spiffe(peer_uri[..], "acme.prod", 4, time::wall_from_sec(2000000000));
    let _, bad_td = oidc::viewer_from_mtls_spiffe(peer_uri[..], "other.prod", 4, time::wall_from_sec(2000000000));
    let _, bad_dot = oidc::viewer_from_mtls_spiffe("spiffe://acme.prod/svc/../admin", "acme.prod", 4, time::wall_from_sec(2000000000));
    let _, bad_qry = oidc::viewer_from_mtls_spiffe("spiffe://acme.prod/svc/a?x=1", "acme.prod", 4, time::wall_from_sec(2000000000));
    test::check(t, "mtls_spiffe_to_verified_viewer",
                ok_v && oidc::viewer_sub(v) == "spiffe://acme.prod/svc/billing" &&
                oidc::viewer_org_id(v) == "acme.prod" && oidc::viewer_acr(v) == 3 &&
                oidc::viewer_tenant_id(v) != 0 && !bad_td && !bad_dot && !bad_qry, "");
    tls_crypto::conn_close(cconn);
    tls_crypto::conn_close(sconn);
    tls_crypto::ctx_close(cctx);

    // Negative: CN-spoofed cert has NO SAN URI -> `conn_peer_spiffe_uri` MUST return false!
    let cctx_sp, ok_csp = tls_crypto::ctx_client(true, true, ca_crt[..], spoof_crt[..], spoof_key[..]);
    assert(ok_csp);
    let sc2, ok_sc2 = tls_crypto::conn_server(sctx);
    let cc2, ok_cc2 = tls_crypto::conn_client(cctx_sp, "127.0.0.1", "");
    assert(ok_sc2 && ok_cc2 && drive_mem_tls_handshake(cc2, sc2));
    var sp_out: u8[>..] = [];
    test::check(t, "mtls_cn_spoof_rejected", !tls_crypto::conn_peer_spiffe_uri(sc2, sp_out), "");
    tls_crypto::conn_close(cc2);
    tls_crypto::conn_close(sc2);
    tls_crypto::ctx_close(cctx_sp);

    // Negative: Duplicate URI SAN MUST fail closed!
    let cctx_dp, ok_cdp = tls_crypto::ctx_client(true, true, ca_crt[..], dup_crt[..], dup_key[..]);
    assert(ok_cdp);
    let sc3, ok_sc3 = tls_crypto::conn_server(sctx);
    let cc3, ok_cc3 = tls_crypto::conn_client(cctx_dp, "127.0.0.1", "");
    assert(ok_sc3 && ok_cc3 && drive_mem_tls_handshake(cc3, sc3));
    var dp_out: u8[>..] = [];
    test::check(t, "mtls_dup_uri_san_rejected", !tls_crypto::conn_peer_spiffe_uri(sc3, dp_out), "");
    tls_crypto::conn_close(cc3);
    tls_crypto::conn_close(sc3);
    tls_crypto::ctx_close(cctx_dp);
    tls_crypto::ctx_close(sctx);
}

// ---- Test 2: `web_rt` Live mTLS SPIFFE Capture (Pre-kTLS!) + `TlsCertReloader` Hot Reload ----
struct WebMtlsArgs {
    port:      i64,
    cert_path: u8[],
    key_path:  u8[],
    ca_path:   u8[],
}

thread_fn web_mtls_worker(a: WebMtlsArgs) {
    web_rt::serve_worker_proactor<false>(0, -1, "127.0.0.1", a.port, -1, "", false, true, 0, 0, 0, 0,
                                         a.cert_path[..], a.key_path[..], a.ca_path[..]) { c =>
        if c.ws_opcode != 0 {
            let uri = web_rt::peer_spiffe_uri(c);
            var wmsg: u8[>..] = [];
            format(wmsg, "ws_spiffe=", uri);
            ws::write_frame(c.wbuf, ws::OP_TEXT, wmsg[..]);
        } else if web_rt::path(c) == "/ws" {
            let _ = web_rt::ws_upgrade_ctx(c, http::open_response(c.conn_fd), c.wbuf);
        } else if web_rt::path(c) == "/quit" {
            c.quit_req = true;
            web_rt::text(web_rt::open_res(c, http::open_response(c.conn_fd)), 200, "bye");
        } else {
            let uri = web_rt::peer_spiffe_uri(c);
            let sha, has_sha = web_rt::peer_cert_sha256(c);
            var body: u8[>..] = [];
            format(body, "spiffe=", uri, ";sha_len=", if has_sha { sha.len } else { 0 });
            web_rt::text(web_rt::open_res(c, http::open_response(c.conn_fd)), 200, body[..]);
        }
    };
}

fn send_ws_client_text(fd: i64, th: u64, msg: const u8[:]) -> bool {
    var frame: u8[>..] = [];
    frame.push(0x81);
    frame.push((0x80 | msg.len) as! u8);
    let m: u8[4] = [0x12, 0x34, 0x56, 0x78];
    frame.append(m[..]);
    for i in 0..msg.len { frame.push(msg[i] ^ m[i & 3]); }
    var enc: u8[>..] = [];
    if tls_crypto::raw_write_app(th, frame[..]) != frame.len { return false; }
    return tls_crypto::raw_drain_net(th, enc) > 0 && tcp::send(fd, enc[..], 3000);
}

fn test_web_rt_mtls_and_hot_reload(t: test::Suite&, tmp: const u8[:]) {
    var ca_key: u8[>..] = []; var ca_pub: u8[>..] = []; var ca_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, ca_key, ca_pub) == 1);
    assert(tls_crypto::issue_cert("web-ca", "", 1, "", "", ca_key[..], ca_crt) == 1);

    var s1_key: u8[>..] = []; var s1_pub: u8[>..] = []; var s1_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, s1_key, s1_pub) == 1);
    assert(tls_crypto::issue_cert("127.0.0.1", "IP:127.0.0.1", 0, ca_crt[..], ca_key[..], s1_key[..], s1_crt) == 1);

    var s2_key: u8[>..] = []; var s2_pub: u8[>..] = []; var s2_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, s2_key, s2_pub) == 1);
    assert(tls_crypto::issue_cert("127.0.0.1", "IP:127.0.0.1", 0, ca_crt[..], ca_key[..], s2_key[..], s2_crt) == 1);

    var c_key: u8[>..] = []; var c_pub: u8[>..] = []; var c_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, c_key, c_pub) == 1);
    assert(tls_crypto::issue_cert("web-cli", "URI:spiffe://acme.prod/svc/webcli", 0, ca_crt[..], ca_key[..], c_key[..], c_crt) == 1);
    var c2_key: u8[>..] = []; var c2_pub: u8[>..] = []; var c2_crt: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, c2_key, c2_pub) == 1);
    assert(tls_crypto::issue_cert("web-cli2", "URI:spiffe://acme.prod/svc/other", 0, ca_crt[..], ca_key[..], c2_key[..], c2_crt) == 1);

    let ca_p = str(tmp, "/web_ca.crt");
    let crt_p = str(tmp, "/web_srv.crt");
    let key_p = str(tmp, "/web_srv.key");
    assert(write_file(ca_p[..], ca_crt[..]) && write_file(crt_p[..], s1_crt[..]) && write_file(key_p[..], s1_key[..]));

    // 2a. `TlsCertReloader` fail-closed on bad cert + clean hot swap on rotated cert!
    var rel = web_rt::TlsCertReloader {};
    assert(web_rt::tls_reloader_init(rel, crt_p[..], key_p[..], ca_p[..], true));
    let ctx1 = rel.ctx_h;
    assert(ctx1 != 0 && !web_rt::tls_reloader_poll(rel));
    // Corrupt cert file -> force reload MUST fail closed & keep `ctx1`!
    assert(write_file(crt_p[..], "NOT_A_CERT"));
    let bad_rel = web_rt::tls_reloader_poll(rel, true);
    test::check(t, "tls_reloader_fail_closed_on_corrupt", !bad_rel && rel.ctx_h == ctx1 && rel.reload_count == 0, "");
    // Write rotated valid cert+key -> hot reload swaps `ctx_h`!
    assert(write_file(crt_p[..], s2_crt[..]) && write_file(key_p[..], s2_key[..]));
    let good_rel = web_rt::tls_reloader_poll(rel, true);
    test::check(t, "tls_reloader_hot_swap", good_rel && rel.ctx_h != 0 && rel.ctx_h != ctx1 && rel.reload_count == 1, "");
    web_rt::tls_reloader_close(rel);

    // 2b. Live `web_rt` mTLS server: verify SPIFFE URI & SHA-256 survive pre-kTLS capture!
    let port = pick_free_port();
    let tid = thread_spawn(web_mtls_worker, WebMtlsArgs {
        port: port, cert_path: copy(crt_p), key_path: copy(key_p), ca_path: copy(ca_p),
    });
    sleep_ms(120);
    let cctx, ok_cc = tls_crypto::ctx_client(true, true, ca_crt[..], c_crt[..], c_key[..]);
    assert(ok_cc);
    let fd, th, ok_hs = tcp_tls_connect_and_hs("127.0.0.1", port, cctx);
    assert(ok_hs);
    let req: const u8[:] = "GET /whoami HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n";
    var enc: u8[>..] = [];
    assert(tls_crypto::raw_write_app(th, req) == req.len);
    assert(tls_crypto::raw_drain_net(th, enc) > 0 && tcp::send(fd, enc[..], 3000));
    var plain: u8[>..] = [];
    var net_in: u8[>..] = [];
    for _ in 0..32 {
        if find(plain[..], "sha_len=32") >= 0 { break; }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 3000);
        if rn <= 0 { break; }
        assert(tls_crypto::raw_feed_net(th, net_in[..rn]) >= 0);
        loop {
            let g = tls_crypto::raw_read_app(th, plain, 4096);
            if g > 0 { continue; }
            break;
        }
    }
    test::check(t, "web_rt_mtls_spiffe_pre_ktls",
                find(plain[..], "spiffe=spiffe://acme.prod/svc/webcli;sha_len=32") >= 0, "");

    // 2c. WSS mTLS `peer_spiffe_uri` isolation across concurrent connections!
    let ws_up: const u8[:] = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    enc.clear();
    assert(tls_crypto::raw_write_app(th, ws_up) == ws_up.len);
    assert(tls_crypto::raw_drain_net(th, enc) > 0 && tcp::send(fd, enc[..], 3000));
    plain.clear();
    for _ in 0..32 {
        if find(plain[..], "101 Switching") >= 0 { break; }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 3000);
        if rn <= 0 { break; }
        assert(tls_crypto::raw_feed_net(th, net_in[..rn]) >= 0);
        loop { let g = tls_crypto::raw_read_app(th, plain, 4096); if g > 0 { continue; } break; }
    }
    let ok_ws_101 = find(plain[..], "101 Switching") >= 0;
    // Open second client (`svc/other`) to ensure `ctx.peer_spiffe` is re-bound per WS frame!
    let cctx2, ok_cc2 = tls_crypto::ctx_client(true, true, ca_crt[..], c2_crt[..], c2_key[..]);
    assert(ok_cc2);
    let fd2, th2, ok_hs2 = tcp_tls_connect_and_hs("127.0.0.1", port, cctx2);
    assert(ok_hs2);
    enc.clear();
    assert(tls_crypto::raw_write_app(th2, req) == req.len);
    assert(tls_crypto::raw_drain_net(th2, enc) > 0 && tcp::send(fd2, enc[..], 3000));
    var plain2: u8[>..] = [];
    for _ in 0..32 {
        if find(plain2[..], "svc/other") >= 0 { break; }
        net_in.clear();
        let rn = tcp::recv(fd2, net_in, 3000);
        if rn <= 0 { break; }
        assert(tls_crypto::raw_feed_net(th2, net_in[..rn]) >= 0);
        loop { let g = tls_crypto::raw_read_app(th2, plain2, 4096); if g > 0 { continue; } break; }
    }
    // Now send WS text frame on client 1 -> must still see `svc/webcli` (NOT `svc/other`)!
    assert(send_ws_client_text(fd, th, "ping"));
    plain.clear();
    for _ in 0..32 {
        if find(plain[..], "ws_spiffe=spiffe://acme.prod/svc/webcli") >= 0 { break; }
        net_in.clear();
        let rn = tcp::recv(fd, net_in, 3000);
        if rn <= 0 { break; }
        assert(tls_crypto::raw_feed_net(th, net_in[..rn]) >= 0);
        loop { let g = tls_crypto::raw_read_app(th, plain, 4096); if g > 0 { continue; } break; }
    }
    test::check(t, "web_rt_wss_mtls_spiffe_isolated",
                ok_ws_101 && find(plain2[..], "svc/other") >= 0 &&
                find(plain[..], "ws_spiffe=spiffe://acme.prod/svc/webcli") >= 0, "");
    // Clean shutdown via `/quit` on client 2
    let qreq: const u8[:] = "GET /quit HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    enc.clear();
    let _ = tls_crypto::raw_write_app(th2, qreq);
    let _ = tls_crypto::raw_drain_net(th2, enc);
    let _ = tcp::send(fd2, enc[..], 3000);
    net_in.clear();
    let _ = tcp::recv(fd2, net_in, 1000);
    tls_crypto::raw_conn_free(th2);
    let _ = tcp::close(fd2);
    tls_crypto::ctx_close(cctx2);
    tls_crypto::raw_conn_free(th);
    let _ = tcp::close(fd);
    tls_crypto::ctx_close(cctx);
    thread_wait(tid);
}

// ---- Test 3: `gfork_wire` CT Auth, `--multi-tenant` Isolation & `OP_WAL_TAIL` Filtering + `from_id` Binding ----
fn test_wire_ct_auth_multitenant_and_vsr_binding(t: test::Suite&) {
    var s = sim::Sim {}; sim::init_seed(s, 7, 1000);
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 8192);
    let kcfg = gfork_kv::KvConfig { n_shards: 1, durability: gfork_kv::Durability.QuorumSync, ordered: true, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    // 3a. Binary `OP_AUTH` + RESP `AUTH` via `crypto::ct_eq`
    var wsc = gfork_wire::WireScratch { .. };
    wsc.auth_token.append("topsecret_53b");
    var rx: u8[>..] = []; var tx: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_AUTH, 1, "topsecret_53X", "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    var p: i64 = 0; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0; var bv: u8[>..] = [];
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    test::check(t, "wire_ct_auth_bad_rejected", st == gfork_wire::ST_ERR && !wsc.authed, "");

    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_AUTH, 2, "topsecret_53b", "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    test::check(t, "wire_ct_auth_good_accepted", st == gfork_wire::ST_OK && wsc.authed, "");

    var rsc = gfork_wire::RespScratch { .. };
    rsc.auth_token.append("topsecret_53b");
    var rver: i64 = 3;
    tx.clear();
    let _, _ = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, s, "*2\r\n$4\r\nAUTH\r\n$5\r\nwrong\r\n", rver, 1000, tx, rsc);
    let bad_resp_auth = find(tx[..], "-WRONGPASS") >= 0 && !rsc.authed;
    tx.clear();
    let _, _ = gfork_wire::dispatch_resp_pipeline_ver_with(kv, core, dev, s, "*3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$13\r\ntopsecret_53b\r\n", rver, 1000, tx, rsc);
    test::check(t, "resp_ct_auth_user_pass", bad_resp_auth && find(tx[..], "+OK\r\n") >= 0 && rsc.authed, "");

    // 3b. `--multi-tenant` isolation + `bound_tenant_id` + tenant-filtered `OP_WAL_TAIL`
    wsc.multi_tenant = true;
    wsc.is_peer = false;
    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_SET, 10, "k1", "unscoped", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    test::check(t, "mt_unscoped_rejected", st == gfork_wire::ST_ERR && bv[..] == "TENANT_REQUIRED", "");

    let ext1 = gfork_wire::WireExtHdr { tenant_id: 1, .. };
    let ext2 = gfork_wire::WireExtHdr { tenant_id: 2, .. };
    rx.clear(); tx.clear();
    gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 11, ext1, "acct", "TENANT_ONE_SECRET", rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 12, ext2, "acct", "TENANT_TWO_SECRET", rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 13, ext1, "acct", "", rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 14, ext2, "acct", "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0;
    var s1: u8 = 0; var s2: u8 = 0; var g1: u8 = 0; var g2: u8 = 0;
    var v1: u8[>..] = []; var v2: u8[>..] = [];
    assert(gfork_wire::decode_resp_val(tx[..], p, s1, rid, lsn, bv));
    assert(gfork_wire::decode_resp_val(tx[..], p, s2, rid, lsn, bv));
    assert(gfork_wire::decode_resp_val(tx[..], p, g1, rid, lsn, v1));
    assert(gfork_wire::decode_resp_val(tx[..], p, g2, rid, lsn, v2));
    test::check(t, "mt_key_prefix_isolation",
                s1 == gfork_wire::ST_OK && s2 == gfork_wire::ST_OK &&
                g1 == gfork_wire::ST_OK && v1[..] == "TENANT_ONE_SECRET" &&
                g2 == gfork_wire::ST_OK && v2[..] == "TENANT_TWO_SECRET", "");

    // Bound tenant mismatch rejected
    wsc.bound_tenant_id = 1;
    rx.clear(); tx.clear();
    gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 15, ext2, "acct", "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    test::check(t, "mt_bound_tenant_mismatch", st == gfork_wire::ST_ERR && bv[..] == "TENANT_MISMATCH", "");

    // Tenant-filtered `OP_WAL_TAIL` NEVER leaks Tenant 2 WAL bytes to Tenant 1 AND advances `cur`!
    // Also exercise `OP_SCATTER_OP`, `OP_BIT_OP`, `OP_DOC_*`, `OP_GRAPH_*`, `OP_SEARCH_*`, `OP_STREAM_*`, `OP_WATCH_FROM`!
    wsc.bound_tenant_id = 0;
    rx.clear(); tx.clear();
    // OP_STREAM_PUB on tenant 1 & tenant 2 (tuple-tagged `0x04` subspace!)
    gfork_wire::encode_req_ext(gfork_wire::OP_STREAM_PUB, 0, 20, ext1, "events", "T1_STREAM_PAY", rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_STREAM_PUB, 0, 21, ext2, "events", "T2_STREAM_PAY", rx);
    // OP_BIT_SET + OP_BIT_OP isolation
    var b5: u8[5] = [0; 5]; binary::put_u32le(b5[..], 0, 7); b5[4] = 1;
    gfork_wire::encode_req_ext(gfork_wire::OP_BIT_SET, 0, 22, ext1, "bmA", b5[..], rx);
    binary::put_u32le(b5[..], 0, 9);
    gfork_wire::encode_req_ext(gfork_wire::OP_BIT_SET, 0, 23, ext2, "bmB", b5[..], rx);
    var bop_v: u8[>..] = []; bop_v.push(0); binary::write_u32le(bop_v, 3); bop_v.append("bmA"); bop_v.append("bmB");
    gfork_wire::encode_req_ext(gfork_wire::OP_BIT_OP, 0, 24, ext1, "bmOut", bop_v[..], rx);
    // OP_DOC_PUT / GET isolation
    gfork_wire::encode_req_ext(gfork_wire::OP_DOC_PUT, 0, 25, ext1, "doc1", "{\"t\":1}", rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_DOC_GET, 0, 26, ext2, "doc1", "", rx);
    // OP_GRAPH_EDGE / NEIGHBORS isolation
    var g9: u8[9] = [0; 9]; binary::put_u32le(g9[..], 0, 1); binary::put_u32le(g9[..], 4, 2); g9[8] = 1;
    gfork_wire::encode_req_ext(gfork_wire::OP_GRAPH_EDGE, 0, 27, ext1, "g1", g9[..], rx);
    var g4: u8[4] = [0; 4]; binary::put_u32le(g4[..], 0, 1);
    gfork_wire::encode_req_ext(gfork_wire::OP_GRAPH_NEIGHBORS, 0, 28, ext2, "g1", g4[..], rx);
    // OP_SEARCH_INDEX / QUERY isolation
    var si_v: u8[>..] = []; binary::write_u32le(si_v, 42); si_v.append("phoenix secret");
    gfork_wire::encode_req_ext(gfork_wire::OP_SEARCH_INDEX, 0, 29, ext1, "idx", si_v[..], rx);
    gfork_wire::encode_req_ext(gfork_wire::OP_SEARCH_QUERY, 0, 30, ext2, "idx", "phoenix", rx);
    // OP_SCATTER_OP SCAN strips 19B tenant prefix and never leaks Tenant 2!
    var sc5: u8[5] = [0; 5]; sc5[0] = 2; binary::put_u32le(sc5[..], 1, 16);
    gfork_wire::encode_req_ext(gfork_wire::OP_SCATTER_OP, 0, 31, ext1, "acct", sc5[..], rx);
    // OP_WATCH_FROM rejected for non-peer multi-tenant client!
    let w16: u8[16] = [0; 16];
    gfork_wire::encode_req_ext(gfork_wire::OP_WATCH_FROM, 0, 32, ext1, w16[..], "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 20
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 21
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 22
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 23
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 24 OP_BIT_OP: card MUST be 1 (only bit 7, NOT T2's bit 9!)
    let mt_bitop_ok = st == gfork_wire::ST_OK && bv.len == 8 && binary::u64le(bv[..], 0) == 1;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 25
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 26 DOC_GET T2 -> NOT_FOUND
    let mt_doc_ok = st == gfork_wire::ST_NOT_FOUND;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 27
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 28 GRAPH T2 -> 0 neighbors
    let mt_graph_ok = st == gfork_wire::ST_OK && bv.len == 0;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv) && st == gfork_wire::ST_OK); // 29
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 30 SEARCH T2 -> 0 hits
    let mt_search_ok = st == gfork_wire::ST_OK && bv.len == 0;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 31 SCATTER SCAN T1 -> key == "acct" (stripped!)
    let mt_scatter_ok = st == gfork_wire::ST_OK && bv.len >= 12 &&
                        binary::u32le(bv[..], 0) == 1 && binary::u32le(bv[..], 4) == 4 &&
                        bv[8..12] == "acct" && find(bv[..], "TENANT_TWO") < 0;
    assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv)); // 32 WATCH_FROM -> TENANT_UNSUPPORTED
    let mt_watch_rej = st == gfork_wire::ST_ERR && bv[..] == "TENANT_UNSUPPORTED";
    test::check(t, "mt_subsystems_scatter_bit_doc_graph_search_watch",
                mt_bitop_ok && mt_doc_ok && mt_graph_ok && mt_search_ok && mt_scatter_ok && mt_watch_rej, "");

    wsc.bound_tenant_id = 1;
    var wt_key: u8[24] = [0; 24];
    binary::put_u64le(wt_key[..], 0, core.wal_archive_base_lsn);
    binary::put_u64le(wt_key[..], 8, 0);
    binary::put_u64le(wt_key[..], 16, core.wal_archive_base_lsn);
    rx.clear(); tx.clear();
    gfork_wire::encode_req_ext(gfork_wire::OP_WAL_TAIL, 0, 16, ext1, wt_key[..], "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    let t1_has_own = find(bv[..], "TENANT_ONE_SECRET") >= 0 && find(bv[..], "T1_STREAM_PAY") >= 0;
    let t1_no_leak = find(bv[..], "TENANT_TWO_SECRET") < 0 && find(bv[..], "T2_STREAM_PAY") < 0;
    let next_wal_pos = if bv.len >= 16 { binary::u64le(bv[..], 8) } else { 0 };
    // Second tail from `next_wal_pos` MUST advance cleanly with 0 duplicate frames (16B header only)!
    binary::put_u64le(wt_key[..], 8, next_wal_pos);
    rx.clear(); tx.clear();
    gfork_wire::encode_req_ext(gfork_wire::OP_WAL_TAIL, 0, 17, ext1, wt_key[..], "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, rx[..], tx, wsc);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    let wal_advances = st == gfork_wire::ST_OK && next_wal_pos > 0 && bv.len == 16;
    test::check(t, "mt_wal_tail_tenant_isolated_and_cursor_advances",
                t1_has_own && t1_no_leak && wal_advances, "");

    // 3c. `VsrMsg.from_id` binding rejects spoofed sender ID (`auth_peer_id = 1` vs `vm.from_id = 0`)!
    var rep = gfork_vsr::VsrReplica {};
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    var vnet = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(vnet, 3);
    var tr = trace_ir::TraceLog { enabled: false };
    gfork_vsr::replica_init_durable(rep, 2, 3, 2, false, false, 0, time::mono_from_ns(1000));
    let spoof_msg = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare, from_id: 0, to_id: 2, view: 0, op_no: 1, ..
    };
    var enc_vm: u8[>..] = [];
    assert(gfork_vsr::encode_vsr_msg(spoof_msg, "k", "v", enc_vm));
    tx.clear();
    let _, _ = gfork_wire::dispatch_vsr_cluster_req(rep, core, dev, mlog, vnet, s, tr, time::mono_from_ns(2000),
                                                    gfork_wire::OP_VSR_MSG, 99, "", enc_vm[..], tx, 1);
    p = 0; assert(gfork_wire::decode_resp_val(tx[..], p, st, rid, lsn, bv));
    test::check(t, "vsr_from_id_spoof_rejected",
                st == gfork_wire::ST_ERR && bv[..] == "PEER_ID_MISMATCH" && rep.state.op_no == 0, "");
}

// ---- Test 4: `GforkImmu` (`merkle_log`) Security Audit Events + Ed25519 SignedCheckpoint ----
fn test_gfork_immu_sec_audit_stream(t: test::Suite&) {
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    let ah = merkle_log::sec_audit_actor_hash("spiffe://acme.prod/node/1");
    assert(merkle_log::append_sec_audit_event(mlog, merkle_log::SecAuditKind.AuthFail, ah, 1, 101, 1700000001));
    assert(merkle_log::append_sec_audit_event(mlog, merkle_log::SecAuditKind.Revoke, ah, 1, 102, 1700000002));
    assert(merkle_log::append_sec_audit_event(mlog, merkle_log::SecAuditKind.BreakGlass, ah, 1, 103, 1700000003));
    assert(merkle_log::append_sec_audit_event(mlog, merkle_log::SecAuditKind.KeyRotate, ah, 0, 104, 1700000004));
    assert(merkle_log::append_sec_audit_event(mlog, merkle_log::SecAuditKind.CertAdmitFail, ah, 0, 105, 1700000005));
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    let verifier = tls_crypto::ed25519_verifier_of(signer);
    let cp = merkle_log::make_checkpoint(mlog, signer, 1);
    let ok_v = merkle_log::verify_checkpoint(verifier, cp);
    tls_crypto::ed25519_signer_zeroize(signer);
    test::check(t, "gfork_immu_sec_audit_5_events_signed",
                ok_v && mlog.last_lsn == 5 && mlog.tail.len == 5 && cp.lsn == 5, "");
}

// ---- Test 5: Live OS `gfork_node` (Fail-Closed 0.0.0.0, Env/File Token, CI Bearer, `OP_PEER_ADMIT`, 3-Node mTLS VSR!) ----
fn test_live_gfork_node_zero_trust_e2e(t: test::Suite&, gbin: const u8[:], tmp: const u8[:]) {
    let node_bin = str(tmp, "/gfork_node", if TARGET_OS == "windows" { ".exe" } else { "" });
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let _ = delete_file(node_bin[..]);
    let av_b: (const u8[:])[] = [gbin, "build", "-O1", "--no-z3", "bench/gfork_kv/gfork_node.goose", "-o", node_bin[..]];
    let rc_b = proc::run_args(av_b[..], bo, be, "", "", 180000);
    if rc_b != 0 { print("gfork_node build failed: ", bo[..], be[..], "\n"); }
    assert(rc_b == 0);

    // 5a. Fail-closed non-loopback `0.0.0.0` bind without TLS + auth & malformed `--peer-pin` rejection!
    let bad_p = str(pick_free_port());
    bo.clear(); be.clear();
    let av_fc: (const u8[:])[] = [node_bin[..], "--host", "0.0.0.0", "--port", bad_p[..]];
    let rc_fc = proc::run_args(av_fc[..], bo, be, "", "", 15000);
    bo.clear(); be.clear();
    let av_badpin: (const u8[:])[] = [node_bin[..], "--port", bad_p[..], "--peer-pin", "1=not_64_hex"];
    let rc_badpin = proc::run_args(av_badpin[..], bo, be, "", "", 15000);
    test::check(t, "node_fail_closed_0_0_0_0_and_bad_peer_pin",
                rc_fc == 2 && rc_badpin != 0, "");

    // 5a2. Env-var `GFORK_AUTH_TOKEN` + `GFORK_PEER_TOKEN` loading + `--workers 2 --multi-tenant` forwarding!
    let p_env = pick_free_port();
    let p_env_s = str(p_env);
    var env_blk: u8[>..] = [];
    env_blk.append("GFORK_AUTH_TOKEN=env_cli_tok_53b"); env_blk.push(0);
    env_blk.append("GFORK_PEER_TOKEN=env_peer_tok_53b"); env_blk.push(0);
    let av_env: (const u8[:])[] = [node_bin[..], "--port", p_env_s[..], "--workers", "2", "--multi-tenant"];
    let n_env, ok_ne = proc::spawn(av_env[..], "", env_blk[..]);
    assert(ok_ne);
    var eline: u8[>..] = [];
    assert(proc::read_line(n_env, eline) && find(eline[..], "READY") >= 0);
    let efd, ok_ef = tcp::connect("127.0.0.1", p_env, 3000);
    assert(ok_ef);
    var erq: u8[>..] = []; var est: u8 = 0; var erid: u32 = 0; var elsn: u64 = 0; var ebv: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_AUTH, 1, "env_cli_tok_53b", "", erq);
    let env_auth_ok = tcp_plain_rpc(efd, erq[..], est, erid, elsn, ebv) && est == gfork_wire::ST_OK;
    erq.clear(); gfork_wire::encode_req(gfork_wire::OP_SET, 2, "k", "v", erq);
    let w2_mt_ok = tcp_plain_rpc(efd, erq[..], est, erid, elsn, ebv) &&
                   est == gfork_wire::ST_ERR && ebv[..] == "TENANT_REQUIRED";
    erq.clear(); gfork_wire::encode_req(gfork_wire::OP_WAL_PUSH, 3, "", "x", erq);
    let w2_peer_blk = tcp_plain_rpc(efd, erq[..], est, erid, elsn, ebv) &&
                      est == gfork_wire::ST_ERR && ebv[..] == "PEER_AUTH_REQUIRED";
    let _ = tcp::close(efd);
    let _ = proc::kill(n_env);
    test::check(t, "node_env_tokens_and_workers2_multitenant", env_auth_ok && w2_mt_ok && w2_peer_blk, "");

    // 5b. `--auth-token-file` + `--peer-token-file` + `--admit-pub-key` + `--multi-tenant` + CI `/metrics` Bearer!
    var admit_priv: u8[>..] = []; var admit_pub: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, admit_priv, admit_pub) == 1);
    let admit_pub_p = str(tmp, "/admit.pub.pem");
    assert(write_file(admit_pub_p[..], admit_pub[..]));
    var good_bin: u8[>..] = [];
    let synth_p = str(tmp, "/synth_peer.elf");
    assert(build_sealed_synth_elf(admit_priv[..], admit_pub[..], synth_p[..], good_bin));
    var bad_bin: u8[>..] = [];
    bad_bin.append(good_bin[..]);
    bad_bin[70] = bad_bin[70] ^ 0xFF; // 1-bit `.text` tamper!

    let auth_f = str(tmp, "/auth.tok");
    let peer_f = str(tmp, "/peer.tok");
    assert(write_file(auth_f[..], "cli_secret_tok_99\n"));
    assert(write_file(peer_f[..], "peer_secret_tok_77\r\n"));

    let p_sec = pick_free_port();
    let p_sec_s = str(p_sec);
    let av_sec: (const u8[:])[] = [
        node_bin[..], "--port", p_sec_s[..], "--auth-token-file", auth_f[..],
        "--peer-token-file", peer_f[..], "--admit-pub-key", admit_pub_p[..], "--multi-tenant",
    ];
    let n_sec, ok_ns = proc::spawn(av_sec[..]);
    assert(ok_ns);
    var rline: u8[>..] = [];
    assert(proc::read_line(n_sec, rline) && find(rline[..], "READY") >= 0);

    // Case-insensitive `/metrics` Bearer (lowercase `authorization: bearer ...`) -> 200 OK; duplicate header -> 401!
    let mfd1, ok_m1 = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_m1);
    let h_ci: const u8[:] = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nauthorization: bearer cli_secret_tok_99\r\n\r\n";
    assert(tcp::send(mfd1, h_ci, 3000));
    var mresp1: u8[>..] = [];
    let _ = tcp::recv(mfd1, mresp1, 3000);
    let _ = tcp::close(mfd1);

    let mfd2, ok_m2 = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_m2);
    let h_dup: const u8[:] = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer cli_secret_tok_99\r\nauthorization: bearer bogus\r\n\r\n";
    assert(tcp::send(mfd2, h_dup, 3000));
    var mresp2: u8[>..] = [];
    let _ = tcp::recv(mfd2, mresp2, 3000);
    let _ = tcp::close(mfd2);
    // Bare-LF smuggling & space-before-colon smuggling MUST return 401!
    let mfd_lf, ok_mlf = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_mlf);
    let h_lf: const u8[:] = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\nAuthorization: Bearer cli_secret_tok_99\r\n\r\n";
    assert(tcp::send(mfd_lf, h_lf, 3000));
    var mresp_lf: u8[>..] = [];
    let _ = tcp::recv(mfd_lf, mresp_lf, 3000);
    let _ = tcp::close(mfd_lf);
    let mfd_sp, ok_msp = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_msp);
    let h_sp: const u8[:] = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization : Bearer cli_secret_tok_99\r\n\r\n";
    assert(tcp::send(mfd_sp, h_sp, 3000));
    var mresp_sp: u8[>..] = [];
    let _ = tcp::recv(mfd_sp, mresp_sp, 3000);
    let _ = tcp::close(mfd_sp);
    let mfd_rlf, ok_mrlf = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_mrlf);
    let h_rlf: const u8[:] = "GET /metrics HTTP/1.1\nAuthorization: Bearer evil\r\nAuthorization: Bearer cli_secret_tok_99\r\n\r\n";
    assert(tcp::send(mfd_rlf, h_rlf, 3000));
    var mresp_rlf: u8[>..] = [];
    let _ = tcp::recv(mfd_rlf, mresp_rlf, 3000);
    let _ = tcp::close(mfd_rlf);
    test::check(t, "node_http_bearer_ci_dup_lf_sp_strict",
                find(mresp1[..], "200 OK") >= 0 && find(mresp1[..], "gfork_sec_audit_lsn") >= 0 &&
                find(mresp2[..], "401 Unauthorized") >= 0 &&
                find(mresp_lf[..], "401 Unauthorized") >= 0 &&
                find(mresp_sp[..], "401 Unauthorized") >= 0 &&
                find(mresp_rlf[..], "401 Unauthorized") >= 0, "");

    // Client authenticated with `auth_token` CANNOT run `OP_WAL_PUSH` (separate client vs peer identity!)
    let cfd, ok_cf = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_cf);
    var rq: u8[>..] = []; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0; var bv: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_AUTH, 1, "cli_secret_tok_99", "", rq);
    assert(tcp_plain_rpc(cfd, rq[..], st, rid, lsn, bv) && st == gfork_wire::ST_OK);
    rq.clear();
    gfork_wire::encode_req(gfork_wire::OP_WAL_PUSH, 2, "", "fake_wal", rq);
    assert(tcp_plain_rpc(cfd, rq[..], st, rid, lsn, bv));
    let cli_blocked = st == gfork_wire::ST_ERR && bv[..] == "PEER_AUTH_REQUIRED";
    // Multi-tenant over live TCP: missing ext rejected; tenant 1 vs 2 isolated
    rq.clear();
    gfork_wire::encode_req(gfork_wire::OP_SET, 3, "k", "v", rq);
    assert(tcp_plain_rpc(cfd, rq[..], st, rid, lsn, bv));
    let live_mt_req = st == gfork_wire::ST_ERR && bv[..] == "TENANT_REQUIRED";
    let e1 = gfork_wire::WireExtHdr { tenant_id: 11, .. };
    let e2 = gfork_wire::WireExtHdr { tenant_id: 22, .. };
    rq.clear(); gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 4, e1, "k", "v11", rq);
    assert(tcp_plain_rpc(cfd, rq[..], st, rid, lsn, bv) && st == gfork_wire::ST_OK);
    rq.clear(); gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 5, e2, "k", "", rq);
    assert(tcp_plain_rpc(cfd, rq[..], st, rid, lsn, bv));
    let live_mt_iso = st == gfork_wire::ST_NOT_FOUND;
    let _ = tcp::close(cfd);
    test::check(t, "node_client_vs_peer_and_live_mt", cli_blocked && live_mt_req && live_mt_iso, "");

    // Peer authenticated with `peer_token`: must pass live `OP_PEER_ADMIT` (`cert_admit::vsr_admit_node_join`)!
    let pfd, ok_pf = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_pf);
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_AUTH, 10, "peer_secret_tok_77", "", rq);
    assert(tcp_plain_rpc(pfd, rq[..], st, rid, lsn, bv) && st == gfork_wire::ST_OK);
    // Before admit -> `CERT_ADMIT_REQUIRED`
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_WAL_PUSH, 11, "", "x", rq);
    assert(tcp_plain_rpc(pfd, rq[..], st, rid, lsn, bv));
    let pre_admit_blk = st == gfork_wire::ST_ERR && bv[..] == "CERT_ADMIT_REQUIRED";
    // Tampered `.text` binary -> `CERT_ADMIT_DENIED`
    var k4: u8[4] = [0; 4]; binary::put_u32le(k4[..], 0, 1);
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_PEER_ADMIT, 12, k4[..], bad_bin[..], rq);
    assert(tcp_plain_rpc(pfd, rq[..], st, rid, lsn, bv));
    let bad_admit_rej = st == gfork_wire::ST_ERR && bv[..] == "CERT_ADMIT_DENIED";
    // Valid Ed25519-sealed binary -> `ST_OK "ADMITTED"`
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_PEER_ADMIT, 13, k4[..], good_bin[..], rq);
    assert(tcp_plain_rpc(pfd, rq[..], st, rid, lsn, bv));
    let good_admit_ok = st == gfork_wire::ST_OK && bv[..] == "ADMITTED";
    let _ = tcp::close(pfd);
    test::check(t, "node_live_cert_admit_peer_join", pre_admit_blk && bad_admit_rej && good_admit_ok, "");

    // Verify audit events were recorded in `/metrics`!
    let mfd3, ok_m3 = tcp::connect("127.0.0.1", p_sec, 3000);
    assert(ok_m3 && tcp::send(mfd3, h_ci, 3000));
    var mresp3: u8[>..] = [];
    let _ = tcp::recv(mfd3, mresp3, 3000);
    let _ = tcp::close(mfd3);
    test::check(t, "node_audit_events_recorded",
                find(mresp3[..], "gfork_sec_audit_lsn 0") < 0 && find(mresp3[..], "gfork_sec_audit_lsn ") >= 0, "");
    let _ = proc::kill(n_sec);

    // 5c. Live 3-Node mTLS SPIFFE VSR Cluster (`PeerPool` mTLS + `--peer-pin` + `from_id` binding)!
    var ca_k: u8[>..] = []; var ca_p: u8[>..] = []; var ca_c: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, ca_k, ca_p) == 1);
    assert(tls_crypto::issue_cert("vsr-ca", "", 1, "", "", ca_k[..], ca_c) == 1);
    let ca_file = str(tmp, "/vsr_ca.crt");
    assert(write_file(ca_file[..], ca_c[..]));

    var c0_crt: u8[>..] = []; var c0_key: u8[>..] = [];
    var c1_crt: u8[>..] = []; var c1_key: u8[>..] = [];
    var c2_crt: u8[>..] = []; var c2_key: u8[>..] = [];
    var pub_tmp: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, c0_key, pub_tmp) == 1);
    assert(tls_crypto::issue_cert("node0", "IP:127.0.0.1,URI:spiffe://gfork.cluster/node/0", 0, ca_c[..], ca_k[..], c0_key[..], c0_crt) == 1);
    pub_tmp.clear();
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, c1_key, pub_tmp) == 1);
    assert(tls_crypto::issue_cert("node1", "IP:127.0.0.1,URI:spiffe://gfork.cluster/node/1", 0, ca_c[..], ca_k[..], c1_key[..], c1_crt) == 1);
    pub_tmp.clear();
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, c2_key, pub_tmp) == 1);
    assert(tls_crypto::issue_cert("node2", "IP:127.0.0.1,URI:spiffe://gfork.cluster/node/2", 0, ca_c[..], ca_k[..], c2_key[..], c2_crt) == 1);

    var app_k: u8[>..] = []; var app_c: u8[>..] = [];
    pub_tmp.clear();
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, app_k, pub_tmp) == 1);
    assert(tls_crypto::issue_cert("kv-client", "URI:spiffe://gfork.cluster/client/app", 0, ca_c[..], ca_k[..], app_k[..], app_c) == 1);

    let f_c0 = str(tmp, "/n0.crt"); let f_k0 = str(tmp, "/n0.key");
    let f_c1 = str(tmp, "/n1.crt"); let f_k1 = str(tmp, "/n1.key");
    let f_c2 = str(tmp, "/n2.crt"); let f_k2 = str(tmp, "/n2.key");
    assert(write_file(f_c0[..], c0_crt[..]) && write_file(f_k0[..], c0_key[..]));
    assert(write_file(f_c1[..], c1_crt[..]) && write_file(f_k1[..], c1_key[..]));
    assert(write_file(f_c2[..], c2_crt[..]) && write_file(f_k2[..], c2_key[..]));

    // Compute exact SHA-256 pin of node 1 cert for `--peer-pin 1=<hex>`!
    let tmp_sctx, ok_ts = tls_crypto::ctx_server(c1_crt[..], c1_key[..], ca_c[..], true, true);
    let tmp_cctx, ok_tc = tls_crypto::ctx_client(true, true, ca_c[..], c0_crt[..], c0_key[..]);
    assert(ok_ts && ok_tc);
    let tmp_sc, ok_tsc = tls_crypto::conn_server(tmp_sctx);
    let tmp_cc, ok_tcc = tls_crypto::conn_client(tmp_cctx, "127.0.0.1", "");
    assert(ok_tsc && ok_tcc && drive_mem_tls_handshake(tmp_cc, tmp_sc));
    var n1_sha: u8[>..] = [];
    assert(tls_crypto::conn_peer_cert_sha256(tmp_cc, n1_sha));
    var n1_hex: u8[>..] = [];
    hex_encode_lower(n1_sha[..], n1_hex);
    let pin1 = str("1=", n1_hex[..]);
    tls_crypto::conn_close(tmp_cc); tls_crypto::conn_close(tmp_sc);
    tls_crypto::ctx_close(tmp_cctx); tls_crypto::ctx_close(tmp_sctx);

    let p0 = pick_free_port(); let p1 = pick_free_port(); let p2 = pick_free_port();
    let p0s = str(p0); let p1s = str(p1); let p2s = str(p2);
    let pr0 = str("0=127.0.0.1:", p0); let pr1 = str("1=127.0.0.1:", p1); let pr2 = str("2=127.0.0.1:", p2);
    let av0: (const u8[:])[] = [node_bin[..], "--node-id", "0", "--port", p0s[..], "--peer", pr1[..], "--peer", pr2[..],
                                "--tls-ca", ca_file[..], "--tls-cert", f_c0[..], "--tls-key", f_k0[..], "--peer-pin", pin1[..]];
    let av1: (const u8[:])[] = [node_bin[..], "--node-id", "1", "--port", p1s[..], "--peer", pr0[..], "--peer", pr2[..],
                                "--tls-ca", ca_file[..], "--tls-cert", f_c1[..], "--tls-key", f_k1[..]];
    let av2: (const u8[:])[] = [node_bin[..], "--node-id", "2", "--port", p2s[..], "--peer", pr0[..], "--peer", pr1[..],
                                "--tls-ca", ca_file[..], "--tls-cert", f_c2[..], "--tls-key", f_k2[..]];
    let n0, ok0 = proc::spawn(av0[..]);
    let n1, ok1 = proc::spawn(av1[..]);
    let n2, ok2 = proc::spawn(av2[..]);
    assert(ok0 && ok1 && ok2);
    var l0: u8[>..] = []; var l1: u8[>..] = []; var l2: u8[>..] = [];
    assert(proc::read_line(n0, l0) && find(l0[..], "READY") >= 0);
    assert(proc::read_line(n1, l1) && find(l1[..], "READY") >= 0);
    assert(proc::read_line(n2, l2) && find(l2[..], "READY") >= 0);

    // Connect as non-peer KV client (mTLS SPIFFE `client/app`):
    // Trigger failed auth/401 audit events BEFORE VSR writes to prove `sec_mlog` NEVER triggers VSR `safe_halt`!
    let app_ctx, ok_ac = tls_crypto::ctx_client(true, true, ca_c[..], app_c[..], app_k[..]);
    assert(ok_ac);
    let fd0, th0, ok_h0 = tcp_tls_connect_and_hs("127.0.0.1", p0, app_ctx);
    assert(ok_h0);
    // Non-peer client mTLS cert MUST be blocked from sending `OP_VSR_MSG` (records `AuthFail` into `sec_mlog`)!
    let fake_vm = gfork_vsr::VsrMsg { kind: gfork_vsr::VsrMsgKind.Prepare, from_id: 0, to_id: 1, view: 0, op_no: 99, .. };
    var fake_enc: u8[>..] = [];
    assert(gfork_vsr::encode_vsr_msg(fake_vm, "x", "y", fake_enc));
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, 49, "", fake_enc[..], rq);
    assert(tcp_tls_rpc(fd0, th0, rq[..], st, rid, lsn, bv));
    let mtls_cli_vsr_blk = st == gfork_wire::ST_ERR && bv[..] == "PEER_AUTH_REQUIRED";

    // Now perform VSR-replicated SET AFTER `AuthFail` was recorded in `sec_mlog` -> MUST succeed (NO `safe_halt`!)
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_SET, 50, "mtls_key", "replicated_ok", rq);
    assert(tcp_tls_rpc(fd0, th0, rq[..], st, rid, lsn, bv) && st == gfork_wire::ST_OK);
    tls_crypto::raw_conn_free(th0); let _ = tcp::close(fd0);

    // Verify backup node 1 received the mTLS-replicated write!
    let fd1, th1, ok_h1 = tcp_tls_connect_and_hs("127.0.0.1", p1, app_ctx);
    assert(ok_h1);
    var rep_ok = false;
    for _ in 0..20 {
        rq.clear(); gfork_wire::encode_req(gfork_wire::OP_GET, 52, "mtls_key", "", rq);
        if tcp_tls_rpc(fd1, th1, rq[..], st, rid, lsn, bv) && st == gfork_wire::ST_OK && bv[..] == "replicated_ok" {
            rep_ok = true; break;
        }
        sleep_ms(50);
    }
    tls_crypto::raw_conn_free(th1); let _ = tcp::close(fd1);
    tls_crypto::ctx_close(app_ctx);

    // Node 1 mTLS cert trying to spoof `VsrMsg.from_id = 0` on node 2 -> rejected `PEER_ID_MISMATCH`!
    let n1_ctx, ok_n1c = tls_crypto::ctx_client(true, true, ca_c[..], c1_crt[..], c1_key[..]);
    assert(ok_n1c);
    let fd2, th2, ok_h2 = tcp_tls_connect_and_hs("127.0.0.1", p2, n1_ctx);
    assert(ok_h2);
    rq.clear(); gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, 53, "", fake_enc[..], rq);
    assert(tcp_tls_rpc(fd2, th2, rq[..], st, rid, lsn, bv));
    let peer_spoof_rej = st == gfork_wire::ST_ERR && bv[..] == "PEER_ID_MISMATCH";
    tls_crypto::raw_conn_free(th2); let _ = tcp::close(fd2);
    tls_crypto::ctx_close(n1_ctx);

    test::check(t, "node_3proc_mtls_spiffe_vsr_and_pin_and_spoof_block",
                rep_ok && mtls_cli_vsr_blk && peer_spoof_rej, "");

    let _ = proc::kill(n0);
    let _ = proc::kill(n1);
    let _ = proc::kill(n2);

    // 5d. Live mTLS `--multi-tenant` SPIFFE trust-domain binding!
    let p_mt = pick_free_port();
    let p_mt_s = str(p_mt);
    let av_mt: (const u8[:])[] = [node_bin[..], "--port", p_mt_s[..], "--multi-tenant",
                                  "--tls-ca", ca_file[..], "--tls-cert", f_c0[..], "--tls-key", f_k0[..]];
    let n_mt, ok_nmt = proc::spawn(av_mt[..]);
    assert(ok_nmt);
    var lmt: u8[>..] = [];
    assert(proc::read_line(n_mt, lmt) && find(lmt[..], "READY") >= 0);
    let mt_ctx, ok_mtc = tls_crypto::ctx_client(true, true, ca_c[..], app_c[..], app_k[..]);
    assert(ok_mtc);
    let fd_mt, th_mt, ok_hmt = tcp_tls_connect_and_hs("127.0.0.1", p_mt, mt_ctx);
    assert(ok_hmt);
    let sp_v, ok_spv = oidc::viewer_from_mtls_spiffe("spiffe://gfork.cluster/client/app", "gfork.cluster", 0, time::wall_from_sec(2000000000));
    assert(ok_spv);
    let my_tid = oidc::viewer_tenant_id(sp_v);
    let e_bad = gfork_wire::WireExtHdr { tenant_id: my_tid ^ 1, .. };
    let e_good = gfork_wire::WireExtHdr { tenant_id: my_tid, .. };
    rq.clear(); gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 60, e_bad, "k", "bad", rq);
    assert(tcp_tls_rpc(fd_mt, th_mt, rq[..], st, rid, lsn, bv));
    let spiffe_tid_rej = st == gfork_wire::ST_ERR && bv[..] == "TENANT_MISMATCH";
    rq.clear(); gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 61, e_good, "k", "good", rq);
    assert(tcp_tls_rpc(fd_mt, th_mt, rq[..], st, rid, lsn, bv));
    let spiffe_tid_ok = st == gfork_wire::ST_OK;
    tls_crypto::raw_conn_free(th_mt); let _ = tcp::close(fd_mt);
    tls_crypto::ctx_close(mt_ctx);
    let _ = proc::kill(n_mt);
    test::check(t, "node_mtls_spiffe_multitenant_binding", spiffe_tid_rej && spiffe_tid_ok, "");
}

fn main() {
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.append(if TARGET_OS == "windows" { "build_win/goose.exe" } else { "/home/dadhi/goose_wsl_mod/goose" });
    }
    let tmp = str(".work/phase53b_sec_cluster_", pid());
    let _ = fs::make_dirs(tmp[..]);
    defer { let _ = fs::remove_tree(tmp[..]); }
    var t = test::begin();
    test_mtls_spiffe_and_viewer(t);
    test_web_rt_mtls_and_hot_reload(t, tmp[..]);
    test_wire_ct_auth_multitenant_and_vsr_binding(t);
    test_gfork_immu_sec_audit_stream(t);
    test_live_gfork_node_zero_trust_e2e(t, gbin[..], tmp[..]);
    let rc = test::finish(t, "phase53b_sec_cluster_verify");
    if rc != 0 { exit(rc); }
}
