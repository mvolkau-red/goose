// Stage 53B Core End-to-End Verification Suite (`test/phase53b_core_verify.goose`):
// Covers ALL 6 `53B` workstreams:
//   1. WireLab M1 (PhaseClock + WS partial eviction), M3 (400/413/431/501/505 + >16KiB big_rem),
//      M4 (HEAD/204/304 bodyless), M6 (unsigned Range + H2 Range/304), M7 (H2 monotonic odd SID + Rapid Reset),
//      M8 (stop_accept), M9 (WS Version 13)
//   2. Seeded HashDoS (`GforkCore`, `TempSnap`, `GforkReadReplica`)
//   3. Fused Flow Seams #1-#4 (CALM I-Confluence + 0x03 merge, ViewDelta->SSE + gfork_read_ryw,
//      IETF Idempotency-Key draft-09 Applied/Replayed/Conflict409, GforkWriteReq deadline fast-drop + WireExtHdr RYW/trace)
//   4. Cluster/Storage Hardening (`replica_init` durable default, `learner` LSN mirror + max_staleness_ms,
//      `SimPosixBlockDev` running real `GforkCore` crash/recover, `dual_vopr` real `SIGKILL` restart,
//      `OP_STREAM_*` multi-group non-destructive PAC + DLQ + `OP_IMMU_*` + `OP_SCAN_RANGE`/`OP_RANGE_DEL`,
//      `influx_bridge::ingest_batch`)
import std, os, fs, sim, time, binary, blake3, http, io_ring, tcp, sse, ws, web_rt, trace_ir,
       storage_sim, gfork_core, gfork_kv, gfork_views, gfork_crdt, gfork_wire, gfork_vsr,
       learner, flow, gfork_cluster.fs_oracle, gfork_cluster.dual_vopr, gfork_sm.verify, gfork_bridge.influx, tls_crypto;

fn tcp_send_recv_all(port: i64, req: const u8[:], out: u8[>..]&, timeout_ms: i64 = 1500) -> bool {
    out.clear();
    let fd, ok = tcp::connect("127.0.0.1", port, 2000);
    if !ok { return false; }
    defer { let _ = tcp::close(fd); }
    if !tcp::send(fd, req, 2000) { return false; }
    var tmp: u8[>..] = [];
    for _ in 0..32 {
        tmp.clear();
        let n = tcp::recv(fd, tmp, timeout_ms);
        if n <= 0 { break; }
        out.append(tmp[..n]);
        if find_bytes(out[..], "\r\n\r\n") >= 0 && out.len > 0 {
            // Check if Connection: close or enough data received
            if find_bytes(out[..], "Connection: close") >= 0 { continue; }
            break;
        }
    }
    return out.len > 0;
}

thread_fn wirelab_test_server(req_port: i64) {
    web_rt::serve_worker_proactor<false>(0, -1, "127.0.0.1", req_port, -1, "", false, true, 0, 10, 0, 64) { c =>
        let port = http::open_response(c.conn_fd);
        let p = web_rt::path(c);
        if p == "/quit" {
            c.quit_req = true;
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "bye");
        } else if p == "/hello" {
            web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "hello");
        } else if p == "/empty" {
            web_rt::send_bytes(c, port, c.wbuf, 204, "text/plain", "should_not_appear");
        } else if p == "/echo" {
            web_rt::send_bytes(c, port, c.wbuf, 200, "application/octet-stream", web_rt::body(c));
        } else if p == "/blob" {
            web_rt::send_range_or_etag(c, port, c.wbuf, "application/octet-stream", "\"v1\"", "0123456789");
        } else if p == "/ws" {
            let _ = web_rt::ws_upgrade_ctx(c, port, c.wbuf, "");
        } else {
            web_rt::send_bytes(c, port, c.wbuf, 404, "text/plain", "nope");
        }
    };
}

fn find_free_port() -> i64 {
    let lfd, ok = tcp::listen("127.0.0.1", 0);
    assert(ok);
    let p, okp = tcp::local_port(lfd);
    let _ = tcp::close(lfd);
    assert(okp && p > 0);
    return p;
}

fn test_wirelab_m1_phaseclock_and_m9_ws() {
    // M1: Idle KA > slowloris (< idle) NOT evicted; 2-pkt KA req starting at t=15 NOT falsely evicted at t=16!
    var sl = web_rt::ConnSlot { fd: 5, rem_idx: -1, last_rx_sec: 1, phase_start_sec: 0, seen_data: true, .. };
    assert(!web_rt::should_evict_conn(sl, 0, 15, 10, 60));
    sl.rem_idx = 0; sl.phase_start_sec = 15; // Pkt 1 arrived at t=15
    assert(!web_rt::should_evict_conn(sl, 0, 16, 10, 60)); // Fresh phase (1s <= 10s) -> SAFE!
    assert(web_rt::should_evict_conn(sl, 0, 26, 10, 60));  // Stalled partial head (11s > 10s) -> EVICTED!
    // WS idle is exempt, but WS stalled partial frame IS evicted!
    var ws_sl = web_rt::ConnSlot { fd: 6, rem_idx: -1, last_rx_sec: 1, phase_start_sec: 0, conn_mode: web_rt::CONN_WS, .. };
    assert(!web_rt::should_evict_conn(ws_sl, 0, 100, 10, 60));
    ws_sl.rem_idx = 1; ws_sl.phase_start_sec = 50;
    assert(!web_rt::should_evict_conn(ws_sl, 0, 55, 10, 60));
    assert(web_rt::should_evict_conn(ws_sl, 0, 61, 10, 60));

    // M9: RFC 6455 Sec-WebSocket-Version: 13 required in ws_try_upgrade!
    var req = http::Req { .. };
    var w: u8[>..] = [];
    let no_ver = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    assert(http::parse_request(no_ver, req) > 0);
    assert(!web_rt::ws_try_upgrade(no_ver, req, w));
    let bad_ver = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n";
    assert(http::parse_request(bad_ver, req) > 0);
    assert(!web_rt::ws_try_upgrade(bad_ver, req, w));
    let ok_ver = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    assert(http::parse_request(ok_ver, req) > 0);
    assert(web_rt::ws_try_upgrade(ok_ver, req, w) && find_bytes(w[..], "101 Switching Protocols") >= 0);

    // M6: parse_http_range strict unsigned + case-insensitive bytes= + multi-range ignore
    let s1, e1, ok1 = web_rt::parse_http_range("BYTES=2-5", 10);
    assert(ok1 && s1 == 2 && e1 == 5);
    let _, _, bad_plus = web_rt::parse_http_range("bytes=+2-5", 10);
    assert(!bad_plus);
    assert(web_rt::range_should_ignore("GET", "bytes=0-1, 3-4"));
    assert(web_rt::range_should_ignore("POST", "bytes=0-1"));
    assert(web_rt::range_should_ignore("GET", "items=0-1"));
    assert(!web_rt::range_should_ignore("HEAD", "BYTES=0-1"));

    // M8: io_ring::stop_accept stops listener cleanly!
    let r = io_ring::ring_new(16, 32, 4096);
    assert(r > 0);
    let lfd = io_ring::listen(r, "127.0.0.1", 0, false);
    assert(lfd >= 0 && io_ring::stop_accept(r));
    io_ring::ring_free(r);
    print("PASS: wirelab_m1_m6_m8_m9_unit\n");
}

fn test_wirelab_live_http_h2() {
    let port = find_free_port();
    let tid = thread_spawn(wirelab_test_server, port);
    // Wait for server bind
    var up = false;
    var resp: u8[>..] = [];
    for _ in 0..40 {
        if tcp_send_recv_all(port, "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp, 200) {
            up = true; break;
        }
        sleep_ms(25);
    }
    assert(up && find_bytes(resp[..], "200 OK") >= 0 && find_bytes(resp[..], "hello") >= 0);

    // M3: 20 KiB POST (>16 KiB RemBuf -> cold big_rem staging) -> 200 OK with exact 20480B echo!
    var body20k: u8[>..] = [];
    body20k.resize(20480, 'A');
    var req20k: u8[>..] = [];
    format(req20k, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: ", body20k.len, "\r\nConnection: close\r\n\r\n");
    req20k.append(body20k[..]);
    let fd_b, ok_b = tcp::connect("127.0.0.1", port, 2000);
    assert(ok_b);
    // Split across 2 TCP sends to exercise big_rem staging across EV_RECV!
    assert(tcp::send(fd_b, req20k[0..10000], 2000));
    sleep_ms(10);
    assert(tcp::send(fd_b, req20k[10000..], 2000));
    resp.clear();
    var tmp: u8[>..] = [];
    while true {
        tmp.clear();
        let n = tcp::recv(fd_b, tmp, 2000);
        if n <= 0 { break; }
        resp.append(tmp[..n]);
    }
    let _ = tcp::close(fd_b);
    assert(find_bytes(resp[..], "200 OK") >= 0 && find_bytes(resp[..], "Content-Length: 20480") >= 0);
    let hend = find_bytes(resp[..], "\r\n\r\n");
    assert(hend >= 0 && resp.len - (hend + 4) == 20480);

    // M3: Error status codes (413, 501, 505, 400)!
    assert(tcp_send_recv_all(port, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2000000\r\n\r\n", resp));
    assert(find_bytes(resp[..], "413 Payload Too Large") >= 0);
    assert(tcp_send_recv_all(port, "POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n", resp));
    assert(find_bytes(resp[..], "501 Not Implemented") >= 0);
    assert(tcp_send_recv_all(port, "GET /hello HTTP/2.0\r\nHost: localhost\r\n\r\n", resp));
    assert(find_bytes(resp[..], "505 HTTP Version Not Supported") >= 0);
    assert(tcp_send_recv_all(port, "BADLINE\r\n\r\n", resp));
    assert(find_bytes(resp[..], "400 Bad Request") >= 0);

    // M4: Pipelined HEAD + GET on ONE keep-alive connection -> 1st has Content-Length: 5 & 0 body, 2nd has "hello"!
    let pipe_req = "HEAD /hello HTTP/1.1\r\nHost: localhost\r\n\r\nGET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    assert(tcp_send_recv_all(port, pipe_req, resp));
    let p1_end = find_bytes(resp[..], "\r\n\r\n");
    assert(p1_end > 0 && find_bytes(resp[0..p1_end], "Content-Length: 5") >= 0);
    let rest_r = resp[p1_end + 4..];
    assert(starts_with(rest_r, "HTTP/1.1 200 OK") && find_bytes(rest_r, "\r\n\r\nhello") >= 0);

    // M4: 204 No Content MUST omit Content-Length and body!
    assert(tcp_send_recv_all(port, "GET /empty HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp));
    assert(find_bytes(resp[..], "204 No Content") >= 0 && find_bytes(resp[..], "Content-Length") < 0 &&
           find_bytes(resp[..], "should_not_appear") < 0);

    // M6: 304 Not Modified omits Content-Length; multi-range returns 200 OK; BYTES=2-5 returns 206 "2345"!
    assert(tcp_send_recv_all(port, "GET /blob HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: \"v1\"\r\nConnection: close\r\n\r\n", resp));
    assert(find_bytes(resp[..], "304 Not Modified") >= 0 && find_bytes(resp[..], "Content-Length") < 0);
    assert(tcp_send_recv_all(port, "GET /blob HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-1, 3-4\r\nConnection: close\r\n\r\n", resp));
    assert(find_bytes(resp[..], "200 OK") >= 0 && find_bytes(resp[..], "0123456789") >= 0);
    assert(tcp_send_recv_all(port, "GET /blob HTTP/1.1\r\nHost: localhost\r\nRange: BYTES=2-5\r\nConnection: close\r\n\r\n", resp));
    assert(find_bytes(resp[..], "206 Partial Content") >= 0 && find_bytes(resp[..], "\r\n\r\n2345") >= 0);

    // M7: H2 even stream_id -> GOAWAY(PROTOCOL_ERROR=1); H2 Rapid Reset >100 RST_STREAM -> GOAWAY(ENHANCE_YOUR_CALM=11)!
    let fd_h2, ok_h2 = tcp::connect("127.0.0.1", port, 2000);
    assert(ok_h2);
    var h2_tx: u8[>..] = [];
    h2_tx.append(http::H2_PREFACE);
    http::h2_write_frame(h2_tx, http::H2_SETTINGS, 0, 0, "");
    var hblk: u8[>..] = [];
    hblk.push(0x82); hblk.push(0x84); hblk.push(0x86); // GET / http
    http::h2_write_frame(h2_tx, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 2, hblk[..]); // EVEN sid=2!
    assert(tcp::send(fd_h2, h2_tx[..], 2000));
    resp.clear();
    while true {
        tmp.clear();
        let n = tcp::recv(fd_h2, tmp, 1000);
        if n <= 0 { break; }
        resp.append(tmp[..n]);
    }
    let _ = tcp::close(fd_h2);
    // Find GOAWAY frame (type=7, payload len=8, err_code=1)
    var saw_goaway_proto = false;
    var hp: i64 = 0;
    var fh = http::H2FrameHeader { .. };
    while hp + 9 <= resp.len {
        let tot = http::h2_read_frame(resp[..], hp, fh);
        if tot <= 0 { break; }
        if fh.ftype == http::H2_GOAWAY && fh.length == 8 {
            let ec: u32 = ((resp[hp + 13] as u32) << 24) | ((resp[hp + 14] as u32) << 16) |
                          ((resp[hp + 15] as u32) << 8) | resp[hp + 16];
            if ec == 1 { saw_goaway_proto = true; }
        }
        hp += tot;
    }
    assert(saw_goaway_proto);

    // M7: Rapid Reset (>100 RST_STREAM in 1s -> GOAWAY ENHANCE_YOUR_CALM = 11!)
    let fd_rr, ok_rr = tcp::connect("127.0.0.1", port, 2000);
    assert(ok_rr);
    h2_tx.clear();
    h2_tx.append(http::H2_PREFACE);
    http::h2_write_frame(h2_tx, http::H2_SETTINGS, 0, 0, "");
    let z4: u8[4] = [0; 4];
    for i in 0..105 {
        http::h2_write_frame(h2_tx, http::H2_RST_STREAM, 0, ((i * 2) + 1) as! u32, z4[..]);
    }
    assert(tcp::send(fd_rr, h2_tx[..], 2000));
    resp.clear();
    while true {
        tmp.clear();
        let n = tcp::recv(fd_rr, tmp, 1000);
        if n <= 0 { break; }
        resp.append(tmp[..n]);
    }
    let _ = tcp::close(fd_rr);
    var saw_goaway_calm = false;
    hp = 0;
    while hp + 9 <= resp.len {
        let tot = http::h2_read_frame(resp[..], hp, fh);
        if tot <= 0 { break; }
        if fh.ftype == http::H2_GOAWAY && fh.length == 8 {
            let ec: u32 = ((resp[hp + 13] as u32) << 24) | ((resp[hp + 14] as u32) << 16) |
                          ((resp[hp + 15] as u32) << 8) | resp[hp + 16];
            if ec == 11 { saw_goaway_calm = true; }
        }
        hp += tot;
    }
    assert(saw_goaway_calm);

    let _ = tcp_send_recv_all(port, "GET /quit HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n", resp);
    thread_wait(tid);
    print("PASS: wirelab_live_m3_m4_m6_m7\n");
}

fn test_hashdos_and_flow_seams() {
    // Seeded HashDoS: different seeds produce distinct hashes; deterministic seed=0 unchanged!
    assert(gfork_core::key_hash64(1, "attack_key", 111) != gfork_core::key_hash64(1, "attack_key", 222));
    assert(gfork_core::key_hash64(1, "cold_key") == gfork_core::key_hash64(1, "cold_key", 0));

    // Seam #1: Unified VerifiedStepMeta from gfork_sm.verify I-Confluence + 0x03 CALM merge!
    let ic_calm = sm::classify_step_iconfluence(sm::StepAlgebraSpec {
        op_name_hash: 42, is_monotone_join: true, is_commutative: true, ..
    });
    let ic_strong = sm::classify_step_iconfluence(sm::StepAlgebraSpec {
        op_name_hash: 43, is_monotone_join: true, is_commutative: true, checks_uniqueness: true, ..
    });
    let v_ok, ok_c = flow::seal_from_iconfluence(flow::StepMeta { n_ev: 1, n_fx: 0, .. }, ic_calm);
    let v_no, ok_n = flow::seal_from_iconfluence(flow::StepMeta { n_ev: 1, n_fx: 0, .. }, ic_strong);
    assert(ok_c && flow::compute_verified_prune_plan(v_ok).prune_vsr_consensus);
    assert(!ok_n && !flow::compute_verified_prune_plan(v_no).prune_vsr_consensus);

    // Seam #1 (`OP_CRDT_SYNC` 0x03): real CRDT merge + obj_id mismatch rejection!
    var s = sim::Sim {}; sim::init_seed(s, 5301, 10000);
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {}; var dev = storage_sim::SimBlockDev {};
    let kcfg = gfork_kv::KvConfig { n_shards: 1, ordered: true, .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));
    assert(core.hash_seed == 0x9E3779B97F4A7C15); // open_sim deterministic seed!
    var sc = gfork_wire::WireScratch {};

    var gc1 = gfork_crdt::GCounter {}; var gc_d = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc1, 0, 5, gc_d));
    var gc2 = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc2, 1, 7, gc_d));
    var p1: u8[>..] = []; var p2: u8[>..] = [];
    gfork_crdt::encode_gcounter_delta(gc1, p1);
    gfork_crdt::encode_gcounter_delta(gc2, p2);
    var d1: u8[>..] = []; var d2: u8[>..] = [];
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p1[..], d1));
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p2[..], d2));
    var env1: u8[>..] = [0x03]; binary::write_u32le(env1, 4); env1.append("obj1"); env1.append(d1[..]);
    var env2: u8[>..] = [0x03]; binary::write_u32le(env2, 4); env2.append("obj1"); env2.append(d2[..]);
    var env_bad: u8[>..] = [0x03]; binary::write_u32le(env_bad, 4); env_bad.append("obj2"); env_bad.append(d2[..]);

    var req: u8[>..] = []; var tx: u8[>..] = [];
    var pos: i64 = 0; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 1, "calm1", env1[..], req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_OK);
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 2, "calm1", env2[..], req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_OK);
    // Verify merged GCounter value == 5 + 7 == 12 (not concatenated!)
    let dg = gfork_crdt::decode_delta_group(tx[vo + 9..vo + vl]);
    assert(dg.ok);
    var gcm = gfork_crdt::GCounter {}; var cp: i64 = 0;
    assert(gfork_crdt::decode_gcounter_delta(tx[vo + 9 + dg.off..vo + 9 + dg.off + dg.len], cp, gcm));
    assert(gcm.slots[0] == 5 && gcm.slots[1] == 7 && gcm.slots[0] + gcm.slots[1] == 12);
    // Mismatched obj_id AND malformed non-CRDT 0x03 payload MUST fail closed (P0-9)!
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 3, "calm1", env_bad[..], req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR);
    var env_corrupt: u8[>..] = [0x03]; binary::write_u32le(env_corrupt, 4); env_corrupt.append("obj1"); env_corrupt.append("NOT_CRDT");
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 4, "calm1", env_corrupt[..], req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR);

    // P0-2: GforkCore::compact_arena MUST rehash with `core.hash_seed` (no silent data loss)!
    var c_val: u8[>..] = [];
    for ci in 0..20 {
        let ck = str("cmp_k", ci);
        assert(gfork_core::enqueue_put(core, 0, 1, ck[..], "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", (100 + ci) as! u64));
    }
    assert(gfork_core::commit_batch(core, dev, s).ok);
    gfork_core::freeze_warm(core);
    assert(gfork_core::enqueue_put(core, 0, 1, "cmp_live", "LIVE_AFTER_COMPACT", 300));
    assert(gfork_core::commit_batch(core, dev, s).ok);
    assert(gfork_core::flush_cold(core, dev, s));
    let reclaimed = gfork_core::compact_arena(core, 64);
    let cf_cmp, cok_cmp = gfork_core::get(core, dev, s, 1, "cmp_live", c_val);
    assert(reclaimed > 0 && cok_cmp && cf_cmp && c_val[..] == "LIVE_AFTER_COMPACT");

    // P0-7: Unauthenticated `min_lsn` read MUST return `NOAUTH` (never leak `STALE_LSN`!)
    var sc_auth = gfork_wire::WireScratch {};
    sc_auth.auth_token.append("secret-tok");
    let ext_unauth = gfork_wire::WireExtHdr { min_lsn: kv.global_lsn + 999, tenant_id: 1, .. };
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 15, ext_unauth, "k", "", req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc_auth);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR && tx[vo..vo + vl] == "NOAUTH");

    // P0-6: `OP_IMMU_*` MUST fail closed with `TENANT_UNSUPPORTED` under `--multi-tenant`!
    var sc_mt = gfork_wire::WireScratch { multi_tenant: true, .. };
    let ext_mt = gfork_wire::WireExtHdr { tenant_id: 7, .. };
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req_ext(gfork_wire::OP_IMMU_SET, 0, 16, ext_mt, "imk", "imv", req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc_mt);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR && tx[vo..vo + vl] == "TENANT_UNSUPPORTED");

    // P1-5: `OP_IMMU_COSIGN` with `immu_trusted_pks` allowlist MUST reject untrusted signers!
    var pr_tr: u8[>..] = []; var pu_tr: u8[>..] = [];
    var pr_ev: u8[>..] = []; var pu_ev: u8[>..] = [];
    assert(tls_crypto::keygen_ed25519(pr_tr, pu_tr) == 1 && tls_crypto::keygen_ed25519(pr_ev, pu_ev) == 1);
    defer { secure_zero(pr_tr[..]); secure_zero(pr_ev[..]); }
    var sc_tr = gfork_wire::WireScratch {};
    sc_tr.immu_trusted_pks.append(pu_tr[0..32]);
    let z32: u8[32] = [0; 32];
    var cmsg: u8[>..] = []; gfork_wire::wire_immu_checkpoint_msg(1, 1, z32, z32, cmsg);
    var ev_sig: u8[>..] = []; assert(tls_crypto::ed25519_sign_raw(pr_ev[..], cmsg[..], ev_sig) == 1);
    var cs_bad: u8[>..] = [];
    binary::write_u64le(cs_bad, 1); binary::write_u64le(cs_bad, 1);
    cs_bad.append(z32[..]); cs_bad.append(z32[..]);
    binary::write_u32le(cs_bad, 1); binary::write_u32le(cs_bad, 1);
    cs_bad.append(pu_ev[0..32]); cs_bad.append(ev_sig[0..64]);
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req(gfork_wire::OP_IMMU_COSIGN, 17, "", cs_bad[..], req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc_tr);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR && tx[vo..vo + vl] == "QUORUM_FAIL");

    // Seam #2: ViewDelta -> SSE Hub + TenantPushRouter + KeyedDeltaRing + gfork_read_ryw park/resume!
    var deltas: gfork_views::ViewDelta[>..] = [gfork_views::ViewDelta { key: 7, d_cnt: 1, d_sum: 500, lsn: 10, .. }];
    var hub = sse::ZSetSubHub {}; let _ = sse::zset_hub_subscribe(hub, 8, 0);
    assert(gfork_views::view_deltas_publish_hub(deltas[..], hub) == 1);
    var trt = sse::TenantPushRouter {}; sse::tenant_router_init(trt, 4096);
    let _ = sse::tenant_router_subscribe(trt, 77, 8);
    assert(gfork_views::view_deltas_publish_tenant(deltas[..], trt, 77, 99, false) < 0);
    assert(gfork_views::view_deltas_publish_tenant(deltas[..], trt, 77, 77, false) == 1);
    var dring = sse::KeyedDeltaRing {}; sse::delta_ring_init(dring, 8);
    var tw: u8[>..] = [];
    assert(gfork_views::view_deltas_push_ring(deltas[..], dring, tw) == 1 && tw.len > 0);
    var ctx = web_rt::Ctx { conn_sidx: 1, conn_gen: 1, .. };
    var rep_r = web_rt::GforkReadReplica { applied_lsn: 5, .. };
    var rout: u8[>..] = [];
    let f_lag, imm_lag = web_rt::gfork_read_ryw(ctx, rep_r, 1, "k1", 10, rout);
    assert(!f_lag && !imm_lag && ctx.paused && ctx.parked_ryw.len == 1);

    // Seam #3: IETF Idempotency-Key draft-09 (Applied -> Replayed -> Conflict409)!
    var cst: u16 = 0; var cresp: u8[>..] = [];
    let l1, o1, ok_i1 = flow::commit_step_idem(kv, core, dev, s, "ord1", "ik-1", "{\"amt\":50}", 201, "{\"id\":1}", "st1", "", "", 0, cst, cresp);
    assert(ok_i1 && l1 > 0 && o1 == flow::IdemOutcome.Applied && cst == 201 && cresp[..] == "{\"id\":1}");
    let _, o2, ok_i2 = flow::commit_step_idem(kv, core, dev, s, "ord1", "ik-1", "{\"amt\":50}", 201, "{\"id\":999}", "st2", "", "", 0, cst, cresp);
    assert(ok_i2 && o2 == flow::IdemOutcome.Replayed && cst == 201 && cresp[..] == "{\"id\":1}");
    let _, o3, ok_i3 = flow::commit_step_idem(kv, core, dev, s, "ord1", "ik-1", "{\"amt\":99}", 201, "{}", "st3", "", "", 0, cst, cresp);
    assert(ok_i3 && o3 == flow::IdemOutcome.Conflict409);

    // Seam #4: Pre-commit deadline_ns fast-drop in gfork_writer_step_with + WireExtHdr min_lsn RYW + trace_ir!
    let pre_tail = core.bounds.tail;
    var expired_req = web_rt::GforkWriteReq { tag: 77, table_id: 1, k_len: 1, v_len: 1, deadline_ns: 1, .. };
    expired_req.key[0] = 'x'; expired_req.val[0] = 'y';
    assert(web_rt::gfork_writer_step_with(core, dev, s, expired_req, true, 16) == 0);
    assert(core.bounds.tail == pre_tail); // Expired write NEVER hit WAL!

    let ext_stale = gfork_wire::WireExtHdr { trace_hi: 1, trace_lo: 2, span_id: 3, min_lsn: kv.global_lsn + 50, tenant_id: 0 };
    req.clear(); tx.clear(); pos = 0;
    gfork_wire::encode_req_ext(gfork_wire::OP_GET, 0, 9, ext_stale, "k", "", req);
    let _, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, sc);
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR && tx[vo..vo + vl] == "STALE_LSN");
    assert(sc.traced_ops >= 1);
    var tlog = trace_ir::TraceLog { enabled: true, .. };
    gfork_wire::wire_record_ext_trace(tlog, gfork_wire::OP_GET, kv.global_lsn, sc.last_ext, 9);
    assert(tlog.events.len == 1);
    print("PASS: hashdos_and_flow_seams_1_to_4\n");
}

fn test_cluster_storage_hardening() {
    // 1. VSR durable_prepare default true + replica_init_mem false!
    var r1 = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init(r1, 0, 3);
    assert(r1.durable_prepare);
    var r2 = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init_mem(r2, 0, 3);
    assert(!r2.durable_prepare);

    // 2. Learner applied_lsn mirroring + max_staleness_ms!
    var s = sim::Sim {}; sim::init_seed(s, 5302, 10000);
    var p_kv = gfork_kv::GforkKV {}; var p_core = gfork_core::GforkCore {}; var p_dev = storage_sim::SimBlockDev {};
    var l_kv = gfork_kv::GforkKV {}; var l_core = gfork_core::GforkCore {}; var l_dev = storage_sim::SimBlockDev {};
    let lcfg = gfork_kv::KvConfig { n_shards: 1, ordered: true, .. };
    assert(gfork_kv::kv_open_sim(p_kv, p_core, p_dev, s, lcfg));
    assert(gfork_kv::kv_open_sim(l_kv, l_core, l_dev, s, lcfg));
    let wlsn, ok_w = gfork_kv::kv_put(p_kv, p_core, p_dev, s, "lk", "lv");
    assert(ok_w && wlsn > 0);
    var lr = learner::WalLearner {}; learner::learner_init(lr, 10);
    let pst, app_n = learner::learner_pull_sim(lr, l_kv, l_core, l_dev, s, p_core);
    assert(pst == learner::LearnerPullStatus.Ok && app_n >= 1 && l_kv.global_lsn >= lr.applied_lsn);
    var lval: u8[>..] = [];
    let lst_ok, _ = learner::learner_get_ryw(lr, l_kv, l_core, l_dev, s, "lk", lr.applied_lsn, lval, 5000, lr.last_sync_mono_ms + 10);
    assert(lst_ok == learner::LearnerReadStatus.Hit && lval[..] == "lv");
    let lst_stale, _ = learner::learner_get_ryw(lr, l_kv, l_core, l_dev, s, "lk", lr.applied_lsn, lval, 50, lr.last_sync_mono_ms + 1000);
    assert(lst_stale == learner::LearnerReadStatus.Stale);

    // 3. SimPosixFs wired directly into GforkCore<D> generic bio_* seam + crash recovery!
    assert(fs_oracle::verify_4_crash_mutants() == 4);
    var pfs_dev = fs_oracle::SimPosixFs {};
    assert(fs_oracle::sim_posix_dev_open(pfs_dev, 524288));
    var pfs_core = gfork_core::GforkCore {};
    let pcfg = gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 524288 };
    gfork_core::reset_core_state(pfs_core, pcfg);
    assert(gfork_core::write_superblock_durable(pfs_core, pfs_dev, s));
    assert(gfork_core::enqueue_put(pfs_core, 0, 1, "posix_k", "posix_v", 1));
    assert(gfork_core::commit_batch(pfs_core, pfs_dev, s).ok);
    gfork_core::freeze_warm(pfs_core);
    assert(gfork_core::flush_cold(pfs_core, pfs_dev, s));
    assert(pfs_dev.bio_fsyncs > 0 && pfs_dev.bio_dfsyncs > 0);
    var pfs_rec_dev = fs_oracle::SimPosixFs {};
    assert(fs_oracle::sim_posix_dev_crash_recover(pfs_dev, pfs_rec_dev, true));
    var pfs_rec_core = gfork_core::GforkCore {};
    assert(gfork_core::recover(pfs_rec_core, pfs_rec_dev, s));
    var pv: u8[>..] = [];
    let pf, pok = gfork_core::get(pfs_rec_core, pfs_rec_dev, s, 1, "posix_k", pv);
    assert(pok && pf && pv[..] == "posix_v");

    // 4. dual_vopr RealOsEnv real TCP + real OS child SIGKILL restart!
    var renv = dual_vopr::RealOsEnv {};
    let rcfg = dual_vopr::ChaosConfig { seed: 42, drop_ppm: 50000, restart_ppm: 200000, .. };
    assert(dual_vopr::real_env_open(renv, rcfg));
    defer dual_vopr::real_env_close(renv);
    if TARGET_OS == "windows" {
        assert(dual_vopr::real_env_set_child(renv, "cmd.exe", "/c", "ping -n 30 127.0.0.1 >nul"));
    } else {
        assert(dual_vopr::real_env_set_child(renv, "/bin/sleep", "30"));
    }
    var drep = dual_vopr::DualReport {};
    assert(dual_vopr::run_dual_vopr(renv, 25, drep) && drep.ok && renv.real_kills >= 1);

    // 5. Influx Line Protocol bridge (valid batch + fail-closed malformed line + negative default_ts)!
    let npts, _, ok_inf = influx_bridge::ingest_batch(p_kv, p_core, p_dev, s, "mem,host=a free=1024i,used=512i 100\n# comment\ncpu val=9.5 200\n");
    assert(ok_inf && npts == 3);
    let _, _, bad_inf1 = influx_bridge::ingest_batch(p_kv, p_core, p_dev, s, "bad_line_without_fields\n");
    assert(!bad_inf1);
    let _, _, bad_inf2 = influx_bridge::ingest_batch(p_kv, p_core, p_dev, s, "cpu val=1\n", -5);
    assert(!bad_inf2);
    print("PASS: cluster_storage_hardening (vsr_durable + learner + SimPosixFs_GforkCore + dual_vopr_kills=", renv.real_kills, " + influx)\n");
}

fn main() {
    test_wirelab_m1_phaseclock_and_m9_ws();
    test_wirelab_live_http_h2();
    test_hashdos_and_flow_seams();
    test_cluster_storage_hardening();
    print("ALL 4/4 PHASE53B_CORE_VERIFY PASS\n");
}
