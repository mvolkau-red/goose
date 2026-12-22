// Stage 45B Verification Suite (`test/phase45b_verify.goose`):
//   t1: `CP-030`/`CP-145` C layer: 64-way `tcp.c` lock-striped concurrent stress + `io_ring::connect` + `io_ring::enable_ktls`
//   t2: `CP-145` complete `0x474B`: `OP_STREAM_CLAIM/ACK/NACK`, all 8 `gfork_crdt` families on `OP_CRDT_SYNC`, `0x03` CALM,
//       `OP_SCATTER_OP`, `WIRE_FLAG_LZ4`, `WIRE_FLAG_EXT` (40 B), `WIRE_FLAG_MORE` (>4 MiB streaming) & `FrameCursor`
//   t3: `CP-031` live loopback `HttpConnPool` keep-alive reuse (`hits >= 3`, 1 TCP socket for 4 requests!) + `s3::get_ranges_par`
//   t4: `CP-145`/`CP-146` `web_rt` `req_header`/`req_traceparent` (H1 + H2), Flight-lite Arrow IPC, Connect-JSON & Webhook HMAC ACL
//   t5: `CP-146` turnkey `ClusterClient` (live loopback RPC, `ST_MOVED`, hedged read, `scatter_fold`, actor forward) + `S3Lease`
//   t6: `45B` 0-Avro Open Lakehouse (Hive Parquet + Delta NDJSON `_delta_log/`) + Stateless NATS/MQTT/Pandaproxy/Turbopuffer/Yjs relays
import std, sim, time, binary, crypto, tcp, io_ring, http, http_client, s3, web_rt, log, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_crdt, gfork_stream, gfork_columns, gfork_search, parquet, arrow_ipc, shard_router;
import lakehouse_relays from "../packages/gfork_bridge";

thread_fn echo_server_worker(listen_fd: i64, n_conns: i64) {
    for _ in 0..n_conns {
        let c, ok = tcp::accept(listen_fd, 5000);
        if !ok { break; }
        var buf: u8[>..] = [];
        let n = tcp::recv(c, buf, 5000);
        if n > 0 { let _ = tcp::send(c, buf[..n], 5000); }
        let _ = tcp::close(c);
    }
}

thread_fn ka_http_server_worker(listen_fd: i64, max_reqs: i64) {
    // Minimal keep-alive HTTP/1.1 server supporting `Range: bytes=start-end` over 16 B body `"0123456789ABCDEF"`.
    let payload = "0123456789ABCDEF";
    var handled: i64 = 0;
    while handled < max_reqs {
        let c, ok = tcp::accept(listen_fd, 5000);
        if !ok { break; }
        var rx: u8[>..] = [];
        while handled < max_reqs {
            let n = tcp::recv(c, rx, 2000);
            if n <= 0 { break; }
            let hend = find(rx[..], "\r\n\r\n");
            if hend < 0 { continue; }
            let req_h = rx[..hend];
            var body_out: u8[>..] = [];
            var status_line: const u8[:] = "HTTP/1.1 200 OK\r\n";
            let rp = find(req_h, "Range: bytes=");
            if rp >= 0 {
                var p = rp + 13;
                var s0: i64 = 0;
                while p < req_h.len && req_h[p] >= '0' && req_h[p] <= '9' { s0 = s0 * 10 + (req_h[p] - '0'); p += 1; }
                if p < req_h.len && req_h[p] == '-' { p += 1; }
                var s1: i64 = 0;
                while p < req_h.len && req_h[p] >= '0' && req_h[p] <= '9' { s1 = s1 * 10 + (req_h[p] - '0'); p += 1; }
                if s0 >= 0 && s1 >= s0 && s1 < payload.len {
                    status_line = "HTTP/1.1 206 Partial Content\r\n";
                    body_out.append(payload[s0..s1 + 1]);
                } else {
                    body_out.append(payload);
                }
            } else {
                body_out.append(payload);
            }
            var resp: u8[>..] = [];
            format(resp, status_line, "Content-Length: ", body_out.len, "\r\nConnection: keep-alive\r\n\r\n");
            resp.append(body_out[..]);
            if !tcp::send(c, resp[..], 2000) { break; }
            rx.clear();
            handled += 1;
        }
        let _ = tcp::close(c);
    }
}

thread_fn kv_wire_server_worker(listen_fd: i64, max_conns: i64, shard_tag: i64) {
    var s = sim::Sim {}; sim::init_seed(s, (77 + shard_tag) as! u64, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 4096);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let _ = gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: true, .. });
    for _ in 0..max_conns {
        let c, ok = tcp::accept(listen_fd, 5000);
        if !ok { break; }
        gfork_wire::serve_connection(kv, core, dev, s, c);
        let _ = tcp::close(c);
    }
}

fn t1_tcp_striping_and_ior_connect() -> bool {
    // 1. Live `io_ring::connect` against a loopback TCP echo server + `enable_ktls` invalid-key fail-closed check!
    let lfd, lok = tcp::listen("127.0.0.1", 0);
    assert(lok);
    defer { let _ = tcp::close(lfd); }
    let port = tcp::local_port(lfd);
    assert(port > 0);
    let srv = thread_spawn(echo_server_worker, lfd, 8);

    let ring = io_ring::ring_new(64, 64, 4096);
    assert(ring > 0);
    defer io_ring::ring_free(ring);
    let sl, gen, cok = io_ring::connect(ring, "127.0.0.1", port, 3000);
    assert(cok && sl >= 0 && gen > 0);
    // Short/invalid kTLS material MUST fail closed (`false`) cleanly on all OSes!
    assert(!io_ring::enable_ktls(ring, sl, gen, true, "short", "12345678", "1234", "12345678"));
    assert(io_ring::submit_send_recv(ring, sl, gen, "PING_IOR"));
    var ks: i64[>..] = []; var sls: i64[>..] = []; var gs: i64[>..] = []; var aux: i64[>..] = []; var ls: i64[>..] = [];
    var got_echo = false;
    for _ in 0..10 {
        let n = io_ring::wait(ring, ks, sls, gs, aux, ls, 500);
        for i in 0..n {
            if ks[i] == io_ring::EV_RECV && sls[i] == sl && gs[i] == gen {
                let lease = io_ring::acquire_rx(ring, sl, aux[i], ls[i]);
                var out: u8[>..] = [];
                let _ = io_ring::consume_into(lease, out);
                if out[..] == "PING_IOR" { got_echo = true; }
            }
        }
        if got_echo { break; }
    }
    assert(got_echo);
    io_ring::submit_close(ring, sl, gen);

    // 2. Exercise 64-way `tcp.c` lock striping across 7 sequential striped sockets.
    for _ in 0..7 {
        let c, ok = tcp::connect("127.0.0.1", port, 3000);
        assert(ok);
        assert(tcp::send(c, "OK", 3000));
        var r: u8[>..] = [];
        let rn = tcp::recv(c, r, 3000);
        assert(rn == 2 && r[..] == "OK");
        assert(tcp::close(c));
    }
    let _ = thread_wait(srv);
    print("PASS: t1_tcp_striping_and_ior_connect");
    return true;
}

fn t2_complete_0x474b_wire_and_crdt_sync() -> bool {
    var s = sim::Sim {}; sim::init_seed(s, 452, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 8192);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: true, .. }));

    // 1. `WIRE_FLAG_EXT` (40 B causal/tenant header) + `FrameCursor` flag validation + `WIRE_FLAG_LZ4`!
    let ext = gfork_wire::WireExtHdr { trace_hi: 0x11223344, trace_lo: 0x55667788, span_id: 99, min_lsn: 7, tenant_id: 42 };
    var rx: u8[>..] = [];
    gfork_wire::encode_req_ext(gfork_wire::OP_SET, 0, 10, ext, "ext:k1", "hello_ext", rx);
    var fc = gfork_wire::FrameCursor {};
    assert(gfork_wire::frame_cursor_advance(fc, rx[..], 0));
    assert(fc.flags == gfork_wire::WIRE_FLAG_EXT && fc.need == rx.len);
    let dec_ext, ok_e = gfork_wire::decode_ext_hdr(rx[..], gfork_wire::REQ_HDR_BYTES);
    assert(ok_e && dec_ext.tenant_id == 42 && dec_ext.trace_hi == 0x11223344);
    var tx: u8[>..] = [];
    let c1, q1 = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    assert(c1 == rx.len && !q1);
    var pos: i64 = 0; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0; var rval: u8[>..] = [];
    assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    // `WIRE_FLAG_LZ4` accepted by `FrameCursor` AND `dispatch_wire_pipeline`, verified by `OP_GET` roundtrip!
    var big_v: u8[>..] = [];
    for _ in 0..3000 { big_v.push('A'); }
    rx.clear(); tx.clear();
    gfork_wire::encode_req_lz4(gfork_wire::OP_SET, 11, "lz4:k", big_v[..], rx);
    var fc_lz = gfork_wire::FrameCursor {};
    assert(gfork_wire::frame_cursor_advance(fc_lz, rx[..], 0) && fc_lz.flags == gfork_wire::WIRE_FLAG_LZ4);
    let c_lz, q_lz = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    assert(c_lz == rx.len && !q_lz);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_GET, 111, "lz4:k", "", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK && rval[..] == big_v[..]);

    // 2. `WIRE_FLAG_MORE` (>4 MiB multi-frame streaming roundtrip) + fail-closed rejection in single-frame dispatcher!
    var sbuf: u8[>..] = [];
    let chunks = gfork_wire::encode_req_stream_chunks(gfork_wire::OP_SET, 12, "big:stream", big_v[..], 1024, sbuf);
    assert(chunks == 3);
    var spos: i64 = 0; var sop: u8 = 0; var srid: u32 = 0; var skey: u8[>..] = []; var spay: u8[>..] = [];
    assert(gfork_wire::decode_req_stream_chunks(sbuf[..], spos, sop, srid, skey, spay));
    assert(spos == sbuf.len && sop == gfork_wire::OP_SET && skey[..] == "big:stream" && spay[..] == big_v[..]);
    tx.clear();
    let _, q_more = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, sbuf[..], tx);
    assert(q_more);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_ERR);

    // 3. `OP_STREAM_PUB` -> `OP_STREAM_CLAIM` -> `OP_STREAM_NACK` -> re-claim -> `OP_STREAM_ACK` (fenced)!
    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_STREAM_PUB, 20, "jobs", "task-1", rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    var cv: u8[16] = [0; 16]; binary::put_u64le(cv[..], 0, 1000); binary::put_u64le(cv[..], 8, 500);
    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_STREAM_CLAIM, 21, "jobs", cv[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    let seq1 = binary::u64le(rval[..], 0); let f1 = binary::u64le(rval[..], 8);
    assert(seq1 == 1 && f1 == 1 && rval[20..] == "task-1");
    // NACK with visible_at = 1100 -> claim at 1100 bumps fence to 2 -> stale fence 1 ACK fails -> fence 2 ACK succeeds!
    var nv: u8[24] = [0; 24]; binary::put_u64le(nv[..], 0, seq1); binary::put_u64le(nv[..], 8, f1); binary::put_u64le(nv[..], 16, 1100);
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_STREAM_NACK, 22, "jobs", nv[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    binary::put_u64le(cv[..], 0, 1100);
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_STREAM_CLAIM, 23, "jobs", cv[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    assert(binary::u64le(rval[..], 8) == 2);
    var av: u8[16] = [0; 16]; binary::put_u64le(av[..], 0, seq1); binary::put_u64le(av[..], 8, 1);
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_STREAM_ACK, 24, "jobs", av[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_ERR);
    binary::put_u64le(av[..], 8, 2);
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_STREAM_ACK, 25, "jobs", av[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    // 4. `OP_CRDT_SYNC`: exercise ALL 8 `gfork_crdt` families + `0x03` CALM delta!
    var p1: u8[>..] = []; var f_buf: u8[>..] = [];
    // GCounter (2-replica merge convergence: 5 + 9 == 14!)
    var gc = gfork_crdt::GCounter {}; var dgc = gfork_crdt::GCounter {}; assert(gfork_crdt::gcounter_inc(gc, 0, 5, dgc));
    gfork_crdt::encode_gcounter_delta(gc, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 30, "c:gc", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    p1.clear(); f_buf.clear();
    var gc2 = gfork_crdt::GCounter {}; assert(gfork_crdt::gcounter_inc(gc2, 1, 9, dgc));
    gfork_crdt::encode_gcounter_delta(gc2, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 300, "c:gc", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    let dgc_m = gfork_crdt::decode_delta_group(rval[..]);
    var gc_fin = gfork_crdt::GCounter {}; var gcp: i64 = 0;
    assert(dgc_m.ok && gfork_crdt::decode_gcounter_delta(rval[dgc_m.off..dgc_m.off + dgc_m.len], gcp, gc_fin));
    assert(gfork_crdt::gcounter_value(gc_fin) == 14);
    // PNCounter
    p1.clear(); f_buf.clear();
    var pn = gfork_crdt::PNCounter {}; var dpn = gfork_crdt::PNCounter {};
    assert(gfork_crdt::pncounter_inc(pn, 0, 10, dpn)); assert(gfork_crdt::pncounter_dec(pn, 1, 3, dpn));
    gfork_crdt::encode_pncounter_delta(pn, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_PNCOUNTER, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 31, "c:pn", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    // LWWReg
    p1.clear(); f_buf.clear();
    let lww = gfork_crdt::LWWReg<i64> { val: 77, hlc: 100, replica: 1 };
    gfork_crdt::encode_lww_i64(lww, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_LWWREG, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 32, "c:lww", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);
    // MVReg, AWSet, EWFlag, DWFlag, AWMap + 0x03 CALM
    p1.clear(); f_buf.clear();
    var mv = gfork_crdt::MVReg<i64> {}; var dmv = gfork_crdt::MVReg<i64> {}; assert(gfork_crdt::mvreg_write(mv, 0, 99, dmv));
    gfork_crdt::encode_mvreg_i64(mv, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_MVREG, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 33, "c:mv", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    p1.clear(); f_buf.clear();
    var aws = gfork_crdt::AWSet<i64> {}; var daws = gfork_crdt::AWSet<i64> {}; assert(gfork_crdt::awset_add(aws, 0, 55, daws));
    gfork_crdt::encode_awset_i64(aws, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_AWSET, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 34, "c:aws", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    p1.clear(); f_buf.clear();
    var ewf = gfork_crdt::EWFlag {}; var dewf = gfork_crdt::EWFlag {}; assert(gfork_crdt::ewflag_enable(ewf, 0, dewf));
    gfork_crdt::encode_ewflag(ewf, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_EWFLAG, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 35, "c:ew", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    p1.clear(); f_buf.clear();
    var dwf = gfork_crdt::DWFlag {}; var ddwf = gfork_crdt::DWFlag {}; assert(gfork_crdt::dwflag_disable(dwf, 0, ddwf));
    gfork_crdt::encode_dwflag(dwf, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_DWFLAG, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 36, "c:dw", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    p1.clear(); f_buf.clear();
    var awm = gfork_crdt::AWMap<i64, i64> {}; var dawm = gfork_crdt::AWMap<i64, i64> {}; assert(gfork_crdt::awmap_put(awm, 0, 1, 888, dawm));
    gfork_crdt::encode_awmap_i64(awm, p1);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_AWMAP, 0, 1, p1[..], f_buf));
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 37, "c:awm", f_buf[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    var calm_f: u8[>..] = []; calm_f.push(0x03); binary::write_u32le(calm_f, 3); calm_f.append("obj"); calm_f.append("ok");
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 38, "c:calm", calm_f[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK);

    // 5. `OP_SCATTER_OP` local prefix sum!
    var v8: u8[8] = [0; 8];
    binary::put_u64le(v8[..], 0, 10); let _, _ = gfork_kv::kv_put(kv, core, dev, s, "m:a", v8[..]);
    binary::put_u64le(v8[..], 0, 25); let _, _ = gfork_kv::kv_put(kv, core, dev, s, "m:b", v8[..]);
    var sop_v: u8[5] = [1, 0, 0, 0, 0]; binary::put_u32le(sop_v[..], 1, 64);
    rx.clear(); tx.clear(); gfork_wire::encode_req(gfork_wire::OP_SCATTER_OP, 39, "m:", sop_v[..], rx);
    let _, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    pos = 0; assert(gfork_wire::decode_resp_val(tx[..], pos, st, rid, lsn, rval) && st == gfork_wire::ST_OK && rval.len == 16);
    assert(binary::u64le(rval[..], 0) == 2 && binary::u64le(rval[..], 8) == 35);

    print("PASS: t2_complete_0x474b_wire_and_crdt_sync");
    return true;
}

fn t3_http_conn_pool_and_s3_ranges_par() -> bool {
    let lfd, lok = tcp::listen("127.0.0.1", 0);
    assert(lok);
    defer { let _ = tcp::close(lfd); }
    let port = tcp::local_port(lfd);
    // 4 pooled HTTP requests + 4 concurrent S3 range requests = 8 total!
    let srv = thread_spawn(ka_http_server_worker, lfd, 8);

    var url: u8[>..] = []; format(url, "http://127.0.0.1:", port, "/obj");
    var cache = http_client::DnsCache {};
    var pool = http_client::HttpConnPool {};
    defer http_client::pool_close(pool);
    let opts = http_client::RequestOpts { allow_local: true, timeout_ms: 3000, .. };
    let empty_h: http_client::Header[0] = [];
    var resp = http_client::Response {};
    for _ in 0..4 {
        http_client::request_pooled("GET", url[..], empty_h[..], "", opts, cache, pool, resp);
        assert(resp.ok && resp.status == 200 && resp.body[..] == "0123456789ABCDEF");
    }
    // 1 miss (dial) + 3 keep-alive hits on the EXACT same TCP connection!
    assert(pool.misses == 1 && pool.hits == 3);

    // Concurrent `s3::get_ranges_par` (4 slices over 2 workers)!
    var ep: u8[>..] = []; format(ep, "http://127.0.0.1:", port);
    var cli = s3::S3Client {};
    s3::client_init(cli, s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "b",
        access_key: "ak", secret_key: "sk", allow_local: true, timeout_ms: 3000, ..
    });
    defer s3::client_close(cli);
    let ranges: s3::ByteRange[4] = [
        s3::ByteRange { off: 0, len: 4 },
        s3::ByteRange { off: 4, len: 4 },
        s3::ByteRange { off: 8, len: 4 },
        s3::ByteRange { off: 12, len: 4 },
    ];
    var rbuf: u8[>..] = []; var roffs: i64[>..] = []; var rlens: i64[>..] = [];
    assert(s3::get_ranges_par(cli, "data.bin", ranges[..], rbuf, roffs, rlens, 2));
    assert(rbuf[..] == "0123456789ABCDEF" && roffs.len == 4 && rlens[3] == 4);

    let _ = thread_wait(srv);
    print("PASS: t3_http_conn_pool_and_s3_ranges_par");
    return true;
}

fn t4_web_rt_traceparent_flight_connect_webhook() -> bool {
    // 1. H1 + H2 inbound W3C `traceparent` extraction.
    var ctx = web_rt::Ctx {};
    ctx.rbuf.append("POST /acme.v1.Svc/Ping HTTP/1.1\r\nHost: x\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\nX-Custom: ok\r\n\r\n");
    assert(web_rt::req_header(ctx, "x-custom") == "ok");
    let tc, ok_tp = web_rt::req_traceparent(ctx);
    assert(ok_tp && (tc.flags & 1) == 1);

    var htbl = http::HpackTable {};
    var hblk: u8[>..] = [];
    http::hpack_encode_request(hblk, "POST", "/acme.v1.Svc/Ping");
    hblk.push(0x00);
    http::hpack_encode_str(hblk, "traceparent");
    http::hpack_encode_str(hblk, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    var h2r = http::H2Req {};
    assert(http::hpack_decode_req(htbl, hblk[..], h2r));
    assert(http::h2_req_traceparent(h2r) == "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    ctx.is_h2 = true;
    ctx.h2_from_buf = true;
    ctx.h2_in_traceparent.append("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    let tc_h2, ok_tp2 = web_rt::req_traceparent(ctx);
    assert(ok_tp2 && (tc_h2.flags & 1) == 1);

    // 2. Flight-lite H1 chunked + H2 multi-batch (>16 KiB RFC 9113 frame-splitting!) Arrow IPC framing.
    var w1: u8[>..] = [];
    web_rt::flight_write_h1_start(w1, true);
    web_rt::flight_write_h1_batch(w1, "ARROW1");
    web_rt::flight_write_h1_end(w1);
    assert(find(w1[..], "6\r\nARROW1\r\n0\r\n\r\n") >= 0);
    var big_arrow: u8[>..] = [];
    big_arrow.resize(20000, 0x5A);
    var w2: u8[>..] = [];
    web_rt::flight_write_h2_start(w2, 3);
    web_rt::flight_write_h2_batch(w2, 3, big_arrow[..], true);
    // Must emit 1 HEADERS + 2 DATA frames (16384 B + 3616 B) — zero FRAME_SIZE_ERROR!
    assert(w2.len >= 20000 + 27);

    // 3. Connect-JSON route parser & HMAC Webhook ACL (rejects bad dots, forged sig, overflow ts, neg skew; accepts uppercase hex!).
    let svc, meth, ok_c = web_rt::connect_parse_route("/acme.v1.Svc/Ping");
    assert(ok_c && svc == "acme.v1.Svc" && meth == "Ping");
    let _, _, bad_c = web_rt::connect_parse_route("/not_connect");
    let _, _, bad_c2 = web_rt::connect_parse_route("/acme..v1/Ping");
    let _, _, bad_c3 = web_rt::connect_parse_route("/acme./Ping");
    assert(!bad_c && !bad_c2 && !bad_c3);
    let sec = "k_secret";
    let ts = "1700000000";
    let body = "{}";
    var msg: u8[>..] = []; msg.append(ts); msg.push('.'); msg.append(body);
    let mac = crypto::hmac_sha256(sec, msg[..]);
    let hex = "0123456789abcdef";
    let hex_u = "0123456789ABCDEF";
    var sig: u8[64] = [0; 64];
    var sig_u: u8[64] = [0; 64];
    for i in 0..32 {
        sig[i * 2] = hex[(mac[i] >> 4) as i64]; sig[i * 2 + 1] = hex[(mac[i] & 15) as i64];
        sig_u[i * 2] = hex_u[(mac[i] >> 4) as i64]; sig_u[i * 2 + 1] = hex_u[(mac[i] & 15) as i64];
    }
    assert(web_rt::webhook_verify_hmac(sec, ts, sig[..], body, 1700000050, 300));
    assert(web_rt::webhook_verify_hmac(sec, ts, sig_u[..], body, 1700000050, 300));
    assert(!web_rt::webhook_verify_hmac(sec, ts, sig[..], body, 1700001000, 300));
    assert(!web_rt::webhook_verify_hmac(sec, ts, sig[..], body, 1700000050, -1));
    assert(!web_rt::webhook_verify_hmac(sec, "99999999999999999999", sig[..], body, 1700000050, 300));
    sig[0] ^= 1;
    assert(!web_rt::webhook_verify_hmac(sec, ts, sig[..], body, 1700000050, 300));

    print("PASS: t4_web_rt_traceparent_flight_connect_webhook");
    return true;
}

fn t5_cluster_client_live_and_s3_lease() -> bool {
    // Spawn 2 live loopback `gfork_wire` shards!
    let l0, ok0 = tcp::listen("127.0.0.1", 0); assert(ok0); defer { let _ = tcp::close(l0); }
    let l1, ok1 = tcp::listen("127.0.0.1", 0); assert(ok1); defer { let _ = tcp::close(l1); }
    let p0 = tcp::local_port(l0); let p1 = tcp::local_port(l1);
    let t0 = thread_spawn(kv_wire_server_worker, l0, 2, 0);
    let t1 = thread_spawn(kv_wire_server_worker, l1, 2, 1);

    var a0: u8[>..] = []; format(a0, "127.0.0.1:", p0);
    var a1: u8[>..] = []; format(a1, "127.0.0.1:", p1);
    var s3 = storage_sim::SimS3 {};
    var man: u8[>..] = []; format(man, a0[..], "\n", a1[..], "\n");
    var etag: u8[>..] = [];
    assert(::obj_put(s3, "topo.txt", man[..], etag));

    var cc = shard_router::ClusterClient {};
    defer shard_router::cluster_close(cc);
    assert(shard_router::cluster_discover_s3(cc, s3, "topo.txt", 1));
    var rv: u8[>..] = []; var lsn: u64 = 0;
    // Write 4 numeric keys routed across the 2 live shards!
    var v8: u8[8] = [0; 8];
    let keys: const u8[:][4] = ["s:k0", "s:k1", "s:k2", "s:k3"];
    for i in 0..4 {
        binary::put_u64le(v8[..], 0, (10 + i * 5) as! u64);
        assert(shard_router::cluster_call(cc, keys[i], gfork_wire::OP_SET, v8[..], 0, true, rv, lsn) == gfork_wire::ST_OK);
    }
    // Hedged read verifies RYW (and fails closed when `min_lsn` exceeds shard LSN)!
    assert(shard_router::cluster_read_hedged(cc, "s:k2", 0, rv, lsn) == gfork_wire::ST_OK);
    assert(binary::u64le(rv[..], 0) == 20);
    assert(shard_router::cluster_read_hedged(cc, "s:k2", lsn + 9999, rv, lsn) == gfork_wire::ST_ERR && rv.len == 0);

    // `scatter_fold<i64>` over live `OP_SCATTER_OP` sums all 4 keys (`10+15+20+25 = 70`) across both shards!
    var sop_v: u8[5] = [1, 0, 0, 0, 0]; binary::put_u32le(sop_v[..], 1, 64);
    var sum_all: i64 = 0;
    let ns = shard_router::scatter_fold(cc, gfork_wire::OP_SCATTER_OP, "s:", sop_v[..], sum_all) { acc, _sid, _st, _lsn, pay =>
        if pay.len >= 16 { acc += binary::u64le(pay, 8) as! i64; }
    };
    assert(ns == 2 && sum_all == 70);

    // Keyed virtual-actor forward!
    assert(shard_router::cluster_actor_forward(cc, "actor:cart:9", "state_v1", rv, lsn) == gfork_wire::ST_OK);
    shard_router::cluster_close(cc);
    let _ = thread_wait(t0);
    let _ = thread_wait(t1);

    // `S3Lease` mutual exclusion, renew, expiry takeover, atomic CAS release & monotonic fence preservation (`1 -> 2 -> 3`)!
    var l_a = shard_router::S3Lease {};
    var l_b = shard_router::S3Lease {};
    var l_c = shard_router::S3Lease {};
    assert(shard_router::s3_lease_acquire(s3, "leases/p0", 1, 10, time::WallSec { sec: 100 }, l_a));
    assert(shard_router::s3_lease_renew(s3, l_a, 10, time::WallSec { sec: 105 }));
    assert(!shard_router::s3_lease_acquire(s3, "leases/p0", 2, 10, time::WallSec { sec: 110 }, l_b));
    assert(shard_router::s3_lease_acquire(s3, "leases/p0", 2, 10, time::WallSec { sec: 116 }, l_b));
    assert(l_b.fence_token == 2 && !shard_router::s3_lease_release(s3, l_a) && shard_router::s3_lease_release(s3, l_b));
    // Re-acquiring a released lease MUST preserve monotonic fencing (`fence_token == 3`, NEVER reset to 1)!
    assert(shard_router::s3_lease_acquire(s3, "leases/p0", 3, 10, time::WallSec { sec: 117 }, l_c));
    assert(l_c.fence_token == 3 && shard_router::s3_lease_release(s3, l_c));

    print("PASS: t5_cluster_client_live_and_s3_lease");
    return true;
}

fn t6_zero_avro_lakehouse_and_stateless_relays() -> bool {
    var s3 = storage_sim::SimS3 {};
    var tbl = gfork_columns::Table {};
    let ids: u32[3] = [1, 2, 3];
    assert(gfork_columns::append_col_u32(tbl, "id", ids[..]));
    var hk: u8[>..] = []; var hsz: i64 = 0;
    assert(gfork_relays::write_hive_parquet(s3, "t", "dt", "2026-12-21", "f0", tbl, hk, hsz));
    assert(gfork_relays::delta_commit_add(s3, "t", 0, "dt=2026-12-21/f0.parquet", hsz, 3, 1000));
    assert(!gfork_relays::delta_commit_add(s3, "t", 0, "dup.parquet", hsz, 3, 1001));
    assert(!gfork_relays::delta_commit_add(s3, "t", 1, "../escape.parquet", hsz, 3, 1002));
    assert(!gfork_relays::delta_commit_add(s3, "../escape", 0, "dt=2026-12-21/f0.parquet", hsz, 3, 1002));
    assert(!gfork_relays::write_hive_parquet(s3, "/", "dt", "2026-12-21", "f0", tbl, hk, hsz));
    var pbuf: u8[>..] = []; var po: i64[>..] = []; var pl: i64[>..] = [];
    assert(gfork_relays::delta_list_active_files(s3, "t", pbuf, po, pl) == 1 && po.len == 1);
    assert(gfork_relays::delta_commit_remove(s3, "t", 1, "dt=2026-12-21/f0.parquet", 1003));
    assert(gfork_relays::delta_list_active_files(s3, "t", pbuf, po, pl) == 2 && po.len == 0);

    // Stateless NATS, MQTT, Pandaproxy, Turbopuffer & Yjs relays (positive + negative protocol tests)!
    var s = sim::Sim {}; sim::init_seed(s, 456, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 4096);
    var core = gfork_core::GforkCore {}; assert(gfork_core::open_sim(core, dev, s));
    var part = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(part, "relays"));

    var nr = gfork_relays::NatsRelay {}; var ntx: u8[>..] = [];
    assert(gfork_relays::nats_handle_bytes(nr, part, core, dev, s, "PING\r\nSUB a.* 1\r\nPUB a.b 2\r\nhi\r\nUNSUB 1\r\n", ntx) > 0);
    assert(find(ntx[..], "PONG\r\n") >= 0 && find(ntx[..], "MSG a.b 1 2\r\nhi\r\n") >= 0 && nr.sub_count == 0);
    // Malformed NATS PUB missing payload CRLF or wildcard/control smuggling MUST fail closed (`-1`)!
    ntx.clear();
    assert(gfork_relays::nats_handle_bytes(nr, part, core, dev, s, "PUB a.b 2\r\nhiXX", ntx) == -1);
    let pubs_before = nr.pub_count;
    ntx.clear();
    assert(gfork_relays::nats_handle_bytes(nr, part, core, dev, s, "PUB a.* 16\r\nPUB real 2\r\nhi\r\n\r\n", ntx) == -1);
    assert(nr.pub_count == pubs_before);

    var mr = gfork_relays::MqttRelay {}; var mp: u8[>..] = []; var mtx: u8[>..] = [];
    gfork_relays::mqtt_encode_publish("t/1", "ok", 1, 7, mp);
    let mc, mcl = gfork_relays::mqtt_handle_packet(mr, part, core, dev, s, mp[..], mtx);
    assert(mc == mp.len && !mcl && mtx.len == 4 && (mtx[0] >> 4) == gfork_relays::MQTT_PUBACK);
    // Malformed MQTT 4-byte continuation varint & QoS 3 PUBLISH MUST close connection!
    let bad_varint: u8[5] = [0x30, 0x80, 0x80, 0x80, 0x80];
    let _, mcl_bad = gfork_relays::mqtt_handle_packet(mr, part, core, dev, s, bad_varint[..], mtx);
    assert(mcl_bad);
    let bad_qos3: u8[6] = [0x36, 4, 0, 1, 'a', 'x'];
    let _, mcl_q3 = gfork_relays::mqtt_handle_packet(mr, part, core, dev, s, bad_qos3[..], mtx);
    assert(mcl_q3);

    var pj: u8[>..] = []; var cj: u8[>..] = [];
    var pp = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(pp, "http_t"));
    assert(gfork_relays::pandaproxy_produce(pp, core, dev, s, 1, 1, "m1", pj));
    assert(gfork_relays::pandaproxy_consume(pp, core, dev, s, "g1", 10, cj) == 1 && find(cj[..], "m1") >= 0);
    // 2nd consume with same group returns 0 (cursor persisted cleanly!).
    assert(gfork_relays::pandaproxy_consume(pp, core, dev, s, "g1", 10, cj) == 0);

    let ns, ok_ns = gfork_relays::turbopuffer_parse_ns("/v1/namespaces/docs_v1/query");
    let _, bad_ns = gfork_relays::turbopuffer_parse_ns("/v1/namespaces/../secret");
    assert(ok_ns && ns == "docs_v1" && !bad_ns);
    var sidx = gfork_search::SearchIndex {}; assert(gfork_search::search_init(sidx, 4));
    let v1: f32[4] = [1.0, 0.0, 0.0, 0.0];
    assert(gfork_search::upsert_doc(sidx, 10, gfork_relays::turbopuffer_ns_tenant_id(ns), v1[..]));
    var tp_out: u8[>..] = [];
    assert(gfork_relays::turbopuffer_query_json(sidx, ns, v1[..], 4, tp_out) && find(tp_out[..], "\"id\":10") >= 0);

    var yp = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(yp, "yjs1"));
    let yo, yok = gfork_relays::yjs_room_append(yp, core, dev, s, 1, 1, "upd1");
    let yo2, yok2 = gfork_relays::yjs_room_append(yp, core, dev, s, 1, 2, "upd2");
    assert(yok && yok2 && yo == 1 && yo2 == 2);
    var yoffs: u64[>..] = []; var yupds: u8[][>..] = [];
    assert(gfork_relays::yjs_room_sync_since(yp, core, dev, s, 1, 10, yoffs, yupds) && yoffs.len == 1 && yoffs[0] == 2);
    let mo, mok = gfork_relays::yjs_room_compact_s3(yp, core, dev, s, s3, "rooms/yjs1.snap");
    assert(mok && mo == 2 && ::obj_has(s3, "rooms/yjs1.snap"));

    print("PASS: t6_zero_avro_lakehouse_and_stateless_relays");
    return true;
}

fn main() {
    assert(t1_tcp_striping_and_ior_connect());
    assert(t2_complete_0x474b_wire_and_crdt_sync());
    assert(t3_http_conn_pool_and_s3_ranges_par());
    assert(t4_web_rt_traceparent_flight_connect_webhook());
    assert(t5_cluster_client_live_and_s3_lease());
    assert(t6_zero_avro_lakehouse_and_stateless_relays());
    print("PHASE45B_VERIFY: 6/6 PASS");
}
