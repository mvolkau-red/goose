// Track 37C-Perf-2 Wave 2B-1 Verification Suite (`io_ring` v2 + H2/HPACK/H1 + Storage Linked WriteSync):
//  1. 2-tier lazy TX pool (512x2 KiB + lazy 128x16 KiB): 12 KiB `/catalog` sends hit pool with 0 heap fallbacks!
//  2. RECV_MULTISHOT linked `SEND->ASYNC_CANCEL(HARDLINK|CQE_SKIP)->CLOSE` + Win `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS` churn
//  3. Linked `WRITE_FIXED -> FDATASYNC` (`io_ring::submit_file_write_sync` + `storage_sim::direct_write_sync`) + Win async file IOCP
//  4. Pre-baked H1 `write_response` + HPACK 200/201/404 static headers + `web_rt::h2_write_data_flow` direct fast path
import std, test, fs, io_ring, tcp, storage_sim, http, web_rt;

fn recv_exact(cfd: i64, want: i64, out: u8[>..]&) -> bool {
    out.clear();
    var tmp: u8[>..] = [];
    for _ in 0..2000 {
        if out.len >= want { break; }
        tmp.clear();
        let n = tcp::recv(cfd, tmp, want - out.len);
        if n > 0 { out.append(tmp[..n]); }
        else if n == 0 { break; }
        else { sleep_ms(1); }
    }
    return out.len == want;
}

fn test_1_two_tier_tx_pool_and_churn(s: test::Suite&) {
    let rh = io_ring::ring_new(64, 64, 2048);
    assert(rh > 0);
    defer io_ring::ring_free(rh);
    let lfd = io_ring::listen(rh, "127.0.0.1", 0, false);
    assert(lfd >= 0);
    let port = io_ring::local_port(rh);
    assert(port > 0);

    var ek: i64[>..] = [];
    var es: i64[>..] = [];
    var eg: i64[>..] = [];
    var ea: i64[>..] = [];
    var el: i64[>..] = [];

    // 1a. Keep-alive connection exercising Tier-0 (<=2 KiB) AND Tier-1 (12 KiB `/catalog`) with 0 heap fallbacks!
    let cfd = tcp::connect("127.0.0.1", port);
    assert(cfd >= 0);
    var srv_slot: i64 = -1;
    var srv_gen:  i64 = 0;
    for _ in 0..200 {
        let n = io_ring::wait(rh, ek, es, eg, ea, el, 20);
        for i in 0..n {
            if ek[i] == io_ring::EV_ACCEPT { srv_slot = es[i]; srv_gen = eg[i]; }
            else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                io_ring::release(lease);
            }
        }
        if srv_slot >= 0 { break; }
    }
    assert(srv_slot >= 0);

    let st0 = io_ring::stats(rh);
    // Send 4 x 512 B (Tier-0) + 4 x 12288 B (Tier-1) -> all 8 MUST hit TX pool with 0 heap fallbacks!
    var pay_small: u8[>..] = [];
    pay_small.resize(512, 'S');
    var pay_cat: u8[>..] = [];
    pay_cat.resize(12288, 0);
    for i in 0..12288 { pay_cat[i] = ((i * 17 + 3) & 0x7F) as! u8; }

    var data_ok = true;
    var got: u8[>..] = [];
    for round in 0..8 {
        let is_cat = (round & 1) == 1;
        let pay = if is_cat { pay_cat[..] } else { pay_small[..] };
        if !io_ring::submit_send(rh, srv_slot, srv_gen, pay) { data_ok = false; break; }
        var send_done = false;
        for _ in 0..200 {
            let n = io_ring::wait(rh, ek, es, eg, ea, el, 5);
            for i in 0..n {
                if ek[i] == io_ring::EV_SEND_DONE { send_done = true; }
                else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    io_ring::release(lease);
                }
            }
            if send_done { break; }
        }
        if !recv_exact(cfd, pay.len, got) || got[..] != pay { data_ok = false; break; }
    }
    let st1 = io_ring::stats(rh);
    let d1 = io_ring::stats_delta(st0, st1);

    // Also test a 24 KiB (>16 KiB Tier-1) send -> must fall back cleanly to heap and deliver exact bytes!
    var pay_big: u8[>..] = [];
    pay_big.resize(24576, 'B');
    if !io_ring::submit_send(rh, srv_slot, srv_gen, pay_big[..]) { data_ok = false; }
    var big_done = false;
    for _ in 0..200 {
        let n = io_ring::wait(rh, ek, es, eg, ea, el, 5);
        for i in 0..n {
            if ek[i] == io_ring::EV_SEND_DONE { big_done = true; }
            else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                io_ring::release(lease);
            }
        }
        if big_done { break; }
    }
    if !recv_exact(cfd, pay_big.len, got) || got[..] != pay_big[..] { data_ok = false; }
    let st2 = io_ring::stats(rh);
    let d2 = io_ring::stats_delta(st1, st2);

    io_ring::submit_close(rh, srv_slot, srv_gen);
    tcp::close(cfd);
    for _ in 0..100 {
        let _ = io_ring::wait(rh, ek, es, eg, ea, el, 5);
        if io_ring::active_slots(rh) == 0 { break; }
    }
    test::check(s, "two_tier_tx_pool_zero_catalog_mallocs_and_heap_fallback",
                data_ok && d1.tx_pool_hits >= 8 && d1.tx_heap_fallbacks == 0 &&
                d2.tx_heap_fallbacks >= 1 && io_ring::active_slots(rh) == 0);

    // 1b. Churn test: 12 connections with armed RECV_MULTISHOT + linked `submit_send_close`!
    var churn_ok = true;
    for _ in 0..12 {
        let cf = tcp::connect("127.0.0.1", port);
        if cf < 0 { churn_ok = false; break; }
        let req = "GET /churn HTTP/1.1\r\nConnection: close\r\n\r\n";
        let _ = tcp::send(cf, req);
        var sl: i64 = -1;
        var gn: i64 = 0;
        var got_req = false;
        var rx_tmp: u8[>..] = [];
        for _ in 0..200 {
            let n = io_ring::wait(rh, ek, es, eg, ea, el, 10);
            for i in 0..n {
                if ek[i] == io_ring::EV_ACCEPT { sl = es[i]; gn = eg[i]; }
                else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    let _ = io_ring::consume_into(lease, rx_tmp);
                    sl = es[i]; gn = eg[i];
                    got_req = true;
                }
            }
            if sl >= 0 && got_req { break; }
        }
        if !got_req || !io_ring::submit_send_close(rh, sl, gn, pay_small[..]) {
            churn_ok = false;
            tcp::close(cf);
            break;
        }
        var closed_ev = false;
        for _ in 0..200 {
            let n = io_ring::wait(rh, ek, es, eg, ea, el, 5);
            for i in 0..n {
                if ek[i] == io_ring::EV_CLOSE && es[i] == sl { closed_ev = true; }
                else if ek[i] == io_ring::EV_RECV && ea[i] >= 0 {
                    let lease = io_ring::acquire_rx(rh, es[i], ea[i], el[i]);
                    io_ring::release(lease);
                }
            }
            if closed_ev && io_ring::active_slots(rh) == 0 { break; }
        }
        if !recv_exact(cf, pay_small.len, got) || got[..] != pay_small[..] { churn_ok = false; }
        tcp::close(cf);
        for _ in 0..50 {
            if io_ring::active_slots(rh) == 0 { break; }
            let _ = io_ring::wait(rh, ek, es, eg, ea, el, 2);
        }
        if !closed_ev || io_ring::active_slots(rh) != 0 { churn_ok = false; break; }
    }
    test::check(s, "multishot_linked_send_cancel_close_and_win_skip_sync_churn", churn_ok);
}

fn test_2_linked_write_fixed_fdatasync_and_async_win_iocp(s: test::Suite&) {
    var wdir: u8[>..] = [];
    format(wdir, ".work/w2b1_io_", TARGET_OS, "_", clock_ns());
    let _ = fs::remove_tree(wdir[..]);
    assert(fs::make_dirs(wdir[..]));
    defer { let _ = fs::remove_tree(wdir[..]); }
    let fpath = fs::join(wdir[..], "linked_sync.dat");

    var d = storage_sim::DirectIoRing {};
    defer { storage_sim::direct_close(d); }
    let opened = storage_sim::direct_open(d, fpath[..], true, true, 65536, 4096);
    var ok = opened;
    if opened {
        // Write 8 x 4096 B pages via linked `direct_write_sync` (`WRITE_FIXED -> FDATASYNC`)
        var expect: u8[>..] = [];
        expect.resize(8 * 4096, 0);
        for p in 0..8 {
            for b in 0..4096 { expect[p * 4096 + b] = ((p * 53 + b * 11 + 9) & 0xFF) as! u8; }
            let r = storage_sim::direct_write_sync(d, p * 4096, expect[p * 4096..(p + 1) * 4096], true);
            if !storage_sim::io_ok(r) || r.bytes != 4096 { ok = false; }
        }
        // Read all 8 pages back in one QD=8 async `direct_read_batch` (exercises Win async IOCP + Linux READ_FIXED)
        var offs: i64[>..] = [];
        var lens: i64[>..] = [];
        for p in 0..8 { offs.push(p * 4096); lens.push(4096); }
        var got: u8[>..] = [];
        let rr = storage_sim::direct_read_batch(d, offs[..], lens[..], got);
        if !storage_sim::io_ok(rr) || rr.bytes != 8 * 4096 || got[..] != expect[..] { ok = false; }
    }
    test::check(s, "linked_write_fixed_fdatasync_and_async_file_iocp", ok);
}

fn test_3_h1_hpack_prebaked_and_h2_direct_data_flow(s: test::Suite&) {
    var ok = true;
    // 3a. Pre-baked HTTP/1.1 `write_response` for JSON, text, HTML (keep-alive & close)
    var out: u8[>..] = [];
    http::write_response(out, 200, "application/json", "{\"ok\":true}", true);
    if out[..] != "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\n{\"ok\":true}" {
        ok = false;
    }
    out.clear();
    http::write_response(out, 200, "text/plain", "hi", false);
    if out[..] != "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi" {
        ok = false;
    }
    out.clear();
    http::write_response(out, 200, "text/html; charset=utf-8", "<p>x</p>", true);
    if out[..] != "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 8\r\nConnection: keep-alive\r\n\r\n<p>x</p>" {
        ok = false;
    }
    out.clear();
    http::write_response(out, 200, "application/json", "", true);
    if out[..] != "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n" {
        ok = false;
    }
    out.clear();
    http::write_response(out, 404, "text/plain", "nope", false);
    if out[..] != "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 4\r\nConnection: close\r\n\r\nnope" {
        ok = false;
    }

    // 3b. Pre-baked HPACK static response prefixes (200, 201 JSON, 404 JSON, 404 text) decode to exact headers!
    let statuses: i64[4] = [200, 201, 404, 404];
    let status_strs: const u8[:][4] = ["200", "201", "404", "404"];
    let ctypes: const u8[:][4] = ["application/json", "application/json", "application/json", "text/plain"];
    var htab = http::HpackTable {};
    for ci in 0..4 {
        var blk: u8[>..] = [];
        http::hpack_encode_response(blk, statuses[ci], ctypes[ci], 42);
        var pos: i64 = 0;
        var dec_buf: u8[>..] = [];
        var fields: i64 = 0;
        var got_st = false;
        var got_ct = false;
        var got_cl = false;
        while pos < blk.len {
            let no, nl, vo, vl, st = http::hpack_decode_field(htab, blk[..], pos, dec_buf);
            if st < 0 { ok = false; break; }
            if st == 1 {
                let nm = dec_buf[no..no + nl];
                let vl_s = dec_buf[vo..vo + vl];
                if nm == ":status" && vl_s == status_strs[ci] { got_st = true; }
                else if nm == "content-type" && vl_s == ctypes[ci] { got_ct = true; }
                else if nm == "content-length" && vl_s == "42" { got_cl = true; }
                fields += 1;
            }
        }
        if fields != 3 || !got_st || !got_ct || !got_cl { ok = false; }
    }

    // 3c. `web_rt::h2_write_data_flow` direct fast path (`n_pending == 0`) & slow-path window stall + drain!
    var fs = web_rt::H2FlowState {};
    var fbp: bitmap_pool<web_rt::H2FlowBuf> = bitmap_pool<web_rt::H2FlowBuf> {};
    var w: u8[>..] = [];
    let body = "hello-h2-direct-fast-path";
    if !web_rt::h2_write_data_flow(fs, fbp, w, 1, body, 100) { ok = false; }
    if fs.conn_send_win != http::H2_INIT_WIN - body.len || fs.n_pending != 0 { ok = false; }
    var fh = http::H2FrameHeader {};
    let tot = http::h2_read_frame(w[..], 0, fh);
    if tot != 9 + body.len || fh.ftype != http::H2_DATA || fh.flags != http::H2_FLAG_END_STREAM ||
       fh.stream_id != 1 || w[9..9 + body.len] != body { ok = false; }

    // Now shrink conn_send_win to 5 -> forces slow path buffering & WINDOW_UPDATE drain!
    fs.conn_send_win = 5;
    w.clear();
    if !web_rt::h2_write_data_flow(fs, fbp, w, 3, "0123456789", 101) { ok = false; }
    if fs.pending_bytes != 5 || fs.n_pending != 1 || w.len != 9 + 5 { ok = false; }
    fs.conn_send_win += 100;
    web_rt::h2_drain_flow(fs, fbp, w, 102);
    if fs.pending_bytes != 0 || fs.n_pending != 0 || w.len != (9 + 5) * 2 { ok = false; }
    web_rt::h2_flow_release(fs, fbp);

    test::check(s, "h1_hpack_prebaked_and_h2_direct_data_flow", ok);
}

fn main() {
    var s = test::begin();
    test_1_two_tier_tx_pool_and_churn(s);
    test_2_linked_write_fixed_fdatasync_and_async_win_iocp(s);
    test_3_h1_hpack_prebaked_and_h2_direct_data_flow(s);
    if test::finish(s, "phase37c_perf2_w2b1") != 0 { exit(1); }
}
