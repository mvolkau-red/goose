// Phase 37 / Stage 37A Track 3b Verification: Backpressure & Server Hardening.
// Verifies:
//   [1] `io_ring` per-connection `tx_q_max` (default 256 KiB, `set_tx_cap`, `tx_pending`):
//       live Slow-Read TCP peer evicted fail-closed (`tx_pending < 0`) + idle-send > cap unified eviction!
//   [2] RFC 9113 HTTP/2 outbound flow-control window (`H2FlowState` + on-demand `H2FlowBuf` pool):
//       100 KiB pause at 65,535 B, `WINDOW_UPDATE` resume, 0-byte idle `buf_idx < 0`, >256 KiB overflow reject,
//       multiplexed compaction, pre-response `WINDOW_UPDATE`, two-pass `SETTINGS` atomicity, negative window, 0-byte body.
//   [3] CoDel + Gradient2 `ilp::LoadShedder` runtime (`t_ns == 0` SimClock, healthz/readyz exemption,
//       synthetic stall -> drop -> strict `limit > dropped_limit` recovery) + `@spec::model("load_shedder")`!
//   [4] Storage WAL (`CoreConfig.max_unflushed_wal_bytes`) & S3 lag (`s3_dr::s3_lag_exceeded`) watermarks!
//   [5] `web_rt::send_503_retry_after` (HTTP/1.1 + parsed HTTP/2 HEADERS) & `submit_write3` `MAX_PENDING_WR` guard!
//   [6] Live `web_rt::serve_worker_proactor` over real TCP:
//       - HTTP/2 100 KiB `WINDOW_UPDATE` pause/resume + HTTP/2 `send_streamed` JSON (zero self-alias UB)
//       - Slowloris 1-byte-trickle attack evicted by the 1 s sweep!
//   [7] Live `web_rt::serve_worker_tls` readiness loop compile + runtime verification!
import std, os, sim, tcp, http, io_ring, web_rt, ilp, spec, gfork_core, storage_sim, slot_pool, test;
import s3_dr;

// ---- Formal `@spec::model("load_shedder")` for CoDel + Gradient2 Non-Starvation ----
@spec::model("load_shedder")
struct ShedModelState {
    limit:    i64  = 4,
    inflight: i64  = 0,
    congest:  bool = false,
}

fn spec_step(st: const ShedModelState&, em: spec::Emitter<ShedModelState>&) {
    let eff = if st.congest { max(2, st.limit / 2) } else { st.limit };
    if st.inflight < eff {
        var s1 = st;
        s1.inflight += 1;
        spec::emit(em, 0, s1);
    }
    if st.inflight > 0 {
        var s2 = st;
        s2.inflight -= 1;
        s2.congest = false;
        s2.limit = min(6, s2.limit + 1);
        spec::emit(em, 1, s2);

        var s3 = st;
        s3.inflight -= 1;
        s3.congest = true;
        s3.limit = max(2, s3.limit - 1);
        spec::emit(em, 2, s3);
    }
}

pure fn spec_inv(st: const ShedModelState&, idx: i64) -> bool {
    if idx == 0 {
        return st.limit >= 2 && st.limit <= 6 && st.inflight >= 0 && st.inflight <= 6;
    }
    return true;
}

pure fn spec_wit(st: const ShedModelState&, idx: i64) -> bool {
    if idx == 0 { return st.congest && st.limit == 2; }
    return true;
}

pure fn spec_temp(st: const ShedModelState&, idx: i64, is_q: bool) -> bool {
    let _ = is_q;
    if idx == 0 { return st.inflight < st.limit && !st.congest; } // AG EF non-starvation recovery
    return true;
}

// ---- Live TCP & HTTP/2 Helpers ----

fn put_u32be(dst: u8[:], off: i64, v: u32) {
    dst[off] = ((v >> 24) & 0xFF) as! u8;
    dst[off + 1] = ((v >> 16) & 0xFF) as! u8;
    dst[off + 2] = ((v >> 8) & 0xFF) as! u8;
    dst[off + 3] = (v & 0xFF) as! u8;
}

fn h2_make_wu(sid: u32, inc: u32, out: u8[>..]&) {
    var p: u8[4] = [0; 4];
    put_u32be(p[..], 0, inc);
    http::h2_write_frame(out, http::H2_WINDOW_UPDATE, 0, sid, p[..]);
}

thread_fn slow_read_client_worker(port: i64) {
    let c, ok = tcp::connect("127.0.0.1", port, 3000);
    if ok {
        // Deliberately NEVER call recv() so kernel sndbuf fills and io_ring TX queue overflows!
        sleep_ms(600);
        let _ = tcp::close(c);
    }
}

fn live_test_handler(c: web_rt::Ctx&) {
    let p = web_rt::ctx_path(c);
    let port = http::open_response(c.conn_fd);
    if p == "/_quit" {
        c.quit_req = true;
        web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "bye");
        return;
    }
    if p == "/big" {
        var big: u8[>..] = [];
        big.resize(100000, 0);
        for i in 0..100000 { big[i] = ((i * 13 + 7) & 255) as! u8; }
        web_rt::send_bytes(c, port, c.wbuf, 200, "application/octet-stream", big[..]);
        return;
    }
    if p == "/json" {
        web_rt::send_streamed(c, port, c.wbuf, 200, "application/json") { out =>
            out.append("{\"streamed\":true,\"ok\":1}");
        };
        return;
    }
    web_rt::send_bytes(c, port, c.wbuf, 200, "text/plain", "ok");
}

thread_fn live_server_worker(port: i64) {
    web_rt::serve_worker_proactor<false>(0, -1, "127.0.0.1", port, -1, "", false, true, 0, 1) { c =>
        live_test_handler(c);
    };
}

thread_fn live_tls_loop_worker(port: i64) {
    web_rt::serve_worker_tls(0, -1, "127.0.0.1", port, -1, "", false, true, false, 0, 0, 1) { c =>
        live_test_handler(c);
    };
}

fn tcp_send_all(fd: i64, data: const u8[:]) -> bool {
    return tcp::send(fd, data);
}

fn pick_free_port() -> i64 {
    let probe = io_ring::ring_new(8, 8, 4096);
    assert(io_ring::listen(probe, "127.0.0.1", 0, false) >= 0);
    let port = io_ring::local_port(probe);
    io_ring::ring_free(probe);
    return port;
}

fn main() {
    var t = test::begin(20261216);

    // -------------------------------------------------------------------------
    // Test 1: Live `io_ring` `tx_q_max` Slow-Read Eviction + Idle-Send Unified Cap
    // -------------------------------------------------------------------------
    {
        let ring = io_ring::ring_new(64, 64, 4096);
        assert(ring > 0);
        assert(io_ring::set_tx_cap(ring, 16384));
        assert(!io_ring::set_tx_cap(ring, 100)); // below 4096 min rejected
        let lfd = io_ring::listen(ring, "127.0.0.1", 0, false);
        assert(lfd >= 0);
        let _ = io_ring::set_skb_clamp(ring, 4096, 4096);
        let port = io_ring::local_port(ring);

        let cli = thread_spawn(slow_read_client_worker, port);
        var ev_k: i64[>..] = [];
        var ev_s: i64[>..] = [];
        var ev_g: i64[>..] = [];
        var ev_a: i64[>..] = [];
        var ev_l: i64[>..] = [];

        var conn_s: i64 = -1;
        var conn_g: i64 = 0;
        for _ in 0..40 {
            let n = io_ring::wait(ring, ev_k, ev_s, ev_g, ev_a, ev_l, 25);
            for i in 0..n {
                if ev_k[i] == io_ring::EV_ACCEPT {
                    conn_s = ev_s[i];
                    conn_g = ev_g[i];
                }
            }
            if conn_s >= 0 { break; }
        }
        assert(conn_s >= 0);

        var chunk: u8[>..] = [];
        chunk.resize(8192, 0x41);
        var evicted = false;
        // Blast 8 KiB chunks until kernel sndbuf fills + 16 KiB tx_q_max trips fail-closed eviction!
        for _ in 0..512 {
            if !io_ring::submit_send(ring, conn_s, conn_g, chunk[..]) {
                evicted = true;
                break;
            }
        }
        // Strictly require closed_pend < 0 (proves immediate CLOSING/eviction on IOCP, io_uring, AND epoll)!
        let closed_pend = io_ring::tx_pending(ring, conn_s, conn_g);
        // Drain cancel/close completions to ensure active_slots drops back cleanly.
        let _ = io_ring::wait(ring, ev_k, ev_s, ev_g, ev_a, ev_l, 50);

        // Also test idle-send > tx_q_max (20 KiB > 16 KiB cap) fails closed uniformly across all 3 backends!
        let cli2 = thread_spawn(slow_read_client_worker, port);
        var conn2_s: i64 = -1;
        var conn2_g: i64 = 0;
        for _ in 0..40 {
            let n = io_ring::wait(ring, ev_k, ev_s, ev_g, ev_a, ev_l, 25);
            for i in 0..n {
                if ev_k[i] == io_ring::EV_ACCEPT { conn2_s = ev_s[i]; conn2_g = ev_g[i]; }
            }
            if conn2_s >= 0 { break; }
        }
        assert(conn2_s >= 0);
        var big_idle: u8[>..] = [];
        big_idle.resize(20000, 0x42);
        let idle_evicted = !io_ring::submit_send(ring, conn2_s, conn2_g, big_idle[..]) &&
                           io_ring::tx_pending(ring, conn2_s, conn2_g) < 0;

        thread_wait(cli);
        thread_wait(cli2);
        io_ring::ring_free(ring);

        test::check(t, "io_ring_tx_cap_evicts_slow_reader_without_oom",
                    evicted && closed_pend < 0 && idle_evicted,
                    str("evicted=", evicted, " closed_pend=", closed_pend, " idle_evicted=", idle_evicted));
    }

    // -------------------------------------------------------------------------
    // Test 2: RFC 9113 HTTP/2 Flow Control (`H2FlowState` + On-Demand `H2FlowBuf`)
    // -------------------------------------------------------------------------
    {
        var fb_pool = bitmap_pool<web_rt::H2FlowBuf> {};
        var fs = web_rt::H2FlowState { .. };
        var body: u8[>..] = [];
        for i in 0..100000 { body.push(((i * 7 + 3) & 255) as! u8); }

        var wire: u8[>..] = [];
        assert(web_rt::h2_write_data_flow(fs, fb_pool, wire, 1, body[..], 10));
        var fh = http::H2FrameHeader { .. };
        var pos: i64 = 0;
        var rx: u8[>..] = [];
        var saw_end = false;
        while pos + 9 <= wire.len {
            let tot = http::h2_read_frame(wire, pos, fh);
            assert(tot > 0 && fh.ftype == http::H2_DATA && fh.stream_id == 1);
            assert(fh.length <= http::H2_MAX_FRAME_SIZE);
            rx.append(wire[pos + 9..pos + tot]);
            if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { saw_end = true; }
            pos += tot;
        }
        let first_ok = rx.len == 65535 && !saw_end && fs.conn_send_win == 0 &&
                       fs.pending_bytes == 34465 && fs.stalled_sec == 10 && fs.buf_idx >= 0;

        // Invalid WINDOW_UPDATE (0 inc, bad len, overflow) rejected.
        var bad_wu0: u8[4] = [0, 0, 0, 0];
        var bad_wu_ovf: u8[4] = [0x7F, 0xFF, 0xFF, 0xFF];
        let rej_bad = !web_rt::h2_apply_window_update(fs, fb_pool, 0, bad_wu0[..]) &&
                      !web_rt::h2_apply_window_update(fs, fb_pool, 0, bad_wu0[0..3]);

        // Grant connection + stream WINDOW_UPDATE -> drains remaining 34,465 B and frees H2FlowBuf (`buf_idx < 0`)!
        var wu_p: u8[4] = [0, 1, 0, 0]; // 65536
        assert(web_rt::h2_apply_window_update(fs, fb_pool, 0, wu_p[..]));
        assert(web_rt::h2_apply_window_update(fs, fb_pool, 1, wu_p[..]));
        assert(!web_rt::h2_apply_window_update(fs, fb_pool, 0, bad_wu_ovf[..]));

        wire.clear();
        web_rt::h2_drain_flow(fs, fb_pool, wire, 11);
        pos = 0;
        while pos + 9 <= wire.len {
            let tot = http::h2_read_frame(wire, pos, fh);
            assert(tot > 0 && fh.ftype == http::H2_DATA && fh.stream_id == 1);
            rx.append(wire[pos + 9..pos + tot]);
            if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { saw_end = true; }
            pos += tot;
        }
        let resumed_ok = rx.len == 100000 && rx == body && saw_end &&
                         fs.pending_bytes == 0 && fs.stalled_sec == 0 && fs.buf_idx < 0;

        // Two-pass `h2_apply_settings` atomicity: good entry + bad entry leaves `init_stream_win` UNCHANGED!
        var set_mixed: u8[12] = [0, 4, 0, 0, 0x03, 0xE8, 0, 4, 0x80, 0, 0, 0];
        let prev_init = fs.init_stream_win;
        let atomic_set = !web_rt::h2_apply_settings(fs, set_mixed[..]) && fs.init_stream_win == prev_init;

        // Pre-response `WINDOW_UPDATE`: shrink `SETTINGS_INITIAL_WINDOW_SIZE` to 0, grant sid=9 2000 B before DATA!
        var set_zero: u8[6] = [0, 4, 0, 0, 0, 0];
        assert(web_rt::h2_apply_settings(fs, set_zero[..]));
        var wu_2k: u8[4] = [0, 0, 0x07, 0xD0]; // 2000
        assert(web_rt::h2_apply_window_update(fs, fb_pool, 9, wu_2k[..]));
        wire.clear();
        assert(web_rt::h2_write_data_flow(fs, fb_pool, wire, 9, body[0..2500], 12));
        // 2000 B sent immediately from pre-response credit, 500 B queued!
        let pre_wu_ok = fs.pending_bytes == 500;

        // Negative stream window via SETTINGS shrink + multiplexed compaction across 20 reset streams!
        // Keep stream 9 stalled with 500 B while 20 other streams queue 4000 B and RST_STREAM -> MUST compact!
        var compact_ok = true;
        for si in 0..20 {
            let sid = (11 + si * 2) as! u32;
            if !web_rt::h2_write_data_flow(fs, fb_pool, wire, sid, body[0..4000], 13) {
                compact_ok = false; break;
            }
            web_rt::h2_flow_rst_stream(fs, fb_pool, sid);
        }
        compact_ok = compact_ok && fs.pending_bytes == 500 && fs.n_pending == 1;

        // >256 KiB queued overflow rejected fail-closed!
        var huge: u8[>..] = [];
        huge.resize(270000, 0x33);
        let ovf_rej = !web_rt::h2_write_data_flow(fs, fb_pool, wire, 99, huge[..], 14);

        // 0-byte body emits END_STREAM cleanly; RST_STREAM on stream 9 frees H2FlowBuf!
        wire.clear();
        let zero_ok = web_rt::h2_write_data_flow(fs, fb_pool, wire, 101, "", 15) && wire.len == 9;
        web_rt::h2_flow_rst_stream(fs, fb_pool, 9);
        let rst_ok = fs.pending_bytes == 0 && fs.stalled_sec == 0 && fs.buf_idx < 0;

        test::check(t, "h2_rfc9113_outbound_flow_control_window_and_settings",
                    first_ok && rej_bad && resumed_ok && atomic_set && pre_wu_ok && compact_ok && ovf_rej && zero_ok && rst_ok,
                    str("first=", first_ok, " rej=", rej_bad, " res=", resumed_ok, " atom=", atomic_set,
                        " pre=", pre_wu_ok, " cmp=", compact_ok, " ovf=", ovf_rej, " z=", zero_ok, " rst=", rst_ok));
    }

    // -------------------------------------------------------------------------
    // Test 3: CoDel + Gradient2 `ilp::LoadShedder` Runtime + `@spec` Formal Model
    // -------------------------------------------------------------------------
    {
        var sh = ilp::shedder_new(2, 16, 5000000, 100000000); // min=2, max=16, target=5ms, interval=100ms
        assert(sh.limit == 8);
        for _ in 0..8 { assert(ilp::shedder_try_admit(sh, "/api/work")); }
        let shed_at_cap = !ilp::shedder_try_admit(sh, "/api/work");
        let health_ok = ilp::shedder_try_admit(sh, "/healthz") && ilp::shedder_try_admit(sh, "/readyz");

        // Feed sustained latency stall starting at t_ns == 0 (verifies 0-based SimClock!) -> CoDel drops limit!
        var t_ns: i64 = 0;
        for _ in 0..8 {
            ilp::shedder_finish(sh, 25000000, t_ns);
            t_ns += 30000000;
        }
        let dropped_limit = sh.limit;
        let dropped = sh.dropping && dropped_limit < 8 && dropped_limit >= sh.min_limit;

        // Recover with healthy 1 ms RTTs -> CoDel clears dropping & limit strictly grows back!
        for _ in 0..6 {
            assert(ilp::shedder_try_admit(sh, "/api/work"));
            ilp::shedder_finish(sh, 1000000, t_ns);
            t_ns += 10000000;
        }
        let recovered = !sh.dropping && sh.limit > dropped_limit && sh.in_flight == 0;

        // Exhaustive `@spec::model("load_shedder")` BFS checking safety + non-starvation (`AG EF`)!
        let inits: ShedModelState[1] = [ShedModelState { limit: 4, inflight: 0, congest: false }];
        let acts: (const u8[:])[3] = ["admit", "finish_fast", "finish_slow"];
        let invs: (const u8[:])[1] = ["bounds"];
        let wits: (const u8[:])[1] = ["reached_min_limit"];
        let temps: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "non_starvation", kind: spec::TEMP_RESETTABLE }];
        var rep = spec::VerifyReport {};
        spec::verify_exact<ShedModelState>(inits[..], acts[..], invs[..], wits[..], temps[..],
            spec::VerifyOpts { check_deadlock: true, check_coverage: true, check_temporal: true, .. }, rep);
        print("  [@spec load_shedder: ok=", rep.ok, " states=", rep.states, " trans=", rep.transitions, "]");

        test::check(t, "codel_gradient2_load_shedder_runtime_and_spec_model",
                    shed_at_cap && health_ok && dropped && recovered && rep.ok && rep.states > 10,
                    str("cap=", shed_at_cap, " h=", health_ok, " drop=", dropped, " dlim=", dropped_limit,
                        " rec=", recovered, " lim=", sh.limit, " spec=", rep.ok));
    }

    // -------------------------------------------------------------------------
    // Test 4: Storage WAL (`max_unflushed_wal_bytes`) & S3 Lag Watermarks
    // -------------------------------------------------------------------------
    {
        var core = gfork_core::GforkCore {};
        var dev = storage_sim::SimBlockDev {};
        var s = sim::Sim {};
        sim::init_seed(s, 37332, 1000000);
        let cfg = gfork_core::CoreConfig {
            wal_zone_bytes:          65536,
            disk_cap_bytes:          262144,
            max_unflushed_wal_bytes: 8192,
            ..
        };
        assert(gfork_core::open_sim(core, dev, s, cfg));
        var val: u8[>..] = [];
        val.resize(3000, 0x55);
        let _, w1 = gfork_core::put(core, dev, s, 1, "k1", val[..], 100);
        let _, w2 = gfork_core::put(core, dev, s, 1, "k2", val[..], 101);
        let _, w3 = gfork_core::put(core, dev, s, 1, "k3", val[..], 102);
        gfork_core::freeze_warm(core);
        assert(gfork_core::flush_cold(core, dev, s));
        assert(gfork_core::rotate_wal(core, dev, s));
        let _, w4 = gfork_core::put(core, dev, s, 1, "k4", val[..], 103);

        let lag_off = !s3_dr::s3_lag_exceeded(1000, 0, 0);
        let lag_ok = !s3_dr::s3_lag_exceeded(150, 100, 50);
        let lag_hit = s3_dr::s3_lag_exceeded(151, 100, 50);

        test::check(t, "gfork_core_wal_watermark_and_s3_lag_backpressure",
                    w1 && w2 && !w3 && w4 && lag_off && lag_ok && lag_hit,
                    str("w1=", w1, " w2=", w2, " w3=", w3, " w4=", w4,
                        " lag=", lag_off, "/", lag_ok, "/", lag_hit));
    }

    // -------------------------------------------------------------------------
    // Test 5: `send_503_retry_after` (H1 + Parsed H2 HEADERS) & `MAX_PENDING_WR`
    // -------------------------------------------------------------------------
    {
        var ctx = web_rt::Ctx { keep_alive: true, .. };
        var w1: u8[>..] = [];
        web_rt::send_503_retry_after(ctx, w1, 2, "busy");
        let h1_ok = test::contains(w1, "HTTP/1.1 503 Service Unavailable") &&
                    test::contains(w1, "Retry-After: 2") &&
                    test::contains(w1, "busy");

        // Test `submit_write3` fails closed with 503 + Retry-After and `paused == false` when writer_tid < 0 / cap hit.
        var w_cap: u8[>..] = [];
        ctx.paused = false;
        ctx.writer_tid = -1;
        let wr_rej = !web_rt::submit_write3(ctx, http::open_response(1), w_cap, "INSERT", "a", "b", "c") &&
                     !ctx.paused && test::contains(w_cap, "503 Service Unavailable") &&
                     test::contains(w_cap, "Retry-After: 1");

        ctx.is_h2 = true;
        ctx.h2_sid = 5;
        ctx.h2_flow_on = true;
        ctx.h2_has_body = false;
        var w2: u8[>..] = [];
        web_rt::send_503_retry_after(ctx, w2, 7, "overloaded");
        var fh = http::H2FrameHeader { .. };
        let tot = http::h2_read_frame(w2, 0, fh);
        let h2_hdr_ok = tot == w2.len && fh.ftype == http::H2_HEADERS && fh.stream_id == 5 &&
                        test::contains(w2[9..tot], "503") && test::contains(w2[9..tot], "7") &&
                        ctx.h2_has_body && ctx.h2_body[..] == "overloaded";

        test::check(t, "web_rt_503_retry_after_h1_h2_and_submit_write3_guard",
                    h1_ok && wr_rej && h2_hdr_ok,
                    str("h1=", h1_ok, " wr_rej=", wr_rej, " h2=", h2_hdr_ok));
    }

    // -------------------------------------------------------------------------
    // Test 6: Live `serve_worker_proactor` (H2 > 64 KiB, `send_streamed`, Slowloris Trickle)
    // -------------------------------------------------------------------------
    {
        let port = pick_free_port();
        let srv = thread_spawn(live_server_worker, port);
        var c_h2: i64 = -1;
        var ok_h2 = false;
        for _ in 0..40 {
            let fd_try, ok_try = tcp::connect("127.0.0.1", port, 500);
            if ok_try { c_h2 = fd_try; ok_h2 = true; break; }
            sleep_ms(25);
        }
        assert(ok_h2);

        // (6a) Live HTTP/2 `GET /big` (100 KiB): pauses at 65,535 B, resumes on WINDOW_UPDATE!
        var req_h2: u8[>..] = [];
        req_h2.append(http::H2_PREFACE);
        http::h2_write_frame(req_h2, http::H2_SETTINGS, 0, 0, "");
        var hblk_big: u8[8] = [0x82, 0x86, 0x04, 0x04, 0x2F, 0x62, 0x69, 0x67]; // /big
        http::h2_write_frame(req_h2, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 1, hblk_big[..]);
        assert(tcp_send_all(c_h2, req_h2[..]));

        var raw: u8[>..] = [];
        var data_rx: u8[>..] = [];
        var parse_pos: i64 = 0;
        var saw_end = false;
        var fh = http::H2FrameHeader { .. };
        for _ in 0..80 {
            let nr = tcp::recv(c_h2, raw, 3000);
            if nr <= 0 { break; }
            while parse_pos + 9 <= raw.len {
                let tot = http::h2_read_frame(raw, parse_pos, fh);
                if tot <= 0 { break; }
                if fh.ftype == http::H2_DATA && fh.stream_id == 1 {
                    data_rx.append(raw[parse_pos + 9..parse_pos + tot]);
                    if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { saw_end = true; }
                }
                parse_pos += tot;
            }
            if data_rx.len >= 65535 { break; }
        }
        let live_h2_paused = data_rx.len == 65535 && !saw_end;

        var wu: u8[>..] = [];
        h2_make_wu(0, 65536, wu);
        h2_make_wu(1, 65536, wu);
        assert(tcp_send_all(c_h2, wu[..]));
        for _ in 0..80 {
            let nr = tcp::recv(c_h2, raw, 3000);
            if nr <= 0 { break; }
            while parse_pos + 9 <= raw.len {
                let tot = http::h2_read_frame(raw, parse_pos, fh);
                if tot <= 0 { break; }
                if fh.ftype == http::H2_DATA && fh.stream_id == 1 {
                    data_rx.append(raw[parse_pos + 9..parse_pos + tot]);
                    if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { saw_end = true; }
                }
                parse_pos += tot;
            }
            if saw_end { break; }
        }
        var byte_match = data_rx.len == 100000 && saw_end;
        if byte_match {
            for i in 0..100000 {
                if data_rx[i] != (((i * 13 + 7) & 255) as! u8) { byte_match = false; break; }
            }
        }

        // (6b) Live HTTP/2 `GET /json` (`send_streamed` staged in `ctx.h2_body` -> zero self-alias UB!)
        var req_j: u8[>..] = [];
        var hblk_j: u8[9] = [0x82, 0x86, 0x04, 0x05, 0x2F, 0x6A, 0x73, 0x6F, 0x6E]; // /json
        http::h2_write_frame(req_j, http::H2_HEADERS, http::H2_FLAG_END_HEADERS | http::H2_FLAG_END_STREAM, 3, hblk_j[..]);
        assert(tcp_send_all(c_h2, req_j[..]));
        var json_rx: u8[>..] = [];
        var json_end = false;
        for _ in 0..40 {
            let nr = tcp::recv(c_h2, raw, 2000);
            if nr <= 0 { break; }
            while parse_pos + 9 <= raw.len {
                let tot = http::h2_read_frame(raw, parse_pos, fh);
                if tot <= 0 { break; }
                if fh.ftype == http::H2_DATA && fh.stream_id == 3 {
                    json_rx.append(raw[parse_pos + 9..parse_pos + tot]);
                    if (fh.flags & http::H2_FLAG_END_STREAM) != 0 { json_end = true; }
                }
                parse_pos += tot;
            }
            if json_end { break; }
        }
        let streamed_ok = json_end && json_rx[..] == "{\"streamed\":true,\"ok\":1}";
        let _ = tcp::close(c_h2);

        // (6c) Live Slowloris 1-byte-trickle attack -> STILL evicted after ~1-2 s!
        let c_slow, ok_sl = tcp::connect("127.0.0.1", port, 3000);
        assert(ok_sl);
        assert(tcp_send_all(c_slow, "GET /healthz HTTP/1.1\r\n"));
        let t_sl0 = clock_ns();
        var trickled_evicted = false;
        for _ in 0..12 {
            sleep_ms(350);
            if !tcp_send_all(c_slow, "X-Slow: 1\r\n") {
                trickled_evicted = true;
                break;
            }
            var probe_b: u8[>..] = [];
            let nr = tcp::recv(c_slow, probe_b, 20);
            if nr == 0 {
                trickled_evicted = true;
                break;
            }
        }
        let sl_ms = (clock_ns() - t_sl0) / 1000000;
        let _ = tcp::close(c_slow);
        let slowloris_ok = trickled_evicted && sl_ms >= 900 && sl_ms <= 5000;

        let c_q, ok_q = tcp::connect("127.0.0.1", port, 3000);
        if ok_q {
            let _ = tcp_send_all(c_q, "GET /_quit HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
            var qbuf: u8[>..] = [];
            let _ = tcp::recv(c_q, qbuf, 1000);
            let _ = tcp::close(c_q);
        }
        thread_wait(srv);

        test::check(t, "live_web_rt_h2_window_update_streamed_and_slowloris_trickle",
                    live_h2_paused && byte_match && streamed_ok && slowloris_ok,
                    str("h2_pause=", live_h2_paused, " h2_match=", byte_match,
                        " streamed=", streamed_ok, " slowloris=", slowloris_ok, " sl_ms=", sl_ms));
    }

    // -------------------------------------------------------------------------
    // Test 7: Live `serve_worker_tls` Readiness Loop (Compile + Runtime Parity)
    // -------------------------------------------------------------------------
    {
        let port = pick_free_port();
        let srv = thread_spawn(live_tls_loop_worker, port);
        var c: i64 = -1;
        var ok_c = false;
        for _ in 0..40 {
            let fd_try, ok_try = tcp::connect("127.0.0.1", port, 500);
            if ok_try { c = fd_try; ok_c = true; break; }
            sleep_ms(25);
        }
        assert(ok_c);
        assert(tcp_send_all(c, "GET /_quit HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
        var resp: u8[>..] = [];
        let _ = tcp::recv(c, resp, 2000);
        let _ = tcp::close(c);
        thread_wait(srv);
        test::check(t, "live_web_rt_tls_readiness_loop_verified",
                    test::contains(resp, "200 OK") && test::contains(resp, "bye"),
                    str("resp_len=", resp.len));
    }

    let rc = test::finish(t, "phase37a_track3b_backpressure");
    if rc != 0 { exit(rc); }
}
