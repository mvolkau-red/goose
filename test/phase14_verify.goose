// Phase 14 verification suite (Fourneau Core Engine):
//   1. SWAR HTTP/1.1 parser, headers, keep-alive, URL decode, query & route params
//   2. HTTP/2 binary framing, HPACK static+dynamic table roundtrip, & H2Conn flow-control invariants
//   3. Vendored SQLite 3.49.1 STRICT tables, prepared stmt cache, WAL multi-reader + group-commit
//      writer actor (`sqlite::writer_actor`), verified against `stdlib/linearize.goose`!
//   4. Live `packages/http_io` + `coro fn` loopback HTTP/1.1 server (GET /plaintext + POST /echo)
import std;
import os;
import fs;
import http;
import http_io;
import tcp;
import sqlite;
import linearize;
import test;

// ---- Linearizability reference model for SQLite key-value counter (kind 0=READ, 1=SET) ----
struct KvOp { kind: i64, arg: i64 }
pure fn kv_step(st: i64, op: KvOp) -> linearize::StepRes<i64, i64> {
    if op.kind == 0 { return linearize::StepRes<i64, i64> { next: st, res: st, ok: true }; }
    return linearize::StepRes<i64, i64> { next: op.arg, res: op.arg, ok: true };
}
pure fn kv_eq(a: i64, b: i64) -> bool { return a == b; }
pure fn kv_hash(st: i64) -> u64 { return hash_mix(st as! u64); }

fn test_http1_and_routes(t: test::Suite&) {
    var req = http::Req { .. };
    let raw = "POST /api/articles/hello-world?tag=goose+lang&q=%2Ffast HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\nhello world";
    let n = http::parse_request(raw, req);
    test::eq_i64(t, "http1_parse_consumed", n, raw.len);
    test::eq_str(t, "http1_method", http::req_method(raw, req), "POST");
    test::eq_str(t, "http1_path", http::req_path(raw, req), "/api/articles/hello-world");
    test::eq_str(t, "http1_body", http::req_body(raw, req), "hello world");
    test::eq_str(t, "http1_header_ci", http::req_header(raw, req, "content-type"), "text/plain");
    test::check(t, "http1_keep_alive", req.keep_alive);

    // Partial request returns 0
    test::eq_i64(t, "http1_partial_returns_0", http::parse_request(raw[..raw.len - 2], req), 0);

    // Percent-decoded query parameters
    var qv: u8[>..] = [];
    test::check(t, "http1_query_tag", http::query_param(http::req_query(raw, req), "tag", qv) && qv == "goose lang");
    test::check(t, "http1_query_q", http::query_param(http::req_query(raw, req), "q", qv) && qv == "/fast");

    // Zero-copy route matching
    var slug: u8[>..] = [];
    test::check(t, "http1_match_route_ok", http::match_route("/api/articles/{slug}", http::req_path(raw, req), slug) && slug == "hello-world");
    test::check(t, "http1_match_route_miss", !http::match_route("/api/users/{id}", http::req_path(raw, req), slug));
}

fn test_http2_and_hpack(t: test::Suite&) {
    // 1. HPACK encode/decode static + dynamic table roundtrip
    var enc: u8[>..] = [];
    http::hpack_encode_request(enc, "GET", "/plaintext");
    // Also add an incrementally indexed custom header: x-engine: fourneau
    http::hpack_encode_int(enc, 0, 6, 64);
    http::hpack_encode_str(enc, "x-engine");
    http::hpack_encode_str(enc, "fourneau");
    // Re-reference the newly added dynamic entry at index 62!
    http::hpack_encode_int(enc, 62, 7, 128);

    var tbl = http::HpackTable { .. };
    var obuf: u8[>..] = [];
    var no: i64[>..] = []; var nl: i64[>..] = [];
    var vo: i64[>..] = []; var vl: i64[>..] = [];
    let ok_dec = http::hpack_decode_block(tbl, enc, obuf, no, nl, vo, vl);
    test::check(t, "hpack_decode_ok", ok_dec && no.len == 5);
    test::eq_str(t, "hpack_method", obuf[vo[0]..vo[0] + vl[0]], "GET");
    test::eq_str(t, "hpack_path", obuf[vo[1]..vo[1] + vl[1]], "/plaintext");
    test::eq_str(t, "hpack_dyn_indexed_name", obuf[no[4]..no[4] + nl[4]], "x-engine");
    test::eq_str(t, "hpack_dyn_indexed_val", obuf[vo[4]..vo[4] + vl[4]], "fourneau");

    // 2. HTTP/2 frame codec roundtrip
    var wire: u8[>..] = [];
    http::h2_write_frame(wire, http::H2_HEADERS, http::H2_FLAG_END_STREAM | http::H2_FLAG_END_HEADERS, 1, enc);
    var fh = http::H2FrameHeader { .. };
    let fsz = http::h2_read_frame(wire, 0, fh);
    test::eq_i64(t, "h2_frame_len", fsz, 9 + enc.len);
    test::eq_i64(t, "h2_frame_type", fh.ftype, http::H2_HEADERS);
    test::eq_i64(t, "h2_frame_stream_id", fh.stream_id, 1);

    // 3. H2Conn stream & flow-control invariants (matching docs/design/http2_conn.tla)
    var conn = http::H2Conn { .. };
    test::check(t, "h2_open_stream_1", http::h2_open_stream(conn, 1, true));
    test::check(t, "h2_reject_non_increasing_id", !http::h2_open_stream(conn, 1, true));
    test::check(t, "h2_reject_even_client_id", !http::h2_open_stream(conn, 2, true));
    test::check(t, "h2_consume_window", http::h2_consume_send_window(conn, 1, 1000));
    test::eq_i64(t, "h2_conn_win_updated", conn.conn_win, 64535);
    test::check(t, "h2_reject_over_window", !http::h2_consume_send_window(conn, 1, 70000));
    test::check(t, "h2_window_update", http::h2_apply_window_update(conn, 1, 500));
    http::h2_send_goaway(conn);
    test::check(t, "h2_no_new_stream_after_goaway", !http::h2_open_stream(conn, 3, true));
}

fn test_sqlite_wal_and_linearizability(t: test::Suite&) {
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var db_path: u8[>..] = [];
    fs::join(db_path, td, "goose_phase14_test.sqlite");
    let _ = delete_file(db_path);

    let db = sqlite::open(db_path);
    test::check(t, "sqlite_open_ok", db != 0);
    let ok_ddl = sqlite::exec(db, "CREATE TABLE kv (id INTEGER PRIMARY KEY, val INTEGER NOT NULL, label TEXT NOT NULL) STRICT; INSERT INTO kv(id, val, label) VALUES (1, 0, 'init');");
    test::check(t, "sqlite_strict_ddl_ok", ok_ddl);
    sqlite::close(db);

    // Start dedicated group-commit writer actor + separate WAL read-only connection
    let writer = sqlite::start_writer(db_path);
    let rcap = sqlite::open_read_cap(db_path);
    let rdb = sqlite::read_handle(rcap);
    test::check(t, "sqlite_wal_readonly_open", rdb != 0);

    // Submit 8 burst writes simultaneously so the writer actor group-commits them in a batch!
    var hist = linearize::History<KvOp, i64> { .. };
    var t_clk: i64 = 0;
    for k in 1..9 {
        let _ = mput(writer, sqlite::WriteOp {
            tag: k, nparams: 2, p1_i: k * 10,
            sql: "UPDATE kv SET val = ?1, label = ?2 WHERE id = 1",
            p2_s: "batched", flags: sqlite::OP_P2_STR, ..
        });
    }
    var max_batch: i64 = 0;
    var all_acked = true;
    for k in 1..9 {
        let ack = mget<sqlite::WriteAck>();
        if !ack.ok { all_acked = false; }
        if ack.batch_size > max_batch { max_batch = ack.batch_size; }
        // Record overlapping burst interval [0..10] for all 8 writes
        linearize::record(hist, ack.tag, 0, 10, KvOp { kind: 1, arg: ack.tag * 10 }, ack.tag * 10);
    }
    test::check(t, "sqlite_writer_all_acked", all_acked);
    print("  [sqlite] group-commit max batch_size = ", max_batch);

    // WAL read strictly after the burst must see the final value (80)
    let st = sqlite::prepare(rdb, "SELECT val, label FROM kv WHERE id = 1");
    test::check(t, "sqlite_wal_read_row", sqlite::step(st) == 1);
    let final_v = sqlite::col_i64(st, 0);
    var lbl: u8[>..] = [];
    sqlite::col_text(st, 1, lbl);
    test::eq_i64(t, "sqlite_wal_final_val", final_v, 80);
    test::eq_str(t, "sqlite_wal_final_label", lbl, "batched");
    linearize::record(hist, 99, 11, 12, KvOp { kind: 0, arg: 0 }, final_v);

    // Verify linearizability of the concurrent burst + WAL read!
    var order: i64[>..] = [];
    test::check(t, "sqlite_wal_history_linearizable",
                linearize::check(hist, 0, order, kv_step, kv_eq, kv_hash).linearizable);

    sqlite::close(rdb);
    sqlite::stop_writer(writer);
    let _ = delete_file(db_path);
}

// ---- Live loopback `http_io` + `coro fn` HTTP/1.1 server test ----
coro fn handle_http_bytes(raw: const u8[:], req: http::Req&, out: u8[>..]&) -> bool {
    let n = http::parse_request(raw, req);
    if n <= 0 { return false; }
    yield 1;
    let method = http::req_method(raw, req);
    let path = http::req_path(raw, req);
    if method == "GET" && path == "/plaintext" {
        http::write_response(out, 200, "text/plain", "Hello, World!", req.keep_alive);
    } else if method == "POST" && path == "/echo" {
        http::write_response(out, 200, "application/octet-stream", http::req_body(raw, req), req.keep_alive);
    } else {
        http::write_response(out, 404, "text/plain", "not found", req.keep_alive);
    }
    return true;
}

struct ServerReady { port: i64 }

thread_fn mini_http_server(max_reqs: i64) {
    let lp = http_io::loop_new(64);
    let lfd = http_io::listen(lp, "127.0.0.1", 0, true);
    let port = http_io::local_port(lfd);
    let _ = mput(-1, ServerReady { port: port });

    var fds: i64[>..] = [];
    var kinds: i64[>..] = [];
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = http::Req { .. };
    var served: i64 = 0;
    var idle: i64 = 0;

    while served < max_reqs && idle < 25 {
        let nev = http_io::poll(lp, fds, kinds, 200);
        if nev == 0 { idle += 1; continue; }
        idle = 0;
        for i in 0..nev {
            let fd = fds[i];
            let k = kinds[i];
            if k == http_io::EV_ACCEPT {
                let _ = http_io::accept(lp, fd);
            } else if k == http_io::EV_READ {
                rbuf.clear();
                let nr = http_io::recv(fd, rbuf, 16384);
                if nr <= 0 {
                    if nr == 0 || nr == -2 { http_io::close(lp, fd); }
                    continue;
                }
                // Drive coro fn flat-frame handler directly into reusable `wbuf`
                wbuf.clear();
                var h = handle_http_bytes { raw: rbuf, req: req, out: wbuf };
                loop {
                    let _, more = resume(h);
                    if !more { break; }
                }
                if result(h) && wbuf.len > 0 {
                    let _ = http_io::send_all(fd, wbuf);
                    served += 1;
                }
            } else if k == http_io::EV_CLOSE {
                http_io::close(lp, fd);
            }
        }
    }
    http_io::loop_free(lp);
}

fn test_live_http_io_server(t: test::Suite&) {
    let lp0 = http_io::loop_new(16);
    print("  [http_io] backend = ", http_io::backend_name(lp0));
    http_io::loop_free(lp0);

    let srv = thread_spawn(mini_http_server, 2);
    let ready = mget<ServerReady>();
    test::check(t, "http_io_server_bound_port", ready.port > 0);

    let c, ok_conn = tcp::connect("127.0.0.1", ready.port);
    test::check(t, "http_io_client_connected", ok_conn);

    // 1. GET /plaintext over keep-alive
    let _ = tcp::send(c, "GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n");
    var r1: u8[>..] = [];
    let _ = tcp::recv(c, r1);
    test::check(t, "http_io_get_plaintext",
                test::contains(r1, "200 OK") && test::contains(r1, "Hello, World!"), r1);

    // 2. POST /echo on the SAME keep-alive connection
    let _ = tcp::send(c, "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 13\r\n\r\nfourneau-echo");
    var r2: u8[>..] = [];
    let _ = tcp::recv(c, r2);
    test::check(t, "http_io_post_echo_keepalive",
                test::contains(r2, "200 OK") && test::contains(r2, "fourneau-echo"), r2);

    let _ = tcp::close(c);
    thread_wait(srv);
}

fn main() {
    var t = test::begin();
    test_http1_and_routes(t);
    test_http2_and_hpack(t);
    test_sqlite_wal_and_linearizability(t);
    test_live_http_io_server(t);
    let rc = test::finish(t, "phase14");
    if rc != 0 { exit(rc); }
}
