// Local Fourneau HTTP & SQLite dragrace benchmark harness (Goose-native).
// Measures local loopback throughput & latency for:
//   1. Plaintext (`GET /plaintext`, keep-alive)
//   2. Echo 4 KiB (`POST /echo`, 4096-byte body)
//   3. SQLite WAL Reads + Batched Group-Commit Writes (Conduit workload)
//
// Usage: goose build -O2 bench/fourneau/dragrace.goose -o dragrace.exe && ./dragrace.exe [reqs]
import std;
import os;
import fs;
import http;
import http_io;
import tcp;
import sqlite;

struct BenchReady { port: i64 }

thread_fn bench_server(total_reqs: i64) {
    let lp = http_io::loop_new(256);
    let lfd = http_io::listen(lp, "127.0.0.1", 0, true);
    let port = http_io::local_port(lfd);
    let _ = mput(-1, BenchReady { port: port });

    var fds: i64[>..] = [];
    var kinds: i64[>..] = [];
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = http::Req { .. };
    var served: i64 = 0;
    var idle: i64 = 0;

    while served < total_reqs && idle < 30 {
        let nev = http_io::poll(lp, fds, kinds, 100);
        if nev == 0 { idle += 1; continue; }
        idle = 0;
        for i in 0..nev {
            let fd = fds[i];
            let k = kinds[i];
            if k == http_io::EV_ACCEPT {
                let _ = http_io::accept(lp, fd);
            } else if k == http_io::EV_READ {
                rbuf.clear();
                let nr = http_io::recv(fd, rbuf, 65536);
                if nr <= 0 {
                    if nr == 0 || nr == -2 { http_io::close(lp, fd); }
                    continue;
                }
                var off: i64 = 0;
                while off < rbuf.len {
                    let consumed = http::parse_request(rbuf[off..], req);
                    if consumed <= 0 { break; }
                    let slice = rbuf[off..off + consumed];
                    let path = http::req_path(slice, req);
                    wbuf.clear();
                    if path == "/plaintext" {
                        http::write_response(wbuf, 200, "text/plain", "Hello, World!", true);
                    } else if path == "/echo" {
                        http::write_response(wbuf, 200, "application/octet-stream", http::req_body(slice, req), true);
                    } else {
                        http::write_response(wbuf, 404, "text/plain", "not found", true);
                    }
                    let _ = http_io::send_all(fd, wbuf);
                    off += consumed;
                    served += 1;
                }
            } else if k == http_io::EV_CLOSE {
                http_io::close(lp, fd);
            }
        }
    }
    http_io::loop_free(lp);
}

fn main() {
    let av = args();
    var n_plain: i64 = 2000;
    var n_echo: i64 = 500;
    if av.len > 1 {
        let v, ok = parse_int(av[1]);
        if ok && v > 0 { n_plain = v; n_echo = max(100, v / 4); }
    }

    let srv = thread_spawn(bench_server, n_plain + n_echo);
    let ready = mget<BenchReady>();
    let c, ok = tcp::connect("127.0.0.1", ready.port);
    assert(ok);

    // 1. Plaintext keep-alive
    let req_pt = "GET /plaintext HTTP/1.1\r\nHost: localhost\r\n\r\n";
    var resp: u8[>..] = [];
    let t0 = clock();
    for i in 0..n_plain {
        let _ = tcp::send(c, req_pt);
        resp.clear();
        let _ = tcp::recv(c, resp);
    }
    let dt_pt = clock() - t0;
    print("[dragrace] Plaintext (", n_plain, " reqs): ", (n_plain / dt_pt) as! i64, " req/s (", (dt_pt * 1000.0) as! i64, " ms)");

    // 2. Echo 4 KiB
    var req_echo: u8[>..] = [];
    req_echo.append("POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4096\r\n\r\n");
    for i in 0..4096 { req_echo.push(('a' + ((i % 26) as! u8))); }
    let t1 = clock();
    for i in 0..n_echo {
        let _ = tcp::send(c, req_echo);
        resp.clear();
        var got: i64 = 0;
        while got < 4096 {
            let nr = tcp::recv(c, resp);
            if nr <= 0 { break; }
            got = resp.len;
        }
    }
    let dt_echo = clock() - t1;
    print("[dragrace] Echo 4KiB (", n_echo, " reqs): ", (n_echo / dt_echo) as! i64, " req/s (", (dt_echo * 1000.0) as! i64, " ms)");

    let _ = tcp::close(c);
    thread_wait(srv);

    // 3. SQLite WAL reads + group-commit writes
    var td: u8[>..] = [];
    let _ = temp_dir(td);
    var dbp: u8[>..] = [];
    fs::join(dbp, td, "fourneau_dragrace.sqlite");
    let _ = delete_file(dbp);
    let db = sqlite::open(dbp);
    let _ = sqlite::exec(db, "CREATE TABLE articles (id INTEGER PRIMARY KEY, slug TEXT NOT NULL, title TEXT NOT NULL) STRICT;");
    sqlite::close(db);

    let writer = sqlite::start_writer(dbp);
    let n_writes: i64 = 200;
    let t2 = clock();
    for i in 0..n_writes {
        let _ = mput(writer, sqlite::WriteOp {
            reply_to: -1, tag: i, stop: false,
            sql: "INSERT INTO articles(id, slug, title) VALUES (?1, ?2, ?3)",
            nparams: 3,
            p1_is_str: false, p1_i: i + 1, p1_s: "",
            p2_is_str: true,  p2_i: 0,     p2_s: "slug-item",
            p3_is_str: true,  p3_i: 0,     p3_s: "Article Title",
        });
    }
    var max_bsz: i64 = 0;
    for i in 0..n_writes {
        let ack = mget<sqlite::WriteAck>();
        if ack.batch_size > max_bsz { max_bsz = ack.batch_size; }
    }
    let dt_wr = clock() - t2;
    print("[dragrace] SQLite Group-Commit Writes (", n_writes, " ops, max_batch=", max_bsz, "): ",
          (n_writes / dt_wr) as! i64, " writes/s (", (dt_wr * 1000.0) as! i64, " ms)");

    let rdb = sqlite::open_readonly(dbp);
    let n_reads: i64 = 5000;
    let t3 = clock();
    var rsum: i64 = 0;
    for i in 0..n_reads {
        let st = sqlite::prepare(rdb, "SELECT id FROM articles WHERE id = ?1");
        let _ = sqlite::bind_i64(st, 1, (i % n_writes) + 1);
        if sqlite::step(st) == 1 { rsum += sqlite::col_i64(st, 0); }
    }
    let dt_rd = clock() - t3;
    print("[dragrace] SQLite WAL Cached Reads (", n_reads, " ops, sum=", rsum, "): ",
          (n_reads / dt_rd) as! i64, " reads/s (", (dt_rd * 1000.0) as! i64, " ms)");

    sqlite::close(rdb);
    sqlite::stop_writer(writer);
    let _ = delete_file(dbp);
}
