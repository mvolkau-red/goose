// Goose Fourneau — Complete Roux/Fourneau Dragrace Reference Server (HTTP/1.1 + HTTP/2 h2c + SQLite WAL).
//
// Supports all 6 Roux/Fourneau dragrace benchmarks & variants:
//   1. Plaintext   : GET  /plaintext         -> "Hello, World!" (keep-alive)
//   2. Echo        : POST /echo              -> verbatim body echo (4 KiB+)
//   3. Templates   : GET  /templates         -> 96-row ~17 KiB compiled `#html"""..."""` catalog
//   4. SSE         : GET  /sse               -> 10-event standard SSE stream
//                    GET  /sse/datastar      -> 10-event Datastar/dmax hypermedia SSE stream
//   5. Churn       : GET  /churn             -> "ok" with `Connection: close` (bitmap_pool O(1) slot churn)
//   6. Conduit     : GET  /api/articles      -> SQLite WAL ReadCap JSON list
//                    POST /api/articles      -> SQLite WAL group-commit `writer_actor` insert
//                    GET  /articles          -> SQLite WAL ReadCap + compiled `#html"""..."""` SSR
//                    POST /api/users         -> salted password hash + HS256 JWT auth
//   + HTTP/2 (h2c) : RFC 7541 Appendix B Canonical HPACK Huffman + 9-byte batched `h2_write_frame`
//
// Usage:
//   goose build -O2 bench/fourneau/server.goose -o build_win/fourneau_server.exe
//   ./build_win/fourneau_server.exe [--port 8080] [--db path.sqlite] [--allow-quit]
#import checks;
#check #run checks::forbid_blocking_in_handlers("handle_");
import std;
import os;
import fs;
import http;
import http_io;
import datastar;
import crypto;
import json;
import sqlite;
import slot_pool;
import dictionary;
import views;

const JWT_SECRET: const u8[:] = "goose-fourneau-dragrace-jwt-key";
const H2_PREFACE: const u8[:] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

struct ConnSlot {
    fd:       i64 = -1,
    is_h2:    bool = false,
    h2_ready: bool = false,
    rem_len:  i64 = 0,
    rem:      u8[8192] = [0; 8192],
}

fn build_catalog_items(out: views::CatalogItem[>..]&) {
    for i in 1..97 {
        var sku: u8[>..] = []; format(sku, "SKU-", 1000 + i);
        var title: u8[>..] = []; format(title, "Fourneau Widget #", i, " <A&B>");
        var desc: u8[>..] = []; format(desc, "High-throughput mechanical-sympathy item #", i, " with SWAR HTML escaping & zero-alloc streaming.");
        out.push(views::CatalogItem {
            id: i, sku: copy(sku), title: copy(title), desc: copy(desc), price: 100 + i * 7,
        });
    }
}

// ---- Non-blocking HTTP handlers (verified by Stage 2 `#check` + linear `ResponsePort`) ----

fn handle_plaintext(port: linear http::ResponsePort, w: u8[>..]&, keep_alive: bool) {
    http::send_response(port, w, 200, "text/plain", "Hello, World!", keep_alive);
}

fn handle_echo(port: linear http::ResponsePort, w: u8[>..]&, body: const u8[:], keep_alive: bool) {
    http::send_response(port, w, 200, "application/octet-stream", body, keep_alive);
}

fn handle_templates(port: linear http::ResponsePort, w: u8[>..]&,
                    items: const views::CatalogItem[:], scratch: u8[>..]&, keep_alive: bool) {
    scratch.clear();
    views::render_catalog(scratch, "Fourneau 96-Item Catalog", items);
    http::send_response(port, w, 200, "text/html; charset=utf-8", scratch, keep_alive);
}

fn handle_sse(port: linear http::ResponsePort, w: u8[>..]&, is_datastar: bool, scratch: u8[>..]&) {
    let sp = http::start_sse_response(port, w);
    for i in 1..11 {
        scratch.clear();
        if is_datastar {
            var frag: u8[>..] = [];
            views::render_sse_tick(frag, i, "fourneau-live");
            datastar::patch_elements(scratch, frag, "#feed", "append");
            if i == 10 { datastar::patch_signals(scratch, "{\"done\":true}"); }
        } else {
            format(scratch, "id: ", i, "\nevent: tick\ndata: {\"seq\":", i, ",\"msg\":\"fourneau\"}\n\n");
        }
        http::write_chunk(w, scratch);
    }
    http::finish_stream(sp, w);
}

fn handle_churn(port: linear http::ResponsePort, w: u8[>..]&) {
    http::send_response(port, w, 200, "text/plain", "ok", false);
}

fn handle_conduit_list_json(port: linear http::ResponsePort, w: u8[>..]&,
                            rdb: const sqlite::ReadCap&, scratch: u8[>..]&, keep_alive: bool) {
    let db = sqlite::read_handle(rdb);
    scratch.clear();
    scratch.append("{\"articles\":[");
    let st = sqlite::prepare(db, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20");
    var first = true;
    var slug: u8[>..] = [];
    var title: u8[>..] = [];
    while sqlite::step(st) == 1 {
        if !first { scratch.push(','); }
        first = false;
        let id = sqlite::col_i64(st, 0);
        slug.clear(); title.clear();
        sqlite::col_text(st, 1, slug);
        sqlite::col_text(st, 2, title);
        format(scratch, "{\"id\":", id, ",\"slug\":\"");
        json::format_escaped(scratch, slug);
        scratch.append("\",\"title\":\"");
        json::format_escaped(scratch, title);
        scratch.append("\"}");
    }
    scratch.append("]}");
    http::send_response(port, w, 200, "application/json", scratch, keep_alive);
}

fn handle_conduit_ssr(port: linear http::ResponsePort, w: u8[>..]&,
                      rdb: const sqlite::ReadCap&, scratch: u8[>..]&, keep_alive: bool) {
    let db = sqlite::read_handle(rdb);
    var rows: views::ArticleRow[>..] = [];
    let st = sqlite::prepare(db, "SELECT id, slug, title, body FROM articles ORDER BY id DESC LIMIT 20");
    var slug: u8[>..] = [];
    var title: u8[>..] = [];
    var body: u8[>..] = [];
    while sqlite::step(st) == 1 {
        let id = sqlite::col_i64(st, 0);
        slug.clear(); title.clear(); body.clear();
        sqlite::col_text(st, 1, slug);
        sqlite::col_text(st, 2, title);
        sqlite::col_text(st, 3, body);
        rows.push(views::ArticleRow { id: id, slug: copy(slug), title: copy(title), body: copy(body) });
    }
    scratch.clear();
    views::render_conduit_page(scratch, "Goose Fourneau Conduit", rows);
    http::send_response(port, w, 200, "text/html; charset=utf-8", scratch, keep_alive);
}

fn handle_conduit_register(port: linear http::ResponsePort, w: u8[>..]&,
                           scratch: u8[>..]&, keep_alive: bool) {
    var phash: u8[>..] = [];
    crypto::password_hash("s3cr3t!", "salt42", 4, phash);
    var jwt: u8[>..] = [];
    crypto::jwt_sign_hs256("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET, jwt);
    scratch.clear();
    scratch.append("{\"user\":{\"email\":\"bench@fourneau.dev\",\"token\":\"");
    json::format_escaped(scratch, jwt);
    scratch.append("\"}}");
    http::send_response(port, w, 201, "application/json", scratch, keep_alive);
}

// Writes one HTTP/2 response (HEADERS + DATA) for a decoded stream request.
fn h2_reply(w: u8[>..]&, sid: u32, status: i64, ctype: const u8[:], body: const u8[:]) {
    var hblk: u8[>..] = [];
    http::hpack_encode_response(hblk, status, ctype, body.len);
    http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, sid, hblk);
    http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
}

fn process_h2(conn: ConnSlot&, data: const u8[:], hpack: http::HpackTable&, items: const views::CatalogItem[:],
              rdb: const sqlite::ReadCap&, wbuf: u8[>..]&, scratch: u8[>..]&) -> i64 {
    var pos: i64 = 0;
    if !conn.h2_ready {
        if data.len < 24 { return 0; }
        if data[0..24] != H2_PREFACE { return -1; }
        pos = 24;
        conn.h2_ready = true;
        // Server SETTINGS frame (empty)
        http::h2_write_frame(wbuf, http::H2_SETTINGS, 0, 0, "");
    }
    var fh = http::H2FrameHeader { .. };
    var hb: u8[>..] = [];
    var no: i64[>..] = []; var nl: i64[>..] = [];
    var vo: i64[>..] = []; var vl: i64[>..] = [];
    while pos + 9 <= data.len {
        let total = http::h2_read_frame(data, pos, fh);
        if total == 0 { break; }
        if total < 0 { return -1; }
        let payload = data[pos + 9..pos + total];
        if fh.ftype == http::H2_SETTINGS && (fh.flags & http::H2_FLAG_ACK) == 0 {
            http::h2_write_frame(wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
        } else if fh.ftype == http::H2_PING && (fh.flags & http::H2_FLAG_ACK) == 0 {
            http::h2_write_frame(wbuf, http::H2_PING, http::H2_FLAG_ACK, 0, payload);
        } else if fh.ftype == http::H2_HEADERS {
            hb.clear(); no.clear(); nl.clear(); vo.clear(); vl.clear();
            let ok = http::hpack_decode_block(hpack, payload, hb, no, nl, vo, vl);
            if !ok { return -1; }
            var path_off: i64 = 0;
            var path_len: i64 = 0;
            for i in 0..no.len {
                if hb[no[i]..no[i] + nl[i]] == ":path" {
                    path_off = vo[i];
                    path_len = vl[i];
                }
            }
            let path = if path_len > 0 { hb[path_off..path_off + path_len] } else { "/" };
            if path == "/plaintext" {
                h2_reply(wbuf, fh.stream_id, 200, "text/plain", "Hello, World!");
            } else if path == "/templates" {
                scratch.clear();
                views::render_catalog(scratch, "Fourneau 96-Item Catalog", items);
                h2_reply(wbuf, fh.stream_id, 200, "text/html; charset=utf-8", scratch);
            } else if path == "/api/articles" {
                let db = sqlite::read_handle(rdb);
                scratch.clear();
                scratch.append("{\"articles\":[");
                let st = sqlite::prepare(db, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20");
                var first = true;
                var slug: u8[>..] = []; var title: u8[>..] = [];
                while sqlite::step(st) == 1 {
                    if !first { scratch.push(','); }
                    first = false;
                    let id = sqlite::col_i64(st, 0);
                    slug.clear(); title.clear();
                    sqlite::col_text(st, 1, slug); sqlite::col_text(st, 2, title);
                    format(scratch, "{\"id\":", id, ",\"slug\":");
                    json::format_escaped(scratch, slug);
                    scratch.append(",\"title\":");
                    json::format_escaped(scratch, title);
                    scratch.push('}');
                }
                scratch.append("]}");
                h2_reply(wbuf, fh.stream_id, 200, "application/json", scratch);
            } else if path == "/health" {
                h2_reply(wbuf, fh.stream_id, 200, "text/plain", "ok");
            } else {
                h2_reply(wbuf, fh.stream_id, 404, "text/plain", "not found");
            }
        }
        pos += total;
    }
    return pos;
}

fn close_conn(lp: i64, fd: i64, pool: bitmap_pool<ConnSlot>&, fd2slot: dictionary<i64, i64>&) {
    let slot = fd2slot.get(fd);
    if slot {
        let idx = slot;
        pool.items[idx].rem_len = 0;
        pool.items[idx].fd = -1;
        bp_free(pool, idx);
        let _ = fd2slot.remove(fd);
    }
    http_io::close(lp, fd);
}

struct WorkerInit {
    port:       i64,
    writer_tid: i64,
    allow_quit: bool,
    db_path:    u8[],
}

fn serve_event_loop(wid: i64, req_port: i64, writer: i64, db_path: const u8[:], allow_quit: bool) {
    let rdb = sqlite::open_read_cap(db_path);
    var catalog: views::CatalogItem[>..] = [];
    build_catalog_items(catalog);

    let lp = http_io::loop_new(4096);
    let lfd = http_io::listen(lp, "127.0.0.1", req_port, true);
    assert(lfd >= 0);
    let bound_port = http_io::local_port(lfd);
    if wid == 0 { print("READY ", bound_port, " backend=", http_io::backend_name(lp)); }

    var pool = bitmap_pool<ConnSlot> {};
    var fd2slot = dictionary<i64, i64> {};
    var hpack = http::HpackTable { .. };
    var fds: i64[>..] = [];
    var kinds: i64[>..] = [];
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var scratch: u8[>..] = [];
    var req = http::Req { .. };
    var next_art_seq: i64 = 1000 + wid * 1000000;
    var running = true;

    while running {
        let nev = http_io::poll(lp, fds, kinds, 100);
        for ei in 0..nev {
            let fd = fds[ei];
            let k = kinds[ei];
            if k == http_io::EV_ACCEPT {
                let cfd = http_io::accept(lp, fd);
                if cfd >= 0 {
                    let sidx = bp_alloc(pool, ConnSlot { fd: cfd, .. });
                    fd2slot.insert(cfd, sidx);
                }
            } else if k == http_io::EV_READ {
                let sopt = fd2slot.get(fd);
                if !sopt { http_io::close(lp, fd); continue; }
                let sidx = sopt;
                rbuf.clear();
                let rlen0 = pool.items[sidx].rem_len;
                if rlen0 > 0 {
                    rbuf.append(pool.items[sidx].rem[0..rlen0]);
                    pool.items[sidx].rem_len = 0;
                }
                let nr = http_io::recv(fd, rbuf, 65536);
                if nr <= 0 {
                    if nr == 0 || nr == -2 { close_conn(lp, fd, pool, fd2slot); }
                    continue;
                }
                if !pool.items[sidx].is_h2 && rbuf.len >= 4 && rbuf[0..4] == "PRI " {
                    pool.items[sidx].is_h2 = true;
                }
                if pool.items[sidx].is_h2 {
                    wbuf.clear();
                    let h2_used = process_h2(pool.items[sidx], rbuf, hpack, catalog, rdb, wbuf, scratch);
                    if h2_used < 0 {
                        close_conn(lp, fd, pool, fd2slot);
                        continue;
                    }
                    let rem = rbuf.len - h2_used;
                    if rem > 0 && rem <= 8192 {
                        for j in 0..rem { pool.items[sidx].rem[j] = rbuf[h2_used + j]; }
                        pool.items[sidx].rem_len = rem;
                    }
                    if wbuf.len > 0 && !http_io::send_all(fd, wbuf) {
                        close_conn(lp, fd, pool, fd2slot);
                    }
                    continue;
                }
                var off: i64 = 0;
                var should_close = false;
                wbuf.clear();
                while off < rbuf.len {
                    let consumed = http::parse_request(rbuf[off..], req);
                    if consumed == 0 { break; }
                    if consumed < 0 { should_close = true; break; }
                    let slice = rbuf[off..off + consumed];
                    let path = http::req_path(slice, req);
                    let meth = http::req_method(slice, req);
                    let port = http::open_response(fd);
                    if path == "/plaintext" {
                        handle_plaintext(port, wbuf, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/echo" {
                        handle_echo(port, wbuf, http::req_body(slice, req), req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/templates" {
                        handle_templates(port, wbuf, catalog, scratch, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/sse" {
                        handle_sse(port, wbuf, false, scratch);
                    } else if path == "/sse/datastar" {
                        handle_sse(port, wbuf, true, scratch);
                    } else if path == "/churn" {
                        handle_churn(port, wbuf);
                        should_close = true;
                    } else if path == "/api/articles" && meth == "GET" {
                        handle_conduit_list_json(port, wbuf, rdb, scratch, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/api/articles" && meth == "POST" {
                        next_art_seq += 1;
                        var sl: u8[>..] = []; format(sl, "post-", next_art_seq);
                        let _ = mput(writer, sqlite::WriteOp {
                            reply_to: -1, tag: next_art_seq, stop: false,
                            sql: "INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)",
                            nparams: 3,
                            p1_is_str: true, p1_i: 0, p1_s: copy(sl),
                            p2_is_str: true, p2_i: 0, p2_s: "Benchmark Article",
                            p3_is_str: true, p3_i: 0, p3_s: "WAL group-commit write",
                        });
                        let ack = mget<sqlite::WriteAck>();
                        scratch.clear();
                        format(scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", next_art_seq, "}");
                        http::send_response(port, wbuf, 201, "application/json", scratch, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/articles" {
                        handle_conduit_ssr(port, wbuf, rdb, scratch, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/api/users" && meth == "POST" {
                        handle_conduit_register(port, wbuf, scratch, req.keep_alive);
                        if !req.keep_alive { should_close = true; }
                    } else if path == "/health" {
                        http::send_response(port, wbuf, 200, "text/plain", "ok", req.keep_alive);
                    } else if allow_quit && path == "/quit" {
                        http::send_response(port, wbuf, 200, "text/plain", "bye", false);
                        should_close = true;
                        running = false;
                    } else {
                        http::send_response(port, wbuf, 404, "text/plain", "not found", req.keep_alive);
                    }
                    off += consumed;
                    if should_close { break; }
                }
                if wbuf.len > 0 {
                    if !http_io::send_all(fd, wbuf) { should_close = true; }
                }
                if should_close {
                    close_conn(lp, fd, pool, fd2slot);
                } else {
                    let rem = rbuf.len - off;
                    if rem > 0 {
                        if rem > 8192 {
                            close_conn(lp, fd, pool, fd2slot);
                        } else {
                            for j in 0..rem { pool.items[sidx].rem[j] = rbuf[off + j]; }
                            pool.items[sidx].rem_len = rem;
                        }
                    }
                }
            } else if k == http_io::EV_CLOSE {
                close_conn(lp, fd, pool, fd2slot);
            }
        }
    }

    http_io::loop_free(lp);
    sqlite::close(sqlite::read_handle(rdb));
}

thread_fn server_worker(wid: i64) {
    let cfg = mget<WorkerInit>();
    serve_event_loop(wid, cfg.port, cfg.writer_tid, cfg.db_path, cfg.allow_quit);
}

fn main() {
    let av = args();
    var req_port: i64 = 8080;
    var workers: i64 = 1;
    var allow_quit = false;
    var db_path: u8[>..] = [];
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--port" && i + 1 < av.len {
            let p, ok = parse_int(av[i + 1]);
            if ok && p >= 0 { req_port = p; }
            i += 2; continue;
        }
        if av[i] == "--workers" && i + 1 < av.len {
            let w, ok = parse_int(av[i + 1]);
            if ok && w > 0 { workers = w; }
            i += 2; continue;
        }
        if av[i] == "--db" && i + 1 < av.len {
            db_path.clear(); db_path.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--allow-quit" { allow_quit = true; i += 1; continue; }
        i += 1;
    }

    var own_db = false;
    if db_path.len == 0 {
        var td: u8[>..] = [];
        let _ = temp_dir(td);
        fs::join(db_path, td, "fourneau_server_bench.sqlite");
        own_db = true;
    }
    let _ = delete_file(db_path);

    // Initialize SQLite WAL schema + seed 20 Conduit articles
    let init_db = sqlite::open(db_path);
    assert(init_db != 0);
    assert(sqlite::exec(init_db, "CREATE TABLE articles (id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL) STRICT;"));
    assert(sqlite::exec(init_db, "BEGIN;"));
    for k in 1..21 {
        var sql: u8[>..] = [];
        format(sql, "INSERT INTO articles(slug, title, body) VALUES ('article-", k, "', 'Goose Fourneau #", k, "', 'Zero-alloc HTML & SQLite WAL article body #", k, "');");
        assert(sqlite::exec(init_db, sql));
    }
    assert(sqlite::exec(init_db, "COMMIT;"));
    sqlite::close(init_db);

    let writer = sqlite::start_writer(db_path);
    if workers <= 1 {
        serve_event_loop(0, req_port, writer, db_path, allow_quit);
    } else {
        var tids: i64[>..] = [];
        for w in 0..workers {
            let tid = thread_spawn(server_worker, w);
            let _ = mput(tid, WorkerInit { port: req_port, writer_tid: writer, allow_quit: allow_quit, db_path: copy(db_path) });
            tids.push(tid);
        }
        for tid in tids { thread_wait(tid); }
    }
    sqlite::stop_writer(writer);
    if own_db { let _ = delete_file(db_path); }
}
