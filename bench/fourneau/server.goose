// Goose Fourneau — Complete Roux/Fourneau Dragrace Reference Server (HTTP/1.1 + HTTP/2 h2c + SQLite WAL).
//
// Supports all 6 Roux/Fourneau dragrace benchmarks & variants:
//   1. Plaintext   : GET  /plaintext         -> "Hello, World!" (keep-alive)
//   2. Echo        : POST /echo              -> verbatim body echo (4 KiB+)
//   3. Templates   : GET  /templates         -> 96-row ~23.7 KiB compiled `#html"""..."""` catalog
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
const RESP_PLAINTEXT_KA: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\nHello, World!";
const RESP_PLAINTEXT_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nHello, World!";
const RESP_CHURN_CL: const u8[:] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

// Cache-dense connection slot (0 bytes copied for partial buffer or HPACK table on HTTP/1.1 fast path).
struct ConnSlot {
    fd:        i64 = -1,
    gen:       i64 = 0,
    rem_idx:   i64 = -1,
    h2_idx:    i64 = -1,
    in_flight: i32 = 0,
    is_h2:     bool = false,
    h2_ready:  bool = false,
    seen_data: bool = false,
}

// Allocated from `rem_pool` ONLY when a TCP segment splits a request across recv() calls.
struct RemBuf {
    len: i64 = 0,
    buf: u8[8192] = [0; 8192],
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

// ---- Non-blocking HTTP handlers (verified by Stage 2 `#check` + linear `ResponsePort`/`BodyPort`) ----

fn handle_plaintext(port: linear http::ResponsePort, w: u8[>..]&, keep_alive: bool) {
    http::send_response_raw(port, w, if keep_alive { RESP_PLAINTEXT_KA } else { RESP_PLAINTEXT_CL });
}

fn handle_echo(port: linear http::ResponsePort, w: u8[>..]&, body: const u8[:], keep_alive: bool) {
    http::send_response(port, w, 200, "application/octet-stream", body, keep_alive);
}

// Zero-copy streaming catalog render directly into `w` via linear `BodyPort` (eliminates 23.7 KB double-copy!).
fn handle_templates(port: linear http::ResponsePort, w: u8[>..]&,
                    items: const views::CatalogItem[:], keep_alive: bool) {
    let bp = http::begin_response(port, w, 200, "text/html; charset=utf-8", keep_alive);
    views::render_catalog(w, "Fourneau 96-Item Catalog", items);
    http::end_response(bp, w);
}

fn handle_sse(port: linear http::ResponsePort, w: u8[>..]&, is_datastar: bool, scratch: u8[>..]&) {
    let sp = http::start_sse_response(port, w);
    var frag: u8[>..] = [];
    for i in 1..11 {
        scratch.clear();
        if is_datastar {
            frag.clear();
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
    http::send_response_raw(port, w, RESP_CHURN_CL);
}

fn write_articles_json(w: u8[>..]&, rdb: const sqlite::ReadCap&, slug: u8[>..]&, title: u8[>..]&) {
    let db = sqlite::read_handle(rdb);
    w.append("{\"articles\":[");
    let st = sqlite::prepare(db, "SELECT id, slug, title FROM articles ORDER BY id DESC LIMIT 20");
    var first = true;
    while sqlite::step(st) == 1 {
        if !first { w.push(','); }
        first = false;
        let id = sqlite::col_i64(st, 0);
        slug.clear(); title.clear();
        sqlite::col_text(st, 1, slug);
        sqlite::col_text(st, 2, title);
        format(w, "{\"id\":", id, ",\"slug\":\"");
        json::format_escaped(w, slug);
        w.append("\",\"title\":\"");
        json::format_escaped(w, title);
        w.append("\"}");
    }
    w.append("]}");
}

fn handle_conduit_list_json(port: linear http::ResponsePort, w: u8[>..]&,
                            rdb: const sqlite::ReadCap&, slug: u8[>..]&, title: u8[>..]&, keep_alive: bool) {
    let bp = http::begin_response(port, w, 200, "application/json", keep_alive);
    write_articles_json(w, rdb, slug, title);
    http::end_response(bp, w);
}

fn handle_conduit_ssr(port: linear http::ResponsePort, w: u8[>..]&,
                      rdb: const sqlite::ReadCap&, keep_alive: bool) {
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
    let bp = http::begin_response(port, w, 200, "text/html; charset=utf-8", keep_alive);
    views::render_conduit_page(w, "Goose Fourneau Conduit", rows);
    http::end_response(bp, w);
}

fn handle_conduit_register(port: linear http::ResponsePort, w: u8[>..]&, keep_alive: bool) {
    var phash: u8[>..] = [];
    crypto::password_hash("s3cr3t!", "salt42", 4, phash);
    var jwt: u8[>..] = [];
    crypto::jwt_sign_hs256("{\"sub\":\"bench@fourneau.dev\"}", JWT_SECRET, jwt);
    let bp = http::begin_response(port, w, 201, "application/json", keep_alive);
    w.append("{\"user\":{\"email\":\"bench@fourneau.dev\",\"token\":\"");
    json::format_escaped(w, jwt);
    w.append("\"}}");
    http::end_response(bp, w);
}

// Writes one HTTP/2 response (HEADERS + chunked DATA <= 16,384 B per frame) for a decoded stream request.
fn h2_reply(w: u8[>..]&, hblk: u8[>..]&, sid: u32, status: i64, ctype: const u8[:], body: const u8[:]) {
    hblk.clear();
    http::hpack_encode_response(hblk, status, ctype, body.len);
    http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, sid, hblk);
    if body.len == 0 {
        http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, sid, body);
        return;
    }
    var off: i64 = 0;
    while off < body.len {
        let end = min(off + http::H2_MAX_FRAME_SIZE, body.len);
        let fl: u8 = if end == body.len { http::H2_FLAG_END_STREAM } else { 0 };
        http::h2_write_frame(w, http::H2_DATA, fl, sid, body[off..end]);
        off = end;
    }
}

fn process_h2(conn: ConnSlot&, data: const u8[:], hpack: http::HpackTable&, items: const views::CatalogItem[:],
              rdb: const sqlite::ReadCap&, wbuf: u8[>..]&, scratch: u8[>..]&, hblk: u8[>..]&,
              hb: u8[>..]&, no: i64[>..]&, nl: i64[>..]&, vo: i64[>..]&, vl: i64[>..]&,
              slug: u8[>..]&, title: u8[>..]&) -> i64 {
    var pos: i64 = 0;
    if !conn.h2_ready {
        if data.len < 24 { return 0; }
        if data[0..24] != http::H2_PREFACE { return -1; }
        pos = 24;
        conn.h2_ready = true;
        // Server SETTINGS frame (empty)
        http::h2_write_frame(wbuf, http::H2_SETTINGS, 0, 0, "");
    }
    var fh = http::H2FrameHeader { .. };
    while pos + 9 <= data.len {
        let total = http::h2_read_frame(data, pos, fh);
        if total == 0 { break; }
        if total < 0 { return -1; }
        let payload = data[pos + 9..pos + total];
        if fh.ftype == http::H2_SETTINGS && (fh.flags & http::H2_FLAG_ACK) == 0 {
            http::h2_write_frame(wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
        } else if fh.ftype == http::H2_PING && (fh.flags & http::H2_FLAG_ACK) == 0 {
            if fh.stream_id != 0 || payload.len != 8 { return -1; }
            http::h2_write_frame(wbuf, http::H2_PING, http::H2_FLAG_ACK, 0, payload);
        } else if fh.ftype == http::H2_HEADERS {
            if fh.stream_id == 0 || (fh.flags & http::H2_FLAG_END_HEADERS) == 0 { return -1; }
            var hdr_off: i64 = 0;
            var hdr_end: i64 = payload.len;
            if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                if payload.len < 1 { return -1; }
                let pad_len = payload[0] as! i64;
                hdr_off += 1;
                hdr_end -= pad_len;
            }
            if (fh.flags & http::H2_FLAG_PRIORITY) != 0 {
                hdr_off += 5;
            }
            if hdr_off > hdr_end { return -1; }
            hb.clear(); no.clear(); nl.clear(); vo.clear(); vl.clear();
            let ok = http::hpack_decode_block(hpack, payload[hdr_off..hdr_end], hb, no, nl, vo, vl);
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
                h2_reply(wbuf, hblk, fh.stream_id, 200, "text/plain", "Hello, World!");
            } else if path == "/templates" {
                scratch.clear();
                views::render_catalog(scratch, "Fourneau 96-Item Catalog", items);
                h2_reply(wbuf, hblk, fh.stream_id, 200, "text/html; charset=utf-8", scratch);
            } else if path == "/api/articles" {
                scratch.clear();
                write_articles_json(scratch, rdb, slug, title);
                h2_reply(wbuf, hblk, fh.stream_id, 200, "application/json", scratch);
            } else if path == "/health" {
                h2_reply(wbuf, hblk, fh.stream_id, 200, "text/plain", "ok");
            } else {
                h2_reply(wbuf, hblk, fh.stream_id, 404, "text/plain", "not found");
            }
        }
        pos += total;
    }
    return pos;
}

fn close_conn(lp: i64, fd: i64, pool: bitmap_pool<ConnSlot>&, rem_pool: bitmap_pool<RemBuf>&,
              hpack_pool: bitmap_pool<http::HpackTable>&, fd2slot: dictionary<i64, i64>&) {
    let slot = fd2slot.get(fd);
    if slot {
        let idx = slot;
        let ri = pool.items[idx].rem_idx;
        if ri >= 0 {
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            pool.items[idx].rem_idx = -1;
        }
        let hi = pool.items[idx].h2_idx;
        if hi >= 0 {
            bp_free(hpack_pool, hi);
            pool.items[idx].h2_idx = -1;
        }
        pool.items[idx].fd = -1;
        bp_free(pool, idx);
        let _ = fd2slot.remove(fd);
    }
    http_io::close(lp, fd);
}

fn stash_rem(conn: ConnSlot&, rem_pool: bitmap_pool<RemBuf>&, tail: const u8[:]) -> bool {
    if tail.len == 0 { return true; }
    if conn.rem_idx < 0 {
        if tail.len > 8192 { return false; }
        conn.rem_idx = bp_alloc(rem_pool, RemBuf { .. });
    }
    let ri = conn.rem_idx;
    let cur = rem_pool.items[ri].len;
    if cur + tail.len > 8192 { return false; }
    for j in 0..tail.len { rem_pool.items[ri].buf[cur + j] = tail[j]; }
    rem_pool.items[ri].len = cur + tail.len;
    return true;
}

struct PendingWrite { fd: i64, gen: i64, keep_alive: bool }

struct WorkerInit {
    port:       i64,
    writer_tid: i64,
    allow_quit: bool,
    db_path:    u8[],
}

fn serve_event_loop(wid: i64, reply_tid: i64, req_port: i64, writer: i64, db_path: const u8[:], allow_quit: bool) {
    let rdb = sqlite::open_read_cap(db_path);
    var catalog: views::CatalogItem[>..] = [];
    build_catalog_items(catalog);

    let lp = http_io::loop_new(4096);
    let lfd = http_io::listen(lp, "127.0.0.1", req_port, true);
    assert(lfd >= 0);
    let bound_port = http_io::local_port(lfd);
    if wid == 0 { print("READY ", bound_port, " backend=", http_io::backend_name(lp)); }

    var pool = bitmap_pool<ConnSlot> {};
    var rem_pool = bitmap_pool<RemBuf> {};
    var hpack_pool = bitmap_pool<http::HpackTable> {};
    var fd2slot = dictionary<i64, i64> {};
    var pending_wr = dictionary<i64, PendingWrite> {};
    var fds: i64[>..] = [];
    var kinds: i64[>..] = [];
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var scratch: u8[>..] = [];
    var h2_hblk: u8[>..] = [];
    var h2_hb: u8[>..] = [];
    var h2_no: i64[>..] = []; var h2_nl: i64[>..] = [];
    var h2_vo: i64[>..] = []; var h2_vl: i64[>..] = [];
    var slug_tmp: u8[>..] = [];
    var title_tmp: u8[>..] = [];
    var req = http::Req { .. };
    var next_art_seq: i64 = 1000 + wid * 1000000;
    var next_conn_gen: i64 = 1;
    var running = true;

    // Processes buffered HTTP/1.1 requests on connection `(fd, sidx)`, pausing cleanly on async writes.
    fn process_h1(fd: i64, sidx: i64) {
        var off: i64 = 0;
        var should_close = false;
        var pause_pipeline = false;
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
                handle_templates(port, wbuf, catalog, req.keep_alive);
                if !req.keep_alive { should_close = true; }
            } else if path == "/sse" {
                handle_sse(port, wbuf, false, scratch);
            } else if path == "/sse/datastar" {
                handle_sse(port, wbuf, true, scratch);
            } else if path == "/churn" {
                handle_churn(port, wbuf);
                should_close = true;
            } else if path == "/api/articles" && meth == "GET" {
                handle_conduit_list_json(port, wbuf, rdb, slug_tmp, title_tmp, req.keep_alive);
                if !req.keep_alive { should_close = true; }
            } else if path == "/api/articles" && meth == "POST" {
                // Truly non-blocking async SQLite WAL group-commit dispatch!
                next_art_seq += 1;
                let tag = next_art_seq;
                var sl: u8[>..] = []; format(sl, "post-", tag);
                let sent = mput(writer, sqlite::WriteOp {
                    reply_to: reply_tid, tag: tag, nparams: 3,
                    sql: "INSERT INTO articles(slug, title, body) VALUES (?1, ?2, ?3)",
                    p1_s: copy(sl), p2_s: "Benchmark Article", p3_s: "WAL group-commit write",
                    p1_is_str: true, p2_is_str: true, p3_is_str: true, ..
                });
                if sent {
                    pool.items[sidx].in_flight += 1;
                    pending_wr.insert(tag, PendingWrite { fd: fd, gen: pool.items[sidx].gen, keep_alive: req.keep_alive });
                    http::abort_response(port);
                    pause_pipeline = true;
                } else {
                    http::send_response(port, wbuf, 503, "text/plain", "busy", req.keep_alive);
                    if !req.keep_alive { should_close = true; }
                }
            } else if path == "/articles" {
                handle_conduit_ssr(port, wbuf, rdb, req.keep_alive);
                if !req.keep_alive { should_close = true; }
            } else if path == "/api/users" && meth == "POST" {
                handle_conduit_register(port, wbuf, req.keep_alive);
                if !req.keep_alive { should_close = true; }
            } else if path == "/health" {
                http::send_response(port, wbuf, 200, "text/plain", "ok", req.keep_alive);
                if !req.keep_alive { should_close = true; }
            } else if allow_quit && path == "/quit" {
                http::send_response(port, wbuf, 200, "text/plain", "bye", false);
                should_close = true;
                running = false;
            } else {
                http::send_response(port, wbuf, 404, "text/plain", "not found", req.keep_alive);
                if !req.keep_alive { should_close = true; }
            }
            off += consumed;
            if should_close || pause_pipeline { break; }
        }
        if wbuf.len > 0 {
            if !http_io::send_all(fd, wbuf) { should_close = true; }
        }
        if should_close {
            close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
        } else if off < rbuf.len {
            if !stash_rem(pool.items[sidx], rem_pool, rbuf[off..]) {
                close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
            }
        }
    }

    while running {
        // Drain completed async SQLite WAL group-commit acknowledgements without blocking!
        if pending_wr.count > 0 {
            loop {
                let ack, got = mpoll<sqlite::WriteAck>();
                if !got { break; }
                let pw = pending_wr.get(ack.tag);
                if pw {
                    let target_fd = pw.fd;
                    let target_gen = pw.gen;
                    let ka = pw.keep_alive;
                    let _ = pending_wr.remove(ack.tag);
                    let cs = fd2slot.get(target_fd);
                    if cs && pool.items[cs].gen == target_gen {
                        let cidx = cs;
                        if pool.items[cidx].in_flight > 0 { pool.items[cidx].in_flight -= 1; }
                        wbuf.clear();
                        let wport = http::open_response(target_fd);
                        let bp = http::begin_response(wport, wbuf, 201, "application/json", ka);
                        format(wbuf, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                        http::end_response(bp, wbuf);
                        if !http_io::send_all(target_fd, wbuf) || !ka {
                            close_conn(lp, target_fd, pool, rem_pool, hpack_pool, fd2slot);
                        } else if pool.items[cidx].in_flight == 0 && pool.items[cidx].rem_idx >= 0 {
                            // Drain any pipelined requests stashed behind the async write in strict FIFO order.
                            let ri = pool.items[cidx].rem_idx;
                            rbuf.clear();
                            let rl = rem_pool.items[ri].len;
                            if rl > 0 { rbuf.append(rem_pool.items[ri].buf[0..rl]); }
                            rem_pool.items[ri].len = 0;
                            bp_free(rem_pool, ri);
                            pool.items[cidx].rem_idx = -1;
                            if rbuf.len > 0 { process_h1(target_fd, cidx); }
                        }
                    }
                }
            }
        }

        let poll_ms: i64 = if pending_wr.count > 0 { 0 } else { 100 };
        let nev = http_io::poll(lp, fds, kinds, poll_ms);
        for ei in 0..nev {
            let fd = fds[ei];
            let k = kinds[ei];
            if k == http_io::EV_ACCEPT {
                // Drain entire accept backlog in one tick (crucial for connection churn!).
                loop {
                    let cfd = http_io::accept(lp, fd);
                    if cfd < 0 { break; }
                    let g = next_conn_gen;
                    next_conn_gen += 1;
                    let sidx = bp_alloc(pool, ConnSlot { fd: cfd, gen: g, .. });
                    fd2slot.insert(cfd, sidx);
                }
            } else if k == http_io::EV_READ {
                let sopt = fd2slot.get(fd);
                if !sopt { http_io::close(lp, fd); continue; }
                let sidx = sopt;
                // If an async write is in flight on this HTTP/1.1 connection, buffer incoming bytes
                // without reordering responses (RFC 9112 §9.3.2); WriteAck will drain them in order.
                if pool.items[sidx].in_flight > 0 {
                    rbuf.clear();
                    let nr = http_io::recv(fd, rbuf, 8192);
                    if nr <= 0 {
                        if nr == 0 || nr == -2 { close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot); }
                    } else if !stash_rem(pool.items[sidx], rem_pool, rbuf) {
                        close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
                    }
                    continue;
                }
                rbuf.clear();
                let ri0 = pool.items[sidx].rem_idx;
                if ri0 >= 0 {
                    let rl = rem_pool.items[ri0].len;
                    if rl > 0 { rbuf.append(rem_pool.items[ri0].buf[0..rl]); }
                    rem_pool.items[ri0].len = 0;
                    bp_free(rem_pool, ri0);
                    pool.items[sidx].rem_idx = -1;
                }
                let nr = http_io::recv(fd, rbuf, 8192);
                if nr <= 0 {
                    if nr == 0 || nr == -2 || (rbuf.len > 0 && !stash_rem(pool.items[sidx], rem_pool, rbuf)) {
                        close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
                    }
                    continue;
                }
                if !pool.items[sidx].seen_data && rbuf.len >= 4 {
                    pool.items[sidx].seen_data = true;
                    if rbuf[0..4] == "PRI " {
                        pool.items[sidx].is_h2 = true;
                        pool.items[sidx].h2_idx = bp_alloc(hpack_pool, http::HpackTable { .. });
                    }
                }
                if pool.items[sidx].is_h2 {
                    wbuf.clear();
                    let hi = pool.items[sidx].h2_idx;
                    let h2_used = process_h2(pool.items[sidx], rbuf, hpack_pool.items[hi], catalog, rdb,
                                             wbuf, scratch, h2_hblk, h2_hb, h2_no, h2_nl, h2_vo, h2_vl,
                                             slug_tmp, title_tmp);
                    if h2_used < 0 || !stash_rem(pool.items[sidx], rem_pool, rbuf[h2_used..]) {
                        close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
                        continue;
                    }
                    if wbuf.len > 0 && !http_io::send_all(fd, wbuf) {
                        close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
                    }
                    continue;
                }
                process_h1(fd, sidx);
            } else if k == http_io::EV_CLOSE {
                close_conn(lp, fd, pool, rem_pool, hpack_pool, fd2slot);
            }
        }
    }

    http_io::loop_free(lp);
    sqlite::close(sqlite::read_handle(rdb));
}

thread_fn server_worker(wid: i64) {
    let cfg = mget<WorkerInit>();
    serve_event_loop(wid, worker_id(), cfg.port, cfg.writer_tid, cfg.db_path, cfg.allow_quit);
}

fn cleanup_db_files(db_path: const u8[:]) {
    let _ = delete_file(db_path);
    var side: u8[>..] = [];
    format(side, db_path, "-wal");
    let _ = delete_file(side);
    side.clear();
    format(side, db_path, "-shm");
    let _ = delete_file(side);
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
    cleanup_db_files(db_path);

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
        serve_event_loop(0, -1, req_port, writer, db_path, allow_quit);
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
    if own_db { cleanup_db_files(db_path); }
}
