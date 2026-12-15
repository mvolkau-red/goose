// Goose `web` platform runtime engine (`stdlib/web_rt.goose`):
//   - Thread-per-core slot-direct event loop (Linux `io_uring` SINGLE_ISSUER|DEFER_TASKRUN +
//     multishot poll, automatic `epoll` fallback, Windows `WSAPoll`, macOS/BSD `poll`) — ZERO `fd2slot` hash dict!
//   - Cache-line-dense `ConnSlot` (`#assert sizeof<ConnSlot> <= 64`)
//   - Non-blocking per-connection TX queue (`TxBuf` pool + `EV_WRITE`) eliminating blocking `poll(POLLOUT)` stalls
//   - HTTP/1.1 (`KnownHeaders`, `BodyPort`, `ChunkPort`, `gzip`) + HTTP/2 (`H2Req`, `H2_DATA` buffering,
//     `WINDOW_UPDATE`, multiplexed H2 SSE) + optional TLS 1.3 ALPN/kTLS (`--tls-cert`/`--tls-key`)
//   - Async SQLite WAL `writer_actor` with Linux `eventfd` wakeup (zero busy-spin) & Tier-1 `GOOSE_DEV_LISTEN_FD` handoff.
import std, os, fs, http, http_io, io_ring, sse, crypto, gzip, zstd, brotli, sqlite, slot_pool, dictionary;

namespace web_rt;

// Cache-dense connection slot (49 bytes <= 64-byte L1 cache line).
struct ConnSlot {
    fd:        i64  = -1,
    gen:       i64  = 0,
    tls_ssl:   i64  = 0,
    rem_idx:   i32  = -1,
    tx_idx:    i32  = -1,
    h2_idx:    i32  = -1,
    h2_d_idx:  i32  = -1,
    in_flight: i32  = 0,
    is_h2:     bool = false,
    h2_ready:  bool = false,
    seen_data: bool = false,
    tls_ready: bool = false,
    close_tx:  bool = false,
}
#assert sizeof<ConnSlot> <= 64, "ConnSlot must fit inside one 64-byte L1 cache line";

struct RemBuf {
    len: i64       = 0,
    buf: u8[16384] = [0; 16384],
}

// Allocated from `tx_pool` ONLY when a non-blocking send returns partial / EAGAIN.
struct TxBuf {
    off: i64       = 0,
    len: i64       = 0,
    buf: u8[32768] = [0; 32768],
}

// Allocated from `h2_data_pool` ONLY for HTTP/2 requests carrying DATA frames (`POST /echo`, `POST /api/...`).
struct H2StreamReq {
    sid:        u32       = 0,
    method_len: u16       = 0,
    path_len:   u16       = 0,
    query_len:  u16       = 0,
    auth_len:   u16       = 0,
    body_len:   i32       = 0,
    accept_enc: u8        = 0,
    method:     u8[16]    = [0; 16],
    path:       u8[256]   = [0; 256],
    query:      u8[1024]  = [0; 1024],
    auth:       u8[512]   = [0; 512],
    body:       u8[16384] = [0; 16384],
}

struct PendingWrite { fd: i64, sidx: i64, gen: i64, keep_alive: bool, is_h2: bool, h2_sid: u32 }

const DB_SQLITE: i64 = 0;
const DB_GFORK:  i64 = 1;
const DB_SHADOW: i64 = 2;

// Per-worker request context (passed by reference to every `web::Route` handler).
// Zero-copy request slicing: HTTP/1.1 slices directly into `rbuf`; HTTP/2 slices into `h2_req.buf` / `h2_in_body`.
root struct Ctx {
    wid:          i64                           = 0,
    reply_tid:    i64                           = -1,
    writer_tid:   i64                           = -1,
    wake_evfd:    i64                           = -1,
    rdb_handle:   i64                           = 0,
    wdb_handle:   i64                           = 0,
    db_engine:    i64                           = 0,
    conn_fd:      i64                           = -1,
    conn_sidx:    i64                           = -1,
    conn_gen:     i64                           = 0,
    h2_sid:       u32                           = 0,
    next_seq:     i64                           = 1000,
    m_off:        i64                           = 0, m_len: i64 = 0,
    p_off:        i64                           = 0, p_len: i64 = 0,
    q_off:        i64                           = 0, q_len: i64 = 0,
    b_off:        i64                           = 0, b_len: i64 = 0,
    auth_off:     i64                           = 0, auth_len: i64 = 0,
    is_h2:        bool                          = false,
    h2_from_buf:  bool                          = false,
    keep_alive:   bool                          = true,
    accept_enc:   u8                            = 0,
    enable_gz:    bool                          = false,
    allow_quit:   bool                          = false,
    quit_req:     bool                          = false,
    draining:     bool                          = false,
    gfork_lsn:    u64                           = 0,
    close_after:  bool                          = false,
    paused:       bool                          = false,
    rbuf:         u8[>..]                       = [],
    wbuf:         u8[>..]                       = [],
    param0:       u8[>..]                       = [],
    h2_req:       http::H2Req                   = http::H2Req { .. },
    h2_in_method: u8[>..]                       = [],
    h2_in_path:   u8[>..]                       = [],
    h2_in_query:  u8[>..]                       = [],
    h2_in_auth:   u8[>..]                       = [],
    h2_in_body:   u8[>..]                       = [],
    scratch:      u8[>..]                       = [],
    scratch2:     u8[>..]                       = [],
    h2_hblk:      u8[>..]                       = [],
    h2_body:      u8[>..]                       = [],
    gz_buf:       u8[>..]                       = [],
    db_path:      u8[>..]                       = [],
    pending_wr:   dictionary<i64, PendingWrite> = dictionary<i64, PendingWrite> {},
}

pure fn ctx_method(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { return c.rbuf[c.m_off..c.m_off + c.m_len]; }
    if c.h2_from_buf { return c.h2_in_method[..]; }
    return http::h2_req_method(c.h2_req);
}
pure fn ctx_path(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { return c.rbuf[c.p_off..c.p_off + c.p_len]; }
    if c.h2_from_buf { return c.h2_in_path[..]; }
    return http::h2_req_path(c.h2_req);
}
pure fn ctx_query(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { return c.rbuf[c.q_off..c.q_off + c.q_len]; }
    if c.h2_from_buf { return c.h2_in_query[..]; }
    return http::h2_req_query(c.h2_req);
}
pure fn ctx_body(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 { return c.rbuf[c.b_off..c.b_off + c.b_len]; }
    if c.h2_from_buf { return c.h2_in_body[..]; }
    return "";
}

// Writes HTTP/2 DATA frames in <= 16 KiB chunks with `END_STREAM` on the final frame.
fn h2_write_data_frames(w: u8[>..]&, sid: u32, body: const u8[:]) {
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

// Writes one HTTP/2 response (HEADERS + 16 KiB DATA frames, optional `content-encoding`, `vary`, & `x-gfork-lsn`).
fn h2_reply(w: u8[>..]&, hblk: u8[>..]&, sid: u32, status: i64, ctype: const u8[:], body: const u8[:], enc: u8 = 0, gfork_lsn: u64 = 0) {
    hblk.clear();
    http::hpack_encode_response(hblk, status, ctype, body.len);
    let ename = http::encoding_name(enc);
    if ename.len > 0 {
        http::hpack_encode_int(hblk, 26, 4, 0);
        http::hpack_encode_str(hblk, ename);
        http::hpack_encode_int(hblk, 59, 4, 0);
        http::hpack_encode_str(hblk, "Accept-Encoding");
    }
    if gfork_lsn > 0 {
        http::hpack_encode_int(hblk, 0, 4, 0);
        http::hpack_encode_str(hblk, "x-gfork-lsn");
        http::hpack_encode_str(hblk, str(gfork_lsn)[..]);
    }
    http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, sid, hblk);
    h2_write_data_frames(w, sid, body);
}

pure fn is_compressible_ctype(ctype: const u8[:]) -> bool {
    if ctype.len >= 6 && (ctype[..6] == "image/" || ctype[..6] == "video/" || ctype[..6] == "audio/") { return false; }
    if ctype.len >= 10 && ctype[..10] == "font/woff2" { return false; }
    if ctype.len >= 16 && (ctype[..16] == "application/gzip" || ctype[..16] == "application/zstd") { return false; }
    if ctype.len >= 15 && ctype[..15] == "application/zip" { return false; }
    return true;
}

// Reads optional graceful-drain readiness grace window in ms (default 150 ms so `/readyz` serves 503).
fn drain_grace_ns() -> i64 {
    var ev: u8[>..] = [];
    if env("GOOSE_DRAIN_GRACE_MS", ev) && ev.len > 0 {
        let v, pok = parse_int(ev[..]);
        if pok && v >= 0 && v <= 5000 { return v * 1000000; }
    }
    return 150000000;
}

// Fast-path response for static responses (pre-baked verbatim HTTP/1.1 bytes + H2 fallback).
fn send_raw_or_h2(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                  raw_ka: const u8[:], raw_cl: const u8[:],
                  status: i64, ctype: const u8[:], body: const u8[:]) {
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, body);
        return;
    }
    http::send_response_raw(port, w, if ctx.keep_alive { raw_ka } else { raw_cl });
}

fn send_bytes(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
              status: i64, ctype: const u8[:], body: const u8[:]) {
    var enc: u8 = http::ENC_NONE;
    if ctx.enable_gz && ctx.accept_enc != http::ENC_NONE && body.len >= 512 &&
       status != 204 && status != 304 && is_compressible_ctype(ctype) {
        ctx.gz_buf.clear();
        if ctx.accept_enc == http::ENC_ZSTD { zstd::compress(body, ctx.gz_buf); }
        else if ctx.accept_enc == http::ENC_BR { brotli::compress(body, ctx.gz_buf); }
        else { gzip::compress(body, ctx.gz_buf); }
        if ctx.gz_buf.len > 0 && ctx.gz_buf.len < body.len { enc = ctx.accept_enc; }
    }
    let payload = if enc != http::ENC_NONE { ctx.gz_buf[..] } else { body };
    if ctx.is_h2 {
        http::abort_response(port);
        h2_reply(w, ctx.h2_hblk, ctx.h2_sid, status, ctype, payload, enc, ctx.gfork_lsn);
        return;
    }
    if enc != http::ENC_NONE || ctx.gfork_lsn > 0 {
        http::abort_response(port);
        format(w, "HTTP/1.1 ", status, " ", http::status_reason(status),
               "\r\nContent-Type: ", ctype);
        if enc != http::ENC_NONE {
            format(w, "\r\nContent-Encoding: ", http::encoding_name(enc), "\r\nVary: Accept-Encoding");
        }
        format(w, "\r\nContent-Length: ", payload.len);
        if ctx.gfork_lsn > 0 { format(w, "\r\nX-Gfork-LSN: ", ctx.gfork_lsn); }
        w.append(if ctx.keep_alive { "\r\nConnection: keep-alive\r\n\r\n" } else { "\r\nConnection: close\r\n\r\n" });
        if payload.len > 0 { w.append(payload); }
        return;
    }
    http::send_response(port, w, status, ctype, body, ctx.keep_alive);
}

// Built-in production liveness/readiness probes (`/healthz`, `/readyz`), `/quit` & 404 fallback.
#cold
fn dispatch_builtin_fallback(ctx: Ctx&, port: linear http::ResponsePort, path: const u8[:]) {
    if path == "/healthz" {
        send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "ok");
        return;
    }
    if path == "/readyz" {
        if ctx.draining {
            ctx.keep_alive = false;
            send_bytes(ctx, port, ctx.wbuf, 503, "text/plain", "draining");
        } else {
            send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "ready");
        }
        return;
    }
    if ctx.allow_quit && path == "/quit" {
        send_bytes(ctx, port, ctx.wbuf, 200, "text/plain", "bye");
        ctx.quit_req = true;
        return;
    }
    send_bytes(ctx, port, ctx.wbuf, 404, "text/plain", "not found");
}

// Zero-copy streaming body helper: on HTTP/1.1 writes straight into `w` via linear `BodyPort`
// (or compresses when `ctx.accept_enc != ENC_NONE` / stamps `X-Gfork-LSN`); on HTTP/2 captures into `ctx.h2_body`.
fn send_streamed<F>(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                    status: i64, ctype: const u8[:]) {
    if ctx.is_h2 || (ctx.enable_gz && ctx.accept_enc != http::ENC_NONE) || ctx.gfork_lsn > 0 {
        ctx.h2_body.clear();
        F(ctx.h2_body);
        send_bytes(ctx, port, w, status, ctype, ctx.h2_body[..]);
        return;
    }
    let bp = http::begin_response(port, w, status, ctype, ctx.keep_alive);
    F(w);
    http::end_response(bp, w);
}

// Single-pass zero-copy dragrace Datastar SSE response (HTTP/1.1 chunked + HTTP/2 DATA).
fn send_datastar(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&, next_count: i64) {
    if ctx.is_h2 {
        http::abort_response(port);
        ctx.h2_hblk.clear();
        http::hpack_encode_response(ctx.h2_hblk, 200, "text/event-stream", -1);
        http::h2_write_frame(w, http::H2_HEADERS, http::H2_FLAG_END_HEADERS, ctx.h2_sid, ctx.h2_hblk);
        ctx.h2_body.clear();
        sse::datastar_write_dragrace_stream(ctx.h2_body, next_count, false);
        http::h2_write_frame(w, http::H2_DATA, http::H2_FLAG_END_STREAM, ctx.h2_sid, ctx.h2_body[..]);
        return;
    }
    let sp = http::start_sse_response(port, w);
    sse::datastar_write_dragrace_stream(w, next_count, true);
    http::finish_stream(sp, w);
}

// Submits a non-blocking SQLite WAL group-commit write with `eventfd` worker wakeup.
fn submit_write3(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                 sql: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) -> bool {
    if ctx.writer_tid < 0 {
        send_bytes(ctx, port, w, 503, "text/plain", "busy");
        return false;
    }
    ctx.next_seq += 1;
    let tag = ctx.next_seq;
    let sent = mput(ctx.writer_tid, sqlite::WriteOp {
        reply_to:  ctx.reply_tid,
        wake_evfd: ctx.wake_evfd,
        tag:       tag,
        nparams:   3,
        sql:       sql,
        p1_s:      p1, p2_s: p2, p3_s: p3,
        flags:     sqlite::OP_P1_STR | sqlite::OP_P2_STR | sqlite::OP_P3_STR, ..
    });
    if sent {
        ctx.pending_wr.insert(tag, PendingWrite {
            fd:         ctx.conn_fd, sidx: ctx.conn_sidx, gen: ctx.conn_gen,
            keep_alive: ctx.keep_alive, is_h2: ctx.is_h2, h2_sid: ctx.h2_sid,
        });
        http::abort_response(port);
        ctx.paused = true;
        return true;
    }
    send_bytes(ctx, port, w, 503, "text/plain", "busy");
    return false;
}

// ============================================================================
// Tier 1 Linear Response Handle (`linear web_rt::Ctx&` / `linear WebRes`)
// ============================================================================
// Single 8-byte linear reference to `root struct Ctx` (full per-field borrow
// separation, 0 extra bytes for `ResponsePort`). Handlers receive `r: linear WebRes`
// and MUST consume `r` exactly once via a terminal response method.
trusted fn open_res(ctx: Ctx&, port: linear http::ResponsePort) -> linear Ctx& {
    http::abort_response(port);
    return ctx;
}

// Borrowing request/context accessors on `Ctx` (do not consume the linear obligation).
fn method(c: const Ctx&) -> const u8[:] { return ctx_method(c); }
fn path(c: const Ctx&) -> const u8[:] { return ctx_path(c); }
fn query(c: const Ctx&) -> const u8[:] { return ctx_query(c); }
fn body(c: const Ctx&) -> const u8[:] { return ctx_body(c); }
fn param(c: const Ctx&) -> const u8[:] { return c.param0[..]; }
fn set_param0(c: Ctx&, s: const u8[:]) { c.param0.clear(); c.param0.append(s); }
fn auth_header(c: const Ctx&) -> const u8[:] {
    if !c.is_h2 {
        if c.auth_len > 0 { return c.rbuf[c.auth_off..c.auth_off + c.auth_len]; }
        return "";
    }
    if c.h2_from_buf { return c.h2_in_auth[..]; }
    return http::h2_req_auth(c.h2_req);
}
fn auth_token(c: const Ctx&) -> const u8[:] {
    let h = auth_header(c);
    if h.len > 6 && eq_ignore_ascii_case(h[0..6], "token ") { return h[6..]; }
    return "";
}
fn db_read(c: const Ctx&) -> i64 = c.rdb_handle;
fn db_write_handle(c: const Ctx&) -> i64 = if c.wdb_handle != 0 { c.wdb_handle } else { c.rdb_handle };
fn set_gfork_lsn(c: Ctx&, lsn: u64) { c.gfork_lsn = lsn; }
pure fn accept_encoding(c: const Ctx&) -> u8 = c.accept_enc;
pure fn is_draining(c: const Ctx&) -> bool = c.draining;

fn datastar_count(c: Ctx&) -> i64, bool {
    return sse::datastar_parse_count(ctx_query(c), c.scratch);
}

fn hash_password(c: Ctx&, pw: const u8[:], salt: const u8[:], iters: i64) -> const u8[:] {
    c.scratch.clear();
    crypto::password_hash(pw, salt, iters, c.scratch);
    return c.scratch[..];
}

fn jwt_sign(c: Ctx&, payload: const u8[:], secret: const u8[:]) -> const u8[:] {
    c.scratch2.clear();
    crypto::jwt_sign_hs256(payload, secret, c.scratch2);
    return c.scratch2[..];
}

// Typed streaming SQLite row iterator over a single contiguous L1-hot `buf` (zero per-row heap allocs).
struct Query { st: i64, buf: u8[>..]& }

fn each<T, F>(q: Query&) #requires is_struct<T>, "web_rt::each requires a struct type" {
    if q.st == 0 { return; }
    var ntext: i64 = 0;
    const for <N, A, Ty> in fields<T> {
        const if same<Ty, const u8[:]> { ntext += 1; }
    }
    assert(ntext <= 16); // shortcut: max 16 text columns per row, upgrade to dynamic offsets if needed
    var ends: i64[16] = [0; 16];
    var idx:  i64     = 0;
    while sqlite::step(q.st) == 1 {
        q.buf.clear();
        var col:  i64 = 0;
        var tcol: i64 = 0;
        const for <N, A, Ty> in fields<T> {
            const if same<Ty, const u8[:]> {
                sqlite::col_text(q.st, col, q.buf);
                ends[tcol] = q.buf.len;
                tcol += 1;
            }
            col += 1;
        }
        var row = default<T>();
        col = 0;
        tcol = 0;
        const for <N, A, Ty> in fields<T> {
            const if is_int<Ty> {
                row.A = sqlite::col_i64(q.st, col) as! Ty;
            } else const if is_float<Ty> {
                row.A = sqlite::col_f64(q.st, col) as! Ty;
            } else const if same<Ty, bool> {
                row.A = sqlite::col_i64(q.st, col) != 0;
            } else const if same<Ty, const u8[:]> {
                let lo = if tcol == 0 { 0 } else { ends[tcol - 1] };
                row.A = q.buf[lo..ends[tcol]];
                tcol += 1;
            } else {
                #assert false, "web_rt::each<T>: unsupported column field type";
            }
            col += 1;
        }
        F(idx, row);
        idx += 1;
    }
}

fn send_streamed_query<F>(ctx: Ctx&, port: linear http::ResponsePort, w: u8[>..]&,
                          status: i64, ctype: const u8[:], sql: const u8[:]) {
    let st = sqlite::prepare(ctx.rdb_handle, sql);
    defer if st != 0 { sqlite::stmt_reset(st); }
    if ctx.is_h2 || (ctx.enable_gz && ctx.accept_enc != http::ENC_NONE) || ctx.gfork_lsn > 0 {
        ctx.h2_body.clear();
        {
            var q = Query { st: st, buf: ctx.scratch };
            F(ctx.h2_body, q);
        }
        send_bytes(ctx, port, w, status, ctype, ctx.h2_body[..]);
        return;
    }
    let bp = http::begin_response(port, w, status, ctype, ctx.keep_alive);
    {
        var q = Query { st: st, buf: ctx.scratch };
        F(w, q);
    }
    http::end_response(bp, w);
}

// Linear-consuming terminal response methods on `linear Ctx&` (`linear WebRes`).
trusted fn bytes(r: linear Ctx&, status: i64, ctype: const u8[:], data: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    send_bytes(r, port, r.wbuf, status, ctype, data);
}
trusted fn echo_body(r: linear Ctx&, status: i64 = 200, ctype: const u8[:] = "application/octet-stream") {
    let port = http::open_response(r.conn_fd);
    send_bytes(r, port, r.wbuf, status, ctype, ctx_body(r));
}
trusted fn text(r: linear Ctx&, status: i64, data: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    send_bytes(r, port, r.wbuf, status, "text/plain", data);
}
trusted fn html<F>(r: linear Ctx&, status: i64 = 200) {
    let port = http::open_response(r.conn_fd);
    send_streamed(r, port, r.wbuf, status, "text/html; charset=utf-8") { out => F(out); };
}
trusted fn json<F>(r: linear Ctx&, status: i64 = 200) {
    let port = http::open_response(r.conn_fd);
    send_streamed(r, port, r.wbuf, status, "application/json") { out => F(out); };
}
trusted fn html_query<F>(r: linear Ctx&, sql: const u8[:], status: i64 = 200) {
    let port = http::open_response(r.conn_fd);
    send_streamed_query(r, port, r.wbuf, status, "text/html; charset=utf-8", sql) { out, q => F(out, q); };
}
trusted fn json_query<F>(r: linear Ctx&, sql: const u8[:], status: i64 = 200) {
    let port = http::open_response(r.conn_fd);
    send_streamed_query(r, port, r.wbuf, status, "application/json", sql) { out, q => F(out, q); };
}
trusted fn datastar(r: linear Ctx&, next_count: i64) {
    let port = http::open_response(r.conn_fd);
    send_datastar(r, port, r.wbuf, next_count);
}
trusted fn db_write(r: linear Ctx&, sql: const u8[:], p1: const u8[:], p2: const u8[:], p3: const u8[:]) {
    let port = http::open_response(r.conn_fd);
    let _ = submit_write3(r, port, r.wbuf, sql, p1, p2, p3);
}

struct ServerCfg {
    port:       i64  = 8080,
    workers:    i64  = 1,
    db_engine:  i64  = 0, // 0 = sqlite, 1 = gfork, 2 = shadow
    allow_quit: bool = false,
    use_db:     bool = false,
    enable_gz:  bool = false,
    host:       u8[] = "127.0.0.1",
    db_path:    u8[] = "",
    tls_cert:   u8[] = "",
    tls_key:    u8[] = "",
}

pure fn parse_db_engine(s: const u8[:]) -> i64, bool {
    if eq_ignore_ascii_case(s, "sqlite") { return DB_SQLITE, true; }
    if eq_ignore_ascii_case(s, "gfork") || eq_ignore_ascii_case(s, "records") { return DB_GFORK, true; }
    if eq_ignore_ascii_case(s, "shadow") { return DB_SHADOW, true; }
    return DB_SQLITE, false;
}

fn require_db_engine(s: const u8[:], src: const u8[:]) -> i64 {
    let eng, ok = parse_db_engine(s);
    if !ok {
        eprint("error: invalid ", src, " `", s, "` (expected sqlite, gfork, records, or shadow)");
        exit(2);
    }
    return eng;
}

fn cleanup_db_files(db_path: const u8[:]) {
    let _ = delete_file(db_path);
    let _ = delete_file(str(db_path, "-wal"));
    let _ = delete_file(str(db_path, "-shm"));
}

fn parse_cli(def_port: i64, def_workers: i64, def_allow_quit: bool, use_db: bool) -> ServerCfg {
    let av = args();
    var port = def_port;
    var workers = def_workers;
    var db_engine = DB_SQLITE;
    var allow_quit = def_allow_quit;
    var enable_gz = false;
    var host: u8[>..] = [];
    host.append("127.0.0.1");
    var db_path:  u8[>..] = [];
    var tls_cert: u8[>..] = [];
    var tls_key:  u8[>..] = [];
    // Support ROUX_ADDRESS / ROUX_PORT / ROUX_WORKERS / ROUX_DATABASE env vars for dragrace & container harness parity.
    var ev: u8[>..] = [];
    if env("ROUX_ADDRESS", ev) && ev.len > 0 { host.clear(); host.append(ev[..]); }
    ev.clear();
    if env("ROUX_PORT", ev) {
        let pv, pok = parse_int(ev[..]);
        if pok && pv >= 0 { port = pv; }
    }
    ev.clear();
    if env("ROUX_WORKERS", ev) {
        let wv, wok = parse_int(ev[..]);
        if wok && wv > 0 { workers = wv; }
    }
    ev.clear();
    if env("ROUX_DATABASE", ev) && ev.len > 0 { db_path.clear(); db_path.append(ev[..]); }
    ev.clear();
    if env("ROUX_DB_ENGINE", ev) && ev.len > 0 { db_engine = require_db_engine(ev[..], "ROUX_DB_ENGINE"); }
    ev.clear();
    if env("ROUX_TLS_CERT", ev) && ev.len > 0 { tls_cert.clear(); tls_cert.append(ev[..]); }
    ev.clear();
    if env("ROUX_TLS_KEY", ev) && ev.len > 0 { tls_key.clear(); tls_key.append(ev[..]); }
    var i: i64 = 1;
    while i < av.len {
        if av[i] == "--host" && i + 1 < av.len {
            host.clear(); host.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--port" && i + 1 < av.len {
            let p, ok = parse_int(av[i + 1]);
            if ok && p >= 0 { port = p; }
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
        if av[i] == "--db-engine" {
            if i + 1 >= av.len {
                eprint("error: --db-engine requires a value (sqlite|gfork|shadow)");
                exit(2);
            }
            db_engine = require_db_engine(av[i + 1], "--db-engine");
            i += 2; continue;
        }
        if av[i].len >= 12 && av[i][..12] == "--db-engine=" {
            db_engine = require_db_engine(av[i][12..], "--db-engine");
            i += 1; continue;
        }
        if av[i] == "--tls-cert" && i + 1 < av.len {
            tls_cert.clear(); tls_cert.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--tls-key" && i + 1 < av.len {
            tls_key.clear(); tls_key.append(av[i + 1]);
            i += 2; continue;
        }
        if av[i] == "--allow-quit" { allow_quit = true; i += 1; continue; }
        if av[i] == "--gzip" { enable_gz = true; i += 1; continue; }
        i += 1;
    }
    if db_engine == DB_SHADOW && workers > 1 {
        eprint("note: --db-engine=shadow requires single-worker state consistency (forcing --workers 1)");
        workers = 1;
    }
    return ServerCfg {
        port: port, workers: workers, db_engine: db_engine, allow_quit: allow_quit, use_db: use_db, enable_gz: enable_gz,
        host: host[..], db_path: db_path[..], tls_cert: tls_cert[..], tls_key: tls_key[..],
    };
}

// `const`-specialized completion-based proactor worker (`stdlib/io_ring.goose`):
//   - Linux: registered direct files + `ACCEPT_DIRECT` + `PBUF_RING` + linked `SEND->RECV` / `SEND->CLOSE`
//   - Windows: multi-worker IOCP (`AcceptEx` round-robin + `WSARecv`/`WSASend` + `GetQueuedCompletionStatusEx`)
//   - Compile-time `const GZ: bool` removes gzip branches from plain HTTP hot loops; 0 TLS branches.
#hot
fn serve_worker_proactor<const GZ: bool, F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64,
                                            writer_tid: i64, db_path: const u8[:], use_db: bool,
                                            allow_quit: bool, db_engine: i64 = 0) {
    var ctx = Ctx {
        wid:      wid, reply_tid: reply_tid, writer_tid: writer_tid, db_engine: db_engine,
        next_seq: 1000 + wid * 1000000, enable_gz: GZ, allow_quit: allow_quit, ..
    };
    if db_path.len > 0 { ctx.db_path.append(db_path); }
    if use_db && db_path.len > 0 && db_engine != DB_GFORK {
        let rdb = sqlite::open_read_cap(db_path);
        ctx.rdb_handle = sqlite::read_handle(rdb);
        ctx.wdb_handle = sqlite::open(db_path);
    }

    // Windows IOCP holds 1 RX buffer per active socket (needs == max_slots);
    // Linux io_uring PBUF_RING shares buffers across in-flight completions (512 => 480 net bufs, L2/RSS friendly).
    let rx_bufs = if TARGET_OS == "windows" { 1024 } else { 512 };
    let ring = io_ring::ring_new(1024, rx_bufs, 8192);
    assert(ring > 0);
    ctx.wake_evfd = io_ring::wake_fd(ring);

    var lfd:     i64     = -1;
    var env_lfd: u8[>..] = [];
    if wid == 0 && env("GOOSE_DEV_LISTEN_FD", env_lfd) {
        let fd_v, ok_v = parse_int(env_lfd[..]);
        if ok_v && fd_v >= 0 && io_ring::adopt_listen(ring, fd_v) { lfd = fd_v; }
    }
    if lfd < 0 {
        lfd = io_ring::listen(ring, host, req_port, true);
    }
    assert(lfd >= 0);
    let bound_port = io_ring::local_port(ring);
    if wid == 0 {
        print("READY ", bound_port, " backend=", io_ring::backend_name(ring));
    }

    var slots: ConnSlot[>..] = [];
    var rem_pool = bitmap_pool<RemBuf> {};
    var hpack_pool = bitmap_pool<http::HpackTable> {};
    var h2d_pool = bitmap_pool<H2StreamReq> {};
    var ev_kinds: i64[>..] = [];
    var ev_slots: i64[>..] = [];
    var ev_gens:  i64[>..] = [];
    var ev_aux:   i64[>..] = [];
    var ev_lens:  i64[>..] = [];
    var req = http::Req { .. };
    var running = true;
    var drain_deadline_ns: i64 = 0;
    var drain_grace_until_ns: i64 = 0;

    fn release_aux(sidx: i64) {
        if sidx < 0 || sidx >= slots.len { return; }
        let ri = slots[sidx].rem_idx as i64;
        if ri >= 0 {
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            slots[sidx].rem_idx = -1;
        }
        let hi = slots[sidx].h2_idx as i64;
        if hi >= 0 {
            bp_free(hpack_pool, hi);
            slots[sidx].h2_idx = -1;
        }
        let di = slots[sidx].h2_d_idx as i64;
        if di >= 0 {
            bp_free(h2d_pool, di);
            slots[sidx].h2_d_idx = -1;
        }
        slots[sidx].fd = -1;
        slots[sidx].in_flight = 0;
        slots[sidx].is_h2 = false;
        slots[sidx].h2_ready = false;
        slots[sidx].seen_data = false;
    }

    fn close_conn(sidx: i64, g: i64) {
        release_aux(sidx);
        io_ring::submit_close(ring, sidx, g);
    }

    fn stash_rem(sidx: i64, tail: const u8[:]) -> bool {
        if tail.len == 0 { return true; }
        if slots[sidx].rem_idx < 0 {
            if tail.len > 16384 { return false; }
            slots[sidx].rem_idx = bp_alloc(rem_pool, RemBuf { .. }) as! i32;
        }
        let ri = slots[sidx].rem_idx as i64;
        let cur = rem_pool.items[ri].len;
        if cur + tail.len > 16384 { return false; }
        copy_from(rem_pool.items[ri].buf[cur..cur + tail.len], tail);
        rem_pool.items[ri].len = cur + tail.len;
        return true;
    }

    fn take_rem(sidx: i64) {
        let ri = slots[sidx].rem_idx as i64;
        if ri >= 0 {
            let rl = rem_pool.items[ri].len;
            if rl > 0 { ctx.rbuf.append(rem_pool.items[ri].buf[0..rl]); }
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            slots[sidx].rem_idx = -1;
        }
    }

    fn dispatch_h2_inline(sidx: i64, sid: u32, accept_enc: u8) {
        ctx.is_h2 = true;
        ctx.h2_from_buf = false;
        ctx.h2_sid = sid;
        ctx.keep_alive = true;
        ctx.accept_enc = accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = sidx;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = slots[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        F(ctx);
        if ctx.paused { slots[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
    }

    fn dispatch_h2_buffered(sidx: i64, sid: u32, meth: const u8[:], path: const u8[:],
                            query: const u8[:], auth: const u8[:], body: const u8[:], accept_enc: u8) {
        ctx.is_h2 = true;
        ctx.h2_from_buf = true;
        ctx.h2_sid = sid;
        ctx.keep_alive = true;
        ctx.accept_enc = accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = sidx;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = slots[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        ctx.h2_in_method.clear(); ctx.h2_in_method.append(meth);
        ctx.h2_in_path.clear(); ctx.h2_in_path.append(path);
        ctx.h2_in_query.clear(); ctx.h2_in_query.append(query);
        ctx.h2_in_auth.clear(); ctx.h2_in_auth.append(auth);
        ctx.h2_in_body.clear(); ctx.h2_in_body.append(body);
        F(ctx);
        if ctx.paused { slots[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
    }

    fn process_h2(sidx: i64) -> i64 {
        let hi = slots[sidx].h2_idx as i64;
        var pos: i64 = 0;
        if !slots[sidx].h2_ready {
            if ctx.rbuf.len < 24 { return 0; }
            if ctx.rbuf[0..24] != http::H2_PREFACE { return -1; }
            pos = 24;
            slots[sidx].h2_ready = true;
            http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, 0, 0, "");
        }
        var fh = http::H2FrameHeader { .. };
        while pos + 9 <= ctx.rbuf.len {
            let total = http::h2_read_frame(ctx.rbuf, pos, fh);
            if total == 0 { break; }
            if total < 0 { return -1; }
            let payload = ctx.rbuf[pos + 9..pos + total];
            if fh.ftype == http::H2_SETTINGS && (fh.flags & http::H2_FLAG_ACK) == 0 {
                http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
            } else if fh.ftype == http::H2_PING && (fh.flags & http::H2_FLAG_ACK) == 0 {
                if fh.stream_id != 0 || payload.len != 8 { return -1; }
                http::h2_write_frame(ctx.wbuf, http::H2_PING, http::H2_FLAG_ACK, 0, payload);
            } else if fh.ftype == http::H2_HEADERS {
                if fh.stream_id == 0 || (fh.flags & http::H2_FLAG_END_HEADERS) == 0 { return -1; }
                var hdr_off: i64 = 0;
                var hdr_end: i64 = payload.len;
                if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                    if payload.len < 1 { return -1; }
                    hdr_off += 1;
                    hdr_end -= payload[0];
                }
                if (fh.flags & http::H2_FLAG_PRIORITY) != 0 { hdr_off += 5; }
                if hdr_off > hdr_end { return -1; }
                if !http::hpack_decode_req(hpack_pool.items[hi], payload[hdr_off..hdr_end], ctx.h2_req) { return -1; }
                if (fh.flags & http::H2_FLAG_END_STREAM) != 0 {
                    dispatch_h2_inline(sidx, fh.stream_id, ctx.h2_req.accept_enc);
                } else {
                    let meth = http::h2_req_method(ctx.h2_req);
                    let path = http::h2_req_path(ctx.h2_req);
                    let query = http::h2_req_query(ctx.h2_req);
                    let auth = http::h2_req_auth(ctx.h2_req);
                    if slots[sidx].h2_d_idx >= 0 || meth.len > 16 || path.len > 256 || query.len > 1024 || auth.len > 512 {
                        return -1;
                    }
                    let di = bp_alloc(h2d_pool, H2StreamReq { .. });
                    slots[sidx].h2_d_idx = di as! i32;
                    h2d_pool.items[di].sid = fh.stream_id;
                    h2d_pool.items[di].method_len = meth.len as! u16;
                    h2d_pool.items[di].path_len = path.len as! u16;
                    h2d_pool.items[di].query_len = query.len as! u16;
                    h2d_pool.items[di].auth_len = auth.len as! u16;
                    h2d_pool.items[di].body_len = 0;
                    h2d_pool.items[di].accept_enc = ctx.h2_req.accept_enc;
                    if meth.len > 0 { copy_from(h2d_pool.items[di].method[0..meth.len], meth); }
                    if path.len > 0 { copy_from(h2d_pool.items[di].path[0..path.len], path); }
                    if query.len > 0 { copy_from(h2d_pool.items[di].query[0..query.len], query); }
                    if auth.len > 0 { copy_from(h2d_pool.items[di].auth[0..auth.len], auth); }
                }
            } else if fh.ftype == http::H2_RST_STREAM && fh.stream_id != 0 {
                let di = slots[sidx].h2_d_idx as i64;
                if di >= 0 && h2d_pool.items[di].sid == fh.stream_id {
                    bp_free(h2d_pool, di);
                    slots[sidx].h2_d_idx = -1;
                }
            } else if fh.ftype == http::H2_DATA && fh.stream_id != 0 {
                var d_off: i64 = 0;
                var d_end: i64 = payload.len;
                if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                    if payload.len < 1 { return -1; }
                    d_off += 1;
                    d_end -= payload[0];
                }
                if d_off > d_end { return -1; }
                let dlen = d_end - d_off;
                let end_stream = (fh.flags & http::H2_FLAG_END_STREAM) != 0;
                let di = slots[sidx].h2_d_idx as i64;
                let stream_known = di >= 0 && h2d_pool.items[di].sid == fh.stream_id;
                if payload.len > 0 {
                    http::h2_write_window_update(ctx.wbuf, 0, payload.len as! u32);
                    if !end_stream && stream_known {
                        http::h2_write_window_update(ctx.wbuf, fh.stream_id, payload.len as! u32);
                    }
                }
                if stream_known {
                    let cur = h2d_pool.items[di].body_len as i64;
                    if cur + dlen > 16384 { return -1; }
                    if dlen > 0 { copy_from(h2d_pool.items[di].body[cur..cur + dlen], payload[d_off..d_end]); }
                    h2d_pool.items[di].body_len = (cur + dlen) as! i32;
                    if end_stream {
                        let ml = h2d_pool.items[di].method_len as i64;
                        let pl = h2d_pool.items[di].path_len as i64;
                        let ql = h2d_pool.items[di].query_len as i64;
                        let al = h2d_pool.items[di].auth_len as i64;
                        let bl = h2d_pool.items[di].body_len as i64;
                        let aenc = h2d_pool.items[di].accept_enc;
                        dispatch_h2_buffered(sidx, fh.stream_id,
                                             h2d_pool.items[di].method[0..ml],
                                             h2d_pool.items[di].path[0..pl],
                                             h2d_pool.items[di].query[0..ql],
                                             h2d_pool.items[di].auth[0..al],
                                             h2d_pool.items[di].body[0..bl], aenc);
                        bp_free(h2d_pool, di);
                        slots[sidx].h2_d_idx = -1;
                    }
                }
            }
            pos += total;
        }
        return pos;
    }

    fn process_h1_proactor(sidx: i64, g: i64) {
        var off: i64 = 0;
        var should_close = false;
        var pause_pipeline = false;
        ctx.wbuf.clear();
        while off < ctx.rbuf.len {
            let consumed = http::parse_request(ctx.rbuf[off..], req);
            if consumed == 0 { break; }
            if consumed < 0 { should_close = true; break; }
            ctx.is_h2 = false;
            ctx.h2_from_buf = false;
            ctx.h2_sid = 0;
            ctx.keep_alive = if ctx.draining { false } else { req.keep_alive };
            ctx.gfork_lsn = 0;
            ctx.accept_enc = if GZ { http::req_accept_encoding(ctx.rbuf[off..off + consumed], req) } else { http::ENC_NONE };
            if (req.kh_mask & ((1 as u32) << (http::KH_AUTHORIZATION as! u32))) != 0 {
                ctx.auth_off = off + (req.kh_off[http::KH_AUTHORIZATION] as i64);
                ctx.auth_len = req.kh_len[http::KH_AUTHORIZATION] as i64;
            } else {
                ctx.auth_off = 0;
                ctx.auth_len = 0;
            }
            ctx.conn_fd = sidx;
            ctx.conn_sidx = sidx;
            ctx.conn_gen = g;
            ctx.close_after = false;
            ctx.paused = false;
            ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
            ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
            ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
            ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
            F(ctx);
            if ctx.paused {
                slots[sidx].in_flight += 1;
                pause_pipeline = true;
            }
            if ctx.quit_req { running = false; should_close = true; }
            if ctx.close_after || (!pause_pipeline && !ctx.keep_alive) { should_close = true; }
            off += consumed;
            if should_close || pause_pipeline { break; }
        }
        if !should_close && off < ctx.rbuf.len && !stash_rem(sidx, ctx.rbuf[off..]) {
            should_close = true;
        }
        if should_close {
            release_aux(sidx);
            let _ = io_ring::submit_send_close(ring, sidx, g, ctx.wbuf[..]);
        } else if ctx.wbuf.len > 0 {
            if !io_ring::submit_send_recv(ring, sidx, g, ctx.wbuf[..]) {
                close_conn(sidx, g);
            }
        } else {
            if !io_ring::submit_recv(ring, sidx, g) {
                close_conn(sidx, g);
            }
        }
    }

    while running {
        if !ctx.draining && signal_fired() != 0 {
            ctx.draining = true;
            let now_ns = clock_ns();
            drain_grace_until_ns = now_ns + drain_grace_ns();
            drain_deadline_ns = now_ns + 5000000000;
        }
        if ctx.draining {
            let now_ns = clock_ns();
            var in_fl: i64 = ctx.pending_wr.count;
            for sl in slots {
                if sl.fd >= 0 && (sl.in_flight > 0 || sl.h2_d_idx >= 0) {
                    in_fl += if sl.in_flight > 0 { sl.in_flight } else { 1 };
                }
            }
            if (in_fl == 0 && now_ns >= drain_grace_until_ns) || now_ns >= drain_deadline_ns {
                running = false;
                break;
            }
        }
        if ctx.pending_wr.count > 0 {
            loop {
                let ack, got = mpoll<sqlite::WriteAck>();
                if !got { break; }
                let pw = ctx.pending_wr.get(ack.tag);
                if pw {
                    let cidx = pw.sidx;
                    let target_gen = pw.gen;
                    let ka = pw.keep_alive;
                    let is_h2 = pw.is_h2;
                    let h2_sid = pw.h2_sid;
                    let _ = ctx.pending_wr.remove(ack.tag);
                    if cidx >= 0 && cidx < slots.len &&
                       slots[cidx].fd >= 0 && slots[cidx].gen == target_gen {
                        if slots[cidx].in_flight > 0 { slots[cidx].in_flight -= 1; }
                        ctx.wbuf.clear();
                        let st_code: i64 = if ack.ok { 201 } else { 500 };
                        if is_h2 {
                            ctx.scratch.clear();
                            format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch[..]);
                            let _ = io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]);
                        } else {
                            let bp = http::begin_response(http::open_response(cidx), ctx.wbuf, st_code, "application/json", ka);
                            format(ctx.wbuf, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            http::end_response(bp, ctx.wbuf);
                            if !ka {
                                release_aux(cidx);
                                let _ = io_ring::submit_send_close(ring, cidx, target_gen, ctx.wbuf[..]);
                            } else {
                                let _ = io_ring::submit_send(ring, cidx, target_gen, ctx.wbuf[..]);
                                if slots[cidx].in_flight == 0 && slots[cidx].rem_idx >= 0 {
                                    ctx.rbuf.clear();
                                    take_rem(cidx);
                                    if ctx.rbuf.len > 0 { process_h1_proactor(cidx, target_gen); }
                                }
                            }
                        }
                    }
                }
            }
        }

        // On Linux, `writer_actor` wakes `eventfd` directly; on Windows/macOS, 0ms poll avoids the 15.6ms timer tick.
        let poll_ms: i64 = if ctx.pending_wr.count > 0 && ctx.wake_evfd < 0 { 0 } else { 100 };
        let nev = io_ring::wait(ring, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, poll_ms);
        for ei in 0..nev {
            let k = ev_kinds[ei];
            let sidx = ev_slots[ei];
            let g = ev_gens[ei];
            if k == io_ring::EV_RECV {
                let lease = io_ring::acquire_rx(ring, sidx, ev_aux[ei], ev_lens[ei]);
                if sidx < 0 || sidx >= slots.len || slots[sidx].fd < 0 || slots[sidx].gen != g {
                    io_ring::release(lease);
                    continue;
                }
                if slots[sidx].in_flight > 0 && !slots[sidx].is_h2 {
                    ctx.rbuf.clear();
                    let _ = io_ring::consume_into(lease, ctx.rbuf);
                    if !stash_rem(sidx, ctx.rbuf[..]) || !io_ring::submit_recv(ring, sidx, g) {
                        close_conn(sidx, g);
                    }
                    continue;
                }
                ctx.rbuf.clear();
                take_rem(sidx);
                let _ = io_ring::consume_into(lease, ctx.rbuf);
                if !slots[sidx].seen_data && ctx.rbuf.len >= 4 {
                    slots[sidx].seen_data = true;
                    if ctx.rbuf[0..4] == "PRI " {
                        slots[sidx].is_h2 = true;
                        slots[sidx].h2_idx = bp_alloc(hpack_pool, http::HpackTable { .. }) as! i32;
                    }
                }
                if slots[sidx].is_h2 {
                    ctx.wbuf.clear();
                    let h2_used = process_h2(sidx);
                    if h2_used < 0 || !stash_rem(sidx, ctx.rbuf[h2_used..]) {
                        close_conn(sidx, g);
                    } else if ctx.wbuf.len > 0 {
                        if !io_ring::submit_send_recv(ring, sidx, g, ctx.wbuf[..]) { close_conn(sidx, g); }
                    } else {
                        if !io_ring::submit_recv(ring, sidx, g) { close_conn(sidx, g); }
                    }
                } else {
                    process_h1_proactor(sidx, g);
                }
            } else if k == io_ring::EV_ACCEPT {
                if sidx >= slots.len {
                    slots.resize(sidx + 1, ConnSlot { .. });
                } else if slots[sidx].fd >= 0 {
                    release_aux(sidx);
                }
                slots[sidx] = ConnSlot { fd: sidx, gen: g, tls_ready: true, .. };
            } else if k == io_ring::EV_CLOSE {
                if sidx >= 0 && sidx < slots.len && slots[sidx].gen == g {
                    release_aux(sidx);
                }
            }
        }
    }

    // Flush any final queued `submit_send_close` (e.g. `/quit` "bye" response) before freeing the ring.
    let _ = io_ring::wait(ring, ev_kinds, ev_slots, ev_gens, ev_aux, ev_lens, 25);
    io_ring::ring_free(ring);
    if ctx.rdb_handle != 0 { sqlite::close(ctx.rdb_handle); }
    if ctx.wdb_handle != 0 { sqlite::close(ctx.wdb_handle); }
}

// Entrypoint selecting the `const`-specialized completion proactor (`io_ring`) for plain HTTP/h2c
// or the TLS 1.3 / ALPN / kTLS `http_io` loop when `--tls-cert` or `GOOSE_WEB_LEGACY_IO=1` is set.
fn serve_worker_loop<F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64, writer_tid: i64,
                        db_path: const u8[:], use_db: bool, allow_quit: bool, enable_gz: bool,
                        tls_ctx: i64, db_engine: i64 = 0) {
    var legacy: u8[>..] = [];
    let force_legacy = env("GOOSE_WEB_LEGACY_IO", legacy) && legacy.len > 0 && legacy[0] == '1';
    if tls_ctx == 0 && !force_legacy {
        if enable_gz {
            serve_worker_proactor<true>(wid, reply_tid, host, req_port, writer_tid, db_path, use_db, allow_quit, db_engine) { c => F(c); };
        } else {
            serve_worker_proactor<false>(wid, reply_tid, host, req_port, writer_tid, db_path, use_db, allow_quit, db_engine) { c => F(c); };
        }
        return;
    }
    serve_worker_tls(wid, reply_tid, host, req_port, writer_tid, db_path, use_db, allow_quit, enable_gz, tls_ctx, db_engine) { c => F(c); };
}

// Legacy readiness-based event loop (used for TLS 1.3 / ALPN / kTLS and `GOOSE_WEB_LEGACY_IO=1` A/B baseline).
#cold
fn serve_worker_tls<F>(wid: i64, reply_tid: i64, host: const u8[:], req_port: i64, writer_tid: i64,
                       db_path: const u8[:], use_db: bool, allow_quit: bool, enable_gz: bool,
                       tls_ctx: i64, db_engine: i64 = 0) {
    var ctx = Ctx {
        wid:      wid, reply_tid: reply_tid, writer_tid: writer_tid, db_engine: db_engine,
        next_seq: 1000 + wid * 1000000, enable_gz: enable_gz, allow_quit: allow_quit, ..
    };
    if db_path.len > 0 { ctx.db_path.append(db_path); }
    if use_db && db_path.len > 0 && db_engine != DB_GFORK {
        let rdb = sqlite::open_read_cap(db_path);
        ctx.rdb_handle = sqlite::read_handle(rdb);
        ctx.wdb_handle = sqlite::open(db_path);
    }

    let lp = http_io::loop_new(4096);
    ctx.wake_evfd = http_io::wake_fd(lp);

    // Tier-1 `goose dev` zero-downtime listening socket handoff via `GOOSE_DEV_LISTEN_FD`.
    var lfd:     i64     = -1;
    var env_lfd: u8[>..] = [];
    if wid == 0 && env("GOOSE_DEV_LISTEN_FD", env_lfd) {
        let fd_v, ok_v = parse_int(env_lfd[..]);
        if ok_v && fd_v >= 0 && http_io::adopt_listen(lp, fd_v) { lfd = fd_v; }
    }
    if lfd < 0 {
        lfd = http_io::listen(lp, host, req_port, true);
    }
    assert(lfd >= 0);
    let bound_port = http_io::local_port(lfd);
    if wid == 0 {
        print("READY ", bound_port, " backend=", http_io::backend_name(lp),
              if tls_ctx != 0 { " tls=1.3" } else { "" });
    }

    var pool = bitmap_pool<ConnSlot> {};
    var rem_pool = bitmap_pool<RemBuf> {};
    var tx_pool = bitmap_pool<TxBuf> {};
    var hpack_pool = bitmap_pool<http::HpackTable> {};
    var h2d_pool = bitmap_pool<H2StreamReq> {};
    var fds:   i64[>..] = [];
    var slots: i64[>..] = [];
    var kinds: i64[>..] = [];
    var req = http::Req { .. };
    var next_conn_gen: i64 = 1;
    var running = true;
    var drain_deadline_ns: i64 = 0;
    var drain_grace_until_ns: i64 = 0;

    fn close_slot(sidx: i64) {
        if sidx < 0 || sidx >= pool.items.len { return; }
        let fd = pool.items[sidx].fd;
        if fd < 0 { return; }
        let ssl = pool.items[sidx].tls_ssl;
        if ssl != 0 {
            http_io::tls_free(ssl);
            pool.items[sidx].tls_ssl = 0;
        }
        let ri = pool.items[sidx].rem_idx as i64;
        if ri >= 0 {
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            pool.items[sidx].rem_idx = -1;
        }
        let ti = pool.items[sidx].tx_idx as i64;
        if ti >= 0 {
            tx_pool.items[ti].off = 0;
            tx_pool.items[ti].len = 0;
            bp_free(tx_pool, ti);
            pool.items[sidx].tx_idx = -1;
        }
        let hi = pool.items[sidx].h2_idx as i64;
        if hi >= 0 {
            bp_free(hpack_pool, hi);
            pool.items[sidx].h2_idx = -1;
        }
        let di = pool.items[sidx].h2_d_idx as i64;
        if di >= 0 {
            bp_free(h2d_pool, di);
            pool.items[sidx].h2_d_idx = -1;
        }
        pool.items[sidx].fd = -1;
        bp_free(pool, sidx);
        http_io::close(lp, fd);
    }

    fn stash_rem(sidx: i64, tail: const u8[:]) -> bool {
        if tail.len == 0 { return true; }
        if pool.items[sidx].rem_idx < 0 {
            if tail.len > 16384 { return false; }
            pool.items[sidx].rem_idx = bp_alloc(rem_pool, RemBuf { .. }) as! i32;
        }
        let ri = pool.items[sidx].rem_idx as i64;
        let cur = rem_pool.items[ri].len;
        if cur + tail.len > 16384 { return false; }
        copy_from(rem_pool.items[ri].buf[cur..cur + tail.len], tail);
        rem_pool.items[ri].len = cur + tail.len;
        return true;
    }

    fn take_rem(sidx: i64) {
        let ri = pool.items[sidx].rem_idx as i64;
        if ri >= 0 {
            let rl = rem_pool.items[ri].len;
            if rl > 0 { ctx.rbuf.append(rem_pool.items[ri].buf[0..rl]); }
            rem_pool.items[ri].len = 0;
            bp_free(rem_pool, ri);
            pool.items[sidx].rem_idx = -1;
        }
    }

    // Non-blocking send: writes immediately; queues unsent tail in `tx_pool` and arms `EV_WRITE` on EAGAIN!
    fn flush_or_queue(sidx: i64, data: const u8[:], close_when_done: bool) -> bool {
        if data.len == 0 {
            if close_when_done {
                if pool.items[sidx].tx_idx >= 0 { pool.items[sidx].close_tx = true; }
                else { close_slot(sidx); }
            }
            return true;
        }
        let fd = pool.items[sidx].fd;
        let ssl = pool.items[sidx].tls_ssl;
        var off: i64 = 0;
        if pool.items[sidx].tx_idx < 0 {
            while off < data.len {
                let n = if ssl != 0 { http_io::tls_send(ssl, data[off..]) } else { http_io::send(fd, data[off..]) };
                if n > 0 { off += n; continue; }
                if n == -1 { break; }
                close_slot(sidx);
                return false;
            }
            if off >= data.len {
                if close_when_done { close_slot(sidx); }
                return true;
            }
            let rem_len = data.len - off;
            if rem_len > 32768 { close_slot(sidx); return false; }
            let ti = bp_alloc(tx_pool, TxBuf { .. });
            copy_from(tx_pool.items[ti].buf[0..rem_len], data[off..]);
            tx_pool.items[ti].off = 0;
            tx_pool.items[ti].len = rem_len;
            pool.items[sidx].tx_idx = ti as! i32;
            pool.items[sidx].close_tx = close_when_done;
            let _ = http_io::set_write(lp, fd, sidx, true);
            return true;
        }
        // Already have queued TX: append tail.
        let ti = pool.items[sidx].tx_idx as i64;
        let cur_off = tx_pool.items[ti].off;
        let cur_len = tx_pool.items[ti].len;
        let used = cur_len - cur_off;
        if used + data.len > 32768 { close_slot(sidx); return false; }
        if cur_off > 0 && cur_len + data.len > 32768 {
            for k in 0..used { tx_pool.items[ti].buf[k] = tx_pool.items[ti].buf[cur_off + k]; }
            tx_pool.items[ti].off = 0;
            tx_pool.items[ti].len = used;
        }
        let pos = tx_pool.items[ti].len;
        copy_from(tx_pool.items[ti].buf[pos..pos + data.len], data);
        tx_pool.items[ti].len = pos + data.len;
        if close_when_done { pool.items[sidx].close_tx = true; }
        return true;
    }

    fn drain_tx(sidx: i64) {
        let ti = pool.items[sidx].tx_idx as i64;
        if ti < 0 { return; }
        let fd = pool.items[sidx].fd;
        let ssl = pool.items[sidx].tls_ssl;
        while tx_pool.items[ti].off < tx_pool.items[ti].len {
            let off = tx_pool.items[ti].off;
            let end = tx_pool.items[ti].len;
            let n = if ssl != 0 { http_io::tls_send(ssl, tx_pool.items[ti].buf[off..end]) }
                    else { http_io::send(fd, tx_pool.items[ti].buf[off..end]) };
            if n > 0 { tx_pool.items[ti].off += n; continue; }
            if n == -1 {
                let _ = http_io::set_write(lp, fd, sidx, true);
                return;
            }
            close_slot(sidx);
            return;
        }
        let want_close = pool.items[sidx].close_tx;
        tx_pool.items[ti].off = 0;
        tx_pool.items[ti].len = 0;
        bp_free(tx_pool, ti);
        pool.items[sidx].tx_idx = -1;
        pool.items[sidx].close_tx = false;
        let _ = http_io::set_write(lp, fd, sidx, false);
        if want_close { close_slot(sidx); }
    }

    fn dispatch_h2_inline(sidx: i64, sid: u32, accept_enc: u8) {
        ctx.is_h2 = true;
        ctx.h2_from_buf = false;
        ctx.h2_sid = sid;
        ctx.keep_alive = true;
        ctx.accept_enc = accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = pool.items[sidx].fd;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = pool.items[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        F(ctx);
        if ctx.paused { pool.items[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
    }

    fn dispatch_h2_buffered(sidx: i64, sid: u32, meth: const u8[:], path: const u8[:],
                            query: const u8[:], auth: const u8[:], body: const u8[:], accept_enc: u8) {
        ctx.is_h2 = true;
        ctx.h2_from_buf = true;
        ctx.h2_sid = sid;
        ctx.keep_alive = true;
        ctx.accept_enc = accept_enc;
        ctx.gfork_lsn = 0;
        ctx.auth_off = 0; ctx.auth_len = 0;
        ctx.conn_fd = pool.items[sidx].fd;
        ctx.conn_sidx = sidx;
        ctx.conn_gen = pool.items[sidx].gen;
        ctx.close_after = false;
        ctx.paused = false;
        ctx.h2_in_method.clear(); ctx.h2_in_method.append(meth);
        ctx.h2_in_path.clear(); ctx.h2_in_path.append(path);
        ctx.h2_in_query.clear(); ctx.h2_in_query.append(query);
        ctx.h2_in_auth.clear(); ctx.h2_in_auth.append(auth);
        ctx.h2_in_body.clear(); ctx.h2_in_body.append(body);
        F(ctx);
        if ctx.paused { pool.items[sidx].in_flight += 1; }
        if ctx.quit_req { running = false; }
    }

    fn process_h2(sidx: i64) -> i64 {
        let hi = pool.items[sidx].h2_idx as i64;
        var pos: i64 = 0;
        if !pool.items[sidx].h2_ready {
            if ctx.rbuf.len < 24 { return 0; }
            if ctx.rbuf[0..24] != http::H2_PREFACE { return -1; }
            pos = 24;
            pool.items[sidx].h2_ready = true;
            http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, 0, 0, "");
        }
        var fh = http::H2FrameHeader { .. };
        while pos + 9 <= ctx.rbuf.len {
            let total = http::h2_read_frame(ctx.rbuf, pos, fh);
            if total == 0 { break; }
            if total < 0 { return -1; }
            let payload = ctx.rbuf[pos + 9..pos + total];
            if fh.ftype == http::H2_SETTINGS && (fh.flags & http::H2_FLAG_ACK) == 0 {
                http::h2_write_frame(ctx.wbuf, http::H2_SETTINGS, http::H2_FLAG_ACK, 0, "");
            } else if fh.ftype == http::H2_PING && (fh.flags & http::H2_FLAG_ACK) == 0 {
                if fh.stream_id != 0 || payload.len != 8 { return -1; }
                http::h2_write_frame(ctx.wbuf, http::H2_PING, http::H2_FLAG_ACK, 0, payload);
            } else if fh.ftype == http::H2_HEADERS {
                if fh.stream_id == 0 || (fh.flags & http::H2_FLAG_END_HEADERS) == 0 { return -1; }
                var hdr_off: i64 = 0;
                var hdr_end: i64 = payload.len;
                if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                    if payload.len < 1 { return -1; }
                    hdr_off += 1;
                    hdr_end -= payload[0];
                }
                if (fh.flags & http::H2_FLAG_PRIORITY) != 0 { hdr_off += 5; }
                if hdr_off > hdr_end { return -1; }
                if !http::hpack_decode_req(hpack_pool.items[hi], payload[hdr_off..hdr_end], ctx.h2_req) { return -1; }
                if (fh.flags & http::H2_FLAG_END_STREAM) != 0 {
                    dispatch_h2_inline(sidx, fh.stream_id, ctx.h2_req.accept_enc);
                } else {
                    let meth = http::h2_req_method(ctx.h2_req);
                    let path = http::h2_req_path(ctx.h2_req);
                    let query = http::h2_req_query(ctx.h2_req);
                    let auth = http::h2_req_auth(ctx.h2_req);
                    // shortcut: 1 active H2 DATA stream per connection; reject concurrent or oversized headers.
                    if pool.items[sidx].h2_d_idx >= 0 || meth.len > 16 || path.len > 256 || query.len > 1024 || auth.len > 512 {
                        return -1;
                    }
                    let di = bp_alloc(h2d_pool, H2StreamReq { .. });
                    pool.items[sidx].h2_d_idx = di as! i32;
                    h2d_pool.items[di].sid = fh.stream_id;
                    h2d_pool.items[di].method_len = meth.len as! u16;
                    h2d_pool.items[di].path_len = path.len as! u16;
                    h2d_pool.items[di].query_len = query.len as! u16;
                    h2d_pool.items[di].auth_len = auth.len as! u16;
                    h2d_pool.items[di].body_len = 0;
                    h2d_pool.items[di].accept_enc = ctx.h2_req.accept_enc;
                    if meth.len > 0 { copy_from(h2d_pool.items[di].method[0..meth.len], meth); }
                    if path.len > 0 { copy_from(h2d_pool.items[di].path[0..path.len], path); }
                    if query.len > 0 { copy_from(h2d_pool.items[di].query[0..query.len], query); }
                    if auth.len > 0 { copy_from(h2d_pool.items[di].auth[0..auth.len], auth); }
                }
            } else if fh.ftype == http::H2_RST_STREAM && fh.stream_id != 0 {
                let di = pool.items[sidx].h2_d_idx as i64;
                if di >= 0 && h2d_pool.items[di].sid == fh.stream_id {
                    bp_free(h2d_pool, di);
                    pool.items[sidx].h2_d_idx = -1;
                }
            } else if fh.ftype == http::H2_DATA && fh.stream_id != 0 {
                var d_off: i64 = 0;
                var d_end: i64 = payload.len;
                if (fh.flags & http::H2_FLAG_PADDED) != 0 {
                    if payload.len < 1 { return -1; }
                    d_off += 1;
                    d_end -= payload[0];
                }
                if d_off > d_end { return -1; }
                let dlen = d_end - d_off;
                let end_stream = (fh.flags & http::H2_FLAG_END_STREAM) != 0;
                let di = pool.items[sidx].h2_d_idx as i64;
                let stream_known = di >= 0 && h2d_pool.items[di].sid == fh.stream_id;
                if payload.len > 0 {
                    // RFC 9113 §6.9.1: flow-control counts the full DATA payload including padding;
                    // skip stream WINDOW_UPDATE on END_STREAM or unknown/closed streams (§5.1).
                    http::h2_write_window_update(ctx.wbuf, 0, payload.len as! u32);
                    if !end_stream && stream_known {
                        http::h2_write_window_update(ctx.wbuf, fh.stream_id, payload.len as! u32);
                    }
                }
                if stream_known {
                    let cur = h2d_pool.items[di].body_len as i64;
                    if cur + dlen > 16384 { return -1; }
                    if dlen > 0 { copy_from(h2d_pool.items[di].body[cur..cur + dlen], payload[d_off..d_end]); }
                    h2d_pool.items[di].body_len = (cur + dlen) as! i32;
                    if end_stream {
                        let ml = h2d_pool.items[di].method_len as i64;
                        let pl = h2d_pool.items[di].path_len as i64;
                        let ql = h2d_pool.items[di].query_len as i64;
                        let al = h2d_pool.items[di].auth_len as i64;
                        let bl = h2d_pool.items[di].body_len as i64;
                        let aenc = h2d_pool.items[di].accept_enc;
                        dispatch_h2_buffered(sidx, fh.stream_id,
                                             h2d_pool.items[di].method[0..ml],
                                             h2d_pool.items[di].path[0..pl],
                                             h2d_pool.items[di].query[0..ql],
                                             h2d_pool.items[di].auth[0..al],
                                             h2d_pool.items[di].body[0..bl], aenc);
                        bp_free(h2d_pool, di);
                        pool.items[sidx].h2_d_idx = -1;
                    }
                }
            }
            pos += total;
        }
        return pos;
    }

    fn process_h1(fd: i64, sidx: i64) {
        var off: i64 = 0;
        var should_close = false;
        var pause_pipeline = false;
        ctx.wbuf.clear();
        while off < ctx.rbuf.len {
            let consumed = http::parse_request(ctx.rbuf[off..], req);
            if consumed == 0 { break; }
            if consumed < 0 { should_close = true; break; }
            ctx.is_h2 = false;
            ctx.h2_from_buf = false;
            ctx.h2_sid = 0;
            ctx.keep_alive = if ctx.draining { false } else { req.keep_alive };
            ctx.gfork_lsn = 0;
            ctx.accept_enc = if ctx.enable_gz { http::req_accept_encoding(ctx.rbuf[off..off + consumed], req) } else { http::ENC_NONE };
            if (req.kh_mask & ((1 as u32) << (http::KH_AUTHORIZATION as! u32))) != 0 {
                ctx.auth_off = off + (req.kh_off[http::KH_AUTHORIZATION] as i64);
                ctx.auth_len = req.kh_len[http::KH_AUTHORIZATION] as i64;
            } else {
                ctx.auth_off = 0;
                ctx.auth_len = 0;
            }
            ctx.conn_fd = fd;
            ctx.conn_sidx = sidx;
            ctx.conn_gen = pool.items[sidx].gen;
            ctx.close_after = false;
            ctx.paused = false;
            ctx.m_off = off + req.method_off; ctx.m_len = req.method_len;
            ctx.p_off = off + req.path_off;   ctx.p_len = req.path_len;
            ctx.q_off = off + req.query_off;  ctx.q_len = req.query_len;
            ctx.b_off = off + req.body_off;   ctx.b_len = req.body_len;
            F(ctx);
            if ctx.paused {
                pool.items[sidx].in_flight += 1;
                pause_pipeline = true;
            }
            if ctx.quit_req { running = false; should_close = true; }
            if ctx.close_after || (!pause_pipeline && !ctx.keep_alive) { should_close = true; }
            off += consumed;
            if should_close || pause_pipeline { break; }
        }
        if !should_close && off < ctx.rbuf.len && !stash_rem(sidx, ctx.rbuf[off..]) {
            should_close = true;
        }
        let _ = flush_or_queue(sidx, ctx.wbuf[..], should_close);
    }

    fn step_tls(sidx: i64, fd: i64) -> bool {
        let ssl = pool.items[sidx].tls_ssl;
        let hs = http_io::tls_accept_step(ssl);
        if hs < 0 { close_slot(sidx); return false; }
        if hs == 2 {
            let _ = http_io::set_write(lp, fd, sidx, true);
            return false;
        }
        let _ = http_io::set_write(lp, fd, sidx, false);
        if hs == 0 { return false; }
        pool.items[sidx].tls_ready = true;
        if http_io::tls_alpn_is_h2(ssl) != 0 {
            pool.items[sidx].is_h2 = true;
            pool.items[sidx].seen_data = true;
            pool.items[sidx].h2_idx = bp_alloc(hpack_pool, http::HpackTable { .. }) as! i32;
        }
        return true;
    }

    fn handle_readable(sidx: i64, fd: i64) {
        let ssl = pool.items[sidx].tls_ssl;
        if pool.items[sidx].in_flight > 0 && !pool.items[sidx].is_h2 {
            ctx.rbuf.clear();
            let nr = if ssl != 0 { http_io::tls_recv(ssl, ctx.rbuf, 16384) } else { http_io::recv(fd, ctx.rbuf, 16384) };
            if nr <= 0 {
                if nr == 0 || nr == -2 { close_slot(sidx); }
            } else if !stash_rem(sidx, ctx.rbuf[..]) {
                close_slot(sidx);
            }
            return;
        }
        ctx.rbuf.clear();
        take_rem(sidx);
        let nr = if ssl != 0 { http_io::tls_recv(ssl, ctx.rbuf, 65536) } else { http_io::recv(fd, ctx.rbuf, 16384) };
        if nr <= 0 {
            if nr == 0 || nr == -2 || (ctx.rbuf.len > 0 && !stash_rem(sidx, ctx.rbuf[..])) {
                close_slot(sidx);
            }
            return;
        }
        if !pool.items[sidx].seen_data && ctx.rbuf.len >= 4 {
            pool.items[sidx].seen_data = true;
            if ctx.rbuf[0..4] == "PRI " {
                pool.items[sidx].is_h2 = true;
                pool.items[sidx].h2_idx = bp_alloc(hpack_pool, http::HpackTable { .. }) as! i32;
            }
        }
        if pool.items[sidx].is_h2 {
            ctx.wbuf.clear();
            let h2_used = process_h2(sidx);
            if h2_used < 0 || !stash_rem(sidx, ctx.rbuf[h2_used..]) {
                close_slot(sidx);
            } else {
                let _ = flush_or_queue(sidx, ctx.wbuf[..], false);
            }
            return;
        }
        process_h1(fd, sidx);
    }

    while running {
        if !ctx.draining && signal_fired() != 0 {
            ctx.draining = true;
            let now_ns = clock_ns();
            drain_grace_until_ns = now_ns + drain_grace_ns();
            drain_deadline_ns = now_ns + 5000000000;
        }
        if ctx.draining {
            let now_ns = clock_ns();
            var in_fl: i64 = ctx.pending_wr.count;
            for sl in pool.items {
                if sl.fd >= 0 && (sl.in_flight > 0 || sl.tx_idx >= 0 || sl.h2_d_idx >= 0) {
                    in_fl += if sl.in_flight > 0 { sl.in_flight } else { 1 };
                }
            }
            if (in_fl == 0 && now_ns >= drain_grace_until_ns) || now_ns >= drain_deadline_ns {
                running = false;
                break;
            }
        }
        // Drain completed async SQLite WAL group-commit acknowledgements.
        if ctx.pending_wr.count > 0 {
            loop {
                let ack, got = mpoll<sqlite::WriteAck>();
                if !got { break; }
                let pw = ctx.pending_wr.get(ack.tag);
                if pw {
                    let target_fd = pw.fd;
                    let cidx = pw.sidx;
                    let target_gen = pw.gen;
                    let ka = pw.keep_alive;
                    let is_h2 = pw.is_h2;
                    let h2_sid = pw.h2_sid;
                    let _ = ctx.pending_wr.remove(ack.tag);
                    if cidx >= 0 && cidx < pool.items.len &&
                       pool.items[cidx].fd == target_fd && pool.items[cidx].gen == target_gen {
                        if pool.items[cidx].in_flight > 0 { pool.items[cidx].in_flight -= 1; }
                        ctx.wbuf.clear();
                        let st_code: i64 = if ack.ok { 201 } else { 500 };
                        if is_h2 {
                            ctx.scratch.clear();
                            format(ctx.scratch, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            h2_reply(ctx.wbuf, ctx.h2_hblk, h2_sid, st_code, "application/json", ctx.scratch[..]);
                            let _ = flush_or_queue(cidx, ctx.wbuf[..], false);
                        } else {
                            let bp = http::begin_response(http::open_response(target_fd), ctx.wbuf, st_code, "application/json", ka);
                            format(ctx.wbuf, "{\"ok\":", if ack.ok { "true" } else { "false" }, ",\"id\":", ack.tag, "}");
                            http::end_response(bp, ctx.wbuf);
                            if flush_or_queue(cidx, ctx.wbuf[..], !ka) && ka &&
                               pool.items[cidx].in_flight == 0 && pool.items[cidx].rem_idx >= 0 {
                                ctx.rbuf.clear();
                                take_rem(cidx);
                                if ctx.rbuf.len > 0 { process_h1(target_fd, cidx); }
                            }
                        }
                    }
                }
            }
        }

        // On Linux, `writer_actor` wakes `eventfd` directly — no busy-spin! On Windows, 0ms poll avoids the 15.6ms WSAPoll timer tick.
        let poll_ms: i64 = if ctx.pending_wr.count > 0 && ctx.wake_evfd < 0 { 0 } else { 100 };
        let nev = http_io::poll_slots(lp, fds, slots, kinds, poll_ms);
        for ei in 0..nev {
            let fd = fds[ei];
            let sidx = slots[ei];
            let k = kinds[ei];
            if k == http_io::EV_ACCEPT {
                loop {
                    let cfd = http_io::accept_nb(fd);
                    if cfd < 0 { break; }
                    let g = next_conn_gen;
                    next_conn_gen += 1;
                    let ssl = if tls_ctx != 0 { http_io::tls_new(tls_ctx, cfd) } else { 0 };
                    if tls_ctx != 0 && ssl == 0 {
                        http_io::close(lp, cfd);
                        continue;
                    }
                    let nsidx = bp_alloc(pool, ConnSlot {
                        fd: cfd, gen: g, tls_ssl: ssl, tls_ready: ssl == 0, ..
                    });
                    if !http_io::attach_slot(lp, cfd, nsidx) {
                        close_slot(nsidx);
                    }
                }
            } else if k == http_io::EV_WRITE {
                if sidx >= 0 && sidx < pool.items.len && pool.items[sidx].fd == fd {
                    if pool.items[sidx].tls_ssl != 0 && !pool.items[sidx].tls_ready {
                        if step_tls(sidx, fd) { handle_readable(sidx, fd); }
                    } else {
                        drain_tx(sidx);
                    }
                }
            } else if k == http_io::EV_READ {
                if sidx < 0 || sidx >= pool.items.len || pool.items[sidx].fd != fd {
                    continue;
                }
                if pool.items[sidx].tls_ssl != 0 && !pool.items[sidx].tls_ready {
                    if !step_tls(sidx, fd) { continue; }
                }
                handle_readable(sidx, fd);
            } else if k == http_io::EV_CLOSE {
                if sidx >= 0 && sidx < pool.items.len && pool.items[sidx].fd == fd {
                    close_slot(sidx);
                }
            }
        }
    }

    for si in 0..pool.items.len {
        if pool.items[si].tls_ssl != 0 {
            http_io::tls_free(pool.items[si].tls_ssl);
            pool.items[si].tls_ssl = 0;
        }
    }
    http_io::loop_free(lp);
    if ctx.rdb_handle != 0 { sqlite::close(ctx.rdb_handle); }
    if ctx.wdb_handle != 0 { sqlite::close(ctx.wdb_handle); }
}
